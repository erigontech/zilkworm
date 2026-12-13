// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// Reuse of speculative executions (docs/host-exec/speed-loop.md, rows 19-33), end to end.
//
// A speculative worker executes a transaction against the parent state and records everything it
// observed (TxCapture). The serial pass applies that capture instead of executing the transaction
// when every observation still holds (ExecutionProcessor::capture_holds). That is sound only if
// "every answer is the same" implies "the same execution", and the witness is complete only if
// replaying the observations asks the state for everything the execution would have asked. Nothing
// downstream can tell: the state root and the receipts root see results, and no root depends on a
// key that was read and not witnessed. So the executions are compared directly.
//
// For one block the test runs
//   plain  execute_block without reuse: the reference;
//   reuse  workers speculate the transactions on copies of the parent state (each with its own
//          state and VM, so its own code-analysis cache, as in the node; which transactions share a
//          worker is chosen by the case), then execute_block with ReuseTable::Mode::kApply;
// over an in-memory HostBackend, and requires that the reuse run
//   - ends in the same result with the same receipts (the header is sealed with the plain run's
//     gas used, receipts root and bloom, so execute_block checks them itself),
//   - ends in the same state,
//   - asked the recorder for exactly what the plain run asked it for: accounts, absent
//     accounts, slots and code -- the directed cases and the BAL account set of both runs;
//     the random campaign requires that nothing is missing. The hold check asks through the
//     state's peek (DirectState::ProbeJournal), so a capture that then conflicts leaves
//     nothing its probes loaded behind, and one that holds and is applied commits them whole.
// Shadow mode (kShadow) runs over the same captures and must report no mismatch.
//
// Directed cases pin what the speed-loop review found (a CREATE in a frame that reverts reads the
// creator's nonce; the per-VM analysis cache hides code reads) and the rules capture_holds rests on
// (the beneficiary's balance is a delta unless observed, value thresholds, an account created or
// funded earlier in the block). A seeded random campaign, ported from the reviewer's generator, covers
// the rest; the pinned blocks of it failed before those fixes. On the code as it was before them
// (without the nonce and code-read observations, and without the read-set comparison of shadow mode)
// the directed cases for them and the pinned blocks fail, which is what they are for.
//
// The serial pass's meter (ReuseTable::ser, which is on by default) rides every run here: each block's figures are held to
// what the pass did (counts that add up to the table's statistics, laps that tile the transaction loop, reads that reached
// the backend that add up to the witness) over a counting backend, and a pass with the meter off must give the same results,
// the same statistics and no figure at all.
//
// Only the public interface of ExecutionProcessor is used, so what is tested is what the node runs.
//
// Run: zilkworm.tests "[reuse]"  (the directed cases alone: "[directed]", the random blocks: "[campaign]", the meter: "[meter]").
// The campaign is sized to run in a few seconds; a longer one is a bigger `count` in its table.

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <bit>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <initializer_list>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <random>
#include <set>
#include <span>
#include <string>
#include <unordered_set>
#include <thread>
#include <utility>
#include <vector>

#include <evmc/evmc.hpp>
#include <evmone_precompiles/secp256k1.hpp>
#include <intx/intx.hpp>
#include <secp256k1.h>
#include <secp256k1_recovery.h>

#include <zilk_core/core/chain/config.hpp>
#include <zilk_core/core/common/empty_hashes.hpp>
#include <zilk_core/core/common/util.hpp>
#include <zilk_core/core/execution/capture_check.hpp>
#include <zilk_core/core/execution/processor.hpp>
#include <zilk_core/core/execution/respec.hpp>
#include <zilk_core/core/execution/soak_seed.hpp>
#include <zilk_core/core/execution/tx_capture.hpp>
#include <zilk_core/core/protocol/rule_set.hpp>
#include <zilk_core/core/protocol/validation.hpp>
#include <zilk_core/core/state_zz/direct_state.hpp>
#include <zilk_core/core/state_zz/host_backend.hpp>
#include <zilk_core/core/trie/vector_root.hpp>
#include <zilk_core/core/types/address.hpp>
#include <zilk_core/core/types/block.hpp>
#include <zilk_core/core/types/receipt.hpp>
#include <zilk_core/core/types/transaction.hpp>

namespace {

using evmc::address;
using evmc::bytes32;
using intx::uint256;
using silkworm::BackendReads;
using silkworm::Block;
using silkworm::Bytes;
using silkworm::ByteView;
using silkworm::ExecutionProcessor;
using silkworm::Receipt;
using silkworm::RespecOverlay;
using silkworm::RespecRun;
using silkworm::RespecWorker;
using silkworm::ReuseTable;
using silkworm::SerialStats;
using silkworm::VersionMap;
using silkworm::Transaction;
using silkworm::TxCapture;
using silkworm::ValidationResult;
using zilkworm::DirectState;
using Mode = ReuseTable::Mode;
using namespace evmc::literals;

// Mainnet configuration: Osaka (after BPO2) from kOsaka; Cancun, before Prague (no EIP-7702), at kCancun.
constexpr uint64_t kOsaka = 1'770'000'000;
constexpr uint64_t kCancun = 1'720'000'000;
constexpr uint64_t kBlockNumber = 25'000'000;
constexpr uint64_t kBaseFee = 1'000'000'000;

constexpr address addr_of(uint8_t n) noexcept {
    address a{};
    a.bytes[0] = 0x10;
    a.bytes[18] = 0x77;
    a.bytes[19] = n;
    return a;
}

bytes32 word(uint64_t v) {
    bytes32 w{};
    for (size_t i = 0; i < 8; ++i) w.bytes[31 - i] = static_cast<uint8_t>(v >> (8 * i));
    return w;
}

//! The last bytes only: the test addresses differ there, and a message stays readable.
std::string hex(const address& a) { return "..." + silkworm::to_hex(ByteView{a.bytes + 16, 4}); }
std::string hex(const bytes32& b) { return "..." + silkworm::to_hex(ByteView{b.bytes + 28, 4}); }

uint256 rich() { return uint256{1'000'000'000'000'000'000ull} * 1000; }

bytes32 code_hash_of(const Bytes& code) {
    if (code.empty()) return silkworm::kEmptyHash;
    return std::bit_cast<bytes32>(silkworm::keccak256(code));
}

// ---- a tiny assembler ------------------------------------------------------------------------

enum Op : uint8_t {
    STOP = 0x00, ADD = 0x01, SUB = 0x03, DIV = 0x04, LT = 0x10, GT = 0x11, EQ = 0x14, ISZERO = 0x15,
    ADDRESS = 0x30, BALANCE = 0x31, CALLVALUE = 0x34, CALLDATALOAD = 0x35, CALLDATASIZE = 0x36,
    EXTCODESIZE = 0x3b, RETURNDATASIZE = 0x3d, RETURNDATACOPY = 0x3e, EXTCODEHASH = 0x3f,
    COINBASE = 0x41, TIMESTAMP = 0x42, NUMBER = 0x43, SELFBALANCE = 0x47,
    POP = 0x50, MLOAD = 0x51, MSTORE = 0x52, MSTORE8 = 0x53, SLOAD = 0x54, SSTORE = 0x55,
    JUMP = 0x56, JUMPI = 0x57, GAS = 0x5a, JUMPDEST = 0x5b, TLOAD = 0x5c, TSTORE = 0x5d,
    PUSH20 = 0x73, PUSH32 = 0x7f, DUP1 = 0x80, SWAP1 = 0x90, LOG1 = 0xa1,
    CREATE = 0xf0, CALL = 0xf1, CALLCODE = 0xf2, RETURN = 0xf3, DELEGATECALL = 0xf4, CREATE2 = 0xf5,
    STATICCALL = 0xfa, REVERT = 0xfd, SELFDESTRUCT = 0xff,
};

class Asm {
  public:
    using Label = size_t;

    Asm& op(uint8_t o) {
        code_.push_back(o);
        return *this;
    }
    //! The shortest PUSH1..PUSH8 that holds `v`.
    Asm& push(uint64_t v) {
        uint8_t n = 1;
        for (uint64_t t = v >> 8; t != 0; t >>= 8) ++n;
        code_.push_back(static_cast<uint8_t>(0x5f + n));
        for (uint8_t i = n; i > 0; --i) code_.push_back(static_cast<uint8_t>(v >> (8 * (i - 1))));
        return *this;
    }
    Asm& push_addr(const address& a) {
        code_.push_back(PUSH20);
        code_.insert(code_.end(), a.bytes, a.bytes + sizeof a.bytes);
        return *this;
    }
    //! memory[at..) = `data`, a PUSH32 and an MSTORE per word (left-aligned in it).
    Asm& mstore_bytes(const Bytes& data, uint64_t at) {
        for (size_t i = 0; i < data.size(); i += 32) {
            std::array<uint8_t, 32> w{};
            std::memcpy(w.data(), data.data() + i, std::min<size_t>(32, data.size() - i));
            code_.push_back(PUSH32);
            code_.insert(code_.end(), w.begin(), w.end());
            push(at + i);
            op(MSTORE);
        }
        return *this;
    }
    //! CALL(GAS, to, value, no input, no output): the success flag stays on the stack.
    Asm& call_to(const address& to, uint64_t value) {
        push(0).push(0).push(0).push(0).push(value).push_addr(to);
        return op(GAS).op(CALL);
    }

    Label label() {
        targets_.push_back(0);
        return targets_.size() - 1;
    }
    //! Marks the position of `l` with a JUMPDEST.
    Asm& place(Label l) {
        targets_[l] = code_.size();
        return op(JUMPDEST);
    }
    Asm& jump(Label l) { return jump_op(l, JUMP); }
    Asm& jumpi(Label l) { return jump_op(l, JUMPI); }

    Bytes build() const {
        Bytes out = code_;
        for (const auto& [at, l] : fixups_) {
            out[at] = static_cast<uint8_t>(targets_[l] >> 8);
            out[at + 1] = static_cast<uint8_t>(targets_[l]);
        }
        return out;
    }

  private:
    Asm& jump_op(Label l, Op o) {
        code_.push_back(0x61);  // PUSH2
        fixups_.emplace_back(code_.size(), l);
        code_.push_back(0);
        code_.push_back(0);
        return op(o);
    }
    Bytes code_;
    std::vector<size_t> targets_;
    std::vector<std::pair<size_t, Label>> fixups_;
};

Bytes bytes_of(std::initializer_list<uint8_t> l) { return Bytes{l.begin(), l.size()}; }

// ---- the state under test --------------------------------------------------------------------

struct Acct {
    uint64_t nonce{0};
    uint256 balance{0};
    Bytes code;
    std::map<bytes32, bytes32> storage;
};
using World = std::map<address, Acct>;

Acct eoa(uint256 balance, uint64_t nonce = 0) { return Acct{.nonce = nonce, .balance = balance}; }
Acct contract(Bytes code, uint256 balance = 0, uint64_t nonce = 1) {
    return Acct{.nonce = nonce, .balance = balance, .code = std::move(code)};
}
//! An EIP-7702 delegated account.
Acct delegated_to(const address& target, uint256 balance = 0) {
    Bytes designator(23, uint8_t{0});  // 0xef0100 || address
    designator[0] = 0xef;
    designator[1] = 0x01;
    std::memcpy(designator.data() + 3, target.bytes, sizeof target.bytes);
    return contract(std::move(designator), balance);
}

//! The parent state, as the node's HostDb serves it: what the witness blob would have held.
class MemBackend final : public zilkworm::HostBackend {
  public:
    explicit MemBackend(const World& world) : world_{world} {
        for (const auto& [a, acct] : world_) {
            if (!acct.code.empty()) codes_.emplace(code_hash_of(acct.code), &acct.code);
        }
    }
    bool get_account(const address& a, zilkworm::Account& out) const noexcept override {
        const auto it = world_.find(a);
        if (it == world_.end()) return false;
        out = {};
        std::memcpy(out.addr, a.bytes, sizeof a.bytes);
        out.nonce = it->second.nonce;
        std::memcpy(out.balance, &it->second.balance, sizeof out.balance);  // native-endian, as in AccountRow::to_pod
        const bytes32 ch = code_hash_of(it->second.code);
        std::memcpy(out.code_hash, ch.bytes, sizeof ch.bytes);
        std::memcpy(out.storage_root, silkworm::kEmptyRoot.bytes, sizeof out.storage_root);  // no root is computed here
        return true;
    }
    bool get_storage(const address& a, const bytes32& key, bytes32& out) const noexcept override {
        const auto it = world_.find(a);
        if (it == world_.end()) return false;
        const auto s = it->second.storage.find(key);
        if (s == it->second.storage.end()) return false;
        out = s->second;
        return true;
    }
    ByteView get_code(const bytes32& hash,
                      std::shared_ptr<const Bytes>* /*held*/ = nullptr) const noexcept override {
        const auto it = codes_.find(hash);
        return it == codes_.end() ? ByteView{} : ByteView{it->second->data(), it->second->size()};
    }
    std::optional<ByteView> get_node(const bytes32&) const noexcept override { return std::nullopt; }

  private:
    const World& world_;
    std::map<bytes32, const Bytes*> codes_;
};

//! A backend that counts what it is asked, pretends each read took 1 us, and that the database answered every other one
//! (the flat cache the rest): the serial pass's meter reads these counters as it reads DbHostBackend::ReadStats in the node.
class CountingBackend final : public zilkworm::HostBackend {
  public:
    static constexpr uint64_t kReadNs = 1000;

    explicit CountingBackend(const zilkworm::HostBackend& inner) : inner_{inner} {}

    bool get_account(const address& a, zilkworm::Account& out) const noexcept override {
        count(BackendReads::kAccount);
        return inner_.get_account(a, out);
    }
    bool get_storage(const address& a, const bytes32& key, bytes32& out) const noexcept override {
        count(BackendReads::kSlot);
        return inner_.get_storage(a, key, out);
    }
    ByteView get_code(const bytes32& hash,
                      std::shared_ptr<const Bytes>* /*held*/ = nullptr) const noexcept override {
        count(BackendReads::kCode);
        return inner_.get_code(hash);
    }
    std::optional<ByteView> get_node(const bytes32& hash) const noexcept override { return inner_.get_node(hash); }

    const BackendReads& reads() const noexcept { return reads_; }
    //! SerialStats::probe.
    static BackendReads probe(const void* self) noexcept { return static_cast<const CountingBackend*>(self)->reads_; }

  private:
    void count(unsigned kind) const noexcept {
        if (++reads_.calls[kind] % 2 == 1) ++reads_.db[kind];
        reads_.wait_ns += kReadNs;
    }
    const zilkworm::HostBackend& inner_;
    mutable BackendReads reads_;
};

//! A parent state that has lost the code of some of its contracts: it still gives the account, with its code hash, and not the
//! bytes under it. (What a version map taken for the parent can be, when it is not: an account it shows with a code hash that
//! nothing the block or the database holds has the bytes of. The respec overlay must not let a worker run "no code" under that hash.)
class HidingBackend final : public zilkworm::HostBackend {
  public:
    HidingBackend(const zilkworm::HostBackend& inner, std::set<bytes32> hidden) : inner_{inner}, hidden_{std::move(hidden)} {}

    bool get_account(const address& a, zilkworm::Account& out) const noexcept override { return inner_.get_account(a, out); }
    bool get_storage(const address& a, const bytes32& key, bytes32& out) const noexcept override {
        return inner_.get_storage(a, key, out);
    }
    ByteView get_code(const bytes32& hash,
                      std::shared_ptr<const Bytes>* /*held*/ = nullptr) const noexcept override {
        return hidden_.contains(hash) ? ByteView{} : inner_.get_code(hash);
    }
    std::optional<ByteView> get_node(const bytes32& hash) const noexcept override { return inner_.get_node(hash); }

  private:
    const zilkworm::HostBackend& inner_;
    std::set<bytes32> hidden_;
};

//! What an execution asked its backend for: the witness it leaves.
struct AddrSlotHash {
    size_t operator()(const std::pair<address, bytes32>& k) const noexcept {
        const size_t h1 = std::hash<address>{}(k.first);
        const size_t h2 = std::hash<bytes32>{}(k.second);
        return h1 ^ (h2 + 0x9e3779b97f4a7c15ull + (h1 << 6) + (h1 >> 2));
    }
};

struct ReadSet final : zilkworm::WitnessSink {
    std::set<address> accounts;  // present
    std::set<address> absent;    // asked for, not there
    std::unordered_set<std::pair<address, bytes32>, AddrSlotHash> slots;  // O(1) note_storage (first-write-wins)
    std::set<bytes32> codes;  // by code hash

    void note_account(const address& a, const zilkworm::Account&) noexcept override { accounts.insert(a); }
    void note_absent_account(const address& a) noexcept override { absent.insert(a); }
    void note_storage(const address& a, const bytes32& key, const bytes32&) noexcept override { slots.emplace(a, key); }
    void note_code(const bytes32& hash, ByteView) noexcept override { codes.insert(hash); }
    void note_node(const bytes32&, ByteView) noexcept override {}
};

//! The addresses every diff the processor applies names (what BalRecorder's
//! touched_ holds, bal_recorder.cpp). With the witness's read set this is the
//! account set a block access list is built from.
struct TouchedObserver final : silkworm::AccessObserver {
    std::set<address> touched;
    void on_state_diff(uint32_t, const evmone::state::StateDiff& diff) noexcept override {
        for (const auto& m : diff.modified_accounts) touched.insert(m.addr);
        for (const auto& a : diff.deleted_accounts) touched.insert(a);
    }
    void on_finalized(uint32_t) noexcept override {}
};

//! The account set BlockRecorder::build starts a BAL from (bal_recorder.cpp:
//! every account the witness was asked for, present or absent, and touched_).
//! The blocks of these tests have no withdrawals, so on_finalized adds none.
std::set<address> bal_account_set(const ReadSet& witness, const std::set<address>& touched) {
    std::set<address> out = witness.accounts;
    out.insert(witness.absent.begin(), witness.absent.end());
    out.insert(touched.begin(), touched.end());
    return out;
}

//! One execution environment: a DirectState over the backend, recording into its own ReadSet.
class Env {
  public:
    explicit Env(const zilkworm::HostBackend& backend)
        : blob_{DirectState::build_blob_from_accounts({}, {}, {})},
          state_{std::span<uint8_t>{blob_.data(), blob_.size()}} {
        REQUIRE(state_.sanitize());
        state_.attach_host(backend, reads_);
    }
    Env(const Env&) = delete;
    Env& operator=(const Env&) = delete;

    DirectState& state() noexcept { return state_; }
    const ReadSet& reads() const noexcept { return reads_; }

  private:
    ReadSet reads_;
    std::vector<uint8_t> blob_;
    DirectState state_;
};

// ---- a block, and the workers that speculate it ----------------------------------------------

struct Scenario {
    std::string name;
    World parent;
    address coinbase{addr_of(2)};
    uint64_t timestamp{kOsaka};
    std::vector<Transaction> txs;
    std::vector<size_t> worker;  // the speculative worker (own state, own VM) that runs each transaction

    struct Call {
        address from;
        std::optional<address> to;  // empty: a contract creation
        uint64_t value{0};
        Bytes data;
        uint64_t gas_limit{1'000'000};
        uint64_t priority_fee{1'000'000'000};  // wei per gas
        size_t worker{0};
    };

    //! Appends a transaction; its nonce follows the sender's earlier ones in the block.
    //! `authorizations`: an EIP-7702 transaction (type 4), which needs a `to`.
    Scenario& add(const Call& c, std::vector<silkworm::Authorization> authorizations = {}) {
        const auto it = parent.find(c.from);
        auto [slot, fresh] = next_nonce_.try_emplace(c.from, it == parent.end() ? 0 : it->second.nonce);
        Transaction t{};
        t.type = authorizations.empty() ? silkworm::TransactionType::kDynamicFee
                                        : silkworm::TransactionType::kSetCode;
        t.chain_id = uint256{1};
        t.nonce = slot->second++;
        t.max_priority_fee_per_gas = uint256{c.priority_fee};
        t.max_fee_per_gas = uint256{kBaseFee + c.priority_fee};
        t.gas_limit = c.gas_limit;
        t.to = c.to;
        t.value = uint256{c.value};
        t.set_data(c.data);
        t.authorizations = std::move(authorizations);
        t.set_sender(c.from);
        txs.push_back(std::move(t));
        worker.push_back(c.worker);
        return *this;
    }

  private:
    std::map<address, uint64_t> next_nonce_;
};

//! What the header of a block says about its outcome, from the plain run's receipts.
struct Seal {
    uint64_t gas_used{0};
    bytes32 receipts_root{};
    silkworm::Bloom bloom{};
};

Seal seal_of(const std::vector<Receipt>& receipts) {
    Seal s;
    s.gas_used = receipts.empty() ? 0 : receipts.back().cumulative_gas_used;
    constexpr auto kEncoder = [](Bytes& to, const Receipt& r) { silkworm::rlp::encode(to, r); };
    s.receipts_root = silkworm::trie::root_hash(receipts, kEncoder);
    for (const auto& r : receipts) silkworm::join(s.bloom, r.bloom);
    return s;
}

Block make_block(const Scenario& sc, const Seal& seal) {
    Block block{};
    auto& h = block.header;
    h.number = kBlockNumber;
    h.timestamp = sc.timestamp;
    h.gas_limit = 60'000'000;
    h.gas_used = seal.gas_used;
    h.receipts_root = seal.receipts_root;
    h.logs_bloom = seal.bloom;
    h.beneficiary = sc.coinbase;
    h.base_fee_per_gas = uint256{kBaseFee};
    h.blob_gas_used = 0;
    h.excess_blob_gas = 0;
    h.parent_beacon_block_root = word(0xbeac0);
    block.transactions = sc.txs;
    return block;
}

struct Run {
    ValidationResult err{ValidationResult::kOk};
    std::vector<Receipt> receipts;
    std::unique_ptr<CountingBackend> backend;  // before env: the state refers to it
    std::unique_ptr<Env> env;
    BackendReads reads;  //!< what the state asked the backend for, all of execute_block
};

Run run_block(const zilkworm::HostBackend& backend, const Block& block, silkworm::protocol::RuleSet& rules, ReuseTable* reuse,
              silkworm::AccessObserver* observer = nullptr) {
    Run run;
    run.backend = std::make_unique<CountingBackend>(backend);
    run.env = std::make_unique<Env>(*run.backend);
    if (reuse != nullptr) {
        reuse->ser.probe = &CountingBackend::probe;
        reuse->ser.probe_ctx = run.backend.get();
        run.env->state().set_rebase_acct(reuse->rebase_acct);  // the block's arm, as the node sets it
    }
    ExecutionProcessor proc{block, rules, run.env->state(), silkworm::kMainnetConfig};
    if (reuse != nullptr) proc.set_reuse(reuse);
    if (observer != nullptr) proc.set_access_observer(observer);
    run.err = proc.execute_block(run.receipts);
    run.reads = run.backend->reads();
    return run;
}

using Captures = std::vector<std::optional<TxCapture>>;

//! What the workers record: each runs its transactions in block order on its own state and VM,
//! none of them sees what the others do, and none runs the block-start system calls.
Captures speculate(const MemBackend& backend, const Scenario& sc, const Block& block, silkworm::protocol::RuleSet& rules) {
    struct Worker {
        std::unique_ptr<Env> env;
        std::unique_ptr<ExecutionProcessor> proc;
    };
    std::vector<Worker> workers(sc.worker.empty() ? 0 : *std::max_element(sc.worker.begin(), sc.worker.end()) + 1);
    Captures out(sc.txs.size());
    for (size_t i = 0; i < sc.txs.size(); ++i) {
        Worker& w = workers[sc.worker[i]];
        if (!w.env) {
            w.env = std::make_unique<Env>(backend);
            w.proc = std::make_unique<ExecutionProcessor>(block, rules, w.env->state(), silkworm::kMainnetConfig);
        }
        // execute_transaction requires a valid transaction (evmone asserts it in debug builds). A
        // sender that an earlier transaction of another worker funds is not valid here, yet: it is
        // left to the serial pass.
        if (silkworm::protocol::validate_transaction(sc.txs[i], w.env->state(), block.header.gas_limit) !=
            ValidationResult::kOk) {
            continue;
        }
        TxCapture cap;
        Receipt scratch;
        w.proc->set_capture(&cap);
        w.proc->execute_transaction(sc.txs[i], scratch);
        out[i] = std::move(cap);
    }
    return out;
}

std::unique_ptr<ReuseTable> table_of(const Captures& caps, Mode mode, bool meter = true,
                                     bool publish = true) {
    auto table = std::make_unique<ReuseTable>(caps.size(), mode);
    table->serial_meter = meter;
    for (size_t i = 0; i < caps.size(); ++i) {
        if (!caps[i]) continue;
        table->slot(i) = *caps[i];
        if (publish) table->publish(i);
    }
    return table;
}

// ---- the comparison --------------------------------------------------------------------------

class Problems {
  public:
    void add(const std::string& what) {
        if (++count_ <= kMax) text_ += "\n  - " + what;
    }
    std::string str() const { return count_ > kMax ? text_ + "\n  ... and " + std::to_string(count_ - kMax) + " more" : text_; }
    bool empty() const noexcept { return count_ == 0; }

  private:
    static constexpr size_t kMax = 8;
    size_t count_{0};
    std::string text_;
};

void compare_receipts(const std::vector<Receipt>& want, const std::vector<Receipt>& got, Problems& out) {
    if (want.size() != got.size()) {
        out.add("receipt count " + std::to_string(got.size()) + ", plain " + std::to_string(want.size()));
        return;
    }
    for (size_t i = 0; i < want.size(); ++i) {
        const Receipt& a = want[i];
        const Receipt& b = got[i];
        const std::string at = "receipt " + std::to_string(i) + ": ";
        if (a.type != b.type) out.add(at + "type");
        if (a.success != b.success) out.add(at + "status " + std::to_string(b.success) + ", plain " + std::to_string(a.success));
        if (a.cumulative_gas_used != b.cumulative_gas_used) {
            out.add(at + "cumulative gas " + std::to_string(b.cumulative_gas_used) + ", plain " + std::to_string(a.cumulative_gas_used));
        }
        if (a.bloom != b.bloom) out.add(at + "bloom");
        if (a.logs.size() != b.logs.size()) {
            out.add(at + std::to_string(b.logs.size()) + " logs, plain " + std::to_string(a.logs.size()));
            continue;
        }
        for (size_t k = 0; k < a.logs.size(); ++k) {
            if (a.logs[k].address != b.logs[k].address || a.logs[k].topics != b.logs[k].topics || a.logs[k].data != b.logs[k].data) {
                out.add(at + "log " + std::to_string(k));
            }
        }
    }
}

//! The keys `a` was asked for and `b` was not.
std::vector<std::string> reads_only_in(const ReadSet& a, const ReadSet& b) {
    std::vector<std::string> out;
    for (const auto& x : a.accounts) {
        if (!b.accounts.contains(x)) out.push_back("account " + hex(x));
    }
    for (const auto& x : a.absent) {
        if (!b.absent.contains(x)) out.push_back("the absence of account " + hex(x));
    }
    for (const auto& x : a.slots) {
        if (!b.slots.contains(x)) out.push_back("slot " + hex(x.first) + ":" + hex(x.second));
    }
    for (const auto& x : a.codes) {
        if (!b.codes.contains(x)) out.push_back("code " + hex(x));
    }
    return out;
}

void compare_states(DirectState& want, DirectState& got, const std::set<address>& addrs, const std::set<bytes32>& keys,
                    Problems& out) {
    for (const auto& a : addrs) {
        const auto* pw = want.read_account(a);
        const auto* pg = got.read_account(a);
        if ((pw == nullptr) != (pg == nullptr)) {
            out.add("account " + hex(a) + (pg != nullptr ? " exists, plain: not" : " is gone, plain: exists"));
            continue;
        }
        if (pw == nullptr) continue;
        uint256 bw, bg;
        std::memcpy(&bw, pw->balance, sizeof pw->balance);
        std::memcpy(&bg, pg->balance, sizeof pg->balance);
        if (bw != bg) out.add("balance of " + hex(a) + " " + intx::to_string(bg) + ", plain " + intx::to_string(bw));
        if (pw->nonce != pg->nonce) {
            out.add("nonce of " + hex(a) + " " + std::to_string(pg->nonce) + ", plain " + std::to_string(pw->nonce));
        }
        if (std::memcmp(pw->code_hash, pg->code_hash, sizeof pw->code_hash) != 0) out.add("code of " + hex(a));
        for (const auto& k : keys) {
            const bytes32 vw = want.read_storage(a, k);
            const bytes32 vg = got.read_storage(a, k);
            if (vw != vg) out.add("slot " + hex(a) + ":" + hex(k) + " " + hex(vg) + ", plain " + hex(vw));
        }
    }
}

//! What the re-speculation of a pass did (RespecRun), when it had one.
struct RespecFigures {
    uint32_t predicted{0}, queued{0}, run{0}, invalid{0}, unmodelled{0}, uncertain{0}, stale{0}, late{0};
    uint32_t gas_out{0}, gas_in{0};
    //! The sweep kept going (--respec-late-sweep, Pass::late): the first captures it predicted and queued after
    //! the plan -- the plan's own sweep is what these are the difference from.
    uint32_t late_txs{0}, late_queued{0};
    //! The third round, when the pass ran one: predictions that said the second capture will fail (r3_predicted) or
    //! hold (r3_clean), candidates run again (r3_queued), third captures made (r3_run), and the candidates not run for
    //! another reason (r3_skipped: not admitted, refused, the serial pass past them, nobody ran them).
    uint32_t r3_predicted{0}, r3_clean{0}, r3_queued{0}, r3_run{0}, r3_skipped{0};
};

struct Verdict {
    bool skipped{false};   // the plain run rejected one of the block's own transactions: not a block to compare
    std::string problems;  // empty: the reuse run is indistinguishable from the plain one
    std::string extra_reads;  // what the reuse run read and the plain run did not: no problem in itself
    bool round_three{false};  // the pass ran a third round (--respec-rounds 3)
    ReuseTable::Stats stats;
    SerialStats ser;   // the meter's figures of the pass
    Captures caps;     // the captures the pass was given, if Pass::keep_captures
    RespecFigures respec;
    std::vector<uint8_t> predicted;  // by transaction, if Pass::respec: the prediction marked it
    std::set<address> plain_bal;     //!< the reference run's BAL account set
    std::set<address> bal;           //!< this pass's
    ReadSet witness;                 //!< the reuse run's read set: the witness's bytes are built from it
};

//! Where the second captures come from: none; made by threads that are done before the serial pass starts (every queued
//! transaction has one, if its state admits it); made by threads that run beside the serial pass, which takes what is there.
enum class Round2 { kNone, kBefore, kDuring };

//! One serial pass over the captures: its mode, and what is done to the captures first.
struct Pass {
    Mode mode{Mode::kApply};
    bool per_field{false};      // --reuse-per-field
    std::function<void(Captures&)> tamper;  // the self-tests break a capture here
    bool meter{true};           // ReuseTable::serial_meter
    bool meas{true};            // ReuseTable::meas (--log-detail): the meter figures' own gate
    bool keep_captures{false};  // the verdict holds the captures (after `tamper`), to compute what a case expects
    bool rebase_acct{false};    // --rebase-acct: the state's probe stores are the flat ones
    Round2 respec{Round2::kNone};  // the re-speculation: the version map predicts, threads make second captures
    unsigned respec_threads{3};
    bool hide_code{false};         // the second round's parent state has lost the code of every contract of the scenario's parent
    bool round3{false};            // --respec-rounds 3: the second round's failures are run again on the twice-updated overlay
    bool hide_code3{false};        // ...and the third round's parent state alone has lost them: its overlay must fail
                                   // the run cleanly, never as an account that has no code (the review's F6)
    uint32_t claim_grace_us{0};    // --respec-claim-grace-us: the pass gives a queued job's threads this long to claim it
    bool late{false};              // --respec-late-sweep: the plan's sweep kept going (sweep_late), beside the
                                   // serial pass: first captures that publish while the pass runs are still
                                   // predicted and queued
    bool late_hold{false};         // ...over random blocks: a scattered subset of the first captures is withheld
                                   // from the table's build and published by a thread during the pass, so the
                                   // sweep kept going really has revisits -- it stands on each until it comes
    bool job_gas_used{false};
};

//! The result of a block whose every transaction ran (what is left to fail is the sealing of an
//! unsealed header).
bool ran_every_transaction(ValidationResult e) {
    return e == ValidationResult::kOk || e == ValidationResult::kWrongBlockGas || e == ValidationResult::kWrongReceiptsRoot ||
           e == ValidationResult::kWrongLogsBloom;
}

// ---- the meter -------------------------------------------------------------------------------

//! Holds a pass's meter figures to what the pass did. With the meter off there must be none; on, each figure is tied to
//! something else that is known: the table's own statistics (a lap per transaction, a check per capture, ...), the
//! captures (the keys the checks asked for), the witness (every read that reached the backend is a first touch, and the
//! witness holds each once) and the counting backend (the reads each lap saw add up to all of them, and cost what the
//! backend says). The laps must tile the loop: their times cannot add up to more than the loop took.
void check_meter(const Pass& pass, const Block& block, const Captures& caps, const ReuseTable& table, const Run& run,
                 const ReadSet& witness, Problems& out) {
    const SerialStats& s = table.ser;
    const ReuseTable::Stats& st = table.stats;
    auto expect = [&](const std::string& what, uint64_t got, uint64_t want) {
        if (got != want) out.add("meter: " + what + " is " + std::to_string(got) + ", expected " + std::to_string(want));
    };
    auto at_most = [&](const std::string& what, uint64_t got, uint64_t limit) {
        if (got > limit) out.add("meter: " + what + " is " + std::to_string(got) + ", more than " + std::to_string(limit));
    };
    if (!pass.meter) {
        for (unsigned i = 0; i < SerialStats::kIds; ++i) {
            const auto& p = s.phase[i];
            if (p.ns != 0 || p.wait_ns != 0 || p.n != 0 || p.first_total() != 0 || p.db_total() != 0) {
                out.add("meter is off, yet phase " + std::to_string(i) + " has figures");
            }
        }
        for (const uint32_t k : s.keys) expect("keys with the meter off", k, 0);
        return;
    }
    if (run.err != ValidationResult::kOk) return;  // reported already, and the loop may not have run to its end
    const uint64_t txs = block.transactions.size();
    const bool applying = pass.mode == Mode::kApply;

    // Counts against the table's statistics.
    // With a second round, a second capture that held was applied instead of its transaction's first one, which was not checked
    // (the check of a second capture has laps of its own); one that failed was followed by the check of the first. With a third
    // round, a third capture that held meant the first was never checked either: it is tried exactly where the second failed.
    const bool r2 = table.round_two();
    const bool r3 = table.round_three();
    expect("validate laps", s[SerialStats::kValidate].n, txs);
    expect("wait laps", s[SerialStats::kWait].n, txs);
    expect("account loops", s[SerialStats::kAcc].n, st.ready - st.r2_held - st.r3_held);
    expect("code loops (every first capture that held)", s[SerialStats::kCode].n, st.valid - st.r2_held - st.r3_held);
    expect("second-capture waits", s[SerialStats::kRespecWait].n, r2 ? st.ready : 0);
    expect("third-capture waits", s[SerialStats::kRespec3Wait].n, r3 ? st.r2_failed : 0);
    if (r2) {
        at_most("second-capture checks' loops", s[SerialStats::kRespec].n, 3 * uint64_t{st.r2_tried});
        if (s[SerialStats::kRespec].n < st.r2_tried) out.add("meter: fewer loops of second captures than checks of them");
        expect("second captures checked, held and failed", st.r2_tried, uint64_t{st.r2_held} + st.r2_failed);
    } else {
        expect("second-capture checks without a second round", s[SerialStats::kRespec].n, 0);
    }
    if (r3) {
        at_most("third-capture checks' loops", s[SerialStats::kRespec3].n, 3 * uint64_t{st.r3_tried});
        if (s[SerialStats::kRespec3].n < st.r3_tried) out.add("meter: fewer loops of third captures than checks of them");
        expect("third captures checked, held and failed", st.r3_tried, uint64_t{st.r3_held} + st.r3_failed);
        if (st.r3_tried > st.r2_failed) out.add("meter: more third captures checked than second captures failed");
    } else {
        expect("third-capture checks without a third round", s[SerialStats::kRespec3].n, 0);
        expect("third-capture waits without a third round", s[SerialStats::kRespec3Wait].n, 0);
        if (st.r3_tried != 0 || st.r3_held != 0 || st.r3_applied != 0 || st.r3_failed != 0 || st.r3_stolen != 0 ||
            st.r3_late != 0 || st.r3_missed != 0) {
            out.add("meter: third-round figures without a third round");
        }
    }
    expect("rebases", s[SerialStats::kRebase].n, st.valid);
    expect("drops", s[SerialStats::kDrop].n, st.valid);
    expect("receipt moves", s[SerialStats::kReceipt].n, applying ? st.applied : 0);
    expect("applies", s[SerialStats::kApply].n, applying ? st.applied : 0);
    expect("shadow runs", s[SerialStats::kShadow].n, applying ? 0 : st.valid);
    expect("re-executions", s[SerialStats::kReexec].n, st.conflict);
    expect("executions without a capture", s[SerialStats::kNocap].n, txs - st.ready);
    expect("loop frames", s[SerialStats::kLoop].n, 1);
    expect("block frames", s[SerialStats::kBlock].n, 1);
    at_most("code loops", s[SerialStats::kCode].n, s[SerialStats::kSlot].n);  // a check that held went through the slot loop...
    at_most("slot loops", s[SerialStats::kSlot].n, s[SerialStats::kAcc].n);   // ...and one that reached it, through the account loop
    if (applying) expect("applied", st.applied, st.valid);

    // Keys against the captures: a check asks for at most all of a capture's, and for all of them if none of the checks failed.
    uint64_t accounts = 0, slots = 0, codes = 0;
    for (const auto& c : caps) {
        if (!c) continue;
        accounts += c->accounts.size();
        slots += c->slots.size();
        codes += c->codes.size();
    }
    for (size_t i = 0; r2 && i < table.size(); ++i) {  // the checks of second captures count their keys too
        if (table.state2(i) != ReuseTable::kR2Published) continue;
        accounts += table.slot2(i).accounts.size();
        slots += table.slot2(i).slots.size();
        codes += table.slot2(i).codes.size();
    }
    for (size_t i = 0; r3 && i < table.size(); ++i) {  // ...and the checks of third captures theirs
        if (table.state3(i) != ReuseTable::kR3Published) continue;
        accounts += table.slot3(i).accounts.size();
        slots += table.slot3(i).slots.size();
        codes += table.slot3(i).codes.size();
    }
    at_most("account keys", s.keys[BackendReads::kAccount], accounts);
    at_most("slot keys", s.keys[BackendReads::kSlot], slots);
    at_most("code keys", s.keys[BackendReads::kCode], codes);
    if (st.conflict == 0 && !r2) {
        expect("account keys, no check failed", s.keys[BackendReads::kAccount], accounts);
        expect("slot keys, no check failed", s.keys[BackendReads::kSlot], slots);
        expect("code keys, no check failed", s.keys[BackendReads::kCode], codes);
    }

    // Time: the laps follow one another inside the loop, which is inside the block.
    at_most("the laps' time", s.laps_ns(), s[SerialStats::kLoop].ns);
    at_most("the loop's time", s[SerialStats::kLoop].ns, s[SerialStats::kBlock].ns);

    // Reads that reached the backend: the laps add up to the loop, and every read of the run is inside the block.
    uint64_t lap_wait_ns = 0;
    uint64_t lap_first[BackendReads::kKinds]{}, lap_db[BackendReads::kKinds]{};
    for (unsigned i = 0; i < SerialStats::kLaps; ++i) {
        lap_wait_ns += s.phase[i].wait_ns;
        for (unsigned k = 0; k < BackendReads::kKinds; ++k) {
            lap_first[k] += s.phase[i].first[k];
            lap_db[k] += s.phase[i].db[k];
        }
    }
    expect("the laps' backend time", lap_wait_ns, s[SerialStats::kLoop].wait_ns);
    for (unsigned k = 0; k < BackendReads::kKinds; ++k) {
        const std::string kind = k == BackendReads::kAccount ? "account" : k == BackendReads::kSlot ? "slot" : "code";
        expect("the laps' first " + kind + " reads", lap_first[k], s[SerialStats::kLoop].first[k]);
        expect("the laps' database " + kind + " reads", lap_db[k], s[SerialStats::kLoop].db[k]);
        expect("first " + kind + " reads of the block", s[SerialStats::kBlock].first[k], run.reads.calls[k]);
        expect("database " + kind + " reads of the block", s[SerialStats::kBlock].db[k], run.reads.db[k]);
    }
    // Reads that reached the backend against what the witness holds. A
    // recording path answers and records its first touches one for one; the
    // hold check's probes are answered but recorded by nobody when the check
    // fails (the real execution that follows records its own reads), and in
    // shadow mode the check's probes are recorded by the execution that
    // follows. So the witness holds no more than the backend was asked for,
    // and exactly as much when apply mode checked nothing that failed.
    const uint64_t acc_notes = witness.accounts.size() + witness.absent.size();
    const uint64_t slot_notes = witness.slots.size();
    const uint64_t code_notes = witness.codes.size();
    const bool every_probe_recorded =
        applying && st.conflict == 0 && st.r2_failed == 0 && st.r3_failed == 0;
    if (every_probe_recorded) {
        expect("first account reads against the witness", s[SerialStats::kBlock].first[BackendReads::kAccount], acc_notes);
        expect("first slot reads against the witness", s[SerialStats::kBlock].first[BackendReads::kSlot], slot_notes);
        expect("first code reads against the witness", s[SerialStats::kBlock].first[BackendReads::kCode], code_notes);
    } else {
        at_most("account notes against first account reads", acc_notes, s[SerialStats::kBlock].first[BackendReads::kAccount]);
        at_most("slot notes against first slot reads", slot_notes, s[SerialStats::kBlock].first[BackendReads::kSlot]);
        at_most("code notes against first code reads", code_notes, s[SerialStats::kBlock].first[BackendReads::kCode]);
    }
    expect("backend time of the block", s[SerialStats::kBlock].wait_ns, run.reads.wait_ns);
    for (unsigned i = 0; i < SerialStats::kIds; ++i) {
        const auto& p = s.phase[i];
        const std::string name = "phase " + std::to_string(i);
        expect(name + ": backend time (1 us a read)", p.wait_ns, CountingBackend::kReadNs * p.first_total());
        for (unsigned k = 0; k < BackendReads::kKinds; ++k) at_most(name + ": database reads", p.db[k], p.first[k]);
    }
    // A loop reads only its own kind of key.
    expect("slot reads of the account loop", s[SerialStats::kAcc].first[BackendReads::kSlot], 0);
    expect("code reads of the account loop", s[SerialStats::kAcc].first[BackendReads::kCode], 0);
    expect("code reads of the slot loop", s[SerialStats::kSlot].first[BackendReads::kCode], 0);
    expect("slot reads of the code loop", s[SerialStats::kCode].first[BackendReads::kSlot], 0);
    for (unsigned k = 0; k < BackendReads::kKinds; ++k) {
        // A key is read from the backend once; asking the state for it again costs nothing, so a loop cannot have more
        // first touches than keys.
        const unsigned loop = k == BackendReads::kAccount ? SerialStats::kAcc : k == BackendReads::kSlot ? SerialStats::kSlot : SerialStats::kCode;
        at_most("first touches of loop " + std::to_string(loop), s.phase[loop].first[k], s.keys[k]);
    }
}

std::vector<Verdict> check_all(const Scenario& sc, const std::vector<Pass>& passes) {
    const MemBackend backend{sc.parent};
    const auto rules = silkworm::protocol::rule_set_factory(silkworm::kMainnetConfig);
    REQUIRE(rules != nullptr);
    std::vector<Verdict> verdicts(passes.size());

    // The reference. Its header is not sealed yet, so it fails the checks that follow the transactions.
    TouchedObserver plain_touched;
    Run plain = run_block(backend, make_block(sc, Seal{}), *rules, nullptr, &plain_touched);
    if (!ran_every_transaction(plain.err)) {
        for (auto& v : verdicts) {
            v.skipped = true;
            v.problems = "the plain run rejects the block: ValidationResult " + std::to_string(static_cast<int>(plain.err));
        }
        return verdicts;
    }
    // The recorder is snapshotted before anything reads the state to compare it.
    const ReadSet plain_reads = plain.env->reads();
    const std::set<address> plain_bal = bal_account_set(plain_reads, plain_touched.touched);
    const Block block = make_block(sc, seal_of(plain.receipts));
    const Captures captured = speculate(backend, sc, block, *rules);

    for (size_t p = 0; p < passes.size(); ++p) {
        Captures caps = captured;
        if (passes[p].tamper) passes[p].tamper(caps);
        // The passes find every capture published, as the table has always been built -- unless a late_hold
        // pass withholds a scattered subset, for a thread to publish beside the pass.
        const bool hold_late = passes[p].late_hold;
        const auto table = table_of(caps, passes[p].mode, passes[p].meter, !hold_late);
        std::vector<size_t> late_held;  // the first captures a thread publishes during the pass (Pass::late_hold)
        if (hold_late) {
            for (size_t i = 0; i < caps.size(); ++i) {
                if (!caps[i]) continue;
                if ((i * 2654435761u + 7u) % 3 != 0) {  // two of every three, scattered: the plan finds them unpublished
                    table->queue(i);  // as one a worker was given and is still making: the late sweep waits for it
                    late_held.push_back(i);
                } else {
                    table->publish(i);
                }
            }
        }
        table->per_field = passes[p].per_field;
        table->rebase_acct = passes[p].rebase_acct;
        table->meas = passes[p].meas;
        // The re-speculation: the plan before the serial pass, the second captures made by threads of their own, before it
        // (every one of them is there when the serial pass looks) or beside it (it takes what is). With the third round,
        // the same threads go on to it once the second has drained them: the candidates -- the transactions whose second
        // capture was published -- are predicted on the twice-updated map, and the ones it says will fail are run again
        // against it, into the transactions' third slots.
        std::unique_ptr<RespecRun> respec;
        std::atomic<bool> cancel{false};
        std::vector<std::thread> threads;
        std::set<bytes32> lost;  // the code hashes of the scenario's parent, for a pass whose second round cannot give them
        std::set<bytes32> lost3;  // ...and for one whose third round alone cannot
        if (passes[p].hide_code) {
            for (const auto& [a, acct] : sc.parent) {
                if (!acct.code.empty()) lost.insert(code_hash_of(acct.code));
            }
        }
        if (passes[p].hide_code3) {
            for (const auto& [a, acct] : sc.parent) {
                if (!acct.code.empty()) lost3.insert(code_hash_of(acct.code));
            }
        }
        const HidingBackend hiding{backend, lost};
        const HidingBackend hiding3{backend, lost3};
        const zilkworm::HostBackend& second_round_parent =
            passes[p].hide_code ? static_cast<const zilkworm::HostBackend&>(hiding) : static_cast<const zilkworm::HostBackend&>(backend);
        const zilkworm::HostBackend& third_round_parent =
            passes[p].hide_code3 ? static_cast<const zilkworm::HostBackend&>(hiding3) : second_round_parent;
        if (passes[p].respec != Round2::kNone) {
            respec = std::make_unique<RespecRun>(*table, block, passes[p].round3, passes[p].late);
            respec->set_job_gas_by_used(passes[p].job_gas_used);
            respec->plan();
            table->claim_grace_us = passes[p].claim_grace_us;
            if (passes[p].late) {
                // The sweep kept going, on its own thread beside the rounds' threads and the serial pass, as
                // the node's does: the plan swept to the end and left the first captures that had not
                // published yet where they stood, and this revisits them, in ascending order, as they publish
                // -- a gap (a transaction no worker ran) is given up at once, and a transaction the serial
                // pass has passed is skipped, so the sweep is done on its own, never held by the pass.
                threads.emplace_back([&] { respec->sweep_late(cancel); });
            }
            if (!late_held.empty()) {
                // The withheld first captures, published beside the pass: the sweep kept going takes each in
                // as it comes -- a transaction the pass has not passed is predicted and queued for the second
                // round, one it has passed puts its versions in the maps and queues nothing -- and the pass
                // takes what is ready when it asks, so the block is the plain run's whatever lands when.
                threads.emplace_back([&] {
                    for (const size_t i : late_held) {
                        std::this_thread::sleep_for(std::chrono::microseconds(50));
                        table->publish(i);
                    }
                });
            }
            for (unsigned t = 0; t < passes[p].respec_threads; ++t) {
                threads.emplace_back([&] {
                    RespecWorker worker{block, silkworm::kMainnetConfig, second_round_parent, respec->map(), {}};
                    respec->work(worker, cancel);
                    if (passes[p].round3) {
                        RespecWorker worker3{block, silkworm::kMainnetConfig, third_round_parent, respec->map3(), {}};
                        respec->work3(worker3, cancel);
                    }
                });
            }
            if (passes[p].respec == Round2::kBefore && !passes[p].late) {
                for (auto& t : threads) t.join();
                threads.clear();
                respec->finish();
            }
        }
        TouchedObserver touched;
        Run run = run_block(backend, block, *rules, table.get(), &touched);
        if (!threads.empty()) {
            cancel.store(true);
            for (auto& t : threads) t.join();
            threads.clear();
            respec->finish();
        }
        verdicts[p].stats = table->stats;
        verdicts[p].ser = table->ser;
        verdicts[p].plain_bal = plain_bal;
        verdicts[p].round_three = respec != nullptr && respec->round3();
        if (passes[p].keep_captures) verdicts[p].caps = caps;
        if (respec) {
            verdicts[p].respec = {respec->predicted(), respec->queued(), respec->run(), respec->invalid(), respec->unmodelled(),
                                  respec->uncertain(), respec->stale(), respec->late()};
            verdicts[p].respec.gas_out = respec->gas_out();
            verdicts[p].respec.gas_in = respec->gas_in();
            verdicts[p].respec.late_txs = respec->late_txs();
            verdicts[p].respec.late_queued = respec->late_queued();
            if (respec->round3()) {
                auto& r3 = verdicts[p].respec;
                r3.r3_predicted = respec->r3_predicted();
                r3.r3_clean = respec->r3_clean();
                r3.r3_queued = respec->r3_queued();
                r3.r3_run = respec->r3_run();
                r3.r3_skipped = respec->r3_skipped();
            }
            for (size_t i = 0; i < caps.size(); ++i) verdicts[p].predicted.push_back(table->predicted(i) ? 1 : 0);
        }

        Problems out;
        const ReadSet reuse_reads = run.env->reads();
        verdicts[p].witness = reuse_reads;
        if (run.err != ValidationResult::kOk) {
            out.add("the reuse run ends with ValidationResult " + std::to_string(static_cast<int>(run.err)) +
                    ", though the block is sealed with the plain run's outcome");
        }
        compare_receipts(plain.receipts, run.receipts, out);
        check_meter(passes[p], block, caps, *table, run, reuse_reads, out);
        for (const auto& k : reads_only_in(plain_reads, reuse_reads)) out.add("witness lacks " + k);
        for (const auto& k : reads_only_in(reuse_reads, plain_reads)) verdicts[p].extra_reads += (verdicts[p].extra_reads.empty() ? "" : ", ") + k;
        // The BAL is built from the witness's read set and the diffs' addresses
        // (bal_recorder.cpp). The reuse run must build the plain run's list: a
        // check that failed must not have left what its probes loaded in the
        // witness, and an applied capture must have left its whole read set.
        verdicts[p].bal = bal_account_set(reuse_reads, touched.touched);
        for (const auto& a : plain_bal) {
            if (!verdicts[p].bal.contains(a)) out.add("the BAL lacks account " + hex(a));
        }
        for (const auto& a : verdicts[p].bal) {
            if (!plain_bal.contains(a)) out.add("the BAL has account " + hex(a) + ", plain: not");
        }

        std::set<address> addrs{sc.coinbase};
        std::set<bytes32> keys;
        for (const auto& [a, acct] : sc.parent) {
            addrs.insert(a);
            for (const auto& [k, v] : acct.storage) keys.insert(k);
        }
        for (const ReadSet* r : {&plain_reads, &reuse_reads}) {
            addrs.insert(r->accounts.begin(), r->accounts.end());
            addrs.insert(r->absent.begin(), r->absent.end());
            for (const auto& s : r->slots) keys.insert(s.second);
        }
        for (uint64_t k = 0; k <= 8; ++k) keys.insert(word(k));
        compare_states(plain.env->state(), run.env->state(), addrs, keys, out);

        if (passes[p].mode == Mode::kShadow && table->stats.mismatch != 0) {
            out.add("shadow mode reports " + std::to_string(table->stats.mismatch) + " mismatch(es): " + table->stats.first_mismatch);
        }
        verdicts[p].problems = out.str();
    }
    return verdicts;
}

Verdict check(const Scenario& sc, Pass pass = {}) { return check_all(sc, {std::move(pass)}).front(); }

//! Removes the code read of `callee` from the capture of transaction `tx`: what the analysis cache did.
void drop_code_read(Captures& caps, size_t tx, const address& callee) {
    if (caps[tx]) std::erase(caps[tx]->codes, callee);
}

//! What a case expects of the table's statistics: how many captures there were, how many were
//! applied (or, in shadow mode, validated and executed anyway) and how many conflicted.
struct Expect {
    uint32_t ready;
    uint32_t applied;
    uint32_t conflict;
};

//! Which observation failed, for a message ("A:<addr>:<field>" or "S:<addr>", see ReuseTable::Stats).
std::string conflicts_of(const ReuseTable::Stats& stats) {
    std::string out;
    for (const auto& [key, n] : stats.conflict_keys) out += " " + key + (n > 1 ? "x" + std::to_string(n) : "");
    return out.empty() ? out : "\n  conflicts:" + out;
}

void require_sound(const Scenario& sc, const Verdict& v, const Expect& e) {
    INFO(sc.name << ":" << v.problems << conflicts_of(v.stats));
    REQUIRE_FALSE(v.skipped);
    CHECK(v.problems.empty());
    {
        INFO(sc.name << ": the reuse run also read " << v.extra_reads);
        CHECK(v.extra_reads.empty());
    }
    // A reuse that conflicts or applies everywhere would pass the comparison without testing it.
    CHECK(v.stats.ready == e.ready);
    CHECK(v.stats.applied == e.applied);
    CHECK(v.stats.conflict == e.conflict);
}

// ---- the review's random generator (ported from its scratch harness) -------------------------
//
// Contracts of a few hundred bytes made of snippets that observe or move balances, create accounts,
// read and write storage and call each other, over a small universe of addresses, so that the
// transactions of a block collide on state. Every draw is made in a statement of its own: the
// order of evaluation of function arguments is not specified, and the blocks must be the same
// whatever compiles this.

class Gen {
  public:
    explicit Gen(uint64_t seed) : rng_{seed} {}
    uint64_t r(uint64_t n) { return n == 0 ? 0 : rng_() % n; }
    bool p(double x) { return static_cast<double>(rng_() >> 11) * (1.0 / 9007199254740992.0) < x; }
    template <class T>
    const T& pick(const std::vector<T>& v) {
        return v[r(v.size())];
    }

  private:
    std::mt19937_64 rng_;
};

constexpr int kContracts = 4;  // C0..C3
constexpr int kEoas = 4;       // E0..E3
constexpr address contract_addr(int i) { return addr_of(static_cast<uint8_t>(10 + i)); }
constexpr address eoa_addr(int i) { return addr_of(static_cast<uint8_t>(3 + i)); }
constexpr address kCoinbase = addr_of(2);
constexpr address kGhost1 = addr_of(20);  // in no world
constexpr address kGhost2 = addr_of(21);
constexpr address kSysReader = addr_of(14);
constexpr std::array<address, 4> kSenders = {addr_of(1), addr_of(30), addr_of(31), addr_of(32)};
constexpr address kBeaconRoots = 0x000f3df6d732807ef1319fb7b8bb8522d0beac02_address;  // EIP-4788
constexpr address kHistory = 0x0000f90827f1c53a10cb7a02335b175320002935_address;      // EIP-2935

Bytes code_from_hex(std::string_view h) {
    const auto b = silkworm::from_hex(h);
    REQUIRE(b.has_value());
    return *b;
}

uint256 rand_balance(Gen& g) {
    static constexpr uint64_t kValues[] = {0, 1, 5, 7, 100, 1000, 1000000, 100000000000ull};
    return uint256{kValues[g.r(std::size(kValues))]};
}

//! Init codes for the CREATE and CREATE2 snippets and for creating transactions.
Bytes initcode_kind(uint64_t k) {
    Asm a;
    switch (k) {
        case 1: a.op(STOP); break;
        case 2: a.push(0).push(0).op(MSTORE8).push(1).push(0).op(RETURN); break;  // runtime code: 00
        case 3: a.push(0).push(0).op(REVERT); break;
        case 4: a.op(SELFBALANCE).push(1).op(SSTORE).push(0).push(0).op(RETURN); break;
        case 5:
            a.push(0).push(0).push(0).push(0).op(SELFBALANCE).push_addr(eoa_addr(0)).op(GAS).op(CALL).op(POP);
            a.push(0).push(0).op(RETURN);
            break;
        case 6: a.push_addr(eoa_addr(0)).op(SELFDESTRUCT); break;
        case 7: a.op(ADDRESS).op(SELFDESTRUCT); break;
        case 8: a.push_addr(eoa_addr(1)).op(BALANCE).push(2).op(SSTORE).push(0).push(0).op(RETURN); break;
        case 9:  // a value-carrying CALL from an account that has just been created
            a.push(0).push(0).push(0).push(0).push(1).push_addr(eoa_addr(0)).op(GAS).op(CALL).op(POP);
            a.push(0).push(0).op(RETURN);
            break;
        default: break;  // 0: empty
    }
    return a.build();
}
constexpr uint64_t kInitKinds = 10;

address pick_target(Gen& g, int ci, bool for_call) {
    std::vector<address> t;
    for (int i = 0; i < kEoas; ++i) t.push_back(eoa_addr(i));
    t.push_back(kCoinbase);
    t.push_back(kSenders[0]);
    t.push_back(kGhost1);
    t.push_back(kGhost2);
    for (int j = 0; j < kContracts; ++j) {
        if (for_call && j <= ci) continue;  // acyclic: a contract calls only later ones
        t.push_back(contract_addr(j));
    }
    if (!for_call) t.push_back(contract_addr(ci));
    if (g.p(0.06)) {  // a precompile
        address pc{};
        pc.bytes[19] = static_cast<uint8_t>(1 + g.r(9));
        return pc;
    }
    return g.pick(t);
}

void push_value(Gen& g, Asm& a, const address& t) {
    switch (g.r(9)) {
        case 0: a.push(0); break;
        case 1: a.push(1); break;
        case 2: a.push(7); break;
        case 3: a.push(100); break;
        case 4: a.op(SELFBALANCE); break;
        case 5: a.push(2).op(SELFBALANCE).op(DIV); break;
        case 6: a.push_addr(t).op(BALANCE); break;
        case 7: a.push(1).push_addr(t).op(BALANCE).op(ADD); break;
        default: a.push(1000000); break;
    }
}

void push_gas(Gen& g, Asm& a) {
    switch (g.r(6)) {
        case 0: a.push(0); break;
        case 1: a.push(100); break;
        case 2: a.push(2300); break;
        case 3: a.push(50000); break;
        default: a.op(GAS); break;
    }
}

void snippet(Gen& g, Asm& a, int ci, bool inner) {
    const uint64_t slot = 1 + g.r(6);
    switch (g.r(inner ? 21 : 22)) {
        case 0: {
            const address t = pick_target(g, ci, false);
            a.push_addr(t).op(BALANCE).push(slot).op(SSTORE);
            break;
        }
        case 1: a.op(SELFBALANCE).push(slot).op(SSTORE); break;
        case 2: {
            const address t = pick_target(g, ci, false);
            a.push_addr(t).op(EXTCODEHASH).push(slot).op(SSTORE);
            break;
        }
        case 3: {
            const address t = pick_target(g, ci, false);
            a.push_addr(t).op(EXTCODESIZE).push(slot).op(SSTORE);
            break;
        }
        case 4:
        case 5: {  // CALL with a value
            const address t = pick_target(g, ci, true);
            a.push(0).push(0).push(0).push(0);
            push_value(g, a, t);
            push_gas(g, a);
            a.push_addr(t).op(SWAP1).op(CALL).push(slot).op(SSTORE);
            break;
        }
        case 6: {  // CALLCODE with a value (only its sufficiency check matters)
            const address t = pick_target(g, ci, true);
            a.push(0).push(0).push(0).push(0);
            push_value(g, a, t);
            a.push_addr(t).op(GAS).op(CALLCODE).push(slot).op(SSTORE);
            break;
        }
        case 7: {  // DELEGATECALL or STATICCALL
            const address t = pick_target(g, ci, true);
            const bool delegate = g.p(0.5);
            a.push(0).push(0).push(0).push(0).push_addr(t).op(GAS).op(delegate ? DELEGATECALL : STATICCALL).push(slot).op(SSTORE);
            break;
        }
        case 8:
        case 9: {  // CREATE or CREATE2
            const Bytes ic = initcode_kind(g.r(kInitKinds));
            if (!ic.empty()) a.mstore_bytes(ic, 0);
            const bool create2 = g.p(0.4);
            if (create2) a.push(g.r(3));  // the salt
            a.push(ic.size()).push(0);
            const address t = pick_target(g, ci, true);
            push_value(g, a, t);
            a.op(create2 ? CREATE2 : CREATE);
            a.op(DUP1).push(slot).op(SSTORE).push(0).op(MSTORE);  // slot = the new address; memory[0] = it
            break;
        }
        case 10: {
            const uint64_t from = 1 + g.r(6);
            a.push(from).op(SLOAD).push(slot).op(SSTORE);
            break;
        }
        case 11: a.op(GAS).push(slot).op(SSTORE); break;
        case 12: {  // a branch on a balance
            const address t = pick_target(g, ci, false);
            static constexpr uint64_t kLimits[] = {0, 1, 5, 100, 1000000};
            const uint64_t limit = kLimits[g.r(std::size(kLimits))];
            const Asm::Label skip = a.label();
            a.push(limit).push_addr(t).op(BALANCE).op(GT).jumpi(skip);  // BALANCE(t) > limit
            a.push(7).push(slot).op(SSTORE);
            a.place(skip);
            break;
        }
        case 13: {  // the balance, through an offset that is not used
            const address t = pick_target(g, ci, false);
            a.push(0).push(0).push_addr(t).op(BALANCE).op(LOG1);
            break;
        }
        case 14: a.op(RETURNDATASIZE).push(slot).op(SSTORE); break;
        case 15: a.push(5).push(0).op(TSTORE).push(0).op(TLOAD).push(slot).op(SSTORE); break;
        case 16: a.op(CALLVALUE).push(slot).op(SSTORE); break;
        case 18: a.push(0).op(MLOAD).op(BALANCE).push(slot).op(SSTORE); break;
        case 19: a.push(0).op(MLOAD).op(EXTCODEHASH).push(slot).op(SSTORE); break;
        case 20: {  // CALL the address that was created last, with a value
            a.push(0).push(0).push(0).push(0);
            switch (g.r(4)) {
                case 0: a.push(0); break;
                case 1: a.push(1); break;
                case 2: a.op(SELFBALANCE); break;
                default: a.push(2).op(SELFBALANCE).op(DIV); break;
            }
            a.push(0).op(MLOAD).op(GAS).op(CALL).push(slot).op(SSTORE);
            break;
        }
        case 17: {  // call itself with calldata: the inner path, and keep what it reverted with
            const uint64_t after = 1 + g.r(6);
            a.push(1).push(0).op(MSTORE8);
            a.push(0).push(0).push(1).push(0);
            push_value(g, a, contract_addr(ci));
            a.op(ADDRESS).op(GAS).op(CALL).push(slot).op(SSTORE);
            a.op(RETURNDATASIZE).push(0).push(0).op(RETURNDATACOPY);
            a.push(0).op(MLOAD).push(after).op(SSTORE);
            break;
        }
        default: break;
    }
}

void terminator(Gen& g, Asm& a, int ci, bool inner) {
    switch (g.r(inner ? 5 : 4)) {
        case 0: a.op(STOP); break;
        case 1: a.push(32).push(0).op(RETURN); break;
        case 3: {
            const address t = pick_target(g, ci, false);
            a.push_addr(t).op(SELFDESTRUCT);
            break;
        }
        default: a.push(32).push(0).op(REVERT); break;
    }
}

//! Two paths: no calldata runs the first, any calldata the second (what a contract calling itself reaches).
Bytes gen_contract(Gen& g, int ci) {
    Asm a;
    const Asm::Label inner = a.label();
    a.op(CALLDATASIZE).jumpi(inner);
    for (uint64_t n = 1 + g.r(5); n > 0; --n) snippet(g, a, ci, false);
    terminator(g, a, ci, false);
    a.place(inner);
    for (uint64_t n = 1 + g.r(4); n > 0; --n) snippet(g, a, ci, true);
    terminator(g, a, ci, true);
    return a.build();
}

//! A random program: weighted opcodes, jumps to JUMPDESTs that exist, addresses from the universe.
Bytes gen_soup(Gen& g) {
    static constexpr uint8_t kSimple[] = {
        0x01, 0x02, 0x03, 0x04, 0x06, 0x10, 0x11, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1b, 0x1c,  // arithmetic, logic
        0x30, 0x31, 0x31, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x3b, 0x3b, 0x3c, 0x3d, 0x3e, 0x3f, 0x3f,
        0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x47, 0x48, 0x49, 0x4a,                    // environment, block
        0x50, 0x51, 0x52, 0x53, 0x54, 0x54, 0x55, 0x55, 0x55, 0x58, 0x59, 0x5a, 0x5c, 0x5d, 0x5e,  // memory, storage
        0xa0, 0xa1, 0xa2, 0xa3, 0xa4,                                                              // logs
        0xf0, 0xf1, 0xf1, 0xf1, 0xf2, 0xf4, 0xf5, 0xfa, 0xf3, 0xfd, 0xff, 0xfe, 0x00};            // calls, halts
    std::vector<address> pool;
    for (int j = 0; j < kEoas; ++j) pool.push_back(eoa_addr(j));
    for (int j = 0; j < kContracts; ++j) pool.push_back(contract_addr(j));
    pool.insert(pool.end(), {kCoinbase, kSenders[0], kGhost1, kGhost2});
    address precompile{};
    precompile.bytes[19] = static_cast<uint8_t>(1 + g.r(10));
    pool.push_back(precompile);

    enum Kind { kRaw, kDest, kJump, kJumpi };
    struct Token {
        Kind kind{kRaw};
        Bytes raw;
    };
    std::vector<Token> tokens;
    size_t dests = 1;  // the one at the end
    for (uint64_t n = 20 + g.r(100); n > 0; --n) {
        const uint64_t k = g.r(100);
        Token t;
        if (k < 30) {  // a push
            if (g.p(0.4)) {
                const address pa = g.pick(pool);
                t.raw.push_back(PUSH20);
                t.raw.append(pa.bytes, sizeof pa.bytes);
            } else if (g.p(0.6)) {
                const uint64_t big = g.r(8);
                const uint64_t v = big == 0 ? g.r(256) : g.r(8);
                t.raw = {0x60, static_cast<uint8_t>(v)};
            } else {
                const uint64_t len = 1 + g.r(32);
                t.raw.push_back(static_cast<uint8_t>(0x5f + len));
                for (uint64_t b = 0; b < len; ++b) t.raw.push_back(static_cast<uint8_t>(g.r(256)));
            }
        } else if (k < 45) {  // DUPn, SWAPn
            const uint8_t base = g.p(0.5) ? 0x80 : 0x90;
            t.raw.push_back(static_cast<uint8_t>(base + g.r(6)));
        } else if (k < 52) {
            t.kind = kDest;
            ++dests;
        } else if (k < 58) {
            t.kind = g.p(0.5) ? kJump : kJumpi;
        } else {
            t.raw.push_back(kSimple[g.r(std::size(kSimple))]);
        }
        tokens.push_back(std::move(t));
    }
    Asm a;
    std::vector<Asm::Label> labels;
    for (size_t i = 0; i < dests; ++i) labels.push_back(a.label());
    size_t next = 0;
    for (const Token& t : tokens) {
        switch (t.kind) {
            case kRaw: for (const uint8_t b : t.raw) a.op(b); break;
            case kDest: a.place(labels[next++]); break;
            case kJump: a.jump(labels[g.r(dests)]); break;
            case kJumpi: a.jumpi(labels[g.r(dests)]); break;
        }
    }
    a.place(labels[next]);
    a.op(STOP);
    return a.build();
}

//! STATICCALLs to the two system contracts, whose slots the block-start calls have just written.
void snippet_sys(Gen& g, Asm& a, uint64_t timestamp) {
    const uint64_t slot = 1 + g.r(6);
    if (g.p(0.5)) {  // EIP-4788, asked for this block's timestamp or an earlier one
        if (g.p(0.6)) {
            a.op(TIMESTAMP);
        } else {
            a.push(timestamp - 12 * g.r(3));
        }
        a.push(0).op(MSTORE);
        a.push(32).push(32).push(32).push(0).push_addr(kBeaconRoots).op(GAS).op(STATICCALL).push(slot).op(SSTORE);
        const uint64_t into = 1 + g.r(6);
        a.push(32).op(MLOAD).push(into).op(SSTORE);
    } else {  // EIP-2935, asked for the parent's hash or an earlier one
        a.op(NUMBER).push(1).op(SWAP1).op(SUB);
        if (g.p(0.3)) {
            const uint64_t back = g.r(3);
            a.push(back).op(SWAP1).op(SUB);
        }
        a.push(0).op(MSTORE);
        a.push(32).push(32).push(32).push(0).push_addr(kHistory).op(GAS).op(STATICCALL).push(slot).op(SSTORE);
        const uint64_t into = 1 + g.r(6);
        a.push(32).op(MLOAD).push(into).op(SSTORE);
    }
}

struct GenOptions {
    uint64_t timestamp{kOsaka};
    bool soup{false};              // random programs instead of structured contracts
    bool system_contracts{true};   // EIP-4788 and EIP-2935 contracts in the state, and a contract that reads their slots
    bool heavy_gas{false};         // some transactions declare over 3 M
};

//! One block of the campaign: a parent state of senders, EOAs, contracts and delegated EOAs, and
//! 4..20 transactions that collide on it, speculated by 1..8 workers.
Scenario random_block(uint64_t seed, uint64_t iteration, const GenOptions& opt) {
    Gen g{seed * 7919ull + iteration};
    Scenario sc;
    sc.name = "random block (seed " + std::to_string(seed) + ", iteration " + std::to_string(iteration) + ")";
    sc.timestamp = opt.timestamp;
    {
        const uint64_t r = g.r(100);
        sc.coinbase = r < 80 ? kCoinbase : r < 85 ? kSenders[0] : r < 90 ? contract_addr(0) : r < 95 ? eoa_addr(0) : kGhost1;
    }
    World& w = sc.parent;
    for (const address& s : kSenders) {
        const uint64_t nonce = g.r(3);
        w[s] = eoa(rich(), nonce);
    }
    if (g.p(0.8)) {
        const uint64_t nonce = g.r(2);
        const uint256 balance = rand_balance(g) + 1;
        w[kCoinbase] = eoa(balance, nonce);
    }
    for (int i = 0; i < kEoas; ++i) {
        if (!g.p(0.7)) continue;
        const uint64_t nonce = g.r(2);
        const uint256 balance = rand_balance(g) + 1;
        w[eoa_addr(i)] = eoa(balance, nonce);
    }
    for (int j = 0; j < kContracts; ++j) {
        Acct x;
        x.nonce = 1 + g.r(3);
        x.balance = rand_balance(g);
        x.code = opt.soup ? gen_soup(g) : gen_contract(g, j);
        for (int s = 0; s < 3; ++s) {
            if (!g.p(0.5)) continue;
            const uint64_t key = 1 + g.r(6);
            const uint64_t value = 1 + g.r(5);
            x.storage[word(key)] = word(value);
        }
        w[contract_addr(j)] = std::move(x);
    }
    for (int i = 1; i <= 2; ++i) {  // EIP-7702 delegated EOAs
        if (!g.p(0.6)) continue;
        const uint64_t nonce = 1 + g.r(2);
        const uint256 balance = rand_balance(g) + 1;
        const int target = static_cast<int>(g.r(kContracts));
        Acct x = delegated_to(contract_addr(target), balance);
        x.nonce = nonce;
        w[eoa_addr(i)] = std::move(x);
    }
    if (opt.system_contracts) {
        w[kBeaconRoots] = contract(code_from_hex(
            "3373fffffffffffffffffffffffffffffffffffffffe14604d57602036146024575f5ffd5b5f35801560495762001fff810690815414603c575f5ffd5b"
            "62001fff01545f5260205ff35b5f5ffd5b62001fff42064281555f359062001fff015500"));
        w[kHistory] = contract(code_from_hex(
            "3373fffffffffffffffffffffffffffffffffffffffe14604657602036036042575f35600143038111604257611fff81430311604257611fff9006545f"
            "5260205ff35b5f5ffd5b5f35611fff60014303065500"));
        Asm reader;
        snippet_sys(g, reader, opt.timestamp);
        snippet_sys(g, reader, opt.timestamp);
        reader.op(STOP);
        w[kSysReader] = contract(reader.build());
    }
    const bool funded = g.p(0.3);  // the fourth sender starts empty and is paid by the first transaction
    if (funded) w[kSenders[3]] = eoa(0);

    const uint64_t n_txs = 4 + g.r(17);
    const uint64_t workers = 1 + g.r(8);
    for (uint64_t k = 0; k < n_txs; ++k) {
        const size_t si = (funded && k == 0) ? 0 : static_cast<size_t>(g.r(4));
        Scenario::Call c;
        c.from = kSenders[si];
        c.priority_fee = g.p(0.15) ? uint64_t{0} : 1'000'000'000 + g.r(2) * 1'000'000'000;
        c.gas_limit = 1'000'000 + 500'000 * g.r(3);
        if (opt.heavy_gas && g.p(0.4)) c.gas_limit = 3'500'000 + 500'000 * g.r(3);
        if (g.p(0.07)) {
            c.data = initcode_kind(g.r(kInitKinds));
        } else {
            const uint64_t r = g.r(100);
            if (r < 60) {
                c.to = contract_addr(static_cast<int>(g.r(kContracts)));
            } else if (r < 70) {
                c.to = kSysReader;
            } else if (r < 85) {
                c.to = eoa_addr(static_cast<int>(g.r(kEoas)));
            } else if (r < 92) {
                c.to = kGhost1;
            } else {
                c.to = kSenders[g.r(4)];
            }
            if (g.p(0.2)) c.data = bytes_of({0x00, 0x01});
        }
        c.value = g.p(0.3) ? 1 + g.r(10) : uint64_t{0};
        if (funded && k == 0) {
            c.to = kSenders[3];
            c.data.clear();
            c.value = 100'000'000'000'000'000ull;
        }
        c.worker = si % workers;
        sc.add(c);
    }
    return sc;
}

struct Campaign {
    const char* name;
    uint64_t seed;
    uint64_t first;
    uint64_t count;
    GenOptions options{};
    bool per_field{false};
    uint64_t txs{0};  // a pinned block: how many transactions it has, to notice a generator that no longer makes it
};

struct Report {
    uint64_t blocks{0}, skipped{0}, bad{0}, txs{0}, applied{0}, conflicts{0}, shadow_valid{0};
    std::vector<std::string> failures;  // the first few, each with the seed and iteration to replay it
};

//! Every block goes through the apply pass and a shadow pass over the same captures, and through the apply pass again
//! with the meter off.
Report run_campaign(const Campaign& c) {
    std::vector<Pass> passes;
    passes.push_back(Pass{.mode = Mode::kApply, .per_field = c.per_field});
    passes.push_back(Pass{.mode = Mode::kShadow, .per_field = c.per_field});
    // The same pass with the meter off: the same results (check_all holds it to the plain run like the others), and the same
    // statistics as the first.
    const size_t unmetered = passes.size();
    passes.push_back(Pass{.mode = Mode::kApply, .per_field = c.per_field, .meter = false});
    Report rep;
    for (uint64_t it = c.first; it < c.first + c.count; ++it) {
        const Scenario sc = random_block(c.seed, it, c.options);
        std::vector<Verdict> verdicts = check_all(sc, passes);
        ++rep.blocks;
        if (verdicts.front().skipped) {
            ++rep.skipped;
            continue;
        }
        rep.txs += sc.txs.size();
        rep.applied += verdicts.front().stats.applied;
        rep.conflicts += verdicts.front().stats.conflict;
        rep.shadow_valid += verdicts[1].stats.valid;
        bool bad = false;
        {
            const auto& on = verdicts.front().stats;
            const auto& off = verdicts[unmetered].stats;
            if (on.ready != off.ready || on.valid != off.valid || on.conflict != off.conflict || on.applied != off.applied) {
                verdicts[unmetered].problems += "\n  - the meter changed the table's statistics: ready " + std::to_string(on.ready) + "/" +
                                                std::to_string(off.ready) + ", valid " + std::to_string(on.valid) + "/" + std::to_string(off.valid) +
                                                ", conflict " + std::to_string(on.conflict) + "/" + std::to_string(off.conflict) + ", applied " +
                                                std::to_string(on.applied) + "/" + std::to_string(off.applied);
            }
        }
        for (size_t p = 0; p < verdicts.size(); ++p) {
            if (verdicts[p].problems.empty()) continue;
            bad = true;
            if (rep.failures.size() < 3) {
                const char* how = passes[p].mode == Mode::kShadow ? " in shadow mode" : !passes[p].meter ? " with the meter off" : "";
                rep.failures.push_back(sc.name + how + verdicts[p].problems);
            }
        }
        if (bad) ++rep.bad;
    }
    return rep;
}

// ---- directed cases: a CREATE in a frame that reverts ----------------------------------------
//
// CREATE derives the new address from the creator's nonce, and a revert undoes the nonce bump of a
// CREATE inside the reverting frame, so the transaction's diff may not show that the nonce was
// looked at. A capture made when the factory's nonce was 1 derives another address than the
// execution does once an earlier transaction has taken it to 2: the answers to everything else
// are the same, the result may be the same too, and what the execution reads is not.

enum class Leak { kNothing, kAddress, kBalance };

struct CreateCase {
    const char* name;
    Leak leak;       // what the init code of the CREATE reverts with
    bool prefunded;  // the addresses the factory creates at hold 7 wei already
    bool whole_tx;   // the transaction itself reverts, not a sub-call
    bool bump_first; // an earlier transaction (another sender, another worker) made the factory CREATE
};

//! Calldata of 1 byte: CREATE whose init code reverts, which leaves the nonce one higher and
//! nothing else changed. 2 or 3 bytes: CREATE, then revert with what the init code reverted with:
//! the bump is undone. No calldata: call itself with 2 bytes and keep what the frame reverted with.
Bytes factory_code(const Bytes& initcode) {
    Asm a;
    const Asm::Label outer = a.label();
    const Asm::Label bump = a.label();
    a.op(CALLDATASIZE).op(ISZERO).jumpi(outer);
    a.op(CALLDATASIZE).push(1).op(EQ).jumpi(bump);
    a.mstore_bytes(initcode, 0).push(initcode.size()).push(0).push(0).op(CREATE).op(POP);
    a.op(RETURNDATASIZE).push(0).push(0).op(RETURNDATACOPY);
    a.op(RETURNDATASIZE).push(0).op(REVERT);
    a.place(outer);
    a.push(0).push(0).push(2).push(0).push(0).op(ADDRESS).op(GAS).op(CALL);
    a.push(1).op(SSTORE);  // slot 1: did the frame succeed
    a.op(RETURNDATASIZE).push(0).push(0).op(RETURNDATACOPY);
    a.push(0).op(MLOAD).push(0).op(SSTORE);  // slot 0: the first word it reverted with
    a.op(STOP);
    a.place(bump);
    a.mstore_bytes(initcode, 0).push(initcode.size()).push(0).push(0).op(CREATE).op(POP).op(STOP);
    return a.build();
}

Scenario create_in_reverted_frame(const CreateCase& c) {
    Scenario sc;
    sc.name = std::string{"CREATE in a reverted frame: "} + c.name;
    const address factory = addr_of(10);
    Asm init;
    switch (c.leak) {
        case Leak::kNothing: init.push(0).push(0).op(REVERT); break;
        case Leak::kAddress: init.op(ADDRESS).push(0).op(MSTORE).push(32).push(0).op(REVERT); break;
        case Leak::kBalance: init.op(SELFBALANCE).push(0).op(MSTORE).push(32).push(0).op(REVERT); break;
    }
    sc.parent[addr_of(1)] = eoa(rich());
    sc.parent[addr_of(30)] = eoa(rich());
    sc.parent[sc.coinbase] = eoa(1'000'000);
    sc.parent[factory] = contract(factory_code(init.build()));
    if (c.prefunded) {
        sc.parent[silkworm::create_address(factory, 1)] = eoa(7);
        sc.parent[silkworm::create_address(factory, 2)] = eoa(7);
    }
    if (c.bump_first) sc.add({.from = addr_of(1), .to = factory, .data = bytes_of({1}), .worker = 0});
    sc.add({.from = addr_of(30), .to = factory, .data = c.whole_tx ? bytes_of({0, 0, 0}) : Bytes{}, .worker = 1});
    return sc;
}

// ---- directed cases: code reads that the analysis cache hides --------------------------------
//
// A worker runs all its transactions on one VM, and the VM keeps the analysis of code it has run;
// the code is fetched from the host only on a miss. So a transaction that runs code an earlier one
// of its worker ran leaves no code read in its capture. If the serial pass then runs the earlier
// transaction for real, and that does not reach the code (its capture conflicted), the witness of
// the block misses code that the applied capture executed. Before Prague this is the code of every
// callee; since then the callee's own code is read anyway, which leaves what an EIP-7702
// designator points to.

struct HiddenCodeCase {
    const char* name;
    uint64_t timestamp;
    bool delegated;     // the callee is reached through an EIP-7702 designator
    bool shared_cache;  // the process-wide analysis cache instead of the VM's own
};

//! The process-wide cache is a global switch: leave it as found.
class SharedCacheScope {
  public:
    explicit SharedCacheScope(bool on) { silkworm::set_shared_code_cache(on); }
    ~SharedCacheScope() { silkworm::set_shared_code_cache(false); }
    SharedCacheScope(const SharedCacheScope&) = delete;
    SharedCacheScope& operator=(const SharedCacheScope&) = delete;
};

//! tx0 pays Y, which tx1's contract looks at: tx1 reaches the callee if Y holds less than 6 wei,
//! as the workers see it, and does not once tx0 is in. tx2 reaches the callee unconditionally, and
//! runs on tx1's worker.
Scenario hidden_code_read(const HiddenCodeCase& c) {
    Scenario sc;
    sc.name = std::string{"hidden code read: "} + c.name;
    sc.timestamp = c.timestamp;
    const address s0 = addr_of(1), s1 = addr_of(30), s2 = addr_of(31);
    const address z = addr_of(10), callee = addr_of(11), y = addr_of(12), w = addr_of(16);
    const address delegate1 = addr_of(14), delegate2 = addr_of(15);
    for (const address& s : {s0, s1, s2}) sc.parent[s] = eoa(rich());
    sc.parent[sc.coinbase] = eoa(1'000'000);
    sc.parent[y] = eoa(1);
    sc.parent[callee] = contract(Asm{}.push(42).push(0).op(MSTORE).op(STOP).build());
    const address reached = c.delegated ? delegate1 : callee;
    if (c.delegated) {
        sc.parent[delegate1] = delegated_to(callee);
        sc.parent[delegate2] = delegated_to(callee);
    }
    Asm code_z;
    const Asm::Label go = code_z.label();
    code_z.push(6).push_addr(y).op(BALANCE).op(LT).jumpi(go);  // BALANCE(y) < 6
    code_z.op(STOP);
    code_z.place(go);
    code_z.call_to(reached, 0).op(POP).op(STOP);
    sc.parent[z] = contract(code_z.build());
    sc.parent[w] = contract(Asm{}.call_to(callee, 0).op(POP).op(STOP).build());
    sc.add({.from = s0, .to = y, .value = 100, .worker = 0});
    sc.add({.from = s1, .to = z, .worker = 1});
    sc.add({.from = s2, .to = c.delegated ? delegate2 : w, .worker = 1});
    return sc;
}

// ---- directed cases: the beneficiary ---------------------------------------------------------
//
// Every transaction credits the beneficiary with its fee, so its balance would conflict every
// capture with every earlier transaction. It is a delta (rebased onto what the state holds) unless
// the transaction looked at it: BALANCE or SELFBALANCE of it, or it sends the transaction.

enum class CoinbaseCase { kFeesOnly, kObservedAfterFees, kObservedFirst, kSends, kAbsent };

Scenario coinbase_case(CoinbaseCase k, const char* name) {
    Scenario sc;
    sc.name = std::string{"beneficiary: "} + name;
    const address s0 = addr_of(1), s1 = addr_of(30), s2 = addr_of(31);
    const address e0 = eoa_addr(0), e1 = eoa_addr(1), e2 = eoa_addr(2), observer = addr_of(10);
    for (const address& s : {s0, s1, s2}) sc.parent[s] = eoa(rich());
    for (const address& e : {e0, e1, e2}) sc.parent[e] = eoa(1);
    if (k != CoinbaseCase::kAbsent) sc.parent[sc.coinbase] = eoa(k == CoinbaseCase::kSends ? rich() : uint256{1000});
    sc.parent[observer] = contract(Asm{}.op(COINBASE).op(BALANCE).push(1).op(SSTORE).op(STOP).build());
    switch (k) {
        case CoinbaseCase::kFeesOnly:  // six captures, each with the fees of the ones before it to rebase onto
            sc.add({.from = s0, .to = e0, .value = 1, .worker = 0});
            sc.add({.from = s1, .to = e1, .value = 2, .worker = 1});
            sc.add({.from = s2, .to = e2, .value = 3, .worker = 2});
            sc.add({.from = s0, .to = sc.coinbase, .value = 5, .worker = 0});  // paid to the beneficiary as well
            sc.add({.from = s1, .to = e0, .value = 1, .worker = 1});
            sc.add({.from = s2, .to = e1, .value = 1, .worker = 2});
            break;
        case CoinbaseCase::kObservedAfterFees:
            sc.add({.from = s0, .to = e0, .value = 1, .worker = 0});
            sc.add({.from = s1, .to = observer, .worker = 1});
            break;
        case CoinbaseCase::kObservedFirst:
            sc.add({.from = s1, .to = observer, .worker = 1});
            sc.add({.from = s0, .to = e0, .value = 1, .worker = 0});
            break;
        case CoinbaseCase::kSends:
            sc.add({.from = s0, .to = e0, .value = 1, .worker = 0});
            sc.add({.from = sc.coinbase, .to = e1, .value = 1, .worker = 2});
            break;
        case CoinbaseCase::kAbsent:  // created by the first fee; the last transaction pays none
            sc.add({.from = s0, .to = e0, .value = 1, .worker = 0});
            sc.add({.from = s1, .to = e1, .value = 1, .worker = 1});
            sc.add({.from = s2, .to = e2, .value = 1, .priority_fee = 0, .worker = 2});
            break;
    }
    return sc;
}

// ---- directed cases: what the transaction observed (--reuse-per-field) ----------------------
//
// The beneficiary's balance is the key every transaction of a block writes (its tip), and the
// exact comparisons made false dependencies of two of its readers: an EIP-7702 transaction went
// strict for every field of every account (its authorities are recovered inside the execution),
// and a transaction from the beneficiary itself -- builders send at the end of their blocks --
// compared its own balance exactly, though the one thing its execution asks of that balance is
// its validation's sufficiency question. --reuse-per-field compares a balance only where the
// code observed it (BALANCE, SELFBALANCE, a SELFDESTRUCT's recipient) and asks the sender's
// balance the validation's question (did it cover gas_limit * max fee + value, + the blob fees?)
// instead; the EIP-7702 authority nonces and every exact read stay exact.

secp256k1_context* signing_ctx() {
    static secp256k1_context* ctx = secp256k1_context_create(SECP256K1_CONTEXT_NONE);
    return ctx;
}

//! Signs `hash` with `key` (test-only: the node itself never signs).
struct AuthSig {
    uint8_t y_parity{0};
    intx::uint256 r{};
    intx::uint256 s{};
};

AuthSig sign_hash(const std::array<uint8_t, 32>& key, const bytes32& hash) {
    secp256k1_ecdsa_recoverable_signature sig;
    REQUIRE(secp256k1_ecdsa_sign_recoverable(signing_ctx(), &sig, hash.bytes, key.data(), nullptr, nullptr) == 1);
    std::array<uint8_t, 64> raw{};
    int recid = 0;
    REQUIRE(secp256k1_ecdsa_recoverable_signature_serialize_compact(signing_ctx(), raw.data(), &recid, &sig) == 1);
    REQUIRE((recid == 0 || recid == 1));
    return AuthSig{recid == 1 ? uint8_t{1} : uint8_t{0},
                   intx::be::unsafe::load<uint256>(raw.data()),
                   intx::be::unsafe::load<uint256>(raw.data() + 32)};
}

//! The address `key` signs for: the authority of an authorization signed with it.
address authority_of(const std::array<uint8_t, 32>& key) {
    secp256k1_pubkey pk;
    REQUIRE(secp256k1_ec_pubkey_create(signing_ctx(), &pk, key.data()) == 1);
    uint8_t ser[65];
    size_t len = sizeof ser;
    REQUIRE(secp256k1_ec_pubkey_serialize(signing_ctx(), ser, &len, &pk, SECP256K1_EC_UNCOMPRESSED) == 1);
    const auto a = evmone::crypto::secp256k1::to_address(std::span<const uint8_t, 64>{&ser[1], 64});
    address out{};
    std::memcpy(out.bytes, a.bytes, sizeof out.bytes);
    return out;
}

//! keccak256(0x05 || rlp([chain_id, address, nonce])): what an EIP-7702 authorization is signed over.
//! The scalars are RLP'd as evmone's encoder writes them (leading zeros trimmed; a zero is the
//! empty string), so the signature made over this hash recovers to `authority_of(authority_key)`.
bytes32 auth_signing_hash(intx::uint256 chain_id, const address& addr, uint64_t nonce) {
    Bytes body;
    const auto scalar = [&body](const intx::uint256& v) {
        uint8_t tmp[32];
        intx::be::unsafe::store(tmp, v);
        uint8_t* first = tmp;
        while (first < tmp + 32 && *first == 0) ++first;  // the leading zeros are trimmed
        const size_t n = static_cast<size_t>(tmp + 32 - first);
        if (n == 0) {
            body.push_back(0x80);  // a zero is the empty string
        } else if (n == 1 && *first < 0x80) {
            body.push_back(*first);
        } else {
            body.push_back(static_cast<uint8_t>(0x80 + n));
            body.insert(body.end(), first, tmp + 32);
        }
    };
    scalar(chain_id);
    body.push_back(static_cast<uint8_t>(0x80 + sizeof(addr.bytes)));
    body.insert(body.end(), addr.bytes, addr.bytes + sizeof(addr.bytes));
    scalar(uint256{nonce});
    Bytes preimage{uint8_t{0x05}};
    preimage.push_back(static_cast<uint8_t>(0xc0 + body.size()));
    preimage.insert(preimage.end(), body.begin(), body.end());
    return std::bit_cast<bytes32>(silkworm::keccak256(preimage));
}

//! An authorization whose signature recovers to nobody: the transaction carries it (the gas is
//! charged) and the execution skips it, as a mainnet one does when its signer is unknown here.
silkworm::Authorization unusable_authorization() {
    return silkworm::Authorization{.chain_id = uint256{1}, .address = addr_of(12), .nonce = 0,
                                   .y_parity = 0, .r = uint256{0}, .s = uint256{1}};
}

//! A signed authorization: from its `nonce` on, `authority` may run the code of `addr`.
silkworm::Authorization signed_authorization(const std::array<uint8_t, 32>& authority_key, const address& addr,
                                             uint64_t nonce) {
    const AuthSig sig = sign_hash(authority_key, auth_signing_hash(uint256{1}, addr, nonce));
    return silkworm::Authorization{.chain_id = uint256{1}, .address = addr, .nonce = nonce,
                                   .y_parity = sig.y_parity, .r = sig.r, .s = sig.s};
}

//! The block the per-field flag is about: tx0 tips the beneficiary (its fee and a payment),
//! tx1 is the reader whose comparisons are being asked about.
enum class ObservedCase { kType4NoRead, kType4BalanceRead, kSenderBalanceRead, kSelfBalanceRead };

Scenario observed_case(ObservedCase k, const char* name) {
    Scenario sc;
    sc.name = std::string{"observed only: "} + name;
    const address s0 = addr_of(1), s1 = addr_of(30), e1 = eoa_addr(1), observer = addr_of(10),
                  watcher = addr_of(11), selfer = addr_of(13);
    sc.parent[s0] = eoa(rich());
    sc.parent[s1] = eoa(rich());
    sc.parent[sc.coinbase] = eoa(1'000);
    sc.parent[e1] = eoa(1);
    if (k == ObservedCase::kType4BalanceRead)
        sc.parent[observer] = contract(Asm{}.op(COINBASE).op(BALANCE).push(1).op(SSTORE).op(STOP).build());
    if (k == ObservedCase::kSenderBalanceRead)
        sc.parent[watcher] = contract(Asm{}.push_addr(s1).op(BALANCE).push(1).op(SSTORE).op(STOP).build());
    if (k == ObservedCase::kSelfBalanceRead)
        sc.parent[selfer] = contract(Asm{}.op(SELFBALANCE).push(1).op(SSTORE).op(STOP).build(), uint256{100});
    switch (k) {
        case ObservedCase::kType4NoRead:
            sc.add({.from = s0, .to = sc.coinbase, .value = 5, .worker = 0});
            sc.add({.from = s1, .to = e1, .value = 1, .worker = 1}, {unusable_authorization()});
            break;
        case ObservedCase::kType4BalanceRead:
            sc.add({.from = s0, .to = sc.coinbase, .value = 5, .worker = 0});
            sc.add({.from = s1, .to = observer, .worker = 1}, {unusable_authorization()});
            break;
        case ObservedCase::kSenderBalanceRead:
            sc.add({.from = s0, .to = s1, .value = 7, .worker = 0});  // s1's balance moves before tx1
            sc.add({.from = s1, .to = watcher, .worker = 1});
            break;
        case ObservedCase::kSelfBalanceRead:
            sc.add({.from = s0, .to = selfer, .value = 7, .worker = 0});
            sc.add({.from = s1, .to = selfer, .worker = 1});
            break;
    }
    return sc;
}

TEST_CASE("Reuse: a field is compared only where the transaction observed it", "[execution][reuse][directed]") {
    struct Case {
        ObservedCase kind;
        const char* name;
        Expect on;  // under --reuse-per-field; off, the rules are as they were
    };
    const Case cases[] = {
        // The EIP-7702 transaction reads no balance: per-field rebases the beneficiary's
        // balance (with the tips of the transaction before it) and thresholds the sender's.
        {ObservedCase::kType4NoRead, "an EIP-7702 transaction reads no balance", {2, 2, 0}},
        // ...and the ones the code reads exactly stay exact, whoever holds the balance.
        {ObservedCase::kType4BalanceRead, "an EIP-7702 transaction BALANCE-reads the beneficiary", {2, 1, 1}},
        {ObservedCase::kSenderBalanceRead, "the code BALANCE-reads the sender, which was paid", {2, 1, 1}},
        {ObservedCase::kSelfBalanceRead, "the code SELFBALANCEs, and was paid", {2, 1, 1}},
    };
    for (const auto& c : cases) {
        DYNAMIC_SECTION(c.name) {
            const Scenario sc = observed_case(c.kind, c.name);
            const Verdict off = check(sc);
            require_sound(sc, off, Expect{2, 1, 1});  // the exact rules conflict on the tips
            const Verdict on = check(sc, Pass{.per_field = true});
            require_sound(sc, on, c.on);
        }
    }

    // The authority's nonce stays exact under per-field: whether an authorization applies turns
    // on it, and the second transaction's was made for the nonce the first had already used. The
    // authority is delegated already, so its code is the same designation the second
    // authorization would write and the nonce is the field that moved.
    DYNAMIC_SECTION("an EIP-7702 authority's nonce is still exact") {
        const std::array<uint8_t, 32> auth_key{0xa1, 0x01, 0x12, 0x7a, 0x33, 0x91, 0x0c, 0x2b,
                                               0x44, 0x5d, 0x6e, 0x08, 0x79, 0x8a, 0x9b, 0xac,
                                               0xbd, 0xce, 0xdf, 0xe0, 0xf1, 0x02, 0x13, 0x24,
                                               0x35, 0x46, 0x57, 0x68, 0x79, 0x8a, 0x9b, 0x71};
        const address authority = authority_of(auth_key);
        const address delegate = addr_of(14);
        Scenario sc;
        sc.name = "observed only: the authority's nonce";
        const address s0 = addr_of(1), s1 = addr_of(30), e0 = eoa_addr(0), e1 = eoa_addr(1);
        sc.parent[s0] = eoa(rich());
        sc.parent[s1] = eoa(rich());
        sc.parent[sc.coinbase] = eoa(1'000);
        sc.parent[e0] = eoa(1);
        sc.parent[e1] = eoa(1);
        sc.parent[authority] = delegated_to(delegate);  // designated, at its nonce 1
        sc.add({.from = s0, .to = e0, .value = 1, .worker = 0}, {signed_authorization(auth_key, delegate, 1)});
        sc.add({.from = s1, .to = e1, .value = 1, .worker = 1}, {signed_authorization(auth_key, delegate, 1)});
        const Verdict v = check(sc, Pass{.per_field = true});
        require_sound(sc, v, Expect{2, 1, 1});
        // The second transaction's capture was made for the authority at its nonce 1; the first
        // transaction left it at 2. What conflicted is the nonce, not a relaxed field.
        INFO("conflicts:" << conflicts_of(v.stats));
        bool nonce_conflict = false;
        for (const auto& [key, n] : v.stats.conflict_keys) {
            if (key.find(":nonce") != std::string::npos) nonce_conflict = true;
        }
        CHECK(nonce_conflict);
    }

    // The prediction asks the same question of the version map's state: an EIP-7702 transaction
    // whose only stale field was the beneficiary's balance is no longer a predicted conflict,
    // and the second round does not run it.
    DYNAMIC_SECTION("the prediction marks none of it") {
        const Scenario sc = observed_case(ObservedCase::kType4NoRead, "prediction");
        const Verdict off = check(sc, Pass{.respec = Round2::kBefore});
        REQUIRE(off.respec.predicted == 1);  // strict: the tips predict it
        REQUIRE(off.stats.conflict == 0);    // ...and the second capture it runs holds
        const Verdict on = check(sc, Pass{.per_field = true, .respec = Round2::kBefore});
        REQUIRE(on.respec.predicted == 0);
        REQUIRE(on.respec.run == 0);
        require_sound(sc, on, Expect{2, 2, 0});
    }

    // The beneficiary's own cases through the per-field flag: what the code observed stays as it
    // was, and the beneficiary's own transaction -- its sender's balance grew by the earlier
    // tips -- is now asked the validation's question, which the tips only answer more.
    DYNAMIC_SECTION("the beneficiary's cases under the flag") {
        const struct {
            CoinbaseCase kind;
            const char* name;
            Expect expect;  // per-field, instead of the {2, 1, 1} the exact rules give kSends
        } cases2[] = {
            {CoinbaseCase::kFeesOnly, "only fees and a payment", {6, 6, 0}},
            {CoinbaseCase::kObservedAfterFees, "BALANCE(COINBASE) after another transaction's fee", {2, 1, 1}},
            {CoinbaseCase::kObservedFirst, "BALANCE(COINBASE) before any fee", {2, 2, 0}},
            {CoinbaseCase::kSends, "the beneficiary sends a transaction", {2, 2, 0}},
            {CoinbaseCase::kAbsent, "the beneficiary is created by the first fee", {3, 1, 2}},
        };
        for (const auto& c : cases2) {
            DYNAMIC_SECTION(c.name) {
                const Scenario sc = coinbase_case(c.kind, c.name);
                const Verdict v = check(sc, Pass{.per_field = true});
                require_sound(sc, v, c.expect);
                // In shadow mode the pass executes for real whatever the check applies: a
                // capture held by the relaxed rules must have produced the same execution.
                const Verdict sh = check(sc, Pass{.mode = Mode::kShadow, .per_field = true});
                INFO(sc.name << " in shadow mode:" << sh.problems);
                CHECK(sh.problems.empty());
                CHECK(sh.stats.valid == c.expect.applied);
            }
        }
    }
}

// ---- directed cases: value thresholds --------------------------------------------------------
//
// A value-carrying CALL asks whether the caller's balance covers the value, not what it is: the
// answer is re-asked of the balance the state holds now, adjusted by what the transaction had
// spent before the check. The boundary is balance == value.

struct ThresholdCase {
    const char* name;
    uint64_t balance;      // the payer's, in the parent state
    uint64_t funded;       // sent to the payer with tx0
    uint64_t first_pays;   // what tx0 has it pay out
    uint64_t pays[2];      // what tx1 has it pay out, one CALL each
    bool holds;            // whether tx1's answers are the same as in the parent state
};

Bytes calldata_of(uint64_t first, uint64_t second) {
    Bytes d;
    for (const uint64_t v : {first, second}) d.append(word(v).bytes, sizeof(bytes32::bytes));
    return d;
}

Scenario threshold_case(const ThresholdCase& c) {
    Scenario sc;
    sc.name = std::string{"value threshold: "} + c.name;
    const address s0 = addr_of(1), s1 = addr_of(30), payer = addr_of(10), payee = addr_of(11);
    sc.parent[s0] = eoa(rich());
    sc.parent[s1] = eoa(rich());
    sc.parent[sc.coinbase] = eoa(1'000'000);
    sc.parent[payee] = eoa(1);  // exists and is not empty: no new-account gas to confuse the comparison
    Asm code;
    for (uint64_t k = 0; k < 2; ++k) {
        code.push(0).push(0).push(0).push(0).push(32 * k).op(CALLDATALOAD).push_addr(payee).op(GAS).op(CALL);
        code.push(0).push(0).op(LOG1);  // whether the payment succeeded, as a topic: in the receipt, not in storage the two share
    }
    code.op(STOP);
    sc.parent[payer] = contract(code.build(), c.balance);
    sc.add({.from = s0, .to = payer, .value = c.funded, .data = calldata_of(c.first_pays, 0), .worker = 0});
    sc.add({.from = s1, .to = payer, .data = calldata_of(c.pays[0], c.pays[1]), .worker = 1});
    return sc;
}

// ---- directed cases: an account that is created or funded earlier in the block ---------------
//
// Sending value to an account that does not exist, or is empty, costs the new-account gas; the
// speculative run charged it on the state it saw, and an earlier transaction may have changed it.

enum class FundedCase { kAbsent, kEmpty, kNonEmpty, kNeverFunded };

Scenario funded_case(FundedCase k, const char* name) {
    Scenario sc;
    sc.name = std::string{"account funded mid-block: "} + name;
    const address s0 = addr_of(1), s1 = addr_of(30), caller = addr_of(10), target = addr_of(11), other = eoa_addr(0);
    sc.parent[s0] = eoa(rich());
    sc.parent[s1] = eoa(rich());
    sc.parent[sc.coinbase] = eoa(1'000'000);
    sc.parent[other] = eoa(1);
    sc.parent[caller] = contract(Asm{}.call_to(target, 1).push(1).op(SSTORE).op(STOP).build(), 10);
    if (k == FundedCase::kEmpty) sc.parent[target] = eoa(0);
    if (k == FundedCase::kNonEmpty) sc.parent[target] = eoa(5);
    sc.add({.from = s0, .to = k == FundedCase::kNeverFunded ? other : target, .value = 1, .worker = 0});
    sc.add({.from = s1, .to = caller, .worker = 1});
    return sc;
}

// ---- directed cases: the serial pass's meter --------------------------------------------------
//
// check_meter holds every block's figures to the table's statistics, the captures, the witness and the backend. These cases
// add what only a block built for it can say: the exact number of keys each check asked for, and of the laps a transaction
// passed through, for a capture that held, one that failed and a transaction that had none.

//! tx0 pays `target`, which does not exist yet; tx1 calls a contract that pays it too, and its capture, made while the
//! account was absent, conflicts (it sees "exists" where it read "absent"); tx2 pays a third account.
Scenario meter_case() {
    Scenario sc = funded_case(FundedCase::kAbsent, "meter");
    sc.name = "serial meter: applied, conflicting and uncaptured transactions";
    sc.parent[addr_of(31)] = eoa(rich());
    sc.add({.from = addr_of(31), .to = eoa_addr(0), .value = 1, .worker = 2});
    return sc;
}

//! Two transactions call a contract that adds 1 to its slot 1: the second's capture saw the slot at 0, and conflicts in the
//! slot loop of its check, after the account loop has held.
Scenario slot_conflict_case() {
    Scenario sc;
    sc.name = "serial meter: a check that fails in its slot loop";
    const address counter = addr_of(10);
    sc.parent[addr_of(1)] = eoa(rich());
    sc.parent[addr_of(30)] = eoa(rich());
    sc.parent[sc.coinbase] = eoa(1'000'000);
    sc.parent[counter] = contract(Asm{}.push(1).op(SLOAD).push(1).op(ADD).push(1).op(SSTORE).op(STOP).build());
    sc.add({.from = addr_of(1), .to = counter, .worker = 0});
    sc.add({.from = addr_of(30), .to = counter, .worker = 1});
    return sc;
}

}  // namespace

TEST_CASE("Reuse: a CREATE in a frame that reverts depends on the creator's nonce", "[execution][reuse][directed]") {
    const CreateCase cases[] = {
        {"nothing escapes, only the witness shows it", Leak::kNothing, false, false, true},
        {"the address escapes into storage", Leak::kAddress, false, false, true},
        {"the addresses exist and show their balance", Leak::kBalance, true, false, true},
        {"the whole transaction reverts", Leak::kNothing, false, true, true},
        {"control: no earlier CREATE, so the capture is reused", Leak::kAddress, false, false, false},
    };
    for (const auto& c : cases) {
        DYNAMIC_SECTION(c.name) {
            const Scenario sc = create_in_reverted_frame(c);
            const Verdict v = check(sc);
            // tx0 raises the factory's nonce, tx1's capture was made before it: it may not be applied.
            require_sound(sc, v, c.bump_first ? Expect{2, 1, 1} : Expect{1, 1, 0});
        }
    }
}

TEST_CASE("Reuse: code the analysis cache hides from a capture stays in the witness", "[execution][reuse][directed]") {
    const HiddenCodeCase cases[] = {
        {"EIP-7702 delegate, per-VM cache", kOsaka, true, false},
        {"EIP-7702 delegate, shared cache", kOsaka, true, true},
        {"callee before Prague, per-VM cache", kCancun, false, false},
        {"callee before Prague, shared cache", kCancun, false, true},
    };
    for (const auto& c : cases) {
        DYNAMIC_SECTION(c.name) {
            const SharedCacheScope scope{c.shared_cache};
            const Scenario sc = hidden_code_read(c);
            // tx1's capture conflicts (it saw Y poorer), tx0 and tx2 are applied.
            require_sound(sc, check(sc), Expect{3, 2, 1});
        }
    }
}

TEST_CASE("Reuse: the beneficiary's balance is a delta unless the transaction observed it", "[execution][reuse][directed]") {
    struct Case {
        CoinbaseCase kind;
        const char* name;
        Expect expect;
    };
    const Case cases[] = {
        {CoinbaseCase::kFeesOnly, "only fees and a payment: every capture is rebased", {6, 6, 0}},
        {CoinbaseCase::kObservedAfterFees, "BALANCE(COINBASE) after another transaction's fee", {2, 1, 1}},
        {CoinbaseCase::kObservedFirst, "BALANCE(COINBASE) before any fee", {2, 2, 0}},
        {CoinbaseCase::kSends, "the beneficiary sends a transaction", {2, 1, 1}},
        {CoinbaseCase::kAbsent, "the beneficiary is created by the first fee", {3, 1, 2}},
    };
    for (const auto& c : cases) {
        DYNAMIC_SECTION(c.name) {
            const Scenario sc = coinbase_case(c.kind, c.name);
            // The same captures through the apply pass and through shadow mode.
            const auto v = check_all(sc, {Pass{}, Pass{.mode = Mode::kShadow}});
            require_sound(sc, v[0], c.expect);
            INFO(sc.name << " in shadow mode:" << v[1].problems);
            CHECK(v[1].problems.empty());
            CHECK(v[1].stats.valid == c.expect.applied);
        }
    }
}

TEST_CASE("Reuse: a value-carrying call re-asks whether the balance still covers it", "[execution][reuse][directed]") {
    const ThresholdCase cases[] = {
        {"covered down to the last wei", 100, 0, 60, {40, 0}, true},
        {"one wei short", 100, 0, 60, {41, 0}, false},
        {"second payment still covered", 100, 0, 5, {30, 60}, true},
        {"second payment no longer covered", 100, 0, 20, {30, 60}, false},
        {"funded mid-block: the payment now goes through", 30, 50, 0, {50, 0}, false},
        {"funded mid-block, still short", 30, 10, 0, {50, 0}, true},
    };
    for (const auto& c : cases) {
        DYNAMIC_SECTION(c.name) {
            const Scenario sc = threshold_case(c);
            require_sound(sc, check(sc), c.holds ? Expect{2, 2, 0} : Expect{2, 1, 1});
        }
    }
}

TEST_CASE("Reuse: an account that an earlier transaction created or funded", "[execution][reuse][directed]") {
    struct Case {
        FundedCase kind;
        const char* name;
        Expect expect;
    };
    const Case cases[] = {
        {FundedCase::kAbsent, "absent in the parent state: the new-account gas is gone", {2, 1, 1}},
        {FundedCase::kEmpty, "present but empty: it is not empty any more", {2, 1, 1}},
        {FundedCase::kNonEmpty, "present and not empty: a plain delta", {2, 2, 0}},
        {FundedCase::kNeverFunded, "control: not funded, so the capture is reused", {2, 2, 0}},
    };
    for (const auto& c : cases) {
        DYNAMIC_SECTION(c.name) {
            const Scenario sc = funded_case(c.kind, c.name);
            require_sound(sc, check(sc), c.expect);
        }
    }
}

TEST_CASE("Reuse: shadow mode compares the keys read, not only the results", "[execution][reuse][directed]") {
    const Scenario sc = hidden_code_read({"EIP-7702 delegate", kOsaka, true, false});
    SECTION("complete captures raise no alarm") {
        const Verdict v = check(sc, Pass{.mode = Mode::kShadow});
        require_sound(sc, v, Expect{3, 0, 1});
        CHECK(v.stats.valid == 2);
        CHECK(v.stats.mismatch == 0);
    }
    SECTION("a capture that lacks a code read is a mismatch") {
        // tx2 ran the delegate's code: take that read out of its capture.
        const Verdict v = check(sc, Pass{.mode = Mode::kShadow, .tamper = [](Captures& caps) { drop_code_read(caps, 2, addr_of(11)); }});
        REQUIRE_FALSE(v.skipped);
        CHECK(v.stats.valid == 2);
        CHECK(v.stats.mismatch == 1);
        CHECK(v.stats.first_mismatch.find("tx 2") != std::string::npos);
    }
}

TEST_CASE("Reuse: the comparison sees a capture that should not have been applied", "[execution][reuse][directed]") {
    SECTION("a result that differs") {
        // Without its observations a capture always holds: tx1 of the case where the address of a
        // CREATE escapes is then applied with the address it derived from nonce 1.
        const Scenario sc = create_in_reverted_frame({"tampered", Leak::kAddress, false, false, true});
        const Verdict v = check(sc, Pass{.tamper = [](Captures& caps) {
            caps[1]->accounts.clear();
            caps[1]->slots.clear();
        }});
        REQUIRE_FALSE(v.skipped);
        CHECK(v.stats.applied == 2);
        CHECK_FALSE(v.problems.empty());
    }
    SECTION("a witness that lacks code") {
        const Scenario sc = hidden_code_read({"EIP-7702 delegate", kOsaka, true, false});
        const Verdict v = check(sc, Pass{.tamper = [](Captures& caps) { drop_code_read(caps, 2, addr_of(11)); }});
        REQUIRE_FALSE(v.skipped);
        CHECK(v.stats.applied == 2);
        CHECK(v.problems.find("witness lacks code") != std::string::npos);
    }
}

TEST_CASE("Reuse: the serial pass's meter counts what each lap did", "[execution][reuse][directed][meter]") {
    const Scenario sc = meter_case();
    const address s0 = addr_of(1), s1 = addr_of(30), target = addr_of(11);
    // tx2 loses its capture: it is executed without one.
    const auto drop_tx2 = [](Captures& caps) { caps[2].reset(); };

    DYNAMIC_SECTION("applying captures") {
        const Verdict v = check(sc, Pass{.tamper = drop_tx2, .keep_captures = true});
        require_sound(sc, v, Expect{2, 1, 1});  // and every figure agrees with check_meter
        const SerialStats& s = v.ser;
        // A lap per transaction up to the capture, then the path each took.
        CHECK(s[SerialStats::kValidate].n == 3);
        CHECK(s[SerialStats::kWait].n == 3);
        CHECK(s[SerialStats::kAcc].n == 2);   // tx0 and tx1 were checked; tx1 failed in the account loop, so
        CHECK(s[SerialStats::kSlot].n == 1);  // only tx0 went on to the slot loop
        CHECK(s[SerialStats::kCode].n == 1);  // and to the code reads, and was applied:
        CHECK(s[SerialStats::kRebase].n == 1);
        CHECK(s[SerialStats::kReceipt].n == 1);
        CHECK(s[SerialStats::kApply].n == 1);
        CHECK(s[SerialStats::kDrop].n == 1);
        CHECK(s[SerialStats::kReexec].n == 1);  // tx1 was executed again, tx2 (no capture) for the first time
        CHECK(s[SerialStats::kNocap].n == 1);
        CHECK(s[SerialStats::kShadow].n == 0);

        // The keys the checks asked for: all of tx0's, and tx1's up to the account that is not absent any more.
        REQUIRE(v.caps[0].has_value());
        REQUIRE(v.caps[1].has_value());
        CHECK_FALSE(v.caps[2].has_value());
        const TxCapture& c0 = *v.caps[0];
        const TxCapture& c1 = *v.caps[1];
        const auto failed = std::find_if(c1.accounts.begin(), c1.accounts.end(), [&](const auto& r) { return r.addr == target; });
        REQUIRE(failed != c1.accounts.end());
        const size_t failed_at = static_cast<size_t>(failed - c1.accounts.begin()) + 1;
        CHECK(s.keys[BackendReads::kAccount] == c0.accounts.size() + failed_at);
        CHECK(s.keys[BackendReads::kSlot] == c0.slots.size());
        CHECK(s.keys[BackendReads::kCode] == c0.codes.size());

        // The first touches: validate_transaction reads each sender, which no check asks for again; the loop
        // finds what is not in the state yet, once each.
        CHECK(s[SerialStats::kValidate].first_total() == 3);
        std::set<address> seen{s0};
        size_t first = 0;
        for (const auto& r : c0.accounts) {
            if (seen.insert(r.addr).second) ++first;
        }
        seen.insert(s1);
        for (size_t i = 0; i < failed_at; ++i) {
            if (seen.insert(c1.accounts[i].addr).second) ++first;
        }
        CHECK(s[SerialStats::kAcc].first[BackendReads::kAccount] == first);
        CHECK(s[SerialStats::kAcc].first_total() == first);
        CHECK(s[SerialStats::kNocap].first[BackendReads::kAccount] >= 1);  // tx2's recipient: nothing has read it
        // ...and the meter priced each read at what the backend said.
        CHECK(s[SerialStats::kValidate].wait_ns == 3 * CountingBackend::kReadNs);
        CHECK(s[SerialStats::kAcc].wait_ns == first * CountingBackend::kReadNs);
        CHECK(s[SerialStats::kLoop].first_total() <= s[SerialStats::kBlock].first_total());
    }

    SECTION("shadow mode runs the transaction beside the capture that held") {
        const Verdict v = check(sc, Pass{.mode = Mode::kShadow, .tamper = drop_tx2});
        require_sound(sc, v, Expect{2, 0, 1});
        const SerialStats& s = v.ser;
        CHECK(s[SerialStats::kShadow].n == 1);
        CHECK(s[SerialStats::kRebase].n == 1);
        CHECK(s[SerialStats::kDrop].n == 1);
        CHECK(s[SerialStats::kReceipt].n == 0);
        CHECK(s[SerialStats::kApply].n == 0);
        CHECK(s[SerialStats::kReexec].n == 1);
        CHECK(s[SerialStats::kNocap].n == 1);
    }
    SECTION("no captures at all") {
        const Verdict v = check(sc, Pass{.tamper = [](Captures& caps) { for (auto& c : caps) c.reset(); }});
        require_sound(sc, v, Expect{0, 0, 0});
        const SerialStats& s = v.ser;
        CHECK(s[SerialStats::kNocap].n == 3);
        CHECK(s[SerialStats::kAcc].n == 0);
        CHECK(s.keys[BackendReads::kAccount] == 0);
        CHECK(s[SerialStats::kNocap].first_total() > 0);  // the executions read everything for the first time
    }
    SECTION("the meter off changes nothing and records nothing") {
        const auto v = check_all(sc, {Pass{.tamper = drop_tx2}, Pass{.tamper = drop_tx2, .meter = false}});
        require_sound(sc, v[0], Expect{2, 1, 1});
        require_sound(sc, v[1], Expect{2, 1, 1});  // the same results as the plain run, with the same statistics
        CHECK(v[0].ser[SerialStats::kBlock].n == 1);
        CHECK(v[1].ser.laps_ns() == 0);
        CHECK(v[1].ser[SerialStats::kBlock].n == 0);
        CHECK(v[1].ser.keys[BackendReads::kAccount] == 0);
    }
}

TEST_CASE("Reuse: a check that fails in its slot loop charges the loops it went through", "[execution][reuse][directed][meter]") {
    const Scenario sc = slot_conflict_case();
    const Verdict v = check(sc, Pass{.keep_captures = true});
    require_sound(sc, v, Expect{2, 1, 1});
    const SerialStats& s = v.ser;
    REQUIRE(v.caps[0].has_value());
    REQUIRE(v.caps[1].has_value());
    const TxCapture& c0 = *v.caps[0];
    const TxCapture& c1 = *v.caps[1];
    CHECK(s[SerialStats::kAcc].n == 2);  // both checks went through the account loop,
    CHECK(s[SerialStats::kSlot].n == 2);  // and both into the slot loop,
    CHECK(s[SerialStats::kCode].n == 1);  // but the second never got to the code reads.
    CHECK(s[SerialStats::kReexec].n == 1);
    // tx1's check asked for all its accounts, and for its slots up to the first that is not what it saw (slot 1: tx0 wrote it).
    const auto failed = std::find_if(c1.slots.begin(), c1.slots.end(), [&](const auto& r) { return r.key == word(1); });
    REQUIRE(failed != c1.slots.end());
    CHECK(s.keys[BackendReads::kAccount] == c0.accounts.size() + c1.accounts.size());
    CHECK(s.keys[BackendReads::kSlot] == c0.slots.size() + static_cast<size_t>(failed - c1.slots.begin()) + 1);
    CHECK(s.keys[BackendReads::kCode] == c0.codes.size());
    CHECK(s[SerialStats::kSlot].first[BackendReads::kSlot] == s[SerialStats::kSlot].first_total());  // the slot loop read slots
    CHECK(s[SerialStats::kSlot].first[BackendReads::kSlot] >= 1);  // slot 1, first asked for by tx0's check
    CHECK(s[SerialStats::kCode].first[BackendReads::kCode] == 1);  // the counter's code, replayed by tx0's check
}

// ---- directed case: a refused check's probes leave nothing behind -------------
//
// A contract that reads an account only while its slot 0 is non-zero, and a
// first transaction that clears the slot. The second transaction's capture was
// made with the slot still one, so its check probes the cold account before
// the slot comparison refuses the capture -- and what the check's probes once
// noted there stayed in the witness and the BAL as an account the execution
// never reads: the BAL/witness nondeterminism of 2026-11-26, whose phantom set
// varies with which captures conflict. The check asks through the state's
// peek, and only a capture that holds and is applied commits its probes, so
// the block's witness and BAL are what the plain run's are.

TEST_CASE("Reuse: a check that fails after probing an account the execution never reads leaves nothing behind",
          "[execution][reuse][directed]") {
    const address gated = addr_of(50);
    const address cold = addr_of(40);
    Scenario sc;
    sc.name = "a refused check's probes leave nothing behind";
    sc.parent[addr_of(1)] = eoa(rich());
    sc.parent[addr_of(30)] = eoa(rich());
    sc.parent[sc.coinbase] = eoa(1'000'000);
    sc.parent[cold] = eoa(123);
    Acct reader = contract([&] {
        Asm a;
        const Asm::Label body = a.label(), end = a.label();
        a.op(CALLDATASIZE).op(ISZERO).jumpi(body);  // no calldata: the read
        a.push(0).op(CALLDATALOAD);                 // calldata: slot 0 := its first word
        a.push(0);
        a.op(SSTORE);
        a.jump(end);
        a.place(body);
        a.push(0).op(SLOAD).op(ISZERO).jumpi(end);  // read the cold account while slot 0 is non-zero
        a.push_addr(cold).op(BALANCE).op(POP);
        a.place(end);
        a.op(STOP);
        return a.build();
    }());
    reader.storage[word(0)] = word(1);
    sc.parent[gated] = std::move(reader);
    sc.add({.from = addr_of(1), .to = gated, .data = bytes_of({0}), .worker = 0});  // slot 0 := 0
    sc.add({.from = addr_of(30), .to = gated, .data = {}, .worker = 1});            // its capture reads `cold`; its check refuses on the slot

    const Verdict v = check(sc, Pass{.keep_captures = true});
    REQUIRE_FALSE(v.skipped);
    CHECK(v.stats.ready == 2);
    CHECK(v.stats.applied == 1);
    CHECK(v.stats.conflict == 1);
    REQUIRE(v.stats.first_conflict == 1);  // the second transaction's
    {
        // The refusal came from the slot loop: the account loop, `cold`
        // included, was already asked for -- the probe that must leave nothing.
        bool slot_conflict = false;
        for (const auto& [key, n] : v.stats.conflict_keys) slot_conflict |= key.starts_with("S:");
        CHECK(slot_conflict);
    }
    REQUIRE(v.caps[1].has_value());
    CHECK(std::any_of(v.caps[1]->accounts.begin(), v.caps[1]->accounts.end(),
                      [&](const auto& r) { return r.addr == cold; }));  // the check probed it, and refused after
    INFO(sc.name << ":" << v.problems << conflicts_of(v.stats));
    CHECK(v.problems.empty());
    {
        INFO(sc.name << ": the reuse run also read " << v.extra_reads);
        CHECK(v.extra_reads.empty());
    }
    // The execution that runs never reads `cold`, and the refused check's
    // probe of it is dropped whole: the block's BAL and witness account sets
    // are the plain run's.
    CHECK_FALSE(v.plain_bal.contains(cold));
    CHECK(v.bal == v.plain_bal);
}

TEST_CASE("Reuse: random blocks give the plain run's result, state and witness", "[execution][reuse][campaign]") {
    // Blocks that failed before the fixes of the review, found by running the generator over
    // 100,000 blocks of a seed on the code as it was: each left a gap in the witness (the absent
    // account that a CREATE reads, derived by the capture from another nonce). One block each here,
    // replayed exactly. A block that fails in the campaign is named by its seed and iteration: add
    // it here to keep it.
    const Campaign pinned[] = {
        {.name = "pinned", .seed = 11, .first = 9264, .count = 1, .txs = 19},
        {.name = "pinned", .seed = 11, .first = 21157, .count = 1, .txs = 16},
        {.name = "pinned", .seed = 11, .first = 28319, .count = 1, .txs = 9},
        {.name = "pinned", .seed = 11, .first = 56948, .count = 1, .txs = 10},
        {.name = "pinned, before Prague", .seed = 15, .first = 25272, .count = 1, .options = {.timestamp = kCancun}, .txs = 10},
    };
    std::vector<Campaign> campaigns = {
        {.name = "structured contracts", .seed = 11, .first = 0, .count = 1200},
        {.name = "byte-soup contracts", .seed = 12, .first = 0, .count = 500, .options = {.soup = true}},
        {.name = "before Prague", .seed = 15, .first = 0, .count = 600, .options = {.timestamp = kCancun}},
        {.name = "no system contracts", .seed = 13, .first = 0, .count = 300, .options = {.system_contracts = false}},
        {.name = "per-field", .seed = 16, .first = 0, .count = 400, .per_field = true},
    };
    campaigns.insert(campaigns.end(), std::begin(pinned), std::end(pinned));

    for (auto c : campaigns) {
        if (!silkworm::test::soak_entry(c.seed, c.first, c.count, c.txs != 0)) continue;  // a replay skips the pinned
        DYNAMIC_SECTION(c.name << " (seed " << c.seed << ", from " << c.first << ")") {
            const Report rep = run_campaign(c);
            INFO(rep.blocks << " blocks, " << rep.skipped << " rejected by the plain run, " << rep.txs << " transactions, " << rep.applied
                            << " applied, " << rep.conflicts << " conflicted");
            for (const auto& f : rep.failures) INFO(f);
            CHECK(rep.bad == 0);
            // Blocks that never reach the comparison, or reuse that never applies or never conflicts, test nothing.
            if (!silkworm::test::soak().replay) CHECK(rep.skipped * 10 <= rep.blocks);
            if (c.txs != 0) CHECK(rep.txs == c.txs);  // else the generator has drifted: re-pin
            if (c.count > 1) {
                CHECK(rep.applied > rep.txs / 4);
                CHECK(rep.conflicts > rep.txs / 20);
                CHECK(rep.shadow_valid > 0);
            }
        }
    }
}

// ---- the re-speculation (respec.hpp) ---------------------------------------------------------
//
// A transaction whose first capture the serial pass will find stale is run again, on other threads, against the state that the
// earlier transactions are predicted to leave, and the serial pass tries that second capture first. Nothing about what the serial
// pass applies depends on how the second capture was made: it is checked like a first one. What these tests hold the machinery to
// is therefore of two kinds.
//   Soundness: every block, with second captures made before the serial pass or beside it, in apply mode and in shadow mode, ends
//   with the plain run's receipts, state and witness (and in shadow mode reports no mismatch: the second capture's diff, receipt and
//   read set are those of a real execution).
//   Usefulness: the version map is what applying the first captures one after another gives (the reference is the real
//   DirectState and the real rebased_diff), the prediction is the serial pass's own check made on that state, and a chain of
//   transfers to one hot token balance is resolved as far as the second round can know the balance it reads.

namespace {

using silkworm::kEmptyRoot;

bytes32 slot_of_balance(const address& holder) {
    // keccak256(pad32(holder) . pad32(0)): where the token keeps a holder's balance (a mapping at slot 0)
    uint8_t buf[64]{};
    std::memcpy(buf + 12, holder.bytes, sizeof holder.bytes);
    return std::bit_cast<bytes32>(silkworm::keccak256(ByteView{buf, sizeof buf}));
}

//! An ERC-20 as the EVM runs it, in two entry points chosen by the calldata's size: transfer(to, amount) of 64 bytes (from the
//! caller) and pull(from, to, amount) of 96 (from anyone: a test token has no allowances). The sender's balance slot and the
//! recipient's are read and written (a revert if the sender's is too low), and one log. Nothing else: the hot slot of a block is
//! the recipient's.
Bytes token_code() {
    Asm a;
    const Asm::Label pull = a.label(), body = a.label(), revert = a.label();
    a.op(CALLDATASIZE).push(96).op(EQ).jumpi(pull);
    a.op(0x33).push(0x80).op(MSTORE);                 // from = caller
    a.push(0).op(CALLDATALOAD).push(0xa0).op(MSTORE);   // to
    a.push(32).op(CALLDATALOAD).push(0xc0).op(MSTORE);  // amount
    a.jump(body);
    a.place(pull);
    a.push(0).op(CALLDATALOAD).push(0x80).op(MSTORE);
    a.push(32).op(CALLDATALOAD).push(0xa0).op(MSTORE);
    a.push(64).op(CALLDATALOAD).push(0xc0).op(MSTORE);
    a.place(body);
    a.push(0x80).op(MLOAD).push(0).op(MSTORE);        // memory[0] = from; memory[32] stays 0: the mapping's slot
    a.push(64).push(0).op(0x20);                      // KECCAK256: the sender's balance slot       [sf]
    a.op(DUP1).op(SLOAD);                             //                                              [sf, bf]
    a.push(0xc0).op(MLOAD);                           //                                              [sf, bf, amt]
    a.op(0x81).op(0x81).op(GT).jumpi(revert);         // revert if amt > bf
    a.op(SWAP1).op(0x81).op(SWAP1).op(SUB);           //                                              [sf, amt, bf - amt]
    a.op(0x82).op(SSTORE);                            // balances[from] -= amt                        [sf, amt]
    a.push(0xa0).op(MLOAD).push(0).op(MSTORE);        // memory[0] = to
    a.push(64).push(0).op(0x20);                      // the recipient's balance slot                 [sf, amt, st]
    a.op(DUP1).op(SLOAD);                             //                                              [sf, amt, st, bt]
    a.op(0x82).op(ADD);                               //                                              [sf, amt, st, bt + amt]
    a.op(SWAP1).op(SSTORE);                           // balances[to] += amt                          [sf, amt]
    a.push(0).op(MSTORE);                             // memory[0] = amt                              [sf]
    a.push(0x77).push(32).push(0).op(LOG1);
    a.op(STOP);
    a.place(revert);
    a.push(0).push(0).op(REVERT);
    return a.build();
}

Bytes word_bytes(uint64_t v) {
    const bytes32 w = word(v);
    return Bytes{w.bytes, 32};
}

Bytes transfer_data(const address& to, uint64_t amount) {
    Bytes d(64, uint8_t{0});
    std::memcpy(d.data() + 12, to.bytes, sizeof to.bytes);
    const bytes32 w = word(amount);
    std::memcpy(d.data() + 32, w.bytes, 32);
    return d;
}

constexpr address kToken = addr_of(60);
constexpr uint64_t kStartBalance = 1'000'000;

//! `senders` holders of the token, each with a balance of its own and its own worker, and a block in which every one of them pays
//! `amount` to a recipient: recipients[i % recipients.size()] for the i-th sender.
Scenario token_block(size_t senders, const std::vector<address>& recipients, uint64_t amount = 10, size_t heavy = SIZE_MAX) {
    Scenario sc;
    sc.name = "token transfers: " + std::to_string(senders) + " senders, " + std::to_string(recipients.size()) + " recipients";
    sc.coinbase = addr_of(2);
    sc.parent[sc.coinbase] = eoa(1'000'000);
    Acct token = contract(token_code());
    for (const address& r : recipients) token.storage[slot_of_balance(r)] = word(5);  // non-zero: the same SSTORE gas for all
    for (size_t i = 0; i < senders; ++i) {
        const address s = addr_of(static_cast<uint8_t>(100 + i));
        sc.parent[s] = eoa(rich());
        token.storage[slot_of_balance(s)] = word(kStartBalance);
    }
    sc.parent[kToken] = std::move(token);
    for (size_t i = 0; i < senders; ++i) {
        const address s = addr_of(static_cast<uint8_t>(100 + i));
        // `heavy`: a transaction that declares more gas than a second capture is worth running again for (RespecRun::kMaxJobGas)
        const uint64_t gas = i == heavy ? 3'500'000 : 200'000;
        sc.add({.from = s, .to = kToken, .data = transfer_data(recipients[i % recipients.size()], amount + i), .gas_limit = gas, .worker = i});
    }
    return sc;
}

}  // namespace

TEST_CASE("Respec: the token contract the chain cases use moves balances", "[execution][respec][directed]") {
    // A test of the test: with one worker per transaction and no second round the block must end in the state the transfers imply
    // (the plain run is the reference of every comparison below, so a contract that did nothing would pass them all).
    const address recipient = addr_of(200);
    const Scenario sc = token_block(3, {recipient});
    const MemBackend backend{sc.parent};
    const auto rules = silkworm::protocol::rule_set_factory(silkworm::kMainnetConfig);
    Run plain = run_block(backend, make_block(sc, Seal{}), *rules, nullptr);
    REQUIRE(ran_every_transaction(plain.err));
    REQUIRE(plain.receipts.size() == 3);
    for (const auto& r : plain.receipts) {
        CHECK(r.success);
        CHECK(r.logs.size() == 1);
    }
    CHECK(plain.env->state().read_storage(kToken, slot_of_balance(recipient)) == word(5 + 10 + 11 + 12));
    CHECK(plain.env->state().read_storage(kToken, slot_of_balance(addr_of(100))) == word(kStartBalance - 10));
}

TEST_CASE("The re-exec classes: a slot conflict is R", "[execution][reuse][directed][meter]") {
    // The classes of M2 (counters only): R a failed check that is not the sender's nonce,
    // gap1 the failed observation IS the sender's nonce (the capture's nonce is behind
    // because the same sender's previous transaction wrote it -- the chain gap), "none"
    // `missing`, L the awaited mark (unit-tested below). The gap1 end-to-end is not
    // reproducible in this rig: its speculate() validates every transaction against the
    // parent's account nonce, so the second tx of a chain gets no capture at all (it lands
    // in `missing`), while the node's pre_validate_transaction admits it and the serial
    // pass finds the nonce behind -- the classifier test below pins that path.
    const address hot = addr_of(200);
    const Scenario sc = token_block(2, {hot});  // the second capture reads the recipient's pre-payment balance
    const auto& st = check(sc, Pass{.per_field = true}).stats;
    INFO(conflicts_of(st));
    CHECK(st.conflict == 1);
    CHECK(st.reexec_r == 1);
    CHECK(st.reexec_gap1 == 0);
    CHECK(st.reexec_l == 0);
    CHECK(st.missing == 0);
    // The classes are meter figures: nothing is counted with the flag's gate off.
    const auto& st_off = check(sc, Pass{.per_field = true, .meas = false}).stats;
    INFO(conflicts_of(st_off));
    CHECK(st_off.conflict == 1);
    CHECK(st_off.reexec_r == 0);
    CHECK(st_off.reexec_gap1 == 0);
    CHECK(st_off.reexec_l == 0);
}

TEST_CASE("The awaited mark and the race sums: note_race_tx", "[execution][reuse][meter]") {
    // The awaited set (the re-exec class L's, and race_tx_start_us's): the serial side marks
    // the transactions whose capture a race wait produced, and the last one's run start and
    // gas travel with the sums. The run's absent reads ride the same Meas.
    ReuseTable table{4, Mode::kApply};
    table.meas = true;
    table.enable_race_meter();
    auto& cap = table.slot(2);
    cap.meas.wall_ns = 2'000'000;
    cap.meas.cpu_ns = 1'000'000;
    cap.meas.t0_ns = 1'234'567;
    cap.meas.majflt = 3;
    cap.meas.db_n = 5;
    cap.meas.db_us = 400;
    cap.meas.absent_acc = 2;
    cap.meas.absent_slot = 1;
    cap.gas_used = 21'000;
    table.note_run_start(2, 900);
    table.note_wait(2);
    table.note_race_tx(2, cap, 63'000, 1'500, 7);
    CHECK(table.awaited(2));
    CHECK(table.waited(2));
    // The race meter's row: the awaited run's figures, its start and the arrival's reads, the wait.
    CHECK(table.stats.race_rows.size() == 1);
    {
        const auto& row = table.stats.race_rows.back();
        CHECK(row.i == 2);
        CHECK(row.cls == 1);
        CHECK(row.gas == 21'000);
        CHECK(row.cold == 5);
        CHECK(row.read_us == 400);
        CHECK(row.start_us == 900);
        CHECK(row.reads_at == 7);
        CHECK(row.us == 1'500);
    }
    CHECK_FALSE(table.awaited(1));
    CHECK(table.race_tx.n == 1);
    CHECK(table.race_tx.wall_us == 2'000);
    CHECK(table.race_tx.cpu_us == 1'000);
    CHECK(table.race_tx.majflt == 3);
    CHECK(table.race_tx.db_n == 5);
    CHECK(table.race_tx.db_us == 400);
    CHECK(table.race_tx.absent_acc == 2);
    CHECK(table.race_tx.absent_slot == 1);
    CHECK(table.race_tx.last_t0_ns == 1'234'567);
    CHECK(table.race_tx.last_gas == 63'000);
    CHECK(table.race_tx.last_gas_used == 21'000);
    // A second wait, on a later transaction: the awaited marks accumulate, the last start and gas move.
    auto& cap1 = table.slot(1);
    cap1.meas.t0_ns = 9'999'999;
    cap1.meas.absent_acc = 1;
    cap1.gas_used = 40'000;
    table.note_race_tx(1, cap1, 80'000, 2'500, 3);
    CHECK(table.awaited(1));
    CHECK(table.race_tx.n == 2);
    CHECK(table.race_tx.absent_acc == 3);
    CHECK(table.race_tx.last_t0_ns == 9'999'999);
    CHECK(table.race_tx.last_gas == 80'000);
    CHECK(table.race_tx.last_gas_used == 40'000);
    // Nothing is marked with the meter off -- the flag's own gate.
    ReuseTable off{4, Mode::kApply};
    off.note_race_tx(2, off.slot(2), 21'000, 0, 0);
    CHECK_FALSE(off.awaited(2));
    CHECK(off.stats.race_rows.empty());  // nor rows
    CHECK(off.race_tx.n == 0);
    CHECK(off.race_tx.last_gas == 0);
}

TEST_CASE("The nonce-gap classifier reads the check's why", "[execution][reuse][directed]") {
    // capture_nonce_gap: the why the check builds ("A:<addr-hex>:<field>") names the
    // transaction's sender and its nonce, "nonce" or "nonce0"; anything else is not a gap.
    Transaction txn;
    txn.set_sender(addr_of(7));
    const std::string sender_hex = silkworm::to_hex(ByteView{txn.sender()->bytes, 20});
    CHECK(capture_nonce_gap("A:" + sender_hex + ":nonce", txn));
    CHECK(capture_nonce_gap("A:" + sender_hex + ":nonce0", txn));
    CHECK_FALSE(capture_nonce_gap("A:" + sender_hex + ":balance", txn));
    CHECK_FALSE(capture_nonce_gap("A:" + sender_hex + ":exists", txn));
    CHECK_FALSE(capture_nonce_gap("S:" + sender_hex + ":slot", txn));
    Transaction other;
    other.set_sender(addr_of(8));
    CHECK_FALSE(capture_nonce_gap("A:" + silkworm::to_hex(ByteView{other.sender()->bytes, 20}) + ":nonce", txn));
    CHECK_FALSE(capture_nonce_gap("", txn));
    CHECK_FALSE(capture_nonce_gap("A:", txn));
    CHECK_FALSE(capture_nonce_gap("A:" + sender_hex.substr(0, 39) + ":nonce", txn));  // a short address
}

TEST_CASE("Respec: a chain of transfers to one hot balance, and the links the second round resolves", "[execution][respec][directed]") {
    // d senders, each on a worker of its own, pay the same recipient. Every capture read the recipient's balance as the parent has
    // it, so every one but the first fails its check (d - 1 conflicts without a second round). The second capture of the second
    // transaction reads the balance the first one left, which the first one's capture knows exactly. The third reads what the
    // second one left, and the map has that from the second one's first capture, which the serial pass will not apply: the value is
    // stale in the way the capture itself is, so that run would be for nothing. It waits for the second's second capture instead,
    // which replaces the first one's versions in the map, and so on down the chain: every link is resolved.
    const address hot = addr_of(200);
    for (const size_t depth : {size_t{2}, size_t{3}, size_t{5}}) {
        DYNAMIC_SECTION("depth " << depth) {
            const Scenario sc = token_block(depth, {hot});
            std::vector<Pass> passes;
            passes.push_back(Pass{.mode = Mode::kApply, .respec = Round2::kNone});
            passes.push_back(Pass{.mode = Mode::kApply, .respec = Round2::kBefore});
            passes.push_back(Pass{.mode = Mode::kShadow, .respec = Round2::kBefore});
            passes.push_back(Pass{.mode = Mode::kApply, .respec = Round2::kDuring, .respec_threads = 4});
            const auto v = check_all(sc, passes);
            for (const auto& x : v) {
                INFO(x.problems << conflicts_of(x.stats));
                REQUIRE_FALSE(x.skipped);
                CHECK(x.problems.empty());
            }
            const auto& plain = v[0].stats;
            CHECK(plain.ready == depth);
            CHECK(plain.conflict == depth - 1);
            CHECK(plain.applied == 1);
            CHECK(plain.first_conflict == 1);

            for (const size_t p : {size_t{1}, size_t{2}}) {  // apply and shadow, the second captures made before the pass
                const auto& r = v[p].respec;
                const auto& st = v[p].stats;
                INFO("pass " << p);
                CHECK(r.predicted == depth - 1);
                CHECK(r.queued == depth - 1);
                CHECK(r.uncertain == depth - 2);
                CHECK(r.run == depth - 1);
                CHECK(r.stale == 0);
                CHECK(st.r2_tried == depth - 1);
                CHECK(st.r2_held == depth - 1);
                CHECK(st.r2_failed == 0);
                CHECK(st.conflict == 0);
                CHECK(st.valid == depth);
                CHECK(st.applied == (p == 1 ? depth : 0));
                CHECK(st.mismatch == 0);
                for (size_t i = 0; i < depth; ++i) CHECK(v[p].predicted[i] == (i == 0 ? 0 : 1));
            }
            // The threads beside the serial pass: it takes what is there and executes the rest; nothing differs from the plain run.
            CHECK(v[3].stats.valid + v[3].stats.conflict == depth);
        }
    }
}

TEST_CASE("Respec: a transaction that declares a lot of gas is left to the serial pass, and so are those that read from it",
          "[execution][respec][directed]") {
    // A thread cannot be stopped inside an execution and the engine thread joins them before the fold: a transaction whose gas limit
    // is above RespecRun::kMaxJobGas is not run again. The one after it in the chain reads what it wrote, which only the serial
    // pass will know, so it is not run again either; the one before it is.
    const address hot = addr_of(200);
    const Scenario sc = token_block(4, {hot}, 10, /*heavy=*/2);
    const auto v = check_all(sc, {Pass{.mode = Mode::kApply, .respec = Round2::kBefore}});
    INFO(v[0].problems << conflicts_of(v[0].stats));
    CHECK(v[0].problems.empty());
    CHECK(v[0].respec.predicted == 3);  // 1, 2 and 3
    CHECK(v[0].respec.queued == 1);     // 1 only
    CHECK(v[0].stats.r2_held == 1);
    CHECK(v[0].stats.conflict == 2);    // 2 and 3, executed by the serial pass
    CHECK(v[0].stats.valid == 2);       // 0 by its first capture, 1 by its second
}

TEST_CASE("Respec --respec-job-gas used: a transaction that declares a lot of gas and uses little is run again",
          "[execution][respec][directed]") {
    const address hot = addr_of(200);
    const Scenario sc = token_block(4, {hot}, 10, /*heavy=*/2);
    const auto v = check_all(sc, {Pass{.mode = Mode::kApply, .respec = Round2::kBefore},
                                  Pass{.mode = Mode::kApply, .respec = Round2::kBefore, .job_gas_used = true},
                                  Pass{.mode = Mode::kShadow, .respec = Round2::kBefore, .job_gas_used = true},
                                  Pass{.mode = Mode::kApply, .respec = Round2::kDuring, .respec_threads = 4, .job_gas_used = true},
                                  Pass{.mode = Mode::kApply, .respec = Round2::kBefore, .round3 = true, .job_gas_used = true}});
    for (const auto& x : v) {
        INFO(x.problems << conflicts_of(x.stats));
        CHECK(x.problems.empty());
        CHECK(x.stats.mismatch == 0);
    }
    CHECK(v[0].respec.queued == 1);
    CHECK(v[0].respec.gas_out == 1);
    CHECK(v[0].respec.gas_in == 0);
    CHECK(v[1].respec.predicted == 3);
    CHECK(v[1].respec.queued == 3);
    CHECK(v[1].respec.gas_out == 0);
    CHECK(v[1].respec.gas_in == 1);
    CHECK(v[1].stats.r2_held == 3);
    CHECK(v[1].stats.conflict == 0);
    CHECK(v[2].respec.queued == 3);
    CHECK(v[4].respec.queued == 3);
    CHECK(v[4].respec.gas_in == 1);
}

TEST_CASE("Respec: an account whose code the second round cannot give is not run as one that has none", "[execution][respec][directed]") {
    // A capture records an account's code hash and the serial pass compares the hash; the bytes the EVM ran under it are not
    // recorded, and are taken to be the code of that hash. The overlay of a second-round worker is where that can fail: a code
    // hash that the version map holds as the parent's (the first read of a capture) is only as good as the map's idea of the
    // parent, and the parent the worker reads may not have the bytes. A run of "no code" under that hash holds against the real
    // state, applying it skips what the contract does, and the EVM keeps the analysis of the empty code under that hash (in the
    // shared cache for every thread and block). The overlay shows such an account as absent, and says that it did.
    const address hot = addr_of(200);
    const Scenario sc = token_block(4, {hot});
    const auto v = check_all(sc, {Pass{.mode = Mode::kApply, .respec = Round2::kBefore, .hide_code = true},
                                  Pass{.mode = Mode::kShadow, .respec = Round2::kBefore, .hide_code = true},
                                  Pass{.mode = Mode::kApply, .respec = Round2::kDuring, .respec_threads = 4, .hide_code = true}});
    for (const auto& x : v) {
        INFO(x.problems << conflicts_of(x.stats));
        CHECK(x.problems.empty());
        CHECK(x.stats.r2_held == 0);  // not one second capture was made and applied: each would have run no code
        CHECK(x.stats.mismatch == 0);
    }
    CHECK(v[0].respec.predicted == 3);
    CHECK(v[0].respec.run == 0);      // none was kept
    CHECK(v[0].stats.conflict == 3);  // the chain is left to the serial pass, as without the second round
}

TEST_CASE("Respec: a contract made by a transaction that has no capture is not run as one that has no code", "[execution][respec][directed]") {
    // The version map takes the first read of an account by its first writer for the parent's value of it. That holds when every
    // transaction a speculative worker ran has its capture in the table (the node's workers publish what they run). Take one away
    // (the worker ran it: the transactions after it, on that worker, saw what it made) and the map holds, as the parent's, an
    // account that exists nowhere but in the block: here a contract, its code hash, and nobody's bytes. A second capture made on
    // that would run no code and hold against the real state, which has the contract; the overlay does not let it.
    const address creator = addr_of(100), payer = addr_of(101), caller = addr_of(102);
    Scenario sc;
    sc.name = "a contract made by a transaction without a capture";
    sc.coinbase = addr_of(2);
    sc.parent[sc.coinbase] = eoa(1'000'000);
    for (const address& a : {creator, payer, caller}) sc.parent[a] = eoa(rich());
    Asm counter;  // slot 1 += 1
    counter.push(1).op(SLOAD).push(1).op(ADD).push(1).op(SSTORE).op(STOP);
    const Bytes code = counter.build();
    Asm init;
    init.mstore_bytes(code, 0).push(code.size()).push(0).op(RETURN);
    const address made = silkworm::create_address(creator, 0);
    sc.add({.from = creator, .to = std::nullopt, .data = init.build(), .gas_limit = 300'000, .worker = 0});
    sc.add({.from = payer, .to = made, .value = 1, .gas_limit = 200'000, .worker = 0});  // runs after the creation, on its worker
    sc.add({.from = caller, .to = made, .gas_limit = 200'000, .worker = 1});             // the worker that never saw the contract
    const auto drop_creation = [](Captures& caps) { caps[0].reset(); };
    const auto v = check_all(sc, {Pass{.mode = Mode::kApply, .tamper = drop_creation, .respec = Round2::kBefore},
                                  Pass{.mode = Mode::kShadow, .tamper = drop_creation, .respec = Round2::kBefore},
                                  Pass{.mode = Mode::kApply, .tamper = drop_creation, .respec = Round2::kDuring, .respec_threads = 4}});
    for (const auto& x : v) {
        INFO(x.problems << conflicts_of(x.stats));
        CHECK(x.problems.empty());
        CHECK(x.stats.mismatch == 0);
        CHECK(x.stats.r2_held == 0);  // the one second capture there could be would have run no code
    }
    CHECK(v[0].respec.predicted == 1);  // the call: its capture saw no contract, and the map has one
    CHECK(v[0].respec.run == 0);        // and what the run made was thrown away
}

TEST_CASE("Respec: the overlay shows no account whose code it cannot give", "[execution][respec][directed]") {
    World world;
    world[addr_of(1)] = eoa(rich());
    world[addr_of(2)] = contract(Bytes{0x00}, 5);  // code: STOP
    world[addr_of(3)] = contract(Bytes{0x60, 0x00, 0x00}, 5);
    const MemBackend parent{world};
    const std::set<bytes32> lost{code_hash_of(world[addr_of(2)].code)};
    const HidingBackend hiding{parent, lost};
    VersionMap map;
    map.reset(4);
    RespecOverlay overlay{hiding, map};
    zilkworm::Account out{};
    overlay.at(0);
    SECTION("an account with code that can be given") {
        CHECK(overlay.get_account(addr_of(3), out));
        CHECK(!overlay.unserved());
        CHECK(!overlay.get_code(code_hash_of(world[addr_of(3)].code)).empty());
        CHECK(!overlay.unserved());
    }
    SECTION("an account without code") {
        CHECK(overlay.get_account(addr_of(1), out));
        CHECK(!overlay.unserved());
    }
    SECTION("an account with code that cannot, from the parent") {
        CHECK(!overlay.get_account(addr_of(2), out));  // absent
        CHECK(overlay.unserved());
        overlay.at(1);  // the next transaction starts afresh
        CHECK(!overlay.unserved());
    }
    SECTION("the bytes of a hash it cannot give") {
        CHECK(overlay.get_code(code_hash_of(world[addr_of(2)].code)).empty());
        CHECK(overlay.unserved());
    }
    SECTION("the empty code is not a code that is missing") {
        CHECK(overlay.get_code(silkworm::kEmptyHash).empty());
        CHECK(!overlay.unserved());
    }
}

TEST_CASE("Respec: the twice-updated overlay shows no account whose code it cannot give", "[execution][respec][directed][round3]") {
    // The third round reads the map the second does -- RespecOverlay, one piece of code for both rounds, over the
    // twice-updated map. An account whose code hash that map holds, as the parent's taken from a first capture or as a
    // second capture's supersede, and whose bytes neither the map nor the parent has, is shown absent: a third capture
    // made on it fails its check instead of running "no code" under that hash (the review's F6, for the round-three
    // derivation). And the code a second capture's supersede carries is the map's to give, the parent's inability to
    // give it notwithstanding: that is what makes a contract the block creates runnable again in the third round.
    World world;
    world[addr_of(1)] = eoa(rich());
    world[addr_of(2)] = contract(Bytes{0x00}, 5);  // code: STOP
    world[addr_of(3)] = contract(Bytes{0x60, 0x00, 0x00}, 5);
    const MemBackend parent{world};
    const std::set<bytes32> lost{code_hash_of(world[addr_of(2)].code)};
    const HidingBackend hiding{parent, lost};
    VersionMap map3;
    map3.reset(4, true);  // dynamic: the third round's map is changed while it is read

    // The first capture of transaction 0: it saw the three accounts and moved the third one's balance and code.
    TxCapture cap1;
    cap1.accounts.push_back(
        {addr_of(1), evmone::state::StateView::Account{.nonce = 0, .balance = rich(), .code_hash = silkworm::kEmptyHash, .has_storage = false}});
    cap1.accounts.push_back(
        {addr_of(2), evmone::state::StateView::Account{.nonce = 1, .balance = uint256{5}, .code_hash = code_hash_of(world[addr_of(2)].code), .has_storage = false}});
    cap1.accounts.push_back(
        {addr_of(3), evmone::state::StateView::Account{.nonce = 1, .balance = uint256{0}, .code_hash = code_hash_of(world[addr_of(3)].code), .has_storage = false}});
    evmone::state::StateDiff::Entry moved{};
    moved.addr = addr_of(3);
    moved.nonce = 1;
    moved.balance = uint256{1};
    moved.code = world[addr_of(3)].code;
    cap1.diff.modified_accounts.push_back(moved);
    map3.add(0, cap1, false);

    // Its second capture, superseded the way the third round's map takes one that was published: the same accounts, and
    // the same writes -- the bytes of the code it sets are the map's now.
    TxCapture cap2{cap1};
    map3.supersede(0, cap2, false);

    RespecOverlay overlay{hiding, map3};
    zilkworm::Account out{};
    overlay.at(1);  // the third round's worker runs the transactions after the one the captures are of
    SECTION("an account with code that can be given, from the map") {
        CHECK(overlay.get_account(addr_of(3), out));
        CHECK(!overlay.unserved());
        CHECK(!overlay.get_code(code_hash_of(world[addr_of(3)].code)).empty());
        CHECK(!overlay.unserved());
    }
    SECTION("an account whose code the parent has lost") {
        CHECK(!overlay.get_account(addr_of(2), out));  // absent, not codeless
        CHECK(overlay.unserved());
        overlay.at(2);  // the next transaction starts afresh
        CHECK(!overlay.unserved());
    }
    SECTION("the bytes of a hash the map cannot give") {
        CHECK(overlay.get_code(code_hash_of(world[addr_of(2)].code)).empty());
        CHECK(overlay.unserved());
    }
    SECTION("the empty code is not a code that is missing") {
        CHECK(overlay.get_code(silkworm::kEmptyHash).empty());
        CHECK(!overlay.unserved());
    }
}

// ---- the third round driven by hand (respec.hpp, --respec-rounds 3) ------------------------------------------
//
// The rounds the node runs are driven here by hand, so that the moment the serial pass says what it did can be put
// between the third round's two askings: the plan, the second round to its end, the third round's first asking (the
// twice-updated map agrees with the second captures: nothing to run), the pass's report at a transaction whose first
// capture failed, the third round's second asking (the map now disagrees with a candidate it had cleaned), and the
// serial pass, which tries the third capture exactly where the second failed and falls back, counted as it always was,
// where it is missing, stolen, late or wrong.

namespace {

struct Round3Driven {
    bool table_round_three{false};
    uint32_t predicted{0}, queued{0}, run{0};                   // the second round's
    uint32_t clean_first_ask{0}, run_first_ask{0};              // the third round's first asking
    uint32_t r3_predicted{0}, r3_clean{0}, r3_queued{0}, r3_run{0}, r3_skipped{0};
    ReuseTable::Stats stats;
    SerialStats ser;
    std::string problems;
};

//! The block the third round's cases run: a contract at the EIP-4788 address whose code adds the first word of its
//! calldata to slot 0. The system call that starts the block calls it with the parent beacon root, so the serial pass
//! begins with slot 0 = that root where the speculative workers' captures saw the parent's zero -- which no capture
//! records, and which the version map therefore does not know. Two transactions call the contract after it.
Scenario round3_scenario() {
    Scenario sc;
    sc.name = "the block-start system call moves the slot two transactions read";
    sc.coinbase = addr_of(2);
    sc.parent[sc.coinbase] = eoa(1'000'000);
    Asm bump;  // slot 0 += calldata[0]
    bump.push(0).op(CALLDATALOAD).push(0).op(SLOAD).op(ADD).push(0).op(SSTORE).op(STOP);
    sc.parent[kBeaconRoots] = contract(bump.build());
    for (const address a : {addr_of(1), addr_of(3)}) sc.parent[a] = eoa(rich());
    const auto input = [](uint64_t v) {
        const bytes32 w = word(v);
        return Bytes{w.bytes, sizeof w.bytes};
    };
    sc.add({.from = addr_of(1), .to = kBeaconRoots, .data = input(5), .gas_limit = 200'000, .worker = 0});
    sc.add({.from = addr_of(3), .to = kBeaconRoots, .data = input(7), .gas_limit = 200'000, .worker = 1});
    return sc;
}

//! The re-speculation of `caps`, driven by hand: the plan, the second round on one thread to its end, the third round's
//! first asking on a worker over the twice-updated map, then `report` -- what the caller puts between the askings (the
//! test stands in for the serial pass's own report at a transaction whose first capture failed) --, the third round's
//! second asking, and the serial pass over `table`, whose figures and whose comparison with the plain run come back.
//! `third_parent`: the parent state the third round's workers read (the poisoned one of the F6 case).
Round3Driven drive_round3(const Scenario& sc, Mode mode, const zilkworm::HostBackend& third_parent,
                          const std::function<void(ReuseTable&)>& report, bool fed_defer = false,
                          bool job_gas_used = false) {
    const MemBackend backend{sc.parent};
    const auto rules = silkworm::protocol::rule_set_factory(silkworm::kMainnetConfig);
    REQUIRE(rules != nullptr);
    Round3Driven out;
    Run plain = run_block(backend, make_block(sc, Seal{}), *rules, nullptr);
    if (!ran_every_transaction(plain.err)) {
        out.problems = "the plain run rejects the block";
        return out;
    }
    const Block block = make_block(sc, seal_of(plain.receipts));
    const Captures caps = speculate(backend, sc, block, *rules);
    const auto table = table_of(caps, mode);
    out.table_round_three = false;
    silkworm::RespecRun run{*table, block, /*round3=*/true, /*late=*/false, /*map3_async=*/false, fed_defer};
    run.set_job_gas_by_used(job_gas_used);
    run.plan();
    out.table_round_three = table->round_three();
    std::atomic<bool> cancel{false};
    {  // the second round, one thread, to its end: every second capture it can make is made
        RespecWorker worker{block, silkworm::kMainnetConfig, backend, run.map(), {}};
        run.work(worker, cancel);
    }
    out.predicted = run.predicted();
    out.queued = run.queued();
    out.run = run.run();
    {  // the third round's first asking
        RespecWorker worker3{block, silkworm::kMainnetConfig, third_parent, run.map3(), {}};
        run.work3(worker3, cancel);
    }
    out.clean_first_ask = run.r3_clean();
    out.run_first_ask = run.r3_run();
    if (report) report(*table);
    {  // the third round's second asking, after whatever the report changed in the twice-updated map
        RespecWorker worker3{block, silkworm::kMainnetConfig, third_parent, run.map3(), {}};
        run.work3(worker3, cancel);
    }
    run.finish();
    out.r3_predicted = run.r3_predicted();
    out.r3_clean = run.r3_clean();
    out.r3_queued = run.r3_queued();
    out.r3_run = run.r3_run();
    out.r3_skipped = run.r3_skipped();
    Run got = run_block(backend, block, *rules, table.get());
    out.stats = table->stats;
    out.ser = table->ser;
    Problems problems;
    if (got.err != ValidationResult::kOk) {
        problems.add("the reuse run ends with ValidationResult " + std::to_string(static_cast<int>(got.err)) +
                     ", though the block is sealed with the plain run's outcome");
    }
    compare_receipts(plain.receipts, got.receipts, problems);
    const ReadSet reuse_reads = got.env->reads();
    for (const auto& k : reads_only_in(plain.env->reads(), reuse_reads)) problems.add("witness lacks " + k);
    std::set<address> addrs{sc.coinbase};
    std::set<bytes32> keys;
    for (const auto& [a, acct] : sc.parent) {
        addrs.insert(a);
        for (const auto& [k, v] : acct.storage) keys.insert(k);
    }
    for (const ReadSet* r : {&plain.env->reads(), &reuse_reads}) {
        addrs.insert(r->accounts.begin(), r->accounts.end());
        addrs.insert(r->absent.begin(), r->absent.end());
        for (const auto& s : r->slots) keys.insert(s.second);
    }
    keys.insert(word(0));
    compare_states(plain.env->state(), got.env->state(), addrs, keys, problems);
    if (mode == Mode::kShadow && table->stats.mismatch != 0) {
        problems.add("shadow mode reports " + std::to_string(table->stats.mismatch) + " mismatch(es): " +
                     table->stats.first_mismatch);
    }
    out.problems = problems.str();
    return out;
}

}  // namespace

TEST_CASE("Respec: a third round runs the second round's failures on the twice-updated overlay",
          "[execution][respec][directed][round3]") {
    // The second capture of the second transaction is made on what the map predicted from the first's FIRST capture: a
    // value the system call has already moved. The serial pass fails it, fails the first capture of the first
    // transaction, executes that one, and says what it did (fed) -- the twice-updated map takes it, wakes the candidate
    // it had cleaned, and the third capture made after that reads what the pass left, holds, and is applied. In shadow
    // mode the third capture is compared with a real execution and never applied; under a parent that has lost the
    // contract's code the third round's run is refused, cleanly, where the second round's was not.
    const Scenario sc = round3_scenario();
    const MemBackend backend{sc.parent};
    const std::set<bytes32> lost{code_hash_of(sc.parent.find(kBeaconRoots)->second.code)};
    const HidingBackend hiding{backend, lost};

    // What the serial pass does at the first transaction: the system calls run, its first capture fails its check, and
    // it executes the transaction -- and says what it did. The test takes that capture the way the pass takes it, from a
    // run of the block's first transaction alone, recorded; feeding it stands in for the pass's fed at that transaction.
    const auto rules = silkworm::protocol::rule_set_factory(silkworm::kMainnetConfig);
    REQUIRE(rules != nullptr);
    TxCapture real0;
    {
        Block first = make_block(sc, Seal{});
        first.transactions.resize(1);
        Env env{backend};
        ExecutionProcessor proc{first, *rules, env.state(), silkworm::kMainnetConfig};
        proc.set_capture(&real0);
        std::vector<Receipt> scratch;
        (void)proc.execute_block(scratch);  // the sealing checks fail after the transaction: the capture is what matters
    }
    REQUIRE(real0.diff.modified_accounts.size() >= 1);
    const auto feed = [&](ReuseTable& table) { table.fed(0, &real0); };

    SECTION("apply: the third capture holds and is applied") {
        const Round3Driven d = drive_round3(sc, Mode::kApply, backend, feed);
        INFO(d.problems);
        CHECK(d.problems.empty());
        CHECK(d.table_round_three);
        CHECK(d.predicted == 1);   // the second transaction: its first capture reads what the first one wrote
        CHECK(d.queued == 1);
        CHECK(d.run == 1);         // its second capture, made on what the map predicted from the first's first capture
        CHECK(d.clean_first_ask == 1);  // the twice-updated map agreed with that second capture: nothing to run again
        CHECK(d.run_first_ask == 0);
        CHECK(d.r3_predicted == 1);  // after the pass said what it did, the map disagrees with it
        CHECK(d.r3_queued == 1);
        CHECK(d.r3_run == 1);        // the third capture, made on what the pass left
        CHECK(d.r3_skipped == 0);
        CHECK(d.stats.ready == 2);
        CHECK(d.stats.r2_tried == 1);
        CHECK(d.stats.r2_held == 0);
        CHECK(d.stats.r2_failed == 1);
        CHECK(d.stats.r2_missed == 1);  // the first transaction: the system call is not in the map
        CHECK(d.stats.conflict == 1);
        CHECK(d.stats.valid == 1);      // the third capture held
        CHECK(d.stats.applied == 1);    // ...and was applied; the first transaction was executed
        CHECK(d.stats.r3_tried == 1);
        CHECK(d.stats.r3_held == 1);
        CHECK(d.stats.r3_applied == 1);
        CHECK(d.stats.r3_failed == 0);
        CHECK(d.stats.r3_missed == 0);
        CHECK(d.stats.r3_stolen == 0);
        CHECK(d.stats.r3_late == 0);
        CHECK(d.ser[SerialStats::kRespec3Wait].n == 1);  // one bounded wait, where the second capture failed
        CHECK(d.ser[SerialStats::kRespec3].n >= 1);      // its check ran through the read loops
    }
    SECTION("shadow: the third capture is compared, never applied") {
        const Round3Driven d = drive_round3(sc, Mode::kShadow, backend, feed);
        INFO(d.problems);
        CHECK(d.problems.empty());
        CHECK(d.stats.r3_tried == 1);
        CHECK(d.stats.r3_held == 1);   // it held, and was compared with the real execution
        CHECK(d.stats.r3_applied == 0);  // shadow mode applies nothing
        CHECK(d.stats.mismatch == 0);
        CHECK(d.stats.applied == 0);
    }
    SECTION("a poisoned parent: the third round's run is refused, not made into one that has no code") {
        const Round3Driven d = drive_round3(sc, Mode::kApply, hiding, feed);
        INFO(d.problems);
        CHECK(d.problems.empty());
        CHECK(d.clean_first_ask == 1);
        CHECK(d.r3_predicted == 1);
        CHECK(d.r3_queued == 1);
        CHECK(d.r3_run == 0);        // the overlay could not give the contract's code: the run was refused
        CHECK(d.r3_skipped == 1);    // ...and the candidate is of no use
        CHECK(d.stats.r3_tried == 0);
        CHECK(d.stats.r3_held == 0);
        CHECK(d.stats.r3_applied == 0);
        CHECK(d.stats.r2_failed == 1);   // the second capture failed its check all the same
        CHECK(d.stats.conflict == 2);    // and both first captures with it: the pass executed both transactions
        CHECK(d.stats.valid == 0);
    }
}

TEST_CASE("Respec: --map3-async fills the third round's map as the sweep does", "[execution][respec][round3]") {
    // The same captures, the same second round, and the twice-updated map's answers to the same candidates -- the fill
    // on a thread of its own (--map3-async) and on the plan's sweep say the same of every transaction.
    const Scenario sc = round3_scenario();
    const MemBackend backend{sc.parent};
    const auto rules = silkworm::protocol::rule_set_factory(silkworm::kMainnetConfig);
    REQUIRE(rules != nullptr);
    Run plain = run_block(backend, make_block(sc, Seal{}), *rules, nullptr);
    REQUIRE(ran_every_transaction(plain.err));
    const Block block = make_block(sc, seal_of(plain.receipts));
    const Captures caps = speculate(backend, sc, block, *rules);
    const auto drive = [&](bool async) {
        const auto table = table_of(caps, Mode::kApply);
        silkworm::RespecRun run{*table, block, /*round3=*/true, /*late=*/false, async};
        run.plan();
        std::atomic<bool> cancel{false};
        RespecWorker worker{block, silkworm::kMainnetConfig, backend, run.map(), {}};
        if (async) {
            std::thread filler{[&] { run.map3_fill(); }};
            run.work(worker, cancel);  // its supersedes wait for the fill
            filler.join();
        } else {
            run.work(worker, cancel);
        }
        struct Ask {
            uint32_t tx;
            bool conflict, unmodelled, uncertain;
            bool operator==(const Ask&) const = default;
        };
        std::vector<Ask> out;
        for (uint32_t tx = 0; tx < block.transactions.size(); ++tx) {
            if (table->state2(tx) != silkworm::ReuseTable::kR2Published) continue;
            const auto p = run.map3().predict_sync(tx, table->slot2(tx), block.transactions[tx], table->per_field);
            out.push_back({tx, p.conflict, p.unmodelled, p.uncertain});
        }
        run.finish();
        return out;
    };
    const auto off = drive(false);
    const auto on = drive(true);
    REQUIRE(!off.empty());  // the scenario publishes a second capture: there is a candidate to ask
    CHECK(on == off);
}

TEST_CASE("Respec: a cancelled --map3-async fill adds nothing and still says it is ready",
          "[execution][respec][round3]") {
    // The map3 test's block: the fill that runs to the end adds every entry the sweep left it; one cancelled
    // before it starts adds none -- the 8-entry marks stop it instead of letting stop_respec's join finish it --
    // and fill_ready still lets the rounds run (the work below would wait for ever otherwise).
    const Scenario sc = round3_scenario();
    const MemBackend backend{sc.parent};
    const auto rules = silkworm::protocol::rule_set_factory(silkworm::kMainnetConfig);
    REQUIRE(rules != nullptr);
    Run plain = run_block(backend, make_block(sc, Seal{}), *rules, nullptr);
    REQUIRE(ran_every_transaction(plain.err));
    const Block block = make_block(sc, seal_of(plain.receipts));
    const Captures caps = speculate(backend, sc, block, *rules);
    const auto drive = [&](bool cancelled) {
        const auto table = table_of(caps, Mode::kApply);
        silkworm::RespecRun run{*table, block, /*round3=*/true, /*late=*/false, /*map3_async=*/true};
        run.plan();
        std::vector<uint32_t> filled;
        run.fill_probe_for_test = [&](uint32_t tx) { filled.push_back(tx); };
        const std::atomic<bool> cancel{cancelled};
        run.map3_fill(&cancel);
        const std::atomic<bool> work_cancel{false};
        RespecWorker worker{block, silkworm::kMainnetConfig, backend, run.map(), {}};
        run.work(worker, work_cancel);  // its supersedes wait for the fill: readiness is what lets them run
        run.finish();
        return filled;
    };
    const auto full = drive(false);
    const auto none = drive(true);
    REQUIRE(!full.empty());  // the block's transactions are the sweep's fill
    CHECK(none.empty());     // cancelled at the first mark: none added
}

TEST_CASE("Respec: --fed-defer says what the pass did before the third round asks", "[execution][respec][round3]") {
    // The same report of the pass's execution (fed), applied at once or deferred to the twice-updated map's readers
    // (--fed-defer): the third round sees the same state and makes the same figures.
    const Scenario sc = round3_scenario();
    const MemBackend backend{sc.parent};
    const auto rules = silkworm::protocol::rule_set_factory(silkworm::kMainnetConfig);
    REQUIRE(rules != nullptr);
    TxCapture real0;
    {
        Block first = make_block(sc, Seal{});
        first.transactions.resize(1);
        Env env{backend};
        ExecutionProcessor proc{first, *rules, env.state(), silkworm::kMainnetConfig};
        proc.set_capture(&real0);
        std::vector<Receipt> scratch;
        (void)proc.execute_block(scratch);
    }
    REQUIRE(real0.diff.modified_accounts.size() >= 1);
    TxCapture real0_deferred = real0;  // fed() moves its capture when the supersede is deferred
    const Round3Driven off = drive_round3(sc, Mode::kApply, backend,
                                          [&](ReuseTable& t) { t.fed(0, &real0); }, /*fed_defer=*/false);
    const Round3Driven on = drive_round3(sc, Mode::kApply, backend,
                                         [&](ReuseTable& t) { t.fed(0, &real0_deferred); }, /*fed_defer=*/true);
    INFO(on.problems);
    CHECK(off.problems.empty());
    CHECK(on.problems.empty());
    CHECK(off.r3_predicted > 0);  // the report made a candidate stale: there is something to compare
    CHECK(on.predicted == off.predicted);
    CHECK(on.queued == off.queued);
    CHECK(on.run == off.run);
    CHECK(on.clean_first_ask == off.clean_first_ask);
    CHECK(on.run_first_ask == off.run_first_ask);
    CHECK(on.r3_predicted == off.r3_predicted);
    CHECK(on.r3_clean == off.r3_clean);
    CHECK(on.r3_queued == off.r3_queued);
    CHECK(on.r3_run == off.r3_run);
    CHECK(on.r3_skipped == off.r3_skipped);
    CHECK(on.stats.r3_applied == off.stats.r3_applied);
    CHECK(on.stats.r3_tried == off.stats.r3_tried);
}

TEST_CASE("Respec --respec-job-gas used: round three admits a heavy-declared candidate on the gas its second capture used",
          "[execution][respec][directed][round3][jobgas]") {
    // round3_scenario with the second transaction declaring 3.5 M: by the declared limit it is neither queued nor, if it
    // were, run a third time; by the gas used it is both.
    Scenario sc = round3_scenario();
    sc.txs[1].gas_limit = 3'500'000;
    const MemBackend backend{sc.parent};
    const auto rules = silkworm::protocol::rule_set_factory(silkworm::kMainnetConfig);
    REQUIRE(rules != nullptr);
    TxCapture real0;
    {
        Block first = make_block(sc, Seal{});
        first.transactions.resize(1);
        Env env{backend};
        ExecutionProcessor proc{first, *rules, env.state(), silkworm::kMainnetConfig};
        proc.set_capture(&real0);
        std::vector<Receipt> scratch;
        (void)proc.execute_block(scratch);
    }
    const auto feed = [&](ReuseTable& table) { table.fed(0, &real0); };
    const Round3Driven off = drive_round3(sc, Mode::kApply, backend, feed, /*fed_defer=*/false,
                                          /*job_gas_used=*/false);
    CHECK(off.problems.empty());
    CHECK(off.queued == 0);
    CHECK(off.r3_run == 0);
    const Round3Driven on = drive_round3(sc, Mode::kApply, backend, feed, /*fed_defer=*/false,
                                         /*job_gas_used=*/true);
    INFO(on.problems);
    CHECK(on.problems.empty());
    CHECK(on.queued == 1);
    CHECK(on.r3_predicted == 1);
    CHECK(on.r3_queued == 1);  // not gated
    CHECK(on.r3_run == 1);
    CHECK(on.r3_skipped == 0);
    CHECK(on.stats.r3_applied == 1);
}

TEST_CASE("Respec: without --respec-rounds 3 there is no third round", "[execution][respec][directed][round3]") {
    // The default (--respec-rounds 2) runs what the node has always run: no third captures are allocated, the serial
    // pass asks no third slot, and no figure of the third round moves -- on a block whose second captures all hold, and
    // on one where the map would have had something to say.
    const address hot = addr_of(200);
    const Scenario sc = token_block(3, {hot});
    const auto v = check_all(sc, {Pass{.mode = Mode::kApply, .respec = Round2::kBefore},
                                  Pass{.mode = Mode::kApply, .respec = Round2::kBefore, .round3 = true}});
    for (const auto& x : v) {
        INFO(x.problems << conflicts_of(x.stats));
        REQUIRE_FALSE(x.skipped);
        CHECK(x.problems.empty());
    }
    CHECK_FALSE(v[0].round_three);
    CHECK(v[0].stats.r2_tried == 2);
    CHECK(v[0].stats.r2_held == 2);  // the chain the second round resolves
    CHECK(v[0].stats.r3_tried == 0);
    CHECK(v[0].stats.r3_held == 0);
    CHECK(v[0].ser[SerialStats::kRespec3Wait].n == 0);
    CHECK(v[0].ser[SerialStats::kRespec3].n == 0);
    // With the third round on, the same block gives it nothing to do: every second capture was published, every
    // candidate is asked, and the twice-updated map agrees with all of them.
    CHECK(v[1].round_three);
    CHECK(v[1].respec.r3_clean == 2);
    CHECK(v[1].respec.r3_run == 0);
    CHECK(v[1].stats.r3_tried == 0);
    CHECK(v[1].stats.valid == v[0].stats.valid);
    CHECK(v[1].stats.conflict == v[0].stats.conflict);
    CHECK(v[1].stats.applied == v[0].stats.applied);
}

TEST_CASE("Respec: independent hot balances are resolved side by side, and a block without conflicts predicts none",
          "[execution][respec][directed]") {
    const address hot_a = addr_of(200), hot_b = addr_of(201);
    SECTION("two chains of three") {
        const Scenario sc = token_block(6, {hot_a, hot_b});  // txs 0, 2, 4 pay A and 1, 3, 5 pay B
        const auto v = check_all(sc, {Pass{.mode = Mode::kApply, .respec = Round2::kBefore}});
        INFO(v[0].problems << conflicts_of(v[0].stats));
        CHECK(v[0].problems.empty());
        CHECK(v[0].respec.predicted == 4);  // 2, 3, 4, 5
        CHECK(v[0].respec.queued == 4);     // every link of both chains: the third runs after the second, on what it left
        CHECK(v[0].stats.r2_held == 4);
        CHECK(v[0].stats.conflict == 0);
        CHECK(v[0].stats.applied == 6);
    }
    SECTION("no two senders pay the same recipient") {
        std::vector<address> recipients;
        for (uint8_t i = 0; i < 5; ++i) recipients.push_back(addr_of(static_cast<uint8_t>(210 + i)));
        const Scenario sc = token_block(5, recipients);
        const auto v = check_all(sc, {Pass{.mode = Mode::kApply, .respec = Round2::kBefore}});
        INFO(v[0].problems << conflicts_of(v[0].stats));
        CHECK(v[0].problems.empty());
        CHECK(v[0].respec.predicted == 0);
        CHECK(v[0].stats.conflict == 0);
        CHECK(v[0].stats.applied == 5);
        CHECK(v[0].stats.r2_tried == 0);
    }
}

namespace {

//! What the captures of a scenario did, counted from the captures themselves: that a campaign tests the cases it is for.
struct MapEvents {
    uint64_t creations{0};   // an account a transaction saw absent and left there
    uint64_t deletions{0};   // an account a transaction deleted
    uint64_t code_sets{0};   // an account that got code (or lost it)
    uint64_t deltas{0};      // an account whose balance or nonce a transaction moved, having seen it
    uint64_t slots{0};       // slot writes
    uint64_t wipes{0};       // an account that got code and had slots written before
};

void count_events(const Captures& caps, MapEvents& out) {
    for (const auto& c : caps) {
        if (!c) continue;
        for (const auto& m : c->diff.modified_accounts) {
            const auto first = std::find_if(c->accounts.begin(), c->accounts.end(), [&](const auto& r) { return r.addr == m.addr; });
            if (first != c->accounts.end() && !first->value) ++out.creations;
            if (first != c->accounts.end() && first->value && (m.nonce != first->value->nonce || m.balance != first->value->balance)) ++out.deltas;
            if (m.code) ++out.code_sets;
            out.slots += m.modified_storage.size();
        }
        out.deletions += c->diff.deleted_accounts.size();
    }
}

//! Whether the version map, built the way RespecRun builds it, says before every transaction what the serial application of the
//! same captures leaves: the real DirectState over the same parent, the real rebased_diff and the real apply_state_diff, one
//! capture after another and whether or not it would hold. Returns what differs ("" for nothing).
std::string map_against_reference(const Scenario& sc, MapEvents& events, bool& skipped) {
    const MemBackend backend{sc.parent};
    const auto rules = silkworm::protocol::rule_set_factory(silkworm::kMainnetConfig);
    Run plain = run_block(backend, make_block(sc, Seal{}), *rules, nullptr);
    skipped = !ran_every_transaction(plain.err);
    if (skipped) return {};
    const Block block = make_block(sc, seal_of(plain.receipts));
    const Captures caps = speculate(backend, sc, block, *rules);
    count_events(caps, events);

    VersionMap map;
    map.reset(sc.txs.size());
    for (size_t i = 0; i < sc.txs.size(); ++i) {
        if (!caps[i]) continue;
        const auto p = map.predict(static_cast<uint32_t>(i), *caps[i], sc.txs[i]);
        map.add(static_cast<uint32_t>(i), *caps[i], p.conflict);
    }

    std::set<address> addrs{sc.coinbase};
    std::set<std::pair<address, bytes32>> keys;
    for (const auto& [a, acct] : sc.parent) {
        addrs.insert(a);
        for (const auto& [k, v] : acct.storage) keys.emplace(a, k);
    }
    for (const auto& c : caps) {
        if (!c) continue;
        for (const auto& r : c->accounts) addrs.insert(r.addr);
        for (const auto& r : c->slots) {
            addrs.insert(r.addr);
            keys.emplace(r.addr, r.key);
        }
        for (const auto& m : c->diff.modified_accounts) {
            addrs.insert(m.addr);
            for (const auto& [k, v] : m.modified_storage) keys.emplace(m.addr, k);
        }
        for (const auto& a : c->diff.deleted_accounts) addrs.insert(a);
    }
    for (const address& a : {kToken, addr_of(10), addr_of(11), addr_of(12), addr_of(13)}) {
        for (uint64_t k = 0; k <= 8; ++k) keys.emplace(a, word(k));
    }

    Env ref{backend};
    ExecutionProcessor proc{block, *rules, ref.state(), silkworm::kMainnetConfig};
    Problems out;
    zilkworm::Account parent{};
    for (uint32_t i = 0; i <= sc.txs.size(); ++i) {
        const std::string at = "before tx " + std::to_string(i) + ": ";
        for (const address& a : addrs) {
            VersionMap::AcctState s;
            if (!map.account_before(a, i, s)) {
                // No version: the parent's.
                s = VersionMap::AcctState{};
                parent = {};
                if (backend.get_account(a, parent)) {
                    s.exists = true;
                    s.nonce = parent.nonce;
                    std::memcpy(&s.balance, parent.balance, sizeof parent.balance);
                    std::memcpy(s.code_hash.bytes, parent.code_hash, sizeof parent.code_hash);
                }
            }
            const auto* pa = ref.state().read_account(a);
            if ((pa != nullptr) != s.exists) {
                out.add(at + "account " + hex(a) + (s.exists ? " exists in the map, not in the reference" : " is gone in the map, there in the reference"));
                continue;
            }
            if (pa == nullptr) continue;
            uint256 balance;
            std::memcpy(&balance, pa->balance, sizeof pa->balance);
            if (balance != s.balance) out.add(at + "balance of " + hex(a) + " " + intx::to_string(s.balance) + ", reference " + intx::to_string(balance));
            if (pa->nonce != s.nonce) out.add(at + "nonce of " + hex(a) + " " + std::to_string(s.nonce) + ", reference " + std::to_string(pa->nonce));
            if (std::memcmp(pa->code_hash, s.code_hash.bytes, 32) != 0) out.add(at + "code of " + hex(a));
        }
        for (const auto& [a, k] : keys) {
            bytes32 v{};
            if (!map.slot_before(a, k, i, v)) {
                v = bytes32{};
                (void)backend.get_storage(a, k, v);
            }
            const bytes32 want = ref.state().read_storage(a, k);
            if (v != want) out.add(at + "slot " + hex(a) + ":" + hex(k) + " " + hex(v) + ", reference " + hex(want));
        }
        if (i < sc.txs.size() && caps[i]) ref.state().apply_state_diff(proc.rebased_diff(*caps[i]));
    }
    return out.empty() ? std::string{} : sc.name + out.str();
}

//! What one pass over the token block leaves, for the grace and late-sweep cases: the plain run's receipts and
//! state, on the accounts and keys those cases touch.
std::string against_plain(const Scenario& sc, const Run& plain, const Run& run) {
    Problems out;
    if (run.err != ValidationResult::kOk) {
        out.add("the run ends with ValidationResult " + std::to_string(static_cast<int>(run.err)));
    }
    compare_receipts(plain.receipts, run.receipts, out);
    std::set<address> addrs{sc.coinbase};
    std::set<bytes32> keys;
    for (const auto& [a, acct] : sc.parent) {
        addrs.insert(a);
        for (const auto& [k, v] : acct.storage) keys.insert(k);
    }
    for (uint64_t k = 0; k <= 8; ++k) keys.insert(word(k));
    compare_states(plain.env->state(), run.env->state(), addrs, keys, out);
    return out.str();
}

TEST_CASE("Respec chain meter: the plan's predicted-conflict graph joins each link to the writer it names",
          "[execution][respec][prediction]") {
    // Two hot balances: txs 0, 2, 4 pay A and 1, 3, 5 pay B. 2 and 3 conflict on writers whose captures hold (no edge);
    // 4 and 5 read what the predicted 2 and 3 wrote: components {2, 4} and {3, 5}. The meter changes no job.
    const Scenario sc = token_block(6, {addr_of(200), addr_of(201)});
    const MemBackend backend{sc.parent};
    const auto rules = silkworm::protocol::rule_set_factory(silkworm::kMainnetConfig);
    Run plain = run_block(backend, make_block(sc, Seal{}), *rules, nullptr);
    REQUIRE(ran_every_transaction(plain.err));
    const Block block = make_block(sc, seal_of(plain.receipts));
    const Captures captured = speculate(backend, sc, block, *rules);
    std::vector<uint32_t> jobs_off;
    {
        const auto table = table_of(captured, Mode::kApply);
        silkworm::RespecRun run{*table, block};
        run.plan();
        CHECK_FALSE(run.chain_graph().ok);  // --log-detail off: nothing noted
        jobs_off = run.jobs();
        run.finish();
    }
    const auto table = table_of(captured, Mode::kApply);
    table->meas = true;
    silkworm::RespecRun run{*table, block};
    run.plan();
    CHECK(run.jobs() == jobs_off);
    const auto g = run.chain_graph();
    REQUIRE(g.ok);
    CHECK(g.pred == 4);
    CHECK(g.unpub == 0);
    CHECK(g.comps == 2);
    CHECK(g.comp == std::vector<uint32_t>{0, 0, 1, 2, 1, 2});
    CHECK(g.ucomps == 2);
    CHECK(g.ucomp == g.comp);
    run.finish();
}

TEST_CASE("Respec: a queued second capture the threads claim within the grace is not stolen",
          "[execution][respec][directed]") {
    // --respec-claim-grace-us: the serial pass finds transaction 1's round-two job queued and no thread on it, and
    // gives them a moment to claim it: a thread does (as a pool thread does when the pass outruns it), the pass waits
    // for the run within its bounds, applies the second capture, and the transaction is not executed. Without the
    // grace the pass takes the job at once and executes the transaction, as it always did.
    const address hot = addr_of(200);
    const Scenario sc = token_block(2, {hot});
    const MemBackend backend{sc.parent};
    const auto rules = silkworm::protocol::rule_set_factory(silkworm::kMainnetConfig);
    Run plain = run_block(backend, make_block(sc, Seal{}), *rules, nullptr);
    REQUIRE(ran_every_transaction(plain.err));
    const Block block = make_block(sc, seal_of(plain.receipts));
    const Captures captured = speculate(backend, sc, block, *rules);
    REQUIRE(captured[0].has_value());
    REQUIRE(captured[1].has_value());

    // The grace: a thread that waits for the pass to be at the transaction, then claims the job and runs it.
    const auto grace = [&] {
        const auto table = table_of(captured, Mode::kApply, true);
        silkworm::RespecRun run{*table, block, /*round3=*/false};
        run.plan();
        REQUIRE(run.predicted() == 1);  // transaction 1, which pays what transaction 0 paid
        REQUIRE(run.queued() == 1);
        // Seconds, not milliseconds: the waits end on the claim and the run -- the states they wait for -- never on
        // the clock, so a machine that is late to the claim cannot flake the pass into taking the job.
        table->claim_grace_us = 2'000'000;
        table->round_two_limit = 5'000'000;
        table->round_two_budget = 10'000'000;
        std::thread claimer{[&] {
            // The pass is at transaction 1 (serial_reached) while its job is queued: the grace is running.
            while (table->serial_cursor() < 1) std::this_thread::sleep_for(std::chrono::microseconds(50));
            std::this_thread::sleep_for(std::chrono::microseconds(200));  // ...and deep in it
            if (!table->claim2(1)) return;                               // the pass got there first: nothing to do
            silkworm::RespecWorker worker{block, silkworm::kMainnetConfig, backend, run.map(), {}};
            if (worker.run(1, block.transactions[1], table->slot2(1))) {
                table->publish2(1);
            } else {
                table->drop2(1);
            }
        }};
        Run run_pass = run_block(backend, block, *rules, table.get());
        claimer.join();
        run.finish();
        INFO(against_plain(sc, plain, run_pass));
        REQUIRE(against_plain(sc, plain, run_pass).empty());
        const auto& st = table->stats;
        CHECK(st.r2_grace_n == 1);        // the pass gave the queue one grace
        CHECK(st.r2_grace_claimed == 1);  // and the thread took the job within it
        CHECK(table->r2_grace_waited_us >= 50);
        CHECK(st.r2_stolen == 0);
        CHECK(st.r2_tried == 1);
        CHECK(st.r2_held == 1);  // the second capture, applied instead of the execution
        CHECK(st.r2_failed == 0);
        CHECK(st.valid == 2);
        CHECK(st.conflict == 0);
        CHECK(st.applied == 2);
        CHECK(run.predicted() == 1);
        CHECK(run.queued() == 1);
        CHECK(table->state2(1) == silkworm::ReuseTable::kR2Published);  // the claimer's run is there
    };
    grace();

    // Without the grace, as it always ran: the pass takes the queued job and executes the transaction.
    const auto stolen = [&] {
        const auto table = table_of(captured, Mode::kApply, true);
        silkworm::RespecRun run{*table, block, /*round3=*/false};
        run.plan();
        REQUIRE(run.queued() == 1);
        Run run_pass = run_block(backend, block, *rules, table.get());
        run.finish();
        INFO(against_plain(sc, plain, run_pass));
        REQUIRE(against_plain(sc, plain, run_pass).empty());
        const auto& st = table->stats;
        CHECK(st.r2_grace_n == 0);
        CHECK(st.r2_stolen == 1);
        CHECK(st.r2_held == 0);
        CHECK(st.conflict == 1);  // the first capture failed, and the pass executed the transaction
        CHECK(st.valid == 1);
        CHECK(st.applied == 1);
        // The job's state says what the pass did with it: it took the job and, having executed the
        // transaction, said so (Fed). (On idea-r2fix the pass took it as Skipped -- there the plan set
        // on_executed only with a chain or a third round; the simplified base sets it always, so the
        // steal is told to the map and the state moves Stolen -> Fed.)
        CHECK(table->state2(1) == silkworm::ReuseTable::kR2Fed);
        CHECK(st.r2_fed == 1);
    };
    stolen();
}

TEST_CASE("Respec: a first capture that publishes after the plan still gets a round-two job",
          "[execution][respec][directed]") {
    // --respec-late-sweep: with the race, transaction 1's first capture is still being made when the plan's sweep
    // runs (it plans on what has published), so the transaction gets no prediction -- the serial pass finds its
    // first capture stale and executes it, the "missed" of the VALID line. With the sweep kept going, the capture
    // is predicted and queued as it comes, a thread makes the second one, and the pass applies it.
    const address hot = addr_of(200);
    const Scenario sc = token_block(2, {hot});
    const MemBackend backend{sc.parent};
    const auto rules = silkworm::protocol::rule_set_factory(silkworm::kMainnetConfig);
    Run plain = run_block(backend, make_block(sc, Seal{}), *rules, nullptr);
    REQUIRE(ran_every_transaction(plain.err));
    const Block block = make_block(sc, seal_of(plain.receipts));
    const Captures captured = speculate(backend, sc, block, *rules);
    REQUIRE(captured[1].has_value());

    // The plan made at the cap: transaction 1's capture is still queued on a worker, unpublished.
    const auto late = [&] {
        const auto table = table_of(captured, Mode::kApply, true);
        table->queue(1);  // the worker is still making it
        silkworm::RespecRun run{*table, block, /*round3=*/false, /*late=*/true};
        run.plan();
        CHECK(run.predicted() == 0);  // transaction 0 holds; the unpublished one is left to the sweep kept going
        CHECK(run.queued() == 0);
        // The worker finishes it after the cap; the sweep that is kept going takes it in.
        table->publish(1);
        std::atomic<bool> cancel{false};
        run.sweep_late(cancel);
        CHECK(run.predicted() == 1);
        CHECK(run.queued() == 1);
        CHECK(run.late_txs() == 1);
        CHECK(run.late_queued() == 1);
        // A thread makes the second capture, as the pool's would; the pass applies it.
        std::vector<std::thread> threads;
        for (unsigned t = 0; t < 2; ++t) {
            threads.emplace_back([&] {
                silkworm::RespecWorker worker{block, silkworm::kMainnetConfig, backend, run.map(), {}};
                run.work(worker, cancel);
            });
        }
        for (auto& t : threads) t.join();
        run.finish();
        Run run_pass = run_block(backend, block, *rules, table.get());
        INFO(against_plain(sc, plain, run_pass));
        REQUIRE(against_plain(sc, plain, run_pass).empty());
        const auto& st = table->stats;
        CHECK(st.r2_tried == 1);
        CHECK(st.r2_held == 1);
        CHECK(st.r2_missed == 0);
        CHECK(st.missing == 0);
        CHECK(st.valid == 2);
        CHECK(st.conflict == 0);
        CHECK(st.applied == 2);
        CHECK(run.run() == 1);
    };
    late();

    // Without the sweep, as it always ran: the transaction gets no prediction, and the serial pass finds its
    // first capture stale and executes it.
    const auto missed = [&] {
        const auto table = table_of(captured, Mode::kApply, true);
        table->queue(1);
        silkworm::RespecRun run{*table, block, /*round3=*/false};
        run.plan();
        CHECK(run.predicted() == 0);
        table->publish(1);  // the worker finishes it, too late for a plan that is already made
        Run run_pass = run_block(backend, block, *rules, table.get());
        run.finish();
        INFO(against_plain(sc, plain, run_pass));
        REQUIRE(against_plain(sc, plain, run_pass).empty());
        const auto& st = table->stats;
        CHECK(st.r2_held == 0);
        CHECK(st.r2_missed == 1);  // the first capture failed though the prediction had not marked it
        CHECK(st.conflict == 1);
        CHECK(st.valid == 1);
        CHECK(st.applied == 1);
        CHECK(run.run() == 0);
    };
    missed();
}

TEST_CASE("Respec --respec-job-gas used: the late sweep queues a heavy-declared revisit on the gas its capture used",
          "[execution][respec][directed][jobgas]") {
    // The plan has no capture for transaction 1 (it declares 3.5 M and uses a transfer's gas), so only the late sweep's own
    // site decides its admission.
    const address hot = addr_of(200);
    const Scenario sc = token_block(2, {hot}, 10, /*heavy=*/1);
    const MemBackend backend{sc.parent};
    const auto rules = silkworm::protocol::rule_set_factory(silkworm::kMainnetConfig);
    Run plain = run_block(backend, make_block(sc, Seal{}), *rules, nullptr);
    REQUIRE(ran_every_transaction(plain.err));
    const Block block = make_block(sc, seal_of(plain.receipts));
    const Captures captured = speculate(backend, sc, block, *rules);
    REQUIRE(captured[1].has_value());
    for (const bool by_used : {false, true}) {
        CAPTURE(by_used);
        const auto table = table_of(captured, Mode::kApply, true);
        table->queue(1);
        silkworm::RespecRun run{*table, block, /*round3=*/false, /*late=*/true};
        run.set_job_gas_by_used(by_used);
        run.plan();
        CHECK(run.predicted() == 0);
        table->publish(1);
        std::atomic<bool> cancel{false};
        run.sweep_late(cancel);
        CHECK(run.predicted() == 1);
        CHECK(run.late_queued() == (by_used ? 1u : 0u));
        CHECK(run.gas_in() == (by_used ? 1u : 0u));
        CHECK(run.gas_out() == (by_used ? 0u : 1u));
        {
            silkworm::RespecWorker worker{block, silkworm::kMainnetConfig, backend, run.map(), {}};
            run.work(worker, cancel);
        }
        run.finish();
        Run run_pass = run_block(backend, block, *rules, table.get());
        INFO(against_plain(sc, plain, run_pass));
        CHECK(against_plain(sc, plain, run_pass).empty());
        CHECK(table->stats.r2_held == (by_used ? 1u : 0u));
    }
}

TEST_CASE("Respec --respec-job-gas used: a transaction that really burns over 3 M stays out",
          "[execution][respec][directed][jobgas]") {
    // The second transaction reads the slot the first one writes (a predicted conflict) and then spins until it runs out
    // of its 3.5 M: its first capture says it used all of it, so `used` keeps it out as the declared limit does -- and
    // the block is still the plain run's.
    const address c = addr_of(150);
    Scenario sc;
    sc.name = "a transaction that burns its whole gas";
    sc.coinbase = addr_of(2);
    sc.parent[sc.coinbase] = eoa(1'000'000);
    for (const address& a : {addr_of(100), addr_of(101)}) sc.parent[a] = eoa(rich());
    Asm code;  // old = slot 1; if calldata[0] != 0 spin; else slot 1 = old + 1
    const Asm::Label spin = code.label();
    code.push(1).op(SLOAD).push(0).op(CALLDATALOAD).jumpi(spin);
    code.push(1).op(ADD).push(1).op(SSTORE).op(STOP);
    code.place(spin).jump(spin);
    sc.parent[c] = contract(code.build());
    const bytes32 one = word(1);
    sc.add({.from = addr_of(100), .to = c, .gas_limit = 200'000, .worker = 0});
    sc.add({.from = addr_of(101), .to = c, .data = Bytes{one.bytes, sizeof one.bytes}, .gas_limit = 3'500'000, .worker = 1});
    const auto v = check_all(sc, {Pass{.mode = Mode::kApply, .respec = Round2::kBefore},
                                  Pass{.mode = Mode::kApply, .respec = Round2::kBefore, .job_gas_used = true}});
    for (const auto& x : v) {
        INFO(x.problems << conflicts_of(x.stats));
        REQUIRE_FALSE(x.skipped);
        CHECK(x.problems.empty());
    }
    CHECK(v[1].respec.predicted == 1);
    CHECK(v[1].respec.queued == 0);
    CHECK(v[1].respec.gas_in == 0);
    CHECK(v[1].respec.gas_out == 1);
}

TEST_CASE("Respec: the late sweep gives up a capture that never comes, and takes a passed one's versions into the maps",
          "[execution][respec][directed]") {
    // --respec-late-sweep, the two revisits the sweep does not queue a job for. A capture whose worker gave it up
    // (unqueue, kNone) is terminal: the sweep gives the revisit up at once and says the sweep done, where a sweep
    // that waited for it would hold the rounds' threads until the pass passed the transaction. A capture that
    // publishes behind the pass (the cursor strictly past it) is predicted and its versions go into the maps, but
    // no job is queued: no thread's run of it would be used. The cursor AT the transaction is different -- its
    // queued job the grace can still claim (the directed grace test) -- so "passed" is strictly past.
    const address recipient = addr_of(201);
    const Scenario sc = token_block(3, {recipient});
    const MemBackend backend{sc.parent};
    const auto rules = silkworm::protocol::rule_set_factory(silkworm::kMainnetConfig);
    Run plain = run_block(backend, make_block(sc, Seal{}), *rules, nullptr);
    REQUIRE(ran_every_transaction(plain.err));
    const Block block = make_block(sc, seal_of(plain.receipts));
    const Captures captured = speculate(backend, sc, block, *rules);
    REQUIRE(captured[1].has_value());
    REQUIRE(captured[2].has_value());

    // The plan made while transaction 1's capture is queued on a worker that then gives it up: kNone is terminal,
    // and the sweep ends without the serial pass ever having run (its cursor never moved).
    const auto given_up = [&] {
        const auto table = table_of(captured, Mode::kApply, true);
        table->queue(1);  // the worker was given it, and is still making it
        silkworm::RespecRun run{*table, block, /*round3=*/false, /*late=*/true};
        run.plan();  // sweeps to the end: transaction 1 unpublished, a revisit; transaction 2 predicted on the map as it stands
        CHECK(run.predicted() == 1);  // transaction 2 reads what transaction 0 wrote to the recipient
        CHECK(run.queued() == 1);     // ...and is queued: no writer before it is itself predicted
        CHECK(run.jobs() == std::vector<uint32_t>{2});
        CHECK(run.late_txs() == 0);
        table->unqueue(1);  // the worker gave it up: no capture will ever come
        std::atomic<bool> cancel{false};
        run.sweep_late(cancel);  // must return: a kNone is given up, never waited for
        CHECK(run.sweep_done());  // and the sweep said it is done
        CHECK(table->serial_cursor() == 0);  // the serial pass never started
        CHECK(run.late_txs() == 0);
        CHECK(run.late_queued() == 0);
        CHECK(run.jobs() == std::vector<uint32_t>{2});  // the plan's job alone: the give-up queued nothing
        CHECK(run.predicted() == 1);  // nothing was predicted after the plan
        run.finish();
    };
    given_up();

    // The capture publishes behind the pass (the pass is at transaction 2, strictly past transaction 1): the
    // revisit is predicted -- the maps take what it writes -- but no job is queued, a run of it would be thrown away.
    const auto passed = [&] {
        const auto table = table_of(captured, Mode::kApply, true);
        table->queue(1);
        silkworm::RespecRun run{*table, block, /*round3=*/false, /*late=*/true};
        run.plan();
        REQUIRE(run.predicted() == 1);
        REQUIRE(run.jobs() == std::vector<uint32_t>{2});
        table->serial_reached(2);  // the serial pass is at transaction 2: strictly past transaction 1
        table->publish(1);         // the worker publishes it behind the pass
        std::atomic<bool> cancel{false};
        run.sweep_late(cancel);
        CHECK(run.sweep_done());
        CHECK(run.late_txs() == 1);   // the late sweep predicted it (it conflicts with transaction 0's write)
        CHECK(run.late_queued() == 0);  // ...and queued nothing: the pass is past it
        CHECK(run.jobs() == std::vector<uint32_t>{2});  // the plan's job alone stands
        CHECK(run.predicted() == 2);
    };
    passed();

    // A worker leaves while the sweep is still held: every remaining revisit is passed-or-none, so late_useful()
    // is false and pick() answers kNoJob before the sweep has said it is done -- the sweep stands on a capture
    // that is still being made, and the workers are not held by it. With a third round the same thread goes on to
    // work3 and leaves there too: no second capture was published, so there is no candidate to predict.
    const auto leave = [&] {
        // Distinct recipients: nothing conflicts, so the plan queues nothing -- what the worker leaves on is the
        // late_useful() answer alone, not a queue it drained first.
        const Scenario sc3 = token_block(3, {addr_of(210), addr_of(211), addr_of(212)});
        const MemBackend backend3{sc3.parent};
        Run plain3 = run_block(backend3, make_block(sc3, Seal{}), *rules, nullptr);
        REQUIRE(ran_every_transaction(plain3.err));
        const Block block3 = make_block(sc3, seal_of(plain3.receipts));
        const Captures captured3 = speculate(backend3, sc3, block3, *rules);
        REQUIRE(captured3[1].has_value());
        const auto table = table_of(captured3, Mode::kApply, true);
        table->queue(1);
        silkworm::RespecRun run{*table, block3, /*round3=*/true, /*late=*/true};
        run.plan();
        CHECK(run.predicted() == 0);  // nothing conflicts
        CHECK(run.queued() == 0);
        table->serial_reached(2);  // the pass is at transaction 2: its remaining revisit is passed
        std::atomic<bool> cancel{false};
        std::thread sweeper{[&] { run.sweep_late(cancel); }};  // held on transaction 1's capture, still being made
        std::thread worker{[&] {
            silkworm::RespecWorker w{block3, silkworm::kMainnetConfig, backend3, run.map(), {}};
            run.work(w, cancel);
            RespecWorker w3{block3, silkworm::kMainnetConfig, backend3, run.map3(), {}};
            run.work3(w3, cancel);
        }};
        worker.join();  // returning is the assertion: the sweep had nothing useful left for it
        CHECK(!run.sweep_done());  // the sweep is still on transaction 1's capture, which never comes here
        CHECK(run.late_txs() == 0);
        CHECK(run.late_queued() == 0);
        table->unqueue(1);  // the worker gives the capture up: the sweep is let go
        sweeper.join();
        CHECK(run.sweep_done());
        run.finish();
    };
    leave();
}

}  // namespace

TEST_CASE("Respec: the version map says what the serial application of the captures leaves", "[execution][respec][map]") {
    struct Run1 {
        const char* name;
        uint64_t seed, count;
        GenOptions options;
    };
    const Run1 runs[] = {
        {"structured contracts", 21, 700, {}},
        {"byte-soup contracts", 22, 300, {.soup = true}},
        {"before Prague", 23, 300, {.timestamp = kCancun}},
        {"no system contracts", 24, 200, {.system_contracts = false}},
    };
    for (auto r : runs) {
        uint64_t first = 0;
        if (!silkworm::test::soak_entry(r.seed, first, r.count)) continue;
        DYNAMIC_SECTION(r.name << " (seed " << r.seed << ")") {
            MapEvents events;
            uint64_t blocks = 0, skipped = 0, bad = 0;
            std::vector<std::string> failures;
            for (uint64_t it = first; it < first + r.count; ++it) {
                const Scenario sc = random_block(r.seed, it, r.options);
                bool skip = false;
                const std::string diff = map_against_reference(sc, events, skip);
                ++blocks;
                if (skip) ++skipped;
                if (!diff.empty()) {
                    ++bad;
                    if (failures.size() < 3) failures.push_back(diff);
                }
            }
            INFO(blocks << " blocks, " << skipped << " rejected by the plain run; events: " << events.creations << " creations, "
                        << events.deletions << " deletions, " << events.code_sets << " code sets, " << events.deltas << " deltas, "
                        << events.slots << " slot writes");
            std::string failure_text;
            for (const auto& f : failures) failure_text += "\n" + f;
            INFO(failure_text);
            CHECK(bad == 0);
            if (!silkworm::test::soak().replay) {
                CHECK(skipped * 10 <= blocks);
                // The cases the map is for must be in what it was tested on.
                CHECK(events.deltas > blocks);
                CHECK(events.creations > 0);
                CHECK(events.code_sets > 0);
                CHECK(events.slots > 100);
                CHECK(events.deletions > 0);
            }
        }
    }
}

// ---- --sweep-in-wait: the same captures planned twice -----------------------------------------

//! The accounts and slots a plan's map is compared on: every one the parent, the coinbase and the captures name, and a
//! few slots of the token accounts.
std::set<address> plan_addrs(const Scenario& sc, const Captures& caps) {
    std::set<address> addrs{sc.coinbase};
    for (const auto& [a, acct] : sc.parent) addrs.insert(a);
    for (const auto& c : caps) {
        if (!c) continue;
        for (const auto& r : c->accounts) addrs.insert(r.addr);
        for (const auto& r : c->slots) addrs.insert(r.addr);
        for (const auto& m : c->diff.modified_accounts) addrs.insert(m.addr);
        for (const auto& a : c->diff.deleted_accounts) addrs.insert(a);
    }
    return addrs;
}

std::set<std::pair<address, bytes32>> plan_keys(const Scenario& sc, const Captures& caps) {
    std::set<std::pair<address, bytes32>> keys;
    for (const auto& [a, acct] : sc.parent) {
        for (const auto& [k, v] : acct.storage) keys.emplace(a, k);
    }
    for (const auto& c : caps) {
        if (!c) continue;
        for (const auto& r : c->slots) keys.emplace(r.addr, r.key);
        for (const auto& m : c->diff.modified_accounts) {
            for (const auto& [k, v] : m.modified_storage) keys.emplace(m.addr, k);
        }
    }
    for (const address& a : {kToken, addr_of(10), addr_of(11), addr_of(12), addr_of(13)}) {
        for (uint64_t k = 0; k <= 8; ++k) keys.emplace(a, word(k));
    }
    return keys;
}

//! The block as the plain run seals it and what the workers record of it; none when a transaction did not run.
std::optional<std::pair<Block, Captures>> captured_block(const Scenario& sc) {
    const MemBackend backend{sc.parent};
    const auto rules = silkworm::protocol::rule_set_factory(silkworm::kMainnetConfig);
    Run plain = run_block(backend, make_block(sc, Seal{}), *rules, nullptr);
    if (!ran_every_transaction(plain.err)) return std::nullopt;
    const Block block = make_block(sc, seal_of(plain.receipts));
    Captures caps = speculate(backend, sc, block, *rules);
    return std::make_pair(block, std::move(caps));
}

//! What differs between the plan the sweep makes as it always does and the plan with each published capture prepared in
//! the barrier's wait (--sweep-in-wait) and applied by the sweep's steps, both over the same published captures; "" for
//! nothing. `prepared` gets the number the wait prepared.
std::string plans_differ(const Scenario& sc, const Block& block, const Captures& caps, const std::vector<uint8_t>& unpub,
                          uint32_t& prepared, bool late = false) {
    const auto table_with = [&] {
        auto t = std::make_unique<ReuseTable>(caps.size(), Mode::kApply);
        t->serial_meter = true;
        for (size_t i = 0; i < caps.size(); ++i) {
            if (!caps[i] || unpub[i]) continue;
            t->slot(i) = *caps[i];
            t->publish(i);
        }
        return t;
    };
    const auto plain = table_with();
    silkworm::RespecRun off{*plain, block, /*round3*/ false, late};  // late: --respec-late-sweep, the live path (predict_add)
    off.plan();
    const auto waited = table_with();
    silkworm::RespecRun on{*waited, block, /*round3*/ false, late};
    on.set_sweep_in_wait(true);
    on.plan_begin();
    while (on.sweep_wait()) {
    }
    on.plan_sweep();
    prepared = on.sw_wait_txs();
    Problems out;
    if (late) {  // the locked path: what the transactions wrote is in a map the late sweep would read
        for (uint32_t i = 0; i < sc.txs.size(); ++i) {
            if (off.map().added(i) != on.map().added(i)) {
                out.add("added tx " + std::to_string(i) + " " + std::to_string(off.map().added(i)) + "/" +
                         std::to_string(on.map().added(i)));
                break;
            }
        }
    }
    if (off.predicted() != on.predicted()) {
        out.add("predicted " + std::to_string(off.predicted()) + " vs " + std::to_string(on.predicted()));
    }
    if (off.queued() != on.queued()) out.add("queued " + std::to_string(off.queued()) + " vs " + std::to_string(on.queued()));
    if (off.jobs() != on.jobs()) out.add("jobs");
    if (off.map().versions() != on.map().versions()) out.add("versions " + std::to_string(off.map().versions()) + " vs " + std::to_string(on.map().versions()));
    const std::set<address> addrs = plan_addrs(sc, caps);
    const std::set<std::pair<address, bytes32>> keys = plan_keys(sc, caps);
    for (uint32_t i = 0; i <= sc.txs.size() && out.empty(); ++i) {
        for (const address& a : addrs) {
            VersionMap::AcctState x{}, y{};
            const bool fx = off.map().account_before(a, i, x);
            const bool fy = on.map().account_before(a, i, y);
            if (fx != fy) {
                std::string ws = " versions off";
                for (const auto& [t, kk] : off.map().versions_of(a)) ws += " " + std::to_string(t) + ":" + std::to_string(kk);
                ws += " on";
                for (const auto& [t, kk] : on.map().versions_of(a)) ws += " " + std::to_string(t) + ":" + std::to_string(kk);
                out.add("before tx " + std::to_string(i) + ", account " + hex(a) + (fx ? " off-only" : " on-only") + ws);
                break;
            }
            if (fx && (x.exists != y.exists || x.nonce != y.nonce || x.balance != y.balance ||
                        std::memcmp(x.code_hash.bytes, y.code_hash.bytes, 32) != 0)) {
                out.add("before tx " + std::to_string(i) + ", account " + hex(a) + " exists " +
                         std::to_string(x.exists) + "/" + std::to_string(y.exists) + " nonce " + std::to_string(x.nonce) +
                         "/" + std::to_string(y.nonce) + " balance " + intx::to_string(x.balance) + "/" +
                         intx::to_string(y.balance) + " code " + hex(x.code_hash) + "/" + hex(y.code_hash));
                break;
            }
        }
        for (const auto& [a, k] : keys) {
            if (!out.empty()) break;
            bytes32 x{}, y{};
            const bool fx = off.map().slot_before(a, k, i, x);
            const bool fy = on.map().slot_before(a, k, i, y);
            if (fx != fy) {
                out.add("before tx " + std::to_string(i) + ", slot " + hex(a) + ":" + hex(k) + (fx ? " off-only" : " on-only"));
            } else if (x != y) {
                out.add("before tx " + std::to_string(i) + ", slot " + hex(a) + ":" + hex(k) + " " + hex(x) + " vs " + hex(y));
            }
        }
    }
    off.finish();
    on.finish();
    return out.str();
}

//! The captures of the block, every second one not yet published when the plan is made (the sweep at the release
//! leaves those aside, as without the flag), else all of them.
std::vector<uint8_t> unpublished_mask(const Captures& caps, bool every_other) {
    std::vector<uint8_t> unpub(caps.size(), 0);
    if (!every_other) return unpub;
    for (size_t i = 0; i < caps.size(); ++i) unpub[i] = caps[i] ? static_cast<uint8_t>(i & 1) : 1;
    return unpub;
}

uint32_t published_count(const Captures& caps, const std::vector<uint8_t>& unpub) {
    uint32_t n = 0;
    for (size_t i = 0; i < caps.size(); ++i) n += caps[i] && !unpub[i];
    return n;
}

TEST_CASE("Respec: --sweep-in-wait prepares the published captures and leaves the plan, and the map, the flag-off sweep's",
          "[execution][respec][directed][sweepwait]") {
    const Scenario sc = token_block(6, {addr_of(200), addr_of(201)});
    const auto captured = captured_block(sc);
    REQUIRE(captured.has_value());
    const auto& [block, caps] = *captured;
    // All captures published when the plan is made, and every second one not yet: the sweep at the release leaves
    // those aside, as without the flag. late: --respec-late-sweep's locked steps (predict_add), node A's live path.
    for (const bool late : {false, true}) {
        for (const bool every_other : {false, true}) {
            INFO("late sweep: " << late << ", every other capture unpublished: " << every_other);
            const std::vector<uint8_t> unpub = unpublished_mask(caps, every_other);
            uint32_t prepared = 0;
            const std::string diff = plans_differ(sc, block, caps, unpub, prepared, late);
            INFO(diff);
            CHECK(diff.empty());
            // The wait prepared every capture that had published, and only those: the machinery ran.
            CHECK(prepared == published_count(caps, unpub));
            CHECK(prepared > 0);
        }
    }
}

TEST_CASE("Respec: --sweep-in-wait leaves the plan and the map the flag-off plan leaves, over random blocks",
          "[execution][respec][map][sweepwait]") {
    struct Run1 {
        const char* name;
        uint64_t seed, count;
        GenOptions options;
    };
    const Run1 runs[] = {
        {"structured contracts", 21, 150, {}},
        {"byte-soup contracts", 22, 100, {.soup = true}},
        {"before Prague", 23, 100, {.timestamp = kCancun}},
        {"no system contracts", 24, 100, {.system_contracts = false}},
    };
    for (auto r : runs) {
        uint64_t first = 0;
        if (!silkworm::test::soak_entry(r.seed, first, r.count)) continue;
        DYNAMIC_SECTION(r.name << " (seed " << r.seed << ")") {
            uint64_t blocks = 0, skipped = 0, bad = 0, prepared_blocks = 0;
            std::vector<std::string> failures;
            for (uint64_t it = first; it < first + r.count; ++it) {
                const Scenario sc = random_block(r.seed, it, r.options);
                const auto captured = captured_block(sc);
                ++blocks;
                if (!captured) {
                    ++skipped;
                    continue;
                }
                const auto& [block, caps] = *captured;
                const bool late = ((it - first) & 1) != 0;  // every second block through the late sweep's locked steps
                uint32_t prepared = 0;
                const std::string diff = plans_differ(sc, block, caps, unpublished_mask(caps, false), prepared, late);
                if (prepared == published_count(caps, unpublished_mask(caps, false))) ++prepared_blocks;
                if (!diff.empty()) {
                    ++bad;
                    if (failures.size() < 3) failures.push_back(diff);
                }
            }
            INFO(blocks << " blocks, " << skipped << " rejected by the plain run, " << prepared_blocks << " with every capture prepared");
            std::string failure_text;
            for (const auto& f : failures) failure_text += "\n" + f;
            INFO(failure_text);
            CHECK(bad == 0);
            if (!silkworm::test::soak().replay) {
                CHECK(skipped * 10 <= blocks);
                // The wait's preparing is what was compared: the blocks must have run it.
                CHECK(prepared_blocks * 10 > blocks * 9);
            }
        }
    }
}

TEST_CASE("Respec: the prediction is the serial pass's own check made on the state the map expects", "[execution][respec][prediction]") {
    // Until the first capture that fails, the state the serial pass holds is exactly what the map holds (every capture that held
    // was applied as the map applies it), so the prediction is the serial pass's own decision: the first transaction that is
    // predicted to conflict is the first that does, and a block with no conflict has no prediction. After the first failure the
    // map holds what that transaction's first capture left, not what executing it leaves, and the prediction is only as good as
    // that. What it cannot know at all is what the block-start system calls wrote (EIP-4788, EIP-2935), which is why the blocks
    // here have no contract that reads those.
    struct Totals {
        uint64_t blocks{0}, skipped{0}, compared{0}, with_conflict{0}, wrong{0};
        uint64_t predicted{0}, failed{0}, hit{0}, missed{0}, false_pred{0};
        std::vector<std::string> failures;
    };
    Totals t;
    const GenOptions options{.system_contracts = false};
    uint64_t seed = 31, first = 0, count = 600;
    (void)silkworm::test::soak_entry(seed, first, count);
    for (uint64_t it = first; it < first + count; ++it) {
        const Scenario sc = random_block(seed, it, options);
        const auto v = check_all(sc, {Pass{.mode = Mode::kApply, .keep_captures = true}, Pass{.mode = Mode::kApply, .respec = Round2::kBefore}});
        ++t.blocks;
        if (v[0].skipped) {
            ++t.skipped;
            continue;
        }
        // Transactions with no first capture (the sender is funded by another worker's transaction) are executed by the serial
        // pass whatever the map says, and the map does not know what they do: judge the prefix before the first of them.
        size_t horizon = v[0].caps.size();
        for (size_t i = 0; i < v[0].caps.size(); ++i) {
            if (!v[0].caps[i]) {
                horizon = i;
                break;
            }
        }
        const uint32_t failed_at = v[0].stats.first_conflict;
        size_t predicted_at = v[1].predicted.size();
        for (size_t i = 0; i < v[1].predicted.size(); ++i) {
            if (v[1].predicted[i] != 0) {
                predicted_at = i;
                break;
            }
        }
        if (failed_at != UINT32_MAX) ++t.with_conflict;
        // The whole block: how often is what the prediction marks what fails? (Failures of the pass without a second round.)
        t.predicted += v[1].respec.predicted;
        t.failed += v[0].stats.conflict;
        const bool judged = std::min<size_t>(failed_at, predicted_at) < horizon || (failed_at == UINT32_MAX && predicted_at == v[1].predicted.size());
        if (!judged) continue;
        ++t.compared;
        const bool same = (failed_at == UINT32_MAX && predicted_at == v[1].predicted.size()) || failed_at == predicted_at;
        if (!same) {
            ++t.wrong;
            if (t.failures.size() < 3) {
                t.failures.push_back(sc.name + ": the first first-capture to fail is " + (failed_at == UINT32_MAX ? std::string{"none"} : std::to_string(failed_at)) +
                                     ", the first predicted is " + (predicted_at == v[1].predicted.size() ? std::string{"none"} : std::to_string(predicted_at)) +
                                     "; fails" + conflicts_of(v[0].stats));
            }
        }
    }
    INFO(t.blocks << " blocks, " << t.skipped << " rejected by the plain run, " << t.compared << " compared, " << t.with_conflict << " with a conflict; "
                  << t.predicted << " predicted over " << t.failed << " failures");
    std::string failure_text;
    for (const auto& f : t.failures) failure_text += "\n" + f;
    INFO(failure_text);
    CHECK(t.wrong == 0);
    if (!silkworm::test::soak().replay) {
        CHECK(t.skipped * 10 <= t.blocks);
        CHECK(t.compared * 2 >= t.blocks);
        CHECK(t.with_conflict * 3 >= t.blocks);  // a campaign without conflicts tests nothing
        CHECK(t.predicted > 0);
    }
}

namespace {

struct RespecReport {
    uint64_t blocks{0}, skipped{0}, bad{0}, txs{0}, applied{0}, conflicts{0};
    uint64_t predicted{0}, queued{0}, run{0}, tried{0}, held{0}, failed{0}, missed{0}, false_pred{0}, shadow_held{0};
    uint64_t r3_predicted{0}, r3_clean{0}, r3_queued{0}, r3_run{0}, r3_tried{0}, r3_held{0}, r3_applied{0}, r3_failed{0},
        r3_missed{0}, r3_stolen{0}, r3_late{0}, r3_skipped{0};  // the third round's, over its apply and shadow passes
    //! The grace and the late sweep over the withheld-capture passes (grace_late): what the sweep kept going
    //! predicted and queued after the plan, and the queued jobs a thread took within the grace.
    uint64_t late_txs{0}, late_queued{0}, grace_claimed{0};
    uint64_t gas_in{0};
    std::vector<std::string> failures;
};

//! Every block goes through the apply pass and the shadow pass, each with second captures made before the serial pass and made
//! beside it (threads that the serial pass may find in the middle of a transaction, or not have started) -- and each of the
//! two with a third round on the same threads once the second has drained them: the
//! second round's failures run against the twice-updated overlay, tried by the serial pass exactly where the second failed,
//! applied in the apply pass and only compared in the shadow one.
RespecReport run_respec_campaign(uint64_t seed, uint64_t first, uint64_t count, const GenOptions& options,
                                 bool per_field = false, bool grace_late = false, bool job_gas_used = false) {
    std::vector<Pass> passes;
    size_t hold_at = 0;  // where the withheld-capture passes begin, for the report
    passes.push_back(Pass{.mode = Mode::kApply, .respec = Round2::kBefore, .respec_threads = 3});
    passes.push_back(Pass{.mode = Mode::kShadow, .respec = Round2::kBefore, .respec_threads = 2});
    passes.push_back(Pass{.mode = Mode::kApply, .respec = Round2::kDuring, .respec_threads = 4});
    passes.push_back(Pass{.mode = Mode::kShadow, .respec = Round2::kDuring, .respec_threads = 1});
    passes.push_back(Pass{.mode = Mode::kApply, .respec = Round2::kBefore, .respec_threads = 3, .round3 = true});
    passes.push_back(Pass{.mode = Mode::kShadow, .respec = Round2::kBefore, .respec_threads = 2, .round3 = true});
    passes.push_back(Pass{.mode = Mode::kApply, .respec = Round2::kDuring, .respec_threads = 4, .round3 = true});
    passes.push_back(Pass{.mode = Mode::kShadow, .respec = Round2::kDuring, .respec_threads = 1, .round3 = true});
    // The review's F6, over random blocks: the third round's parent state alone has lost the code of every contract of the
    // scenario's parent, so a third-round run that would need it is refused (the overlay shows the account absent, never as
    // one that has no code), the candidate is skipped, and the block still ends in the plain run's.
    passes.push_back(
        Pass{.mode = Mode::kApply, .respec = Round2::kBefore, .respec_threads = 2, .round3 = true, .hide_code3 = true});
    // The grace and the late sweep (--respec-claim-grace-us, --respec-late-sweep), over random blocks: the pass
    // gives a queued job's threads a moment before it takes it, and the plan's sweep is kept going beside the
    // pass -- which a late pass always runs beside (the sweep stops where a first capture is still missing, and
    // the serial pass passing that transaction is what lets it go on).
    if (grace_late) {
        passes.push_back(Pass{.mode = Mode::kApply, .respec = Round2::kDuring, .respec_threads = 3, .claim_grace_us = 500, .late = true});
        passes.push_back(Pass{.mode = Mode::kShadow, .respec = Round2::kDuring, .respec_threads = 1, .claim_grace_us = 500, .late = true});
        passes.push_back(
            Pass{.mode = Mode::kApply, .respec = Round2::kDuring, .respec_threads = 4, .claim_grace_us = 500, .late = true});
        passes.push_back(Pass{.mode = Mode::kApply, .respec = Round2::kDuring, .respec_threads = 3, .round3 = true,
                              .claim_grace_us = 500, .late = true});
        // ...and with a scattered subset of the first captures withheld from the table's build, published by a
        // thread during the pass: the sweep kept going really revisits -- it stands on each until it comes,
        // predicts and queues what the pass has not passed, and the pass takes what is ready when it asks. Both
        // flags' figures move, and the block is still the plain run's.
        hold_at = passes.size();
        passes.push_back(Pass{.mode = Mode::kApply, .respec = Round2::kDuring, .respec_threads = 3, .claim_grace_us = 500,
                              .late = true, .late_hold = true});
        passes.push_back(Pass{.mode = Mode::kShadow, .respec = Round2::kDuring, .respec_threads = 2, .claim_grace_us = 500,
                              .late = true, .late_hold = true});
        passes.push_back(Pass{.mode = Mode::kApply, .respec = Round2::kDuring, .respec_threads = 4, .round3 = true,
                              .claim_grace_us = 500, .late = true, .late_hold = true});
    }
    if (per_field) {
        for (auto& p : passes) p.per_field = true;
    }
    if (job_gas_used) {
        for (auto& p : passes) p.job_gas_used = true;
    }
    RespecReport rep;
    for (uint64_t it = first; it < first + count; ++it) {
        const Scenario sc = random_block(seed, it, options);
        std::vector<Verdict> v = check_all(sc, passes);
        ++rep.blocks;
        if (v.front().skipped) {
            ++rep.skipped;
            continue;
        }
        rep.txs += sc.txs.size();
        const auto& first_pass = v[0];
        rep.applied += first_pass.stats.applied;
        rep.conflicts += first_pass.stats.conflict;
        rep.predicted += first_pass.respec.predicted;
        rep.queued += first_pass.respec.queued;
        rep.run += first_pass.respec.run;
        rep.tried += first_pass.stats.r2_tried;
        rep.held += first_pass.stats.r2_held;
        rep.failed += first_pass.stats.r2_failed;
        rep.missed += first_pass.stats.r2_missed;
        rep.false_pred += first_pass.stats.r2_false;
        rep.shadow_held += v[1].stats.r2_held;
        for (const auto& x : v) rep.gas_in += x.respec.gas_in;
        for (const size_t p : {size_t{4}, size_t{5}, size_t{6}, size_t{7}, size_t{8}}) {
            const auto& x = v[p];
            rep.r3_predicted += x.respec.r3_predicted;
            rep.r3_clean += x.respec.r3_clean;
            rep.r3_queued += x.respec.r3_queued;
            rep.r3_run += x.respec.r3_run;
            rep.r3_tried += x.stats.r3_tried;
            rep.r3_held += x.stats.r3_held;
            rep.r3_applied += x.stats.r3_applied;
            rep.r3_failed += x.stats.r3_failed;
            rep.r3_missed += x.stats.r3_missed;
            rep.r3_stolen += x.stats.r3_stolen;
            rep.r3_late += x.stats.r3_late;
            rep.r3_skipped += x.respec.r3_skipped;
        }
        // The grace and the late sweep, over the withheld-capture passes: the sweep kept going queued what the
        // plan could not (its revisits), and the pass gave the queue's threads a moment and was taken up.
        for (size_t p = hold_at; hold_at != 0 && p < passes.size(); ++p) {
            rep.late_txs += v[p].respec.late_txs;
            rep.late_queued += v[p].respec.late_queued;
            rep.grace_claimed += v[p].stats.r2_grace_claimed;
        }
        bool bad = false;
        for (size_t p = 0; p < v.size(); ++p) {
            if (v[p].problems.empty()) continue;
            bad = true;
            if (rep.failures.size() < 3) {
                rep.failures.push_back(sc.name + (passes[p].mode == Mode::kShadow ? " in shadow mode" : "") +
                                       (passes[p].respec == Round2::kDuring ? " beside the threads" : "") +
                                       (passes[p].round3 ? " with a third round" : "") + v[p].problems);
            }
        }
        if (bad) ++rep.bad;
    }
    return rep;
}

}  // namespace

TEST_CASE("Respec: random blocks give the plain run's result, state and witness with second captures", "[execution][respec][campaign]") {
    struct C {
        const char* name;
        uint64_t seed, count;
        GenOptions options;
        bool per_field{false};
        bool grace_late{false};
        bool job_gas_used{false};
    };
    const C campaigns[] = {
        {"structured contracts", 41, 800, {}},
        {"byte-soup contracts", 42, 300, {.soup = true}},
        {"before Prague", 43, 300, {.timestamp = kCancun}},
        {"no system contracts", 44, 300, {.system_contracts = false}},
        {"per-field", 45, 300, {}, true},
        {"grace and late sweep", 46, 300, {}, false, true},
        {"per-field, grace and late sweep", 47, 300, {}, true, true},
        {"declared gas over 3 M, admitted on the gas used", 48, 300, {.heavy_gas = true}, false, false, true},
        {"declared gas over 3 M, admitted on the gas used, per-field, with grace and late sweep", 49, 300, {.heavy_gas = true}, true, true, true},
    };
    for (auto c : campaigns) {
        uint64_t first = 0;
        if (!silkworm::test::soak_entry(c.seed, first, c.count)) continue;
        DYNAMIC_SECTION(c.name << " (seed " << c.seed << ")") {
        const RespecReport rep = run_respec_campaign(c.seed, first, c.count, c.options, c.per_field, c.grace_late, c.job_gas_used);
            if (std::getenv("RESPEC_REPORT") != nullptr) {  // the figures of a campaign, for whoever wants to read them
                std::fprintf(stderr,
                             "respec campaign %s: %llu blocks (%llu rejected), %llu txs; first-capture conflicts %llu, applied %llu; predicted %llu, queued %llu, run %llu; "
                             "second captures tried %llu, held %llu, failed %llu (shadow held %llu); missed %llu, predicted yet held %llu; "
                             "third round: predicted %llu, cleaned %llu, queued %llu, run %llu, tried %llu, held %llu (applied %llu in the apply passes), failed %llu, "
                             "missed %llu, stolen %llu, late %llu, skipped %llu; "
                             "late sweep: predicted %llu, queued %llu; grace claimed %llu\n",
                             c.name, static_cast<unsigned long long>(rep.blocks), static_cast<unsigned long long>(rep.skipped),
                             static_cast<unsigned long long>(rep.txs), static_cast<unsigned long long>(rep.conflicts),
                             static_cast<unsigned long long>(rep.applied), static_cast<unsigned long long>(rep.predicted),
                             static_cast<unsigned long long>(rep.queued), static_cast<unsigned long long>(rep.run),
                             static_cast<unsigned long long>(rep.tried), static_cast<unsigned long long>(rep.held),
                             static_cast<unsigned long long>(rep.failed), static_cast<unsigned long long>(rep.shadow_held),
                             static_cast<unsigned long long>(rep.missed), static_cast<unsigned long long>(rep.false_pred),
                             static_cast<unsigned long long>(rep.r3_predicted), static_cast<unsigned long long>(rep.r3_clean),
                             static_cast<unsigned long long>(rep.r3_queued), static_cast<unsigned long long>(rep.r3_run),
                             static_cast<unsigned long long>(rep.r3_tried), static_cast<unsigned long long>(rep.r3_held),
                             static_cast<unsigned long long>(rep.r3_applied), static_cast<unsigned long long>(rep.r3_failed),
                             static_cast<unsigned long long>(rep.r3_missed), static_cast<unsigned long long>(rep.r3_stolen),
                             static_cast<unsigned long long>(rep.r3_late), static_cast<unsigned long long>(rep.r3_skipped),
                             static_cast<unsigned long long>(rep.late_txs), static_cast<unsigned long long>(rep.late_queued),
                             static_cast<unsigned long long>(rep.grace_claimed));
            }
            INFO(rep.blocks << " blocks, " << rep.skipped << " rejected by the plain run, " << rep.txs << " transactions, " << rep.applied
                            << " applied, " << rep.conflicts << " conflicted; predicted " << rep.predicted << ", queued " << rep.queued
                            << ", run " << rep.run << ", second captures tried " << rep.tried << ", held " << rep.held << ", failed "
                            << rep.failed << ", first captures missed " << rep.missed << ", predicted yet held " << rep.false_pred
                            << "; third round: predicted " << rep.r3_predicted << ", cleaned " << rep.r3_clean << ", queued "
                            << rep.r3_queued << ", run " << rep.r3_run << ", tried " << rep.r3_tried << ", held " << rep.r3_held
                            << ", failed " << rep.r3_failed << ", missed " << rep.r3_missed
                            << (c.grace_late ? "; late sweep: predicted " : "") << (c.grace_late ? rep.late_txs : 0)
                            << (c.grace_late ? ", queued " : "") << (c.grace_late ? rep.late_queued : 0)
                            << (c.grace_late ? "; grace claimed " : "") << (c.grace_late ? rep.grace_claimed : 0));
            std::string failures;
            for (const auto& f : rep.failures) failures += "\n" + f;
            INFO(failures);
            CHECK(rep.bad == 0);
            if (!silkworm::test::soak().replay) {
                CHECK(rep.skipped * 10 <= rep.blocks);
                // A campaign in which no second capture is ever applied, or none ever fails, tests nothing.
                CHECK(rep.held > 0);
                CHECK(rep.shadow_held > 0);
                CHECK(rep.tried == rep.held + rep.failed);
                CHECK(rep.predicted > rep.txs / 40);
                // The third round: candidates are asked (the published second captures, each once at least), the serial pass
                // tries a third capture only where a second one failed, and what it applied it applied in the apply pass alone.
                CHECK(rep.r3_predicted + rep.r3_clean > 0);
                CHECK(rep.r3_tried == rep.r3_held + rep.r3_failed);
                CHECK(rep.r3_applied <= rep.r3_held);
                CHECK(rep.r3_run <= rep.r3_queued);
                if (c.job_gas_used) CHECK(rep.gas_in > 0);
                // A campaign whose late sweep never queued a revisit, or whose grace never let a thread's run be
                // taken, tests neither flag: the withheld-capture passes must have exercised both.
                if (c.grace_late) {
                    CHECK(rep.late_txs > 0);
                    CHECK(rep.late_queued > 0);
                    CHECK(rep.grace_claimed > 0);
                }
            }
        }
    }
}

// ---- a block shaped like the ones the node runs (a benchmark, not a test: "[.][bench]") -------------------------------------
//
// ~260 transactions from as many senders: plain transfers (no conflicts: a balance that is only paid into is a delta), ERC-20
// transfers to a few hot recipients (a chain through each recipient's balance slot), and swaps through two constant-product pools
// (a chain through the pool's reserves and its two token balances, through arithmetic that is not a delta), and counters. The
// speculative workers' split is a hash of the senders' addresses into 64 buckets, a stand-in for the node's sender chains
// (one sender's transactions one worker; several senders to a worker, as with the chains). This measures what the second round does to the
// serial pass on such a block: how many transactions it executes, what the pass takes, what the prediction costs.
//
//   zilkworm.tests "[bench]"      (RESPEC_BENCH_REPS=n, RESPEC_BENCH_LOOP=n, RESPEC_BENCH_THREADS=n)

namespace {

//! swap(amount_in): token0 in, token1 out, through reserves in slots 0 and 1; pulls token0 from the caller and pays token1 to
//! it by calling the two tokens. `loop` rounds of hashing beforehand stand in for the arithmetic a real router does.
Bytes pool_code(const address& token0, const address& token1, unsigned loop) {
    Asm a;
    const Asm::Label spin = a.label();
    if (loop != 0) {
        a.push(loop);
        a.place(spin);
        a.op(DUP1).push(0).op(MSTORE).push(32).push(0).op(0x20).op(POP);
        a.push(1).op(SWAP1).op(SUB).op(DUP1).jumpi(spin);
        a.op(POP);
    }
    a.push(0).op(CALLDATALOAD);                       // [amt]
    a.push(0).op(SLOAD);                              // [amt, r0]
    a.push(1).op(SLOAD);                              // [amt, r0, r1]
    a.op(0x82).push(997).op(0x02);                    // DUP3, MUL: amt * 997                         [amt, r0, r1, a]
    a.op(DUP1).op(0x82).op(0x02);                     // a * r1                                       [amt, r0, r1, a, num]
    a.op(SWAP1);                                      //                                              [amt, r0, r1, num, a]
    a.op(0x84).push(1000).op(0x02);                   // r0 * 1000                                    [amt, r0, r1, num, a, r0k]
    a.op(ADD);                                        //                                              [amt, r0, r1, num, den]
    a.op(SWAP1).op(DIV);                              // out = num / den                              [amt, r0, r1, out]
    a.op(SWAP1).op(0x81).op(SWAP1).op(SUB);           // r1 - out                                     [amt, r0, out, r1 - out]
    a.push(1).op(SSTORE);                             //                                              [amt, r0, out]
    a.op(SWAP1).op(0x82).op(ADD);                     // r0 + amt                                     [amt, out, r0 + amt]
    a.push(0).op(SSTORE);                             //                                              [amt, out]
    // token0.pull(caller, pool, amt)
    a.op(0x33).push(0x100).op(MSTORE);
    a.op(ADDRESS).push(0x120).op(MSTORE);
    a.op(0x81).push(0x140).op(MSTORE);
    a.push(0).push(0).push(96).push(0x100).push(0).push_addr(token0).op(GAS).op(CALL).op(POP);
    // token1.pull(pool, caller, out)
    a.op(ADDRESS).push(0x100).op(MSTORE);
    a.op(0x33).push(0x120).op(MSTORE);
    a.op(DUP1).push(0x140).op(MSTORE);
    a.push(0).push(0).push(96).push(0x100).push(0).push_addr(token1).op(GAS).op(CALL).op(POP);
    a.op(STOP);
    return a.build();
}

Bytes counter_code() {
    Asm a;
    a.push(1).op(SLOAD).push(1).op(ADD).push(1).op(SSTORE).op(STOP);
    return a.build();
}

struct Shape {
    size_t eth{110}, usdt_hot{16}, usdt_cold{14}, usdc_hot{10}, usdc_cold{10}, swaps1{12}, swaps2{4}, counters{8};
    unsigned loop{200};
    uint64_t seed{1};
};

//! The block's worker for a transaction: a hash of the sender's address into W buckets, a stand-in for the
//! chains' claim (one sender's transactions one worker; several senders to a worker).
size_t bucket_of(const address& sender, size_t buckets) {
    uint32_t h = 0;
    std::memcpy(&h, sender.bytes + 16, 4);
    return h % buckets;
}

Scenario mainnet_shaped(const Shape& sh) {
    Scenario sc;
    sc.name = "mainnet-shaped block";
    sc.coinbase = addr_of(2);
    sc.parent[sc.coinbase] = eoa(1'000'000);
    const address usdt = addr_of(60), usdc = addr_of(61), weth = addr_of(62), pool1 = addr_of(70), pool2 = addr_of(71), counter = addr_of(72);
    std::vector<address> hot_usdt, hot_usdc;
    for (uint8_t i = 0; i < 3; ++i) hot_usdt.push_back(addr_of(static_cast<uint8_t>(200 + i)));
    for (uint8_t i = 0; i < 2; ++i) hot_usdc.push_back(addr_of(static_cast<uint8_t>(210 + i)));
    Acct t_usdt = contract(token_code()), t_usdc = contract(token_code()), t_weth = contract(token_code());
    for (const address& h : hot_usdt) t_usdt.storage[slot_of_balance(h)] = word(5);
    for (const address& h : hot_usdc) t_usdc.storage[slot_of_balance(h)] = word(5);
    // pools: reserves, and the tokens they hold
    Acct p1 = contract(pool_code(usdc, weth, sh.loop)), p2 = contract(pool_code(usdt, weth, sh.loop));
    p1.storage[word(0)] = word(2'000'000'000'000ull);
    p1.storage[word(1)] = word(1'000'000'000'000ull);
    p2.storage[word(0)] = word(1'000'000'000'000ull);
    p2.storage[word(1)] = word(500'000'000'000ull);
    t_usdc.storage[slot_of_balance(pool1)] = word(2'000'000'000'000ull);
    t_weth.storage[slot_of_balance(pool1)] = word(1'000'000'000'000ull);
    t_usdt.storage[slot_of_balance(pool2)] = word(1'000'000'000'000ull);
    t_weth.storage[slot_of_balance(pool2)] = word(500'000'000'000ull);

    struct Planned {
        address from;
        address to;
        Bytes data;
        uint64_t value;
        uint64_t gas;
    };
    std::vector<Planned> plan;
    uint16_t next_sender = 0;
    auto sender = [&]() {
        address a{};
        a.bytes[0] = 0x20;
        a.bytes[16] = static_cast<uint8_t>(next_sender * 37);  // what the bucket is made of (bytes 16..19 mod W)
        a.bytes[18] = static_cast<uint8_t>(next_sender >> 8);
        a.bytes[19] = static_cast<uint8_t>(next_sender);
        ++next_sender;
        return a;
    };
    auto fund = [&](const address& s, uint64_t usdt_bal, uint64_t usdc_bal, uint64_t weth_bal) {
        sc.parent[s] = eoa(rich());
        if (usdt_bal != 0) t_usdt.storage[slot_of_balance(s)] = word(usdt_bal);
        if (usdc_bal != 0) t_usdc.storage[slot_of_balance(s)] = word(usdc_bal);
        if (weth_bal != 0) t_weth.storage[slot_of_balance(s)] = word(weth_bal);
    };
    for (size_t i = 0; i < sh.eth; ++i) {
        const address s = sender();
        fund(s, 0, 0, 0);
        address to{};
        to.bytes[0] = 0x30;
        to.bytes[19] = static_cast<uint8_t>(i % 200);
        plan.push_back({s, to, {}, 1 + i, 21'000});
    }
    for (size_t i = 0; i < sh.usdt_hot + sh.usdt_cold; ++i) {
        const address s = sender();
        fund(s, 1'000'000, 0, 0);
        const bool hot = i < sh.usdt_hot;
        address to = hot ? hot_usdt[i % hot_usdt.size()] : addr_of(static_cast<uint8_t>(100 + i % 90));
        if (!hot) to.bytes[10] = static_cast<uint8_t>(i);
        plan.push_back({s, usdt, transfer_data(to, 10 + i), 0, 100'000});
    }
    for (size_t i = 0; i < sh.usdc_hot + sh.usdc_cold; ++i) {
        const address s = sender();
        fund(s, 0, 1'000'000, 0);
        const bool hot = i < sh.usdc_hot;
        address to = hot ? hot_usdc[i % hot_usdc.size()] : addr_of(static_cast<uint8_t>(150 + i % 40));
        if (!hot) to.bytes[10] = static_cast<uint8_t>(i);
        plan.push_back({s, usdc, transfer_data(to, 10 + i), 0, 100'000});
    }
    for (size_t i = 0; i < sh.swaps1; ++i) {
        const address s = sender();
        fund(s, 0, 100'000'000, 0);
        plan.push_back({s, pool1, word_bytes(1'000'000 + 7 * i), 0, 400'000});
    }
    for (size_t i = 0; i < sh.swaps2; ++i) {
        const address s = sender();
        fund(s, 100'000'000, 0, 0);
        plan.push_back({s, pool2, word_bytes(2'000'000 + 11 * i), 0, 400'000});
    }
    for (size_t i = 0; i < sh.counters; ++i) {
        const address s = sender();
        fund(s, 0, 0, 0);
        plan.push_back({s, counter, {}, 0, 60'000});
    }
    sc.parent[usdt] = std::move(t_usdt);
    sc.parent[usdc] = std::move(t_usdc);
    sc.parent[weth] = std::move(t_weth);
    sc.parent[pool1] = std::move(p1);
    sc.parent[pool2] = std::move(p2);
    sc.parent[counter] = contract(counter_code());
    // a fixed shuffle: the kinds are mixed through the block
    std::mt19937_64 rng{sh.seed};
    std::shuffle(plan.begin(), plan.end(), rng);
    for (const auto& p : plan) {
        sc.add({.from = p.from, .to = p.to, .value = p.value, .data = p.data, .gas_limit = p.gas, .worker = bucket_of(p.from, std::min<size_t>(64, plan.size()))});
    }
    return sc;
}

//! A backend whose every read takes `ns` nanoseconds (a spin): what a first touch of the database costs, which the in-memory
//! backend does not.
class SlowBackend final : public zilkworm::HostBackend {
  public:
    SlowBackend(const zilkworm::HostBackend& inner, uint64_t ns) : inner_{inner}, ns_{ns} {}
    bool get_account(const address& a, zilkworm::Account& out) const noexcept override {
        spin();
        return inner_.get_account(a, out);
    }
    bool get_storage(const address& a, const bytes32& key, bytes32& out) const noexcept override {
        spin();
        return inner_.get_storage(a, key, out);
    }
    ByteView get_code(const bytes32& hash,
                      std::shared_ptr<const Bytes>* /*held*/ = nullptr) const noexcept override {
        spin();
        return inner_.get_code(hash);
    }
    std::optional<ByteView> get_node(const bytes32& hash) const noexcept override { return inner_.get_node(hash); }

  private:
    void spin() const noexcept {
        if (ns_ == 0) return;
        const auto until = std::chrono::steady_clock::now() + std::chrono::nanoseconds(ns_);
        while (std::chrono::steady_clock::now() < until) {
        }
    }
    const zilkworm::HostBackend& inner_;
    uint64_t ns_;
};

//! A fixed set of threads that each run one function on a signal and say when they are all done: the node's respec pool, which
//! keeps its threads from block to block.
class BenchPool {
  public:
    explicit BenchPool(unsigned n) {
        for (unsigned i = 0; i < n; ++i) threads_.emplace_back([this] { loop(); });
    }
    ~BenchPool() {
        {
            std::lock_guard lk{mu_};
            stop_ = true;
        }
        cv_.notify_all();
        for (auto& t : threads_) t.join();
    }
    void start(std::function<void()> fn) {
        {
            std::lock_guard lk{mu_};
            fn_ = std::move(fn);
            ++epoch_;
            running_ = static_cast<unsigned>(threads_.size());
        }
        cv_.notify_all();
    }
    void wait() {
        std::unique_lock lk{mu_};
        done_cv_.wait(lk, [&] { return running_ == 0; });
    }

  private:
    void loop() {
        uint64_t seen = 0;
        for (;;) {
            std::function<void()> fn;
            {
                std::unique_lock lk{mu_};
                cv_.wait(lk, [&] { return stop_ || epoch_ != seen; });
                if (stop_) return;
                seen = epoch_;
                fn = fn_;
            }
            fn();
            std::lock_guard lk{mu_};
            if (--running_ == 0) done_cv_.notify_all();
        }
    }
    std::vector<std::thread> threads_;
    std::mutex mu_;
    std::condition_variable cv_, done_cv_;
    std::function<void()> fn_;
    uint64_t epoch_{0};
    unsigned running_{0};
    bool stop_{false};
};

double median(std::vector<double> v) {
    if (v.empty()) return 0;
    std::sort(v.begin(), v.end());
    return v[v.size() / 2];
}

//! The lower quartile: what a round looks like when little else runs on the machine.
double lower_quartile(std::vector<double> v) {
    if (v.empty()) return 0;
    std::sort(v.begin(), v.end());
    return v[v.size() / 4];
}

}  // namespace

TEST_CASE("Respec: what the second round does to the serial pass of a mainnet-shaped block", "[.][respec][bench]") {
    const auto env_u = [](const char* name, unsigned dflt) {
        const char* v = std::getenv(name);
        return v != nullptr ? static_cast<unsigned>(std::strtoul(v, nullptr, 10)) : dflt;
    };
    const unsigned reps = env_u("RESPEC_BENCH_REPS", 15);
    const unsigned threads = env_u("RESPEC_BENCH_THREADS", 8);
    Shape shape;
    shape.loop = env_u("RESPEC_BENCH_LOOP", 200);
    shape.eth = env_u("RESPEC_BENCH_ETH", 110);
    shape.swaps1 = env_u("RESPEC_BENCH_SWAPS1", 12);
    shape.swaps2 = env_u("RESPEC_BENCH_SWAPS2", 4);
    shape.usdt_hot = env_u("RESPEC_BENCH_USDT_HOT", 16);
    shape.usdc_hot = env_u("RESPEC_BENCH_USDC_HOT", 10);
    shape.counters = env_u("RESPEC_BENCH_COUNTERS", 8);
    shape.seed = env_u("RESPEC_BENCH_SEED", 1);
    const uint64_t read_ns = env_u("RESPEC_BENCH_READ_NS", 0);                   // a first touch of the serial pass's state
    const uint64_t worker_read_ns = env_u("RESPEC_BENCH_WORKER_READ_NS", 1500);  // ...of a second-round thread's
    const Scenario sc = mainnet_shaped(shape);
    const MemBackend mem{sc.parent};
    const SlowBackend backend{mem, read_ns};
    const SlowBackend worker_backend{mem, worker_read_ns};
    const auto rules = silkworm::protocol::rule_set_factory(silkworm::kMainnetConfig);
    Run plain = run_block(mem, make_block(sc, Seal{}), *rules, nullptr);
    REQUIRE(ran_every_transaction(plain.err));
    const Block block = make_block(sc, seal_of(plain.receipts));
    const Captures caps = speculate(mem, sc, block, *rules);
    size_t ready = 0;
    for (const auto& c : caps) ready += c ? size_t{1} : size_t{0};
    std::fprintf(stderr, "\nblock: %zu transactions, %zu first captures, %llu gas, %u respec threads, %u reps, a database read %llu ns (threads: %llu)\n",
                 sc.txs.size(), ready, static_cast<unsigned long long>(plain.receipts.back().cumulative_gas_used), threads, reps,
                 static_cast<unsigned long long>(read_ns), static_cast<unsigned long long>(worker_read_ns));

    struct Variant {
        const char* name;
        Round2 respec;
        uint64_t budget_us;  // the serial pass's wait budget (0: RESPEC_BENCH_BUDGET_US, which defaults to the node's)
        uint32_t grace_us{0};  // --respec-claim-grace-us: what a queued job's threads get before the pass takes it
    };
    const Variant variants[] = {
        {"no second round", Round2::kNone, 0, 0},
        {"second round", Round2::kDuring, 0, 0},
        {"... with 3 ms to wait in all", Round2::kDuring, 3000, 0},
        {"... with 12 ms to wait in all", Round2::kDuring, 12000, 0},
        {"second round, grace 200 us", Round2::kDuring, 0, 200},
        {"second round, grace 1000 us", Round2::kDuring, 0, 1000},
    };
    BenchPool pool{threads};
    constexpr size_t kVariants = std::size(variants);
    struct Series {
        std::vector<double> wall, loop, reexec, check, wait_us, plan_us, conflicts, held, tried, run_n, predicted, missed, stolen, fed, late;
        std::vector<double> grace_n, grace_claimed, grace_us;
    };
    Series series[kVariants];
    // One block of each variant in turn, the order rotating: whatever else the machine is doing (this runs beside a node) touches
    // all of them alike, and what is compared is a variant against the baseline of the same round.
    for (unsigned rep = 0; rep < reps + 2; ++rep) {
        for (size_t k = 0; k < kVariants; ++k) {
            const size_t vi = (k + rep) % kVariants;
            const auto& var = variants[vi];
            const auto table = table_of(caps, Mode::kApply, true, true);
            table->round_two_limit = env_u("RESPEC_BENCH_WAIT_US", 1000);
            table->round_two_budget = var.budget_us != 0 ? var.budget_us : env_u("RESPEC_BENCH_BUDGET_US", 6000);
            table->claim_grace_us = var.grace_us;
            std::unique_ptr<RespecRun> respec;
            std::atomic<bool> cancel{false};
            if (var.respec != Round2::kNone) {
                respec = std::make_unique<RespecRun>(*table, block);
                respec->plan();
                pool.start([&] {
                    RespecWorker worker{block, silkworm::kMainnetConfig, worker_backend, respec->map(), {}};
                    respec->work(worker, cancel);
                });
            }
            const auto t0 = std::chrono::steady_clock::now();
            Run run = run_block(backend, block, *rules, table.get());
            const auto t1 = std::chrono::steady_clock::now();
            if (respec) {
                cancel.store(true);
                pool.wait();
                respec->finish();
            }
            REQUIRE(run.err == ValidationResult::kOk);
            if (rep < 2) continue;  // warm-up: code analyses, allocator, the pool's threads
            auto& se = series[vi];
            const auto& ser = table->ser;
            se.wall.push_back(static_cast<double>(std::chrono::duration_cast<std::chrono::microseconds>(t1 - t0).count()));
            se.loop.push_back(static_cast<double>(ser[SerialStats::kLoop].ns) / 1000);
            se.reexec.push_back(static_cast<double>(ser[SerialStats::kReexec].ns) / 1000);
            se.check.push_back(static_cast<double>(ser[SerialStats::kRespec].ns) / 1000);
            se.wait_us.push_back(static_cast<double>(ser[SerialStats::kRespecWait].ns) / 1000);
            se.plan_us.push_back(respec ? static_cast<double>(respec->map_ns()) / 1000 : 0);
            se.conflicts.push_back(table->stats.conflict);
            se.held.push_back(table->stats.r2_held);
            se.tried.push_back(table->stats.r2_tried);
            se.run_n.push_back(respec ? respec->run() : 0);
            se.predicted.push_back(respec ? respec->predicted() : 0);
            se.missed.push_back(table->stats.r2_missed);
            se.stolen.push_back(table->stats.r2_stolen);
            se.fed.push_back(table->stats.r2_fed);
            se.late.push_back(table->stats.r2_late);
            se.grace_n.push_back(table->stats.r2_grace_n);
            se.grace_claimed.push_back(table->stats.r2_grace_claimed);
            se.grace_us.push_back(static_cast<double>(table->r2_grace_waited_us));
        }
    }
    for (size_t vi = 0; vi < kVariants; ++vi) {
        const auto& se = series[vi];
        std::vector<double> ratio;  // against the baseline of the same round
        for (size_t i = 0; i < se.wall.size(); ++i) ratio.push_back(se.wall[i] / series[0].wall[i]);
        std::fprintf(stderr,
                     "%-38s serial pass %6.0f us = %.2f (lower quartile %.2f) of the baseline's of its round (loop %6.0f; re-executing %6.0f; checking second captures %5.0f; "
                     "waiting %5.0f); plan %4.0f us | first captures failed %3.0f, predicted %3.0f, second captures made %3.0f, tried %3.0f, held %3.0f, "
                     "missed %3.0f; stolen %3.0f, fed %3.0f, late %3.0f; graced %3.0f, claimed within %3.0f, grace wait %4.0f us\n",
                     variants[vi].name, median(se.wall), median(ratio), lower_quartile(ratio), median(se.loop), median(se.reexec), median(se.check), median(se.wait_us),
                     median(se.plan_us), median(se.conflicts), median(se.predicted), median(se.run_n), median(se.tried), median(se.held),
                     median(se.missed), median(se.stolen), median(se.fed), median(se.late), median(se.grace_n), median(se.grace_claimed),
                     median(se.grace_us));
    }
    SUCCEED();
}

// ---- --spec-race-serial: the pass runs a transaction a worker is making ----------------------

namespace {

constexpr uint64_t kLoopGas = 4'000'000;

//! tx0 loops on slot 1 (SLOAD, +1, SSTORE) until gas runs low: long, and an abort point every lap. tx1 a transfer.
Scenario serial_race_case() {
    Scenario sc;
    sc.name = "serial race";
    const address loop = addr_of(12);
    sc.parent[addr_of(1)] = eoa(rich());
    sc.parent[addr_of(30)] = eoa(rich());
    sc.parent[sc.coinbase] = eoa(1'000'000);
    Asm a;
    const auto top = a.label();
    const auto end = a.label();
    a.place(top).push(30'000).op(GAS).op(LT).jumpi(end);
    a.push(1).op(SLOAD).push(1).op(ADD).push(1).op(SSTORE).jump(top);
    a.place(end).op(STOP);
    sc.parent[loop] = contract(a.build());
    sc.add({.from = addr_of(1), .to = loop, .gas_limit = kLoopGas, .worker = 0});
    sc.add({.from = addr_of(30), .to = addr_of(40), .value = 1, .worker = 1});
    return sc;
}

//! tx0 calls a loop (serial_race_case's) and, only if the call failed, reads BLOCKHASH of an old block and
//! SELFDESTRUCTs to an account nobody touches: paths the true run never takes. tx1 a transfer.
Scenario serial_race_nested_case() {
    Scenario sc = serial_race_case();
    sc.name = "serial race, nested";
    const address loop = addr_of(12), parent = addr_of(14), untouched = addr_of(41);
    Asm a;
    const auto ok = a.label();
    a.call_to(loop, 0).jumpi(ok);
    a.push(kBlockNumber - 200).op(0x40).op(POP);  // BLOCKHASH
    a.push_addr(untouched).op(SELFDESTRUCT);
    a.place(ok).op(STOP);
    sc.parent[parent] = contract(a.build());
    sc.txs.front().to = parent;
    return sc;
}

//! Publishes `i` when the serial pass first reads a slot of the loop: the worker wins mid-run, deterministically.
class PublishOnSlotRead final : public zilkworm::HostBackend {
  public:
    PublishOnSlotRead(const zilkworm::HostBackend& inner, ReuseTable& t, size_t i) : inner_{inner}, t_{t}, i_{i} {}
    bool get_account(const address& a, zilkworm::Account& out) const noexcept override { return inner_.get_account(a, out); }
    bool get_storage(const address& a, const bytes32& key, bytes32& out) const noexcept override {
        if (a == addr_of(12)) (void)t_.publish(i_);
        return inner_.get_storage(a, key, out);
    }
    ByteView get_code(const bytes32& hash,
                      std::shared_ptr<const Bytes>* held = nullptr) const noexcept override {
        return inner_.get_code(hash, held);
    }
    std::optional<ByteView> get_node(const bytes32& hash) const noexcept override { return inner_.get_node(hash); }

  private:
    const zilkworm::HostBackend& inner_;
    ReuseTable& t_;
    size_t i_;
};

struct RaceFixture {
    Scenario sc;
    MemBackend backend{sc.parent};
    std::unique_ptr<silkworm::protocol::RuleSet> rules = silkworm::protocol::rule_set_factory(silkworm::kMainnetConfig);
    TouchedObserver plain_touched;
    Run plain;
    ReadSet plain_reads;
    Block block;
    Captures caps;

    explicit RaceFixture(Scenario s = serial_race_case()) : sc{std::move(s)} {
        REQUIRE(rules != nullptr);
        plain = run_block(backend, make_block(sc, Seal{}), *rules, nullptr, &plain_touched);
        REQUIRE(ran_every_transaction(plain.err));
        plain_reads = plain.env->reads();
        block = make_block(sc, seal_of(plain.receipts));
        caps = speculate(backend, sc, block, *rules);
        REQUIRE(caps[0].has_value());
        REQUIRE(caps[1].has_value());
        REQUIRE(plain.receipts[0].cumulative_gas_used > kLoopGas / 2);  // the loop ran long
    }
    //! tx0's capture in its slot, being made (kRunning); tx1's published. The race on.
    std::unique_ptr<ReuseTable> table(bool fill0) const {
        auto t = std::make_unique<ReuseTable>(caps.size(), Mode::kApply);
        t->race = true;
        t->race_reexec_max_gas = 1;
        t->serial_race = true;
        t->queue(0);
        REQUIRE(t->start(0));
        if (fill0) t->slot(0) = *caps[0];
        t->slot(1) = *caps[1];
        REQUIRE(t->publish(1));
        return t;
    }
    void same_as_plain(const Run& r, const TouchedObserver& touched) const {
        REQUIRE(r.err == ValidationResult::kOk);  // sealed by the plain run
        Problems p;
        compare_receipts(plain.receipts, r.receipts, p);
        INFO(p.str());
        CHECK(p.empty());
        const ReadSet& reads = r.env->reads();
        CHECK(reads.accounts == plain_reads.accounts);
        CHECK(reads.absent == plain_reads.absent);
        CHECK(reads.slots == plain_reads.slots);
        CHECK(reads.codes == plain_reads.codes);
        CHECK(bal_account_set(reads, touched.touched) == bal_account_set(plain_reads, plain_touched.touched));
        CHECK(r.env->state().ancestor_missing() == plain.env->state().ancestor_missing());
        for (const address& a : {addr_of(1), addr_of(30), addr_of(40), addr_of(12), sc.coinbase}) {
            CHECK(r.env->state().read_storage(a, word(1)) == plain.env->state().read_storage(a, word(1)));
        }
    }
};

}  // namespace

TEST_CASE("Reuse: --spec-race-serial: the worker publishes mid-run, the pass drops its run and applies the capture",
          "[execution][reuse][race][srace]") {
    RaceFixture f;
    const auto t = f.table(/*fill0=*/true);
    const PublishOnSlotRead pub{f.backend, *t, 0};
    TouchedObserver touched;
    const Run r = run_block(pub, f.block, *f.rules, t.get(), &touched);
    CHECK(t->srace.n == 1);
    CHECK(t->srace.wkr == 1);
    CHECK(t->srace.ser == 0);
    CHECK(t->stats.applied == 2);
    CHECK(t->stats.missing == 0);
    f.same_as_plain(r, touched);
}

TEST_CASE("Reuse: --spec-race-serial: an abort in a nested call unwinds every frame: the parent's failure path "
          "(BLOCKHASH, SELFDESTRUCT to an untouched account) never runs",
          "[execution][reuse][race][srace]") {
    RaceFixture f{serial_race_nested_case()};
    REQUIRE(f.plain.receipts[0].success);
    CHECK_FALSE(f.plain_reads.absent.contains(addr_of(41)));
    CHECK_FALSE(f.plain.env->state().ancestor_missing());
    const auto t = f.table(/*fill0=*/true);
    const PublishOnSlotRead pub{f.backend, *t, 0};
    TouchedObserver touched;
    const Run r = run_block(pub, f.block, *f.rules, t.get(), &touched);
    CHECK(t->srace.wkr == 1);
    CHECK(t->stats.applied == 2);
    CHECK_FALSE(r.env->reads().absent.contains(addr_of(41)));
    f.same_as_plain(r, touched);
}

TEST_CASE("Reuse: --spec-race-serial: the pass finishes first, cancels the worker, and its run is the block's",
          "[execution][reuse][race][srace]") {
    RaceFixture f;
    const auto t = f.table(/*fill0=*/false);
    TouchedObserver touched;
    const Run r = run_block(f.backend, f.block, *f.rules, t.get(), &touched);
    CHECK(t->srace.n == 1);
    CHECK(t->srace.ser == 1);
    CHECK(t->srace.wkr == 0);
    CHECK(t->stats.applied == 1);
    CHECK(t->stats.missing == 1);
    CHECK_FALSE(t->publish(0));  // cancelled: what the worker makes now is dropped
    CHECK(t->ready(0) == nullptr);
    f.same_as_plain(r, touched);
}

TEST_CASE("Reuse: --spec-race-serial: an aborted run keeps nothing", "[execution][reuse][race][srace]") {
    RaceFixture f;
    Env env{f.backend};
    ExecutionProcessor proc{f.block, *f.rules, env.state(), silkworm::kMainnetConfig};
    std::atomic<uint8_t> mark{ReuseTable::kMarkCancelled};  // already set: the first abort point fires
    Receipt rc;
    rc.cumulative_gas_used = 77;
    REQUIRE(silkworm::protocol::validate_transaction(f.sc.txs[0], env.state(), f.block.header.gas_limit) ==
            ValidationResult::kOk);
    const auto* before = env.state().read_account(addr_of(1));
    REQUIRE(before != nullptr);
    const uint64_t nonce0 = before->nonce;
    CHECK_FALSE(proc.execute_transaction_watched(f.sc.txs[0], rc, &mark, ReuseTable::kMarkCancelled));
    CHECK(rc.cumulative_gas_used == 77);
    CHECK(env.state().read_account(addr_of(1))->nonce == nonce0);
    CHECK(env.state().read_storage(addr_of(12), word(1)) == bytes32{});
    // Not watched for: it runs to the end.
    mark.store(0);
    CHECK(proc.execute_transaction_watched(f.sc.txs[0], rc, &mark, ReuseTable::kMarkCancelled));
    CHECK(rc.cumulative_gas_used == f.plain.receipts[0].cumulative_gas_used);
    CHECK(env.state().read_account(addr_of(1))->nonce == nonce0 + 1);
}

TEST_CASE("Reuse: --spec-race-serial: a real worker races the pass; whoever wins, the block is the control's",
          "[execution][reuse][race][srace]") {
    RaceFixture f;
    unsigned ser = 0, wkr = 0;
    for (int round = 0; round < 12; ++round) {
        auto t = f.table(/*fill0=*/false);
        std::atomic<bool> go{false};
        bool ran = false, published = false;
        Env env{f.backend};  // here: its REQUIRE is not for another thread
        ExecutionProcessor proc{f.block, *f.rules, env.state(), silkworm::kMainnetConfig};
        std::thread worker([&] {
            while (!go.load(std::memory_order_acquire)) std::this_thread::yield();
            // Odd rounds give the pass a head start.
            if (round % 2 == 1) std::this_thread::sleep_for(std::chrono::microseconds(500));
            Receipt rc;
            proc.set_capture(&t->slot(0));
            ran = proc.execute_transaction_watched(f.sc.txs[0], rc, t->mark(0), ReuseTable::kMarkCancelled);
            published = ran && t->publish(0);
            if (!published) t->unqueue(0);
        });
        TouchedObserver touched;
        go.store(true, std::memory_order_release);
        const Run r = run_block(f.backend, f.block, *f.rules, t.get(), &touched);
        worker.join();
        INFO("round " << round);
        CHECK(t->srace.n == 1);
        CHECK(t->srace.ser + t->srace.wkr + t->srace.tie == 1);
        if (t->srace.ser == 1) CHECK_FALSE(published);  // cancelled
        if (t->srace.tie == 1) CHECK(t->ready(0) != nullptr);  // published after the pass's run ended: ignored
        ser += t->srace.ser + t->srace.tie;
        wkr += t->srace.wkr;
        f.same_as_plain(r, touched);
    }
    INFO("won by the pass " << ser << ", by the worker " << wkr);
    CHECK(ser + wkr == 12);
}

TEST_CASE("Reuse: --pass-ahead: the slot states", "[execution][reuse][race][pa]") {
    ReuseTable t{4, Mode::kApply};
    CHECK_FALSE(t.ahead_on());
    CHECK(t.take_ahead(1) == nullptr);  // not enabled: nothing to take
    t.enable_ahead();
    CHECK(t.ahead_on());
    // made and published before the pass comes: taken once
    REQUIRE(t.claim_ahead(1));
    CHECK_FALSE(t.claim_ahead(1));
    CHECK(t.publish_ahead(1, true));
    CHECK(t.take_ahead(1) == &t.slot_ahead(1));
    CHECK(t.take_ahead(1) == nullptr);
    CHECK_FALSE(t.claim_ahead(1));  // the pass is past it
    // the pass arrives mid-run: the run is dropped
    REQUIRE(t.claim_ahead(2));
    CHECK(t.take_ahead(2) == nullptr);
    CHECK_FALSE(t.publish_ahead(2, true));
    // given back: claimable again, nothing to take
    REQUIRE(t.claim_ahead(3));
    CHECK(t.publish_ahead(3, false));
    CHECK(t.claim_ahead(3));
    CHECK(t.publish_ahead(3, false));
    CHECK(t.take_ahead(3) == nullptr);
    CHECK(t.take_ahead(4) == nullptr);  // out of range
    CHECK_FALSE(t.claim_ahead(4));
}

TEST_CASE("Reuse: --pass-ahead: an ahead capture made during the race goes first and is applied",
          "[execution][reuse][race][srace][pa]") {
    RaceFixture f;
    const auto t = f.table(/*fill0=*/false);
    t->enable_ahead();
    size_t raced_at = SIZE_MAX;
    t->on_race = [&](size_t i) {
        raced_at = i;
        CHECK(t->claim_ahead(i + 1));  // CHECK: inside the noexcept loop
        t->slot_ahead(i + 1) = *f.caps[1];
        CHECK(t->publish_ahead(i + 1, true));
    };
    TouchedObserver touched;
    const Run r = run_block(f.backend, f.block, *f.rules, t.get(), &touched);
    CHECK(raced_at == 0);
    CHECK(t->srace.ser == 1);
    CHECK(t->ahead.held == 1);
    CHECK(t->ahead.failed == 0);
    CHECK(t->stats.applied == 1);  // tx 1, from the ahead slot
    CHECK(t->stats.ready == 0);    // its first capture was never asked
    f.same_as_plain(r, touched);
}

TEST_CASE("Reuse: --pass-ahead: an ahead capture that fails its check: the pass executes the tx itself",
          "[execution][reuse][race][srace][pa]") {
    RaceFixture f;
    const auto t = f.table(/*fill0=*/false);
    t->enable_ahead();
    TxCapture bad = *f.caps[1];
    bool moved = false;
    for (auto& a : bad.accounts) {
        if (a.addr == addr_of(30) && a.value) {
            ++a.value->nonce;  // the sender's nonce is compared exactly
            moved = true;
        }
    }
    REQUIRE(moved);
    t->on_race = [&](size_t i) {
        CHECK(t->claim_ahead(i + 1));
        t->slot_ahead(i + 1) = bad;
        CHECK(t->publish_ahead(i + 1, true));
    };
    TouchedObserver touched;
    const Run r = run_block(f.backend, f.block, *f.rules, t.get(), &touched);
    CHECK(t->ahead.held == 0);
    CHECK(t->ahead.failed == 1);
    CHECK(t->stats.ready == 0);    // no capture asked: it would be checked on the same map the walker ran on
    CHECK(t->stats.applied == 0);
    f.same_as_plain(r, touched);
}

namespace {

//! tx 0 bumps slot 0; tx 1 (4 M gas: never queued, over the job gas) reads it; tx 2 (light) reads tx 1's write: never
//! queued too (its writer has no job). Each on its own worker: every first capture saw the parent's 0.
struct NeverFixture {
    Scenario sc;
    std::optional<MemBackend> backend;
    silkworm::protocol::RuleSetPtr rules;
    std::optional<Block> block;
    Captures caps;

    NeverFixture() {
        sc.name = "two never-queued readers of a bumped slot";
        sc.parent[sc.coinbase] = eoa(1'000'000);
        Asm bump;  // slot 0 += calldata[0]
        bump.push(0).op(CALLDATALOAD).push(0).op(SLOAD).op(ADD).push(0).op(SSTORE).op(STOP);
        const address counter = addr_of(60);
        sc.parent[counter] = contract(bump.build());
        for (const address a : {addr_of(61), addr_of(62), addr_of(63)}) sc.parent[a] = eoa(rich());
        const auto input = [](uint64_t v) {
            const bytes32 w = word(v);
            return Bytes{w.bytes, sizeof w.bytes};
        };
        sc.add({.from = addr_of(61), .to = counter, .data = input(5), .gas_limit = 200'000, .worker = 0});
        sc.add({.from = addr_of(62), .to = counter, .data = input(7), .gas_limit = 4'000'000, .worker = 1});
        sc.add({.from = addr_of(63), .to = counter, .data = input(9), .gas_limit = 200'000, .worker = 2});
        backend.emplace(sc.parent);
        rules = silkworm::protocol::rule_set_factory(silkworm::kMainnetConfig);
        REQUIRE(rules != nullptr);
        Run plain = run_block(*backend, make_block(sc, Seal{}), *rules, nullptr);
        REQUIRE(ran_every_transaction(plain.err));
        block.emplace(make_block(sc, seal_of(plain.receipts)));
        caps = speculate(*backend, sc, *block, *rules);
    }
    RespecWorker worker(const silkworm::VersionMap& map) const {
        return RespecWorker{*block, silkworm::kMainnetConfig, *backend, map, {}};
    }
};

}  // namespace

TEST_CASE("Reuse: --walker-never: a redo given back leaves the walker's set; the pass-ahead walker's capture of it "
          "is never taken back",
          "[execution][reuse][respec][pa][wn]") {
    const NeverFixture f;
    const auto t = table_of(f.caps, Mode::kApply);
    t->enable_ahead();
    silkworm::RespecRun run{*t, *f.block, /*round3=*/true};
    run.plan();
    REQUIRE(t->never_queued(1));
    REQUIRE(t->never_queued(2));
    const silkworm::VersionMap* map = run.ahead_map();
    REQUIRE(map != nullptr);
    std::atomic<bool> cancel{false}, pa_cancel{false};
    unsigned refused = 0;
    // the first refresh finds tx 2 stale and its redo is refused: the slot goes back; then the pass-ahead walker
    // (its own thread) runs tx 2 and publishes; the next refreshes must leave that capture alone
    run.never_stale_for_test = [](uint32_t tx) { return tx == 2; };
    run.never_fail_for_test = [&](uint32_t tx, bool redo) {
        const bool r = redo && tx == 2;
        refused += r;
        return r;
    };
    run.never_loop_probe_for_test = [&](unsigned it) {
        if (it == 1) {
            std::thread pa{[&] {
                RespecWorker w = f.worker(*map);
                run.walk_ahead(w, 2, pa_cancel);
            }};
            pa.join();
        }
        if (it == 3) cancel.store(true);
    };
    {
        RespecWorker w = f.worker(*map);
        run.walk_never(w, cancel);
    }
    CHECK(t->never_walk.ran.load() == 2);
    CHECK(refused == 1);  // one redo of tx 2: the walker's own
    CHECK(t->never_walk.redo.load() == 1);
    CHECK(t->ahead.ran.load() == 1);  // tx 2, by the pass-ahead walker
    CHECK(t->ahead_verdict(2) == ReuseTable::kPaRan);
    CHECK(t->take_ahead(2) != nullptr);  // still published: never reclaimed
    CHECK(t->ahead_verdict(1) == ReuseTable::kPaNever);
    CHECK(t->take_ahead(1) != nullptr);
    run.finish();
}

TEST_CASE("Reuse: --walker-never: a retried tx comes late in the walker's set; given back, it still leaves it",
          "[execution][reuse][respec][pa][wn]") {
    const NeverFixture f;
    const auto t = table_of(f.caps, Mode::kApply);
    t->enable_ahead();
    silkworm::RespecRun run{*t, *f.block, /*round3=*/true};
    run.plan();
    REQUIRE(t->never_queued(1));
    REQUIRE(t->never_queued(2));
    const silkworm::VersionMap* map = run.ahead_map();
    REQUIRE(map != nullptr);
    REQUIRE(t->claim_ahead(1));  // another walker holds tx 1 at the first scan: retried, so the set is {2, 1}
    std::atomic<bool> cancel{false};
    bool stale = false;
    unsigned refused = 0;
    run.never_stale_for_test = [&](uint32_t) { return stale; };
    run.never_fail_for_test = [&](uint32_t, bool redo) {
        refused += redo;
        return redo;  // every redo refused: both slots go back
    };
    run.never_loop_probe_for_test = [&](unsigned it) {
        if (it == 1) {
            CHECK(t->publish_ahead(1, false));  // the other walker gives tx 1 back
            stale = true;
        }
        if (it == 2) {
            // the other walker takes tx 1 again and publishes; the pass feeds tx 0: the map moves
            CHECK(t->claim_ahead(1));
            t->slot_ahead(1) = *f.caps[1];
            t->note_ahead(1, ReuseTable::kPaRan);
            CHECK(t->publish_ahead(1, true));
            TxCapture real = *f.caps[0];
            t->on_executed(0, real);
        }
        if (it == 4) cancel.store(true);
    };
    {
        RespecWorker w = f.worker(*map);
        run.walk_never(w, cancel);
    }
    CHECK(t->never_walk.ran.load() == 2);
    CHECK(refused == 2);  // tx 2 and tx 1 once each
    CHECK(t->ahead_verdict(1) == ReuseTable::kPaRan);
    CHECK(t->take_ahead(1) != nullptr);  // the other walker's capture: never reclaimed
    run.finish();
}

TEST_CASE("Reuse: --walker-never: stress, both walkers and the pass live on the same slots",
          "[execution][reuse][respec][pa][wn]") {
    const NeverFixture f;
    for (unsigned round = 0; round < 200; ++round) {
        const auto t = table_of(f.caps, Mode::kApply);
        t->enable_ahead();
        silkworm::RespecRun run{*t, *f.block, /*round3=*/true};
        run.plan();
        const silkworm::VersionMap* map = run.ahead_map();
        REQUIRE(map != nullptr);
        std::atomic<bool> cancel{false}, pa_cancel{false};
        std::atomic<unsigned> n{0};
        run.never_stale_for_test = [&](uint32_t) { return (n.fetch_add(1) + round) % 2 == 0; };
        run.never_fail_for_test = [&](uint32_t, bool redo) { return redo && (n.fetch_add(1) + round) % 3 == 0; };
        std::thread wn{[&] {
            RespecWorker w = f.worker(*map);
            run.walk_never(w, cancel);
        }};
        std::thread pa{[&] {
            RespecWorker w = f.worker(*map);
            while (!pa_cancel.load()) run.walk_ahead(w, 1, pa_cancel);
        }};
        // the pass: each tx taken in order, what it did fed (the map moves under both walkers)
        for (size_t i = 0; i < f.caps.size(); ++i) {
            std::this_thread::sleep_for(std::chrono::microseconds(50 * ((round + i) % 5)));
            (void)t->take_ahead(i);
            TxCapture real = *f.caps[i];
            t->on_executed(i, real);
        }
        pa_cancel.store(true);
        pa.join();
        cancel.store(true);
        t->pass_all_ahead();
        wn.join();
        run.finish();
        CHECK(t->never_walk.ran.load() <= 2);
    }
}

// ---- [.][rebase-bench]: where the ser_rebase lap goes -----------------------------------------
//
// The lap (use_capture, processor.cpp) covers the check's tail, commit_probe_journal() and
// rebased_diff(). This case times rebased_diff() alone on the token rig's real captures -- the
// copy, the index+scan and the read_account loop inside it split out -- beside the meter's lap
// for the same pass, then the same captures with --rebase-acct on. Hidden: numbers only, the
// assertions pin the setup.

//! The bench's block: `n` token transfers, a sender of its own and a distinct recipient each, so
//! every capture holds and is applied (one lap per capture).
Scenario rebase_token_scenario(size_t n) {
    const auto sender_of = [](size_t i) {
        address a{};
        a.bytes[0] = 0x10;
        a.bytes[17] = static_cast<uint8_t>(i >> 8);
        a.bytes[18] = static_cast<uint8_t>(i & 0xff);
        a.bytes[19] = 0xAB;
        return a;
    };
    std::vector<address> recipients;
    for (size_t i = 0; i < n; ++i) recipients.push_back(addr_of(static_cast<uint8_t>(i)));
    Scenario sc;
    sc.name = std::to_string(n) + " token transfers, " + std::to_string(n) + " recipients";
    sc.coinbase = addr_of(2);
    sc.parent[sc.coinbase] = eoa(1'000'000);
    Acct token = contract(token_code());
    for (const address& r : recipients) token.storage[slot_of_balance(r)] = word(5);
    for (size_t i = 0; i < recipients.size(); ++i) {
        token.storage[slot_of_balance(sender_of(i))] = word(kStartBalance);
        sc.parent[sender_of(i)] = eoa(rich());
    }
    sc.parent[kToken] = std::move(token);
    for (size_t i = 0; i < recipients.size(); ++i) {
        sc.add({.from = sender_of(i), .to = kToken, .data = transfer_data(recipients[i], 10 + i),
                .gas_limit = 200'000, .worker = i});
    }
    return sc;
}

//! Three transfers to one recipient, each captured on its own worker's pre-state: the second and
//! third captures are applied with the recipient's balance moved once and twice since they saw it.
Scenario rebase_twice_scenario() {
    const auto sender_of = [](size_t i) {
        address a{};
        a.bytes[0] = 0x20;
        a.bytes[19] = static_cast<uint8_t>(i);
        return a;
    };
    const address recipient = addr_of(9);
    Scenario sc;
    sc.name = "a capture whose base moved twice";
    sc.coinbase = addr_of(2);
    sc.parent[sc.coinbase] = eoa(1'000'000);
    Acct token = contract(token_code());
    token.storage[slot_of_balance(recipient)] = word(5);
    for (size_t i = 0; i < 3; ++i) {
        token.storage[slot_of_balance(sender_of(i))] = word(kStartBalance);
        sc.parent[sender_of(i)] = eoa(rich());
        sc.add({.from = sender_of(i), .to = kToken, .data = transfer_data(recipient, 10 + i),
                .gas_limit = 200'000, .worker = i});
    }
    sc.parent[kToken] = std::move(token);
    return sc;
}

TEST_CASE("Rebase bench: rebased_diff's share of the ser_rebase lap", "[.][rebase-bench]") {
    Scenario sc = rebase_token_scenario(240);
    const Verdict v = check(sc, Pass{.keep_captures = true});
    if (!v.problems.empty()) std::printf("rebase-bench: problems %s\n", v.problems.c_str());
    REQUIRE(v.problems.empty());
    // The same captures applied with --rebase-acct: the arm's own lap, beside the control's.
    {
        const Verdict va = check(sc, Pass{.keep_captures = true, .rebase_acct = true});
        if (!va.problems.empty()) std::printf("rebase-bench: rebase-acct on problems %s\n", va.problems.c_str());
        REQUIRE(va.problems.empty());
        const SerialStats::Phase& rba = va.ser[SerialStats::kRebase];
        const SerialStats::Phase& rbo = v.ser[SerialStats::kRebase];
        std::printf(
            "rebase-bench: lap off %llu (n %u) vs on %llu (n %u) ns/cap, cut %.0f%%\n",
            static_cast<unsigned long long>(rbo.ns / rbo.n), rbo.n,
            static_cast<unsigned long long>(rba.ns / rba.n), rba.n,
            100.0 * (static_cast<double>(rbo.ns / rbo.n) - static_cast<double>(rba.ns / rba.n)) /
                static_cast<double>(rbo.ns / rbo.n));
    }
    const SerialStats& s = v.ser;
    const SerialStats::Phase& rb = s[SerialStats::kRebase];
    REQUIRE(rb.n > 0);
    REQUIRE(v.caps.size() == sc.txs.size());

    size_t caps_n = 0, acc_n = 0, mod_n = 0, slot_n = 0;
    for (const auto& c : v.caps) {
        if (!c) continue;
        ++caps_n;
        acc_n += c->accounts.size();
        mod_n += c->diff.modified_accounts.size();
        for (const auto& m : c->diff.modified_accounts) slot_n += m.modified_storage.size();
    }
    std::printf(
        "rebase-bench: caps %zu, kRebase n %u ns %llu = %llu ns/cap; accounts/cap %zu, modified/cap %zu, slots/cap %zu\n",
        caps_n, rb.n, static_cast<unsigned long long>(rb.ns),
        static_cast<unsigned long long>(rb.ns / rb.n), acc_n / caps_n, mod_n / caps_n, slot_n / caps_n);

    const MemBackend backend{sc.parent};
    const auto rules = silkworm::protocol::rule_set_factory(silkworm::kMainnetConfig);
    REQUIRE(rules != nullptr);
    Run plain = run_block(backend, make_block(sc, Seal{}), *rules, nullptr);
    REQUIRE(ran_every_transaction(plain.err));
    const Block block = make_block(sc, seal_of(plain.receipts));
    Env env{backend};
    ExecutionProcessor proc{block, *rules, env.state(), silkworm::kMainnetConfig};

    using clock = std::chrono::steady_clock;
    constexpr int kReps = 20, kCompReps = 50;
    uint64_t sink = 0, full_ns = 0, copy_ns = 0, index_ns = 0, reads_ns = 0;
    for (const auto& c : v.caps) {
        if (!c) continue;
        const TxCapture& cap = *c;
        auto t0 = clock::now();
        for (int rep = 0; rep < kReps; ++rep) {
            auto d = proc.rebased_diff(cap);
            sink += d.modified_accounts.size();
        }
        full_ns += static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(clock::now() - t0).count()) / kReps;
        t0 = clock::now();
        for (int rep = 0; rep < kCompReps; ++rep) {
            evmone::state::StateDiff d = cap.diff;
            sink += d.modified_accounts.size();
        }
        copy_ns += static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(clock::now() - t0).count()) / kCompReps;
        t0 = clock::now();
        for (int rep = 0; rep < kCompReps; ++rep) {
            const silkworm::DiffIndex modified{cap.diff.modified_accounts};
            std::vector<const TxCapture::AccountRead*> first(cap.diff.modified_accounts.size(), nullptr);
            for (const auto& rd : cap.accounts) {
                const auto* m = modified.find(rd.addr);
                if (m == nullptr) continue;
                if (first[modified.position(m)] == nullptr) first[modified.position(m)] = &rd;
            }
            sink += first.size();
        }
        index_ns += static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(clock::now() - t0).count()) / kCompReps;
        t0 = clock::now();
        for (int rep = 0; rep < kCompReps; ++rep) {
            for (const auto& m : cap.diff.modified_accounts) {
                const auto* pa = env.state().read_account(m.addr);
                sink += pa != nullptr ? 1 : 0;
            }
        }
        reads_ns += static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(clock::now() - t0).count()) / kCompReps;
        env.state().apply_state_diff(proc.rebased_diff(cap));
    }
    const uint64_t per_cap = rb.ns / rb.n;
    std::printf(
        "rebase-bench: rebased_diff %llu ns/cap = copy %llu + index/scan %llu + read_account %llu; lap %llu ns/cap, rest of the lap %llu ns/cap (%.0f%%)\n",
        static_cast<unsigned long long>(full_ns / caps_n), static_cast<unsigned long long>(copy_ns / caps_n),
        static_cast<unsigned long long>(index_ns / caps_n), static_cast<unsigned long long>(reads_ns / caps_n),
        static_cast<unsigned long long>(per_cap),
        static_cast<unsigned long long>(per_cap > full_ns / caps_n ? per_cap - full_ns / caps_n : 0),
        per_cap ? 100.0 * (per_cap > full_ns / caps_n ? per_cap - full_ns / caps_n : 0) / per_cap : 0.0);
    CHECK(sink > 0);
    SUCCEED();
}

// ---- --rebase-acct: the flat probe stores leave the control's results -----------------------------
//
// The same block twice, the probe stores nested and flat: the reuse run's read set (the witness's
// bytes are built from it), its BAL, its table statistics and its state have to match, and check()
// already holds each arm to the plain run (receipts, diffs, the state the root is computed from).

namespace {
bool same_witness(const ReadSet& a, const ReadSet& b) {
    return a.accounts == b.accounts && a.absent == b.absent && a.slots == b.slots && a.codes == b.codes;
}
}  // namespace

TEST_CASE("--rebase-acct: the flat probe stores leave the witness, the BAL, the diffs and the state as the control's",
          "[execution][reuse][rebase-acct]") {
    const auto both_arms = [](const Scenario& sc) {
        const Verdict off = check(sc, Pass{.keep_captures = true});
        INFO(sc.name << ": off: " << off.problems);
        REQUIRE(off.problems.empty());
        const Verdict on = check(sc, Pass{.keep_captures = true, .rebase_acct = true});
        INFO(sc.name << ": on: " << on.problems);
        REQUIRE(on.problems.empty());
        CHECK(same_witness(off.witness, on.witness));
        CHECK(off.bal == on.bal);
        CHECK(off.stats.ready == on.stats.ready);
        CHECK(off.stats.applied == on.stats.applied);
        CHECK(off.stats.conflict == on.stats.conflict);
        return on;
    };
    both_arms(rebase_token_scenario(64));
    // One slot written by all three: the base each capture saw moved once and twice under the later ones.
    const Verdict twice = both_arms(rebase_twice_scenario());
    CHECK(twice.stats.applied == 1);
    CHECK(twice.stats.conflict == 2);
}

TEST_CASE("--rebase-acct: the flat stores leave the control's results where the block erases, wipes and walks",
          "[execution][reuse][rebase-acct]") {
    const auto both_arms = [](const Scenario& sc, bool require_ran = true) {
        const Verdict off = check(sc, Pass{.keep_captures = true});
        INFO(sc.name << ": off: " << off.problems);
        REQUIRE(off.problems.empty());
        const Verdict on = check(sc, Pass{.keep_captures = true, .rebase_acct = true});
        INFO(sc.name << ": on: " << on.problems);
        REQUIRE(on.problems.empty());
        CHECK(off.skipped == on.skipped);
        if (require_ran) CHECK(!off.skipped);
        CHECK(same_witness(off.witness, on.witness));
        CHECK(off.bal == on.bal);
        CHECK(off.extra_reads == on.extra_reads);
        CHECK(off.stats.ready == on.stats.ready);
        CHECK(off.stats.applied == on.stats.applied);
        CHECK(off.stats.conflict == on.stats.conflict);
        return on;
    };
    // Random blocks: SELFDESTRUCT, created-then-destroyed, absent reads, wiped-storage walks.
    size_t ran = 0;
    const auto random = [&](uint64_t seed, GenOptions opt, uint64_t count) {
        for (uint64_t i = 0; i < count; ++i) {
            if (!both_arms(random_block(seed, i, opt), false).skipped) ++ran;
        }
    };
    random(11, GenOptions{}, 24);
    random(12, GenOptions{.soup = true}, 8);
    random(15, GenOptions{.timestamp = kCancun}, 8);
    CHECK(ran * 2 >= std::size_t{40});  // the generator's blocks mostly run: the coverage is not the skipped ones

    const address s0 = kSenders[0], s1 = kSenders[1];
    {
        // The zero-write-delete rule: a slot whose pre-value is non-zero, written to zero.
        const address w = addr_of(40);
        Scenario sc;
        sc.name = "zero write over a non-zero pre-value";
        sc.parent[sc.coinbase] = eoa(1'000);
        sc.parent[s0] = eoa(rich());
        Acct writer = contract(Asm{}.push(1).op(SLOAD).push(1).push(0).op(SSTORE).op(STOP).build());
        writer.storage[word(1)] = word(7);
        sc.parent[w] = std::move(writer);
        sc.add({.from = s0, .to = w, .worker = 0});
        CHECK(both_arms(sc).stats.applied > 0);
    }
    {
        // SELFDESTRUCT after a read of the account's own storage: the wipe erases the overlay.
        const address doomed = addr_of(41);
        Scenario sc;
        sc.name = "SELFDESTRUCT after reading storage";
        sc.parent[sc.coinbase] = eoa(1'000);
        sc.parent[s0] = eoa(rich());
        Acct gone = contract(Asm{}.push(1).op(SLOAD).op(SELFDESTRUCT).build());
        gone.storage[word(1)] = word(7);
        sc.parent[doomed] = std::move(gone);
        sc.add({.from = s0, .to = doomed, .worker = 0});
        CHECK(both_arms(sc).stats.applied > 0);
    }
    {
        // Created then destroyed in the creation's own call.
        Scenario sc;
        sc.name = "an account created then destroyed";
        sc.parent[sc.coinbase] = eoa(1'000);
        sc.parent[s0] = eoa(rich());
        sc.add({.from = s0, .to = addr_of(42), .data = initcode_kind(6), .worker = 0});
        CHECK(both_arms(sc).stats.applied > 0);
    }
    {
        // Two captures: the first reads the account's storage, the second creates over it.
        // The code change wipes the overlay the first capture's probes filled.
        const address target = addr_of(43), ledger = addr_of(44);
        Scenario sc;
        sc.name = "a creation over an account whose storage the block read";
        sc.parent[sc.coinbase] = eoa(1'000);
        sc.parent[s0] = eoa(rich());
        sc.parent[s1] = eoa(rich());
        Acct reader = contract(Asm{}.push(1).op(SLOAD).op(STOP).build());
        reader.storage[word(1)] = word(7);
        sc.parent[ledger] = std::move(reader);
        sc.parent[target] = delegated_to(ledger);
        sc.add({.from = s0, .to = target, .worker = 0});       // runs the ledger's code: slot 1 is read
        sc.add({.from = s1, .to = target, .data = initcode_kind(2), .worker = 1});  // creates over it
        CHECK(both_arms(sc).stats.applied > 0);
    }
}

TEST_CASE("--rebase-acct: the flat probe store's probed mark, pre-values, overlay and views",
          "[execution][reuse][rebase-acct]") {
    const address a = addr_of(1), b = addr_of(2);
    const bytes32 k1 = word(1), k2 = word(2), k3 = word(3);
    zilkworm::ProbeStore s;
    CHECK(s.probe(a, k1, word(10)));  // first touch: probed, pre-value, overlay
    CHECK(!s.probe(a, k1, word(99)));  // a repeat changes nothing
    CHECK(*s.initial(a, k1) == word(10));
    CHECK(*s.overflow(a, k1) == word(10));
    CHECK(s.probed(a, k1));
    CHECK(s.probe(a, k2, bytes32{}));  // a zero pre-value is recorded, no overlay
    CHECK(*s.initial(a, k2) == bytes32{});
    CHECK(s.overflow(a, k2) == nullptr);
    s.set_overflow(a, k2, word(20));
    CHECK(*s.overflow(a, k2) == word(20));
    s.set_overflow(a, k2, word(21));  // overwrite
    CHECK(*s.overflow(a, k2) == word(21));
    CHECK(s.initial_n(a) == 2);
    CHECK(s.overflow_n(a) == 2);
    s.erase_overflow(a, k2);
    CHECK(s.overflow(a, k2) == nullptr);
    CHECK(*s.initial(a, k2) == bytes32{});  // the pre-value and the probed mark stay
    CHECK(s.probed(a, k2));
    CHECK(s.overflow_n(a) == 1);
    CHECK(!s.erase_overflow(a, k2));
    // A slot only ever written: the entry has nothing left once its overlay is erased.
    s.set_overflow(a, k3, word(30));
    CHECK(!s.probed(a, k3));
    CHECK(s.initial(a, k3) == nullptr);
    s.erase_overflow(a, k3);
    CHECK(s.overflow(a, k3) == nullptr);
    s.probe(b, k1, word(12));
    const zilkworm::SlotPairs initial_view{s, a, zilkworm::SlotPairs::kInitial};
    CHECK(initial_view.size() == 2);  // k1's and k2's pre-values; k3 was only written
    size_t n = 0;
    for (const auto& [k, v] : initial_view) {
        (void)k;
        (void)v;
        ++n;
    }
    CHECK(n == 2);
    const zilkworm::SlotPairs overflow_view{s, a, zilkworm::SlotPairs::kOverflow};
    CHECK(overflow_view.size() == 1);
    CHECK(overflow_view.contains(k1));
    CHECK(!overflow_view.contains(k2));
    s.erase_overflow_address(a);
    CHECK(s.overflow_empty(a));
    CHECK(!s.overflow_empty(b));
    CHECK(*s.overflow(b, k1) == word(12));
    s.clear();
    CHECK(!s.leaf(a));
    CHECK(!s.leaf(b));
    // A moved-from store has no index over its emptied vectors: it clears and inserts again.
    s.probe(a, k1, word(10));
    const zilkworm::ProbeStore moved = std::move(s);
    s.clear();
    s.probe(b, k2, word(14));
    CHECK(*s.initial(b, k2) == word(14));
    CHECK(*moved.initial(a, k1) == word(10));
    {
        zilkworm::flat::ProbeIndex<8> idx;
        const uint8_t k8[8] = {1, 2, 3, 4, 5, 6, 7, 8};
        idx.insert(k8, 3);
        const zilkworm::flat::ProbeIndex<8> moved_idx = std::move(idx);
        idx.clear();
        idx.insert(k8, 4);
        CHECK(idx.find(k8) == 4);
        CHECK(moved_idx.find(k8) == 3);
    }
}
