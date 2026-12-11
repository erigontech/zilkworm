// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// --front-overlap: the same payload, through engine_newPayload, with the
// per-transaction front work on the front pool (flag on) and on the engine
// thread (flag off). The answers must be the same bytes: the blockHash check,
// the INVALID reasons (a bad transaction must still beat a wrong blockHash,
// because the decode was judged first when it ran inline) and a block that
// executes and commits. The timing test at the end prints the VALID line's
// new figures for both runs; it is excluded from the default suites.

#include <catch2/catch_test_macros.hpp>

#include <unistd.h>

#include <algorithm>
#include <bit>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <string_view>
#include <functional>
#include <iostream>
#include <fstream>
#include <optional>
#include <sstream>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include <evmone_precompiles/secp256k1.hpp>
#include <nlohmann/json.hpp>

#include <zilk_core/core/common/empty_hashes.hpp>
#include <zilk_core/core/execution/precompile.hpp>
#include <zilk_core/core/execution/processor.hpp>
#include <evmone/test/state/system_contracts.hpp>
#include <zilk_core/core/protocol/blockchain.hpp>
#include <zilk_core/core/protocol/param.hpp>
#include <zilk_core/core/protocol/rule_set.hpp>
#include <zilk_core/core/protocol/validation.hpp>
#include <zilk_core/core/rlp/encode.hpp>
#include <zilk_core/core/state_zz/direct_state.hpp>
#include <zilk_core/core/trie/vector_root.hpp>
#include <zilk_core/core/types/receipt.hpp>
#include <zilk_core/core/types/transaction.hpp>
#include <zilk_core/core/types/block.hpp>
#include <zilk_core/dev/root_checker.hpp>
#include <zilk_core/node/arm_draw.hpp>
#include <zilk_core/node/collecting_node_sink.hpp>
#include <zilk_core/node/engine_api.hpp>
#include <zilk_core/node/host_backend_db.hpp>
#include <zilk_core/node/host_db.hpp>
#include <zilk_core/node/witness_recorder.hpp>

using namespace zilkworm::host;
using namespace intx::literals;
using nlohmann::json;
using zilkworm::DirectState;
using silkworm::cmd::state_transition::RootChecker;

namespace {

// Cancun from genesis: the chain the payloads below ride, in the fork whose
// fields the engine's checks demand (withdrawals, the blob fields, the beacon
// root -- that one as a parameter) and whose execution needs no system
// contracts, so this hand-built chain can run blocks end to end.
const silkworm::ChainConfig kChain = [] {
    silkworm::ChainConfig c{};
    c.chain_id = 1;
    c.homestead_block = 0;
    c.tangerine_whistle_block = 0;
    c.spurious_dragon_block = 0;
    c.byzantium_block = 0;
    c.constantinople_block = 0;
    c.petersburg_block = 0;
    c.istanbul_block = 0;
    c.berlin_block = 0;
    c.london_block = 0;
    c.shanghai_time = 0;
    c.cancun_time = 0;
    c.rule_set_config = silkworm::protocol::EthashConfig{.validate_seal = false};
    return c;
}();

// Osaka from genesis: EIP-7934's size rule and V4's fork window live here. Its
// execution would fail (Prague's system contracts are not in this hand-built
// genesis), so only pre-execution answers are asked of it -- which is exactly
// what the size rule and the request commitment answer.
const silkworm::ChainConfig kChainOsaka = [] {
    silkworm::ChainConfig c = kChain;
    c.prague_time = 0;
    c.osaka_time = 0;
    return c;
}();

// Prague from genesis: V4's fork window proper (V4 is the version Prague and
// Osaka share, Amsterdam moves on). The four system contracts are seeded as
// the Amsterdam chain's are, so a block executes end to end: Prague's block
// end calls the two request contracts and never the builder ones.
const silkworm::ChainConfig kChainPrague = [] {
    silkworm::ChainConfig c = kChain;
    c.prague_time = 0;
    return c;
}();

// Amsterdam from genesis: engine_newPayloadV5's own answers live here. The
// four block-end system contracts (EIP-7002, 7251, 8282) must exist for a
// block to execute -- evmone answers SYSTEM_CONTRACT_EMPTY otherwise -- so
// this chain's nodes seed them, with a STOP for a body: the call must succeed
// and produce nothing, which is exactly what a request-less block commits to.
const silkworm::ChainConfig kChainAmsterdam = [] {
    silkworm::ChainConfig c = kChain;
    c.prague_time = 0;
    c.osaka_time = 0;
    c.amsterdam_time = 0;
    return c;
}();

// The four system contracts an Amsterdam block end calls, with a STOP body
// (the one code that answers an empty-input call with success and no output).
const std::vector<std::pair<evmc::address, Bytes>> kSystemContractStubs{
    {evmone::state::WITHDRAWAL_REQUEST_ADDRESS, Bytes{0x00}},
    {evmone::state::CONSOLIDATION_REQUEST_ADDRESS, Bytes{0x00}},
    {evmone::state::BUILDER_DEPOSIT_CONTRACT_ADDRESS, Bytes{0x00}},
    {evmone::state::BUILDER_EXIT_CONTRACT_ADDRESS, Bytes{0x00}},
};

// What execution rebuilds for a block with no transactions and no
// withdrawals on this chain: the six addresses the system calls LOAD (the
// four block-end request contracts, and the two block-start storage
// contracts -- absent ones are loaded too, and loading is reading at
// Amsterdam, evmone's State::build_diff), each an AccountChanges with
// nothing in it. That is the commitment a request-less Amsterdam block's
// header carries, and the payload's blockAccessList is its RLP.
const Bytes kSystemBal = [] {
    std::array<evmc::address, 6> addrs{
        evmone::state::WITHDRAWAL_REQUEST_ADDRESS, evmone::state::BUILDER_EXIT_CONTRACT_ADDRESS,
        evmone::state::CONSOLIDATION_REQUEST_ADDRESS, evmone::state::BUILDER_DEPOSIT_CONTRACT_ADDRESS,
        evmone::state::HISTORY_STORAGE_ADDRESS, evmone::state::BEACON_ROOTS_ADDRESS};
    std::sort(addrs.begin(), addrs.end(), [](const evmc::address& a, const evmc::address& b) {
        return std::memcmp(a.bytes, b.bytes, sizeof a.bytes) < 0;
    });
    Bytes entries;
    for (const auto& a : addrs) {
        Bytes body;
        silkworm::rlp::encode(body, silkworm::ByteView{a.bytes, sizeof a.bytes});
        for (int i = 0; i < 5; ++i) {
            // storage_changes, storage_reads, balance, nonce, code: all empty
            silkworm::rlp::encode_header(body, {.list = true, .payload_length = 0});
        }
        silkworm::rlp::encode_header(entries, {.list = true, .payload_length = body.size()});
        entries += body;
    }
    Bytes out;
    // the BlockAccessList itself: one list of the AccountChanges
    silkworm::rlp::encode_header(out, {.list = true, .payload_length = entries.size()});
    out += entries;
    return out;
}();
const evmc::bytes32 kSystemBalHash = std::bit_cast<evmc::bytes32>(
    silkworm::keccak256(silkworm::ByteView{kSystemBal.data(), kSystemBal.size()}));

// The parent beacon root every header of this chain carries and every call
// passes as params[2]: the field rides the header the blockHash commits to.
const evmc::bytes32 kPbbr = [] {
    evmc::bytes32 h{};
    std::memset(h.bytes, 0x77, 32);
    return h;
}();
const std::string kPbbrHex = "0x" + silkworm::to_hex(silkworm::ByteView{kPbbr.bytes, 32});

inline void set_pod_balance(zilkworm::Account& a, const intx::uint256& v) noexcept {
    std::memcpy(a.balance, &v, 32);
}

Bytes encoded(const BlockHeader& h) {
    Bytes b;
    silkworm::rlp::encode(b, h);
    return b;
}

using Curve = evmone::crypto::secp256k1::Curve;
using Fr = Curve::Fr;

const evmone::crypto::secp256k1::AffinePoint& generator() {
    static const evmone::crypto::secp256k1::AffinePoint G{
        Curve::Fp{0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798_u256},
        Curve::Fp{0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8_u256}};
    return G;
}

//! A private key from a small integer: distinct seeds, distinct senders.
struct Key {
    intx::uint256 d;
    evmc::address addr;
    explicit Key(uint64_t seed) {
        const std::string tag = "z6m front overlap test key " + std::to_string(seed);
        const auto h = silkworm::keccak256(
            silkworm::ByteView{reinterpret_cast<const uint8_t*>(tag.data()), tag.size()});
        d = intx::be::load<intx::uint256>(h.bytes) % (Curve::ORDER - 1) + 1;
        addr = evmone::crypto::secp256k1::to_address(evmone::crypto::ecc::to_affine(evmone::crypto::ecc::mul(generator(), d)));
    }

    void sign(silkworm::Transaction& tx) const {
        constexpr const auto& n = Curve::ORDER;
        Bytes preimage;
        tx.encode_for_signing(preimage);
        const auto h = silkworm::keccak256(preimage);
        const intx::uint256 z = intx::be::load<intx::uint256>(h.bytes) % n;
        for (uint64_t attempt = 0;; ++attempt) {
            uint8_t seed[72];
            intx::be::unsafe::store(seed, d);
            intx::be::unsafe::store(seed + 32, z);
            std::memcpy(seed + 64, &attempt, 8);
            const auto kh = silkworm::keccak256(silkworm::ByteView{seed, sizeof seed});
            const intx::uint256 k = intx::be::load<intx::uint256>(kh.bytes) % (n - 1) + 1;
            const auto R = evmone::crypto::ecc::to_affine(evmone::crypto::ecc::mul(generator(), k));
            const intx::uint256 rx = R.x.value();
            if (rx == 0 || rx >= n) continue;
            const Fr s = Fr{k}.inv() * (Fr{z} + Fr{rx} * Fr{d});
            intx::uint256 sv = s.value();
            if (sv == 0) continue;
            bool odd = (R.y.value() & 1) != 0;
            if (sv > n / 2) {  // EIP-2: the low half
                sv = n - sv;
                odd = !odd;
            }
            tx.r = rx;
            tx.s = sv;
            tx.odd_y_parity = odd;
            tx.reset();
            return;
        }
    }
};

//! A plain transfer from `k`: one of the senders the genesis funded.
silkworm::Transaction transfer(const Key& k, uint64_t nonce, const intx::uint256& base_fee) {
    silkworm::Transaction t{};
    t.type = silkworm::TransactionType::kDynamicFee;
    t.chain_id = intx::uint256{1};
    t.nonce = nonce;
    t.max_priority_fee_per_gas = intx::uint256{1'000'000'000u};
    t.max_fee_per_gas = base_fee * 2 + intx::uint256{1'000'000'000u};
    t.gas_limit = 30'000;
    t.to = evmc::address{};  // the zero address, unfunded: a plain balance move
    t.value = intx::uint256{1};
    k.sign(t);
    return t;
}

struct TempDb {
    std::filesystem::path path;
    TempDb() {
        static std::atomic<int> seq{0};
        // The process id too: ctest runs each test case as a process of its own, and in parallel.
        path = std::filesystem::temp_directory_path() /
               ("z6m_front_" + std::to_string(::getpid()) + "_" + std::to_string(seq++) + ".mdbx");
        cleanup();
    }
    ~TempDb() { cleanup(); }
    void cleanup() const {
        std::error_code ec;
        std::filesystem::remove(path, ec);
        std::filesystem::remove(path.string() + "-lck", ec);
    }
};

//! The node the way z6m_node builds it, with the flag as given: a database
//! whose head is a genesis block the pipeline can extend, the pipeline and
//! the engine API over it.
struct Node {
    TempDb tmp;
    std::unique_ptr<HostDb> db;
    std::unique_ptr<BlockPipeline> pipe;
    std::unique_ptr<EngineApi> api;
    silkworm::BlockHeader head;          // the genesis header the chain starts from
    std::vector<Key> keys;
    std::vector<uint64_t> nonces;
    std::vector<silkworm::BlockHeader> seeded;  //!< the headers the head's window names
    const silkworm::ChainConfig* chain{&kChain};
    evmc_revision rev{EVMC_CANCUN};      //!< the fork every block of this chain runs

    static constexpr size_t kSenders = 24;

    //! `front`: --front-overlap. `sax`: --payload-sax, the single-pass parse
    //! of the request body -- independent of the front pass, so a test can
    //! take them one at a time or together.
    //! `chain` picks the fork the node's own rules run: the Osaka one never
    //! executes a block (see its note above), and the answers it is asked for
    //! all come before execution. `contract_code` seeds code-carrying accounts
    //! -- the Amsterdam chain's system contracts, whose bytes go to the
    //! database's code store while the accounts claim their hash (read_code
    //! answers from the database for a record whose own code store is empty).
    explicit Node(bool front, bool sax = false, const silkworm::ChainConfig& cfg = kChain,
                  std::vector<std::pair<evmc::address, Bytes>> contract_code = {},
                  bool record_bal = true, bool note_after = false, bool scan = false,
                  std::function<void(BlockPipeline::Config&)> tune = {}) {
        chain = &cfg;
        rev = cfg.revision(0, 0);
        HostDb::Options o{};
        o.map_size = 256ull << 20;
        auto d = HostDb::open(tmp.path, o);
        REQUIRE(d.has_value());
        db = std::move(*d);

        // Genesis: kSenders funded EOAs. The root comes from the node's own
        // root checker; its nodes go into the database the pipeline reads.
        std::vector<DirectState::AccountInfo> initial;
        for (size_t i = 0; i < kSenders; ++i) {
            keys.emplace_back(i + 1);
            DirectState::AccountInfo a{};
            a.addr = keys.back().addr;
            a.account.nonce = 0;
            set_pod_balance(a.account, intx::uint256{1'000'000'000'000'000'000ull} * 1000);
            std::memcpy(a.account.code_hash, silkworm::kEmptyHash.bytes, 32);
            std::memcpy(a.account.storage_root, silkworm::kEmptyRoot.bytes, 32);
            initial.push_back(a);
        }
        std::vector<std::pair<evmc::bytes32, const Bytes*>> code_rows;
        for (const auto& [addr, code] : contract_code) {
            DirectState::AccountInfo a{};
            a.addr = addr;
            a.account.nonce = 0;
            const auto kh = std::bit_cast<evmc::bytes32>(
                silkworm::keccak256(silkworm::ByteView{code.data(), code.size()}));
            std::memcpy(a.account.code_hash, kh.bytes, 32);
            std::memcpy(a.account.storage_root, silkworm::kEmptyRoot.bytes, 32);
            initial.push_back(a);
            code_rows.emplace_back(kh, &code);
        }
        nonces.assign(kSenders, 0);
        auto blob = DirectState::build_blob_from_accounts(initial, {}, {});
        REQUIRE_FALSE(blob.empty());
        DirectState genesis{std::span<uint8_t>{blob.data(), blob.size()}};
        REQUIRE(genesis.sanitize());
        for (const auto& e : genesis.addr_hashes()) {
            // Genesis over an empty trie: the accounts are created, so they claim no pre-value (zilkworm #35:
            // a walk rejects a pre-value claimed for a key absent from the trie).
            zilkworm::Account* const acc = genesis.account_at_offset(e.entry_offset);
            acc->modified = true;
            acc->acc_rlp_len = 0;
        }
        genesis.set_multi_block(true);
        evmc::bytes32 root{};
        CollectingNodeSink gsink;
        {
            BlockHeader zero{};
            zero.gas_limit = 30'000'000;
            zero.state_root = silkworm::kEmptyRoot;
            genesis.insert_header(zero);
            BlockHeader dummy{};  // the check needs a header to compute the root for
            dummy.number = 1;
            dummy.parent_hash = zero.hash();
            dummy.gas_limit = 30'000'000;
            RootChecker rc{genesis};
            rc.set_node_sink(&gsink);
            const auto res = rc.check(dummy, rev);
            REQUIRE(res.missing_nodes == 0);
            root = res.computed_root;
        }
        // The genesis block's own header carries that root; the pipeline's ancestor
        // window starts at block 1 (never 0), so the chain the head names is a
        // row of headers up to `kSeeded`, the last of which holds the root --
        // the shape every replay starts from.
        static constexpr uint64_t kSeeded = 16;
        seeded.clear();
        {
            BlockHeader h{};
            h.number = 0;
            h.gas_limit = 30'000'000;
            h.base_fee_per_gas = intx::uint256{1'000'000'000u};
            h.timestamp = 1'700'000'000;
            h.state_root = root;
            seeded.push_back(h);
            for (uint64_t n = 1; n <= kSeeded; ++n) {
                BlockHeader c{};
                c.parent_hash = seeded.back().hash();
                c.ommers_hash = silkworm::kEmptyListHash;
                c.number = n;
                c.gas_limit = 30'000'000;
                c.gas_used = c.gas_limit / 2;  // half full: the base fee stays
                c.base_fee_per_gas = intx::uint256{1'000'000'000u};
                c.timestamp = 1'700'000'000 + 12 * n;
                c.state_root = root;  // nothing executed between them: the state is the genesis's
                seeded.push_back(std::move(c));
            }
        }
        head = seeded.back();

        auto w = db->begin_write();
        REQUIRE(w.has_value());
        for (const auto& np : gsink.puts()) {
            const silkworm::ByteView r{np.rlp.data(), np.rlp.size()};
            REQUIRE(db->put_node(*w, np.hash, r).has_value());
            REQUIRE(db->put_node_at(*w, np.owner, std::span<const uint8_t>{np.path.data(), np.path_len}, np.hash, r)
                        .has_value());
        }
        for (const auto& info : initial) {
            REQUIRE(db->put_account(*w, info.addr, AccountRow::from_pod(info.account)).has_value());
        }
        for (const auto& [hash, code] : code_rows) {
            REQUIRE(db->put_code(*w, hash, silkworm::ByteView{code->data(), code->size()}).has_value());
        }
        for (const auto& h : seeded) {
            const Bytes hr = encoded(h);
            REQUIRE(db->put_header(*w, h.number, silkworm::ByteView{hr}).has_value());
            REQUIRE(db->put_canonical(*w, h.number, h.hash()).has_value());
        }
        Meta m{};
        m.head = seeded.back().number;
        m.head_hash = seeded.back().hash();
        m.state_root = root;
        REQUIRE(db->put_meta(*w, m).has_value());
        REQUIRE(w->commit().has_value());

        BlockPipeline::Config pc{};
        pc.chain = chain;
        pc.emit_witness = false;
        pc.front_overlap = front;
        pc.note_after_reply = note_after;
        pc.record_bal = record_bal ? BlockPipeline::Config::Bal::kOn : BlockPipeline::Config::Bal::kOff;  // --no-bal: the node records no block access list
        if (tune) tune(pc);
        pipe = std::make_unique<BlockPipeline>(*db, pc);
        pipe->refresh_head();
        api = std::make_unique<EngineApi>(*pipe, *db, *chain);
        api->set_payload_sax(sax);
        api->set_payload_scan(scan);  // --payload-scan: the streamed front pass (front_stream_begin)
    }

    //! `count` transfers, round-robin over the senders, sealed: gas used,
    //! receipts root, bloom and state root from running the block the way the
    //! pipeline will, so the payload's header is a block that verifies.
    //! `parent` (default the head) chooses what the block extends; the test's
    //! `head` moves onto the result only when the block extends the head --
    //! a sibling of an earlier header is never landed, so nothing builds on it.
    silkworm::Block make_block(size_t count, const silkworm::BlockHeader* parent = nullptr) {
        const silkworm::BlockHeader& p = parent != nullptr ? *parent : head;
        silkworm::Block b{};
        b.header.parent_hash = p.hash();
        b.header.number = p.number + 1;
        b.header.ommers_hash = silkworm::kEmptyListHash;
        b.header.gas_limit = p.gas_limit;
        b.header.timestamp = p.timestamp + 12;
        b.header.base_fee_per_gas = silkworm::protocol::expected_base_fee_per_gas(p);
        for (size_t i = 0; i < count; ++i) {
            const size_t s = i % keys.size();
            b.transactions.push_back(transfer(keys[s], nonces[s]++, *b.header.base_fee_per_gas));
        }
        b.header.transactions_root = silkworm::protocol::compute_transaction_root(b);
        seal(b, p);
        if (parent == nullptr) head = b.header;
        return b;
    }

    void seal(silkworm::Block& b, const silkworm::BlockHeader& parent) {
        // The fork's header fields, for every block this test builds: the
        // engine's field checks run before anything else, and the blockHash
        // commits to all of them. Cancun demands withdrawals and the blob
        // fields; the beacon root is the fixed one the calls pass.
        if (!b.header.withdrawals_root) b.header.withdrawals_root = silkworm::kEmptyRoot;
        if (!b.header.blob_gas_used) b.header.blob_gas_used = 0;
        if (!b.header.excess_blob_gas) b.header.excess_blob_gas = 0;
        if (!b.header.parent_beacon_block_root) b.header.parent_beacon_block_root = kPbbr;
        auto rt = db->begin_read();
        REQUIRE(rt.has_value());
        auto empty_blob = DirectState::build_blob_from_accounts({}, {}, {});
        DirectState s{std::span<uint8_t>{empty_blob.data(), empty_blob.size()}};
        REQUIRE(s.sanitize());
        DbHostBackend backend{*db, *rt};
        WitnessRecorder rec;
        s.attach_host(backend, rec);
        s.insert_header(parent);
        auto rules = silkworm::protocol::rule_set_factory(*chain);
        REQUIRE(rules != nullptr);
        silkworm::ExecutionProcessor proc{b, *rules, s, *chain};
        std::vector<silkworm::Receipt> receipts;
        // The result is kWrongBlockGas by construction: the header's gas used
        // is what this run says it was, and the check inside reads the
        // placeholder. What the run leaves behind is the receipts.
        (void)proc.execute_block(receipts);
        REQUIRE(receipts.size() == b.transactions.size());
        b.header.gas_used = receipts.empty() ? 0 : receipts.back().cumulative_gas_used;
        b.header.receipts_root = silkworm::trie::root_hash(
            receipts, [](Bytes& to, const silkworm::Receipt& r) { silkworm::rlp::encode(to, r); });
        silkworm::Bloom bloom{};
        for (const auto& r : receipts) silkworm::join(bloom, r.bloom);
        b.header.logs_bloom = bloom;
        // The post-block root, the way the pipeline computes it: a check on the
        // executed state. Its nodes are NOT written: the engine's own commit
        // writes them when this block lands (the check here reads the
        // pre-state positions, and writing now would make the engine's check
        // find them stale -- the commit, not the seal, owns the store).
        CollectingNodeSink sink;
        RootChecker rc{s};
        rc.set_node_sink(&sink);
        const auto res = rc.check(b.header, rev);
        REQUIRE(res.missing_nodes == 0);
        REQUIRE(res.computed_root != evmc::bytes32{});
        b.header.state_root = res.computed_root;
        rt->abort();
    }

    //! What a CL would send for `b`, with the recomputed header hash.
    json payload_of(const silkworm::Block& b) const {
        const auto& h = b.header;
        auto hexd = [](silkworm::ByteView v) { return "0x" + silkworm::to_hex(v); };
        auto hexh = [&](const evmc::bytes32& x) { return hexd(silkworm::ByteView{x.bytes, 32}); };
        auto hexq = [](uint64_t v) {
            char buf[24];
            std::snprintf(buf, sizeof buf, "0x%llx", static_cast<unsigned long long>(v));
            return std::string{buf};
        };
        json txs = json::array();
        for (const auto& t : b.transactions) {
            Bytes e;
            silkworm::rlp::encode(e, t, /*wrap_eip2718_into_string=*/false);
            txs.push_back(hexd(e));
        }
        json p;
        p["parentHash"] = hexh(h.parent_hash);
        p["feeRecipient"] = hexd(silkworm::ByteView{h.beneficiary.bytes, 20});
        p["stateRoot"] = hexh(h.state_root);
        p["receiptsRoot"] = hexh(h.receipts_root);
        p["logsBloom"] = hexd(silkworm::ByteView{h.logs_bloom.data(), h.logs_bloom.size()});
        p["prevRandao"] = hexh(h.prev_randao);
        p["blockNumber"] = hexq(h.number);
        p["gasLimit"] = hexq(h.gas_limit);
        p["gasUsed"] = hexq(h.gas_used);
        p["timestamp"] = hexq(h.timestamp);
        p["extraData"] = hexd(silkworm::ByteView{h.extra_data.data(), h.extra_data.size()});
        {
            uint8_t be[32];
            intx::be::store(be, h.base_fee_per_gas.value_or(0));
            size_t off = 0;
            while (off < 31 && be[off] == 0) ++off;
            p["baseFeePerGas"] = hexd(silkworm::ByteView{be + off, 32 - off});
        }
        p["blockHash"] = hexh(h.hash());
        p["transactions"] = std::move(txs);
        // The fields the fork's structure defines: withdrawals since Shanghai,
        // the blob fields since Cancun. The beacon root and the requests hash
        // are not payload fields -- they ride params[2] and params[3].
        p["withdrawals"] = json::array();
        p["blobGasUsed"] = "0x0";
        p["excessBlobGas"] = "0x0";
        return p;
    }

    //! engine_newPayloadV3 with the fork's full parameter shape (the payload,
    //! the expected versioned hashes, the beacon root the header carries):
    //! the raw response text, exactly what the CL would read.
    std::string call(const json& payload) {
        json req{{"jsonrpc", "2.0"},
                 {"id", 1},
                 {"method", "engine_newPayloadV3"},
                 {"params", json::array({payload, json::array(), kPbbrHex})}};
        return api->handle(req.dump());
    }

    //! The same, through V4: the request list rides params[3] (empty by
    //! default; its commitment is sha256 over the empty concatenation).
    std::string call_v4(const json& payload, json requests = json::array()) {
        json req{{"jsonrpc", "2.0"},
                 {"id", 1},
                 {"method", "engine_newPayloadV4"},
                 {"params", json::array({payload, json::array(), kPbbrHex, std::move(requests)})}};
        return api->handle(req.dump());
    }

    //! And through V5 (engine/amsterdam.md): the same four parameters, whose
    //! payload structure now carries blockAccessList and slotNumber.
    std::string call_v5(const json& payload) {
        json req{{"jsonrpc", "2.0"},
                 {"id", 1},
                 {"method", "engine_newPayloadV5"},
                 {"params", json::array({payload, json::array(), kPbbrHex, json::array()})}};
        return api->handle(req.dump());
    }

    //! The Amsterdam header fields of `b` as the payload carries them, and the
    //! header stamped with what a request-less Amsterdam block rebuilds: the
    //! system calls' BAL (kSystemBal above), a slot number, the empty-requests
    //! commitment. The caller re-hashes the payload's blockHash afterwards, so
    //! the header the hash commits to is exactly the one these fields land in.
    void stamp_amsterdam_fields(silkworm::BlockHeader& h, uint64_t slot) const {
        h.requests_hash = std::bit_cast<evmc::bytes32>(
            silkworm::Hash{silkworm::precompile::sha256_run(silkworm::Bytes{}).value()});
        h.slot_number = slot;
        h.block_access_list_hash = kSystemBalHash;
    }

    //! The head's row for an address, and the record's meta, for the
    //! state comparison between the two runs. The commit is a thread of its
    //! own: the VALID answer leads the meta the database holds, so this waits
    //! for the commit of the head the engine answered from to land.
    json head_state() {
        const uint64_t want = pipe->head().number;
        const auto end = std::chrono::steady_clock::now() + std::chrono::seconds{10};
        for (;;) {
            auto rt = db->begin_read();
            REQUIRE(rt.has_value());
            if (db->get_meta(*rt).head == want) {
                break;
            }
            rt->abort();
            REQUIRE(std::chrono::steady_clock::now() < end);
            std::this_thread::sleep_for(std::chrono::milliseconds{2});
        }
        auto rt = db->begin_read();
        REQUIRE(rt.has_value());
        const Meta m = db->get_meta(*rt);
        json j;
        j["head"] = m.head;
        j["state_root"] = "0x" + silkworm::to_hex(silkworm::ByteView{m.state_root.bytes, 32});
        for (const auto& k : keys) {
            const auto a = db->get_account(*rt, k.addr);
            j["bal"].push_back(a.has_value() ? json("0x" + silkworm::to_hex(
                                                         silkworm::ByteView{
                                                             reinterpret_cast<const uint8_t*>(&a->balance),
                                                             sizeof a->balance}))
                                             : json(nullptr));
        }
        return j;
    }
};

}  // namespace

TEST_CASE("front-overlap answers the same bytes for the payloads a CL sends", "[node][engine][front]") {
    Node off(false);
    Node on(true);

    // A real block: two transfers from funded senders. Both nodes take it,
    // execute and commit it, and the reply must be byte for byte the same.
    const silkworm::Block b1 = off.make_block(2);
    const json p1 = off.payload_of(b1);
    const auto h = off.pipe->head();
    std::ostringstream d;
    d << "head=" << h.number << " hash=" << silkworm::to_hex(silkworm::ByteView{h.hash.bytes, 32})
      << " parent=" << silkworm::to_hex(silkworm::ByteView{b1.header.parent_hash.bytes, 32});
    INFO(d.str());
    const std::string r_off = off.call(p1);
    const std::string r_on = on.call(p1);
    INFO("off said: " << r_off);
    INFO("on said: " << r_on);
    CHECK(r_off == r_on);
    CHECK(json::parse(r_off)["result"]["status"] == "VALID");

    // The single-pass parse answers for the request object; a batch of the
    // same request is a shape the pass gives up on, so it is parsed as it
    // always was -- and must say the same thing.
    {
        json req{{"jsonrpc", "2.0"},
                 {"id", 1},
                 {"method", "engine_newPayloadV3"},
                 {"params", json::array({p1, json::array(), kPbbrHex})}};
        const std::string batch = off.api->handle(json::array({req}).dump());
        REQUIRE(json::parse(batch).is_array());
        CHECK(json::parse(batch)[0] == json::parse(r_off));
    }

    // The state the two runs landed on is the same too.
    const json s_off = off.head_state();
    const json s_on = on.head_state();
    CHECK(s_off == s_on);

    // And the next block on top of it, so the pass runs against a state the
    // first block wrote.
    const silkworm::Block b2 = off.make_block(5);
    const json p2 = off.payload_of(b2);
    const std::string r2_off = off.call(p2);
    const std::string r2_on = on.call(p2);
    CHECK(r2_off == r2_on);
    CHECK(json::parse(r2_off)["result"]["status"] == "VALID");
    {
        json req{{"jsonrpc", "2.0"},
                 {"id", 1},
                 {"method", "engine_newPayloadV3"},
                 {"params", json::array({p2, json::array(), kPbbrHex})}};
        const std::string batch = on.api->handle(json::array({req}).dump());
        CHECK(json::parse(batch)[0] == json::parse(r2_on));
    }
    CHECK(off.head_state() == on.head_state());
}

TEST_CASE("note-after-reply answers the same bytes for the payloads a CL sends", "[node][engine][note]") {
    // --note-after-reply moves the post-execute bookkeeping (the probe, the notes, the
    // pool's marks, the VALID line) behind the reply; the reply itself must not move.
    Node off(false, false, kChain, {}, true, /*note_after=*/false);
    Node on(false, false, kChain, {}, true, /*note_after=*/true);

    const silkworm::Block b1 = off.make_block(2);
    const json p1 = off.payload_of(b1);
    const std::string r_off = off.call(p1);
    const std::string r_on = on.call(p1);
    INFO("off said: " << r_off);
    INFO("on said: " << r_on);
    CHECK(r_off == r_on);
    CHECK(json::parse(r_off)["result"]["status"] == "VALID");

    // The next block on top of it: the worker of the first was still printing the
    // VALID line while the second executed, and the answers must not care.
    const silkworm::Block b2 = off.make_block(5);
    const json p2 = off.payload_of(b2);
    const std::string r2_off = off.call(p2);
    const std::string r2_on = on.call(p2);
    CHECK(r2_off == r2_on);
    CHECK(json::parse(r2_off)["result"]["status"] == "VALID");

    // The state the two runs landed on is the same too.
    CHECK(off.head_state() == on.head_state());
}

TEST_CASE("front-overlap rejects the INVALID payloads the engine API names, the same way",
          "[node][engine][front]") {
    Node off(false);
    Node on(true);

    // A real block to build the malformed shapes from: with transactions in
    // it, the flag's pass actually runs.
    const silkworm::Block b = off.make_block(3);
    json p = off.payload_of(b);

    // The blockHash a payload cannot have: INVALID with no latest valid hash.
    json wrong = p;
    wrong["blockHash"] = "0x" + std::string(64, '0');
    const std::string w_off = off.call(wrong);
    const std::string w_on = on.call(wrong);
    INFO("wrong off: " << w_off);
    INFO("wrong on: " << w_on);
    CHECK(w_off == w_on);
    CHECK(json::parse(w_on)["result"]["status"] == "INVALID");
    CHECK(json::parse(w_on)["result"]["latestValidHash"].is_null());

    // The same wrong payload through the DOM parse (a batch): the same bytes.
    {
        json req{{"jsonrpc", "2.0"},
                 {"id", 1},
                 {"method", "engine_newPayloadV3"},
                 {"params", json::array({wrong, json::array(), kPbbrHex})}};
        const std::string batch = on.api->handle(json::array({req}).dump());
        CHECK(json::parse(batch)[0] == json::parse(w_on));
    }

    // A transaction whose RLP does not decode: the payload is malformed, and
    // must say so even though its blockHash is wrong too -- the decode was
    // judged before the hash when the engine thread decoded inline, and the
    // pass keeps that order.
    json bad_tx = p;
    bad_tx["transactions"].push_back("0xdeadbeef");  // hex, but no RLP a transaction makes
    const std::string t_off = off.call(bad_tx);
    const std::string t_on = on.call(bad_tx);
    INFO("bad_tx off: " << t_off);
    INFO("bad_tx on: " << t_on);
    CHECK(t_off == t_on);
    CHECK(json::parse(t_on)["result"]["validationError"] == "malformed payload");

    // Not even hex.
    json bad_hex = p;
    bad_hex["transactions"].push_back("0xzz");
    const std::string x_off = off.call(bad_hex);
    const std::string x_on = on.call(bad_hex);
    INFO("bad_hex off: " << x_off);
    INFO("bad_hex on: " << x_on);
    CHECK(x_off == x_on);
    CHECK(json::parse(x_on)["result"]["validationError"] == "malformed payload");

    // A malformed field: the same answer with the pass abandoned mid-run.
    json bad_wd = p;
    bad_wd["withdrawals"] = json::array({json{{"index", "0x0"}}});
    const std::string d_off = off.call(bad_wd);
    const std::string d_on = on.call(bad_wd);
    INFO("bad_wd off: " << d_off);
    INFO("bad_wd on: " << d_on);
    CHECK(d_off == d_on);
    CHECK(json::parse(d_on)["result"]["validationError"] == "malformed payload");

    // A field before the transactions, which dispatches nothing: still the
    // same bytes.
    json bad_hdr = p;
    bad_hdr["gasUsed"] = "0x";
    const std::string g_off = off.call(bad_hdr);
    const std::string g_on = on.call(bad_hdr);
    INFO("bad_hdr off: " << g_off);
    INFO("bad_hdr on: " << g_on);
    CHECK(g_off == g_on);

    // A V4 call on this chain's payload answers -32602 before its fork is
    // asked: the list's element rules are part of the parameter check
    // (execution-apis prague.md), and "0x00" is one byte. What a V4 call
    // answers past the list rules -- the fork window's -38005, and in its own
    // window the request commitment -- is the Osaka node's case below.
    json p4 = p;
    {
        json req{{"jsonrpc", "2.0"},
                 {"id", 1},
                 {"method", "engine_newPayloadV4"},
                 {"params", json::array({p4, json::array(), kPbbrHex,
                                         json::array({"0x00"})})}};
        const std::string r_off = off.api->handle(req.dump());
        const std::string r_on = on.api->handle(req.dump());
        CHECK(r_off == r_on);
        CHECK(json::parse(r_on)["error"]["code"] == -32602);
    }

    // A block the node cannot extend: its parent is an earlier header of the
    // seeded chain, not the head -- a sibling of the head, of a branch that was
    // never followed. The parent check comes first, and the payload is kept
    // whole -- the pass's decode is joined before it is stored.
    const silkworm::BlockHeader& uncle = off.seeded[off.seeded.size() - 2];
    const silkworm::Block b2 = off.make_block(2, &uncle);
    const json p2 = off.payload_of(b2);
    const std::string r2_off = off.call(p2);
    const std::string r2_on = on.call(p2);
    CHECK(r2_off == r2_on);
    const std::string status2 = json::parse(r2_on)["result"]["status"];
    CHECK(status2 != "VALID");
}

//! The new figures of the VALID line ("us"."front" and "us"."hdr") from a run
//! with each flag, printed so a loop row can read them. Excluded from the
//! default suites: it executes a block of 300 transactions on purpose.
TEST_CASE("front-overlap takes the senders off the engine thread's line",
          "[node][engine][.front-bench]") {
    struct Times {
        long long parse{0}, decode{0}, note{0}, senders{0}, front{0}, hdr{0}, payload{0};
        bool valid{false};
    };

    // The VALID line goes to stdout; run one block with each flag and read
    // the "us" object back from there.
    auto run = [](bool front, size_t txs) {
        Node node(front);
        const silkworm::Block b = node.make_block(txs);
        const json p = node.payload_of(b);
        // Warm nothing; one payload is the measurement. The engine API's
        // stdout is redirected around the call.
        fflush(stdout);
        const int saved = ::dup(1);
        REQUIRE(saved >= 0);
        const int cap = ::fileno(tmpfile());
        REQUIRE(cap >= 0);
        REQUIRE(::dup2(cap, 1) == 1);
        const std::string r = node.call(p);
        fflush(stdout);
        REQUIRE(::dup2(saved, 1) == 1);
        ::close(saved);
        ::lseek(cap, 0, SEEK_SET);
        std::string captext;
        {
            char buf[16384];
            ssize_t n;
            while ((n = ::read(cap, buf, sizeof buf)) > 0) captext.append(buf, static_cast<size_t>(n));
        }
        ::close(cap);
        REQUIRE(json::parse(r)["result"]["status"] == "VALID");
        Times t{};
        std::istringstream in{captext};
        std::string line;
        while (std::getline(in, line)) {
            const auto pos = line.find("\"newPayload\":\"VALID\"");
            if (pos == std::string::npos) continue;
            const auto us = line.find("\"us\":{");
            REQUIRE(us != std::string::npos);
            // The "us" object out of the line: to its matching brace, since
            // what follows it on the line is more of the same line.
            const auto open = line.find('{', us);
            REQUIRE(open != std::string::npos);
            int depth = 0;
            size_t end = open;
            for (size_t i = open; i < line.size(); ++i) {
                depth += line[i] == '{' ? 1 : 0;
                depth -= line[i] == '}' ? 1 : 0;
                if (depth == 0) {
                    end = i;
                    break;
                }
            }
            REQUIRE(depth == 0);
            const json u = json::parse(line.substr(open, end - open + 1));
            t.valid = true;
            t.parse = u["parse"].get<long long>();
            t.decode = u["decode"].get<long long>();
            t.note = u["note"].get<long long>();
            t.senders = u["senders"].get<long long>();
            t.front = u.contains("front") ? u["front"].get<long long>() : 0;
            t.hdr = u.contains("hdr") ? u["hdr"].get<long long>() : 0;
            t.payload = u["payload"].get<long long>();
        }
        REQUIRE(t.valid);
        return t;
    };

    const Times off = run(false, 300);
    const Times on = run(true, 300);
    std::printf(
        "front-overlap us.off  : parse=%lld decode=%lld note=%lld senders=%lld payload=%lld "
        "(front=0, hdr=%lld)\n",
        off.parse, off.decode, off.note, off.senders, off.payload, off.hdr);
    std::printf(
        "front-overlap us.on   : parse=%lld decode=%lld note=%lld senders=%lld payload=%lld "
        "front=%lld hdr=%lld\n",
        on.parse, on.decode, on.note, on.senders, on.payload, on.front, on.hdr);
    std::printf("front-overlap front-end: off=%lld on=%lld (parse+decode+note+senders)\n",
                off.parse + off.decode + off.note + off.senders,
                on.parse + on.decode + on.note + on.senders);

    // The pass ran and its senders were recovered there: the serial pass found
    // every sender cached (the same condition the old loop left behind).
    CHECK(on.front > 0);
    // No timing assertion beyond that: on a box that is running other builds
    // the pass's overhead can exceed the recovery it replaced (a run measured
    // 1017 us against the inline 893), and a wrong node answers INVALID long
    // before a slow one does. The figures above are for the loop to read.
}

//! --front-overlap computes each transaction's hash in the pass (keccak of the
//! raw envelope bytes) and seeds it into the transaction's cache, so the
//! pool's stamp is a lookup by hash (stamp_hashes) instead of the engine
//! thread's re-encode. The seeded hash must be the one hash() itself computes
//! -- for a typed and for a legacy transaction alike -- and the pool must
//! answer the pass's hashes exactly as it answers a block's own.

TEST_CASE("front-overlap seeds the transaction hash the pool stamps by", "[node][engine][front]") {
    Node on(true);
    Node off(false);

    // Two canonical transactions: a typed dynamic-fee one and a legacy one
    // (EIP-155, chain id 1), from the genesis's funded senders.
    const intx::uint256 base_fee = 1'000'000'000u;
    silkworm::Transaction typed = transfer(on.keys[0], 0, base_fee);
    silkworm::Transaction legacy{};
    legacy.type = silkworm::TransactionType::kLegacy;
    legacy.chain_id = intx::uint256{1};
    legacy.nonce = 0;
    legacy.max_fee_per_gas = base_fee * 2 + intx::uint256{1'000'000'000u};  // the gas price
    // A legacy tx that arrives over the wire carries the gas price in BOTH fee
    // fields (legacy_decode_items reads it into each), and the fee split reads
    // the priority one: min(priority, max_fee - base_fee). A hand-built object
    // with the priority left 0 would pay the base fee only at the seal, while
    // the engine's own decode of the same bytes pays the full price -- a state
    // root mismatch that is the test's, not the node's.
    legacy.max_priority_fee_per_gas = legacy.max_fee_per_gas;
    legacy.gas_limit = 30'000;
    legacy.to = evmc::address{};  // the zero address, unfunded: a plain balance move
    legacy.value = intx::uint256{1};
    on.keys[1].sign(legacy);

    std::vector<Bytes> raw;
    for (const silkworm::Transaction* t : {&typed, &legacy}) {
        Bytes e;
        silkworm::rlp::encode(e, *t, /*wrap_eip2718_into_string=*/false);
        raw.push_back(std::move(e));
    }

    // The pass hashes what arrived: each seeded hash is keccak of the raw
    // envelope -- which a re-encode gives again, both shapes -- and the cache
    // every later consumer reads says the same.
    auto pass = on.pipe->front_begin(&raw);
    REQUIRE(pass.active());
    pass.wait();
    REQUIRE_FALSE(pass.failed());
    REQUIRE(pass.hashes().size() == 2);
    std::vector<silkworm::Transaction> txs = pass.take_txs();
    REQUIRE(txs.size() == 2);
    CHECK(pass.hashes()[0] == txs[0].hash());
    CHECK(pass.hashes()[1] == txs[1].hash());
    for (size_t i = 0; i < 2; ++i) {
        // An independent decode, whose hash() re-encodes: the same keccak.
        silkworm::Transaction decoded;
        silkworm::ByteView v{pass.raw()[i].data(), pass.raw()[i].size()};
        REQUIRE(silkworm::rlp::decode_transaction(v, decoded, silkworm::rlp::Eip2718Wrapping::kNone,
                                                 silkworm::rlp::Leftover::kProhibit));
        INFO(i << (i == 0 ? " (typed)" : " (legacy)"));
        CHECK(pass.hashes()[i] == decoded.hash());
        CHECK(txs[i].sender() == (i == 0 ? on.keys[0].addr : on.keys[1].addr));
    }

    // The pool stamps by hash: the pass's hashes answer exactly what a
    // block's own transactions answer -- the same hits, in the same order.
    TxPool pool{*on.db, TxPool::Config{.chain_id = 1}};
    CHECK(pool.add({{pass.raw()[0]}, {pass.raw()[1]}}) == 2);
    silkworm::Block blk;
    blk.transactions = txs;
    std::vector<evmc::bytes32> hits_block, hits_hash, warmed;
    CHECK(pool.stamp_block(blk, on.pipe->head().number, &warmed, &hits_block) == 2);
    CHECK(pool.stamp_hashes(pass.hashes(), on.pipe->head().number, &warmed, &hits_hash) == 2);
    REQUIRE(hits_block.size() == 2);
    CHECK(hits_block == hits_hash);

    // End to end: the same payload through a node with the flag off and one
    // with it on (the pool attached) -- the statuses must agree, and a VALID
    // one takes the transactions out of the pool. A typed-only twin of the
    // same header runs on a node of its own first: it isolates a failure to
    // the legacy transaction rather than to the flag.
    on.api->set_txpool(&pool);
    {
        Node ctrl(false);
        silkworm::Block t{};
        t.header.parent_hash = ctrl.head.hash();
        t.header.number = ctrl.head.number + 1;
        t.header.ommers_hash = silkworm::kEmptyListHash;
        t.header.gas_limit = ctrl.head.gas_limit;
        t.header.timestamp = ctrl.head.timestamp + 12;
        t.header.base_fee_per_gas = silkworm::protocol::expected_base_fee_per_gas(ctrl.head);
        t.transactions.push_back(typed);
        t.transactions.push_back(transfer(ctrl.keys[1], 0, base_fee));
        t.header.transactions_root = silkworm::protocol::compute_transaction_root(t);
        ctrl.seal(t, ctrl.head);
        const std::string rt = ctrl.call(ctrl.payload_of(t));
        INFO("typed-only reply: " << rt);
        CHECK(json::parse(rt)["result"]["status"] == "VALID");
    }
    silkworm::Block b{};
    b.header.parent_hash = on.head.hash();
    b.header.number = on.head.number + 1;
    b.header.ommers_hash = silkworm::kEmptyListHash;
    b.header.gas_limit = on.head.gas_limit;
    b.header.timestamp = on.head.timestamp + 12;
    b.header.base_fee_per_gas = silkworm::protocol::expected_base_fee_per_gas(on.head);
    b.transactions.push_back(typed);
    b.transactions.push_back(legacy);
    b.header.transactions_root = silkworm::protocol::compute_transaction_root(b);
    on.seal(b, on.head);
    const json pb = on.payload_of(b);
    const std::string r_off = off.call(pb);
    const std::string r_on = on.call(pb);
    INFO("pool stamp reply off: " << r_off);
    INFO("pool stamp reply on : " << r_on);
    CHECK(json::parse(r_off)["result"]["status"] == json::parse(r_on)["result"]["status"]);
    CHECK(json::parse(r_on)["result"]["status"] == "VALID");
    CHECK(pool.stats().included == 2);
}

//! --payload-sax, the single-pass parse: engaged on the shapes a CL sends
//! (V3's [payload, [hashes], pbbr] and V4's with the request list) and counted,
//! given up on anything else. A pbbr the header does not carry is a payload
//! whose hash does not match -- INVALID both ways, taken the fast way.

TEST_CASE("the single-pass parse takes the shapes a CL sends, and counts them", "[node][engine][front]") {
    Node dom(false);
    Node sax(false, true);
    CHECK(dom.api->payloads_sax_fast() == 0);
    CHECK(sax.api->payloads_sax_fast() == 0);

    const silkworm::Block b = dom.make_block(2, &dom.head);  // the head stays: both nodes take the same sequence
    const json p = dom.payload_of(b);
    const std::string hex64 = "0x" + std::string(64, 'b');

    // V3: payload, versioned hashes, parent beacon root -- a beacon root the
    // header does not carry, so the blockHash cannot match.
    {
        json req{{"jsonrpc", "2.0"},
                 {"id", 7},
                 {"method", "engine_newPayloadV3"},
                 {"params", json::array({p, json::array({"0x" + std::string(64, 'a')}), hex64})}};
        const std::string r_dom = dom.api->handle(req.dump());
        const std::string r_sax = sax.api->handle(req.dump());
        INFO("V3 dom said: " << r_dom);
        INFO("V3 sax said: " << r_sax);
        CHECK(r_dom == r_sax);
        CHECK(json::parse(r_sax)["result"]["status"] == "INVALID");
        CHECK(sax.api->payloads_sax_fast() == 1);
    }
    // V4: the flat request list rides params[3]. The list's element rules are
    // part of the parameter check and answer before the fork gate: "0x00" is
    // one byte, the spec's first rule, -32602 on both paths (the fast parse
    // still takes it; what a V4 call answers past the list rules is the Osaka
    // node's case below).
    {
        json req{{"jsonrpc", "2.0"},
                 {"id", 7},
                 {"method", "engine_newPayloadV4"},
                 {"params", json::array({p, json::array(), hex64, json::array({"0x00"})})}};
        const std::string r_dom = dom.api->handle(req.dump());
        const std::string r_sax = sax.api->handle(req.dump());
        INFO("V4 dom said: " << r_dom);
        INFO("V4 sax said: " << r_sax);
        CHECK(r_dom == r_sax);
        CHECK(json::parse(r_sax)["error"]["code"] == -32602);
        CHECK(sax.api->payloads_sax_fast() == 2);
    }
    // Two withdrawals: each object's keys are its own -- a repeat ACROSS them
    // would give up, and a CL sends many.
    {
        const std::string zero_addr = "0x" + std::string(40, '0');
        json wd = p;
        wd["withdrawals"] = json::array(
            {json{{"index", "0x0"}, {"validatorIndex", "0x0"}, {"address", zero_addr}, {"amount", "0x1"}},
             json{{"index", "0x1"}, {"validatorIndex", "0x1"}, {"address", zero_addr}, {"amount", "0x2"}}});
        json req{{"jsonrpc", "2.0"},
                 {"id", 7},
                 {"method", "engine_newPayloadV3"},
                 {"params", json::array({wd, json::array(), hex64})}};
        const std::string r_dom = dom.api->handle(req.dump());
        const std::string r_sax = sax.api->handle(req.dump());
        INFO("withdrawals dom said: " << r_dom);
        INFO("withdrawals sax said: " << r_sax);
        CHECK(r_dom == r_sax);
        CHECK(json::parse(r_sax)["result"]["status"] == "INVALID");
        CHECK(sax.api->payloads_sax_fast() == 3);
    }
    // No method: the DOM's own check answers -32600; the fast parse gives it
    // up (its rebuilt request would say -32601). A batch gives up at the root.
    {
        json req{{"jsonrpc", "2.0"}, {"id", 7}, {"params", json::array({p, json::array(), hex64})}};
        const std::string r_dom = dom.api->handle(req.dump());
        const std::string r_sax = sax.api->handle(req.dump());
        CHECK(r_dom == r_sax);
        CHECK(json::parse(r_sax)["error"]["code"] == -32600);
        CHECK(sax.api->payloads_sax_fast() == 3);
        const std::string batch = sax.api->handle(json::array({req}).dump());
        CHECK(batch == dom.api->handle(json::array({req}).dump()));
        CHECK(sax.api->payloads_sax_fast() == 3);
    }
    // And the fast way still answers a payload that is valid to execute --
    // the full V3 shape this chain's calls carry.
    {
        json req{{"jsonrpc", "2.0"},
                 {"id", 7},
                 {"method", "engine_newPayloadV3"},
                 {"params", json::array({p, json::array(), kPbbrHex})}};
        const std::string r_dom = dom.api->handle(req.dump());
        const std::string r_sax = sax.api->handle(req.dump());
        CHECK(r_dom == r_sax);
        CHECK(json::parse(r_sax)["result"]["status"] == "VALID");
        CHECK(sax.api->payloads_sax_fast() == 4);
    }
}

//! The same request bytes through the DOM parse and the single-pass one, byte
//! for byte: every shape the pass engages on (and every shape it gives up on,
//! which must fall back to the DOM and answer what the DOM answers). Both
//! nodes here are fresh and identical, so a difference anywhere is the
//! parser's, not the state's.

TEST_CASE("front-overlap: the single-pass parse answers what the DOM parse answers",
          "[node][engine][front]") {
    Node dom(false);
    Node sax(false, true);
    // --payload-scan, without and with the streamed front pass.
    Node scan(false);
    Node scan_front(true);
    scan.api->set_payload_scan(true);
    scan_front.api->set_payload_scan(true);
    // --payload-scan random: each request draws the scan or the parse; the answers are the same either way.
    Node scan_rand(true);
    scan_rand.api->set_payload_scan(true);
    scan_rand.api->set_payload_scan_random(true);

    const silkworm::Block b = dom.make_block(2, &dom.head);  // the head stays: both nodes take the same sequence
    const json p = dom.payload_of(b);
    const std::string hex64 = "0x" + std::string(64, 'b');  // a pbbr-shaped string
    const std::string vh_hex = "0x" + std::string(64, 'a');  // a versioned-hash-shaped one
    const std::string zeros = "0x" + std::string(64, '0');

    // A request builder in the file's style: jsonrpc, id, method, params.
    auto req = [](json id, const char* method, json params) {
        return json{{"jsonrpc", "2.0"}, {"id", std::move(id)}, {"method", method}, {"params", std::move(params)}}.dump();
    };
    // The wrong blockHash: an INVALID no payload can execute, so the case
    // leaves both nodes' state where it was.
    json wrong = p;
    wrong["blockHash"] = zeros;

    std::vector<std::pair<const char*, std::string>> cases;
    // The param-array shapes, V1..V4. A shape the version does not define is
    // -32602 before anything else; a payload outside the version's fork window
    // is -38005 (this chain is Cancun: V4 answers it there, and V3 -- the wrong
    // pbbr -- still reaches the payload and its hash). The full shapes ride the
    // wrong-hash payload, so the answers are the parse's to change, not the
    // state's.
    const json wrong3 = json::array({wrong, json::array(), kPbbrHex});
    cases.emplace_back("V1 shape: payload alone", req(1, "engine_newPayloadV3", json::array({p})));
    cases.emplace_back("V2 shape: payload, hashes",
                       req(1, "engine_newPayloadV3", json::array({p, json::array()})));
    cases.emplace_back("V3 shape: payload, hashes, pbbr",
                       req(1, "engine_newPayloadV3", json::array({wrong, json::array({vh_hex}), hex64})));
    cases.emplace_back("V4 shape: payload, hashes, pbbr, requests",
                       req(1, "engine_newPayloadV4",
                           json::array({wrong, json::array({vh_hex}), hex64, json::array({"0x00"})})));
    cases.emplace_back("V4 shape, request not hex",
                       req(1, "engine_newPayloadV4",
                           json::array({p, json::array(), hex64, json::array({"0xzz"})})));
    cases.emplace_back("V4 shape, empty requests",
                       req(1, "engine_newPayloadV4", json::array({wrong, json::array(), hex64, json::array()})));
    cases.emplace_back("V3 shape, hashes not a list",
                       req(1, "engine_newPayloadV3", json::array({wrong, nullptr, kPbbrHex})));
    cases.emplace_back("V3 shape, hashes garbage",
                       req(1, "engine_newPayloadV3", json::array({wrong, json::array({"0xzz", "no"}), kPbbrHex})));
    cases.emplace_back("V3 shape, hashes 33 bytes",
                       req(1, "engine_newPayloadV3", json::array({wrong, json::array({"0x" + std::string(66, 'a')}), kPbbrHex})));
    // Versions this chain's payload does not ride: -38005 by the fork, before
    // the payload is read.
    cases.emplace_back("V1 method", req(1, "engine_newPayloadV1", json::array({p})));
    cases.emplace_back("V2 method", req(1, "engine_newPayloadV2", json::array({p})));
    cases.emplace_back("V5 method", req(1, "engine_newPayloadV5", json::array({p})));
    // Amsterdam's payload fields (engine/amsterdam.md) are V5's structure and
    // V5's alone: an earlier version carrying them is answered as if they were
    // not there -- exactly what 39e19f79 answered -- and a V5 call on this
    // chain is out of its window (-38005) before its structure is judged. The
    // V5-null rows ride the Amsterdam nodes below, whose fork admits V5 at
    // all. This chain is Cancun, so a V5 payload's fields never reach the
    // structure checks here; the rows pin the window's precedence.
    {
        json q = wrong;
        q["slotNumber"] = "0x7";
        q["blockAccessList"] = "0xc0";
        cases.emplace_back("V5 fields on a V4 shape",
                           req(1, "engine_newPayloadV4",
                               json::array({q, json::array(), kPbbrHex, json::array()})));
        cases.emplace_back("V5 fields on a V5 shape",
                           req(1, "engine_newPayloadV5",
                               json::array({q, json::array(), kPbbrHex, json::array()})));
    }
    // The id, every shape the DOM keeps, wrong-hash payload so nothing lands.
    cases.emplace_back("id null", req(nullptr, "engine_newPayloadV3", wrong3));
    cases.emplace_back("id bool", req(true, "engine_newPayloadV3", wrong3));
    cases.emplace_back("id string", req("abc", "engine_newPayloadV3", wrong3));
    cases.emplace_back("id int", req(7, "engine_newPayloadV3", wrong3));
    cases.emplace_back("id float", req(1.5, "engine_newPayloadV3", wrong3));
    {
        json r{{"jsonrpc", "2.0"}, {"method", "engine_newPayloadV3"}, {"params", wrong3}};
        cases.emplace_back("id absent", r.dump());
        r["id"] = json::object({{"x", 1}});
        cases.emplace_back("id object", r.dump());
        r["id"] = json::array({1});
        cases.emplace_back("id array", r.dump());
    }
    // Malformed and truncated JSON.
    cases.emplace_back("truncated after params[",
                       R"({"jsonrpc":"2.0","id":1,"method":"engine_newPayloadV3","params":[)");
    cases.emplace_back("truncated mid-string",
                       R"({"jsonrpc":"2.0","id":1,"method":"engine_newPayloadV3","params":[{"parentHash":"0x00)");
    cases.emplace_back("trailing garbage",
                       R"({"jsonrpc":"2.0","id":1,"method":"engine_newPayloadV3","params":[]} trailing)");
    cases.emplace_back("bare string", R"("engine_newPayloadV3")");
    cases.emplace_back("bare number", "7");
    cases.emplace_back("bare null", "null");
    cases.emplace_back("empty batch", "[]");
    // No method, no params, params that is not an array.
    {
        json r{{"jsonrpc", "2.0"}, {"id", 1}, {"params", wrong3}};
        cases.emplace_back("no method", r.dump());
        cases.emplace_back("no params",
                           req(1, "engine_newPayloadV3", json::array()));
        r["method"] = "engine_newPayloadV3";
        r["params"] = "x";
        cases.emplace_back("params string", r.dump());
        r["params"] = 5;
        cases.emplace_back("params number", r.dump());
        r["params"] = json::object();
        cases.emplace_back("params object", r.dump());
        r["params"] = wrong;  // params[0] not an object: every field absent
        cases.emplace_back("params scalar payload", r.dump());
    }
    // Repeated keys: the DOM keeps the last; the pass gives up and the DOM
    // answers. Built as raw text: a json object cannot hold a key twice.
    {
        const std::string payload_text = wrong.dump();
        cases.emplace_back("method repeated",
                           std::string{R"({"jsonrpc":"2.0","id":1,"method":"engine_getBlobsV1",)"
                                       R"("method":"engine_newPayloadV3","params":[)" + payload_text + R"(]})"});
        cases.emplace_back("params array then string",
                           std::string{R"({"jsonrpc":"2.0","id":1,"method":"engine_newPayloadV3",)"
                                       R"("params":[)" + payload_text + R"(],"params":"x"})"});
        cases.emplace_back("params string then array",
                           std::string{R"({"jsonrpc":"2.0","id":1,"method":"engine_newPayloadV3",)"
                                       R"("params":"x","params":[)" + payload_text + R"(]})"});
        cases.emplace_back("transactions repeated",
                           std::string{R"({"jsonrpc":"2.0","id":1,"method":"engine_newPayloadV3","params":[)"
                                       R"({"parentHash":")" + zeros + R"(","transactions":["0xdeadbeef"],)"
                                       R"("transactions":[],"blockHash":")" + zeros + R"("}]})"});
        cases.emplace_back("withdrawals repeated",
                           std::string{R"({"jsonrpc":"2.0","id":1,"method":"engine_newPayloadV3","params":[)"
                                       R"({"parentHash":")" + zeros + R"(","withdrawals":[],"withdrawals":[],)"
                                       R"("blockHash":")" + zeros + R"("}]})"});
        cases.emplace_back("blockHash repeated",
                           std::string{R"({"jsonrpc":"2.0","id":1,"method":"engine_newPayloadV3","params":[)"
                                       R"({"parentHash":")" + zeros + R"(","blockHash":")" + zeros + R"(",)"
                                       R"("blockHash":")" + zeros + R"("}]})"});
        cases.emplace_back("withdrawal field repeated",
                           std::string{R"({"jsonrpc":"2.0","id":1,"method":"engine_newPayloadV3","params":[)"
                                       R"({"parentHash":")" + zeros + R"(","withdrawals":[{"index":"0x1",)"
                                       R"("index":"0x2","validatorIndex":"0x0","address":")" + zeros +
                                       R"(","amount":"0x1"}],"blockHash":")" + zeros + R"("}]})"});
        // An escape in a payload string: both parsers hand the decoded value on.
        cases.emplace_back("escaped payload string",
                           std::string{R"({"jsonrpc":"2.0","id":1,"method":"engine_newPayloadV3","params":[)"
                                       R"({"parentHash":")" + zeros + R"(","extraData":"0x4A",)"
                                       R"("blockHash":")" + zeros + R"("}]})"});
    }
    // Extra fields, at the top and in the payload.
    {
        json r{{"jsonrpc", "2.0"}, {"id", 1}, {"foo", 123}, {"method", "engine_newPayloadV3"},
               {"params", wrong3}};
        cases.emplace_back("extra top field", r.dump());
        json q = wrong;
        q["extra"] = "0x12";
        q["nested"] = json::object({{"a", json::array({1, 2})}});
        cases.emplace_back("extra payload fields", req(1, "engine_newPayloadV3", json::array({q})));
    }
    // Payload fields that are not strings, or hex that does not parse.
    {
        json q = wrong;
        q["gasUsed"] = 5;
        cases.emplace_back("payload field number", req(1, "engine_newPayloadV3", json::array({q})));
        q = wrong;
        q["parentHash"] = json::array({1});
        cases.emplace_back("payload field array", req(1, "engine_newPayloadV3", json::array({q})));
        q = wrong;
        q["extraData"] = true;
        cases.emplace_back("payload field bool", req(1, "engine_newPayloadV3", json::array({q})));
        q = wrong;
        q["blockHash"] = nullptr;
        cases.emplace_back("blockHash null", req(1, "engine_newPayloadV3", json::array({q})));
        q = wrong;
        q["gasLimit"] = "0x";
        cases.emplace_back("hex empty", req(1, "engine_newPayloadV3", json::array({q})));
        q = wrong;
        q["stateRoot"] = "0x12";
        cases.emplace_back("hex short", req(1, "engine_newPayloadV3", json::array({q})));
        q = wrong;
        q["timestamp"] = "0xzz";
        cases.emplace_back("hex not hex", req(1, "engine_newPayloadV3", json::array({q})));
    }
    // Transactions: the empty list, one not hex, one not a string, escapes in
    // a string field.
    {
        json q = wrong;
        q["transactions"] = json::array();
        cases.emplace_back("transactions empty", req(1, "engine_newPayloadV3", json::array({q})));
        q = wrong;
        q["transactions"] = json::array({"0xdeadbeef"});
        cases.emplace_back("transaction not rlp", req(1, "engine_newPayloadV3", json::array({q})));
        q = wrong;
        q["transactions"] = json::array({5});
        cases.emplace_back("transaction not a string", req(1, "engine_newPayloadV3", json::array({q})));
    }
    // Withdrawals and blob fields: a shape this chain's seal has none of, so
    // each changes the header hash -- INVALID both ways, or malformed.
    {
        json q = wrong;
        q["withdrawals"] = json::array({json{{"index", "0x0"}, {"validatorIndex", "0x0"}, {"address", zeros},
                                             {"amount", "0x1"}}});
        cases.emplace_back("withdrawals present", req(1, "engine_newPayloadV3", json::array({q})));
        q = wrong;
        q["withdrawals"] = json::array({json{{"index", "0x0"}}});
        cases.emplace_back("withdrawal missing fields", req(1, "engine_newPayloadV3", json::array({q})));
        q = wrong;
        q["withdrawals"] = json::array({json{{"index", "0x0"}, {"validatorIndex", "0x0"}, {"address", zeros},
                                             {"amount", "0x1"}, {"note", "x"}}});
        cases.emplace_back("withdrawal extra field", req(1, "engine_newPayloadV3", json::array({q})));
        q = wrong;
        q["withdrawals"] = json::array({json{{"index", "0x0"}, {"validatorIndex", "0x0"}, {"address", "0xzz"},
                                             {"amount", "0x1"}}});
        cases.emplace_back("withdrawal address not hex", req(1, "engine_newPayloadV3", json::array({q})));
        q = wrong;
        q["withdrawals"] = json::object();
        cases.emplace_back("withdrawals object", req(1, "engine_newPayloadV3", json::array({q})));
        q = wrong;
        q["withdrawals"] = json::array({json::object()});
        cases.emplace_back("withdrawal empty", req(1, "engine_newPayloadV3", json::array({q})));
        q = wrong;
        q["blobGasUsed"] = "0x0";
        q["excessBlobGas"] = "0x0";
        cases.emplace_back("blob fields", req(1, "engine_newPayloadV3", json::array({q})));
        q = wrong;
        q["blobGasUsed"] = "0xzz";
        cases.emplace_back("blob field not hex", req(1, "engine_newPayloadV3", json::array({q})));
    }
    // params[1] shapes the branch now reads on V3: anything that is not a list
    // of 32-byte values is -32602, the same on both paths (the fast parse
    // carries what it can and gives the rest to the DOM).
    cases.emplace_back("hashes scalar null",
                       req(1, "engine_newPayloadV3", json::array({wrong, nullptr, hex64})));
    cases.emplace_back("hashes object",
                       req(1, "engine_newPayloadV3", json::array({wrong, json::object(), hex64})));
    cases.emplace_back("hashes nested arrays",
                       req(1, "engine_newPayloadV3", json::array({wrong, json::array({json::array({vh_hex})})})));
    cases.emplace_back("hashes garbage entries",
                       req(1, "engine_newPayloadV3", json::array({wrong, json::array({"0xzz", "no"}), hex64})));
    cases.emplace_back("pbbr not a string (bool)",
                       req(1, "engine_newPayloadV3", json::array({wrong, json::array(), true})));
    cases.emplace_back("pbbr null",
                       req(1, "engine_newPayloadV3", json::array({wrong, json::array(), nullptr})));
    cases.emplace_back("pbbr short hex",
                       req(1, "engine_newPayloadV3", json::array({wrong, json::array(), "0x1234"})));
    cases.emplace_back("pbbr object",
                       req(1, "engine_newPayloadV3", json::array({wrong, json::array(), json::object()})));
    cases.emplace_back("fifth element scalar",
                       req(1, "engine_newPayloadV3", json::array({wrong, json::array(), hex64, json::array(), 5})));
    cases.emplace_back("fifth element string",
                       req(1, "engine_newPayloadV3", json::array({wrong, json::array(), hex64, json::array(), "x"})));

    // The batches: one and two requests, parsed as they always were.
    {
        json r = json::parse(cases.front().second);
        cases.emplace_back("batch of one", json::array({r}).dump());
        cases.emplace_back("batch of two", json::array({r, r}).dump());
    }

    for (const auto& [label, body] : cases) {
        INFO(label << ":\n" << body);
        const std::string r_dom = dom.api->handle(body);
        const std::string r_sax = sax.api->handle(body);
        INFO(label << " dom said: " << r_dom << "\nsax said: " << r_sax);
        CHECK(r_dom == r_sax);
        CHECK(r_dom == scan.api->handle(body));
        CHECK(r_dom == scan_front.api->handle(body));
        CHECK(r_dom == scan_rand.api->handle(body));
    }

    // The fast parse was taken -- the shapes a CL sends engage -- and never on
    // the DOM node.
    CHECK(dom.api->payloads_sax_fast() == 0);
    CHECK(sax.api->payloads_sax_fast() > 0);
    CHECK(scan.api->payloads_scan_fast() > 0);
    CHECK(scan_front.api->payloads_scan_fast() > 0);
    CHECK(scan_rand.api->payloads_scan_fast() > 0);
    CHECK(scan_rand.api->payloads_scan_fast() < scan_front.api->payloads_scan_fast());
}

TEST_CASE("--payload-scan random: both arms answer the same bytes, and the VALID line names the arm",
          "[node][engine][front][scan]") {
    Node plain(true), scan_on(true), scan_rand(true);
    scan_on.api->set_payload_scan(true);
    scan_rand.api->set_payload_scan(true);
    scan_rand.api->set_payload_scan_random(true);
    constexpr size_t kBlocks = 24;
    size_t drawn_scan = 0, drawn_parse = 0;
    for (size_t k = 0; k < kBlocks; ++k) {
        const silkworm::Block b = plain.make_block(2);
        const json p = plain.payload_of(b);
        const std::string r_plain = plain.call(p);
        std::string line_on, line_rand;
        std::string r_on, r_rand;
        auto valid_line = [](const std::string& text) {
            std::istringstream in{text};
            std::string l, found;
            while (std::getline(in, l)) {
                if (l.find("\"newPayload\":\"VALID\"") != std::string::npos) found = l;
            }
            return found;
        };
        {
            std::ostringstream buf;
            auto* old = std::cout.rdbuf(buf.rdbuf());
            r_on = scan_on.call(p);
            std::cout.rdbuf(old);
            line_on = valid_line(buf.str());
        }
        {
            std::ostringstream buf;
            auto* old = std::cout.rdbuf(buf.rdbuf());
            r_rand = scan_rand.call(p);
            std::cout.rdbuf(old);
            line_rand = valid_line(buf.str());
        }
        INFO("block " << k);
        REQUIRE(json::parse(r_plain)["result"]["status"] == "VALID");
        CHECK(r_on == r_plain);
        CHECK(r_rand == r_plain);
        REQUIRE_FALSE(line_on.empty());
        REQUIRE_FALSE(line_rand.empty());
        // The top-level "scan" flag is followed by "io_stall"; the fa object carries a "scan" of its own.
        CHECK(line_on.find("\"scan\":1,\"io_stall\"") != std::string::npos);
        const bool arm = payload_scan_arm(k);  // the k-th newPayload request of the node
        CHECK(line_rand.find(arm ? "\"scan\":1,\"io_stall\"" : "\"scan\":0,\"io_stall\"") != std::string::npos);
        CHECK(line_rand.find(arm ? "\"scan\":0,\"io_stall\"" : "\"scan\":1,\"io_stall\"") == std::string::npos);
        (arm ? drawn_scan : drawn_parse)++;
        CHECK(plain.head_state() == scan_rand.head_state());
    }
    CHECK(drawn_scan > 0);
    CHECK(drawn_parse > 0);
    CHECK(scan_rand.api->payloads_scan_fast() == drawn_scan);
    CHECK(scan_on.api->payloads_scan_fast() == kBlocks);
}

//! EIP-7934 on the payload path, and the request list's commitment, on the
//! Osaka node: the answers V4 can give in its own fork window. Both are judged
//! before execution, which is what this hand-built chain can offer -- its
//! Prague system contracts do not exist, so nothing here may reach the EVM.
//!
//! The blocks are hand-built (the parent is named, never landed): a header the
//! fork's field checks accept, one transaction whose calldata sets the size,
//! and the blockHash over all of it. The size itself is the arithmetic the
//! engine uses -- payload_to_block's, cross-checked here against a real
//! re-encode of the same block.

TEST_CASE("EIP-7934 measures the payload's raw transactions, with and without the front pass",
          "[node][engine][front][osaka]") {
    // The measurement first: what block_rlp_length says about a real block is
    // what encoding it gives, on both --front-overlap modes.
    {
        Node off(false);
        Node on(true);
        const silkworm::Block b = off.make_block(3);
        const json p = off.payload_of(b);
        for (Node* n : {&off, &on}) {
            FrontPass front;
            evmc::bytes32 claimed{};
            bool hash_ok = false;
            size_t measured = 0;
            auto blk = payload_to_block(p, kPbbr, std::nullopt, claimed, n->pipe.get(), &front,
                                        &hash_ok, &measured, /*version=*/4);
            REQUIRE(blk.has_value());
            CHECK(hash_ok);
            // With the pass on the block carries no transactions (the pass
            // owns them): put them back before encoding, so both modes encode
            // the same block.
            if (front.active()) {
                front.wait();
                blk->transactions = front.take_txs();
            }
            Bytes encoded;
            silkworm::rlp::encode(encoded, *blk);
            CHECK(measured == encoded.size());
        }
    }

    // The hand-built block: header fields the Osaka field checks accept, the
    // beacon root the calls pass, the empty requests commitment, and one
    // transaction whose calldata sets the block's RLP length. The parent is
    // named but never landed, so an answerable block stays pre-execution.
    struct Hand {
        json payload;
    };
    const auto empty_requests_commitment = [&] {
        const auto h = silkworm::precompile::sha256_run(Bytes{});
        evmc::bytes32 out{};
        std::memcpy(out.bytes, h->data(), 32);
        return out;
    }();

    // A funded sender's dynamic-fee transaction with `calldata_bytes` of
    // nonzero calldata, raw-encoded the way the payload carries it.
    const auto big_tx_raw = [](Node& n, uint64_t nonce, size_t calldata_bytes) {
        silkworm::Transaction t{};
        t.type = silkworm::TransactionType::kDynamicFee;
        t.chain_id = intx::uint256{1};
        t.nonce = nonce;
        t.max_priority_fee_per_gas = intx::uint256{1'000'000'000u};
        t.max_fee_per_gas = intx::uint256{2'000'000'000u};
        t.gas_limit = 30'000'000;
        t.to = evmc::address{};
        t.set_data(Bytes(calldata_bytes, 0xAB));
        n.keys[0].sign(t);
        Bytes e;
        silkworm::rlp::encode(e, t, /*wrap_eip2718_into_string=*/false);
        return e;
    };

    const auto hand_block = [&](Node& n, size_t calldata_bytes, evmc::bytes32 requests_commitment) {
        silkworm::BlockHeader h{};
        h.number = 1;
        h.gas_limit = 30'000'000;
        h.gas_used = 0;
        h.timestamp = 12;
        h.base_fee_per_gas = intx::uint256{1'000'000'000u};
        h.ommers_hash = silkworm::kEmptyListHash;
        h.withdrawals_root = silkworm::kEmptyRoot;
        h.blob_gas_used = 0;
        h.excess_blob_gas = 0;
        h.parent_beacon_block_root = kPbbr;
        h.requests_hash = requests_commitment;
        const Bytes raw = big_tx_raw(n, 0, calldata_bytes);
        std::vector<Bytes> raws{raw};
        h.transactions_root = silkworm::trie::root_hash(
            raws, [](Bytes& to, const Bytes& from) { to.assign(from.begin(), from.end()); });

        auto hexd = [](silkworm::ByteView v) { return "0x" + silkworm::to_hex(v); };
        auto hexh = [&](const evmc::bytes32& x) { return hexd(silkworm::ByteView{x.bytes, 32}); };
        auto hexq = [](uint64_t v) {
            char buf[24];
            std::snprintf(buf, sizeof buf, "0x%llx", static_cast<unsigned long long>(v));
            return std::string{buf};
        };
        json p;
        p["parentHash"] = hexd(silkworm::ByteView{h.parent_hash.bytes, 32});
        p["feeRecipient"] = hexd(silkworm::ByteView{h.beneficiary.bytes, 20});
        p["stateRoot"] = hexd(silkworm::ByteView{h.state_root.bytes, 32});
        p["receiptsRoot"] = hexd(silkworm::ByteView{h.receipts_root.bytes, 32});
        p["logsBloom"] = hexd(silkworm::ByteView{h.logs_bloom.data(), h.logs_bloom.size()});
        p["prevRandao"] = hexd(silkworm::ByteView{h.prev_randao.bytes, 32});
        p["blockNumber"] = hexq(h.number);
        p["gasLimit"] = hexq(h.gas_limit);
        p["gasUsed"] = hexq(h.gas_used);
        p["timestamp"] = hexq(h.timestamp);
        p["extraData"] = hexd(silkworm::ByteView{h.extra_data.data(), h.extra_data.size()});
        p["baseFeePerGas"] = "0x3b9aca00";
        p["blockHash"] = hexh(h.hash());
        p["transactions"] = json::array({hexd(silkworm::ByteView{raw.data(), raw.size()})});
        p["withdrawals"] = json::array();
        p["blobGasUsed"] = "0x0";
        p["excessBlobGas"] = "0x0";
        return Hand{std::move(p)};
    };

    // The size of the block `hand_block` would build, by the engine's own
    // arithmetic, without round-tripping the payload again: one header plus
    // the signed envelope big_tx_raw produces (same key, nonce 0, the zero
    // recipient -- a bare Transaction models neither the signature nor the
    // 20-byte to, and the 84 bytes they add are what the boundary must be
    // exact about) plus two empty lists. The header's length does not move
    // with the calldata (every field is fixed-size), so the delta is exact
    // while the calldata's RLP length prefix stays 3 bytes.
    const auto block_rlp_size = [&](Node& n, size_t calldata_bytes,
                                    const evmc::bytes32& requests_commitment) {
        silkworm::BlockHeader h{};
        h.number = 1;
        h.gas_limit = 30'000'000;
        h.timestamp = 12;
        h.base_fee_per_gas = intx::uint256{1'000'000'000u};
        h.ommers_hash = silkworm::kEmptyListHash;
        h.withdrawals_root = silkworm::kEmptyRoot;
        h.blob_gas_used = 0;
        h.excess_blob_gas = 0;
        h.parent_beacon_block_root = kPbbr;
        h.requests_hash = requests_commitment;
        const Bytes raw = big_tx_raw(n, 0, calldata_bytes);
        size_t items = raw[0] >= silkworm::rlp::kEmptyListCode
                           ? raw.size()
                           : silkworm::rlp::length_of_length(raw.size()) + raw.size();
        size_t payload = silkworm::rlp::length(h) + silkworm::rlp::length_of_length(items) + items;
        payload += 1;  // ommers: the empty list
        payload += silkworm::rlp::length_of_length(0) + 0;  // withdrawals: the empty list
        return silkworm::rlp::length_of_length(payload) + payload;
    };

    Node off(false, false, kChainOsaka);
    Node on(true, false, kChainOsaka);
    Node dom(false, true, kChainOsaka);
    Node sax(true, true, kChainOsaka);

    // The request list rides params[3] and is hashed: a list whose commitment
    // is not the header's is a blockHash that cannot match -- INVALID on every
    // flag combination, the answer the weakened cases used to make. The
    // one-byte element is -32602 before any of that (the spec's first list
    // rule), which is why the restored one is two bytes.
    {
        // The block's own commitment is the empty list's; the call's is not,
        // so the header the blockHash names is not the header the call builds.
        const json p = hand_block(off, 64, empty_requests_commitment).payload;

        const std::string r_off = off.call_v4(p, json::array({"0x0002"}));
        const std::string r_on = on.call_v4(p, json::array({"0x0002"}));
        INFO("request off: " << r_off);
        INFO("request on : " << r_on);
        CHECK(r_off == r_on);
        CHECK(json::parse(r_on)["result"]["status"] == "INVALID");
        CHECK(json::parse(r_on)["result"]["validationError"] == "blockHash does not match payload");
        const std::string r_dom = dom.api->handle([&] {
            json req{{"jsonrpc", "2.0"}, {"id", 1}, {"method", "engine_newPayloadV4"},
                     {"params", json::array({p, json::array(), kPbbrHex, json::array({"0x0002"})})}};
            return req.dump();
        }());
        const std::string r_sax = sax.api->handle([&] {
            json req{{"jsonrpc", "2.0"}, {"id", 1}, {"method", "engine_newPayloadV4"},
                     {"params", json::array({p, json::array(), kPbbrHex, json::array({"0x0002"})})}};
            return req.dump();
        }());
        INFO("request dom: " << r_dom);
        INFO("request sax: " << r_sax);
        CHECK(r_dom == r_sax);
        CHECK(json::parse(r_sax)["result"]["validationError"] == "blockHash does not match payload");
        CHECK(sax.api->payloads_sax_fast() > 0);

        // The one-byte element: the list rule fires first, on both paths.
        json one = json::array({p, json::array(), kPbbrHex, json::array({"0x00"})});
        CHECK(json::parse(dom.api->handle([&] {
                  json req{{"jsonrpc", "2.0"}, {"id", 1}, {"method", "engine_newPayloadV4"}, {"params", one}};
                  return req.dump();
              }()))["error"]["code"] == -32602);
        CHECK(json::parse(sax.api->handle([&] {
                  json req{{"jsonrpc", "2.0"}, {"id", 1}, {"method", "engine_newPayloadV4"}, {"params", one}};
                  return req.dump();
              }()))["error"]["code"] == -32602);
    }

    // The boundary: the block whose RLP is exactly the limit is not the size
    // rule's answer (it goes on to the parent check, and its parent is unknown:
    // SYNCING); one byte over is INVALID, the same way on every flag.
    {
        size_t d = 1'000'000;
        const size_t limit = silkworm::protocol::kMaxRlpBlockSize;
        size_t at = block_rlp_size(off, d, empty_requests_commitment);
        // Iterate to exactly the limit; the prefix regime does not move at
        // this range, so one correction lands it.
        for (int i = 0; i < 8 && at != limit; ++i) {
            d += limit - at;  // the block grows by the calldata's delta
            at = block_rlp_size(off, d, empty_requests_commitment);
        }
        REQUIRE(at == limit);
        REQUIRE(d >= 65'536);  // the calldata length prefix is the 3-byte one

        const Hand exact = hand_block(off, d, empty_requests_commitment);
        const Hand over = hand_block(off, d + 1, empty_requests_commitment);

        for (Node* n : {&off, &on, &dom, &sax}) {
            const std::string r_exact = n->call_v4(exact.payload);
            INFO((n == &off ? "off" : n == &on ? "on" : n == &dom ? "dom" : "sax")
                 << " exact: " << r_exact);
            // Not the size rule's answer: the block at the boundary goes on.
            CHECK(json::parse(r_exact)["result"]["status"] == "SYNCING");

            const std::string r_over = n->call_v4(over.payload);
            INFO((n == &off ? "off" : n == &on ? "on" : n == &dom ? "dom" : "sax")
                 << " over: " << r_over);
            CHECK(json::parse(r_over)["result"]["status"] == "INVALID");
            CHECK(json::parse(r_over)["result"]["validationError"] == "oversize-block");
        }
        // The four answers are the same bytes, flag for flag.
        CHECK(off.call_v4(over.payload) == on.call_v4(over.payload));
        CHECK(dom.api->handle([&] {
                  json req{{"jsonrpc", "2.0"}, {"id", 1}, {"method", "engine_newPayloadV4"},
                           {"params", json::array({over.payload, json::array(), kPbbrHex, json::array()})}};
                  return req.dump();
              }()) ==
              sax.api->handle([&] {
                  json req{{"jsonrpc", "2.0"}, {"id", 1}, {"method", "engine_newPayloadV4"},
                           {"params", json::array({over.payload, json::array(), kPbbrHex, json::array()})}};
                  return req.dump();
              }()));
    }
}


// ============================================================================
// Amsterdam (engine/amsterdam.md): the engine path with a V5 payload whose
// blockHash commits to every field it carries -- the BAL bytes and the slot
// number included -- so the executed block's own rebuilt BAL is what judges
// the commitment, and "the blockHash covers both fields" is header.hash(): a
// payload differing only in its BAL bytes rebuilds a different header. The
// chain executes: its four block-end system contracts are seeded with a STOP
// body, whose empty-input call succeeds and produces nothing, which is what a
// request-less block commits to. That is also what execution rebuilds for a
// block with no transactions and no withdrawals: the system calls' BAL
// (kSystemBal above), so the header here carries ITS keccak -- kSystemBalHash
// -- and the payload carries kSystemBal's bytes as its blockAccessList.
// ============================================================================

TEST_CASE("a V5 payload is judged by the BAL execution rebuilds", "[node][engine][front]") {
    const auto empty_requests = [&] {
        return std::bit_cast<evmc::bytes32>(
            silkworm::Hash{silkworm::precompile::sha256_run(silkworm::Bytes{}).value()});
    };
    auto hexq = [](uint64_t v) {
        char buf[24];
        std::snprintf(buf, sizeof buf, "0x%llx", static_cast<unsigned long long>(v));
        return std::string{buf};
    };
    auto v5req = [](const json& q) {
        json req{{"jsonrpc", "2.0"}, {"id", 1}, {"method", "engine_newPayloadV5"},
                 {"params", json::array({q, json::array(), kPbbrHex, json::array()})}};
        return req.dump();
    };
    // A request-less Amsterdam block extending the head, the header stamped
    // with what execution will confirm: the empty BAL's keccak, a slot number,
    // the empty-requests commitment. `bal_override`, when not the empty-BAL
    // hash, replaces the commitment, so the executed rebuild can never match.
    auto amst_payload_at_head = [&](Node& n, uint64_t slot, const evmc::bytes32& bal_override,
                                    const silkworm::BlockHeader* parent) {
        const silkworm::Block b0 = n.make_block(0, parent);
        silkworm::Block b = b0;
        n.stamp_amsterdam_fields(b.header, slot);
        if (!(bal_override == kSystemBalHash)) {
            b.header.block_access_list_hash = bal_override;
        }
        json p = n.payload_of(b);
        p["slotNumber"] = hexq(slot);
        p["blockAccessList"] =
            "0x" + silkworm::to_hex(silkworm::ByteView{kSystemBal.data(), kSystemBal.size()});
        return p;
    };

    // One node per flag mode: the VALID answer must not depend on
    // --front-overlap, and the single-pass parse must answer the DOM parse's
    // bytes for the same request.
    Node off(false, false, kChainAmsterdam, kSystemContractStubs);
    Node on(true, false, kChainAmsterdam, kSystemContractStubs);
    Node dom(false, false, kChainAmsterdam, kSystemContractStubs);
    Node sax(false, true, kChainAmsterdam, kSystemContractStubs);

    // The VALID V5, and the commitment its blockHash makes.
    silkworm::Block sealed_valid{};
    {
        const json p = amst_payload_at_head(off, 1, kSystemBalHash, &off.head);
        const std::string r = off.call_v5(p);
        INFO("valid v5 said: " << r);
        REQUIRE(json::parse(r)["result"]["status"] == "VALID");
        CHECK(json::parse(r)["result"]["latestValidHash"] == p["blockHash"]);


        // The head the VALID payload left: the same construction, sealed the
        // way the engine received it, so the next block chains onto it.
        {
            const silkworm::Block b0 = off.make_block(0, &off.head);
            silkworm::Block bb = b0;
            off.stamp_amsterdam_fields(bb.header, 1);
            sealed_valid = bb;
        }
        // The other flag modes answer the same bytes for the same request,
        // and the single-pass parse took it: the counter moved.
        CHECK(on.call_v5(p) == r);
        const auto fast_before = sax.api->payloads_sax_fast();
        CHECK(sax.api->handle(v5req(p)) == dom.api->handle(v5req(p)));
        CHECK(json::parse(sax.api->handle(v5req(p)))["result"]["status"] == "VALID");
        CHECK(sax.api->payloads_sax_fast() == fast_before + 2);

        // The direct conversion of the same payload rebuilds the same header:
        // its hash is the blockHash the payload names, and both Amsterdam
        // fields are in it.
        evmc::bytes32 claimed{};
        bool hash_ok = false;
        const auto direct = payload_to_block(p, kPbbr, empty_requests(), claimed, nullptr, nullptr,
                                             &hash_ok, nullptr, /*version=*/5);
        REQUIRE(direct.has_value());
        CHECK(hash_ok);
        const auto named_b = silkworm::from_hex(p["blockHash"].get<std::string>().substr(2));
        REQUIRE(named_b.has_value());
        evmc::bytes32 named{};
        std::memcpy(named.bytes, named_b->data(), 32);
        CHECK(direct->header.hash() == named);
        REQUIRE(direct->header.slot_number.has_value());
        CHECK(*direct->header.slot_number == 1);
        CHECK(*direct->header.block_access_list_hash == kSystemBalHash);

        // A BAL one byte different -- still well-formed RLP -- rebuilds
        // another header: the blockHash covers the BAL bytes as they are.
        evmc::bytes32 claimed2{};
        json q = p;
        q["blockAccessList"] = "0xc180";  // one empty-string item
        bool other_ok = false;
        const auto other = payload_to_block(q, kPbbr, empty_requests(), claimed2, nullptr, nullptr,
                                            &other_ok, nullptr, /*version=*/5);
        // The block still comes back (the verdict rides the out-param): its
        // blockHash names the header the original BAL built, so it does not
        // match this one.
        REQUIRE(other.has_value());
        CHECK_FALSE(other_ok);
        CHECK(*other->header.block_access_list_hash != kSystemBalHash);
        CHECK(other->header.hash() != direct->header.hash());

        // The keys can also arrive before the method: JSON keys come in any
        // order, and the fast parse cannot judge a V5 field it meets while
        // the method is still unknown, so it gives up to the DOM parse --
        // which answers the same bytes, the VALID the method-first body takes.
        // Built as raw text: a json object dumps its keys sorted, so this is
        // the one way to put the method after the payload.
        const std::string late_body =
            std::string{R"({"jsonrpc":"2.0","id":1,"params":[)"} + p.dump() +
                        std::string{R"(,[],")"} + kPbbrHex + std::string{R"(",[]],"method":)"} +
                        R"("engine_newPayloadV5"})";  // method LAST
        const std::string r_dom = dom.api->handle(late_body);
        INFO("method-last dom said: " << r_dom);
        REQUIRE(json::parse(r_dom)["result"]["status"] == "VALID");
        const auto late_before = sax.api->payloads_sax_fast();
        CHECK(sax.api->handle(late_body) == r_dom);
        CHECK(sax.api->payloads_sax_fast() == late_before);  // gave up to the DOM
    }

    // A BAL execution does not rebuild: the commitment is judged against the
    // executed block, and the answer is INVALID with the parent -- the last
    // valid block -- as its latest valid hash. The blockHash stays consistent
    // with its own header, so this is the BAL verdict and nothing else.
    {
        // The parent is the head the VALID payload left: a newPayload that
        // extends the head moves the pipeline's head, so the block whose BAL
        // execution will not rebuild chains onto it and gets executed.
        const json p = amst_payload_at_head(
            off, 2, std::bit_cast<evmc::bytes32>(silkworm::keccak256(silkworm::Bytes{0xc1, 0x80})),
            &sealed_valid.header);
        json q = p;
        q["blockAccessList"] = "0xc180";  // what the header above commits to
        const std::string parent = q["parentHash"].get<std::string>();
        const std::string r = off.call_v5(q);
        INFO("disagree said: " << r);
        REQUIRE(json::parse(r)["result"]["status"] == "INVALID");
        CHECK(json::parse(r)["result"]["latestValidHash"] == parent);
        CHECK(json::parse(r)["result"]["validationError"] == "kBlockAccessListHashMismatch");
        // The other flag mode and the single-pass parse say the same bytes.
        CHECK(on.call_v5(q) == r);
        CHECK(sax.api->handle(v5req(q)) == dom.api->handle(v5req(q)));
    }

    // A null in either field is not provided: -32602 on both parse paths, byte
    // for byte the same, the structure's answer and nothing else.
    {
        const json p = amst_payload_at_head(off, 3, kSystemBalHash, &sealed_valid.header);
        json q = p;
        q["blockAccessList"] = nullptr;
        const std::string r = off.call_v5(q);
        INFO("null bal said: " << r);
        CHECK(json::parse(r)["error"]["code"] == -32602);
        CHECK(sax.api->handle(v5req(q)) == dom.api->handle(v5req(q)));
        q["blockAccessList"] = "0xc0";
        q["slotNumber"] = nullptr;
        const std::string r2 = off.call_v5(q);
        INFO("null slot said: " << r2);
        CHECK(json::parse(r2)["error"]["code"] == -32602);
        CHECK(sax.api->handle(v5req(q)) == dom.api->handle(v5req(q)));
    }
}

// --no-bal on a post-Amsterdam chain: the flag does not cost the check, so it
// must not cost the fork either. EIP-7928's commitment is judged by
// ExecutionProcessor against the list the block EXECUTES to -- processor.cpp
// feeds bal_builder_ from the state diffs (record_diff at :201/:481/:661/:683)
// and validate_final_state compares it to the header at :782-791 (hash mismatch
// -> kBlockAccessListHashMismatch) -- none of which Config::record_bal touches.
// What the flag gates is the node's own recorder and the list it publishes
// (block_pipeline.cpp:1264/1597/2112/2145/2428). So the node answers the block,
// and answers it the same as the node with the recorder on; refusing with
// -38005 instead would turn a measurement switch into a fork the node cannot
// serve. This test pins both halves: the same VALID for the same payload, and
// the commitment check still firing with the flag off.
// (Its name does not start with the flag's dashes only so that Catch2's positional
// test spec can select it: a spec beginning with `-` is read as an option.)
TEST_CASE("the node with --no-bal still checks EIP-7928's commitment", "[node][engine][front]") {
    auto hexq = [](uint64_t v) {
        char buf[24];
        std::snprintf(buf, sizeof buf, "0x%llx", static_cast<unsigned long long>(v));
        return std::string{buf};
    };
    // The same request-less Amsterdam block the test above builds: a header
    // stamped with what execution rebuilds, so it verifies once -- with the
    // recorder on -- and is the valid block the flag must not accuse. The parent
    // is a parameter because the fixture's own head does not follow newPayload:
    // the next block chains onto the header the last one landed, as above.
    auto amst_payload = [&](Node& n, uint64_t slot, const silkworm::BlockHeader* parent,
                            const evmc::bytes32* commit_to = nullptr,
                            const silkworm::Bytes* list = nullptr) {
        silkworm::Block b = n.make_block(0, parent);
        n.stamp_amsterdam_fields(b.header, slot);
        if (commit_to != nullptr) b.header.block_access_list_hash = *commit_to;
        json p = n.payload_of(b);
        p["slotNumber"] = hexq(slot);
        const silkworm::ByteView body = list != nullptr
                                            ? silkworm::ByteView{list->data(), list->size()}
                                            : silkworm::ByteView{kSystemBal.data(), kSystemBal.size()};
        p["blockAccessList"] = "0x" + silkworm::to_hex(body);
        return p;
    };

    Node recorder_on{false, false, kChainAmsterdam, kSystemContractStubs};
    Node no_bal{false, false, kChainAmsterdam, kSystemContractStubs, false};
    REQUIRE(recorder_on.pipe->config().record_bal == BlockPipeline::Config::Bal::kOn);
    REQUIRE(no_bal.pipe->config().record_bal == BlockPipeline::Config::Bal::kOff);

    const json p = amst_payload(recorder_on, 1, &recorder_on.head);
    // The header that payload lands, sealed as the engine received it: the parent
    // of the block asked for below.
    silkworm::Block landed = recorder_on.make_block(0, &recorder_on.head);
    recorder_on.stamp_amsterdam_fields(landed.header, 1);
    const std::string r_on = recorder_on.call_v5(p);
    const std::string r_off = no_bal.call_v5(p);
    INFO("recorder on said: " << r_on);
    INFO("--no-bal said: " << r_off);
    REQUIRE(json::parse(r_on)["result"]["status"] == "VALID");
    // The same answer, byte for byte: the flag is not part of the verdict.
    CHECK(r_off == r_on);
    // And it took the block: its head moved to the same height the recorder's did.
    CHECK(no_bal.pipe->head().number == recorder_on.pipe->head().number);

    // The check is live with the flag off. A payload whose header commits -- in
    // its own blockHash, which covers the BAL bytes -- to a list this block
    // cannot execute to: one empty-string item, faithfully committed and
    // faithfully carried, against the system calls' list execution rebuilds. That
    // reaches the EIP-7928 verdict rather than "blockHash does not match
    // payload", which is what editing the carried list alone would give. The
    // block is asked for whole first, so the wrong commitment is the only
    // difference between the two answers.
    const json p2 = amst_payload(no_bal, 2, &landed.header);
    const std::string r2 = no_bal.call_v5(p2);
    INFO("flag off, block two said: " << r2);
    REQUIRE(json::parse(r2)["result"]["status"] == "VALID");
    silkworm::Block landed2 = no_bal.make_block(0, &landed.header);
    no_bal.stamp_amsterdam_fields(landed2.header, 2);
    const silkworm::Bytes one_empty{0xc1, 0x80};
    const evmc::bytes32 wrong_commitment = std::bit_cast<evmc::bytes32>(silkworm::keccak256(one_empty));
    const json bad = amst_payload(no_bal, 3, &landed2.header, &wrong_commitment, &one_empty);
    const std::string r_bad = no_bal.call_v5(bad);
    INFO("flag off, wrong commitment said: " << r_bad);
    CHECK(json::parse(r_bad)["result"]["status"] == "INVALID");
    CHECK(json::parse(r_bad)["result"]["validationError"] == "kBlockAccessListHashMismatch");
}

// The V5 fields on a chain that is still Prague: inside V4's window, so the
// request reaches the payload and the fields are parsed -- and skipped, as
// the version's structure says (a V4 payload is what 39e19f79 always
// answered, Amsterdam's fields not its business). The fast parse must be the
// one that answers, not the DOM fallback; on the Amsterdam chain above the
// same request is out of V4's window and answers -38005 before any field is
// read.
TEST_CASE("a V4 payload on a Prague chain skips the V5 fields, by the fast parse",
          "[node][engine][front]") {
    // Prague's block end calls the two request contracts (EIP-7002, 7251), so
    // the chain needs them seeded to execute a block: the same STOP stubs the
    // Amsterdam chain seeds, whose builder contracts Prague never calls.
    Node dom(false, false, kChainPrague, kSystemContractStubs);
    Node sax(false, true, kChainPrague, kSystemContractStubs);

    // A request-less Prague block extending the head: its header commits to
    // the empty requests' hash, no slot number and no BAL -- exactly what the
    // payload's extra keys are answered as if it had not carried them.
    const auto prague_payload_at_head = [&](Node& n) {
        silkworm::Block b = n.make_block(0);
        b.header.requests_hash = std::bit_cast<evmc::bytes32>(
            silkworm::Hash{silkworm::precompile::sha256_run(silkworm::Bytes{}).value()});
        json p = n.payload_of(b);
        p["slotNumber"] = "0x7";
        p["blockAccessList"] = "0xc0";
        return p;
    };

    const json p = prague_payload_at_head(dom);
    const std::string r_dom = dom.call_v4(p);
    INFO("prague v4 dom said: " << r_dom);
    REQUIRE(json::parse(r_dom)["result"]["status"] == "VALID");
    const auto fast_before = sax.api->payloads_sax_fast();
    CHECK(sax.call_v4(p) == r_dom);
    CHECK(sax.api->payloads_sax_fast() == fast_before + 1);
}

namespace {

void mix_bytes(uint64_t& h, const void* p, size_t n) noexcept {
    const auto* b = static_cast<const uint8_t*>(p);
    for (size_t i = 0; i < n; ++i) {
        h ^= b[i];
        h *= 0x100000001b3ull;
    }
}

//! What a node's store holds: meta, the flat rows and the blocks' headers and bodies. Two nodes that
//! answered the same payloads with the same diff agree here.
uint64_t store_digest(const HostDb& db) {
    uint64_t h = 0xcbf29ce484222325ull;
    auto rt = db.begin_read();
    REQUIRE(rt.has_value());
    const Meta m = db.get_meta(*rt);
    mix_bytes(h, &m.head, sizeof m.head);
    mix_bytes(h, m.head_hash.bytes, sizeof m.head_hash.bytes);
    mix_bytes(h, m.state_root.bytes, sizeof m.state_root.bytes);
    (void)db.for_each_account(*rt, [&](const evmc::address& a, const AccountRow& row) {
        mix_bytes(h, a.bytes, sizeof a.bytes);
        uint8_t buf[kAccountRowMaxEncoded];
        mix_bytes(h, buf, encode(row, buf));
        return true;
    });
    (void)db.for_each_storage(*rt, [&](const evmc::address& a, const evmc::bytes32& slot, const evmc::bytes32& v) {
        mix_bytes(h, a.bytes, sizeof a.bytes);
        mix_bytes(h, slot.bytes, sizeof slot.bytes);
        mix_bytes(h, v.bytes, sizeof v.bytes);
        return true;
    });
    (void)db.for_each_code_hash(*rt, [&](const evmc::bytes32& ch) {
        mix_bytes(h, ch.bytes, sizeof ch.bytes);
        if (const auto body = db.get_code(*rt, ch)) {
            const uint64_t n = body->size();
            mix_bytes(h, &n, sizeof n);
            mix_bytes(h, body->data(), body->size());
        }
    });
    for (uint64_t n = 1; n <= m.head; ++n) {
        if (const auto rlp = db.get_header_rlp(*rt, n)) mix_bytes(h, rlp->data(), rlp->size());
        if (const auto c = db.get_canonical(*rt, n)) {
            mix_bytes(h, c->bytes, sizeof c->bytes);
            if (const auto body = db.get_body_rlp(*rt, *c)) mix_bytes(h, body->data(), body->size());
        }
    }
    return h;
}

Bytes witness_at(Node& n, uint64_t number) {
    auto rt = n.db->begin_read();
    REQUIRE(rt.has_value());
    const auto w = n.db->get_witness(*rt, number);
    return w ? *w : Bytes{};
}

//! Whatever goes to std::cout while it lives (the node's log lines).
struct Cout {
    Cout() = default;
    std::ostringstream buf;
    std::streambuf* const old{std::cout.rdbuf(buf.rdbuf())};
    ~Cout() { std::cout.rdbuf(old); }
    Cout(const Cout&) = delete;
    Cout& operator=(const Cout&) = delete;
    std::string text() const { return buf.str(); }
};

//! The "certain_n" figure in a VALID line (0 when the field is absent).
uint64_t certain_n_of(const std::string& line) {
    static constexpr std::string_view kKey{"\"certain_n\":"};
    const auto at = line.find(kKey);
    if (at == std::string::npos) return 0;
    return std::strtoull(line.c_str() + at + kKey.size(), nullptr, 10);
}

}  // namespace

// --pool-senders: a block transaction the txpool holds takes the sender the pool
// recovered when it admitted it (the hash is keccak of the transaction's own bytes,
// so a hit is the same signed bytes). The answers, the roots, the witnesses and the
// store must be the ones the flag-off run gives; the line names the arm, the hits,
// and no disagreement.
TEST_CASE("BlockPipeline with --pool-senders on answers and commits as it does off",
          "[node][pipeline][front][psend]") {
    auto tune = [](bool on) {
        return [on](BlockPipeline::Config& pc) {
            pc.emit_witness = true;           // the witness is the per-block identity check
            pc.flat_cache_bytes = 8u << 20;
            pc.pool_senders = on;
        };
    };
    // Declared before the nodes so the pools outlive them: a pipeline holds the pointer.
    std::unique_ptr<TxPool> pool_off, pool_on;
    Node off(true, false, kChain, {}, true, false, /*scan=*/false, tune(false));
    Node on(true, false, kChain, {}, true, false, /*scan=*/false, tune(true));
    const silkworm::Block b = off.make_block(24);
    std::vector<TxPool::Submission> subs;
    for (const auto& t : b.transactions) {
        Bytes e;
        silkworm::rlp::encode(e, t, /*wrap_eip2718_into_string=*/false);
        subs.push_back({std::move(e), std::nullopt});
    }
    pool_off = std::make_unique<TxPool>(*off.db, TxPool::Config{.chain_id = 1});
    pool_on = std::make_unique<TxPool>(*on.db, TxPool::Config{.chain_id = 1});
    REQUIRE(pool_off->add(subs) == b.transactions.size());
    REQUIRE(pool_on->add(subs) == b.transactions.size());
    off.pipe->set_txpool(pool_off.get());
    on.pipe->set_txpool(pool_on.get());

    const json p = off.payload_of(b);
    std::string r_off, r_on, line_off, line_on;
    {
        const Cout cap;
        r_off = off.call(p);
        line_off = cap.text();
    }
    {
        const Cout cap;
        r_on = on.call(p);
        line_on = cap.text();
    }
    INFO("block " << b.header.number << ": off " << r_off << " on " << r_on);
    REQUIRE(json::parse(r_off)["result"]["status"] == "VALID");
    CHECK(r_on == r_off);
    auto num_of = [](const std::string& line, std::string_view key) -> uint64_t {
        const std::string k = "\"" + std::string{key} + "\":";
        const auto at = line.find(k);
        if (at == std::string::npos) return UINT64_MAX;
        return std::strtoull(line.c_str() + at + k.size(), nullptr, 10);
    };
    CHECK(line_on.find("\"pool_senders\":1") != std::string::npos);
    CHECK(line_off.find("\"pool_senders\"") == std::string::npos);
    CHECK(num_of(line_off, "pool_sender_hits") == 0);           // the flag off recovers every sender
    CHECK(num_of(line_on, "pool_sender_hits") == b.transactions.size());  // the pool held them all
    CHECK(num_of(line_on, "pool_sender_bad") == 0);
    REQUIRE(off.pipe->sync().has_value());
    REQUIRE(on.pipe->sync().has_value());
    CHECK(off.pipe->head().number == on.pipe->head().number);
    CHECK(off.pipe->head().hash == on.pipe->head().hash);
    CHECK(off.pipe->head().state_root == on.pipe->head().state_root);
    CHECK(witness_at(off, b.header.number) == witness_at(on, b.header.number));
    CHECK(store_digest(*off.db) == store_digest(*on.db));
}

// --p4-certain: the front pass hands the block's certain keys (senders, `to`s and their code, access
// lists, EIP-7702 targets) to its reader pool at arrival. The pool only reads: the answers, the roots,
// the witnesses and the store must be the ones the flag-off run gives. The VALID line names the arm and
// carries the pool's figures in us.parts.
TEST_CASE("BlockPipeline with --p4-certain on answers and commits as it does off",
          "[node][pipeline][front][certain]") {
    auto tune = [](bool on) {
        return [on](BlockPipeline::Config& pc) {
            pc.emit_witness = true;           // the witness is the per-block identity check
            pc.flat_cache_bytes = 8u << 20;   // the pool's fills land here
            pc.p4_certain = on;
        };
    };
    // Both nodes stream the body (--payload-scan), the production path --p4-certain runs on: the identity
    // comparison isolates the flag, and the on run must have issued its keys from the streamed front pass.
    Node off(true, false, kChain, {}, true, false, /*scan=*/true, tune(false));
    Node on(true, false, kChain, {}, true, false, /*scan=*/true, tune(true));
    for (int i = 0; i < 3; ++i) {
        const silkworm::Block b = off.make_block(24);
        const json p = off.payload_of(b);
        std::string r_off, r_on;
        std::string line_on, line_off;
        {
            const Cout cap;
            r_off = off.call(p);
            line_off = cap.text();
        }
        {
            const Cout cap;
            r_on = on.call(p);
            line_on = cap.text();
        }
        INFO("block " << b.header.number << ": off " << r_off << " on " << r_on);
        REQUIRE(json::parse(r_off)["result"]["status"] == "VALID");
        CHECK(r_on == r_off);
        CHECK(line_on.find("\"certain\":1") != std::string::npos);
        CHECK(certain_n_of(line_on) > 0);  // the streamed path published keys and the pool read them
        CHECK(line_off.find("\"certain\"") == std::string::npos);
        REQUIRE(off.pipe->sync().has_value());
        REQUIRE(on.pipe->sync().has_value());
        CHECK(off.pipe->head().number == on.pipe->head().number);
        CHECK(off.pipe->head().hash == on.pipe->head().hash);
        CHECK(off.pipe->head().state_root == on.pipe->head().state_root);
        CHECK(witness_at(off, b.header.number) == witness_at(on, b.header.number));
    }
    CHECK(store_digest(*off.db) == store_digest(*on.db));
}

// An INVALID block ends its execution early; the certain readers must be stopped with it (the next block
// publishes its own jobs over a pool that is not still walking this block's keys). The driver's publish
// is raced by the exit, so the test waits for the publish it wants to see stopped.
// An INVALID verdict that the execution gives (an Amsterdam block whose BAL commitment it cannot meet:
// the header hash is consistent, so the block runs and the verdict comes from the executed block).
TEST_CASE("BlockPipeline with --p4-certain on stops the readers of an INVALID block",
          "[node][pipeline][front][certain]") {
    auto tune = [](BlockPipeline::Config& pc) {
        pc.flat_cache_bytes = 8u << 20;
        pc.p4_certain = true;
    };
    Node node(true, false, kChainAmsterdam, kSystemContractStubs, true, false, /*scan=*/false, tune);
    const silkworm::Block b0 = node.make_block(0);
    silkworm::Block b = b0;
    node.stamp_amsterdam_fields(b.header, 7);
    b.header.block_access_list_hash =
        std::bit_cast<evmc::bytes32>(silkworm::keccak256(silkworm::Bytes{0xc1, 0x80}));  // never rebuilt
    json p = node.payload_of(b);
    p["slotNumber"] = "0x7";
    p["blockAccessList"] = "0xc180";
    REQUIRE(node.pipe->certain_for_test() != nullptr);
    CertainPrefetch* pool = node.pipe->certain_for_test();
    // The front driver's publish races the exit, so stand in for it: the block's jobs are published
    // before its execution starts, and the INVALID exit must stop them (it would leave them reading).
    evmc::address probe{};
    probe.bytes[19] = 240;
    pool->publish(b.header.number, {{WarmKey::account(probe), false}});
    {
        const Cout cap;
        const std::string reply = node.call_v5(p);
        INFO("invalid block: " << reply << " line " << cap.text());
        REQUIRE(json::parse(reply)["result"]["status"] == "INVALID");
    }
    INFO("pool: published " << pool->published() << " block " << b.header.number << " active " << pool->active());
    CHECK_FALSE(pool->active());  // finished with the block, not left reading
}

// A payload before its parent is SYNCING -- no verdict, and the same block is sent again later. The exit
// must not finish the block: the retry's keys still go to the pool (certain_n > 0 on the retry's line).
TEST_CASE("BlockPipeline with --p4-certain on keeps the arm on a block retried after SYNCING",
          "[node][pipeline][front][certain]") {
    auto tune = [](BlockPipeline::Config& pc) {
        pc.flat_cache_bytes = 8u << 20;
        pc.p4_certain = true;
    };
    Node node(true, false, kChain, {}, true, false, /*scan=*/true, tune);
    const silkworm::Block b16 = node.make_block(24);  // the head's next
    {
        // Block 17 whose parent is not 16: the number says 17, the hash names the head (15).
        silkworm::Block early = b16;
        early.header.number += 1;
        const Cout cap;
        const std::string reply = node.call(node.payload_of(early));
        INFO("before its parent: " << reply << " line " << cap.text());
        REQUIRE(json::parse(reply)["result"]["status"] == "SYNCING");
    }
    REQUIRE(node.pipe->certain_for_test() != nullptr);
    CertainPrefetch* pool = node.pipe->certain_for_test();
    // A SYNCING exit must leave the block unfinished: a publish under its number still lands (a retry's
    // would be dropped by finished_ if the exit had marked it finished). The attempt's own front driver
    // is cancelled before it may publish -- that race is not the property under test -- so publish here.
    evmc::address probe{};
    probe.bytes[19] = 240;
    pool->publish(b16.header.number + 1, {{WarmKey::account(probe), false}});
    CHECK(pool->active());
    pool->abort(b16.header.number + 1);  // clear it: the retry's own publish must land too
    const std::string r16 = node.call(node.payload_of(b16));
    REQUIRE(json::parse(r16)["result"]["status"] == "VALID");
    const silkworm::Block b17 = node.make_block(24);  // block 17, now a child of the head (16)
    {
        const Cout cap;
        const std::string r17 = node.call(node.payload_of(b17));  // the retry
        INFO("retried: " << r17 << " line " << cap.text());
        REQUIRE(json::parse(r17)["result"]["status"] == "VALID");
        CHECK(certain_n_of(cap.text()) > 0);  // the SYNCING exit did not finish the block
    }
}

