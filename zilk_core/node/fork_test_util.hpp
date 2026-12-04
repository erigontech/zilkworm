// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// What the fork tests share (engine_fork_test.cpp, cl_catchup_test.cpp): a node as the tests need it, and chains of blocks
// that really execute, so that a fork is two branches of blocks each of which the node can run.
//
// The chain is every rule of the merge in force from block 1 and Cancun from the start, so that a block needs no proof of
// work and no transactions: a list of withdrawals is enough to change the state, and the header carries what a block that
// came from a consensus client carries (blobGasUsed, excessBlobGas and the parent beacon block root). A block's root is
// found by running it once with a wrong one (the pipeline answers INVALID, leaves the database as it was, and says what it
// computed), then for real -- in a database of its own, an "oracle", so that building a branch never touches the node under
// test. (WitnessStore::unwound_to reaches every live store of the process: an oracle has none, and never unwinds.)
//
// A header's parent beacon block root is the root of the beacon block that carried its parent (beacon_root below), as it is
// on the real chain, so that a fake CL can serve the same blocks by root.
//
// Header-only and used by two test translation units: everything is inline, in its own namespace.

#pragma once

#ifdef HOST_EXEC

#include <unistd.h>

#include <catch2/catch_test_macros.hpp>

#include <evmone_precompiles/secp256k1.hpp>

#include <atomic>
#include <cstring>
#include <cstdint>
#include <filesystem>
#include <iostream>
#include <memory>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

#include <nlohmann/json.hpp>

#include <zilk_core/core/chain/config.hpp>
#include <zilk_core/core/common/util.hpp>
#include <zilk_core/core/protocol/validation.hpp>
#include <zilk_core/core/trie/vector_root.hpp>
#include <zilk_core/core/types/block.hpp>
#include <zilk_core/core/types/receipt.hpp>
#include <zilk_core/core/types/transaction.hpp>
#include <zilk_core/node/block_pipeline.hpp>
#include <zilk_core/node/engine_api.hpp>
#include <zilk_core/node/host_db.hpp>
#include <zilk_core/node/txpool.hpp>
#include <zilk_core/node/witness_store.hpp>

namespace zilkworm::host::fork_test {

using nlohmann::json;

inline evmc::bytes32 word(uint64_t n) {
    evmc::bytes32 h{};
    for (size_t i = 0; i < 8; ++i) h.bytes[31 - i] = static_cast<uint8_t>(n >> (8 * i));
    return h;
}
inline evmc::address addr(uint64_t n) {
    evmc::address a{};
    for (size_t i = 0; i < 8; ++i) a.bytes[19 - i] = static_cast<uint8_t>(n >> (8 * i));
    a.bytes[0] = 0xA1;
    return a;
}
inline std::string hex32(const evmc::bytes32& h) { return "0x" + silkworm::to_hex(ByteView{h.bytes, 32}); }

//! Every rule of the merge in force from the first block, and Cancun: a block needs no proof of work and no transactions.
inline silkworm::ChainConfig test_chain() {
    silkworm::ChainConfig c;
    c.chain_id = 1337;
    c.homestead_block = c.tangerine_whistle_block = c.spurious_dragon_block = c.byzantium_block = 0;
    c.constantinople_block = c.petersburg_block = c.istanbul_block = c.muir_glacier_block = c.berlin_block = 0;
    c.london_block = c.arrow_glacier_block = c.gray_glacier_block = 0;
    c.terminal_total_difficulty = 0;
    c.merge_netsplit_block = 0;
    c.shanghai_time = 0;
    c.cancun_time = 0;
    return c;
}

//! Block 1, the first block the database holds.
inline silkworm::BlockHeader base_header() {
    silkworm::BlockHeader h;
    h.number = 1;
    h.ommers_hash = silkworm::kEmptyListHash;
    h.state_root = silkworm::kEmptyRoot;
    h.transactions_root = silkworm::kEmptyRoot;
    h.receipts_root = silkworm::kEmptyRoot;
    h.withdrawals_root = silkworm::kEmptyRoot;
    h.gas_limit = 30'000'000;
    h.gas_used = 15'000'000;
    h.timestamp = 1000;
    h.base_fee_per_gas = 1'000'000'000;
    h.blob_gas_used = 0;
    h.excess_blob_gas = 0;
    h.parent_beacon_block_root = evmc::bytes32{};
    return h;
}

//! The root of the beacon block that carries `header`'s payload: what the child's header names as its parent beacon block
//! root, and what a CL serves the block by.
inline evmc::bytes32 beacon_root(const silkworm::BlockHeader& header) {
    evmc::bytes32 r = header.hash();
    r.bytes[0] = 0xBB;
    return r;
}

//! A block of `txs` (plain transfers: 21,000 gas each, no logs) and `withdrawals` on `parent`, with `state_root` (a wrong one
//! for a block that is meant to fail, or to be probed).
inline silkworm::Block make_block(const silkworm::BlockHeader& parent, std::vector<silkworm::Withdrawal> withdrawals,
                                  std::vector<silkworm::Transaction> txs, const evmc::bytes32& state_root) {
    silkworm::Block b;
    b.withdrawals = std::move(withdrawals);
    b.transactions = std::move(txs);
    auto& h = b.header;
    h.parent_hash = parent.hash();
    h.ommers_hash = silkworm::kEmptyListHash;
    h.beneficiary = addr(7);
    h.state_root = state_root;
    h.transactions_root = silkworm::protocol::compute_transaction_root(b);
    std::vector<silkworm::Receipt> receipts;
    uint64_t cumulative = 0;
    for (const auto& tx : b.transactions) {
        cumulative += 21000;
        silkworm::Receipt r;
        r.type = tx.type;
        r.success = true;
        r.cumulative_gas_used = cumulative;
        receipts.push_back(r);
    }
    h.gas_used = cumulative;
    static constexpr auto kEncoder = [](Bytes& to, const silkworm::Receipt& r) { silkworm::rlp::encode(to, r); };
    h.receipts_root = receipts.empty() ? silkworm::kEmptyRoot : silkworm::trie::root_hash(receipts, kEncoder);
    h.number = parent.number + 1;
    h.gas_limit = parent.gas_limit;
    h.timestamp = parent.timestamp + 12;
    h.prev_randao = word(h.number);
    h.base_fee_per_gas = silkworm::protocol::expected_base_fee_per_gas(parent);
    h.withdrawals_root = silkworm::protocol::compute_withdrawals_root(b);
    h.blob_gas_used = 0;
    h.excess_blob_gas = 0;
    h.parent_beacon_block_root = beacon_root(parent);
    return b;
}

inline silkworm::Block make_block(const silkworm::BlockHeader& parent, std::vector<silkworm::Withdrawal> withdrawals,
                                  const evmc::bytes32& state_root) {
    return make_block(parent, std::move(withdrawals), {}, state_root);
}

// ---- senders with real keys, so that the pipeline recovers them as it would on the wire

using Curve = evmone::crypto::secp256k1::Curve;
using Fr = Curve::Fr;

inline const evmone::crypto::secp256k1::AffinePoint& generator() {
    using namespace intx::literals;
    static const evmone::crypto::secp256k1::AffinePoint G{
        Curve::Fp{0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798_u256},
        Curve::Fp{0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8_u256}};
    return G;
}

//! A sender with a real secp256k1 key (a deterministic nonce).
struct Signer {
    intx::uint256 d;
    evmc::address address;

    explicit Signer(uint64_t seed) {
        const std::string tag = "z6m fork test key " + std::to_string(seed);
        const auto h = silkworm::keccak256(ByteView{reinterpret_cast<const uint8_t*>(tag.data()), tag.size()});
        d = intx::be::load<intx::uint256>(h.bytes) % (Curve::ORDER - 1) + 1;
        address = evmone::crypto::secp256k1::to_address(evmone::crypto::ecc::to_affine(evmone::crypto::ecc::mul(generator(), d)));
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
            const auto kh = silkworm::keccak256(ByteView{seed, sizeof seed});
            const intx::uint256 k = intx::be::load<intx::uint256>(kh.bytes) % (n - 1) + 1;
            const auto R = evmone::crypto::ecc::to_affine(evmone::crypto::ecc::mul(generator(), k));
            const intx::uint256 rx = R.x.value();
            if (rx == 0 || rx >= n) continue;
            const Fr s = Fr{k}.inv() * (Fr{z} + Fr{rx} * Fr{d});
            intx::uint256 sv = s.value();
            if (sv == 0) continue;
            bool odd = (R.y.value() & 1) != 0;
            if (sv > n / 2) {  // EIP-2: the low half; the other root flips the parity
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

//! A 21,000-gas transfer of `value` wei: type 2 (dynamic fee) or, with `legacy`, a legacy transaction (EIP-155).
inline silkworm::Transaction transfer(const Signer& from, uint64_t nonce, const evmc::address& to, uint64_t value,
                                      bool legacy = false) {
    silkworm::Transaction tx;
    tx.type = legacy ? silkworm::TransactionType::kLegacy : silkworm::TransactionType::kDynamicFee;
    tx.chain_id = intx::uint256{1337};
    tx.nonce = nonce;
    tx.max_priority_fee_per_gas = legacy ? 50'000'000'000ull : 1'000'000'000ull;
    tx.max_fee_per_gas = 50'000'000'000ull;
    tx.gas_limit = 21000;
    tx.to = to;
    tx.value = value;
    from.sign(tx);
    return tx;
}

inline std::string quantity(uint64_t v) {
    char buf[24];
    std::snprintf(buf, sizeof buf, "0x%llx", static_cast<unsigned long long>(v));
    return buf;
}

//! The execution payload of `block`, in the Engine API's shape (the beacon block's, rewritten: ClPayload::engine_json).
inline json payload_of(const silkworm::Block& block) {
    const auto& h = block.header;
    auto data = [](ByteView v) { return "0x" + silkworm::to_hex(v); };
    json txs = json::array();
    for (const auto& tx : block.transactions) {
        Bytes raw;
        silkworm::rlp::encode(raw, tx, /*wrap_eip2718_into_string=*/false);
        txs.push_back(data(raw));
    }
    json ws = json::array();
    for (const auto& w : *block.withdrawals) {
        ws.push_back({{"index", quantity(w.index)},
                      {"validatorIndex", quantity(w.validator_index)},
                      {"address", data(ByteView{w.address.bytes, sizeof w.address.bytes})},
                      {"amount", quantity(w.amount)}});
    }
    std::string base_fee = intx::hex(*h.base_fee_per_gas);
    if (base_fee.size() % 2 != 0) base_fee.insert(0, "0");
    return json{{"parentHash", hex32(h.parent_hash)},
                {"feeRecipient", data(ByteView{h.beneficiary.bytes, 20})},
                {"stateRoot", hex32(h.state_root)},
                {"receiptsRoot", hex32(h.receipts_root)},
                {"logsBloom", data(ByteView{h.logs_bloom.data(), h.logs_bloom.size()})},
                {"prevRandao", hex32(h.prev_randao)},
                {"blockNumber", quantity(h.number)},
                {"gasLimit", quantity(h.gas_limit)},
                {"gasUsed", quantity(h.gas_used)},
                {"timestamp", quantity(h.timestamp)},
                {"extraData", data(ByteView{h.extra_data.data(), h.extra_data.size()})},
                {"baseFeePerGas", "0x" + base_fee},
                {"blockHash", hex32(h.hash())},
                {"transactions", std::move(txs)},
                {"withdrawals", std::move(ws)},
                {"blobGasUsed", quantity(*h.blob_gas_used)},
                {"excessBlobGas", quantity(*h.excess_blob_gas)}};
}

inline json new_payload_request(const silkworm::Block& block) {
    return json{{"jsonrpc", "2.0"}, {"id", 1}, {"method", "engine_newPayloadV3"},
                {"params", json::array({payload_of(block), json::array(), hex32(*block.header.parent_beacon_block_root)})}};
}

inline json forkchoice_request(const evmc::bytes32& head) {
    const std::string z = hex32(evmc::bytes32{});
    return json{{"jsonrpc", "2.0"}, {"id", 1}, {"method", "engine_forkchoiceUpdatedV3"},
                {"params", json::array({json{{"headBlockHash", hex32(head)}, {"safeBlockHash", z}, {"finalizedBlockHash", z}}})}};
}

//! Whatever is written to std::cout while it lives (the node's log lines).
class CoutCapture {
  public:
    CoutCapture() : old_{std::cout.rdbuf(buf_.rdbuf())} {}
    ~CoutCapture() { std::cout.rdbuf(old_); }
    CoutCapture(const CoutCapture&) = delete;
    CoutCapture& operator=(const CoutCapture&) = delete;
    std::string text() const { return buf_.str(); }
    //! The captured lines that contain `needle`.
    std::vector<std::string> lines_with(const std::string& needle) const {
        std::vector<std::string> out;
        std::istringstream in{buf_.str()};
        for (std::string l; std::getline(in, l);) {
            if (l.find(needle) != std::string::npos) out.push_back(l);
        }
        return out;
    }

  private:
    std::ostringstream buf_;
    std::streambuf* old_;
};

//! Private temp dir per store, so a sync-failure marker beside the store file is removed with the dir.
struct TempDb {
    std::filesystem::path path;  //!< the store file
    std::filesystem::path dir;   //!< the store's private temp dir
    explicit TempDb(const char* tag) {
        static std::atomic<int> seq{0};
        // The process id too: ctest runs each test case as a process of its own, and in parallel.
        const auto name = "z6m_fork_" + std::string{tag} + "_" + std::to_string(::getpid()) + "_" + std::to_string(seq++);
        dir = std::filesystem::temp_directory_path() / name;
        path = dir / (name + ".mdbx");
        cleanup();
        std::error_code ec;
        std::filesystem::create_directories(dir, ec);  // the store's parent: tests copy files in before any open
    }
    ~TempDb() { cleanup(); }
    void cleanup() const {
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
    }
};

//! A scratch directory, removed with it.
struct TempDir {
    std::filesystem::path path;
    TempDir() {
        static std::atomic<int> seq{0};
        path = std::filesystem::temp_directory_path() /
               ("z6m_fork_dir_" + std::to_string(::getpid()) + "_" + std::to_string(seq++));
        std::error_code ec;
        std::filesystem::remove_all(path, ec);
        std::filesystem::create_directories(path, ec);
    }
    ~TempDir() {
        std::error_code ec;
        std::filesystem::remove_all(path, ec);
    }
};

//! A node: a database holding block 1, a pipeline over it and the Engine API on both.
struct Rig {
    TempDb tmp;
    TempDir witness_dir;
    std::unique_ptr<HostDb> db;
    silkworm::ChainConfig chain = test_chain();
    std::unique_ptr<TxPool> pool;  //!< before the pipeline, as the node has it; set on the engine only when asked for
    std::unique_ptr<BlockPipeline> pipe;
    std::unique_ptr<EngineApi> engine;

    //! `async_commit`: as the node runs (VALID goes back while the commit is still landing) or not (the commit has landed
    //! when execute() returns). `keep_witness` > 0: the witnesses are kept in a WitnessStore, as the node runs, and not in
    //! the database's table. `retention`: blocks of undo, and so how far an unwind can go.
    //! `catchup_commit_batch` / `catchup_commit_mem_bytes`: --catchup-commit-batch (0 = no-commit mode) and its
    //! memory bound, as the node passes them. `catchup_commit_mem_auto`: --catchup-commit-mem-gb auto (the
    //! bound is the machine's; a test pins it with pipe->batch_mem_sample_for_test). `catchup_commit_batch_auto`:
    //! the node chose the batch (the auto shape) -- the block-start cap wait engages for it, never for an explicit N.
    //! `front_overlap`: --front-overlap (the node's default), payload decoding beside execute(). `witness_defer`, `root_writes_only`: --witness-defer, --root-writes-only.
    explicit Rig(const char* tag, uint32_t retention = 8, bool async_commit = false, size_t keep_witness = 0,
                 bool with_pool = false, uint32_t catchup_commit_batch = 1, uint64_t catchup_commit_mem_bytes = 0,
                 bool catchup_commit_mem_auto = false, bool catchup_commit_batch_auto = false,
                 bool front_overlap = false, bool witness_defer = false, bool root_writes_only = false,
                 BlockPipeline::Config::Bal record_bal = BlockPipeline::Config::Bal::kOn,
                 int fixed_off_path = 0,  // --fixed-off-path: 0 off, 1 on, 2 random
                 std::filesystem::path witness_dump_dir = {}, size_t witness_dump_keep = 1024)
        : tmp{tag} {
        HostDb::Options o{};
        o.map_size = 256ull << 20;  // the tests do not need 2 TB of address space
        o.retention = retention;
        auto d = HostDb::open(tmp.path, o);
        REQUIRE(d.has_value());
        db = std::move(*d);
        {
            BlockWriteSet ws{};
            ws.number = 1;
            ws.header = base_header();
            ws.block_hash = ws.header.hash();
            ws.state_root = ws.header.state_root;
            auto w = db->begin_write();
            REQUIRE(w.has_value());
            REQUIRE(db->commit_block(*w, ws).has_value());
            REQUIRE(w->commit().has_value());
        }
        BlockPipeline::Config pc{};
        pc.chain = &chain;
        pc.network = "Mainnet";  // a name the bundle knows; nothing is verified against it
        pc.emit_witness = true;
        pc.keep_witness = keep_witness;
        pc.witness_dir = witness_dir.path;
        pc.witness_dump_dir = std::move(witness_dump_dir);
        pc.witness_dump_keep = witness_dump_keep;
        pc.async_commit = async_commit;
        pc.prefetch_threads = 4;
        pc.prewarm_threads = 2;
        pc.catchup_commit_batch = catchup_commit_batch;
        pc.catchup_commit_mem_bytes = catchup_commit_mem_bytes;
        pc.catchup_commit_mem_auto = catchup_commit_mem_auto;
        pc.catchup_commit_batch_auto = catchup_commit_batch_auto;
        pc.front_overlap = front_overlap;
        pc.witness_defer = witness_defer;
        pc.root_writes_only = root_writes_only;
        pc.record_bal = record_bal;  // kOn: the tests read rows; kAuto gates on the block's revision
        pc.fixed_off_path = fixed_off_path == 1;
        pc.fixed_off_path_random = fixed_off_path == 2;
        pipe = std::make_unique<BlockPipeline>(*db, pc);
        pipe->refresh_head();
        engine = std::make_unique<EngineApi>(*pipe, *db, chain);
        if (with_pool) {
            // The engine's side of the pool (the senders it stamps on a block, what it drops once a block is VALID); the
            // pipeline's own, which pre-executes between blocks, is left out so that nothing here is timing.
            pool = std::make_unique<TxPool>(*db, TxPool::Config{.chain_id = 1337});
            engine->set_txpool(pool.get());
        }
        engine->set_log_interval(std::chrono::milliseconds{0});  // every line, unless a test says otherwise
    }

    //! Wait for the commit of the last block to land: what the database holds is then what the head says.
    void settle() { REQUIRE(pipe->sync().has_value()); }

    BlockPipeline::HeadInfo head() const { return pipe->head(); }

    //! The head the DATABASE holds (the meta table), which behind a batched
    //! catch-up lags the pipeline's head.
    uint64_t db_head() const {
        auto rt = db->begin_read();
        REQUIRE(rt.has_value());
        return db->get_meta(*rt).head;
    }

    silkworm::BlockHeader header(uint64_t n) const {
        auto rt = db->begin_read();
        REQUIRE(rt.has_value());
        const auto rlp = db->get_header_rlp(*rt, n);
        REQUIRE(rlp.has_value());
        silkworm::BlockHeader h;
        ByteView v{*rlp};
        REQUIRE(silkworm::rlp::decode(v, h));
        return h;
    }
    std::optional<evmc::bytes32> canonical(uint64_t n) const {
        auto rt = db->begin_read();
        REQUIRE(rt.has_value());
        return db->get_canonical(*rt, n);
    }
    bool has_body(const evmc::bytes32& hash) const {
        auto rt = db->begin_read();
        REQUIRE(rt.has_value());
        return db->get_body_rlp(*rt, hash).has_value();
    }
    //! The same, through a reader that captured the batch's overlay: what a
    //! block in the batch reads.
    bool has_body_overlay(const evmc::bytes32& hash) const {
        auto rt = db->begin_read_overlay();
        REQUIRE(rt.has_value());
        return db->get_body_rlp(*rt, hash).has_value();
    }
    std::optional<uint64_t> indexed(const evmc::bytes32& hash) const {
        auto rt = db->begin_read();
        REQUIRE(rt.has_value());
        return db->block_number_by_hash(*rt, hash);
    }
    //! The witness served for block `n`: from the store with keep_witness, from the database's table without.
    Bytes witness(uint64_t n) const {
        if (const auto w = pipe->witness(n)) return *w;
        auto rt = db->begin_read();
        REQUIRE(rt.has_value());
        const auto w = db->get_witness(*rt, n);
        return w ? *w : Bytes{};
    }
    //! Which block a served witness is of (empty witness: the zero hash).
    evmc::bytes32 witness_of(uint64_t n) const {
        const Bytes w = witness(n);
        const auto b = witness_block(ByteView{w.data(), w.size()});
        return b ? b->hash : evmc::bytes32{};
    }
    //! The flat rows of some accounts, as the database holds them.
    std::string state(const std::vector<evmc::address>& accounts) const {
        auto rt = db->begin_read();
        REQUIRE(rt.has_value());
        std::string s;
        for (const auto& a : accounts) {
            const auto row = db->get_account(*rt, a);
            s += row ? std::to_string(row->nonce) + ":" + intx::to_string(row->balance) : "none";
            s += ";";
        }
        return s;
    }

    json call(const json& req) { return json::parse(engine->handle(req.dump())); }
    //! The payloadStatus newPayload answers for `block`.
    json np(const silkworm::Block& block) {
        const json r = call(new_payload_request(block));
        REQUIRE(r.contains("result"));
        return r["result"];
    }
    //! The payloadStatus forkchoiceUpdated answers for a head.
    json fcu(const evmc::bytes32& head_hash) {
        const json r = call(forkchoice_request(head_hash));
        REQUIRE(r.contains("result"));
        return r["result"]["payloadStatus"];
    }
};

inline std::vector<silkworm::Withdrawal> pay(uint64_t index, uint64_t account, uint64_t amount) {
    silkworm::Withdrawal w;
    w.index = index;
    w.validator_index = 1000 + index;
    w.address = addr(account);
    w.amount = amount;
    return {w};
}

//! What a block of a branch holds.
struct BlockSpec {
    std::vector<silkworm::Withdrawal> withdrawals;
    std::vector<silkworm::Transaction> txs;
};

//! The blocks of a branch: `prefix` (blocks already built, in order) and then one block per entry of `specs`, each on the one
//! before. Built in a database of its own.
inline std::vector<silkworm::Block> build_branch(const std::vector<silkworm::Block>& prefix,
                                                 const std::vector<BlockSpec>& specs) {
    Rig oracle{"oracle", /*retention=*/512};
    silkworm::BlockHeader parent = base_header();
    for (const auto& b : prefix) {
        REQUIRE(oracle.pipe->execute(silkworm::Block{b}).status == BlockPipeline::Outcome::Status::kValid);
        parent = b.header;
    }
    std::vector<silkworm::Block> out;
    for (const auto& spec : specs) {
        auto probe = oracle.pipe->execute(make_block(parent, spec.withdrawals, spec.txs, evmc::bytes32{}));
        REQUIRE(probe.status == BlockPipeline::Outcome::Status::kInvalid);
        REQUIRE(probe.validation_error == "state root mismatch");
        silkworm::Block b = make_block(parent, spec.withdrawals, spec.txs, probe.state_root);
        REQUIRE(oracle.pipe->execute(silkworm::Block{b}).status == BlockPipeline::Outcome::Status::kValid);
        out.push_back(b);
        parent = b.header;
    }
    return out;
}

//! The same with blocks of withdrawals only.
inline std::vector<silkworm::Block> build_branch(const std::vector<silkworm::Block>& prefix,
                                                 const std::vector<std::vector<silkworm::Withdrawal>>& withdrawals) {
    std::vector<BlockSpec> specs;
    for (const auto& w : withdrawals) specs.push_back(BlockSpec{w, {}});
    return build_branch(prefix, specs);
}

//! Every block of `blocks` through newPayload, each of which must be VALID.
inline void feed(Rig& node, const std::vector<silkworm::Block>& blocks) {
    for (const auto& b : blocks) {
        const json s = node.np(b);
        INFO("block " << b.header.number << " answered " << s.dump());
        REQUIRE(s["status"] == "VALID");
    }
}

//! A node that has run `blocks` in order, and settled: what a node that was never offered a fork holds.
struct Reference {
    Rig node{"reference", 512};
    explicit Reference(const std::vector<silkworm::Block>& blocks) {
        feed(node, blocks);
        node.settle();
    }
};

//! The three blocks every scenario starts from (blocks 2, 3, 4).
inline std::vector<silkworm::Block> common_chain() {
    return build_branch({}, {pay(1, 1, 10), pay(2, 1, 20), pay(3, 1, 30)});
}

//! `a` followed by `b`.
inline std::vector<silkworm::Block> cat(std::vector<silkworm::Block> a, const std::vector<silkworm::Block>& b) {
    a.insert(a.end(), b.begin(), b.end());
    return a;
}

}  // namespace zilkworm::host::fork_test

#endif  // HOST_EXEC
