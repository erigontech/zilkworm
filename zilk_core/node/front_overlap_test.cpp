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

#include <chrono>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <optional>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#include <evmone_precompiles/secp256k1.hpp>
#include <nlohmann/json.hpp>

#include <zilk_core/core/common/empty_hashes.hpp>
#include <zilk_core/core/execution/processor.hpp>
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
    c.rule_set_config = silkworm::protocol::EthashConfig{.validate_seal = false};
    return c;
}();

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

    static constexpr size_t kSenders = 24;

    //! `front`: --front-overlap. `sax`: --payload-sax, the single-pass parse
    //! of the request body -- independent of the front pass, so a test can
    //! take them one at a time or together.
    explicit Node(bool front, bool sax = false) {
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
        nonces.assign(kSenders, 0);
        auto blob = DirectState::build_blob_from_accounts(initial, {}, {});
        REQUIRE_FALSE(blob.empty());
        DirectState genesis{std::span<uint8_t>{blob.data(), blob.size()}};
        REQUIRE(genesis.sanitize());
        for (const auto& e : genesis.addr_hashes()) genesis.account_at_offset(e.entry_offset)->modified = true;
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
            const auto res = rc.check(dummy, EVMC_LONDON);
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
        pc.chain = &kChain;
        pc.emit_witness = false;
        pc.front_overlap = front;
        pipe = std::make_unique<BlockPipeline>(*db, pc);
        pipe->refresh_head();
        api = std::make_unique<EngineApi>(*pipe, *db, kChain);
        api->set_payload_sax(sax);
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
        auto rt = db->begin_read();
        REQUIRE(rt.has_value());
        auto empty_blob = DirectState::build_blob_from_accounts({}, {}, {});
        DirectState s{std::span<uint8_t>{empty_blob.data(), empty_blob.size()}};
        REQUIRE(s.sanitize());
        DbHostBackend backend{*db, *rt};
        WitnessRecorder rec;
        s.attach_host(backend, rec);
        s.insert_header(parent);
        auto rules = silkworm::protocol::rule_set_factory(kChain);
        REQUIRE(rules != nullptr);
        silkworm::ExecutionProcessor proc{b, *rules, s, kChain};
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
        const auto res = rc.check(b.header, EVMC_LONDON);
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
        return p;
    }

    //! engine_newPayloadV3 with no parent beacon root (this chain is London):
    //! the raw response text, exactly what the CL would read.
    std::string call(const json& payload) {
        json req{{"jsonrpc", "2.0"},
                 {"id", 1},
                 {"method", "engine_newPayloadV3"},
                 {"params", json::array({payload, json::array()})}};
        return api->handle(req.dump());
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
                 {"params", json::array({p1, json::array()})}};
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
                 {"params", json::array({p2, json::array()})}};
        const std::string batch = on.api->handle(json::array({req}).dump());
        CHECK(json::parse(batch)[0] == json::parse(r2_on));
    }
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
                 {"params", json::array({wrong, json::array()})}};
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

    // The requests hash of a V4 payload is recomputed from the list, and the
    // header commits to it: a wrong list is a wrong blockHash.
    json p4 = p;
    p4["blockHash"] = "0x" + std::string(63, '0') + "1";
    {
        json req{{"jsonrpc", "2.0"},
                 {"id", 1},
                 {"method", "engine_newPayloadV4"},
                 {"params", json::array({p4, json::array(), "0x" + std::string(64, '0'),
                                         json::array({"0x00"})})}};
        const std::string r_off = off.api->handle(req.dump());
        const std::string r_on = on.api->handle(req.dump());
        CHECK(r_off == r_on);
        CHECK(json::parse(r_on)["result"]["status"] == "INVALID");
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
//! given up on anything else. This chain is London, so a pbbr in the header is
//! a payload whose hash does not match -- INVALID both ways, taken the fast way.

TEST_CASE("the single-pass parse takes the shapes a CL sends, and counts them", "[node][engine][front]") {
    Node dom(false);
    Node sax(false, true);
    CHECK(dom.api->payloads_sax_fast() == 0);
    CHECK(sax.api->payloads_sax_fast() == 0);

    const silkworm::Block b = dom.make_block(2, &dom.head);  // the head stays: both nodes take the same sequence
    const json p = dom.payload_of(b);
    const std::string hex64 = "0x" + std::string(64, 'b');

    // V3: payload, versioned hashes, parent beacon root.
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
    // V4: the flat request list rides params[3].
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
        CHECK(json::parse(r_sax)["result"]["status"] == "INVALID");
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
    // And the fast way still answers a payload that is valid to execute.
    {
        json req{{"jsonrpc", "2.0"},
                 {"id", 7},
                 {"method", "engine_newPayloadV3"},
                 {"params", json::array({p, json::array()})}};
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
    // The param-array shapes, V1..V4.
    cases.emplace_back("V1 shape: payload alone", req(1, "engine_newPayloadV3", json::array({p})));
    cases.emplace_back("V2 shape: payload, hashes",
                       req(1, "engine_newPayloadV3", json::array({p, json::array()})));
    cases.emplace_back("V3 shape: payload, hashes, pbbr",
                       req(1, "engine_newPayloadV3", json::array({p, json::array({vh_hex}), hex64})));
    cases.emplace_back("V4 shape: payload, hashes, pbbr, requests",
                       req(1, "engine_newPayloadV4",
                           json::array({p, json::array({vh_hex}), hex64, json::array({"0x00"})})));
    cases.emplace_back("V4 shape, request not hex",
                       req(1, "engine_newPayloadV4",
                           json::array({p, json::array(), hex64, json::array({"0xzz"})})));
    cases.emplace_back("V4 shape, empty requests",
                       req(1, "engine_newPayloadV4", json::array({p, json::array(), hex64, json::array()})));
    // Versions this node does not answer.
    cases.emplace_back("V1 method", req(1, "engine_newPayloadV1", json::array({p})));
    cases.emplace_back("V2 method", req(1, "engine_newPayloadV2", json::array({p})));
    cases.emplace_back("V5 method", req(1, "engine_newPayloadV5", json::array({p})));
    // The id, every shape the DOM keeps, wrong-hash payload so nothing lands.
    cases.emplace_back("id null", req(nullptr, "engine_newPayloadV3", json::array({wrong, json::array()})));
    cases.emplace_back("id bool", req(true, "engine_newPayloadV3", json::array({wrong, json::array()})));
    cases.emplace_back("id string", req("abc", "engine_newPayloadV3", json::array({wrong, json::array()})));
    cases.emplace_back("id int", req(7, "engine_newPayloadV3", json::array({wrong, json::array()})));
    cases.emplace_back("id float", req(1.5, "engine_newPayloadV3", json::array({wrong, json::array()})));
    {
        json r{{"jsonrpc", "2.0"}, {"method", "engine_newPayloadV3"}, {"params", json::array({wrong, json::array()})}};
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
        json r{{"jsonrpc", "2.0"}, {"id", 1}, {"params", json::array({wrong, json::array()})}};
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
               {"params", json::array({wrong, json::array()})}};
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
    // params elements the branch never reads: anything there behaves the same.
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
    }

    // The fast parse was taken -- the shapes a CL sends engage -- and never on
    // the DOM node.
    CHECK(dom.api->payloads_sax_fast() == 0);
    CHECK(sax.api->payloads_sax_fast() > 0);
}
