// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#include "txpool.hpp"

#include <algorithm>
#include <atomic>
#include <cstdio>
#include <filesystem>
#include <thread>

#include <catch2/catch_test_macros.hpp>

#include <nlohmann/json.hpp>

#include <evmone_precompiles/secp256k1.hpp>
#include <evmone_precompiles/sha256.hpp>

#include <zilk_core/core/chain/config.hpp>
#include <zilk_core/core/common/util.hpp>
#include <zilk_core/core/rlp/encode.hpp>
#include <zilk_core/core/types/block.hpp>
#include <zilk_core/core/types/transaction.hpp>
#include <zilk_core/node/diff_api.hpp>
#include <zilk_core/node/engine_api.hpp>
#include <zilk_core/node/http_server.hpp>
#include <zilk_core/node/pool_warm_dump.hpp>

using namespace zilkworm::host;
using namespace intx::literals;
using nlohmann::json;

namespace {

struct TempDb {
    std::filesystem::path path;
    TempDb() {
        static int seq = 0;
        path = std::filesystem::temp_directory_path() / ("z6m_txpool_" + std::to_string(seq++) + ".mdbx");
        cleanup();
    }
    ~TempDb() { cleanup(); }
    void cleanup() const {
        std::error_code ec;
        std::filesystem::remove(path, ec);
        std::filesystem::remove(path.string() + "-lck", ec);
    }
};

// EIP-1559 transactions on chain id 1 from one key (signed offline with
// Erigon's signer; see docs/host-exec/erigon/z6m-txsign). All send 1 wei to
// the zero address with 21000 gas; nonce and max fee vary.
evmc::address sender_of_key() {
    const auto b = silkworm::from_hex("a7dfe2b7137a111ca4a2d0f67f873b31a20bc645");
    evmc::address a{};
    std::memcpy(a.bytes, b->data(), 20);
    return a;
}

Bytes signed_tx(uint64_t nonce, uint64_t max_fee) {
    const char* hex = nullptr;
    if (nonce == 4 && max_fee == 100) hex = "02f862010401648252089400000000000000000000000000000000000000000180c080a0ab853cbcac9d5472c4cc266b0915d31f6af8405d6273d64821425e9694ec5863a02843c1ae78d5af3cda79730681cd8eb848748f22d7d89a50453c608f48728d84";
    if (nonce == 5 && max_fee == 100) hex = "02f862010501648252089400000000000000000000000000000000000000000180c001a0a995516e9a2d6c739df085ed47a33734f3434a766f2303939d1f1442c9a6f1a4a00256c047f894c9d2e2bf63bb04d9b64388fd60a89ae7821cfd563529a7a4e9eb";
    if (nonce == 6 && max_fee == 100) hex = "02f862010601648252089400000000000000000000000000000000000000000180c080a0f0168d8dece6e409d5dd38a1b1764381b07adcc726314970dca9edc311a83b9aa00f43eb5d7d803224df02f172e9755b8fed8b6186d4630e9a71ae3a3e953ec80d";
    if (nonce == 20 && max_fee == 100) hex = "02f862011401648252089400000000000000000000000000000000000000000180c080a0189c95ff8c5712cbb110689d52f2e704cc1be6f5d2b21591c114966dce65338ba05fdfe26893b22dbde51e4607b68404fdb4afce31b323e02c537c784cb6c631a6";
    if (nonce == 5 && max_fee == 105) hex = "02f862010501698252089400000000000000000000000000000000000000000180c080a08b8d6d3984e1f9c6dbadad0cd9a1b3e5b75ef7cfbc1a35ec25235da064e5140ca003f03d0b4bbf03fda6deff3d4d3ea62aeed9574f51820ec71fd731b551880e8d";
    if (nonce == 5 && max_fee == 120) hex = "02f862010501788252089400000000000000000000000000000000000000000180c001a0a0e7663c182da877ca31252c3d1732857b6288b07cd28292da5d7b69fa719db3a016d72ed2c3063766c0189f37dec0f0e1f5fa483e92cd4c01fbf04840be56fe5f";
    REQUIRE(hex != nullptr);
    return *silkworm::from_hex(hex);
}

// ---- signing for the tests that need transactions the fixtures above do not
// ---- have: any sender, nonce, fee and gas. A real secp256k1 signature (a
// ---- deterministic nonce, not RFC 6979), so the pool's own recovery finds the
// ---- sender it would find on the wire.

using Curve = evmone::crypto::secp256k1::Curve;
using Fr = Curve::Fr;

const evmone::crypto::secp256k1::AffinePoint& generator() {
    static const evmone::crypto::secp256k1::AffinePoint G{
        Curve::Fp{0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798_u256},
        Curve::Fp{0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8_u256}};
    return G;
}

struct Key {
    intx::uint256 d;
    evmc::address addr;

    //! A private key from a small integer: distinct seeds, distinct senders.
    explicit Key(uint64_t seed) {
        const std::string tag = "z6m txpool test key " + std::to_string(seed);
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

//! Fields a test varies; everything else is a 1 wei transfer to the zero address.
struct Spec {
    uint64_t nonce{0};
    intx::uint256 max_fee{100};
    intx::uint256 prio{1};
    uint64_t gas{21000};
    intx::uint256 value{1};
    uint64_t chain{1};
};

silkworm::Transaction tx_of(const Key& k, const Spec& s) {
    silkworm::Transaction tx;
    tx.type = silkworm::TransactionType::kDynamicFee;
    tx.chain_id = intx::uint256{s.chain};
    tx.nonce = s.nonce;
    tx.max_priority_fee_per_gas = s.prio;
    tx.max_fee_per_gas = s.max_fee;
    tx.gas_limit = s.gas;
    tx.to = evmc::address{};
    tx.value = s.value;
    k.sign(tx);
    return tx;
}

Bytes rlp_of(const silkworm::Transaction& tx) {
    Bytes b;
    silkworm::rlp::encode(b, tx, /*wrap_eip2718_into_string=*/false);
    return b;
}

TxPool::Submission sub(const Key& k, const Spec& s, uint64_t added_at = 0) {
    TxPool::Submission r;
    r.rlp = rlp_of(tx_of(k, s));
    r.added_at = added_at;
    return r;
}

//! A database at `head` with its header: what the pool reads to learn the
//! block gas limit and the fork.
struct Env {
    TempDb tmp;
    std::unique_ptr<HostDb> db;
    uint64_t head;

    explicit Env(uint64_t head_number = 100, uint64_t gas_limit = 30'000'000,
                 uint64_t timestamp = 1'780'000'000, bool with_header = true)
        : head{head_number} {
        HostDb::Options o{};
        o.map_size = 256ull << 20;
        auto d = HostDb::open(tmp.path, o);
        REQUIRE(d.has_value());
        db = std::move(*d);
        auto w = db->begin_write();
        REQUIRE(w.has_value());
        Meta m = db->get_meta(*w);
        m.chain_id = 1;
        m.head = head;
        REQUIRE(db->put_meta(*w, m).has_value());
        if (with_header) {
            silkworm::BlockHeader h;
            h.number = head;
            h.gas_limit = gas_limit;
            h.timestamp = timestamp;
            h.base_fee_per_gas = intx::uint256{10};
            h.withdrawals_root = evmc::bytes32{};
            h.blob_gas_used = 0;
            h.excess_blob_gas = 0;
            h.parent_beacon_block_root = evmc::bytes32{};
            h.requests_hash = evmc::bytes32{};
            Bytes rlp;
            silkworm::rlp::encode(rlp, h);
            REQUIRE(db->put_header(*w, head, rlp).has_value());
        }
        REQUIRE(w->commit().has_value());
    }

    //! The chain moves on (its header is not written: only the pool's sweep reads the head number).
    void set_head(uint64_t number) {
        auto w = db->begin_write();
        REQUIRE(w.has_value());
        Meta m = db->get_meta(*w);
        m.head = number;
        REQUIRE(db->put_meta(*w, m).has_value());
        REQUIRE(w->commit().has_value());
        head = number;
    }

    void fund(const evmc::address& a, uint64_t nonce = 0, intx::uint256 balance = intx::uint256{1} << 80) {
        auto w = db->begin_write();
        REQUIRE(w.has_value());
        AccountRow row{};
        row.nonce = nonce;
        row.balance = balance;
        REQUIRE(db->put_account(*w, a, row).has_value());
        REQUIRE(w->commit().has_value());
    }
};

//! The (sender, nonce) pairs of a to_warm answer, for comparing with what a
//! scenario expects.
std::vector<std::pair<evmc::address, uint64_t>> picked(const std::vector<std::shared_ptr<const TxPool::Entry>>& v) {
    std::vector<std::pair<evmc::address, uint64_t>> out;
    for (const auto& e : v) out.emplace_back(e->sender, e->nonce);
    return out;
}

using Picks = std::vector<std::pair<evmc::address, uint64_t>>;

// ---- blob transactions and their sidecars ----------------------------------

evmc::bytes32 versioned_hash_of(const Bytes& commitment) {
    evmc::bytes32 h{};
    evmone::crypto::sha256(reinterpret_cast<std::byte*>(h.bytes),
                           reinterpret_cast<const std::byte*>(commitment.data()), commitment.size());
    h.bytes[0] = 0x01;  // the KZG version
    return h;
}

//! A blob transaction with a sidecar that matches it. `per_blob` is 128 for the
//! Osaka wrapper (cell proofs), 1 for the one before. `tag` makes every byte of
//! content, and so every hash, differ between transactions.
struct BlobTx {
    Bytes rlp;
    TxPool::Sidecar sc;
    std::vector<evmc::bytes32> hashes;
    TxPool::Submission submission(uint64_t added_at = 0) const { return TxPool::Submission{rlp, sc, added_at}; }
    TxPool::Submission bare(uint64_t added_at = 0) const { return TxPool::Submission{rlp, std::nullopt, added_at}; }
};

BlobTx blob_tx(const Key& k, uint64_t nonce, size_t blobs, uint32_t per_blob, uint8_t tag, uint64_t max_fee = 100) {
    BlobTx out;
    silkworm::Transaction tx;
    tx.type = silkworm::TransactionType::kBlob;
    tx.chain_id = intx::uint256{1};
    tx.nonce = nonce;
    tx.max_priority_fee_per_gas = intx::uint256{1};
    tx.max_fee_per_gas = intx::uint256{max_fee};
    tx.gas_limit = 21000;
    tx.to = evmc::address{};
    tx.value = intx::uint256{0};
    tx.max_fee_per_blob_gas = intx::uint256{1000};
    for (size_t i = 0; i < blobs; ++i) {
        Bytes blob(TxPool::kBlobBytes, 0), commitment(TxPool::kKzgBytes, 0);
        for (size_t j = 0; j < blob.size(); ++j) blob[j] = static_cast<uint8_t>(tag * 7 + i * 13 + j);
        for (size_t j = 0; j < commitment.size(); ++j) commitment[j] = static_cast<uint8_t>(tag * 5 + i * 11 + j);
        tx.blob_versioned_hashes.push_back(versioned_hash_of(commitment));
        out.sc.blobs.push_back(std::move(blob));
        out.sc.commitments.push_back(std::move(commitment));
    }
    for (size_t i = 0; i < blobs * per_blob; ++i) {
        Bytes proof(TxPool::kKzgBytes, 0);
        proof[0] = tag;
        proof[1] = static_cast<uint8_t>(i / per_blob);  // its blob
        proof[2] = static_cast<uint8_t>(i % per_blob);  // its cell
        out.sc.proofs.push_back(std::move(proof));
    }
    k.sign(tx);
    out.rlp = rlp_of(tx);
    for (const evmc::bytes32& h : tx.blob_versioned_hashes) out.hashes.push_back(h);
    return out;
}

constexpr size_t kOneCellBlobBytes = TxPool::kBlobBytes + TxPool::kKzgBytes * (1 + TxPool::kCellsPerBlob);

std::string hex(const Bytes& b) { return "0x" + silkworm::to_hex(b); }
std::string hex(const evmc::bytes32& h) { return "0x" + silkworm::to_hex(silkworm::ByteView{h.bytes, 32}); }

}  // namespace

TEST_CASE("TxPool validates against state, replaces, and sweeps on blocks", "[node][txpool]") {
    TempDb t;
    HostDb::Options o{};
    o.map_size = 256ull << 20;
    auto db = HostDb::open(t.path, o);
    REQUIRE(db.has_value());
    const auto sender = sender_of_key();
    {
        auto w = (*db)->begin_write();
        REQUIRE(w.has_value());
        AccountRow row{};
        row.nonce = 5;
        row.balance = intx::uint256{1} << 64;
        REQUIRE((*db)->put_account(*w, sender, row).has_value());
        Meta m = (*db)->get_meta(*w);
        m.chain_id = 1;
        m.head = 100;
        REQUIRE((*db)->put_meta(*w, m).has_value());
        REQUIRE(w->commit().has_value());
    }

    TxPool pool{**db, TxPool::Config{.chain_id = 1, .max_txs = 10, .max_per_sender = 8}};

    // Nonce below the account's is stale; 5, 6 are fine; a gap beyond 8 is dropped.
    std::vector<TxPool::Submission> subs;
    subs.push_back({signed_tx(4, 100), std::nullopt});
    subs.push_back({signed_tx(5, 100), std::nullopt});
    subs.push_back({signed_tx(6, 100), std::nullopt});
    subs.push_back({signed_tx(20, 100), std::nullopt});
    CHECK(pool.add(subs) == 2);
    auto st = pool.stats();
    CHECK(st.pending == 2);
    CHECK(st.rejected == 2);

    // Same nonce, +5 % fee: rejected. +20 %: replaces.
    CHECK(pool.add({{signed_tx(5, 105), std::nullopt}}) == 0);
    CHECK(pool.add({{signed_tx(5, 120), std::nullopt}}) == 1);
    CHECK(pool.stats().pending == 2);
    CHECK(pool.stats().replaced == 1);

    // Warm set: nonce order within the sender; marking makes it empty for that head.
    auto warm = pool.to_warm(100, 10);
    REQUIRE(warm.size() == 2);
    CHECK(warm[0]->nonce == 5);
    CHECK(warm[1]->nonce == 6);
    pool.mark_warmed(warm, 100);
    CHECK(pool.to_warm(100, 10).empty());
    CHECK(pool.to_warm(101, 10).size() == 2);

    // Persistence: what is saved comes back, re-validated.
    {
        const auto file = t.path.string() + ".pool";
        REQUIRE(pool.save(file));
        TxPool again{**db, TxPool::Config{.chain_id = 1, .max_txs = 10, .max_per_sender = 8}};
        CHECK(again.load(file) == 2);
        CHECK(again.stats().pending == 2);
        std::error_code ec;
        std::filesystem::remove(file, ec);
    }

    // A block that includes nonce 5 and advances the account to nonce 7
    // removes the included one and the now-stale nonce 6.
    silkworm::Block blk;
    {
        silkworm::Transaction tx;
        Bytes rlp = signed_tx(5, 120);
        silkworm::ByteView v{rlp};
        REQUIRE(silkworm::rlp::decode_transaction(v, tx, silkworm::rlp::Eip2718Wrapping::kBoth,
                                                 silkworm::rlp::Leftover::kProhibit));
        blk.transactions.push_back(tx);
    }
    {
        auto w = (*db)->begin_write();
        REQUIRE(w.has_value());
        AccountRow row{};
        row.nonce = 7;
        row.balance = intx::uint256{1} << 64;
        REQUIRE((*db)->put_account(*w, sender, row).has_value());
        REQUIRE(w->commit().has_value());
    }
    pool.on_block(blk);
    st = pool.stats();
    CHECK(st.pending == 0);
    CHECK(st.included == 1);
    CHECK(st.stale == 1);
}

// --pool-senders: the front pass asks the pool for the sender of every hash it
// holds. The answer is a copy taken under the pool's lock: what the pool no longer
// holds -- replaced, included or evicted between the ask and the use -- is a miss,
// never a stale sender.
TEST_CASE("TxPool gives --pool-senders the sender per hash, and a miss for what it no longer holds",
          "[node][txpool][pipeline]") {
    Env env;
    const Key k{1};
    env.fund(k.addr);
    TxPool pool{*env.db, TxPool::Config{.chain_id = 1}};
    const auto tx = tx_of(k, Spec{.nonce = 0});
    const Bytes rlp = rlp_of(tx);
    const evmc::bytes32 h = tx.hash();
    REQUIRE(pool.add({{rlp, std::nullopt}}) == 1);

    std::vector<evmc::bytes32> ask{h};
    std::vector<evmc::address> snd;
    std::vector<uint8_t> held;
    CHECK(pool.senders_for(ask, snd, held) == 1);
    CHECK(held.at(0) == 1);
    CHECK(snd.at(0) == k.addr);
    CHECK(pool.senders_for({evmc::bytes32{}}, snd, held) == 0);  // not held: a miss
    CHECK(held.at(0) == 0);
    CHECK(evmc::is_zero(snd.at(0)));
    pool.forget_included({h});  // included by a block between the ask and the use
    CHECK(pool.senders_for(ask, snd, held) == 0);
    CHECK(held.at(0) == 0);

    // A replacement is a new hash: the old one misses, the new one answers.
    const auto newer = tx_of(k, Spec{.nonce = 0, .max_fee = 200});
    const evmc::bytes32 h_new = newer.hash();
    REQUIRE(pool.add({{rlp_of(newer), std::nullopt}}) == 1);
    CHECK(h_new != h);
    const std::vector<evmc::bytes32> both{h, h_new};
    CHECK(pool.senders_for(both, snd, held) == 1);
    CHECK(held.at(0) == 0);
    CHECK(held.at(1) == 1);
    CHECK(snd.at(1) == k.addr);

    // The feed's threads add, replace and drop while the driver asks: the pool's
    // lock orders them, and every answer is the sender of the bytes it asked by.
    std::atomic<bool> stop{false};
    std::thread feed{[&] {
        for (uint64_t nonce = 1; !stop.load(std::memory_order_relaxed); ++nonce) {
            const auto t = tx_of(k, Spec{.nonce = nonce % 32 + 1});
            (void)pool.add({{rlp_of(t), std::nullopt}});
            (void)pool.forget_included({t.hash()});
        }
    }};
    for (int i = 0; i < 2000; ++i) {
        (void)pool.senders_for(both, snd, held);
        for (size_t j = 0; j < held.size(); ++j) {
            if (held[j] != 0) CHECK(snd[j] == k.addr);
        }
    }
    stop.store(true, std::memory_order_relaxed);
    feed.join();
}

TEST_CASE("the test signer produces the sender the pool recovers", "[node][txpool]") {
    for (uint64_t seed : {1u, 2u, 3u, 77u}) {
        const Key k{seed};
        for (uint64_t nonce : {0u, 1u, 9u}) {
            auto tx = tx_of(k, Spec{.nonce = nonce, .max_fee = 100 + nonce});
            const auto got = tx.sender();
            REQUIRE(got.has_value());
            CHECK(*got == k.addr);
            // And again after a round trip through the wire encoding.
            silkworm::Transaction back;
            Bytes rlp = rlp_of(tx);
            silkworm::ByteView v{rlp};
            REQUIRE(silkworm::rlp::decode_transaction(v, back, silkworm::rlp::Eip2718Wrapping::kBoth,
                                                     silkworm::rlp::Leftover::kProhibit));
            REQUIRE(back.sender().has_value());
            CHECK(*back.sender() == k.addr);
        }
    }
    CHECK(Key{1}.addr != Key{2}.addr);
}

// ---------------------------------------------------------------------------
// to_warm: the order a builder would take senders in, and what a round holds.
// ---------------------------------------------------------------------------

TEST_CASE("to_warm: accepted within kFreshBlocks goes before older, whatever the tip", "[node][txpool][warm]") {
    Env env;  // head 100
    const Key stale{1}, fresh{2};
    env.fund(stale.addr);
    env.fund(fresh.addr);
    TxPool pool{*env.db, TxPool::Config{.chain_id = 1}};
    // `stale` pays a far higher tip but was accepted at block 60: 60 + 25 < 100.
    REQUIRE(pool.add({sub(stale, Spec{.max_fee = 100, .prio = 50}, 60),
                      sub(fresh, Spec{.max_fee = 100, .prio = 1}, 99)}) == 2);
    CHECK(picked(pool.to_warm(100, 10)) == Picks{{fresh.addr, 0}, {stale.addr, 0}});
    // At the edge: 75 + 25 == 100 is still fresh, 74 is not.
    TxPool edge{*env.db, TxPool::Config{.chain_id = 1}};
    REQUIRE(edge.add({sub(stale, Spec{.max_fee = 100, .prio = 50}, 74),
                      sub(fresh, Spec{.max_fee = 100, .prio = 1}, 75)}) == 2);
    CHECK(picked(edge.to_warm(100, 10)) == Picks{{fresh.addr, 0}, {stale.addr, 0}});
    // Both fresh: the tip decides.
    TxPool both{*env.db, TxPool::Config{.chain_id = 1}};
    REQUIRE(both.add({sub(stale, Spec{.max_fee = 100, .prio = 50}, 90),
                      sub(fresh, Spec{.max_fee = 100, .prio = 1}, 99)}) == 2);
    CHECK(picked(both.to_warm(100, 10)) == Picks{{stale.addr, 0}, {fresh.addr, 0}});
}

TEST_CASE("to_warm: senders go by effective tip against the base fee", "[node][txpool][warm]") {
    Env env;
    const Key x{1}, y{2}, z{3};
    for (const auto* k : {&x, &y, &z}) env.fund(k->addr);
    TxPool pool{*env.db, TxPool::Config{.chain_id = 1}};
    // x: min(40, 40 - base)   y: min(20, 100 - base)   z: min(1, 1000 - base)
    REQUIRE(pool.add({sub(x, Spec{.max_fee = 40, .prio = 40}, 99), sub(y, Spec{.max_fee = 100, .prio = 20}, 99),
                      sub(z, Spec{.max_fee = 1000, .prio = 1}, 99)}) == 3);
    // Base fee 0: the priority fee caps first for y and z, the fee cap does not bind x.
    CHECK(picked(pool.to_warm(100, 10, 0)) == Picks{{x.addr, 0}, {y.addr, 0}, {z.addr, 0}});
    // Base fee 30: x's tip falls to 10 and drops behind y's 20.
    CHECK(picked(pool.to_warm(100, 10, 30)) == Picks{{y.addr, 0}, {x.addr, 0}, {z.addr, 0}});
    // Equal tips: the later accepted goes first.
    TxPool tie{*env.db, TxPool::Config{.chain_id = 1}};
    REQUIRE(tie.add({sub(x, Spec{.max_fee = 100, .prio = 5}, 90), sub(y, Spec{.max_fee = 100, .prio = 5}, 95)}) == 2);
    CHECK(picked(tie.to_warm(100, 10, 0)) == Picks{{y.addr, 0}, {x.addr, 0}});
}

TEST_CASE("to_warm: a sender whose first transaction cannot pay the base fee is skipped", "[node][txpool][warm]") {
    Env env;
    const Key low{1}, ok{2}, tail{3}, late{4};
    for (const auto* k : {&low, &ok, &tail, &late}) env.fund(k->addr);
    TxPool pool{*env.db, TxPool::Config{.chain_id = 1}};
    REQUIRE(pool.add({sub(low, Spec{.nonce = 0, .max_fee = 9, .prio = 9}, 99),      // 9 < base fee 10
                      sub(ok, Spec{.nonce = 0, .max_fee = 100, .prio = 3}, 99),
                      // its first pays; a later nonce does not: still part of the chain
                      sub(tail, Spec{.nonce = 0, .max_fee = 100, .prio = 2}, 99),
                      sub(tail, Spec{.nonce = 1, .max_fee = 5, .prio = 2}, 99),
                      // its first cannot pay, a later one could: the whole sender waits
                      sub(late, Spec{.nonce = 0, .max_fee = 5, .prio = 5}, 99),
                      sub(late, Spec{.nonce = 1, .max_fee = 500, .prio = 5}, 99)}) == 6);
    CHECK(picked(pool.to_warm(100, 10, 10)) ==
          Picks{{ok.addr, 0}, {tail.addr, 0}, {tail.addr, 1}});
    // The fee skips, counted on the pool's Stats: `low` and `late` whole (their first
    // transaction cannot pay), `tail`'s second transaction on its own.
    CHECK(pool.stats().warm_skip_fee == 3);
    CHECK(pool.stats().warm_skip_fit == 0);
    // With no base fee nobody is filtered: `late` ranks by its best tip (5) and `low` by 9.
    const auto all = picked(pool.to_warm(100, 10, 0));
    CHECK(all.size() == 6);
    CHECK(all.front() == std::make_pair(low.addr, uint64_t{0}));
    // ...and with base fee 0 nothing new is counted.
    CHECK(pool.stats().warm_skip_fee == 3);
}

TEST_CASE("to_warm: chains a round leaves out for room are counted", "[node][txpool][warm]") {
    Env env;
    const Key a{1}, b{2};
    for (const auto* k : {&a, &b}) env.fund(k->addr);
    TxPool pool{*env.db, TxPool::Config{.chain_id = 1}};
    // a: a chain of 3, ranked first (the higher tip); b: a chain of 2.
    REQUIRE(pool.add({sub(a, Spec{.nonce = 0, .max_fee = 100, .prio = 2}, 99),
                      sub(a, Spec{.nonce = 1, .max_fee = 100, .prio = 2}, 99),
                      sub(a, Spec{.nonce = 2, .max_fee = 100, .prio = 2}, 99),
                      sub(b, Spec{.nonce = 0, .max_fee = 100, .prio = 1}, 99),
                      sub(b, Spec{.nonce = 1, .max_fee = 100, .prio = 1}, 99)}) == 5);
    // A round of 2: a's chain would never fit; b's does, and the round ends there.
    CHECK(picked(pool.to_warm(100, 2, 0)) == Picks{{b.addr, 0}, {b.addr, 1}});
    CHECK(pool.stats().warm_skip_fit == 1);
    // A round of 4: a fits, and b is what the round ran full on (counted); a round
    // that ends exactly full on a chain (a round of 3 here) counts nothing for the
    // chains it never reached.
    CHECK(picked(pool.to_warm(100, 4, 0)) == Picks{{a.addr, 0}, {a.addr, 1}, {a.addr, 2}});
    CHECK(pool.stats().warm_skip_fit == 2);
    // A round that holds both: nothing new to count.
    CHECK(pool.to_warm(100, 10, 0).size() == 5);
    CHECK(pool.stats().warm_skip_fit == 2);
    CHECK(pool.stats().warm_skip_fee == 0);
}

TEST_CASE("to_warm: --pool-warm-max-age leaves out what is older than the cap", "[node][txpool][warm]") {
    Env env;  // head 100
    const Key old_hi{1}, fresh_a{2}, fresh_b{3}, old_lo{4}, chain_s{5};
    for (const auto* k : {&old_hi, &fresh_a, &fresh_b, &old_lo, &chain_s}) env.fund(k->addr);
    TxPool pool{*env.db, TxPool::Config{.chain_id = 1}};
    REQUIRE(pool.add({sub(old_hi, Spec{.max_fee = 100, .prio = 50}, 40),   // age 60
                      sub(fresh_a, Spec{.max_fee = 100, .prio = 3}, 96),   // age 4: at the cap
                      sub(fresh_b, Spec{.max_fee = 100, .prio = 2}, 99),   // age 1
                      sub(old_lo, Spec{.max_fee = 100, .prio = 1}, 95),    // age 5: past it
                      // a chain whose first transaction is old, its second fresh
                      sub(chain_s, Spec{.nonce = 0, .max_fee = 100, .prio = 40}, 40),
                      sub(chain_s, Spec{.nonce = 1, .max_fee = 100, .prio = 1}, 99)}) == 6);
    // Flag off: the old high tips rank first and the budget (3) takes them.
    CHECK(picked(pool.to_warm(100, 3, 0)) == Picks{{chain_s.addr, 0}, {chain_s.addr, 1}, {fresh_a.addr, 0}});
    CHECK(pool.stats().warm_skip_age == 0);
    // max-age 4: the rank order is as before, the old ones left out of the result, and
    // the freed budget takes what ranked behind them. A chain's first cold entry past the
    // cap leaves out its later cold ones too: a lone later nonce cannot run.
    const TxPool::WarmPolicy age{.max_age = 4};
    const auto sel = pool.to_warm(100, 3, 0, age);
    CHECK(picked(sel) == Picks{{fresh_a.addr, 0}, {fresh_b.addr, 0}});
    for (const auto& e : sel) CHECK(e->added_at + 4 >= 100);  // every age <= 4
    CHECK(pool.stats().warm_skip_age == 4);                   // chain_s 0+1, then old_lo, old_hi
    // A round big enough for the whole pool: the old ones are left out and counted.
    CHECK(picked(pool.to_warm(100, 10, 0, age)) == Picks{{fresh_a.addr, 0}, {fresh_b.addr, 0}});
    CHECK(pool.stats().warm_skip_age == 8);                   // per call: chain_s 0+1, old_lo, old_hi
}

TEST_CASE("to_warm: a chain is warmed whole, up to its last cold transaction", "[node][txpool][warm]") {
    Env env;
    const Key s{1};
    env.fund(s.addr);
    TxPool pool{*env.db, TxPool::Config{.chain_id = 1}};
    std::vector<TxPool::Submission> subs;
    for (uint64_t n = 0; n < 4; ++n) subs.push_back(sub(s, Spec{.nonce = n}, 99));
    REQUIRE(pool.add(subs) == 4);

    auto all = pool.to_warm(100, 10);
    REQUIRE(all.size() == 4);
    for (size_t i = 0; i < 4; ++i) CHECK(all[i]->nonce == i);

    // The prefix 0..2 is warmed, nonce 3 is new: the round re-runs 0..3, because 3
    // does not execute without the ones before it.
    pool.mark_warmed({all[0], all[1], all[2]}, 100);
    auto again = pool.to_warm(100, 10);
    REQUIRE(again.size() == 4);
    CHECK(again[0]->nonce == 0);
    CHECK(again[3]->nonce == 3);

    // Only the middle one is cold: the chain ends there, the warmed tail is left out.
    TxPool mid{*env.db, TxPool::Config{.chain_id = 1}};
    REQUIRE(mid.add(subs) == 4);
    auto first = mid.to_warm(100, 10);
    mid.mark_warmed({first[0], first[2], first[3]}, 100);
    auto m = mid.to_warm(100, 10);
    REQUIRE(m.size() == 2);
    CHECK(m[0]->nonce == 0);
    CHECK(m[1]->nonce == 1);

    // Nothing cold, nothing due.
    mid.mark_warmed(first, 100);
    CHECK(mid.to_warm(100, 10).empty());
    // A new head makes everything cold again.
    CHECK(mid.to_warm(101, 10).size() == 4);
}

TEST_CASE("to_warm: a chain longer than max is skipped, one that only misses the room ends the round",
          "[node][txpool][warm]") {
    Env env;
    const Key a{1}, b{2}, c{3}, d{4}, e{5};
    for (const auto* k : {&a, &b, &c, &d, &e}) env.fund(k->addr);
    // Tips fix the order: a (50) > b (40) > c (30) > d (20) > e (10). All accepted at 99.
    auto chain_of = [](const Key& k, uint64_t len, uint64_t prio) {
        std::vector<TxPool::Submission> v;
        for (uint64_t n = 0; n < len; ++n) v.push_back(sub(k, Spec{.nonce = n, .max_fee = 100, .prio = prio}, 99));
        return v;
    };
    auto fill = [&](TxPool& p, std::initializer_list<std::pair<const Key*, uint64_t>> lens) {
        uint64_t prio = 50;
        for (const auto& [k, len] : lens) {
            REQUIRE(p.add(chain_of(*k, len, prio)) == len);
            prio -= 10;
        }
    };

    SECTION("a chain that can never fit a round of this size is passed over") {
        TxPool pool{*env.db, TxPool::Config{.chain_id = 1}};
        fill(pool, {{&a, 4}, {&b, 1}, {&c, 2}});
        // max 3: a needs 4, so it is skipped for good; b takes one, c's two fit exactly.
        CHECK(picked(pool.to_warm(100, 3)) == Picks{{b.addr, 0}, {c.addr, 0}, {c.addr, 1}});
        // max 4: a fits and fills the round alone.
        CHECK(picked(pool.to_warm(100, 4)) ==
              Picks{{a.addr, 0}, {a.addr, 1}, {a.addr, 2}, {a.addr, 3}});
        // max 2: only b and (the chain of 2) c can ever fit; b first, then c does not
        // fit the one slot left, so the round ends with b alone.
        CHECK(picked(pool.to_warm(100, 2)) == Picks{{b.addr, 0}});
    }

    SECTION("a chain that fits a round but not what is left of this one ends the round") {
        TxPool pool{*env.db, TxPool::Config{.chain_id = 1}};
        fill(pool, {{&a, 1}, {&b, 2}, {&c, 2}, {&d, 1}});
        // max 4: a (1) and b (2) = 3; c needs 2 more and would make 5: the round
        // ends here, and d (1), which would fit, waits for the next round so that
        // the order a builder takes is kept.
        CHECK(picked(pool.to_warm(100, 4)) == Picks{{a.addr, 0}, {b.addr, 0}, {b.addr, 1}});
        // Once those are marked, the next round starts with c.
        auto first = pool.to_warm(100, 4);
        pool.mark_warmed(first, 100);
        CHECK(picked(pool.to_warm(100, 4)) == Picks{{c.addr, 0}, {c.addr, 1}, {d.addr, 0}});
    }

    SECTION("a round is as full as max allows, and a smaller pool returns what it has") {
        TxPool pool{*env.db, TxPool::Config{.chain_id = 1}};
        fill(pool, {{&a, 1}, {&b, 1}});
        CHECK(pool.to_warm(100, 2).size() == 2);
        CHECK(pool.to_warm(100, 1).size() == 1);
        CHECK(pool.to_warm(100, 100).size() == 2);
        CHECK(pool.to_warm(100, 0).empty());
    }
}

// ---------------------------------------------------------------------------
// Admission: what no block could hold, and costs that wrap.
// ---------------------------------------------------------------------------

TEST_CASE("TxPool does not let a wrapped cost afford anything", "[node][txpool][validate]") {
    Env env;  // head 100, block gas limit 30 M, Osaka
    const Key k{1};
    TxPool pool{*env.db, TxPool::Config{.chain_id = 1}};

    // 2^232 * 2^24 is 2^256: 0 in 256-bit arithmetic, so an account that does not
    // exist (balance 0) "could pay" a transfer of nothing at that price. Gas 2^24 is
    // within the block's limit and Osaka's per-transaction cap, so nothing but the
    // cost check stands in the way.
    CHECK(pool.add({sub(k, Spec{.max_fee = intx::uint256{1} << 232, .prio = 1, .gas = 1u << 24, .value = 0})}) == 0);
    CHECK(pool.stats().r_balance == 1);
    CHECK(pool.stats().pending == 0);

    // Without the wrap it is plainly unaffordable: 2^200 * 2^24 against a balance of 2^64.
    env.fund(k.addr, 0, intx::uint256{1} << 64);
    CHECK(pool.add({sub(k, Spec{.max_fee = intx::uint256{1} << 200, .prio = 1, .gas = 1u << 24})}) == 0);
    CHECK(pool.stats().r_balance == 2);

    // The cost with the value, exactly: 100 * 21000 + 1 = 2,100,001.
    const evmc::address payer = Key{2}.addr;
    env.fund(payer, 0, intx::uint256{2'100'000});
    CHECK(pool.add({sub(Key{2}, Spec{})}) == 0);  // one wei short
    CHECK(pool.stats().r_balance == 3);
    env.fund(payer, 0, intx::uint256{2'100'001});
    CHECK(pool.add({sub(Key{2}, Spec{})}) == 1);
}

TEST_CASE("TxPool's own cost check does not wrap either, when the fork rules are not known",
          "[node][txpool][validate]") {
    // The fork rules refuse a cost beyond 256 bits too, but only with a header and a
    // known chain; without them the balance check is all there is.
    const Key k{1};
    const Spec wrap{.max_fee = intx::uint256{1} << 232, .prio = 1, .gas = 1u << 24, .value = 0};
    SECTION("no header") {
        Env env{100, 0, 0, /*with_header=*/false};
        TxPool pool{*env.db, TxPool::Config{.chain_id = 1}};
        CHECK(pool.add({sub(k, wrap)}) == 0);
        CHECK(pool.stats().r_balance == 1);
        env.fund(k.addr, 0, intx::uint256{1} << 200);
        CHECK(pool.add({sub(k, wrap)}) == 0);  // the true cost, 2^256, is beyond any balance
        CHECK(pool.stats().r_balance == 2);
    }
    SECTION("a chain that is not known") {
        Env env;
        TxPool pool{*env.db, TxPool::Config{.chain_id = 4242}};
        Spec other = wrap;
        other.chain = 4242;
        CHECK(pool.add({sub(k, other)}) == 0);
        CHECK(pool.stats().r_balance == 1);
        // And an ordinary transaction of that chain is fine.
        env.fund(k.addr);
        CHECK(pool.add({sub(k, Spec{.nonce = 0, .chain = 4242})}) == 1);
    }
}

TEST_CASE("TxPool refuses a gas limit the head's block could not hold", "[node][txpool][validate]") {
    SECTION("2^62 gas with a balance that covers it") {
        // Not a wrap at all: a sender with a few ETH. The pool runs a transaction for
        // as much gas as it declares, and nothing else bounds the run.
        Env env;
        const Key k{1};
        env.fund(k.addr, 0, intx::uint256{1} << 100);
        TxPool pool{*env.db, TxPool::Config{.chain_id = 1}};
        CHECK(pool.add({sub(k, Spec{.max_fee = 1, .prio = 1, .gas = uint64_t{1} << 62})}) == 0);
        CHECK(pool.stats().r_invalid == 1);
        CHECK(pool.stats().pending == 0);
    }
    SECTION("2^255 fee cap, 2^62 gas, no account") {
        Env env;
        const Key k{1};
        TxPool pool{*env.db, TxPool::Config{.chain_id = 1}};
        CHECK(pool.add({sub(k, Spec{.max_fee = intx::uint256{1} << 255, .prio = intx::uint256{1} << 255,
                                    .gas = uint64_t{1} << 62, .value = 0})}) == 0);
        CHECK(pool.stats().rejected == 1);
        CHECK(pool.to_warm(100, 10).empty());
    }
    SECTION("the block gas limit is the bound") {
        Env env{100, 10'000'000};  // below Osaka's 2^24 cap, so the block limit is what binds
        const Key k{1};
        env.fund(k.addr);
        TxPool pool{*env.db, TxPool::Config{.chain_id = 1}};
        CHECK(pool.add({sub(k, Spec{.nonce = 0, .gas = 10'000'000})}) == 1);
        CHECK(pool.add({sub(k, Spec{.nonce = 1, .gas = 10'000'001})}) == 0);
        CHECK(pool.stats().r_invalid == 1);
    }
    SECTION("Osaka caps one transaction at 2^24 whatever the block holds") {
        Env env;  // 30 M
        const Key k{1};
        env.fund(k.addr);
        TxPool pool{*env.db, TxPool::Config{.chain_id = 1}};
        CHECK(pool.add({sub(k, Spec{.nonce = 0, .gas = 1u << 24})}) == 1);
        CHECK(pool.add({sub(k, Spec{.nonce = 1, .gas = (1u << 24) + 1})}) == 0);
        CHECK(pool.stats().r_invalid == 1);
    }
    SECTION("without the head's header, 2^24 is the bound") {
        Env env{100, 0, 0, /*with_header=*/false};
        const Key k{1};
        env.fund(k.addr);
        TxPool pool{*env.db, TxPool::Config{.chain_id = 1}};
        CHECK(pool.add({sub(k, Spec{.nonce = 0, .gas = 1u << 24})}) == 1);
        CHECK(pool.add({sub(k, Spec{.nonce = 1, .gas = (1u << 24) + 1}), sub(k, Spec{.nonce = 2, .gas = 1ull << 62})}) == 0);
        CHECK(pool.stats().r_invalid == 2);
    }
    SECTION("a chain whose rules are not known still has the block's limit") {
        Env env{100, 10'000'000};
        const Key k{1};
        env.fund(k.addr);
        TxPool pool{*env.db, TxPool::Config{.chain_id = 4242}};
        CHECK(pool.add({sub(k, Spec{.nonce = 0, .gas = 10'000'000, .chain = 4242})}) == 1);
        CHECK(pool.add({sub(k, Spec{.nonce = 1, .gas = 10'000'001, .chain = 4242})}) == 0);
        CHECK(pool.stats().r_invalid == 1);
    }
}

TEST_CASE("TxPool applies the head's fork rules before it recovers a signature", "[node][txpool][validate]") {
    Env env;
    const Key k{1};
    env.fund(k.addr);
    TxPool pool{*env.db, TxPool::Config{.chain_id = 1, .max_per_sender = 8}};
    // Below the intrinsic gas of a transfer.
    CHECK(pool.add({sub(k, Spec{.nonce = 0, .gas = 20999})}) == 0);
    // A priority fee above the fee cap is invalid in a block.
    CHECK(pool.add({sub(k, Spec{.nonce = 0, .max_fee = 100, .prio = 101})}) == 0);
    CHECK(pool.stats().r_invalid == 2);
    CHECK(pool.stats().r_sig == 0);
    // And both fit, once they are right.
    CHECK(pool.add({sub(k, Spec{.nonce = 0, .gas = 21000}), sub(k, Spec{.nonce = 1, .max_fee = 100, .prio = 100})}) == 2);

    // A transaction larger than the pool takes: to the byte.
    const size_t plain = rlp_of(tx_of(k, Spec{.nonce = 0})).size();
    TxPool fits{*env.db, TxPool::Config{.chain_id = 1, .max_tx_bytes = plain}};
    CHECK(fits.add({sub(k, Spec{.nonce = 0})}) == 1);
    TxPool short_by_one{*env.db, TxPool::Config{.chain_id = 1, .max_tx_bytes = plain - 1}};
    CHECK(short_by_one.add({sub(k, Spec{.nonce = 0})}) == 0);
    CHECK(short_by_one.stats().r_invalid == 1);
    auto big = tx_of(k, Spec{.nonce = 0, .gas = 100000});
    big.set_data(Bytes(200, 0x01));
    k.sign(big);
    CHECK(fits.add({TxPool::Submission{rlp_of(big), std::nullopt, 0}}) == 0);
    CHECK(fits.stats().r_invalid == 1);
}

// ---------------------------------------------------------------------------
// Blob sidecars: what the pool keeps, and how much.
// ---------------------------------------------------------------------------

TEST_CASE("TxPool keeps a blob sidecar whole, with cell proofs or with blob proofs", "[node][txpool][blobs]") {
    Env env;
    const Key k{1};
    env.fund(k.addr);
    TxPool pool{*env.db, TxPool::Config{.chain_id = 1}};

    SECTION("128 cell proofs per blob (devp2p wrapper version 1)") {
        const auto b = blob_tx(k, 0, 2, TxPool::kCellsPerBlob, 1);
        REQUIRE(pool.add({b.submission()}) == 1);
        for (size_t i = 0; i < 2; ++i) {
            const auto ref = pool.blob(b.hashes[i]);
            REQUIRE(ref.has_value());
            CHECK(ref->cell_proofs());
            CHECK(ref->blob() == b.sc.blobs[i]);
            CHECK(ref->commitment() == b.sc.commitments[i]);
            REQUIRE(ref->proofs().size() == TxPool::kCellsPerBlob);
            // This blob's own 128, in cell order: not the first N of the whole list.
            CHECK(std::equal(ref->proofs().begin(), ref->proofs().end(),
                             b.sc.proofs.begin() + static_cast<std::ptrdiff_t>(i * TxPool::kCellsPerBlob)));
        }
        CHECK(pool.stats().blobs == 2);
        CHECK(pool.stats().sidecar_bytes == 2 * kOneCellBlobBytes);
    }
    SECTION("one blob proof per blob (before Osaka)") {
        const auto b = blob_tx(k, 0, 3, 1, 2);
        REQUIRE(pool.add({b.submission()}) == 1);
        for (size_t i = 0; i < 3; ++i) {
            const auto ref = pool.blob(b.hashes[i]);
            REQUIRE(ref.has_value());
            CHECK_FALSE(ref->cell_proofs());
            REQUIRE(ref->proofs().size() == 1);
            CHECK(ref->proofs()[0] == b.sc.proofs[i]);
        }
    }
    SECTION("a blob transaction that arrives without a sidecar is kept without one") {
        const auto b = blob_tx(k, 0, 1, TxPool::kCellsPerBlob, 3);
        REQUIRE(pool.add({b.bare()}) == 1);
        CHECK(pool.stats().pending == 1);
        CHECK(pool.stats().blobs == 0);
        CHECK_FALSE(pool.blob(b.hashes[0]).has_value());
    }
    SECTION("6 blobs, the most a transaction may carry since Osaka; 7 is refused") {
        REQUIRE(pool.add({blob_tx(k, 0, 6, TxPool::kCellsPerBlob, 4).submission()}) == 1);
        CHECK(pool.add({blob_tx(k, 1, 7, TxPool::kCellsPerBlob, 5).submission()}) == 0);
        CHECK(pool.stats().r_invalid == 1);
        // More than any chain z6m follows has allowed is refused before the fork rules.
        CHECK(pool.add({blob_tx(k, 1, 10, 1, 6).submission()}) == 0);
        CHECK(pool.stats().r_invalid == 2);
    }
}

TEST_CASE("TxPool refuses a blob transaction whose sidecar does not match it", "[node][txpool][blobs]") {
    Env env;
    const Key k{1};
    env.fund(k.addr);
    TxPool pool{*env.db, TxPool::Config{.chain_id = 1}};
    const auto honest = blob_tx(k, 0, 2, TxPool::kCellsPerBlob, 1);

    // Each mutation breaks one rule; the transaction is refused whole, and the
    // honest copy that follows is accepted -- a bad one must not shadow it.
    uint64_t refused = 0;
    auto bad = [&](const char* what, auto mutate) {
        INFO(what);
        auto b = honest;
        mutate(b.sc);
        CHECK(pool.add({TxPool::Submission{b.rlp, b.sc, 0}}) == 0);
        CHECK(pool.stats().r_sidecar == ++refused);
        CHECK(pool.stats().pending == 0);
        CHECK(pool.stats().blobs == 0);
    };
    using Sc = TxPool::Sidecar;
    bad("a commitment that does not hash to the versioned hash", [](Sc& s) { s.commitments[1][5] ^= 1; });
    bad("commitments swapped", [](Sc& s) { std::swap(s.commitments[0], s.commitments[1]); });
    bad("a blob one byte short", [](Sc& s) { s.blobs[0].pop_back(); });
    bad("a blob one byte long", [](Sc& s) { s.blobs[1].push_back(0); });
    bad("a commitment of 47 bytes", [](Sc& s) { s.commitments[0].pop_back(); });
    bad("a proof of 47 bytes", [](Sc& s) { s.proofs[77].pop_back(); });
    bad("a proof of 49 bytes", [](Sc& s) { s.proofs[0].push_back(0); });
    bad("one blob too few", [](Sc& s) { s.blobs.pop_back(); });
    bad("one blob too many", [](Sc& s) { s.blobs.push_back(s.blobs[0]); });
    bad("one commitment too few", [](Sc& s) { s.commitments.pop_back(); });
    bad("one commitment too many", [](Sc& s) { s.commitments.push_back(s.commitments[0]); });
    bad("no proofs", [](Sc& s) { s.proofs.clear(); });
    bad("one proof short of 2 x 128", [](Sc& s) { s.proofs.pop_back(); });
    bad("one proof over 2 x 128", [](Sc& s) { s.proofs.push_back(s.proofs[0]); });
    bad("3 proofs, neither 2 nor 256", [](Sc& s) { s.proofs.resize(3); });
    bad("2 x 127 proofs", [](Sc& s) { s.proofs.resize(254); });

    // A sidecar on a transaction that is not a blob transaction.
    {
        const auto plain = sub(k, Spec{.nonce = 0});
        TxPool::Submission with{plain.rlp, honest.sc, 0};
        CHECK(pool.add({with}) == 0);
        CHECK(pool.stats().r_sidecar == ++refused);
    }
    // A sidecar for another transaction's blobs.
    {
        const auto other = blob_tx(k, 0, 2, TxPool::kCellsPerBlob, 9);
        CHECK(pool.add({TxPool::Submission{honest.rlp, other.sc, 0}}) == 0);
        CHECK(pool.stats().r_sidecar == ++refused);
    }
    CHECK(pool.stats().pending == 0);

    REQUIRE(pool.add({honest.submission()}) == 1);
    CHECK(pool.stats().blobs == 2);
    CHECK(pool.blob(honest.hashes[0]).has_value());
}

TEST_CASE("TxPool bounds blob sidecars by bytes and per sender, oldest first", "[node][txpool][blobs]") {
    Env env;
    const Key a{1}, b{2}, c{3}, d{4};
    for (const auto* k : {&a, &b, &c, &d}) env.fund(k->addr);

    SECTION("the byte budget evicts the oldest blob transactions, whole") {
        TxPool pool{*env.db, TxPool::Config{.chain_id = 1, .max_sidecar_bytes = 2 * kOneCellBlobBytes + 10}};
        const auto ta = blob_tx(a, 0, 1, TxPool::kCellsPerBlob, 1), tb = blob_tx(b, 0, 1, TxPool::kCellsPerBlob, 2),
                   tc = blob_tx(c, 0, 1, TxPool::kCellsPerBlob, 3), td = blob_tx(d, 0, 1, TxPool::kCellsPerBlob, 4);
        // One batch, accepted at blocks 90, 91, 92: the third pushes the first out.
        REQUIRE(pool.add({ta.submission(90), tb.submission(91), tc.submission(92)}) == 3);
        auto st = pool.stats();
        CHECK(st.evicted == 1);
        CHECK(st.pending == 2);
        CHECK(st.sidecar_bytes == 2 * kOneCellBlobBytes);
        CHECK_FALSE(pool.blob(ta.hashes[0]).has_value());
        CHECK(pool.blob(tb.hashes[0]).has_value());
        CHECK(pool.blob(tc.hashes[0]).has_value());
        // The next one pushes out the oldest of what is left. A plain transaction
        // from the same account is not touched by the budget.
        REQUIRE(pool.add({td.submission(93), sub(d, Spec{.nonce = 1}, 50)}) == 2);
        st = pool.stats();
        CHECK(st.evicted == 2);
        CHECK(st.sidecar_bytes == 2 * kOneCellBlobBytes);
        CHECK_FALSE(pool.blob(tb.hashes[0]).has_value());
        CHECK(pool.blob(td.hashes[0]).has_value());
        CHECK(st.pending == 3);
    }

    SECTION("a sender holds only so many blob transactions") {
        TxPool pool{*env.db, TxPool::Config{.chain_id = 1, .max_blob_txs_per_sender = 2}};
        REQUIRE(pool.add({blob_tx(a, 0, 1, 128, 1).submission(), blob_tx(a, 1, 1, 128, 2).submission()}) == 2);
        CHECK(pool.add({blob_tx(a, 2, 1, 128, 3).submission()}) == 0);
        CHECK(pool.stats().r_limit == 1);
        // Plain transactions are not blob transactions.
        CHECK(pool.add({sub(a, Spec{.nonce = 2})}) == 1);
        // A replacement does not count the transaction it replaces.
        const auto bump = blob_tx(a, 1, 1, 128, 4, /*max_fee=*/120);
        CHECK(pool.add({bump.submission()}) == 1);
        CHECK(pool.stats().replaced == 1);
        CHECK(pool.stats().r_limit == 1);
        // Other senders are unaffected.
        CHECK(pool.add({blob_tx(b, 0, 1, 128, 5).submission()}) == 1);
    }
}

TEST_CASE("TxPool replaces a blob transaction without losing track of its blobs", "[node][txpool][blobs]") {
    Env env;
    const Key k{1};
    env.fund(k.addr);
    TxPool pool{*env.db, TxPool::Config{.chain_id = 1}};

    const auto first = blob_tx(k, 0, 2, TxPool::kCellsPerBlob, 1, 100);
    REQUIRE(pool.add({first.submission()}) == 1);
    REQUIRE(pool.blob(first.hashes[1]).has_value());

    // Same sender and nonce, other blobs, +20 %: the first goes and takes its blobs
    // with it, the second's are served.
    const auto second = blob_tx(k, 0, 2, TxPool::kCellsPerBlob, 2, 120);
    REQUIRE(pool.add({second.submission()}) == 1);
    CHECK(pool.stats().replaced == 1);
    CHECK(pool.stats().pending == 1);
    CHECK(pool.stats().blobs == 2);
    CHECK(pool.stats().sidecar_bytes == 2 * kOneCellBlobBytes);
    CHECK_FALSE(pool.blob(first.hashes[0]).has_value());
    CHECK_FALSE(pool.blob(first.hashes[1]).has_value());
    REQUIRE(pool.blob(second.hashes[0]).has_value());
    CHECK(pool.blob(second.hashes[0])->blob() == second.sc.blobs[0]);

    // Same blobs again at a higher price (a resend): they are still served afterwards.
    const auto third = blob_tx(k, 0, 2, TxPool::kCellsPerBlob, 2, 150);
    REQUIRE(pool.add({third.submission()}) == 1);
    CHECK(pool.stats().replaced == 2);
    CHECK(pool.stats().blobs == 2);
    CHECK(pool.stats().sidecar_bytes == 2 * kOneCellBlobBytes);
    CHECK(pool.blob(second.hashes[0]).has_value());
    CHECK(pool.blob(second.hashes[1]).has_value());

    // A blob handed out stays readable after the pool lets its transaction go.
    auto held = pool.blob(third.hashes[0]);
    REQUIRE(held.has_value());
    const auto fourth = blob_tx(k, 0, 1, TxPool::kCellsPerBlob, 7, 200);
    REQUIRE(pool.add({fourth.submission()}) == 1);
    CHECK_FALSE(pool.blob(third.hashes[0]).has_value());
    CHECK(held->blob() == third.sc.blobs[0]);
    CHECK(held->proofs().size() == TxPool::kCellsPerBlob);
}

// ---------------------------------------------------------------------------
// Eviction, expiry and the rolling nonce re-check.
// ---------------------------------------------------------------------------

TEST_CASE("TxPool evicts the oldest first, then the cheapest, higher nonces before lower", "[node][txpool]") {
    Env env;
    const Key a{1}, b{2};
    env.fund(a.addr);
    env.fund(b.addr);
    const bool a_first = a.addr < b.addr;
    const Key& lo = a_first ? a : b;
    const Key& hi = a_first ? b : a;

    SECTION("equal age and fee: the lower address's higher nonce goes first") {
        TxPool pool{*env.db, TxPool::Config{.chain_id = 1, .max_txs = 3}};
        REQUIRE(pool.add({sub(lo, Spec{.nonce = 0}, 99), sub(lo, Spec{.nonce = 1}, 99), sub(hi, Spec{.nonce = 0}, 99),
                          sub(hi, Spec{.nonce = 1}, 99)}) == 4);
        CHECK(pool.stats().evicted == 1);
        CHECK(picked(pool.to_warm(100, 10)).size() == 3);
        std::vector<std::pair<evmc::address, uint64_t>> want{{lo.addr, 0}, {hi.addr, 0}, {hi.addr, 1}};
        auto got = picked(pool.to_warm(100, 10));
        std::sort(got.begin(), got.end());
        std::sort(want.begin(), want.end());
        CHECK(got == want);
    }
    SECTION("the oldest goes before the cheapest") {
        TxPool pool{*env.db, TxPool::Config{.chain_id = 1, .max_txs = 1}};
        REQUIRE(pool.add({sub(a, Spec{.max_fee = 1000}, 50), sub(b, Spec{.max_fee = 100}, 99)}) == 2);
        CHECK(pool.stats().evicted == 1);
        CHECK(picked(pool.to_warm(100, 10)) == Picks{{b.addr, 0}});
    }
    SECTION("the cheaper goes first among equals in age") {
        TxPool pool{*env.db, TxPool::Config{.chain_id = 1, .max_txs = 1}};
        REQUIRE(pool.add({sub(a, Spec{.max_fee = 1000}, 99), sub(b, Spec{.max_fee = 100}, 99)}) == 2);
        CHECK(picked(pool.to_warm(100, 10)) == Picks{{a.addr, 0}});
    }
    SECTION("a replaced transaction's slot is its replacement's") {
        TxPool pool{*env.db, TxPool::Config{.chain_id = 1, .max_txs = 2}};
        REQUIRE(pool.add({sub(a, Spec{.max_fee = 100}, 90), sub(b, Spec{.max_fee = 100}, 91)}) == 2);
        REQUIRE(pool.add({sub(a, Spec{.max_fee = 200}, 95)}) == 1);  // a's, now accepted at 95
        REQUIRE(pool.add({sub(b, Spec{.nonce = 1}, 96)}) == 1);      // over the cap: b's oldest goes
        CHECK(pool.stats().evicted == 1);
        CHECK(picked(pool.to_warm(100, 10, 0)).size() == 2);
    }
}

TEST_CASE("TxPool sweep expires by age and re-checks every sender's nonce now and then", "[node][txpool]") {
    Env env;
    std::vector<Key> keys;
    for (uint64_t i = 1; i <= 8; ++i) {
        keys.emplace_back(i);
        env.fund(keys.back().addr);
    }

    SECTION("age") {
        TxPool pool{*env.db, TxPool::Config{.chain_id = 1, .max_age_blocks = 10, .revalidate_every = 0}};
        REQUIRE(pool.add({sub(keys[0], Spec{}, 50), sub(keys[1], Spec{}, 90), sub(keys[2], Spec{}, 95)}) == 3);
        pool.sweep();  // head 100: below 90 is too old
        CHECK(pool.stats().expired == 1);
        CHECK(pool.stats().pending == 2);
    }

    SECTION("nonces that moved without the pool seeing the transaction") {
        TxPool pool{*env.db, TxPool::Config{.chain_id = 1, .revalidate_every = 4}};
        std::vector<TxPool::Submission> subs;
        for (const auto& k : keys) subs.push_back(sub(k, Spec{}, 99));
        REQUIRE(pool.add(subs) == 8);
        for (const auto& k : keys) env.fund(k.addr, 1);  // each sender's nonce is now 1
        // The first sweep (a restart's, after blocks the pool never saw) reads every sender.
        pool.sweep();
        CHECK(pool.stats().stale == 8);
        CHECK(pool.stats().pending == 0);

        // Then every revalidate_every blocks, not at every sweep.
        REQUIRE(pool.add({sub(keys[0], Spec{.nonce = 1}, 99), sub(keys[1], Spec{.nonce = 1}, 99)}) == 2);
        env.fund(keys[0].addr, 2);
        env.fund(keys[1].addr, 2);
        pool.sweep();
        CHECK(pool.stats().stale == 8);  // same head: not due
        env.set_head(103);
        pool.sweep();
        CHECK(pool.stats().stale == 8);  // 3 blocks on: not due
        env.set_head(104);
        pool.sweep();
        CHECK(pool.stats().stale == 10);
        CHECK(pool.stats().pending == 0);
    }

    SECTION("no re-check of untouched senders when it is off") {
        TxPool pool{*env.db, TxPool::Config{.chain_id = 1, .revalidate_every = 0}};
        REQUIRE(pool.add({sub(keys[0], Spec{}, 99)}) == 1);
        env.fund(keys[0].addr, 1);
        pool.sweep();
        CHECK(pool.stats().stale == 0);
    }

    SECTION("a block's senders are re-read at once, between re-checks") {
        TxPool pool{*env.db, TxPool::Config{.chain_id = 1, .revalidate_every = 64}};
        pool.sweep();  // the first one is the full pass; none is due again for 64 blocks
        REQUIRE(pool.add({sub(keys[0], Spec{.nonce = 0}, 99), sub(keys[0], Spec{.nonce = 1}, 99),
                          sub(keys[1], Spec{.nonce = 0}, 99)}) == 3);
        env.fund(keys[0].addr, 2);
        env.fund(keys[1].addr, 1);  // moved, but no block of this pool's touched it
        silkworm::Block blk;
        blk.transactions.push_back(tx_of(keys[0], Spec{.nonce = 1}));
        pool.on_block(blk);
        CHECK(pool.stats().included == 1);
        CHECK(pool.stats().stale == 1);    // keys[0]'s nonce 0
        CHECK(pool.stats().pending == 1);  // keys[1] waits for the next full check
    }
}

TEST_CASE("TxPool note_block drops what a block included and names what was already warm", "[node][txpool]") {
    Env env;
    const Key a{1}, b{2};
    env.fund(a.addr);
    env.fund(b.addr);
    TxPool pool{*env.db, TxPool::Config{.chain_id = 1}};
    const auto blob = blob_tx(b, 0, 1, TxPool::kCellsPerBlob, 1);
    REQUIRE(pool.add({sub(a, Spec{.nonce = 0}, 99), sub(a, Spec{.nonce = 1}, 99), sub(a, Spec{.nonce = 2}, 99),
                      blob.submission(99)}) == 4);
    // nonces 0 and 1 of `a` were pre-executed on head 100; nonce 2 and the blob transaction were not.
    std::vector<std::shared_ptr<const TxPool::Entry>> done;
    for (const auto& e : pool.to_warm(100, 10)) {
        if (e->sender == a.addr && e->nonce < 2) done.push_back(e);
    }
    REQUIRE(done.size() == 2);
    pool.mark_warmed(done, 100);

    silkworm::Block blk;
    const auto t0 = tx_of(a, Spec{.nonce = 0}), t2 = tx_of(a, Spec{.nonce = 2});
    blk.transactions = {t0, t2};
    // The block's copy of a blob transaction is the same transaction without its sidecar.
    silkworm::Transaction blob_in_block;
    {
        Bytes rlp = blob.rlp;
        silkworm::ByteView v{rlp};
        REQUIRE(silkworm::rlp::decode_transaction(v, blob_in_block, silkworm::rlp::Eip2718Wrapping::kBoth,
                                                 silkworm::rlp::Leftover::kProhibit));
    }
    blk.transactions.push_back(blob_in_block);
    std::vector<evmc::bytes32> warmed;
    CHECK(pool.note_block(blk, 100, &warmed) == 3);
    REQUIRE(warmed.size() == 1);  // t0 only: t2 was held but cold, the blob transaction too
    CHECK(warmed[0] == t0.hash());
    CHECK(pool.stats().included == 3);
    CHECK(pool.stats().pending == 1);  // a's nonce 1
    CHECK(pool.stats().blobs == 0);    // the included blob transaction took its blob with it
    CHECK_FALSE(pool.blob(blob.hashes[0]).has_value());
    CHECK(pool.stats().sidecar_bytes == 0);
    // Not held: not counted, not listed.
    silkworm::Block other;
    other.transactions = {tx_of(b, Spec{.nonce = 7})};
    warmed.clear();
    CHECK(pool.note_block(other, 100, &warmed) == 0);
    CHECK(warmed.empty());
}

TEST_CASE("TxPool stamp_block helps a block without taking its transactions; forget_included does",
          "[node][txpool]") {
    Env env;
    const Key a{1};
    env.fund(a.addr);
    TxPool pool{*env.db, TxPool::Config{.chain_id = 1}};
    REQUIRE(pool.add({sub(a, Spec{.nonce = 0}, 99), sub(a, Spec{.nonce = 1}, 99)}) == 2);
    std::vector<std::shared_ptr<const TxPool::Entry>> done;
    for (const auto& e : pool.to_warm(100, 10)) {
        if (e->nonce == 0) done.push_back(e);
    }
    REQUIRE(done.size() == 1);
    pool.mark_warmed(done, 100);

    silkworm::Block blk;
    blk.transactions = {tx_of(a, Spec{.nonce = 0}), tx_of(a, Spec{.nonce = 1})};
    std::vector<evmc::bytes32> warmed, hits;
    CHECK(pool.stamp_block(blk, 100, &warmed, &hits) == 2);
    CHECK(hits.size() == 2);
    REQUIRE(warmed.size() == 1);
    CHECK(warmed[0] == blk.transactions[0].hash());
    // The senders are the pool's: no recovery needed by the pipeline.
    for (const auto& tx : blk.transactions) CHECK(tx.sender() == a.addr);
    // Until the block is VALID nothing leaves the pool: an invalid block must
    // not take valid pending transactions with it.
    CHECK(pool.stats().pending == 2);
    CHECK(pool.stats().included == 0);
    pool.forget_included(hits);
    CHECK(pool.stats().pending == 0);
    CHECK(pool.stats().included == 2);
    // A hash that left in between (replaced, evicted) is simply not found.
    pool.forget_included(hits);
    CHECK(pool.stats().included == 2);
}

// ---------------------------------------------------------------------------
// Persistence.
// ---------------------------------------------------------------------------

namespace {
void put_u32_le(std::FILE* f, uint32_t v) { std::fwrite(&v, 4, 1, f); }
void put_field(std::FILE* f, const Bytes& b) {
    put_u32_le(f, static_cast<uint32_t>(b.size()));
    std::fwrite(b.data(), 1, b.size(), f);
}
}  // namespace

TEST_CASE("TxPool keeps every proof of a sidecar across a restart", "[node][txpool][blobs]") {
    Env env;
    const Key a{1}, b{2}, c{3};
    for (const auto* k : {&a, &b, &c}) env.fund(k->addr);
    const auto cell = blob_tx(a, 0, 2, TxPool::kCellsPerBlob, 1);
    const auto legacy = blob_tx(b, 0, 1, 1, 2);
    const auto file = env.tmp.path.string() + ".pool";
    {
        TxPool pool{*env.db, TxPool::Config{.chain_id = 1}};
        REQUIRE(pool.add({cell.submission(90), legacy.submission(91), sub(c, Spec{}, 92)}) == 3);
        REQUIRE(pool.save(file));
    }
    TxPool back{*env.db, TxPool::Config{.chain_id = 1}};
    REQUIRE(back.load(file) == 3);
    CHECK(back.stats().blobs == 3);
    CHECK(back.stats().sidecar_bytes == 2 * kOneCellBlobBytes + TxPool::kBlobBytes + 2 * TxPool::kKzgBytes);
    for (size_t i = 0; i < 2; ++i) {
        const auto ref = back.blob(cell.hashes[i]);
        REQUIRE(ref.has_value());
        CHECK(ref->cell_proofs());
        REQUIRE(ref->proofs().size() == TxPool::kCellsPerBlob);
        CHECK(ref->blob() == cell.sc.blobs[i]);
        CHECK(std::equal(ref->proofs().begin(), ref->proofs().end(),
                         cell.sc.proofs.begin() + static_cast<std::ptrdiff_t>(i * TxPool::kCellsPerBlob)));
    }
    const auto ref = back.blob(legacy.hashes[0]);
    REQUIRE(ref.has_value());
    CHECK_FALSE(ref->cell_proofs());
    REQUIRE(ref->proofs().size() == 1);
    CHECK(ref->proofs()[0] == legacy.sc.proofs[0]);
    // Ages came back with them.
    CHECK(picked(back.to_warm(100, 10)).size() == 3);

    // A second restart, from the reloaded pool, loses nothing either.
    REQUIRE(back.save(file));
    TxPool again{*env.db, TxPool::Config{.chain_id = 1}};
    REQUIRE(again.load(file) == 3);
    CHECK(again.blob(cell.hashes[1])->proofs().size() == TxPool::kCellsPerBlob);
    std::error_code ec;
    std::filesystem::remove(file, ec);
}

TEST_CASE("TxPool loads the transactions of a pool file from before cell proofs, without their sidecars",
          "[node][txpool][blobs]") {
    Env env;
    const Key a{1}, b{2};
    env.fund(a.addr);
    env.fund(b.addr);
    const Key c{3};
    env.fund(c.addr);
    const auto blobby = blob_tx(a, 0, 2, TxPool::kCellsPerBlob, 1);
    const auto odd = blob_tx(c, 0, 1, 1, 2);  // its sidecar's fields are written below at sizes no pool would keep
    const auto plain = sub(b, Spec{});
    const auto file = env.tmp.path.string() + ".old";
    {
        // The first layout: no magic, and per blob one "proof" -- for cell proofs the
        // first of the first blob, which no CL can use.
        std::FILE* f = std::fopen(file.c_str(), "wb");
        REQUIRE(f != nullptr);
        const uint64_t added = 26'200'000;  // not a magic: what the first 8 bytes of such a file are
        std::fwrite(&added, 8, 1, f);
        put_field(f, blobby.rlp);
        put_u32_le(f, 2);
        for (size_t i = 0; i < 2; ++i) {
            put_field(f, blobby.sc.blobs[i]);
            put_field(f, blobby.sc.commitments[i]);
            put_field(f, blobby.sc.proofs[i]);
        }
        std::fwrite(&added, 8, 1, f);
        put_field(f, odd.rlp);
        put_u32_le(f, 1);
        put_field(f, Bytes(1000, 0x07));    // not a blob
        put_field(f, Bytes(100, 0x08));     // not a commitment
        put_field(f, Bytes(5000, 0x09));    // not a proof
        std::fwrite(&added, 8, 1, f);
        put_field(f, plain.rlp);
        put_u32_le(f, 0);
        std::fclose(f);
    }
    TxPool pool{*env.db, TxPool::Config{.chain_id = 1}};
    CHECK(pool.load(file) == 3);  // the odd record does not end the load: what follows it is read
    CHECK(pool.stats().pending == 3);
    CHECK(pool.stats().blobs == 0);
    CHECK(pool.stats().sidecar_bytes == 0);
    CHECK_FALSE(pool.blob(blobby.hashes[0]).has_value());

    SECTION("a file cut in the middle of a record gives what precedes it") {
        std::error_code ec;
        const auto size = std::filesystem::file_size(file, ec);
        std::filesystem::resize_file(file, size - 3, ec);
        TxPool cut{*env.db, TxPool::Config{.chain_id = 1}};
        CHECK(cut.load(file) == 2);
    }
    std::error_code ec;
    std::filesystem::remove(file, ec);
}

TEST_CASE("the feeder's JSON delivers a sidecar flat, and the pool keeps each blob's proofs apart",
          "[node][txpool][blobs]") {
    Env env;
    const Key k{1};
    env.fund(k.addr);
    TxPool pool{*env.db, TxPool::Config{.chain_id = 1}};
    const auto cache = env.tmp.path.string() + ".diffcache";
    DiffApi api{*env.db, DiffApiConfig{.cache_dir = cache}};
    api.set_txpool(&pool);
    // z6m-txfeed's shape: one list per kind, the proofs of every blob appended one after another.
    auto feed = [&](const BlobTx& b, auto&& edit) {
        json item{{"rlp", hex(b.rlp)}, {"blobs", json::array()}, {"commitments", json::array()}, {"proofs", json::array()}};
        for (const auto& x : b.sc.blobs) item["blobs"].push_back(hex(x));
        for (const auto& x : b.sc.commitments) item["commitments"].push_back(hex(x));
        for (const auto& x : b.sc.proofs) item["proofs"].push_back(hex(x));
        edit(item);
        json req{{"jsonrpc", "2.0"}, {"id", 1}, {"method", "z6m_pendingTransactions"},
                 {"params", json::array({json::array({item})})}};
        return json::parse(api.handle(req.dump()));
    };

    const auto good = blob_tx(k, 0, 2, TxPool::kCellsPerBlob, 1);
    auto r = feed(good, [](json&) {});
    REQUIRE(r.contains("result"));
    CHECK(r["result"]["accepted"] == 1);
    const auto second = pool.blob(good.hashes[1]);
    REQUIRE(second.has_value());
    REQUIRE(second->proofs().size() == TxPool::kCellsPerBlob);
    // The second blob's own proofs: the list is cut at 128 * index, not read from its start.
    CHECK(second->proofs()[0] == good.sc.proofs[TxPool::kCellsPerBlob]);
    CHECK(second->proofs()[127] == good.sc.proofs[2 * TxPool::kCellsPerBlob - 1]);

    // A hex element that does not decode is dropped by the parser, so the lists no
    // longer fit the transaction: the pool refuses the item rather than keep a
    // sidecar whose blobs and proofs have slipped against each other.
    const auto torn = blob_tx(k, 1, 2, TxPool::kCellsPerBlob, 2);
    r = feed(torn, [](json& it) { it["blobs"][0] = "0xzz"; });
    CHECK(r["result"]["accepted"] == 0);
    CHECK(pool.stats().r_sidecar == 1);
    CHECK_FALSE(pool.blob(torn.hashes[1]).has_value());
    r = feed(torn, [](json& it) { it["proofs"].erase(it["proofs"].begin() + 5); });
    CHECK(r["result"]["accepted"] == 0);
    CHECK(pool.stats().r_sidecar == 2);
    // Intact, it is accepted.
    r = feed(torn, [](json&) {});
    CHECK(r["result"]["accepted"] == 1);

    std::error_code ec;
    std::filesystem::remove_all(cache, ec);
}

// ---------------------------------------------------------------------------
// engine_getBlobsV1 / V2 from the pool.
// ---------------------------------------------------------------------------

namespace {

struct Rig {
    Env env;
    TxPool pool;
    std::unique_ptr<BlockPipeline> pipe;
    std::unique_ptr<EngineApi> api;

    explicit Rig(TxPool::Config cfg = TxPool::Config{.chain_id = 1}) : pool{*env.db, cfg} {
        BlockPipeline::Config pc{};
        pc.chain = &silkworm::kMainnetConfig;
        pc.emit_witness = false;
        pipe = std::make_unique<BlockPipeline>(*env.db, pc);
        pipe->refresh_head();
        api = std::make_unique<EngineApi>(*pipe, *env.db, silkworm::kMainnetConfig);
        api->set_txpool(&pool);
    }

    json call(std::string_view method, json params) {
        json req{{"jsonrpc", "2.0"}, {"id", 7}, {"method", std::string{method}}, {"params", std::move(params)}};
        return json::parse(api->handle(req.dump()));
    }
    json blobs(std::string_view method, const std::vector<evmc::bytes32>& hashes) {
        json list = json::array();
        for (const auto& h : hashes) list.push_back(hex(h));
        return call(method, json::array({std::move(list)}));
    }
};

//! A stand-in for the node behind --blobs-el: answers every request with `reply`.
struct FakeEl {
    std::string reply;
    std::atomic<int> calls{0};
    HttpServer srv;
    FakeEl() : srv{ServerConfig{.port = 0, .workers = 1}, [this](std::string_view) {
                       ++calls;
                       return reply;
                   }} {
        REQUIRE(srv.start().has_value());
    }
};

const evmc::bytes32 kUnknown = [] {
    evmc::bytes32 h{};
    h.bytes[0] = 0x01;
    h.bytes[31] = 0x99;
    return h;
}();

}  // namespace

TEST_CASE("engine_getBlobsV2 answers 128 cell proofs per blob, and null on any miss", "[node][txpool][engine]") {
    Rig rig;
    const Key a{1}, b{2}, c{3};
    for (const auto* k : {&a, &b, &c}) rig.env.fund(k->addr);
    const auto ta = blob_tx(a, 0, 2, TxPool::kCellsPerBlob, 1);
    const auto tb = blob_tx(b, 0, 1, TxPool::kCellsPerBlob, 2);
    const auto old = blob_tx(c, 0, 1, 1, 3);  // a pre-Osaka sidecar: one blob proof
    REQUIRE(rig.pool.add({ta.submission(), tb.submission(), old.submission()}) == 3);

    SECTION("every hash held: each blob with its own 128 proofs, in the order asked") {
        const auto r = rig.blobs("engine_getBlobsV2", {tb.hashes[0], ta.hashes[1], ta.hashes[0]});
        REQUIRE(r.contains("result"));
        REQUIRE(r["result"].is_array());
        REQUIRE(r["result"].size() == 3);
        const BlobTx* owner[3] = {&tb, &ta, &ta};
        const size_t blob_of[3] = {0, 1, 0};
        for (size_t i = 0; i < 3; ++i) {
            const auto& e = r["result"][i];
            REQUIRE(e.is_object());
            CHECK(e["blob"].get<std::string>() == hex(owner[i]->sc.blobs[blob_of[i]]));
            REQUIRE(e["proofs"].is_array());
            REQUIRE(e["proofs"].size() == TxPool::kCellsPerBlob);
            bool in_order = true;
            for (size_t p = 0; p < TxPool::kCellsPerBlob; ++p) {
                const std::string got = e["proofs"][p].get<std::string>();
                in_order = in_order && got.size() == 2 + 2 * TxPool::kKzgBytes &&
                           got == hex(owner[i]->sc.proofs[blob_of[i] * TxPool::kCellsPerBlob + p]);
            }
            CHECK(in_order);  // 48 bytes each, this blob's, cell 0 first
            CHECK_FALSE(e.contains("proof"));
        }
        // The same blob asked for twice is answered twice.
        const auto twice = rig.blobs("engine_getBlobsV2", {ta.hashes[0], ta.hashes[0]});
        REQUIRE(twice["result"].is_array());
        CHECK(twice["result"].size() == 2);
    }

    SECTION("one hash the pool lacks: the whole result is null, not a list of nulls") {
        const auto r = rig.blobs("engine_getBlobsV2", {ta.hashes[0], kUnknown, ta.hashes[1]});
        REQUIRE(r.contains("result"));
        CHECK(r["result"].is_null());
        CHECK_FALSE(r.contains("error"));
        const auto none = rig.blobs("engine_getBlobsV2", {kUnknown, kUnknown});
        REQUIRE(none.contains("result"));
        CHECK(none["result"].is_null());
    }

    SECTION("a blob held with a blob proof, not cell proofs, is a miss") {
        const auto r = rig.blobs("engine_getBlobsV2", {old.hashes[0]});
        REQUIRE(r.contains("result"));
        CHECK(r["result"].is_null());
        const auto mixed = rig.blobs("engine_getBlobsV2", {ta.hashes[0], old.hashes[0]});
        CHECK(mixed["result"].is_null());
    }

    SECTION("a hash that is not 32 bytes of hex is a miss") {
        const auto r = rig.call("engine_getBlobsV2", json::array({json::array({"0x01", hex(ta.hashes[0])})}));
        REQUIRE(r.contains("result"));
        CHECK(r["result"].is_null());
    }

    SECTION("more than 128 hashes is an error, 128 is not") {
        std::vector<evmc::bytes32> many(129, kUnknown);
        const auto r = rig.blobs("engine_getBlobsV2", many);
        REQUIRE(r.contains("error"));
        CHECK(r["error"]["code"] == -38004);
        many.pop_back();
        const auto ok = rig.blobs("engine_getBlobsV2", many);
        REQUIRE(ok.contains("result"));
        CHECK(ok["result"].is_null());
    }

    SECTION("a call without a list of hashes is invalid params") {
        CHECK(rig.call("engine_getBlobsV2", json::array())["error"]["code"] == -32602);
        CHECK(rig.call("engine_getBlobsV2", json::array({"0x01"}))["error"]["code"] == -32602);
    }
}

TEST_CASE("engine_getBlobsV1 answers the blob proof, per hash", "[node][txpool][engine]") {
    Rig rig;
    const Key a{1}, b{2};
    rig.env.fund(a.addr);
    rig.env.fund(b.addr);
    const auto old = blob_tx(a, 0, 2, 1, 1);                          // pre-Osaka: one blob proof each
    const auto cell = blob_tx(b, 0, 1, TxPool::kCellsPerBlob, 2);     // Osaka: cell proofs
    REQUIRE(rig.pool.add({old.submission(), cell.submission()}) == 2);

    SECTION("blob proofs come back as proof") {
        const auto r = rig.blobs("engine_getBlobsV1", {old.hashes[1], old.hashes[0]});
        REQUIRE(r["result"].is_array());
        REQUIRE(r["result"].size() == 2);
        CHECK(r["result"][0]["blob"].get<std::string>() == hex(old.sc.blobs[1]));
        CHECK(r["result"][0]["proof"].get<std::string>() == hex(old.sc.proofs[1]));
        CHECK(r["result"][1]["proof"].get<std::string>() == hex(old.sc.proofs[0]));
        CHECK_FALSE(r["result"][0].contains("proofs"));
    }
    SECTION("a blob held with cell proofs is null for V1, a miss is null, the rest answer") {
        const auto r = rig.blobs("engine_getBlobsV1", {old.hashes[0], cell.hashes[0], kUnknown});
        REQUIRE(r["result"].is_array());
        REQUIRE(r["result"].size() == 3);
        CHECK(r["result"][0].is_object());
        CHECK(r["result"][1].is_null());
        CHECK(r["result"][2].is_null());
    }
    SECTION("nothing held: one null per hash") {
        const auto r = rig.blobs("engine_getBlobsV1", {kUnknown, kUnknown});
        REQUIRE(r["result"].is_array());
        CHECK(r["result"].size() == 2);
        CHECK(r["result"][0].is_null());
    }
    SECTION("more than 128 hashes is an error") {
        CHECK(rig.blobs("engine_getBlobsV1", std::vector<evmc::bytes32>(129, kUnknown))["error"]["code"] == -38004);
    }
}

TEST_CASE("engine_getBlobs falls back to the other node, and never answers a list of nulls for V2",
          "[node][txpool][engine]") {
    Rig rig;
    const Key a{1}, b{2};
    rig.env.fund(a.addr);
    rig.env.fund(b.addr);
    const auto held = blob_tx(a, 0, 1, TxPool::kCellsPerBlob, 1);
    const auto old = blob_tx(b, 0, 1, 1, 2);
    REQUIRE(rig.pool.add({held.submission(), old.submission()}) == 2);

    SECTION("a dead passthrough: V2 is null and V1 a null per hash") {
        rig.api->set_blob_passthrough("127.0.0.1", 1, Bytes(32, 0x11));
        const auto v2 = rig.blobs("engine_getBlobsV2", {held.hashes[0], kUnknown});
        REQUIRE(v2.contains("result"));
        CHECK(v2["result"].is_null());
        const auto v1 = rig.blobs("engine_getBlobsV1", {kUnknown, kUnknown});
        REQUIRE(v1["result"].is_array());
        CHECK(v1["result"].size() == 2);
    }

    SECTION("everything in the pool: the other node is not asked") {
        FakeEl el;
        el.reply = R"({"jsonrpc":"2.0","id":1,"result":null})";
        rig.api->set_blob_passthrough("127.0.0.1", el.srv.port(), Bytes(32, 0x11));
        const auto r = rig.blobs("engine_getBlobsV2", {held.hashes[0]});
        REQUIRE(r["result"].is_array());
        CHECK(r["result"].size() == 1);
        CHECK(el.calls.load() == 0);
    }

    SECTION("a miss goes to the other node, whose answer is passed on") {
        FakeEl el;
        el.reply = R"({"jsonrpc":"2.0","id":1,"result":[{"blob":"0x00","proofs":["0x01"]}]})";
        rig.api->set_blob_passthrough("127.0.0.1", el.srv.port(), Bytes(32, 0x11));
        const auto r = rig.blobs("engine_getBlobsV2", {kUnknown});
        REQUIRE(r["result"].is_array());
        CHECK(r["result"][0]["blob"] == "0x00");
        CHECK(el.calls.load() == 1);
        // A blob the pool has only with a blob proof is asked for, too.
        const auto o = rig.blobs("engine_getBlobsV2", {old.hashes[0]});
        CHECK(o["result"].is_array());
        CHECK(el.calls.load() == 2);
    }

    SECTION("the other node's null stays one null") {
        FakeEl el;
        el.reply = R"({"jsonrpc":"2.0","id":1,"result":null})";
        rig.api->set_blob_passthrough("127.0.0.1", el.srv.port(), Bytes(32, 0x11));
        const auto r = rig.blobs("engine_getBlobsV2", {kUnknown, held.hashes[0]});
        REQUIRE(r.contains("result"));
        CHECK(r["result"].is_null());
    }

    SECTION("a list with nulls from the other node becomes one null for V2") {
        FakeEl el;
        el.reply = R"({"jsonrpc":"2.0","id":1,"result":[null,null]})";
        rig.api->set_blob_passthrough("127.0.0.1", el.srv.port(), Bytes(32, 0x11));
        const auto v2 = rig.blobs("engine_getBlobsV2", {kUnknown, kUnknown});
        REQUIRE(v2.contains("result"));
        CHECK(v2["result"].is_null());
        // V1 is per hash: its list of nulls is the answer.
        const auto v1 = rig.blobs("engine_getBlobsV1", {kUnknown, kUnknown});
        REQUIRE(v1["result"].is_array());
        CHECK(v1["result"].size() == 2);
    }

    SECTION("an error or noise from the other node is null for V2") {
        FakeEl el;
        el.reply = R"({"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"nope"}})";
        rig.api->set_blob_passthrough("127.0.0.1", el.srv.port(), Bytes(32, 0x11));
        CHECK(rig.blobs("engine_getBlobsV2", {kUnknown})["result"].is_null());
        el.reply = "not json";
        CHECK(rig.blobs("engine_getBlobsV2", {kUnknown})["result"].is_null());
    }

    SECTION("V1 asks the other node when the pool has only some") {
        FakeEl el;
        el.reply = R"({"jsonrpc":"2.0","id":1,"result":[null,{"blob":"0x00","proof":"0x01"}]})";
        rig.api->set_blob_passthrough("127.0.0.1", el.srv.port(), Bytes(32, 0x11));
        const auto r = rig.blobs("engine_getBlobsV1", {old.hashes[0], kUnknown});
        REQUIRE(r["result"].is_array());
        CHECK(r["result"][0].is_null());
        CHECK(r["result"][1]["proof"] == "0x01");
        CHECK(el.calls.load() == 1);
    }
}

// ---------------------------------------------------------------------------
// Threads: the engine thread, the feeder, the sweep and the warm rounds share the lock.
// ---------------------------------------------------------------------------

TEST_CASE("TxPool holds together under concurrent adds, blocks, sweeps and warm rounds", "[node][txpool][threads]") {
    Env env;
    std::vector<Key> keys;
    for (uint64_t i = 1; i <= 24; ++i) {
        keys.emplace_back(i);
        env.fund(keys.back().addr);
    }
    // Small, so eviction runs all the time.
    TxPool pool{*env.db, TxPool::Config{.chain_id = 1, .max_txs = 40, .max_per_sender = 8, .revalidate_every = 3,
                                        .max_sidecar_bytes = 3 * kOneCellBlobBytes}};
    // What the "blocks" include: nonce 0 of each sender, which they also advance.
    std::vector<silkworm::Transaction> chain_txs;
    for (const auto& k : keys) chain_txs.push_back(tx_of(k, Spec{.nonce = 0}));

    std::atomic<bool> stop{false};
    std::atomic<uint64_t> warmed{0}, served{0}, most_pending{0};
    std::thread feeder([&] {
        for (uint64_t round = 0; round < 30; ++round) {
            std::vector<TxPool::Submission> batch;
            for (size_t i = 0; i < keys.size(); ++i) {
                batch.push_back(sub(keys[i], Spec{.nonce = round % 5, .max_fee = 100 + round}, 90 + round % 8));
            }
            batch.push_back(blob_tx(keys[round % keys.size()], 5, 1, TxPool::kCellsPerBlob,
                                    static_cast<uint8_t>(round), 100 + round).submission(95));
            pool.add(batch);
        }
    });
    std::thread engine([&] {
        for (uint64_t round = 0; round < 30; ++round) {
            silkworm::Block blk;
            blk.transactions.push_back(chain_txs[round % chain_txs.size()]);
            blk.transactions.push_back(chain_txs[(round * 7 + 3) % chain_txs.size()]);
            std::vector<evmc::bytes32> warm;
            pool.note_block(blk, 100, &warm);
            pool.note_senders(blk);
            pool.sweep();
        }
    });
    std::thread warmer([&] {
        while (!stop.load()) {
            auto round = pool.to_warm(100, 16, intx::uint256{10});
            pool.mark_warmed(round, 100);
            warmed += round.size();
            const uint64_t pending = pool.stats().pending;
            if (pending > most_pending.load()) most_pending = pending;
        }
    });
    std::thread reader([&] {
        const auto want = blob_tx(keys[0], 5, 1, TxPool::kCellsPerBlob, 0).hashes[0];
        while (!stop.load()) {
            if (auto ref = pool.blob(want)) served += ref->proofs().size();
            std::this_thread::yield();
        }
    });
    feeder.join();
    engine.join();
    stop = true;
    warmer.join();
    reader.join();
    const auto st = pool.stats();
    CHECK(st.pending <= 40);
    CHECK(st.sidecar_bytes <= 3 * kOneCellBlobBytes);
    CHECK(st.accepted > 0);
    // Eviction runs inside the same critical section as the insertion: no reader sees the pool over its cap.
    CHECK(most_pending.load() <= 40);
}

TEST_CASE("pool_warm_dump: the selection as one JSON line with tips against the base fee, and the landed line", "[node][txpool][warm][dump]") {
    Env env;
    const Key x{1}, y{2};
    env.fund(x.addr);
    env.fund(y.addr);
    TxPool pool{*env.db, TxPool::Config{.chain_id = 1}};
    REQUIRE(pool.add({sub(x, Spec{.nonce = 0, .max_fee = 100, .prio = 40}, 99), sub(x, Spec{.nonce = 1, .max_fee = 100, .prio = 5}, 99),
                      sub(y, Spec{.max_fee = 100, .prio = 20}, 90)}) == 3);
    const auto sel = pool.to_warm(100, 10, 70);  // tips: x0 min(40, 30), x1 5, y 20
    REQUIRE(sel.size() == 3);
    const auto line = pool_dump::selected_json(100, sel, 70);
    const auto j = nlohmann::json::parse(line)["pool_warm_dump"];
    CHECK(j["head"] == 100);
    CHECK(j["n"] == 3);
    CHECK(j["senders"] == 2);
    REQUIRE(j["e"].size() == 3);
    CHECK(j["e"][0][0] == pool_dump::hex6(sel[0]->sender));
    CHECK(j["e"][0][1] == 0);
    CHECK(j["e"][0][2] == 30);   // x's first: the fee cap binds
    CHECK(j["e"][1][2] == 5);    // its second
    CHECK(j["e"][2][2] == 20);
    CHECK(j["e"][2][4] == 10);   // y was accepted 10 heads ago
    CHECK(j["gas"].get<uint64_t>() == sel[0]->tx.gas_limit + sel[1]->tx.gas_limit + sel[2]->tx.gas_limit);

    CHECK(pool.has(sel[0]->hash));
    pool.forget_included({sel[0]->hash, sel[1]->hash});
    CHECK_FALSE(pool.has(sel[0]->hash));
    std::vector<uint8_t> gone;
    for (const auto& e : sel) gone.push_back(!pool.has(e->hash));
    const auto l = nlohmann::json::parse(pool_dump::landed_json(101, 100, gone))["pool_warm_landed"];
    CHECK(l["n"] == 3);
    CHECK(l["gone"] == 2);
    CHECK(l["idx"] == nlohmann::json::array({0, 1}));
}

TEST_CASE("to_warm policy: rank by the first cold tip, cap per sender, cap declared gas; the default is unchanged", "[node][txpool][warm][policy]") {
    Env env;
    const Key x{1}, y{2}, z{3};
    for (const auto* k : {&x, &y, &z}) env.fund(k->addr);
    TxPool pool{*env.db, TxPool::Config{.chain_id = 1}};
    // x: first tip 1, second 50 (the chain's best); y: one at 10; z: one at 5
    REQUIRE(pool.add({sub(x, Spec{.nonce = 0, .max_fee = 100, .prio = 1}, 99), sub(x, Spec{.nonce = 1, .max_fee = 100, .prio = 50}, 99),
                      sub(y, Spec{.max_fee = 100, .prio = 10}, 99), sub(z, Spec{.max_fee = 100, .prio = 5}, 99)}) == 4);
    CHECK(picked(pool.to_warm(100, 10, 0)) == Picks{{x.addr, 0}, {x.addr, 1}, {y.addr, 0}, {z.addr, 0}});  // chain max: x first
    TxPool::WarmPolicy first;
    first.rank_first_tip = true;
    CHECK(picked(pool.to_warm(100, 10, 0, first)) == Picks{{y.addr, 0}, {z.addr, 0}, {x.addr, 0}, {x.addr, 1}});

    TxPool::WarmPolicy cap;
    cap.sender_cap = 1;
    auto got = pool.to_warm(100, 10, 0, cap);
    CHECK(picked(got) == Picks{{y.addr, 0}, {z.addr, 0}, {x.addr, 0}});  // x ranks by what the cap leaves of it (tip 1); its second is out
    pool.mark_warmed(got, 100);
    CHECK(pool.to_warm(100, 10, 0, cap).empty());                          // and it does not come back as cold
    CHECK(picked(pool.to_warm(100, 10, 0)) == Picks{{x.addr, 0}, {x.addr, 1}});  // the default still wants it

    TxPool::WarmPolicy gas;
    gas.gas_cap = 21000 * 3;  // room for three transactions
    TxPool fresh{*env.db, TxPool::Config{.chain_id = 1}};
    REQUIRE(fresh.add({sub(x, Spec{.nonce = 0, .max_fee = 100, .prio = 1}, 99), sub(x, Spec{.nonce = 1, .max_fee = 100, .prio = 50}, 99),
                       sub(y, Spec{.max_fee = 100, .prio = 10}, 99), sub(z, Spec{.max_fee = 100, .prio = 5}, 99)}) == 4);
    // x's chain (2 txs, 42000) then y (21000) fill it; z does not fit
    CHECK(picked(fresh.to_warm(100, 10, 0, gas)) == Picks{{x.addr, 0}, {x.addr, 1}, {y.addr, 0}});
    gas.gas_cap = 21000 * 2;  // x's chain fits, y no longer does
    CHECK(picked(fresh.to_warm(100, 10, 0, gas)) == Picks{{x.addr, 0}, {x.addr, 1}});
    gas.gas_cap = 21000;  // x's chain does not fit; a smaller one may
    CHECK(picked(fresh.to_warm(100, 10, 0, gas)) == Picks{{y.addr, 0}});
    // a chain left out for gas is reported, and a warmed prefix does not count against the cap
    bool skipped = false;
    gas.gas_skipped = &skipped;
    gas.gas_cap = 21000 - 1;
    CHECK(fresh.to_warm(100, 10, 0, gas).empty());
    CHECK(skipped);
    TxPool pre{*env.db, TxPool::Config{.chain_id = 1}};
    REQUIRE(pre.add({sub(x, Spec{.nonce = 0, .max_fee = 100, .prio = 1}, 99), sub(x, Spec{.nonce = 1, .max_fee = 100, .prio = 50}, 99)}) == 2);
    auto both = pre.to_warm(100, 10, 0);
    REQUIRE(both.size() == 2);
    pre.mark_warmed({both[0]}, 100);  // x's nonce 0 is warmed; nonce 1 is cold
    skipped = false;
    gas.gas_cap = 21000;               // only the cold second transaction counts
    CHECK(picked(pre.to_warm(100, 10, 0, gas)) == Picks{{x.addr, 0}, {x.addr, 1}});
    CHECK_FALSE(skipped);
}
