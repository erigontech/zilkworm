// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#include "txpool.hpp"

#include <filesystem>

#include <catch2/catch_test_macros.hpp>

#include <zilk_core/core/common/util.hpp>
#include <zilk_core/core/rlp/encode.hpp>
#include <zilk_core/core/types/transaction.hpp>

using namespace zilkworm::host;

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
