// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// --p4-certain: the certain keys of a block's transactions (certain_tx_jobs / certain_merge), the
// pool-warmed skip (certain_skip_mask), and the reader pool that takes them ahead of the workers.

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <cstdint>
#include <cstring>
#include <optional>
#include <thread>
#include <vector>

#include <zilk_core/core/common/bytes.hpp>
#include <zilk_core/core/common/util.hpp>
#include <zilk_core/core/types/evmc_bytes32.hpp>
#include <zilk_core/core/types/transaction.hpp>

namespace zilkworm {
using Bytes = silkworm::Bytes;  // host_backend.hpp names it unqualified without including the alias
}  // namespace zilkworm

#include <zilk_core/node/certain_prefetch.hpp>
#include <zilk_core/node/fork_test_util.hpp>  // TempDb
#include <zilk_core/node/flat_cache.hpp>
#include <zilk_core/node/host_db.hpp>

using namespace zilkworm::host;
using namespace zilkworm::host::fork_test;
using silkworm::Transaction;

namespace {

std::vector<std::vector<CertainJob>> jobs_of(const std::vector<Transaction>& txs) {
    std::vector<std::vector<CertainJob>> per_tx;
    per_tx.reserve(txs.size());
    for (const auto& tx : txs) per_tx.push_back(certain_tx_jobs(tx));
    return per_tx;
}

}  // namespace

TEST_CASE("certain keys: a block's plain, access-list and 7702 transactions name the reads to issue",
          "[prefetch][certain]") {
    const auto s1 = addr(1), s2 = addr(2), t1 = addr(3), a1 = addr(4), a2 = addr(5), target = addr(6);
    const auto k1 = word(10), k2 = word(11);
    std::vector<Transaction> txs(3);
    // A plain transfer: its sender, then its `to` (whose code body follows the account row).
    txs[0].set_sender(s1);
    txs[0].to = t1;
    // An access-list transaction: its sender and `to`, then every listed account and storage key.
    txs[1].set_sender(s2);
    txs[1].to = t1;
    txs[1].access_list.push_back({.account = a1, .storage_keys = {k1, k2}});
    txs[1].access_list.push_back({.account = a2, .storage_keys = {}});
    // An EIP-7702 SetCode: its sender and `to`, then each authorization's target -- the zero address
    // delegates nothing and reads no account.
    txs[2].type = silkworm::TransactionType::kSetCode;
    txs[2].set_sender(s1);
    txs[2].to = a1;  // an account the access list names too: one entry, with the code follow-up
    silkworm::Authorization auth{};
    auth.address = target;
    txs[2].authorizations.push_back(auth);
    auth.address = evmc::address{};
    txs[2].authorizations.push_back(auth);

    const auto per_tx = jobs_of(txs);
    CHECK(per_tx[0].size() == 2);
    CHECK(per_tx[1].size() == 6);
    CHECK(per_tx[2].size() == 3);

    const std::vector<uint8_t> nothing(txs.size(), 0);
    const auto all = certain_merge(per_tx, nothing);
    REQUIRE(all.size() == 8);
    const std::vector<WarmKey> expected{
        WarmKey::account(s1), WarmKey::account(t1), WarmKey::account(s2), WarmKey::account(a1),
        WarmKey::slot(a1, k1), WarmKey::slot(a1, k2), WarmKey::account(a2), WarmKey::account(target)};
    for (size_t i = 0; i < expected.size(); ++i) CHECK(all[i].key == expected[i]);
    CHECK_FALSE(all[0].then_code);
    CHECK(all[1].then_code);   // a `to`
    CHECK_FALSE(all[2].then_code);
    CHECK(all[3].then_code);   // an access-list account another transaction has as its `to`
    CHECK_FALSE(all[4].then_code);
    CHECK_FALSE(all[7].then_code);
    for (size_t i = 0; i < all.size(); ++i) {
        for (size_t j = i + 1; j < all.size(); ++j) CHECK_FALSE(all[i].key == all[j].key);
    }

    // The pool pre-executed transactions 0 and 2: nothing is issued for them.
    const std::vector<uint8_t> skip{1, 0, 1};
    const auto only_access_list = certain_merge(per_tx, skip);
    REQUIRE(only_access_list.size() == 6);
    const std::vector<WarmKey> from_tx1{
        WarmKey::account(s2), WarmKey::account(t1), WarmKey::account(a1),
        WarmKey::slot(a1, k1), WarmKey::slot(a1, k2), WarmKey::account(a2)};
    for (size_t i = 0; i < from_tx1.size(); ++i) CHECK(only_access_list[i].key == from_tx1[i]);
    CHECK(only_access_list[1].then_code);  // tx1's own `to`

    // A key the skipped transactions alone read is gone with them.
    const std::vector<uint8_t> only_first{0, 1, 1};
    const auto first = certain_merge(per_tx, only_first);
    REQUIRE(first.size() == 2);
    CHECK(first[0].key == WarmKey::account(s1));
    CHECK(first[1].key == WarmKey::account(t1));
}

TEST_CASE("certain keys: the pool-warmed mask names the transactions to leave out", "[prefetch][certain]") {
    const auto h0 = word(100), h1 = word(101), h2 = word(102);
    const std::vector<evmc::bytes32> hashes{h0, h1, h2};
    std::vector<evmc::bytes32> warmed{h2, h0};  // any order
    const auto skip = certain_skip_mask(hashes, warmed);
    REQUIRE(skip.size() == 3);
    CHECK(skip[0] == 1);
    CHECK(skip[1] == 0);
    CHECK(skip[2] == 1);

    std::vector<evmc::bytes32> none;
    const auto all = certain_skip_mask(hashes, none);
    CHECK(std::all_of(all.begin(), all.end(), [](uint8_t v) { return v == 0; }));
}

TEST_CASE("certain keys: the reader pool reads the keys and counts the flat cache's hits", "[prefetch][certain]") {
    TempDb tmp{"certain_pool"};
    HostDb::Options o{};
    o.map_size = 64ull << 20;
    auto d = HostDb::open(tmp.path, o);
    REQUIRE(d.has_value());
    HostDb& db = **d;
    const auto a1 = addr(1), a2 = addr(2);
    const auto slot = word(9);

    FlatCache flat{4u << 20};
    {
        auto rt = db.begin_read();
        REQUIRE(rt.has_value());
        const Meta m = db.get_meta(*rt);
        flat.bind(m.head, m.head_hash);  // the pool fills only while the tag is the read transaction's head
        auto reader = flat.reader();
        reader.fill_account(a1, AccountRow{});  // held: this key's read is a hit
        rt->abort();
    }

    CertainPrefetch pool{db, flat, 2};
    std::vector<CertainJob> jobs{
        {WarmKey::account(a1), false}, {WarmKey::account(a2), false}, {WarmKey::slot(a2, slot), false}};
    pool.publish(7, jobs);
    for (int i = 0; i < 2000 && pool.stats().n < jobs.size(); ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds{1});
    }
    const auto s = pool.finish(7);
    CHECK(s.n == jobs.size());  // every key issued
    CHECK(s.hit == 1);          // the held account answered from the cache
    CHECK(pool.finish(8).n == 0);  // no such block: nothing to report
}

// FlatCache's rule: a reader is taken before the read transaction that serves its misses. A world swap
// after the reader (bump_epoch, the batch reclaim; or a bind) leaves its fills stale: they must be dropped,
// never admitted under the tag the transaction still matches.
TEST_CASE("certain keys: a head move after a chunk's reader is taken admits no stale row", "[prefetch][certain]") {
    TempDb tmp{"certain_head_move"};
    HostDb::Options o{};
    o.map_size = 64ull << 20;
    auto d = HostDb::open(tmp.path, o);
    REQUIRE(d.has_value());
    HostDb& db = **d;
    const auto a1 = addr(31), a2 = addr(32);

    FlatCache flat{4u << 20};
    {
        auto rt = db.begin_read();
        REQUIRE(rt.has_value());
        const Meta m = db.get_meta(*rt);
        flat.bind(m.head, m.head_hash);  // the tag matches what the pool's read transaction will see
        rt->abort();
    }

    CertainPrefetch pool{db, flat, 1};  // one reader: the chunk's reader is taken, then the world moves
    pool.on_chunk_for_test = [&flat] { flat.bump_epoch(); };
    pool.publish(11, {{WarmKey::account(a1), false}, {WarmKey::account(a2), false}});
    for (int i = 0; i < 2000 && pool.stats().n < 2; ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds{1});
    }
    const auto s = pool.finish(11);
    CHECK(s.n == 2);
    AccountRow row;
    auto after = flat.reader();
    CHECK(after.account(a2, row) == FlatCache::Hit::kMiss);  // the stale reader's fill never landed
    CHECK(flat.stats().fill(FlatCache::Src::kBlock, FlatCache::Kind::kAccount, FlatCache::FillOut::kDropped) >= 1);
}

// A block that ended without a verdict (SYNCING) is aborted, not finished: the same block retried later
// publishes again and its keys are read. finish() would drop the retry's publish (finished_ == the number).
TEST_CASE("certain keys: an aborted block publishes again on its retry", "[prefetch][certain]") {
    TempDb tmp{"certain_abort"};
    HostDb::Options o{};
    o.map_size = 64ull << 20;
    auto d = HostDb::open(tmp.path, o);
    REQUIRE(d.has_value());
    HostDb& db = **d;
    const auto a1 = addr(51), a2 = addr(52);

    FlatCache flat{4u << 20};
    {
        auto rt = db.begin_read();
        REQUIRE(rt.has_value());
        const Meta m = db.get_meta(*rt);
        flat.bind(m.head, m.head_hash);
        rt->abort();
    }

    CertainPrefetch pool{db, flat, 1};
    pool.publish(17, {{WarmKey::account(a1), false}});  // the block arrives before its parent: SYNCING
    for (int i = 0; i < 2000 && pool.stats().n < 1; ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds{1});
    }
    pool.abort(17);  // SYNCING: stop the readers, keep the block retriable
    CHECK_FALSE(pool.active());
    CHECK(pool.published() == 1);

    pool.publish(17, {{WarmKey::account(a2), false}});  // the retry: its publish must land
    for (int i = 0; i < 2000 && pool.stats().n < 1; ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds{1});
    }
    const auto s = pool.finish(17);
    CHECK(s.n == 1);  // the retry's key was read (a finished block would have dropped the publish)
    CHECK(pool.published() == 2);
}

// finish() moves the pool's generation, so an idle reader after any block must key its prewake spin
// off the wake, not off the generation at the last publish, or every wake past block 1 only re-parks it.
TEST_CASE("certain readers: a wake after a finished block spins", "[prefetch][certain]") {
    TempDb tmp{"certain_prewake"};
    HostDb::Options o{};
    o.map_size = 64ull << 20;
    auto d = HostDb::open(tmp.path, o);
    REQUIRE(d.has_value());
    HostDb& db = **d;
    const auto a1 = addr(61), a2 = addr(62);

    FlatCache flat{4u << 20};
    {
        auto rt = db.begin_read();
        REQUIRE(rt.has_value());
        const Meta m = db.get_meta(*rt);
        flat.bind(m.head, m.head_hash);
        rt->abort();
    }

    Prewake pw{Prewake::Mode::kOn, /*engine_cpu=*/ -1};  // no engine-core thread
    CertainPrefetch pool{db, flat, 1, &pw};
    pool.publish(1, {{WarmKey::account(a1), false}});
    for (int i = 0; i < 2000 && pool.stats().n < 1; ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds{1});
    }
    REQUIRE(pool.finish(1).n == 1);
    std::this_thread::sleep_for(std::chrono::milliseconds{2});  // the reader is back in its wait

    const uint64_t slices0 = pool.spin_slices();
    // A wake that lands while the reader is still leaving block 1 is absorbed by design: retry.
    for (int attempt = 0; attempt < 5 && pool.spin_slices() == slices0; ++attempt) {
        pw.request_start();
        const auto end = std::chrono::steady_clock::now() + std::chrono::milliseconds{200};
        while (pool.spin_slices() == slices0 && std::chrono::steady_clock::now() < end) {
            std::this_thread::sleep_for(std::chrono::microseconds{20});
        }
    }
    REQUIRE(pool.spin_slices() > slices0);
    CHECK(pool.published() == 1);  // the spin read no block: only the wake was there

    pool.publish(2, {{WarmKey::account(a2), false}});
    for (int i = 0; i < 2000 && pool.stats().n < 1; ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds{1});
    }
    CHECK(pool.finish(2).n == 1);  // and the next block still goes through
}
