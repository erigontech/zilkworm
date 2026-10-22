// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// DiffSaver over blocks the pipeline really runs: which boundaries get a
// file and when, what the file says, that the files chain onto a store at
// the first boundary, and the stale-file and already-right-file paths.

#ifdef HOST_EXEC

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <filesystem>
#include <thread>
#include <vector>

#include <zilk_core/node/bal.hpp>
#include <zilk_core/node/diff_saver.hpp>
#include <zilk_core/node/fork_test_util.hpp>

using namespace zilkworm::host;

namespace {

//! Wait until the saver has nothing left to say: its counters have reached `done`.
bool settle_saver(const DiffSaver& s, uint64_t done, std::chrono::milliseconds budget = std::chrono::seconds{5}) {
    const auto until = std::chrono::steady_clock::now() + budget;
    for (;;) {
        const auto st = s.stats();
        if (st.written + st.skipped + st.failed >= done) return true;
        if (std::chrono::steady_clock::now() > until) return false;
        std::this_thread::sleep_for(std::chrono::milliseconds{5});
    }
}

bool is_file(const std::filesystem::path& p) {
    std::error_code ec;
    return std::filesystem::is_regular_file(p, ec);
}

}  // namespace

TEST_CASE("diff_saver: boundaries are written once the head is lag past them, and chain onto a store at the base",
          "[node][bal][diff_saver]") {
    // 13 blocks of withdrawals (2..14), each funding a different account so
    // every block changes the state.
    std::vector<std::vector<silkworm::Withdrawal>> ws;
    for (uint64_t i = 0; i < 13; ++i) ws.push_back(fork_test::pay(i + 1, 1 + (i % 5), 10 * (i + 1)));
    const auto blocks = fork_test::build_branch({}, ws);
    REQUIRE(blocks.size() == 13);
    auto header_of = [&](uint64_t n) -> const silkworm::BlockHeader& { return blocks[n - 2].header; };

    fork_test::Rig src{"diff_saver_src", /*retention=*/16};
    fork_test::TempDir out;
    const auto f04 = DiffSaver::file_name(out.path, 0, 4);
    const auto f48 = DiffSaver::file_name(out.path, 4, 8);
    const auto f812 = DiffSaver::file_name(out.path, 8, 12);
    CHECK(f48 == out.path / "diff-4-8.z6s");

    {
        DiffSaver saver{*src.db, DiffSaverOptions{out.path, /*every=*/4, /*lag=*/2}};
        // The Rig owns the pipeline's after_commit (it has no setter), so the
        // hook's call is made by hand after every block, as the node does.
        for (size_t i = 0; i < 12; ++i) {  // blocks 2..13
            fork_test::feed(src, {blocks[i]});
            src.settle();
            saver.notify(src.head().number);
        }
        REQUIRE(src.head().number == 13);
        // head 13: boundaries 4 and 8 are 2 past. (0, 4] has no journal (block 1
        // is the base, written without one) and is skipped; (4, 8] is written.
        REQUIRE(settle_saver(saver, 2));
        {
            const auto st = saver.stats();
            CHECK(st.written == 1);
            CHECK(st.skipped == 1);
            CHECK(st.failed == 0);
        }
        CHECK_FALSE(is_file(f04));
        CHECK(is_file(f48));
        CHECK_FALSE(is_file(f812));
        CHECK_FALSE(is_file(std::filesystem::path{f48.string() + ".tmp"}));

        // One more block: head 14 = 12 + lag, and (8, 12] appears.
        fork_test::feed(src, {blocks[12]});
        src.settle();
        saver.notify(src.head().number);
        REQUIRE(src.head().number == 14);
        REQUIRE(settle_saver(saver, 3));
        CHECK(saver.stats().written == 2);
        CHECK(is_file(f812));

        // Re-notifying the same head enqueues nothing.
        saver.notify(14);
        saver.notify(13);
        std::this_thread::sleep_for(std::chrono::milliseconds{50});
        CHECK(saver.stats().written == 2);
        CHECK(saver.stats().skipped == 1);
        saver.stop();
        saver.stop();  // idempotent
    }

    // What the files say.
    const auto d48 = bal::read_diff(f48);
    REQUIRE(d48.has_value());
    CHECK(d48->from_block == 4);
    CHECK(d48->to_block == 8);
    CHECK(d48->from_state_root == header_of(4).state_root);
    CHECK(d48->to_state_root == header_of(8).state_root);
    CHECK(d48->headers.size() == 4);
    const auto d812 = bal::read_diff(f812);
    REQUIRE(d812.has_value());
    CHECK(d812->from_block == 8);
    CHECK(d812->to_block == 12);
    CHECK(d812->from_state_root == header_of(8).state_root);
    CHECK(d812->to_state_root == header_of(12).state_root);
    CHECK(d812->headers.size() == 4);

    // A store at block 4 takes (4, 8] and then (8, 12].
    fork_test::Rig base{"diff_saver_base", 16};
    fork_test::feed(base, {blocks[0], blocks[1], blocks[2]});
    base.settle();
    REQUIRE(base.head().number == 4);
    {
        const auto early = bal::apply_diff(*base.db, f812);
        REQUIRE_FALSE(early.has_value());
        CHECK(early.error() == Error::kBadPayload);
    }
    REQUIRE(bal::apply_diff(*base.db, f48).has_value());
    {
        auto rt = base.db->begin_read();
        REQUIRE(rt.has_value());
        CHECK(base.db->get_meta(*rt).head == 8);
        CHECK(base.db->get_meta(*rt).state_root == header_of(8).state_root);
        CHECK(base.db->get_meta(*rt).head_hash == header_of(8).hash());
        CHECK(base.db->verify_head_root(*rt).has_value());
    }
    REQUIRE(bal::apply_diff(*base.db, f812).has_value());
    {
        auto rt = base.db->begin_read();
        REQUIRE(rt.has_value());
        CHECK(base.db->get_meta(*rt).head == 12);
        CHECK(base.db->get_meta(*rt).state_root == header_of(12).state_root);
        CHECK(base.db->get_meta(*rt).head_hash == header_of(12).hash());
        CHECK(base.db->verify_head_root(*rt).has_value());
        // The flat rows: what the withdrawals of blocks 2..12 paid each account (gwei -> wei).
        for (uint64_t a = 1; a <= 5; ++a) {
            intx::uint256 want{0};
            for (uint64_t i = 0; i < 11; ++i) {
                if (1 + (i % 5) == a) want += intx::uint256{10 * (i + 1)} * 1'000'000'000;
            }
            const auto got = base.db->get_account(*rt, fork_test::addr(a));
            REQUIRE(got.has_value());
            CHECK(got->balance == want);
        }
    }

    // A fresh saver over the same directory: a file that is already the
    // canonical block's is left alone (one skip per boundary, nothing written).
    {
        DiffSaver again{*src.db, DiffSaverOptions{out.path, 4, 2}};
        again.notify(14);
        REQUIRE(settle_saver(again, 1));
        const auto st = again.stats();
        CHECK(st.written == 0);
        CHECK(st.skipped == 1);
        CHECK(st.failed == 0);
    }
    // A stale file -- one that ends at some other block, as an unwind and a
    // re-cross leave behind -- is rewritten.
    {
        std::error_code ec;
        std::filesystem::copy_file(f48, f812, std::filesystem::copy_options::overwrite_existing, ec);
        REQUIRE_FALSE(ec);
        DiffSaver fix{*src.db, DiffSaverOptions{out.path, 4, 2}};
        fix.notify(14);
        REQUIRE(settle_saver(fix, 1));
        const auto st = fix.stats();
        CHECK(st.written == 1);
        CHECK(st.skipped == 0);
        const auto d = bal::read_diff(f812);
        REQUIRE(d.has_value());
        CHECK(d->to_block == 12);
        CHECK(d->to_state_root == header_of(12).state_root);
    }
}

#endif  // HOST_EXEC
