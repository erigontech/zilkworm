// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// --warm-join-meter (warm_join_meter.hpp): the item a warm worker holds at the join's stop, its us past it,
// and the fold/root reads that hit the node-cache fills it made after it. The meter is atomics only and must
// keep the item in hand when a drain begun just after the stop writes its slot (the per-slot list), and it
// must report the detachable tail: the join wall after the last used item's end.

#include <chrono>
#include <thread>

#include <catch2/catch_test_macros.hpp>

#include <zilk_core/node/warm_join_meter.hpp>

namespace zilkworm::host {
namespace {

using prefetch::WarmJoinMeter;

void sleep_ms(unsigned ms) { std::this_thread::sleep_for(std::chrono::milliseconds(ms)); }

}  // namespace

TEST_CASE("WarmJoinMeter: the items in hand at the stop, their us, and the fills later reads use",
          "[pipeline][spec]") {
    WarmJoinMeter m;
    m.size(4);
    // An item that ends before the stop is not one of the join's.
    const auto h_pre = m.begin(2, WarmJoinMeter::kDrainWr);
    m.end(h_pre);
    // Two in hand at the stop: a read-only drain key and a chain_warm transaction (its gas).
    const auto h0 = m.begin(0, WarmJoinMeter::kDrainRo);
    const auto h1 = m.begin(1, WarmJoinMeter::kChainWarm, 3'000'000);
    CHECK(h0 != h1);
    m.stop();
    m.stop();  // a re-run's second join: ignored
    sleep_ms(2);
    m.end(h0);
    m.note_use(h0);  // a fold read hits a fill h0 made after the stop
    m.note_use(h0);
    sleep_ms(3);
    m.end(h1);
    // A drain begun after the stop lands in the slot's other record: the item in hand is not overwritten.
    const auto h2 = m.begin(0, WarmJoinMeter::kDrainRo);
    sleep_ms(2);
    m.end(h2);
    m.note_use(0);       // no handle
    m.note_use(9999);    // past the slots
    m.end(0);            // nothing to end
    m.end(h0);           // already ended

    const auto s = m.snapshot();
    CHECK(s.n == 3);          // h0, h1, h2: not the pre-stop item
    CHECK(s.free_n == 2);     // h1, h2
    CHECK(s.us >= 6'000);     // ~2 + ~5 + ~2 ms
    CHECK(s.wall_us >= 4'500);  // the last end (h2) is ~5 ms past the stop
    CHECK(s.wall_us <= s.us);
    CHECK(s.wall_free_us <= s.wall_us);
    CHECK(s.tail_us >= 2'500);  // h0 (used) ended ~2 ms in: ~3 ms of wall after it
    CHECK(s.tail_us <= s.wall_us);
    // The chain_warm transaction is the longest and no read used it; h0 is the used one.
    CHECK(s.top[0].kind == WarmJoinMeter::kChainWarm);
    CHECK(s.top[0].gas == 3'000'000);
    CHECK(s.top[0].used == 0);
    CHECK(s.top[0].uses == 0);
    bool h0_seen = false;
    for (const auto& it : s.top) {
        if (it.kind == WarmJoinMeter::kDrainRo && it.uses == 2) h0_seen = true;
    }
    CHECK(h0_seen);
}

TEST_CASE("WarmJoinMeter: no used item means the whole warm wall is detachable, and nothing ran past the stop is zero",
          "[pipeline][spec]") {
    WarmJoinMeter m;
    m.size(2);
    const auto h = m.begin(0, WarmJoinMeter::kDrainWr);
    CHECK(h != 0);
    CHECK(m.begin(2, WarmJoinMeter::kDrainWr) == 0);  // past the sized slots: no handle
    CHECK(m.snapshot().n == 0);                       // nothing past a stop that never happened
    m.stop();
    sleep_ms(2);
    m.end(h);
    const auto s = m.snapshot();
    CHECK(s.n == 1);
    CHECK(s.free_n == 1);       // no read used it
    CHECK(s.tail_us == s.wall_us);  // nothing used: the whole wall is the detachable tail
    CHECK(s.wall_us >= 1'500);
}

}  // namespace zilkworm::host
