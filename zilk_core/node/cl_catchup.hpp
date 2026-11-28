// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// --catchup-cl: walk the chain forward from the consensus client's beacon blocks, through the Engine API's lock.
//
// The loop used to live in z6m_node.cpp. It is here so that a test can drive it against a fake CL, and because what it
// failed at on 2026-10-17 was exactly what a test can show:
//   - Our head was a sibling of a block the CL kept. Finding the fork point asked the CL for the slot of OUR head's number
//     (BeaconSource::slot_for_block), which could not find a block that sits before an empty slot; the loop then waited
//     for two seconds, forever. It now walks the CL's canonical chain back from the next block, by parent root, until a
//     block whose hash is in our canonical index inside the undo window, and unwinds to it.
//   - Every wait was a line that said nothing new or no line at all: "the CL is not answering" for fourteen hours, which
//     was Lighthouse answering HTTP 500 for blocks it had blinded (it rebuilds them from its execution client, which is us,
//     and we do not have them). A failure now names its cause and what to do about it, once a minute, and the loop backs
//     off instead of asking again at once.
//   - Past the CL's head the loop asked for slot after slot that did not exist, as fast as the CL answered 404.
//
// No wait holds the engine's lock: the loop takes it only inside EngineApi's own calls (the head, one block's execution,
// one unwind), and does its HTTP and its sleeping outside them.

#pragma once

#ifdef HOST_EXEC

#include <chrono>
#include <cstdint>
#include <deque>
#include <functional>
#include <optional>
#include <string>
#include <vector>

#include <zilk_core/node/cl_fetch.hpp>
#include <zilk_core/node/engine_api.hpp>
#include <zilk_core/node/host_db.hpp>
#include <zilk_core/node/rate_limit.hpp>

namespace zilkworm::host {

class ClCatchup {
  public:
    struct Options {
        //! Blocks between progress lines.
        uint64_t log_every{50};
        //! How far back the node can unwind (HostDb::Options::retention). A fork point deeper than this cannot be reached.
        uint32_t retention{512};
        //! The most blocks of the CL's chain fetched, one request each, to find a fork point.
        size_t max_walk{256};
        //! The same complaint is logged at most this often (the lines left out are counted in the next).
        std::chrono::milliseconds report_every{std::chrono::seconds{60}};
        //! How the CL is named in a message.
        std::string cl_name{"the consensus client"};
        //! Execute the CL's blocks through the batched catch-up commit
        //! (--catchup-commit-batch): they land in batches behind the loop,
        //! instead of one commit per block on its way.
        bool batch_commit{false};
        //! Where lines go: `out` for progress, `err` for complaints. Default stdout and stderr. A test sets them.
        std::function<void(const std::string&)> out, err;
        //! The clock of the rate limit (default steady_clock), for a test that moves time by hand.
        RateLimiter::NowFn now;
    };

    struct Step {
        //! How long to wait before the next step; zero when there is more to do at once.
        std::chrono::milliseconds wait{0};
        //! A block was executed (VALID) in this step.
        bool executed{false};
    };

    ClCatchup(BeaconSource& cl, EngineApi& engine, HostDb& db, Options o);

    //! One round: find our place on the CL's chain, and execute the next block, or find the fork point and unwind to it.
    //! Never throws, never sleeps, holds no engine lock while it talks to the CL.
    Step step();

    //! step() until `stop` is true, sleeping the waits it asks for in slices of a quarter second, so that a stop is seen
    //! soon and not at the end of a two-minute back-off.
    void run(const std::function<bool()>& stop);

  private:
    struct ForkPoint {
        uint64_t number{0};
        evmc::bytes32 hash{};
    };

    //! Our head is not the parent of `next` (the CL's block after it): walk back, unwind, and queue the CL's blocks.
    Step fork(const BlockPipeline::HeadInfo& h, const ClPayload& next);
    //! `cur`'s parent is a block of our canonical chain inside the undo window, behind our head.
    std::optional<ForkPoint> fork_point_of(const ClPayload& cur, const BlockPipeline::HeadInfo& h);
    Step advance(const BlockPipeline::HeadInfo& h, ClPayload cp);
    //! The position is lost (the head moved, the CL's chain changed): locate it again, at once.
    Step relocate();
    //! Nothing to do yet: the node is at the CL's head.
    Step idle(uint64_t at);
    //! A failure: reported (rate limited), and the next step waits `base` seconds, doubling per failure in a row up to `cap`.
    Step fail(const std::string& key, uint64_t at, const std::string& message, uint32_t base_s, uint32_t cap_s);
    //! A failure of the CL to answer for `what`, named by the HTTP status of the last request.
    Step fail_cl(const std::string& what, uint64_t at);
    //! `e` decides which: the Gloas refusal (the source's own error kind) is
    //! named with its sentence, everything else is the CL's `fail_cl`.
    Step fail_gloas_or_cl(Error e, uint64_t at, const std::string& what, uint64_t number);
    void report(const std::string& key, uint64_t at, const std::string& message);
    void say(const std::string& line) const { o_.out(line); }

    BeaconSource& cl_;
    EngineApi& engine_;
    HostDb& db_;
    Options o_;
    RateLimiter limiter_;
    uint64_t slot_{0};                //!< the slot of the next block; 0 = not known
    std::deque<ClPayload> pending_;   //!< the CL's blocks to execute next, oldest first (a fork walk fetched them)
    uint64_t reported_{0};            //!< the block of the last progress line
    uint32_t failures_{0};            //!< failed steps in a row
    uint32_t relocations_{0};         //!< steps in a row that lost the position
    uint64_t located_number_{0}, located_slot_{0};  //!< the last "is at slot" line
};

}  // namespace zilkworm::host

#endif  // HOST_EXEC
