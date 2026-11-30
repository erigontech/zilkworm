// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#include "cl_catchup.hpp"

#ifdef HOST_EXEC

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <thread>

#include <nlohmann/json.hpp>

#include <zilk_core/core/common/util.hpp>

namespace zilkworm::host {

namespace {

//! What to do when the CL cannot be the source of the blocks.
constexpr const char* kRemedy =
    "--catchup-cl cannot fetch what the CL has blinded. Remedy: restart with CATCHUP=el (run-z6m-node.sh; "
    "--catchup-el <an execution client that has the blocks>, with --catchup-erigon for a long gap) or another block source";

std::string num(uint64_t v) { return std::to_string(v); }

std::string hex_root(const evmc::bytes32& h) { return "0x" + silkworm::to_hex(ByteView{h.bytes, sizeof h.bytes}); }

//! The payload's timestamp, from the Engine-API-shaped JSON it rides (the CL's
//! decimal was mapped to hex by to_engine_shape).
uint64_t blk_timestamp(const ClPayload& cp) {
    // The CL's decimal rode to_engine_shape as the Engine API's hex string.
    const nlohmann::json j = nlohmann::json::parse(cp.engine_json);
    const std::string ts = j.value("timestamp", "0x0");
    return std::strtoull(ts.c_str(), nullptr, 16);
}

//! A step that asks to sleep at least this long is PARKED: it executed nothing
//! and will execute nothing until it wakes (idle sleeps 4 s; the CL failures
//! start at 2 s and back off to 2 minutes; a CL that serves a Gloas+ block and
//! no envelope for it, 4 s to a minute; a relocating CL, up to 4 s). A step that executed a block asks for no sleep at
//! all (ClCatchup::advance returns wait 0), so a catch-up that is making
//! progress never trips this and never lands a batch early.
constexpr std::chrono::milliseconds kParkLand{1000};

}  // namespace

ClCatchup::ClCatchup(BeaconSource& cl, EngineApi& engine, HostDb& db, Options o)
    : cl_{cl}, engine_{engine}, db_{db}, o_{std::move(o)}, limiter_{o_.report_every, o_.now} {
    if (!o_.out) {
        o_.out = [](const std::string& line) {
            std::printf("%s\n", line.c_str());
            std::fflush(stdout);
        };
    }
    if (!o_.err) o_.err = [](const std::string& line) { std::fprintf(stderr, "%s\n", line.c_str()); };
}

void ClCatchup::run(const std::function<bool()>& stop) {
    while (!stop()) {
        auto left = step().wait;
        // Every park lands here, whatever parked it -- the CL not answering, a
        // block the CL keeps blinded, a Gloas+ block whose envelope the CL will
        // not give, a chain that keeps moving under the loop, and the loop
        // simply being past the CL's head.
        // A batched catch-up that is parked has no other way to land what it
        // holds: the append trigger and the byte bound both need another block,
        // the flush thread wakes on neither, and the request handlers stopped
        // landing it for the asking (engine_api.cpp, a payload or forkchoice
        // below our head is answered from the DATABASE, where a block the batch
        // holds is simply not found). Left alone that is a stall, not a wait: a
        // CL that restarts onto a persisted head inside the batch, or a
        // 1-block reorg right after the catch-up, is answered SYNCING by a node
        // that holds the block and will not write it -- and on a refused chain
        // (a Gloas+ block with no envelope, or a blinded block) the park never ends.
        //
        // The landing ARMS the drain on the batch's own thread and returns: this
        // thread holds no engine lock, but EngineApi::flush_batch would take one
        // and hold it across every chunk commit of the backlog -- minutes on a
        // 1024-block batch -- behind every newPayload and forkchoiceUpdated
        // (EngineApi::arm_batch_landing). A landing that had already failed is
        // reaped here too, since a parked loop is the only thing left to take it.
        if (left >= kParkLand) {
            if (auto e = engine_.arm_batch_landing()) {
                report("park_flush", engine_.head_locked().number,
                       std::string{"the pending batch would not land: "} + to_string(*e) + "; the catch-up re-executes it");
            }
        }
        while (left.count() > 0 && !stop()) {
            const auto slice = std::min(left, std::chrono::milliseconds{250});
            std::this_thread::sleep_for(slice);
            left -= slice;
        }
    }
}

void ClCatchup::report(const std::string& key, uint64_t at, const std::string& message) {
    uint64_t dropped = 0;
    if (!limiter_.allow(key, &dropped)) return;
    std::string line = "cl-catchup: at " + num(at) + (key == "idle" ? ", waiting: " : ": ") + message;
    if (dropped != 0) line += " (" + num(dropped) + " like it left out since the last)";
    o_.err(line);
}

ClCatchup::Step ClCatchup::fail(const std::string& key, uint64_t at, const std::string& message, uint32_t base_s,
                                uint32_t cap_s) {
    report(key, at, message);
    const uint32_t doublings = std::min<uint32_t>(failures_, 6);
    ++failures_;
    Step s;
    s.wait = std::chrono::seconds{std::min<uint32_t>(cap_s, base_s << doublings)};
    return s;
}

ClCatchup::Step ClCatchup::fail_cl(const std::string& what, uint64_t at) {
    slot_ = 0;
    pending_.clear();
    switch (const int status = cl_.last_status()) {
        case 500:
            // The refusal that matters. Lighthouse keeps a block blinded once its epoch is finalized and rebuilds the
            // payload by asking its execution client for the body; when that client is this node, and this node does not
            // hold the block, the request is circular and no retry will ever succeed.
            return fail("cl_500", at,
                        "the CL cannot serve " + what + " (HTTP 500): it keeps finalized blocks blinded and rebuilds them "
                        "from its execution client, which is this node, and this node does not hold them. " + kRemedy,
                        15, 120);
        case 0:
            return fail("cl_down", at,
                        o_.cl_name + " is not answering (no HTTP response: refused, closed or timed out) when asked for " +
                            what,
                        2, 30);
        case 200:
        case 404: {
            const auto answer = cl_.last_answer();
            if (status == 404 && answer.on_envelope) {
                // The block was answered; the request that came back 404 was its
                // execution payload envelope. Those two are different complaints
                // from the ones above, and one of them is not a complaint about
                // the CL's chain at all: a builder that never revealed a payload
                // leaves that slot with a beacon block and no execution in it,
                // which is ordinary. What the operator needs to be able to tell
                // apart is that, and a CL that serves blocks of this fork while
                // answering 404 for the envelope route on every slot -- which is
                // exactly as invisible, and is the end of the catch-up. One slot
                // cannot decide between them; the line can say which request
                // failed and what the block it belongs to was called.
                return fail("cl_no_envelope", at,
                            o_.cl_name + " served a " + (answer.version.empty() ? std::string{"post-Gloas"} : answer.version) +
                                " block for " + what + " and then answered HTTP 404 for its execution payload envelope: either "
                                "the builder never revealed that slot's payload (which is ordinary on that fork, and leaves the "
                                "slot with no execution in it), or this CL does not serve GET "
                                "/eth/v1/beacon/execution_payload_envelopes at all, which looks the same for every slot it has. "
                                "If every slot looks like this, it cannot be the catch-up's source. " +
                                kRemedy,
                            4, 60);
            }
            // The last request was answered, and the answers do not add up: a block that does not parse, or slots that do
            // not locate the one wanted (the CL's chain changed while we looked, or it has no such block).
            return fail("cl_confused", at,
                        o_.cl_name + " answered, but not with what locates " + what +
                            " (its blocks do not add up: the chain may have changed while we looked, or it has no such block)",
                        4, 60);
        }
        default:
            return fail("cl_http", at,
                        o_.cl_name + " answered HTTP " + num(static_cast<uint64_t>(status)) + " when asked for " + what, 4, 60);
    }
}

ClCatchup::Step ClCatchup::idle(uint64_t at) {
    slot_ = 0;
    failures_ = 0;
    relocations_ = 0;
    // Nothing is landed here. The 4 s sleep this returns is a park, and run()
    // lands what the batch still holds on the way into every park -- the one
    // place that covers this and every failure that parks the loop, and it ARMS
    // the drain rather than waiting for it (see run(), and CatchupBatch::arm_flush
    // for why waiting here held EngineApi::mu_ across the whole backlog).
    report("idle", at, "nothing past our head on the CL yet");
    Step s;
    s.wait = std::chrono::seconds{4};
    return s;
}

ClCatchup::Step ClCatchup::relocate() {
    slot_ = 0;
    pending_.clear();
    // The head moved, or the CL's chain changed under the slot: look again at once. Each look is a round of requests, so a
    // head that keeps moving is progress; but a CL whose answers do not agree with each other must not be asked flat out.
    ++relocations_;
    Step s;
    if (relocations_ > 3) s.wait = std::min(std::chrono::milliseconds{250} * relocations_, std::chrono::milliseconds{4000});
    return s;
}

ClCatchup::Step ClCatchup::step() {
    const auto h = engine_.head_locked();

    ClPayload cp;
    if (!pending_.empty()) {
        cp = pending_.front();  // from a fork walk: no request
    } else {
        // Locate our position once, then walk forward. (The earlier design walked back from the CL head every round, which
        // is O(gap) full-block fetches repeated each time and cannot converge if the chain outruns the walk.)
        if (slot_ == 0) {
            auto s = cl_.slot_for_block(h.number + 1);
            if (!s) return fail_cl("the slot of block " + num(h.number + 1), h.number);
            if (!s->has_value()) return idle(h.number);  // at or ahead of the CL head: newPayload has it from here
            slot_ = **s;
            if (located_number_ != h.number + 1 || located_slot_ != slot_) {
                located_number_ = h.number + 1;
                located_slot_ = slot_;
                say("cl-catchup: block " + num(h.number + 1) + " is at slot " + num(slot_));
            }
        }
        auto got = cl_.payload_at_slot(slot_);
        if (!got) {
            // Not an empty slot -- that is the has_value() case below. A Gloas+ slot whose payload the builder revealed
            // comes back through the envelope endpoint (cl_fetch.cpp); one it never revealed is that has_value() case,
            // because the slot has a beacon block and no execution payload. What is left here is the CL refusing, or a
            // block the catch-up cannot take.
            return fail_cl("the block at slot " + num(slot_), h.number);
        }
        if (!got->has_value()) {
            // An empty slot is ordinary, and the next one is asked for -- unless this is past the CL's head, where every
            // slot is empty and walking on is asking for slots that do not exist as fast as the CL says no.
            auto hd = cl_.head_block_and_slot();
            if (!hd) return fail_cl("its head", h.number);
            if (slot_ >= hd->second) return idle(h.number);
            ++slot_;
            return Step{};
        }
        cp = **got;
    }
    return advance(h, std::move(cp));
}

ClCatchup::Step ClCatchup::advance(const BlockPipeline::HeadInfo& h, ClPayload cp) {
    if (cp.number != h.number + 1) return relocate();  // the head moved under us, or the CL's chain did
    if (cp.parent_hash != h.hash) return fork(h, cp);

    evmc::bytes32 claimed{};
    bool hash_ok = false;
    // The newPayload version whose payload structure the CL's payload rides:
    // the block's fork answers it, exactly what the Engine API's handler
    // passes (Prague and Osaka take V4's, Amsterdam V5's -- its own structure
    // carries the BAL and the slot number -- and every earlier fork, a
    // pre-Cancun shape, rebuilds through V1's read of the payload alone).
    const auto rev = engine_.pipe().config().chain->revision(cp.number, blk_timestamp(cp));
    auto blk = payload_to_block(cp.engine_json, cp.parent_beacon_block_root, cp.requests_hash, claimed,
                                nullptr, nullptr, &hash_ok, nullptr, payload_version_for(rev));
    // The verdict rides hash_ok since payload_to_block grew it: a payload whose
    // blockHash does not commit to its contents is the same rejection it used to
    // return, and the catch-up must not execute a block the CL misnamed.
    if (!blk || !hash_ok) {
        slot_ = 0;
        pending_.clear();
        return fail("rebuild", cp.number, "block " + num(cp.number) + " did not rebuild from the CL's payload", 10, 60);
    }
    const uint64_t gas_used = blk->header.gas_used;
    auto out = engine_.execute_locked(std::move(*blk), o_.batch_commit);
    if (out.status == BlockPipeline::Outcome::Status::kSyncing) {
        // The parent is not the head any more: a newPayload landed between our read of the head and now. Not a failure and
        // nothing to wait for: read the head again.
        return relocate();
    }
    if (out.status != BlockPipeline::Outcome::Status::kValid) {
        slot_ = 0;
        pending_.clear();
        return fail("invalid", cp.number,
                    "block " + num(cp.number) + " not valid (" + out.validation_error +
                        (out.status == BlockPipeline::Outcome::Status::kInternalError ? to_string(out.internal) : "") +
                        ", computed root 0x" + silkworm::to_hex(ByteView{out.state_root.bytes, 32}) + ")",
                    10, 120);
    }
    failures_ = 0;
    relocations_ = 0;
    if (!pending_.empty()) pending_.pop_front();
    slot_ = cp.slot + 1;

    if (cp.number - reported_ >= o_.log_every) {
        reported_ = cp.number;
        // Where node reads came from, not just how far we got. A fallback is the path store missing a position the fold
        // asked for, answered from content instead -- which is the one number that says whether the hash-keyed write can go
        // (unit 17 §17.12). It was never surfaced here, which is why the gap it measures went unnoticed for as long as it
        // did.
        const auto nr = engine_.node_reads();
        // The pipeline's stretches, in ms (us/1000); the previous commit as the
        // sum of its six phases, which cover it end to end.
        const auto commit_ms = [](const BlockPipeline::Outcome& o) {
            return (o.us.commit_begin_write + o.us.commit_block + o.us.commit_txn + o.us.commit_shared +
                    o.us.commit_flat + o.us.commit_after) /
                   1000;
        }(out);
        char buf[640];
        std::snprintf(buf, sizeof buf,
                      "cl-catchup %llu  reads: %llu by position, %llu stale, "
                      "%llu by hash  ms: anc=%u snd=%u pre=%u exec=%u pf=%u root=%u wit=%u "
                      "prev_commit=%u  db: acct=%zu/%ums slot=%zu/%ums code=%zu/%ums "
                      "gas=%llu",
                      static_cast<unsigned long long>(cp.number), static_cast<unsigned long long>(nr.path_hits),
                      static_cast<unsigned long long>(nr.path_bad), static_cast<unsigned long long>(nr.hash_fallbacks),
                      out.us.ancestors / 1000, out.us.senders / 1000, out.us.prewarm / 1000, out.us.exec / 1000,
                      out.us.prefetch / 1000, out.us.root / 1000, out.us.witness / 1000, commit_ms,
                      out.db_accounts, out.us.db_account / 1000, out.db_slots, out.us.db_slot / 1000,
                      out.db_codes, out.us.db_code / 1000, static_cast<unsigned long long>(gas_used));
        say(buf);
    }
    Step s;
    s.executed = true;
    return s;
}

std::optional<ClCatchup::ForkPoint> ClCatchup::fork_point_of(const ClPayload& cur, const BlockPipeline::HeadInfo& h) {
    auto rt = db_.begin_read();
    if (!rt) return std::nullopt;
    // The canonical index: it holds our canonical blocks inside the undo window, and no others.
    const auto n = db_.block_number_by_hash(*rt, cur.parent_hash);
    if (!n || *n + 1 != cur.number) return std::nullopt;
    // At or past our head is not a fork point (the block would extend us, or the index is ahead of the head we read).
    if (*n >= h.number || h.number - *n > o_.retention) return std::nullopt;
    const auto c = db_.get_canonical(*rt, *n);
    if (!c || *c != cur.parent_hash) return std::nullopt;
    return ForkPoint{*n, cur.parent_hash};
}

ClCatchup::Step ClCatchup::fork(const BlockPipeline::HeadInfo& h, const ClPayload& next) {
    pending_.clear();
    slot_ = 0;
    // The fork point is looked for in the canonical index and the undo window,
    // which a batched catch-up has not written yet: its blocks land before the
    // walk (and before the unwind below reads them). No-commit mode has
    // nothing to land and a database that cannot reach the fork point past its
    // own head; the walk then fails as it always does, with the remedy named.
    // Under the engine's lock, taken here: the call runs on the catch-up
    // thread, which holds no lock of the engine's -- a payload must not move
    // the head while the flush decides what lands (flush_batch_locked's
    // contract is that mu_ is held).
    if (auto r = engine_.flush_batch(); !r) {
        return fail("unwind", h.number,
                    std::string{"cannot follow the CL: the pending batch would not land ("} + to_string(r.error()) + ")",
                    30, 120);
    }
    // Walk the CL's canonical chain back from its block after our head, by parent root, until the parent of the block we are
    // at is one of ours. Every step is one request, and none of them is made with the engine's lock held.
    std::vector<ClPayload> walk{next};  // newest first
    ForkPoint fp;
    // The beacon root the next request asks about. It is the parent root of the
    // payload at the back of `walk`, except while the walk steps over a Gloas+
    // beacon block that carries no payload: the block under such a slot is still
    // that slot's child, so the ask moves on from the block response and not from
    // a payload that there is no such thing as.
    evmc::bytes32 probe = next.parent_beacon_block_root;
    size_t stepped = 0;  // payload-less beacon blocks walked past, for the line that says so
    for (size_t fetched = 0;;) {
        const ClPayload& cur = walk.back();
        if (auto f = fork_point_of(cur, h)) {
            fp = *f;
            break;
        }
        if (cur.number <= 1 || cur.number - 1 + o_.retention < h.number) {
            return fail("fork_deep", h.number,
                        "our head " + num(h.number) + " (" + hex_root(h.hash) + ") is not on the CL's chain, and the two part "
                        "ways more than " + num(o_.retention) + " blocks back, further than the undo records go. " + kRemedy,
                        30, 120);
        }
        if (fetched >= o_.max_walk) {
            return fail("fork_long", h.number,
                        "our head " + num(h.number) + " is not on the CL's chain, and no fork point within " +
                            num(o_.max_walk) + " of the CL's blocks. " + kRemedy,
                        30, 120);
        }
        auto parent = cl_.payload_by_root(probe);
        const std::string what = "block " + hex_root(probe) + " (the parent of block " + num(cur.number) +
                                 "), looking for the fork point";
        if (!parent) return fail_cl(what, h.number);
        if (!parent->has_value()) {
            // Two answers come back alike here, and only one of them is a dead
            // end. The CL may have no beacon block with that root at all: pruned,
            // or not on its chain. A walk that follows the CL's own chain by
            // parent root cannot go past that, and says so.
            //
            // Or the block may be there and carry no execution payload, which on
            // Gloas+ is ordinary rather than broken: the builder reveals the
            // payload in the envelope beside the block, and one that never
            // revealed it leaves the slot with a beacon block and nothing to
            // execute -- the spec's "Parent was EMPTY"
            // (process_parent_execution_payload, gloas/beacon-chain.md, returns
            // without applying anything when `bid.parent_block_hash !=
            // parent_bid.block_hash`, and process_execution_payload_bid requires
            // `bid.parent_block_hash == state.latest_block_hash`, so the next
            // block's execution parent is simply the last payload that WAS
            // revealed). This walk does not want that slot's payload -- nothing
            // ran there -- only its place in the chain, which the block response
            // gives, and the source asks for the parent_root it names (a live CL source
            // answers from the block it just read, so that costs no second request;
            // another source may ask again, on a rare path). The payload this walk does find is still checked
            // against the child's parent_hash and number, so stepping over the
            // wrong block cannot pass quietly. Refusing this 404 instead waits
            // for an answer that will never change.
            auto over = cl_.beacon_parent_root(probe);
            if (!over) return fail_cl(what, h.number);
            if (over->has_value()) {
                probe = **over;
                ++stepped;
                ++fetched;  // a step is one of the walk's blocks, whatever the source's requests: it counts against the budget
                continue;
            }
            return fail("cl_404", h.number, "the CL has no " + what + " (HTTP 404): pruned, or not on its chain. " + kRemedy,
                        15, 120);
        }
        if ((*parent)->block_hash != cur.parent_hash || (*parent)->number + 1 != cur.number) {
            return fail("cl_inconsistent", h.number,
                        "the CL's " + what + " is block " + num((*parent)->number) + " " + hex_root((*parent)->block_hash) +
                            ", not the execution parent " + hex_root(cur.parent_hash) + " that its child names",
                        15, 120);
        }
        ++fetched;
        probe = (*parent)->parent_beacon_block_root;
        walk.push_back(**parent);
    }

    // Unwind -- under the engine's lock, and only if the head is still the one this was decided about.
    switch (engine_.unwind_if_head_locked(h.hash, fp.number, fp.hash)) {
        case EngineApi::UnwindIf::kUnwound:
            say("cl-catchup: our " + num(h.number) + " is not the CL's; unwound " + num(h.number - fp.number) +
                " blocks to " + num(fp.number) + ", replaying " + num(walk.size()) + " from the CL" +
                // Why one more beacon block was fetched than there were blocks to
                // replay: the chain had a slot in it with nothing executed.
                (stepped == 0 ? std::string{}
                               : ", " + num(stepped) +
                                     (stepped == 1 ? " beacon slot on the way carried no payload"
                                                   : " beacon slots on the way carried no payload")));
            pending_.assign(walk.rbegin(), walk.rend());  // oldest first: the first one's parent is the fork point
            failures_ = 0;
            return Step{};
        case EngineApi::UnwindIf::kHeadMoved:
            // A payload moved the head while the CL was being asked: the decision is stale, and so is the walk.
            return relocate();
        case EngineApi::UnwindIf::kNotCanonical: return relocate();
        case EngineApi::UnwindIf::kFailed: break;
    }
    return fail("unwind", h.number,
                "cannot unwind to block " + num(fp.number) + " to follow the CL: a block above it has no undo record (blocks "
                "applied by a range --catchup-erigon have none), or the database failed. " + kRemedy,
                30, 120);
}

}  // namespace zilkworm::host

#endif  // HOST_EXEC
