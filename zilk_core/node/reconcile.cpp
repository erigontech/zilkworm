// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#include "reconcile.hpp"

#ifdef HOST_EXEC

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <memory>
#include <regex>

#include <nlohmann/json.hpp>

#include <zilk_core/core/common/util.hpp>
#include <zilk_core/node/bal.hpp>
#include <zilk_core/node/checkpoint.hpp>
#include <zilk_core/node/cl_fetch.hpp>
#include <zilk_core/node/host_db.hpp>
#include <zilk_core/node/z6s.hpp>

namespace zilkworm::host::reconcile {

using nlohmann::json;

namespace {

    std::string hex32(const evmc::bytes32& h) { return "0x" + silkworm::to_hex(ByteView{h.bytes, 32}); }

    double seconds_since(std::chrono::steady_clock::time_point t0) {
        return std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
    }

    struct Emitter {
        const Options& o;
        void operator()(const json& j) const {
            const std::string line = j.dump();
            if (o.emit) {
                o.emit(line);
            } else {
                std::printf("%s\n", line.c_str());
                std::fflush(stdout);
            }
        }
    };

    //! The beacon API's blinded blocks: the execution payload HEADER (hash,
    //! root, number) without the body, which a consensus client keeps for
    //! every block it retains, long after it has pruned the payloads that
    //! /eth/v2/beacon/blocks would have to rebuild from its execution client.
    //! Enough for BeaconSource::slot_for_block, which reads only number and
    //! slot, and for the comparison, which reads the header's roots.
    class BlindedSource final : public BeaconSource {
      public:
        struct Header {
            uint64_t number{0};
            uint64_t slot{0};
            evmc::bytes32 block_hash{};
            evmc::bytes32 state_root{};
            evmc::bytes32 parent_hash{};
        };

        explicit BlindedSource(HttpClient::Options o) : http_{std::move(o)} {}

        Result<std::optional<ClPayload>> head_payload() override { return fetch("head"); }
        Result<std::optional<ClPayload>> payload_at_slot(uint64_t slot) override { return fetch(std::to_string(slot)); }
        Result<std::optional<ClPayload>> payload_by_root(const evmc::bytes32& root) override {
            return fetch("0x" + silkworm::to_hex(ByteView{root.bytes, 32}), root);
        }
        int last_status() const noexcept override { return http_.last_status(); }

        //! The step-over ask, as ClFetch answers it: the parent root of a Gloas+ block that carries no payload header (its
        //! payload rides the envelope), nullopt for any other block or for one the CL has not got.
        Result<std::optional<evmc::bytes32>> beacon_parent_root(const evmc::bytes32& root) override {
            auto raw = http_.get("/eth/v1/beacon/blinded_blocks/0x" + silkworm::to_hex(ByteView{root.bytes, 32}));
            if (!raw) {
                if (last_status() == 404) return std::optional<evmc::bytes32>{};
                return std::unexpected(Error::kUpstream);
            }
            json doc;
            try {
                doc = json::parse(*raw);
            } catch (...) {
                return std::unexpected(Error::kUpstream);
            }
            if (!doc.contains("data") || !doc["data"].contains("message")) return std::optional<evmc::bytes32>{};
            const auto& msg = doc["data"]["message"];
            if (!msg.contains("body") || !is_envelope_body(msg["body"])) return std::optional<evmc::bytes32>{};
            const auto pr = hash_of(msg.value("parent_root", json{}));
            if (!pr) return std::unexpected(Error::kUpstream);
            return std::optional<evmc::bytes32>{*pr};
        }

        //! The header of the last block fetched at `slot`, when one was.
        std::optional<Header> header_at(uint64_t slot) const {
            auto it = seen_.find(slot);
            if (it == seen_.end()) return std::nullopt;
            return it->second;
        }

      private:
        static std::optional<evmc::bytes32> hash_of(const json& j) {
            if (!j.is_string()) return std::nullopt;
            std::string_view s = j.get_ref<const std::string&>();
            if (s.starts_with("0x")) s.remove_prefix(2);
            auto b = silkworm::from_hex(s);
            if (!b || b->size() != 32) return std::nullopt;
            evmc::bytes32 h{};
            std::memcpy(h.bytes, b->data(), 32);
            return h;
        }
        static uint64_t dec_of(const json& j) {
            if (j.is_number_unsigned()) return j.get<uint64_t>();
            if (!j.is_string()) return 0;
            return std::strtoull(j.get_ref<const std::string&>().c_str(), nullptr, 10);
        }

        //! A Gloas+ body: no payload header in it (its payload rides the execution payload envelope), a bid in its place.
        static bool is_envelope_body(const json& body) {
            return body.is_object() && !body.contains("execution_payload_header") &&
                   body.contains("signed_execution_payload_bid");
        }

        Result<std::optional<ClPayload>> fetch(const std::string& id,
                                               const std::optional<evmc::bytes32>& block_root = std::nullopt) {
            auto raw = http_.get("/eth/v1/beacon/blinded_blocks/" + id);
            if (!raw) {
                if (last_status() == 404) return std::optional<ClPayload>{};  // an empty slot
                return std::unexpected(Error::kUpstream);
            }
            json doc;
            try {
                doc = json::parse(*raw);
            } catch (...) {
                return std::unexpected(Error::kUpstream);
            }
            if (!doc.contains("data")) return std::optional<ClPayload>{};
            const auto& msg = doc["data"]["message"];
            const auto& body = msg["body"];
            // A Gloas+ block has no payload header to be blinded to: the bid in its body names the payload, and the payload
            // itself, state root included, is in the envelope the builder revealed. That route is what ClFetch reads for
            // such a block, and what this source reads too; the CL that never got an envelope has no payload for the slot
            // (404, an empty slot, as everywhere else).
            if (is_envelope_body(body)) return fetch_envelope(id, msg, block_root);
            if (!body.contains("execution_payload_header")) return std::optional<ClPayload>{};
            const auto& p = body["execution_payload_header"];
            Header h{};
            const auto bh = hash_of(p.value("block_hash", json{}));
            const auto sr = hash_of(p.value("state_root", json{}));
            const auto ph = hash_of(p.value("parent_hash", json{}));
            if (!bh || !sr || !ph) return std::unexpected(Error::kUpstream);
            h.block_hash = *bh;
            h.state_root = *sr;
            h.parent_hash = *ph;
            h.number = dec_of(p.value("block_number", json{}));
            h.slot = dec_of(msg.value("slot", json{}));
            return record(h);
        }

        //! The execution payload envelope of a Gloas+ block, read for the header's fields. The checks are ClFetch's: the
        //! envelope stands where the block does (same parent beacon root, and the block's own root when asked by root), and
        //! its payload is the one the block's bid names.
        Result<std::optional<ClPayload>> fetch_envelope(const std::string& id, const json& msg,
                                                        const std::optional<evmc::bytes32>& block_root) {
            auto raw = http_.get("/eth/v1/beacon/execution_payload_envelopes/" + id);
            if (!raw) {
                if (last_status() == 404) return std::optional<ClPayload>{};  // never revealed: no payload at all
                return std::unexpected(Error::kUpstream);
            }
            json doc;
            try {
                doc = json::parse(*raw);
            } catch (...) {
                return std::unexpected(Error::kUpstream);
            }
            if (!doc.contains("data") || !doc["data"].is_object() || !doc["data"].contains("message"))
                return std::unexpected(Error::kUpstream);
            const auto& env = doc["data"]["message"];
            if (!env.is_object() || !env.contains("payload") || !env["payload"].is_object())
                return std::unexpected(Error::kUpstream);
            const auto env_parent = hash_of(env.value("parent_beacon_block_root", json{}));
            const auto env_root = hash_of(env.value("beacon_block_root", json{}));
            const auto msg_parent = hash_of(msg.value("parent_root", json{}));
            if (!env_parent || !env_root || !msg_parent || *env_parent != *msg_parent) return std::unexpected(Error::kUpstream);
            if (block_root && *env_root != *block_root) return std::unexpected(Error::kUpstream);
            const auto& p = env["payload"];
            const auto bh = hash_of(p.value("block_hash", json{}));
            const auto sr = hash_of(p.value("state_root", json{}));
            const auto ph = hash_of(p.value("parent_hash", json{}));
            if (!bh || !sr || !ph) return std::unexpected(Error::kUpstream);
            std::optional<evmc::bytes32> bid_hash;
            const auto& body = msg["body"];
            if (body["signed_execution_payload_bid"].is_object() && body["signed_execution_payload_bid"].contains("message") &&
                body["signed_execution_payload_bid"]["message"].is_object()) {
                bid_hash = hash_of(body["signed_execution_payload_bid"]["message"].value("block_hash", json{}));
            }
            if (!bid_hash || *bid_hash != *bh) return std::unexpected(Error::kUpstream);
            Header h{};
            h.block_hash = *bh;
            h.state_root = *sr;
            h.parent_hash = *ph;
            h.number = dec_of(p.value("block_number", json{}));
            h.slot = dec_of(msg.value("slot", json{}));
            return record(h);
        }

        std::optional<ClPayload> record(const Header& h) {
            seen_[h.slot] = h;
            ClPayload cp{};
            cp.number = h.number;
            cp.slot = h.slot;
            cp.block_hash = h.block_hash;
            cp.parent_hash = h.parent_hash;
            return cp;
        }

        HttpClient http_;
        std::map<uint64_t, Header> seen_;
    };

    //! "http://host:port", "host:port" or "host" (port 5052, the beacon API's usual).
    std::optional<HttpClient::Options> parse_beacon_url(std::string s) {
        HttpClient::Options o{};
        o.port = 5052;
        if (s.rfind("https://", 0) == 0) return std::nullopt;  // no TLS here (http_client.hpp)
        if (s.rfind("http://", 0) == 0) s = s.substr(7);
        if (auto slash = s.find('/'); slash != std::string::npos) s = s.substr(0, slash);
        if (auto colon = s.rfind(':'); colon != std::string::npos) {
            o.port = static_cast<uint16_t>(std::strtoul(s.substr(colon + 1).c_str(), nullptr, 10));
            s = s.substr(0, colon);
        }
        if (s.empty()) return std::nullopt;
        o.host = s;
        return o;
    }

    //! The beacon comparison for `head`: slot found as cl_fetch does (an
    //! empty slot stepped over), then the blinded block's execution header
    //! against the store's. Never changes the exit code: the applies already
    //! proved the roots; this says whether the chain they prove is the one the
    //! consensus client follows.
    std::optional<bool> beacon_compare(const Options& o, const Emitter& emit, uint64_t head,
                                       const evmc::bytes32& head_hash, const evmc::bytes32& state_root) {
        auto ho = parse_beacon_url(o.beacon_url);
        if (!ho) {
            emit(json{{"reconcile", "beacon"}, {"ok", false}, {"error", "bad url (http://host:port)"}});
            return std::nullopt;
        }
        BlindedSource src{*ho};
        auto slot = src.slot_for_block(head);
        if (!slot) {
            emit(json{{"reconcile", "beacon"}, {"ok", false}, {"block", head},
                      {"error", std::string{"slot lookup: "} + to_string(slot.error())},
                      {"http_status", src.last_status()}});
            return std::nullopt;
        }
        if (!slot->has_value()) {
            emit(json{{"reconcile", "beacon"}, {"ok", false}, {"block", head}, {"error", "block is beyond the beacon head"}});
            return std::nullopt;
        }
        auto h = src.header_at(**slot);
        if (!h) {
            // slot_for_block found it, so it was fetched; a second GET only if the cache missed.
            auto got = src.payload_at_slot(**slot);
            if (!got || !got->has_value()) {
                emit(json{{"reconcile", "beacon"}, {"ok", false}, {"block", head}, {"slot", **slot},
                          {"error", "blinded block not served"}});
                return std::nullopt;
            }
            h = src.header_at(**slot);
            if (!h) return std::nullopt;
        }
        const bool hash_ok = h->block_hash == head_hash;
        const bool root_ok = h->state_root == state_root;
        emit(json{{"reconcile", "beacon"},
                  {"ok", hash_ok && root_ok},
                  {"block", head},
                  {"slot", h->slot},
                  {"block_hash", json{{"store", hex32(head_hash)}, {"beacon", hex32(h->block_hash)}}},
                  {"state_root", json{{"store", hex32(state_root)}, {"beacon", hex32(h->state_root)}}}});
        return hash_ok && root_ok;
    }

    HostDb::Options apply_options(const Options& o, bool stub_storage) {
        HostDb::Options dbo{};
        dbo.exclusive = true;
        // An imported store has an empty hash-keyed node table and nothing
        // may grow one: every consumer runs it with the hash-keyed write off.
        dbo.write_hash_nodes = false;
        dbo.stub_storage_leaves = stub_storage;
        dbo.extent_dir = o.extent_dir;
        dbo.extent_k = o.extent_k;
        dbo.dirty_pages_limit = o.dirty_pages_limit;
        if (o.map_size != 0) dbo.map_size = o.map_size;
        return dbo;
    }

}  // namespace

Result<std::vector<DiffFile>> scan_diffs(const std::filesystem::path& dir) {
    std::vector<DiffFile> out;
    std::error_code ec;
    if (!std::filesystem::is_directory(dir, ec)) return std::unexpected(Error::kNotFound);
    static const std::regex name_re{R"(^diff-([0-9]+)-([0-9]+)\.z6s$)"};
    for (const auto& e : std::filesystem::directory_iterator{dir, ec}) {
        if (!e.is_regular_file(ec)) continue;
        const std::string name = e.path().filename().string();
        std::smatch m;
        if (!std::regex_match(name, m, name_re)) continue;
        DiffFile f{};
        f.path = e.path();
        f.from = std::strtoull(m[1].str().c_str(), nullptr, 10);
        f.to = std::strtoull(m[2].str().c_str(), nullptr, 10);
        z6s::Reader r;
        if (auto o = r.open(f.path); !o) return std::unexpected(o.error());
        if (!r.header().is_diff()) return std::unexpected(Error::kBadSnapshot);
        if (r.header().from_block != f.from || r.header().block_number != f.to || f.to <= f.from) {
            return std::unexpected(Error::kBadSnapshot);
        }
        f.chain_id = r.header().chain_id;
        f.block_hash = r.header().block_hash;
        f.state_root = r.header().state_root;
        out.push_back(std::move(f));
    }
    if (ec) return std::unexpected(Error::kDbIo);
    std::sort(out.begin(), out.end(), [](const DiffFile& a, const DiffFile& b) {
        return a.from != b.from ? a.from < b.from : a.to < b.to;
    });
    return out;
}

Chain chain_from(const std::vector<DiffFile>& files, uint64_t head, uint64_t to) {
    Chain c{};
    if (to != 0 && to <= head) return c;  // already there: nothing to do, not a gap
    uint64_t at = head;
    bool reached_to = false;
    for (const auto& f : files) {
        if (f.to <= head) continue;  // already in the store
        if (f.from != at) {
            // Two files from the same base (a re-export) are not a gap: the
            // first that chains was taken, and this one is just a duplicate
            // of a range already covered.
            if (f.from < at) continue;
            c.ok = false;
            c.expected_from = at;
            c.found = f.from;
            return c;
        }
        if (to != 0 && f.to > to) {
            c.ok = false;
            c.expected_from = at;
            c.found = f.from;
            return c;  // the chain passes --to without a file ending there
        }
        c.files.push_back(f);
        at = f.to;
        if (to != 0 && at == to) {
            reached_to = true;
            break;
        }
    }
    if (to != 0 && !reached_to) {
        c.ok = false;
        c.expected_from = at;
        c.found = 0;
    }
    return c;
}

int run(const Options& o, Report* out) {
    const auto t0 = std::chrono::steady_clock::now();
    Report rep{};
    const Emitter emit{o};
    auto finish = [&](int code) {
        rep.seconds = seconds_since(t0);
        if (out != nullptr) *out = rep;
        return code;
    };
    auto fail = [&](std::string why, const json& extra = json::object()) {
        json j{{"reconcile", "failed"}, {"error", why}};
        for (auto it = extra.begin(); it != extra.end(); ++it) j[it.key()] = it.value();
        emit(j);
        rep.error = std::move(why);
        return finish(kFailed);
    };

    std::error_code ec;
    const bool exists = std::filesystem::exists(o.db, ec);
    const bool have_checkpoint = !o.checkpoint.empty() || !o.checkpoint_dir.empty();
    std::unique_ptr<HostDb> db;
    bool stub_storage = o.stub_storage_leaves;

    Meta meta{};
    if (!exists && o.dry_run) {
        // Nothing is built for a plan: the checkpoint's own header says the
        // block the store would start at.
        if (!have_checkpoint) return fail("store does not exist and no checkpoint was given", {{"db", o.db.string()}});
        const std::filesystem::path hf = !o.checkpoint.empty() ? o.checkpoint : o.checkpoint_dir / "headers-0000.z6s";
        z6s::Reader r;
        if (auto x = r.open(hf); !x || !r.header().is_checkpoint()) {
            return fail("cannot read the checkpoint's header", {{"file", hf.string()}});
        }
        meta.head = r.header().block_number;
        meta.head_hash = r.header().block_hash;
        meta.state_root = r.header().state_root;
        meta.chain_id = r.header().chain_id;
        emit(json{{"reconcile", "import"}, {"dry_run", true}, {"in", o.checkpoint.string()},
                  {"in_dir", o.checkpoint_dir.string()}, {"block", meta.head}});
    } else if (!exists) {
        // A store that does not exist is made from the checkpoint. The file's
        // absence decides, not the meta: a store with an extent region cannot
        // be opened to read its meta without the region, and opening a fresh
        // store WITH the region stamps it, which the importer's bulk build
        // must not find (checkpoint.hpp, ImportOptions::extent_dir).
        if (!have_checkpoint) return fail("store does not exist and no checkpoint was given", {{"db", o.db.string()}});
        HostDb::Options dbo{};
        dbo.exclusive = true;
        dbo.write_hash_nodes = false;
        dbo.stub_storage_leaves = true;  // as z6m_import: a checkpoint carries every slot's preimage
        if (o.map_size != 0) dbo.map_size = o.map_size;
        auto opened = HostDb::open(o.db, dbo);
        if (!opened) return fail(std::string{"cannot create the store: "} + to_string(opened.error()));
        checkpoint::ImportOptions co{};
        co.in = o.checkpoint;
        co.in_dir = o.checkpoint_dir;
        co.tmp_dir = o.tmp_dir.empty() ? std::filesystem::path{o.db.string() + ".tmp"} : o.tmp_dir;
        co.sort_buffer_bytes = o.sort_buffer_bytes;
        co.threads = o.import_threads;
        co.extent_dir = o.extent_dir;
        co.extent_k = o.extent_k;
        emit(json{{"reconcile", "import"},
                  {"in", o.checkpoint.string()},
                  {"in_dir", o.checkpoint_dir.string()},
                  {"db", o.db.string()},
                  {"extent_dir", o.extent_dir.string()}});
        auto ir = checkpoint::import_checkpoint(**opened, co);
        if (!ir || !ir->root_ok) {
            (*opened).reset();
            return fail(std::string{"import: "} + (ir ? "root mismatch" : to_string(ir.error())));
        }
        emit(json{{"reconcile", "imported"},
                  {"block", ir->block_number},
                  {"block_hash", hex32(ir->block_hash)},
                  {"state_root", hex32(ir->computed_root)},
                  {"accounts", ir->accounts},
                  {"slots", ir->slots},
                  {"seconds", ir->seconds}});
        rep.imported = true;
        stub_storage = true;
        (*opened).reset();  // reopened below with the region, as the node would open it
    }

    if (exists || !o.dry_run) {
        auto opened = HostDb::open(o.db, apply_options(o, stub_storage));
        if (!opened) {
            return fail(std::string{"cannot open the store: "} + to_string(opened.error()) +
                        " (another process holding it open, or an extent region not given?)");
        }
        db = std::move(*opened);
        auto rt = db->begin_read();
        if (!rt) return fail("cannot read the store");
        meta = db->get_meta(*rt);
        if (meta.head == 0) {
            db.reset();
            return fail("the store has no head: an empty file; remove it and give --checkpoint to build it",
                        {{"db", o.db.string()}});
        }
    }
    rep.head_before = meta.head;
    rep.head = meta.head;
    rep.head_hash = meta.head_hash;
    rep.state_root = meta.state_root;

    auto files = scan_diffs(o.diffs);
    if (!files) return fail(std::string{"cannot read the diff directory: "} + to_string(files.error()), {{"diffs", o.diffs.string()}});
    for (const auto& f : *files) {
        if (f.chain_id != meta.chain_id) {
            return fail("a diff file is for another chain",
                        {{"file", f.path.string()}, {"chain_id", f.chain_id}, {"store_chain_id", meta.chain_id}});
        }
    }
    const Chain chain = chain_from(*files, meta.head, o.to);
    if (!chain.ok) {
        emit(json{{"reconcile", "gap"}, {"head", meta.head}, {"expected_from", chain.expected_from}, {"found", chain.found},
                  {"to", o.to}, {"files_seen", files->size()}});
        rep.error = "gap";
        return finish(kGap);
    }
    rep.plan = chain.files;
    {
        json plan = json::array();
        for (const auto& f : chain.files) {
            plan.push_back(json{{"file", f.path.filename().string()}, {"from", f.from}, {"to", f.to},
                                {"block_hash", hex32(f.block_hash)}, {"state_root", hex32(f.state_root)}});
        }
        emit(json{{"reconcile", o.dry_run ? "plan" : "start"}, {"head", meta.head}, {"head_hash", hex32(meta.head_hash)},
                  {"state_root", hex32(meta.state_root)}, {"files", plan}});
    }
    if (o.dry_run) {
        db.reset();
        return finish(kDone);
    }

    for (const auto& f : chain.files) {
        const auto ta = std::chrono::steady_clock::now();
        auto r = bal::apply_diff(*db, f.path, o.warm_threads);
        if (!r) {
            db.reset();
            return fail(std::string{"apply: "} + to_string(r.error()),
                        {{"file", f.path.filename().string()}, {"from", f.from}, {"to", f.to}, {"head", rep.head}});
        }
        {
            auto rt = db->begin_read();
            if (!rt) return fail("cannot read the store");
            meta = db->get_meta(*rt);
        }
        ++rep.applied;
        rep.head = meta.head;
        rep.head_hash = meta.head_hash;
        rep.state_root = meta.state_root;
        emit(json{{"reconcile", "applied"}, {"from", f.from}, {"to", f.to}, {"block_hash", hex32(meta.head_hash)},
                  {"state_root", hex32(meta.state_root)}, {"accounts", r->accounts}, {"slots", r->slots},
                  {"nodes", r->nodes}, {"seconds", seconds_since(ta)}});
    }
    db.reset();

    emit(json{{"reconcile", "done"}, {"head", rep.head}, {"block_hash", hex32(rep.head_hash)},
              {"state_root", hex32(rep.state_root)}, {"files", rep.applied}, {"seconds", seconds_since(t0)}});

    if (!o.beacon_url.empty()) {
        rep.beacon_ok = beacon_compare(o, emit, rep.head, rep.head_hash, rep.state_root);
    }
    return finish(kDone);
}

}  // namespace zilkworm::host::reconcile

#endif  // HOST_EXEC
