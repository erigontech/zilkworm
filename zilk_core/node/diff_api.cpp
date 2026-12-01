// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#include "diff_api.hpp"

#ifdef HOST_EXEC

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <span>
#include <system_error>
#include <vector>

#include <nlohmann/json.hpp>

#include <zilk_core/node/db_trace.hpp>  // --db-trace role 14
#include <zilk_core/core/common/util.hpp>
#include <zilk_core/node/bal.hpp>
#include <zilk_core/node/checkpoint.hpp>
#include <zilk_core/node/preimage_walk.hpp>
#include <zilk_core/node/z6s.hpp>
#include <zilk_core/print.hpp>

namespace zilkworm::host {

using nlohmann::json;

namespace {

    //! The prefix form's files, and the same range as one Z6SD container
    //! (bal::write_diff), written only when a prepare asks for it ({"z6s":
    //! true}): the form z6m_reconcile and the published diff files take.
    const char* const kSections[] = {".dacct", ".dstor", ".dcode", ".dhdrs", ".dmeta.json", ".z6s"};

    json rpc_error(const json& id, int code, std::string_view msg) {
        return json{{"jsonrpc", "2.0"},
                    {"id", id},
                    {"error", {{"code", code}, {"message", std::string{msg}}}}};
    }
    json rpc_ok(const json& id, json result) {
        return json{{"jsonrpc", "2.0"}, {"id", id}, {"result", std::move(result)}};
    }

    std::string hex_of(uint64_t v) {
        char buf[19];
        const int n = std::snprintf(buf, sizeof buf, "0x%llx", static_cast<unsigned long long>(v));
        return std::string{buf, static_cast<size_t>(n)};
    }
    std::string hex_of(const evmc::bytes32& h) {
        return "0x" + silkworm::to_hex(silkworm::ByteView{h.bytes, 32});
    }

    //! Decimal, or 0x-prefixed hex. Leading zeros are fine, so a 32-byte hex
    //! value whose number fits parses too (`kind=owner`'s `from`).
    std::optional<uint64_t> parse_u64(std::string_view s) {
        const bool pfx = s.size() > 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X');
        if (s.empty() || (pfx && s.size() == 2)) return std::nullopt;
        uint64_t v = 0;
        for (size_t i = pfx ? 2 : 0; i < s.size(); ++i) {
            const char c = s[i];
            unsigned d;
            if (c >= '0' && c <= '9') d = static_cast<unsigned>(c - '0');
            else if (pfx && c >= 'a' && c <= 'f') d = static_cast<unsigned>(c - 'a' + 10);
            else if (pfx && c >= 'A' && c <= 'F') d = static_cast<unsigned>(c - 'A' + 10);
            else return std::nullopt;
            const uint64_t base = pfx ? 16 : 10;
            if (v > (UINT64_MAX - d) / base) return std::nullopt;
            v = v * base + d;
        }
        return v;
    }

    //! Accepts both "0x1f" and a bare JSON number: callers of a bootstrap API
    //! are scripts as often as they are nodes, and refusing 12 in favour of
    //! "0xc" buys nothing.
    std::optional<uint64_t> want_u64(const json& j) {
        if (j.is_number_unsigned()) return j.get<uint64_t>();
        if (!j.is_string()) return std::nullopt;
        return parse_u64(j.get<std::string>());
    }

    //! A 32-byte key as hex, 0x-prefixed or bare, right-aligned: "0" and the
    //! 64-digit zero both name the first key, as a number would. Up to 64
    //! digits; anything else is nullopt, never a throw.
    std::optional<evmc::bytes32> parse_h32(std::string_view s) {
        if (s.size() > 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) s.remove_prefix(2);
        if (s.empty() || s.size() > 64) return std::nullopt;
        evmc::bytes32 out{};
        size_t nib = 64 - s.size();
        for (const char c : s) {
            unsigned d;
            if (c >= '0' && c <= '9') d = static_cast<unsigned>(c - '0');
            else if (c >= 'a' && c <= 'f') d = static_cast<unsigned>(c - 'a' + 10);
            else if (c >= 'A' && c <= 'F') d = static_cast<unsigned>(c - 'A' + 10);
            else return std::nullopt;
            out.bytes[nib / 2] |= static_cast<uint8_t>(d << ((nib % 2 == 0) ? 4 : 0));
            ++nib;
        }
        return out;
    }

    //! The query string of a GET target, split on '&' and '='. No percent
    //! decoding: every value these routes take is hex or decimal. The first
    //! occurrence of a name wins.
    struct Query {
        std::vector<std::pair<std::string_view, std::string_view>> args;
        std::optional<std::string_view> arg(std::string_view name) const {
            for (const auto& [k, v] : args) {
                if (k == name) return v;
            }
            return std::nullopt;
        }
    };
    Query parse_query(std::string_view q) {
        Query out;
        while (!q.empty()) {
            const size_t amp = q.find('&');
            const std::string_view kv = q.substr(0, amp);
            q = amp == std::string_view::npos ? std::string_view{} : q.substr(amp + 1);
            if (kv.empty()) continue;
            const size_t eq = kv.find('=');
            out.args.emplace_back(kv.substr(0, eq),
                                  eq == std::string_view::npos ? std::string_view{} : kv.substr(eq + 1));
        }
        return out;
    }

    GetReply error_reply(int status, std::string_view msg) {
        return GetReply{"application/json", json{{"error", std::string{msg}}}.dump(), status};
    }
    GetReply octets(std::string body) {
        return GetReply{"application/octet-stream", std::move(body)};
    }
    void append_u64(std::string& out, uint64_t v) {
        uint8_t b[8];
        z6s::put_u64_le(v, b);
        out.append(reinterpret_cast<const char*>(b), 8);
    }
    void append_h32(std::string& out, const evmc::bytes32& h) {
        out.append(reinterpret_cast<const char*>(h.bytes), 32);
    }
    void append_bytes(std::string& out, const Bytes& b) {
        out.append(reinterpret_cast<const char*>(b.data()), b.size());
    }

    uint64_t file_size_or_zero(const std::filesystem::path& p) {
        std::error_code ec;
        const auto n = std::filesystem::file_size(p, ec);
        return ec ? 0 : static_cast<uint64_t>(n);
    }

    //! A section is one of a fixed set of suffixes, never a caller-supplied
    //! path fragment: `section` reaches the filesystem, and "../.." must not.
    const char* section_suffix(const std::string& name) {
        for (const char* s : kSections) {
            if (name == s + 1) return s;  // callers say "dacct", not ".dacct"
        }
        return nullptr;
    }

}  // namespace

DiffApi::DiffApi(HostDb& db, DiffApiConfig cfg) : db_{db}, cfg_{std::move(cfg)} {
    std::error_code ec;
    std::filesystem::create_directories(cfg_.cache_dir, ec);
}

DiffApi::~DiffApi() {
    {
        // The pin thread owns the pinned reader; joining it is what releases
        // the mdbx reader slot before the database goes.
        std::unique_lock lk{pin_mu_};
        pin_stop_ = true;
        pin_cv_.notify_all();
    }
    if (pin_thread_.joinable()) pin_thread_.join();
    std::lock_guard lk{mu_};
    while (!prepared_diffs_.empty()) drop_locked(prepared_diffs_.begin()->first);
}

void DiffApi::drop_locked(const std::string& id) {
    auto it = prepared_diffs_.find(id);
    if (it == prepared_diffs_.end()) return;
    std::error_code ec;
    for (const char* s : kSections) {
        std::filesystem::remove(it->second.prefix.string() + s, ec);
    }
    prepared_diffs_.erase(it);
}

void DiffApi::evict_locked() {
    while (prepared_diffs_.size() > cfg_.max_prepared) {
        const std::string* oldest = nullptr;
        uint64_t best = UINT64_MAX;
        for (const auto& [id, p] : prepared_diffs_) {
            if (p.seq < best) { best = p.seq; oldest = &id; }
        }
        if (oldest == nullptr) return;
        drop_locked(*oldest);
    }
}

std::string DiffApi::handle(std::string_view body) {
    const dbtrace::RoleScope rpc_role{dbtrace::kRoleRpc};
    json req;
    try {
        req = json::parse(body);
    } catch (...) {
        return rpc_error(nullptr, -32700, "parse error").dump();
    }

    const bool in_batch = req.is_array();
    uint64_t batch_witness_bytes = 0;  // witness bytes this request has been answered with

    auto one = [&](const json& r) -> json {
        const json id = r.contains("id") ? r["id"] : json(nullptr);
        if (!r.is_object() || !r.contains("method") || !r["method"].is_string()) {
            return rpc_error(id, -32600, "invalid request");
        }
        const std::string m = r["method"].get<std::string>();
        const json params = r.contains("params") ? r["params"] : json::array();

        if (m == "z6m_pendingTransactions") {
            if (pool_ == nullptr) return rpc_error(id, -32601, "no txpool");
            if (!params.is_array() || params.empty() || !params[0].is_array()) {
                return rpc_error(id, -32602, "invalid params");
            }
            std::vector<TxPool::Submission> items;
            items.reserve(params[0].size());
            auto hex_bytes = [](const json& j) -> std::optional<Bytes> {
                if (!j.is_string()) return std::nullopt;
                std::string h = j.get<std::string>();
                if (h.rfind("0x", 0) == 0) h = h.substr(2);
                return silkworm::from_hex(h);
            };
            for (const auto& it : params[0]) {
                if (!it.is_object() || !it.contains("rlp")) continue;
                auto rlp = hex_bytes(it["rlp"]);
                if (!rlp) continue;
                TxPool::Submission sub;
                sub.rlp = std::move(*rlp);
                if (it.contains("blobs") && it["blobs"].is_array() && !it["blobs"].empty()) {
                    TxPool::Sidecar sc;
                    for (const auto& b : it["blobs"]) if (auto x = hex_bytes(b)) sc.blobs.push_back(std::move(*x));
                    if (it.contains("commitments")) for (const auto& b : it["commitments"]) if (auto x = hex_bytes(b)) sc.commitments.push_back(std::move(*x));
                    if (it.contains("proofs")) for (const auto& b : it["proofs"]) if (auto x = hex_bytes(b)) sc.proofs.push_back(std::move(*x));
                    sub.sidecar = std::move(sc);
                }
                items.push_back(std::move(sub));
            }
            const size_t accepted = pool_->add(items);
            const auto st = pool_->stats();
            return rpc_ok(id, json{{"accepted", accepted}, {"pending", st.pending}});
        }
        if (m == "txpool_status") {
            if (pool_ == nullptr) return rpc_error(id, -32601, "no txpool");
            const auto st = pool_->stats();
            return rpc_ok(id, json{{"pending", st.pending}, {"blobs", st.blobs}, {"accepted", st.accepted},
                                   {"rejected", st.rejected}, {"replaced", st.replaced},
                                   {"included", st.included}, {"stale", st.stale}, {"evicted", st.evicted},
                                   {"expired", st.expired},
                                   {"rejected_by", json{{"decode", st.r_decode}, {"chain", st.r_chain}, {"sig", st.r_sig},
                                                        {"nonce_low", st.r_nonce_low}, {"nonce_gap", st.r_nonce_gap},
                                                        {"balance", st.r_balance}, {"fee", st.r_fee}, {"dup", st.r_dup}}}});
        }
        if (m == "z6m_getWitness") {
            if (!witness_source_) return rpc_error(id, -32601, "no witness source");
            const auto n = params.is_array() && !params.empty() ? want_u64(params[0])
                                                                : std::nullopt;
            if (!n) return rpc_error(id, -32602, "invalid params");
            // Checked before the fetch, so a refused call costs nothing: the
            // budget is what makes a long batch of these cheap to answer. The
            // first call is always answered, as it would be outside a batch.
            if (in_batch && batch_witness_bytes != 0 && batch_witness_bytes >= cfg_.max_batch_witness_bytes) {
                return rpc_error(id, -32005, "batch witness budget spent: use GET /witness/<n>");
            }
            try {
                std::optional<WitnessBlock> block;
                const auto w = servable_witness(*n, block);
                // Null, not an error, when the block is not retained: that is the
                // normal answer for a block that rolled out or never landed.
                if (!w) return rpc_ok(id, nullptr);
                batch_witness_bytes += w->size();
                json result = json::object();
                result["block"] = *n;
                // Which block the bytes are for: two branches have a witness at
                // the same height, and a caller that holds a hash can tell them apart.
                if (block) result["hash"] = hex_of(block->hash);
                result["bytes"] = w->size();
                result["witness"] = silkworm::to_hex(silkworm::ByteView{w->data(), w->size()}, true);
                return rpc_ok(id, std::move(result));
            } catch (const std::exception&) {
                return rpc_error(id, -32603, "witness unavailable");
            }
        }
        if (m == "z6m_stateDiffRange") {
            auto txn = db_.begin_read();
            if (!txn) return rpc_error(id, -32603, "db unavailable");
            const Meta meta = db_.get_meta(*txn);
            const uint64_t earliest = journal_floor(*txn, meta);
            return rpc_ok(id, json{{"chainId", hex_of(meta.chain_id)},
                                   {"earliest", hex_of(earliest)},
                                   {"head", hex_of(meta.head)},
                                   {"headStateRoot", hex_of(meta.state_root)},
                                   {"maxRange", hex_of(cfg_.max_range)},
                                   {"servable", earliest < meta.head},
                                   {"maxChunk", hex_of(cfg_.max_chunk)}});
        }

        if (m == "z6m_stateDiffPrepare") {
            if (!params.is_array() || params.size() < 2) {
                return rpc_error(id, -32602, "invalid params");
            }
            const auto from = want_u64(params[0]);
            const auto to = want_u64(params[1]);
            if (!from || !to || *to <= *from) return rpc_error(id, -32602, "invalid params");
            if (*to - *from > cfg_.max_range) {
                return rpc_error(id, -32005, "range too wide: max " + hex_of(cfg_.max_range));
            }

            std::lock_guard lk{mu_};
            const uint64_t seq = ++seq_;
            const std::string ident = "d" + std::to_string(seq) + "-" + std::to_string(*from) +
                                      "-" + std::to_string(*to);
            const auto prefix = cfg_.cache_dir / ident;
            const bool want_z6s = params.size() > 2 && params[2].is_object() && params[2].value("z6s", false);
            auto rep = export_diff(db_, *from, *to, prefix);
            // The container is a second read of the same journal range: its
            // headers chain and its root is checked by whoever applies it, so
            // a reorg between the two reads cannot make it lie, only differ.
            Result<DiffReport> zrep = rep;
            if (rep && want_z6s) zrep = bal::write_diff(db_, bal::WriteOptions{prefix.string() + ".z6s", *from, *to});
            if (!rep || !zrep) {
                // kNotFound here means the range is outside retention, which is
                // the caller's most likely mistake and worth saying plainly.
                const Error e = !rep ? rep.error() : zrep.error();
                std::error_code ec;
                for (const char* s : kSections) std::filesystem::remove(prefix.string() + s, ec);
                return rpc_error(id, e == Error::kNotFound ? -32004 : -32603,
                                 std::string{!rep ? "export_diff: " : "write_diff: "} + to_string(e));
            }

            Prepared p{};
            p.seq = seq;
            p.rep = *rep;
            p.prefix = prefix;
            json sections = json::object();
            for (const char* s : kSections) {
                const uint64_t n = file_size_or_zero(prefix.string() + s);
                p.sections[s + 1] = n;
                sections[s + 1] = hex_of(n);
            }
            prepared_diffs_.emplace(ident, std::move(p));
            evict_locked();
            ++prepared_;

            return rpc_ok(id, json{{"id", ident},
                                   {"from", hex_of(rep->from_block)},
                                   {"to", hex_of(rep->to_block)},
                                   {"fromStateRoot", hex_of(rep->from_state_root)},
                                   {"toStateRoot", hex_of(rep->to_state_root)},
                                   {"sections", sections},
                                   {"accounts", hex_of(rep->accounts)},
                                   {"accountsDeleted", hex_of(rep->accounts_gone)},
                                   {"slots", hex_of(rep->slots)},
                                   {"slotsDeleted", hex_of(rep->slots_gone)},
                                   {"codes", hex_of(rep->codes)},
                                   {"headers", hex_of(rep->headers)}});
        }

        if (m == "z6m_stateDiffChunk") {
            if (!params.is_array() || params.size() < 3 || !params[0].is_string() ||
                !params[1].is_string()) {
                return rpc_error(id, -32602, "invalid params");
            }
            const std::string ident = params[0].get<std::string>();
            const std::string sect = params[1].get<std::string>();
            const auto off = want_u64(params[2]);
            const uint64_t want = params.size() > 3
                                      ? want_u64(params[3]).value_or(cfg_.max_chunk)
                                      : cfg_.max_chunk;
            const char* suffix = section_suffix(sect);
            if (!off || suffix == nullptr) return rpc_error(id, -32602, "invalid params");

            std::filesystem::path path;
            uint64_t total = 0;
            {
                std::lock_guard lk{mu_};
                auto it = prepared_diffs_.find(ident);
                // Evicted, not merely unknown: say so, because the caller's
                // recovery is to prepare again, not to give up.
                if (it == prepared_diffs_.end()) {
                    return rpc_error(id, -32003, "no such prepared diff (expired?)");
                }
                path = it->second.prefix.string() + suffix;
                total = it->second.sections[sect];
            }
            if (*off > total) return rpc_error(id, -32602, "offset past end");

            const uint64_t n = std::min(std::min(want, cfg_.max_chunk), total - *off);
            std::vector<uint8_t> buf(static_cast<size_t>(n));
            if (n != 0) {
                std::FILE* f = std::fopen(path.c_str(), "rb");
                if (f == nullptr) return rpc_error(id, -32603, "section unreadable");
                if (std::fseek(f, static_cast<long>(*off), SEEK_SET) != 0 ||
                    std::fread(buf.data(), 1, buf.size(), f) != buf.size()) {
                    std::fclose(f);
                    return rpc_error(id, -32603, "short read");
                }
                std::fclose(f);
            }
            {
                std::lock_guard lk{mu_};
                ++chunks_;
                bytes_ += n;
            }
            return rpc_ok(id, json{{"data", "0x" + silkworm::to_hex(
                                                  silkworm::ByteView{buf.data(), buf.size()})},
                                   {"offset", hex_of(*off)},
                                   {"length", hex_of(n)},
                                   {"total", hex_of(total)},
                                   {"eof", *off + n >= total}});
        }

        if (m == "z6m_stateDiffRelease") {
            if (!params.is_array() || params.empty() || !params[0].is_string()) {
                return rpc_error(id, -32602, "invalid params");
            }
            std::lock_guard lk{mu_};
            drop_locked(params[0].get<std::string>());
            return rpc_ok(id, json(true));
        }

        return rpc_error(id, -32601, "method not found: " + m);
    };

    if (in_batch) {
        if (req.empty()) return rpc_error(nullptr, -32600, "invalid request").dump();
        json out = json::array();
        for (const auto& r : req) out.push_back(one(r));
        return out.dump();
    }
    return one(req).dump();
}

std::optional<Bytes> DiffApi::servable_witness(uint64_t n, std::optional<WitnessBlock>& block) const {
    auto w = witness_source_(n);
    if (!w) return std::nullopt;
    // Not a witness for the block asked for, or for a block the database does not
    // have canonical: the answer is "not retained", however the source came by it.
    block = witness_block(ByteView{w->data(), w->size()});
    if (block && (block->number != n || !on_canonical_chain(n, *block))) return std::nullopt;
    return w;
}

bool DiffApi::on_canonical_chain(uint64_t n, const WitnessBlock& block) const {
    auto txn = db_.begin_read();
    if (!txn) {
        sys_println("{\"diff_api\":\"witness check: database unavailable\"}");
        return false;
    }
    const Meta meta = db_.get_meta(*txn);
    if (n > meta.head && db_.never_commit()) {
        // No-commit: the head is frozen; blocks above it are the overlay's hash index.
        txn->abort();  // one read transaction per thread
        auto ov = db_.begin_read_overlay();
        if (!ov) return false;
        const auto num = db_.block_number_by_hash(*ov, block.hash);
        return num && *num == n;
    }
    if (n > meta.head) return n == meta.head + 1 && block.parent_hash == meta.head_hash;
    // No canonical row (older than the retention window) is not a contradiction.
    const auto canonical = db_.get_canonical(*txn, n);
    return !canonical || *canonical == block.hash;
}

uint64_t DiffApi::journal_floor(const HostDb::Txn& txn, const Meta& meta) {
    {
        std::lock_guard lk{floor_mu_};
        if (floor_memo_.first == meta.head) return floor_memo_.second;
    }
    // The undo journal is what says which keys a range touched, so the
    // oldest servable base is where the journal actually starts -- which
    // is NOT the retention floor. A freshly imported database has a full
    // retention window's worth of room and not one record in it, and
    // reporting the floor there sends every peer to a prepare that then
    // refuses. Walk back while the records are contiguous instead: a gap
    // ends the range as surely as an absence, because a diff is the union
    // of what the blocks between the endpoints touched. Presence is enough
    // (the raw record, not a decode: a mainnet record is ~3.5 MB).
    const uint64_t ret = db_.options().retention;
    const uint64_t floor = meta.head > ret ? meta.head - ret : 0;
    uint64_t earliest = meta.head;
    for (uint64_t n = meta.head; n > floor; --n) {
        if (!db_.get_undo_raw(txn, n)) break;
        earliest = n - 1;
    }
    std::lock_guard lk{floor_mu_};
    floor_memo_ = {meta.head, earliest};
    return earliest;
}

// ---- the pinned read transaction -------------------------------------------

Result<void> DiffApi::with_pin(const PinJob& job) {
    PinRequest req{};
    req.job = &job;
    std::unique_lock lk{pin_mu_};
    if (pin_stop_) return std::unexpected(Error::kDbIo);
    // Started on first use, so an API that never serves a range never holds
    // a reader slot.
    if (!pin_thread_.joinable()) pin_thread_ = std::thread{[this] { pin_loop(); }};
    pin_queue_.push_back(&req);
    pin_cv_.notify_all();
    pin_cv_.wait(lk, [&] { return req.done; });
    return req.result;
}

void DiffApi::pin_loop() {
    const dbtrace::RoleScope rpc_role{dbtrace::kRoleRpc};
    using clock = std::chrono::steady_clock;
    std::unique_lock lk{pin_mu_};
    // The reader lives here, on this thread's stack, because mdbx binds it to
    // the thread that began it. Nothing else touches it; pin_ is the part the
    // other threads read.
    std::optional<HostDb::Txn> txn;
    auto drop = [&] {
        txn.reset();  // ~Txn aborts the reader: the pages it held are reclaimable again
        pin_.reset();
    };
    auto finish = [&](PinRequest* req, Result<void> r) {
        req->result = std::move(r);
        req->done = true;
        pin_cv_.notify_all();
    };
    for (;;) {
        const auto wake = [&] { return pin_stop_ || pin_drop_ || !pin_queue_.empty(); };
        if (txn) {
            // Wakes at the lease's end at the latest. A lease of zero is an
            // immediate timeout, not a spin: the pin is dropped below and the
            // next wait, with no reader held, is unbounded.
            pin_cv_.wait_until(lk, pin_->last_used + cfg_.pin_lease, wake);
        } else {
            pin_cv_.wait(lk, wake);
        }
        if (pin_stop_) break;
        const auto now = clock::now();
        // The lease is short on purpose. A reader pins the snapshot it began
        // on; mdbx cannot reclaim any page the writer has freed since, so the
        // file grows by the node's whole write rate for as long as the pin is
        // held. Two hours is the hard cap for a pull that never pauses. The
        // writer itself is never blocked by a reader (MVCC), only the reclaim.
        if (txn && (pin_drop_ || now - pin_->last_used >= cfg_.pin_lease ||
                    now - pin_->pinned_at >= cfg_.pin_max_age)) {
            drop();
        }
        if (pin_drop_) {
            pin_drop_ = false;
            pin_cv_.notify_all();  // release_pin waits for this
        }
        if (pin_queue_.empty()) continue;
        PinRequest* req = pin_queue_.front();
        pin_queue_.pop_front();
        if (!txn) {
            auto t = db_.begin_read();
            if (!t) {
                finish(req, std::unexpected(t.error()));
                continue;
            }
            txn = std::move(*t);
            const Meta m = db_.get_meta(*txn);
            PinState st{};
            st.block = m.head;
            st.block_hash = m.head_hash;
            st.state_root = m.state_root;
            st.chain_id = m.chain_id;
            st.next_owner_id = m.next_owner_id;
            st.pinned_at = now;
            st.last_used = now;
            pin_ = st;
        }
        // The job runs without the mutex: only this thread uses the reader, and
        // /checkpoint may read pin_ meanwhile (it does not change during a job).
        const PinState st = *pin_;
        lk.unlock();
        Result<void> r{};
        try {
            (*req->job)(*txn, st);
        } catch (...) {
            r = std::unexpected(Error::kDbIo);
        }
        // A leaf stored as a stub is rebuilt into the transaction's scratch
        // arena, which lives as long as the transaction does; a pull of 45 k
        // ranges would otherwise carry the whole account table in it. The job
        // has copied what it needs out by now.
        txn->reset_scratch();
        lk.lock();
        if (pin_) pin_->last_used = clock::now();
        finish(req, std::move(r));
    }
    drop();
    // Requests that arrived during shutdown are answered, not left waiting.
    while (!pin_queue_.empty()) {
        PinRequest* req = pin_queue_.front();
        pin_queue_.pop_front();
        finish(req, std::unexpected(Error::kDbIo));
    }
}

void DiffApi::release_pin() {
    std::unique_lock lk{pin_mu_};
    if (!pin_thread_.joinable() || !pin_ || pin_stop_) return;
    pin_drop_ = true;
    pin_cv_.notify_all();
    pin_cv_.wait(lk, [&] { return !pin_drop_ || pin_stop_; });
}

std::optional<uint64_t> DiffApi::pinned_block() {
    std::lock_guard lk{pin_mu_};
    if (!pin_) return std::nullopt;
    return pin_->block;
}

// ---- GET routes ---------------------------------------------------------------

namespace {

    //! What every range reply starts with: the block and state root the pinned
    //! snapshot is at, so a client sees which state answered and notices when
    //! its pull crossed a re-pin.
    //!   u64 block (LE) ‖ state_root[32] ‖ record
    std::string range_envelope(uint64_t block, const evmc::bytes32& root) {
        std::string out;
        out.reserve(40);
        append_u64(out, block);
        append_h32(out, root);
        return out;
    }

}  // namespace

std::optional<GetReply> DiffApi::get(std::string_view target) {
    const dbtrace::RoleScope rpc_role{dbtrace::kRoleRpc};
    constexpr std::string_view kWitness = "/witness/";
    constexpr std::string_view kDiffBlock = "/diff/block/";
    // The server does not guard these routes: an allocation for a ~10 MB body
    // that throws must end as a 404, not take the node with it.
    try {
        const size_t q = target.find('?');
        const std::string_view path = target.substr(0, q);
        const std::string_view query = q == std::string_view::npos ? std::string_view{}
                                                                   : target.substr(q + 1);
        if (path == "/checkpoint") return get_checkpoint(query);
        if (path == "/checkpoint/accounts") return get_accounts(query);
        if (path == "/checkpoint/storage") return get_storage(query);
        if (path == "/checkpoint/code") return get_code(query);
        if (path == "/checkpoint/preimages") return get_preimages(query);
        if (path == "/diff") return get_diff(query);
        if (path.starts_with(kDiffBlock)) return get_diff_block(path.substr(kDiffBlock.size()));
        if (!witness_source_ || !path.starts_with(kWitness)) return std::nullopt;
        // Parsed as the JSON-RPC param is: decimal, or 0x-prefixed hex.
        const auto n = parse_u64(path.substr(kWitness.size()));
        if (!n) return std::nullopt;
        std::optional<WitnessBlock> block;
        const auto w = servable_witness(*n, block);
        if (!w) return std::nullopt;
        return GetReply{"application/octet-stream",
                        std::string{reinterpret_cast<const char*>(w->data()), w->size()}};
    } catch (...) {
        return std::nullopt;
    }
}

std::optional<GetReply> DiffApi::get_checkpoint(std::string_view query) {
    const Query qs = parse_query(query);
    if (qs.arg("pin") == std::optional<std::string_view>{"1"}) {
        // Pin now, so the block this reports is the one the ranges will be at.
        if (!with_pin([](const HostDb::Txn&, const PinState&) {})) {
            return error_reply(503, "snapshot unavailable");
        }
    }
    auto txn = db_.begin_read();
    if (!txn) return error_reply(503, "db unavailable");
    const Meta meta = db_.get_meta(*txn);
    const uint64_t floor = journal_floor(*txn, meta);
    std::optional<PinState> st;
    {
        std::lock_guard lk{pin_mu_};
        st = pin_;
    }
    json j = json::object();
    j["chain_id"] = meta.chain_id;
    j["block"] = st ? st->block : meta.head;
    j["block_hash"] = hex_of(st ? st->block_hash : meta.head_hash);
    j["state_root"] = hex_of(st ? st->state_root : meta.state_root);
    j["pinned"] = st.has_value();
    j["pinned_block"] = st ? json(st->block) : json(nullptr);
    j["lease_seconds"] = static_cast<double>(cfg_.pin_lease.count()) / 1000.0;
    j["range_bytes"] = cfg_.range_bytes;
    j["retention_from"] = floor;
    j["head"] = meta.head;
    return GetReply{"application/json", j.dump()};
}

std::optional<GetReply> DiffApi::get_accounts(std::string_view query) {
    const Query qs = parse_query(query);
    const auto from = parse_h32(qs.arg("from").value_or("0"));
    if (!from) return error_reply(400, "from: expected a 32-byte hex key");
    std::string body;
    int status = 200;
    std::string err;
    const auto r = with_pin([&](const HostDb::Txn& txn, const PinState& st) {
        auto range = checkpoint::read_range(db_, txn, evmc::bytes32{}, st.state_root, *from,
                                            cfg_.range_bytes);
        if (!range) {
            status = range.error() == Error::kNotFound ? 404 : 503;
            err = std::string{"account range: "} + to_string(range.error());
            return;
        }
        Bytes rec;
        checkpoint::encode_range(*range, rec);
        body = range_envelope(st.block, st.state_root);
        append_bytes(body, rec);
    });
    if (!r) return error_reply(503, "snapshot unavailable");
    if (status != 200) return error_reply(status, err);
    return octets(std::move(body));
}

std::optional<GetReply> DiffApi::get_storage(std::string_view query) {
    const Query qs = parse_query(query);
    const auto account = qs.arg("account");
    if (!account) return error_reply(400, "account: required (keccak of the address)");
    const auto owner = parse_h32(*account);
    if (!owner || evmc::is_zero(*owner)) return error_reply(400, "account: expected a 32-byte hex key");
    const auto from = parse_h32(qs.arg("from").value_or("0"));
    if (!from) return error_reply(400, "from: expected a 32-byte hex key");
    std::string body;
    int status = 200;
    std::string err;
    const auto r = with_pin([&](const HostDb::Txn& txn, const PinState& st) {
        // The storage root to check the range against comes from the flat
        // row, reached through the owners index. An owner the index knows
        // only by keccak (a trie written without its address) gets no check:
        // zero is "unchecked" to read_range, and the importer's root is the
        // final word either way.
        evmc::bytes32 expected{};
        if (const auto addr = db_.get_owner(txn, *owner)) {
            if (const auto row = db_.get_account(txn, *addr)) expected = row->storage_root;
        }
        auto range = checkpoint::read_range(db_, txn, *owner, expected, *from, cfg_.range_bytes);
        if (!range) {
            status = range.error() == Error::kNotFound ? 404 : 503;
            err = std::string{"storage range: "} + to_string(range.error());
            return;
        }
        Bytes rec;
        checkpoint::encode_range(*range, rec);
        body = range_envelope(st.block, st.state_root);
        append_bytes(body, rec);
    });
    if (!r) return error_reply(503, "snapshot unavailable");
    if (status != 200) return error_reply(status, err);
    return octets(std::move(body));
}

std::optional<GetReply> DiffApi::get_code(std::string_view query) {
    const Query qs = parse_query(query);
    const auto h = qs.arg("hash");
    if (!h) return error_reply(400, "hash: required");
    const auto hash = parse_h32(*h);
    if (!hash) return error_reply(400, "hash: expected a 32-byte hex key");
    // Code is immutable under its hash, so no pin: a reader of its own is
    // cheaper than a round trip to the pin thread, and sees the same bytes.
    auto txn = db_.begin_read();
    if (!txn) return error_reply(503, "db unavailable");
    const auto code = db_.get_code(*txn, *hash);
    if (!code) return std::nullopt;
    return octets(std::string{reinterpret_cast<const char*>(code->data()), code->size()});
}

std::optional<GetReply> DiffApi::get_preimages(std::string_view query) {
    const Query qs = parse_query(query);
    const std::string_view kind = qs.arg("kind").value_or("addr");
    std::optional<uint64_t> limit = cfg_.preimage_page;
    if (const auto l = qs.arg("limit")) limit = parse_u64(*l);
    if (!limit || *limit == 0) return error_reply(400, "limit: expected a positive count");
    // One request is bounded work whatever `limit` says: the walk counts
    // every leaf it visits, so a page can never read more rows than this
    // (plus the path down to it); `next` says where to continue.
    constexpr uint64_t kMaxVisit = 1u << 16;

    if (kind == "addr" || kind == "slot") {
        // The keccak-ordered source: the stub rows of the trie itself, walked
        // in key order from `from` (preimage_walk.hpp). A leaf without a stub
        // (embedded, or written in full on a store without the preimage) has
        // none to give; the page counts those in its trailing u32 so a client
        // knows when it is not the whole truth. Nothing is synthesized, so the
        // pin thread's scratch reset after the job has nothing to free here.
        evmc::bytes32 owner{};
        if (kind == "slot") {
            const auto account = qs.arg("account");
            if (!account) return error_reply(400, "account: required (keccak of the address)");
            const auto o = parse_h32(*account);
            if (!o || evmc::is_zero(*o)) return error_reply(400, "account: expected a 32-byte hex key");
            owner = *o;
        }
        const auto from = parse_h32(qs.arg("from").value_or("0"));
        if (!from) return error_reply(400, "from: expected a 32-byte hex key");
        const size_t rec_len = kind == "slot" ? 64 : 52;
        std::string body;
        int status = 200;
        std::string err;
        const auto r = with_pin([&](const HostDb::Txn& txn, const PinState& st) {
            auto page = walk_preimages(db_, txn, owner, *from, static_cast<size_t>(std::min(*limit, kMaxVisit)));
            if (!page) {
                status = 503;
                err = std::string{"preimage walk: "} + to_string(page.error());
                return;
            }
            if (!page->stopped_at.empty()) sys_println("{\"preimages\":\"walk stopped\",\"why\":\"" + page->stopped_at + "\"}");
            // Offsets: block @0 ‖ state_root @8 ‖ u64 reserved(0) @40 ‖ next_key @48 ‖ u8 complete @80
            //          ‖ u32 n @81 ‖ n × (keccak[32] ‖ addr[20] | slot[32]) @85 ‖ u32 no_preimage @85+n*rec
            // The reserved u64 sits where the by-id form (kind=owner) carries
            // its `u64 next`, so a client reading the wrong kind sees a zero
            // there, not a fragment of a key.
            body = range_envelope(st.block, st.state_root);
            body.reserve(85 + page->records.size() * rec_len + 4);
            append_u64(body, 0);
            append_h32(body, page->next);
            body.push_back(page->complete ? '\x01' : '\x00');
            uint8_t cnt[4];
            z6s::put_u32_le(static_cast<uint32_t>(page->records.size()), cnt);
            body.append(reinterpret_cast<const char*>(cnt), 4);
            for (const auto& rec : page->records) {
                append_h32(body, rec.keccak);
                body.append(reinterpret_cast<const char*>(rec.preimage.data()), rec.preimage_len);
            }
            z6s::put_u32_le(static_cast<uint32_t>(std::min<uint64_t>(page->no_preimage, UINT32_MAX)), cnt);
            body.append(reinterpret_cast<const char*>(cnt), 4);
        });
        if (!r) return error_reply(503, "snapshot unavailable");
        if (status != 200) return error_reply(status, err);
        return octets(std::move(body));
    }

    if (kind != "owner") return error_reply(400, "kind: addr, slot or owner");
    const auto from = parse_u64(qs.arg("from").value_or("1"));
    if (!from) return error_reply(400, "from: expected an owner id (decimal or hex)");
    // kind=owner, the by-id form kept from before the walk existed: the owners
    // index (keccak(address) -> id ‖ [address]), walked by id through
    // owner_by_id, a point lookup per id. The index names an address for an
    // owner once some write did (put_owner, ensure_owner); an owner known by
    // keccak alone is skipped, as is an id an aborted transaction left unused.
    // Not keccak-ordered, and only contracts; what it is good for is listing
    // the owners a store knows, in the order it learnt them. Ids are visited
    // in bounded batches so a request over a stretch with few addresses stays
    // short; `next` says where to continue. Its envelope is the old one, with
    // no reserved word and no trailing count.
    std::string body;
    const auto r = with_pin([&](const HostDb::Txn& txn, const PinState& st) {
        std::string recs;
        uint32_t n = 0;
        uint64_t id = std::max<uint64_t>(*from, 1);  // 0 is the account trie
        const uint64_t end = st.next_owner_id;
        const uint64_t visit_end = std::min(end, id + std::max(*limit, kMaxVisit));
        for (; id < visit_end && n < *limit; ++id) {
            const auto o = db_.owner_by_id(txn, id);
            if (!o || !o->has_addr) continue;
            append_h32(recs, o->hashed);
            recs.append(reinterpret_cast<const char*>(o->addr.bytes), 20);
            ++n;
        }
        // u64 block ‖ state_root[32] ‖ u64 next ‖ u8 complete ‖ u32 n ‖ n × (keccak[32] ‖ addr[20])
        body = range_envelope(st.block, st.state_root);
        append_u64(body, id);
        body.push_back(id >= end ? '\x01' : '\x00');
        uint8_t cnt[4];
        z6s::put_u32_le(n, cnt);
        body.append(reinterpret_cast<const char*>(cnt), 4);
        body += recs;
    });
    if (!r) return error_reply(503, "snapshot unavailable");
    return octets(std::move(body));
}

std::optional<GetReply> DiffApi::get_diff(std::string_view query) {
    const Query qs = parse_query(query);
    const auto fa = qs.arg("from");
    const auto ta = qs.arg("to");
    if (!fa || !ta) return error_reply(400, "from and to: required");
    const auto from = parse_u64(*fa);
    const auto to = parse_u64(*ta);
    if (!from || !to) return error_reply(400, "from, to: expected block numbers");
    if (*to <= *from) return error_reply(400, "to must be above from");
    // A collapsed list is built and encoded in memory; the same cap as the
    // JSON-RPC prepare keeps one request from pinning the node.
    if (*to - *from > cfg_.max_range) return error_reply(400, "range too wide: max " + std::to_string(cfg_.max_range));
    // A reader of this thread's own: a diff is keyed by block numbers, not by
    // the pinned snapshot, and the journal reads the same under any reader at
    // or past `to`.
    auto txn = db_.begin_read();
    if (!txn) return error_reply(503, "db unavailable");
    const Meta meta = db_.get_meta(*txn);
    if (*to > meta.head) return error_reply(416, "to is above the head " + std::to_string(meta.head));
    const uint64_t floor = journal_floor(*txn, meta);
    if (*from < floor) return error_reply(416, "from is below the retention window: earliest " + std::to_string(floor));
    auto diff = bal::collect_diff(db_, *txn, *from, *to);
    if (!diff) {
        if (diff.error() == Error::kNotFound) return error_reply(416, "range outside the retention window");
        return error_reply(503, std::string{"collect_diff: "} + to_string(diff.error()));
    }
    const Bytes ssz = bal::encode_ssz(bal::to_collapsed(*diff));
    // u64 from ‖ u64 to ‖ from_root[32] ‖ to_root[32] ‖ ssz
    std::string body;
    body.reserve(80 + ssz.size());
    append_u64(body, diff->from_block);
    append_u64(body, diff->to_block);
    append_h32(body, diff->from_state_root);
    append_h32(body, diff->to_state_root);
    append_bytes(body, ssz);
    return octets(std::move(body));
}

std::optional<GetReply> DiffApi::get_diff_block(std::string_view rest) {
    const auto n = parse_u64(rest);
    if (!n) return error_reply(400, "expected a block number");
    auto txn = db_.begin_read();
    if (!txn) return error_reply(503, "db unavailable");
    const Meta meta = db_.get_meta(*txn);
    // Servable blocks are (floor, head]: a diff from `floor` covers them.
    if (*n > meta.head) return error_reply(416, "block is above the head " + std::to_string(meta.head));
    const uint64_t floor = journal_floor(*txn, meta);
    if (*n <= floor) return error_reply(416, "block is below the retention window: earliest " + std::to_string(floor + 1));
    auto list = bal::block_access_list(db_, *txn, *n);
    if (!list) {
        if (list.error() == Error::kNotFound) return error_reply(416, "block outside the retention window");
        return error_reply(503, std::string{"block_access_list: "} + to_string(list.error()));
    }
    const Bytes ssz = bal::encode_ssz(*list);
    return octets(std::string{reinterpret_cast<const char*>(ssz.data()), ssz.size()});
}

}  // namespace zilkworm::host

#endif  // HOST_EXEC
