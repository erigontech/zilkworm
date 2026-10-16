// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#include "diff_api.hpp"

#ifdef HOST_EXEC

#include <cstdio>
#include <system_error>
#include <vector>

#include <nlohmann/json.hpp>

#include <zilk_core/core/common/util.hpp>
#include <zilk_core/print.hpp>

namespace zilkworm::host {

using nlohmann::json;

namespace {

    const char* const kSections[] = {".dacct", ".dstor", ".dcode", ".dhdrs", ".dmeta.json"};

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

    //! Accepts both "0x1f" and a bare JSON number: callers of a bootstrap API
    //! are scripts as often as they are nodes, and refusing 12 in favour of
    //! "0xc" buys nothing.
    std::optional<uint64_t> want_u64(const json& j) {
        if (j.is_number_unsigned()) return j.get<uint64_t>();
        if (!j.is_string()) return std::nullopt;
        const std::string s = j.get<std::string>();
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
            // The undo journal is what says which keys a range touched, so the
            // oldest servable base is where the journal actually starts -- which
            // is NOT the retention floor. A freshly imported database has a full
            // retention window's worth of room and not one record in it, and
            // reporting the floor there sends every peer to a prepare that then
            // refuses. Walk back while the records are contiguous instead: a gap
            // ends the range as surely as an absence, because a diff is the union
            // of what the blocks between the endpoints touched.
            const uint64_t ret = db_.options().retention;
            const uint64_t floor = meta.head > ret ? meta.head - ret : 0;
            uint64_t earliest = meta.head;
            for (uint64_t n = meta.head; n > floor; --n) {
                if (!db_.get_undo(*txn, n)) break;
                earliest = n - 1;
            }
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
            auto rep = export_diff(db_, *from, *to, prefix);
            if (!rep) {
                // kNotFound here means the range is outside retention, which is
                // the caller's most likely mistake and worth saying plainly.
                std::error_code ec;
                for (const char* s : kSections) std::filesystem::remove(prefix.string() + s, ec);
                return rpc_error(id, rep.error() == Error::kNotFound ? -32004 : -32603,
                                 std::string{"export_diff: "} + to_string(rep.error()));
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
    if (n > meta.head) return n == meta.head + 1 && block.parent_hash == meta.head_hash;
    // No canonical row (older than the retention window) is not a contradiction.
    const auto canonical = db_.get_canonical(*txn, n);
    return !canonical || *canonical == block.hash;
}

std::optional<GetReply> DiffApi::get(std::string_view target) {
    constexpr std::string_view kWitness = "/witness/";
    if (!witness_source_ || !target.starts_with(kWitness)) return std::nullopt;
    // The server does not guard this route: an allocation for a ~10 MB body that
    // throws must end as a 404, not take the node with it.
    try {
        // Parsed as the JSON-RPC param is: decimal, or 0x-prefixed hex.
        const auto n = want_u64(json(std::string{target.substr(kWitness.size())}));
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

}  // namespace zilkworm::host

#endif  // HOST_EXEC
