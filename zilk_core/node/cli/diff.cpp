// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// State diffs from the command line: write one, apply one, or pull one from a
// node that is serving them.
//
// The bootstrap this exists for: take base-<N> once, apply diff N->M to reach a
// head close enough to the chain that ordinary sync covers the rest. `fetch`
// plus `apply` is that, without either side holding the whole diff in memory.

#include <cstdio>
#include <cstring>
#include <filesystem>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include <zilk_core/core/common/util.hpp>
#include <zilk_core/node/bal.hpp>
#include <zilk_core/node/http_client.hpp>
#include <zilk_core/node/state_diff.hpp>
#include <zilk_core/node/z6s.hpp>

using namespace zilkworm::host;
using nlohmann::json;

namespace {

void usage() {
    std::puts(
        "z6m_diff <command> [options]\n"
        "\n"
        "  export --db <path> --from <n> --to <n> --out <prefix>\n"
        "      Write the net change over (from, to] as <prefix>.dacct/.dstor/\n"
        "      .dcode/.dhdrs/.dmeta.json. `from` must be inside the undo\n"
        "      journal's retention window: that is what says which keys moved.\n"
        "\n"
        "  export --db <path> --from <n> --to <n> --z6s <file> [--per-block]\n"
        "      The same change as one .z6s container (magic Z6SD): a collapsed\n"
        "      EIP-7928 access list for the range, new bytecodes and headers;\n"
        "      with --per-block also one access list per block (the list recorded\n"
        "      as the block ran where the store has it, the journal's otherwise).\n"
        "\n"
        "  apply --db <path> --in <prefix|file.z6s> [--warm-threads <n>] [--dirty-pages <n>]\n"
        "        [--no-hash-nodes] [--extent-dir <dir>]   (use exactly as the node does for this db)\n"
        "      Apply a diff to a database sitting at its from_block. The root is\n"
        "      recomputed and checked, not taken from the diff's word for it.\n"
        "      A .z6s file is told from a prefix by its magic. The store is opened\n"
        "      exclusively: the apply refuses to run beside a node on the same store.\n"
        "      A store with an extent region must be given its --extent-dir.\n"
        "\n"
        "  info --in <file.z6s>\n"
        "      The header and section table of a checkpoint or diff file as one JSON\n"
        "      line, without reading or checking the bodies.\n"
        "\n"
        "  fetch --peer <host:port> [--out <prefix>] [--z6s <file>] [--from <n>] [--to <n>]\n"
        "      Pull a diff from a node running with --diff-port. Without --from,\n"
        "      the oldest the peer can serve; without --to, its head. --out takes\n"
        "      the prefix form, --z6s the same range as one Z6SD container (what\n"
        "      z6m_reconcile and the published diff-<from>-<to>.z6s files are);\n"
        "      either or both. With --z6s, `from` is never moved to fit the window.\n"
        "\n"
        "  range --peer <host:port>\n"
        "      What range that peer can serve.\n"
        "\n"
        "A diff spans the serving node's undo journal, so it reaches back exactly\n"
        "as far as that node's --retention. At the default 512 and 12s slots that\n"
        "is under two hours; bridging a base snapshot that is a day old wants\n"
        "either a serving node with a larger retention, or several diffs applied\n"
        "in sequence -- each one checks the head and root it starts from, so a\n"
        "chain of them verifies itself.\n");
}

std::string hex_u64(uint64_t v) {
    char b[19];
    const int n = std::snprintf(b, sizeof b, "0x%llx", static_cast<unsigned long long>(v));
    return std::string{b, static_cast<size_t>(n)};
}

uint64_t from_hex_u64(const json& j) {
    if (j.is_number_unsigned()) return j.get<uint64_t>();
    const std::string s = j.get<std::string>();
    return std::strtoull(s.c_str() + (s.rfind("0x", 0) == 0 ? 2 : 0), nullptr, 16);
}

std::pair<std::string, uint16_t> split_hostport(const std::string& s) {
    const auto colon = s.rfind(':');
    if (colon == std::string::npos) return {s, 8552};
    return {s.substr(0, colon),
            static_cast<uint16_t>(std::stoi(s.substr(colon + 1)))};
}

//! One JSON-RPC call, with the peer's error surfaced rather than swallowed.
std::optional<json> call(HttpClient& c, const std::string& method, const json& params) {
    const json req{{"jsonrpc", "2.0"}, {"id", 1}, {"method", method}, {"params", params}};
    auto resp = c.post_json(req.dump());
    if (!resp) {
        std::fprintf(stderr, "%s: transport: %s\n", method.c_str(), to_string(resp.error()));
        return std::nullopt;
    }
    json j;
    try {
        j = json::parse(*resp);
    } catch (const std::exception& e) {
        std::fprintf(stderr, "%s: bad response: %s\n", method.c_str(), e.what());
        return std::nullopt;
    }
    if (j.contains("error")) {
        std::fprintf(stderr, "%s: peer: %s\n", method.c_str(), j["error"].dump().c_str());
        return std::nullopt;
    }
    if (!j.contains("result")) {
        std::fprintf(stderr, "%s: response has no result\n", method.c_str());
        return std::nullopt;
    }
    return j["result"];
}

bool write_section(HttpClient& c, const std::string& id, const std::string& section,
                   const std::filesystem::path& path, uint64_t& bytes_out) {
    std::FILE* f = std::fopen(path.c_str(), "wb");
    if (f == nullptr) {
        std::fprintf(stderr, "cannot write %s\n", path.c_str());
        return false;
    }
    uint64_t off = 0;
    for (;;) {
        auto res = call(c, "z6m_stateDiffChunk", json::array({id, section, hex_u64(off)}));
        if (!res) { std::fclose(f); return false; }
        const auto data = silkworm::from_hex((*res)["data"].get<std::string>());
        if (!data) {
            std::fprintf(stderr, "%s: peer sent data that is not hex\n", section.c_str());
            std::fclose(f);
            return false;
        }
        if (!data->empty() &&
            std::fwrite(data->data(), 1, data->size(), f) != data->size()) {
            std::fprintf(stderr, "short write to %s\n", path.c_str());
            std::fclose(f);
            return false;
        }
        off += data->size();
        if ((*res)["eof"].get<bool>()) break;
        if (data->empty()) {
            // Not eof and no bytes: the peer would have us spin forever.
            std::fprintf(stderr, "%s: peer made no progress at offset %llu\n", section.c_str(),
                         static_cast<unsigned long long>(off));
            std::fclose(f);
            return false;
        }
    }
    if (std::fclose(f) != 0) {
        std::fprintf(stderr, "cannot close %s\n", path.c_str());
        return false;
    }
    bytes_out = off;
    return true;
}

int cmd_fetch(const std::string& peer, const std::string& out, const std::string& z6s_out, uint64_t from,
              uint64_t to) {
    const auto [host, port] = split_hostport(peer);
    HttpClient::Options o{};
    o.host = host;
    o.port = port;
    HttpClient c{o};

    auto range = call(c, "z6m_stateDiffRange", json::array());
    if (!range) return 1;
    const uint64_t earliest = from_hex_u64((*range)["earliest"]);
    const uint64_t head = from_hex_u64((*range)["head"]);
    if (earliest >= head) {
        std::fprintf(stderr,
                     "peer has no diffs to serve: its head is %llu and its undo journal is\n"
                     "empty (a freshly imported database has not executed any blocks yet).\n",
                     static_cast<unsigned long long>(head));
        return 1;
    }
    if (from == 0) from = earliest;
    if (to == 0) to = head;
    std::printf("peer serves %llu..%llu; requesting %llu..%llu\n",
                static_cast<unsigned long long>(earliest), static_cast<unsigned long long>(head),
                static_cast<unsigned long long>(from), static_cast<unsigned long long>(to));

    // The container is written on the peer only when asked for: it is a
    // second pass over the same journal range.
    auto prepare = [&] {
        json p = json::array({hex_u64(from), hex_u64(to)});
        if (!z6s_out.empty()) p.push_back(json{{"z6s", true}});
        return call(c, "z6m_stateDiffPrepare", p);
    };
    auto prep = prepare();
    // A .z6s names its base block and is applied only on a store at that
    // block's hash: moving `from` would hand back a file for another base.
    if (!prep && !z6s_out.empty()) return 1;
    if (!prep) {
        // The window moves while we talk to it: a node executing blocks retires
        // undo records from the back, and a range that was servable when we
        // asked can be gone by the time we request it. Re-read the range and try
        // once more rather than making the caller do it.
        auto again = call(c, "z6m_stateDiffRange", json::array());
        if (!again) return 1;
        const uint64_t e2 = from_hex_u64((*again)["earliest"]);
        const uint64_t h2 = from_hex_u64((*again)["head"]);
        if (e2 >= h2 || e2 <= from) return 1;
        std::printf("range moved to %llu..%llu while we asked; retrying\n",
                    static_cast<unsigned long long>(e2), static_cast<unsigned long long>(h2));
        from = e2;
        if (to < from || to > h2) to = h2;
        prep = prepare();
        if (!prep) return 1;
    }
    const std::string id = (*prep)["id"].get<std::string>();
    std::printf("prepared %s  from_root %s  to_root %s\n", id.c_str(),
                (*prep)["fromStateRoot"].get<std::string>().c_str(),
                (*prep)["toStateRoot"].get<std::string>().c_str());

    int rc = 0;
    uint64_t total = 0;
    if (!out.empty()) {
        for (const char* sect : {"dacct", "dstor", "dcode", "dhdrs", "dmeta.json"}) {
            uint64_t n = 0;
            if (!write_section(c, id, sect, out + "." + sect, n)) { rc = 1; break; }
            std::printf("  %-10s %llu bytes\n", sect, static_cast<unsigned long long>(n));
            total += n;
        }
    }
    if (rc == 0 && !z6s_out.empty()) {
        // A peer that predates the container ignores the request and reports
        // the section empty (or not at all): refuse rather than write nothing.
        const auto& secs = (*prep)["sections"];
        if (!secs.contains("z6s") || from_hex_u64(secs["z6s"]) == 0) {
            std::fprintf(stderr, "peer did not prepare the .z6s form (a node older than this tool?)\n");
            rc = 1;
        } else {
            uint64_t n = 0;
            if (!write_section(c, id, "z6s", z6s_out, n)) {
                rc = 1;
            } else {
                z6s::Reader r;
                if (auto opened = r.open(z6s_out); !opened) {
                    std::fprintf(stderr, "%s is not a readable .z6s: %s\n", z6s_out.c_str(), to_string(opened.error()));
                    rc = 1;
                } else {
                    std::printf("  %-10s %llu bytes\n", "z6s", static_cast<unsigned long long>(n));
                    total += n;
                }
            }
        }
    }
    // Release even on failure: a half-pulled diff still pins its bytes on the
    // peer, and the peer has no way to know we gave up.
    (void)call(c, "z6m_stateDiffRelease", json::array({id}));
    if (rc == 0 && !out.empty()) {
        std::printf("wrote %s.* (%llu bytes)\nnow: z6m_diff apply --db <path> --in %s\n",
                    out.c_str(), static_cast<unsigned long long>(total), out.c_str());
    }
    if (rc == 0 && !z6s_out.empty()) std::printf("wrote %s\n", z6s_out.c_str());
    return rc;
}

int cmd_range(const std::string& peer) {
    const auto [host, port] = split_hostport(peer);
    HttpClient::Options o{};
    o.host = host;
    o.port = port;
    HttpClient c{o};
    auto r = call(c, "z6m_stateDiffRange", json::array());
    if (!r) return 1;
    if (from_hex_u64((*r)["earliest"]) >= from_hex_u64((*r)["head"])) {
        std::printf("chain %llu  head %llu  NOTHING SERVABLE (undo journal empty)\n",
                    static_cast<unsigned long long>(from_hex_u64((*r)["chainId"])),
                    static_cast<unsigned long long>(from_hex_u64((*r)["head"])));
        return 0;
    }
    std::printf("chain %llu  serves %llu..%llu  head_root %s\n",
                static_cast<unsigned long long>(from_hex_u64((*r)["chainId"])),
                static_cast<unsigned long long>(from_hex_u64((*r)["earliest"])),
                static_cast<unsigned long long>(from_hex_u64((*r)["head"])),
                (*r)["headStateRoot"].get<std::string>().c_str());
    return 0;
}

//! Whether `p` is a Z6SD container: a regular file starting with the magic.
//! A prefix names no file of its own, so the two forms cannot be confused.
bool is_z6s_diff(const std::filesystem::path& p) {
    std::error_code ec;
    if (!std::filesystem::is_regular_file(p, ec)) return false;
    std::FILE* f = std::fopen(p.c_str(), "rb");
    if (f == nullptr) return false;
    char magic[4] = {};
    const bool ok = std::fread(magic, 1, 4, f) == 4;
    std::fclose(f);
    return ok && std::memcmp(magic, "Z6SD", 4) == 0;
}

//! `info`: the container header and section table, bodies untouched.
int cmd_info(const std::filesystem::path& in) {
    z6s::Reader r;
    if (auto o = r.open(in); !o) {
        std::fprintf(stderr, "cannot open %s as a .z6s container: %s\n", in.c_str(), to_string(o.error()));
        return 1;
    }
    const auto& h = r.header();
    json j;
    j["kind"] = h.is_checkpoint() ? "checkpoint" : h.is_diff() ? "diff" : std::string{h.magic.data(), 4};
    j["chain_id"] = h.chain_id;
    j["from_block"] = h.from_block;
    j["block_number"] = h.block_number;
    j["block_hash"] = "0x" + silkworm::to_hex(silkworm::ByteView{h.block_hash.bytes, 32});
    j["state_root"] = "0x" + silkworm::to_hex(silkworm::ByteView{h.state_root.bytes, 32});
    j["timestamp"] = h.timestamp;
    j["flags"] = h.flags;
    json sections = json::array();
    for (const auto& s : r.sections()) {
        sections.push_back(json{{"kind", std::string{s.kind_view()}}, {"count", s.count}, {"len", s.len}});
    }
    j["sections"] = sections;
    std::printf("%s\n", j.dump().c_str());
    return 0;
}

void report(const DiffReport& d) {
    std::printf(
        "blocks %llu..%llu\n  from_root %s\n  to_root   %s\n"
        "  accounts %llu (+%llu gone)  slots %llu (+%llu gone)  codes %llu  headers %llu\n",
        static_cast<unsigned long long>(d.from_block), static_cast<unsigned long long>(d.to_block),
        silkworm::to_hex(silkworm::ByteView{d.from_state_root.bytes, 32}).c_str(),
        silkworm::to_hex(silkworm::ByteView{d.to_state_root.bytes, 32}).c_str(),
        static_cast<unsigned long long>(d.accounts), static_cast<unsigned long long>(d.accounts_gone),
        static_cast<unsigned long long>(d.slots), static_cast<unsigned long long>(d.slots_gone),
        static_cast<unsigned long long>(d.codes), static_cast<unsigned long long>(d.headers));
}

}  // namespace

int main(int argc, char** argv) {
    if (argc < 2) { usage(); return 2; }
    const std::string cmd = argv[1];
    if (cmd == "-h" || cmd == "--help") { usage(); return 0; }

    std::string db_path, out, in, peer, z6s_out, extent_dir;
    uint64_t from = 0, to = 0;
    unsigned warm_threads = 0;
    bool per_block = false;
    size_t dirty_pages = 4u << 20;  // 16 GB of 4 KB pages: a 2048-block range stays in memory
    bool write_hash_nodes = true;
    for (int i = 2; i < argc; ++i) {
        const std::string a = argv[i];
        auto next = [&](const char* what) -> std::string {
            if (i + 1 >= argc) {
                std::fprintf(stderr, "%s requires a value\n", what);
                std::exit(2);
            }
            return argv[++i];
        };
        if (a == "--db") db_path = next("--db");
        else if (a == "--out") out = next("--out");
        else if (a == "--in") in = next("--in");
        else if (a == "--z6s") z6s_out = next("--z6s");
        else if (a == "--per-block") per_block = true;
        else if (a == "--warm-threads") warm_threads = static_cast<unsigned>(std::stoul(next("--warm-threads")));
        else if (a == "--dirty-pages") dirty_pages = std::stoull(next("--dirty-pages"));
        else if (a == "--no-hash-nodes") write_hash_nodes = false;
        else if (a == "--extent-dir") extent_dir = next("--extent-dir");
        else if (a == "--peer") peer = next("--peer");
        else if (a == "--from") from = std::stoull(next("--from"));
        else if (a == "--to") to = std::stoull(next("--to"));
        else { std::fprintf(stderr, "unknown argument: %s\n", a.c_str()); usage(); return 2; }
    }

    if (cmd == "range") {
        if (peer.empty()) { usage(); return 2; }
        return cmd_range(peer);
    }
    if (cmd == "info") {
        if (in.empty()) { usage(); return 2; }
        return cmd_info(in);
    }
    if (cmd == "fetch") {
        if (peer.empty() || (out.empty() && z6s_out.empty())) { usage(); return 2; }
        return cmd_fetch(peer, out, z6s_out, from, to);
    }

    if (db_path.empty()) { usage(); return 2; }
    HostDb::Options dbo{};
    if (cmd == "apply") {
        dbo.dirty_pages_limit = dirty_pages;
        // One writer, and nobody else: an apply beside a running node would
        // move the head under it.
        dbo.exclusive = true;
    }
    // A store whose account trie is split (unit 18) is opened the way it was
    // written; the trie writes route through the region on their own.
    dbo.extent_dir = extent_dir;
    // Must match how the node runs against this database: with the hash-keyed
    // table off, an apply that writes it grows a table nothing reads (and pays
    // a random read-modify-write per node for it -- measured as a large share
    // of the write phase).
    dbo.write_hash_nodes = write_hash_nodes;
    auto db = HostDb::open(db_path, dbo);
    if (!db) {
        std::fprintf(stderr, "cannot open %s: %s%s\n", db_path.c_str(), to_string(db.error()),
                     dbo.exclusive ? " (another process holding the store open, or an extent region not given)" : "");
        return 1;
    }

    if (cmd == "export") {
        if ((out.empty() && z6s_out.empty()) || to == 0) { usage(); return 2; }
        if (!z6s_out.empty()) {
            bal::WriteOptions wo{};
            wo.out = z6s_out;
            wo.from = from;
            wo.to = to;
            wo.per_block = per_block;
            auto r = bal::write_diff(**db, wo);
            if (!r) {
                std::fprintf(stderr, "write_diff: %s\n", to_string(r.error()));
                if (r.error() == Error::kNotFound) {
                    std::fprintf(stderr,
                                 "  (block %llu may be outside the undo journal's retention)\n",
                                 static_cast<unsigned long long>(from));
                }
                return 1;
            }
            report(*r);
            std::printf("wrote %s%s\n", z6s_out.c_str(), per_block ? " (with per-block lists)" : "");
            if (out.empty()) return 0;
        }
        auto r = export_diff(**db, from, to, out);
        if (!r) {
            std::fprintf(stderr, "export_diff: %s\n", to_string(r.error()));
            if (r.error() == Error::kNotFound) {
                std::fprintf(stderr,
                             "  (block %llu may be outside the undo journal's retention)\n",
                             static_cast<unsigned long long>(from));
            }
            return 1;
        }
        report(*r);
        return 0;
    }

    if (cmd == "apply") {
        if (in.empty()) { usage(); return 2; }
        auto r = is_z6s_diff(in) ? bal::apply_diff(**db, in, warm_threads)
                                 : apply_diff(**db, in, warm_threads);
        if (!r) {
            std::fprintf(stderr, "apply_diff: %s\n", to_string(r.error()));
            return 1;
        }
        report(*r);
        std::printf("applied; head is now %llu\n", static_cast<unsigned long long>(r->to_block));
        return 0;
    }

    std::fprintf(stderr, "unknown command: %s\n", cmd.c_str());
    usage();
    return 2;
}
