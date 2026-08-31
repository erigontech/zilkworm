// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// Cold start: turn an Erigon full-state dump into a z6m state database.
// See docs/host-exec/impl/09.

#include <cstdio>
#include <cstring>
#include <string>

#include <zilk_core/core/common/util.hpp>
#include <zilk_core/node/snapshot_import.hpp>

using namespace zilkworm::host;

namespace {
void usage() {
    std::puts(
        "z6m_import --dump <prefix> --db <path> [--tmp <dir>] [--sort-buffer-mb <n>]\n"
        "\n"
        "  --dump <prefix>        reads <prefix>.acct/.stor/.code/.hdrs/.meta.json\n"
        "  --db <path>            state database to create\n"
        "  --tmp <dir>            sort spill directory (default <db>.tmp)\n"
        "  --sort-buffer-mb <n>   per sorter; FOUR are live at once (default 1024)\n"
        "  --page-size <n>        mdbx page size, fixed at creation (default 4096)\n"
        "\n"
        "Rebuilds every trie from flat state and refuses the import unless the\n"
        "computed state root equals the one the dump claims.\n");
}
}  // namespace

int main(int argc, char** argv) {
    std::string prefix, db_path, tmp;
    size_t buf_mb = 1024;
    uint32_t page_size = 0;
    for (int i = 1; i < argc; ++i) {
        const std::string a = argv[i];
        auto next = [&](const char* what) -> std::string {
            if (i + 1 >= argc) {
                std::fprintf(stderr, "%s requires a value\n", what);
                std::exit(2);
            }
            return argv[++i];
        };
        if (a == "--dump") prefix = next("--dump");
        else if (a == "--db") db_path = next("--db");
        else if (a == "--tmp") tmp = next("--tmp");
        else if (a == "--sort-buffer-mb") buf_mb = std::stoul(next("--sort-buffer-mb"));
        else if (a == "--page-size") page_size = std::stoul(next("--page-size"));
        else if (a == "-h" || a == "--help") { usage(); return 0; }
        else { std::fprintf(stderr, "unknown argument: %s\n", a.c_str()); return 2; }
    }
    if (prefix.empty() || db_path.empty()) { usage(); return 2; }
    if (tmp.empty()) tmp = db_path + ".tmp";

    HostDb::Options dbo{};
    dbo.page_size = page_size;
    auto db = HostDb::open(db_path, dbo);
    if (!db) {
        std::fprintf(stderr, "cannot open %s\n", db_path.c_str());
        return 1;
    }

    ImportOptions io{};
    io.dump = {prefix + ".acct", prefix + ".stor", prefix + ".code", prefix + ".hdrs",
               prefix + ".meta.json"};
    io.tmp_dir = tmp;
    io.sort_buffer_bytes = buf_mb << 20;

    std::printf("importing %s -> %s (tmp %s, %zu MB/sorter)\n", prefix.c_str(), db_path.c_str(),
                tmp.c_str(), buf_mb);
    std::fflush(stdout);

    auto rep = import_dump(**db, io);
    if (!rep) {
        std::fprintf(stderr, "import failed: error %d\n", static_cast<int>(rep.error()));
        return 1;
    }
    std::printf(
        "chain_id %llu\nblock %llu\nheaders %llu\naccounts %llu\nslots %llu\ncodes %llu (%llu bytes)\nnode rows %llu\n"
        "zero slots skipped %llu\ncomputed %s\nexpected %s\nroot %s\n",
        static_cast<unsigned long long>(rep->chain_id),
        static_cast<unsigned long long>(rep->block_number),
        static_cast<unsigned long long>(rep->headers),
        static_cast<unsigned long long>(rep->accounts),
        static_cast<unsigned long long>(rep->slots),
        static_cast<unsigned long long>(rep->codes),
        static_cast<unsigned long long>(rep->code_bytes),
        static_cast<unsigned long long>(rep->node_rows),
        static_cast<unsigned long long>(rep->zero_slots),
        silkworm::to_hex(silkworm::ByteView{rep->computed_root.bytes, 32}).c_str(),
        silkworm::to_hex(silkworm::ByteView{rep->expected_root.bytes, 32}).c_str(),
        rep->root_ok ? "MATCH" : "MISMATCH");
    return rep->root_ok ? 0 : 1;
}
