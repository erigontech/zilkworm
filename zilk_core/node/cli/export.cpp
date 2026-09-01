// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// Write a state dump out of a z6m database. See docs/host-exec/impl/09 §9.2.

#include <cstdio>
#include <string>

#include <zilk_core/core/common/util.hpp>
#include <zilk_core/node/snapshot_export.hpp>

using namespace zilkworm::host;

namespace {
void usage() {
    std::puts(
        "z6m_export --db <path> --out <prefix>\n"
        "\n"
        "  --db <path>       state database to read\n"
        "  --out <prefix>    writes <prefix>.acct/.stor/.code/.hdrs/.meta.json\n"
        "\n"
        "Same format the importer reads, so a database can be round-tripped and\n"
        "the two state roots compared. No trie nodes are written: the receiver\n"
        "rebuilds them and checks the result, which is what makes the dump\n"
        "verifiable rather than trusted.\n");
}
}  // namespace

int main(int argc, char** argv) {
    std::string db_path, out;
    for (int i = 1; i < argc; ++i) {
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
        else if (a == "-h" || a == "--help") { usage(); return 0; }
        else { std::fprintf(stderr, "unknown argument: %s\n", a.c_str()); return 2; }
    }
    if (db_path.empty() || out.empty()) { usage(); return 2; }

    HostDb::Options o{};
    o.read_ahead = true;  // a full scan reads front to back
    auto db = HostDb::open(db_path, o);
    if (!db) {
        std::fprintf(stderr, "cannot open %s\n", db_path.c_str());
        return 1;
    }

    ExportOptions eo{};
    eo.out_prefix = out;
    std::printf("exporting %s -> %s\n", db_path.c_str(), out.c_str());
    std::fflush(stdout);

    auto rep = export_dump(**db, eo);
    if (!rep) {
        std::fprintf(stderr, "export failed: error %d\n", static_cast<int>(rep.error()));
        return 1;
    }
    std::printf(
        "chain_id %llu\nblock %llu\nheaders %llu\naccounts %llu\nslots %llu\n"
        "codes %llu (%llu bytes)\nstate_root %s\n",
        static_cast<unsigned long long>(rep->chain_id),
        static_cast<unsigned long long>(rep->block_number),
        static_cast<unsigned long long>(rep->headers),
        static_cast<unsigned long long>(rep->accounts),
        static_cast<unsigned long long>(rep->slots),
        static_cast<unsigned long long>(rep->codes),
        static_cast<unsigned long long>(rep->code_bytes),
        silkworm::to_hex(silkworm::ByteView{rep->state_root.bytes, 32}).c_str());
    return 0;
}
