// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// z6m_reconcile: a store brought to the head a directory of diff files
// reaches, from a checkpoint when it does not exist yet. The work is in
// reconcile.hpp; this parses arguments. See impl/19 §19.7.

#include <cstdio>
#include <cstdlib>
#include <string>

#include <zilk_core/node/reconcile.hpp>

using namespace zilkworm::host;

namespace {
void usage() {
    std::puts(
        "z6m_reconcile --db <store> [--checkpoint-dir <dir> | --checkpoint <file>] --diffs <dir>\n"
        "              [--extent-dir <dir> --extent-k 5] [--tmp <dir>] [--sort-buffer-mb N]\n"
        "              [--import-threads N]\n"
        "              [--to <block>] [--dry-run] [--beacon <url>] [--warm-threads N]\n"
        "              [--stub-storage-leaves] [--dirty-pages <n>]\n"
        "\n"
        "  --db <store>           the store; created from the checkpoint when the file\n"
        "                         does not exist, otherwise opened as it is (exclusively)\n"
        "  --checkpoint <file>    a single-file checkpoint (z6m_export --checkpoint)\n"
        "  --checkpoint-dir <dir> a chunked one (z6m_export --out-dir), via its manifest\n"
        "  --diffs <dir>          diff-<from>-<to>.z6s files; the ones above the head must\n"
        "                         chain from it, or nothing is applied (exit 2)\n"
        "  --extent-dir <dir>     the account trie's extent region: built by the import,\n"
        "                         and the store is opened with it for the applies\n"
        "  --import-threads N     the import's range-checking threads, beside the one that\n"
        "                         writes (default 0: half the cores, at most 8)\n"
        "  --to <block>           stop after the file ending exactly there\n"
        "  --dry-run              print the plan, apply nothing\n"
        "  --beacon <url>         after the applies, compare the head's hash and root with\n"
        "                         the consensus client's blinded block (never changes the\n"
        "                         exit code)\n"
        "  --stub-storage-leaves  write new storage leaves as stubs (forced on for the run\n"
        "                         that imports the checkpoint)\n"
        "\n"
        "The resulting store has no hash-keyed node rows: run the node on it with\n"
        "--no-hash-nodes. Exit 0 done, 1 an import/open/apply failed (the store is at\n"
        "its last good block), 2 the files do not chain.\n");
}
}  // namespace

int main(int argc, char** argv) {
    reconcile::Options o{};
    size_t buf_mb = 1024;
    for (int i = 1; i < argc; ++i) {
        const std::string a = argv[i];
        auto next = [&](const char* what) -> std::string {
            if (i + 1 >= argc) {
                std::fprintf(stderr, "%s requires a value\n", what);
                std::exit(2);
            }
            return argv[++i];
        };
        if (a == "--db") o.db = next("--db");
        else if (a == "--checkpoint") o.checkpoint = next("--checkpoint");
        else if (a == "--checkpoint-dir") o.checkpoint_dir = next("--checkpoint-dir");
        else if (a == "--diffs") o.diffs = next("--diffs");
        else if (a == "--extent-dir") o.extent_dir = next("--extent-dir");
        else if (a == "--extent-k") o.extent_k = static_cast<uint8_t>(std::stoul(next("--extent-k")));
        else if (a == "--tmp") o.tmp_dir = next("--tmp");
        else if (a == "--sort-buffer-mb") buf_mb = std::stoul(next("--sort-buffer-mb"));
        else if (a == "--import-threads") o.import_threads = static_cast<unsigned>(std::stoul(next("--import-threads")));
        else if (a == "--to") o.to = std::stoull(next("--to"));
        else if (a == "--dry-run") o.dry_run = true;
        else if (a == "--beacon") o.beacon_url = next("--beacon");
        else if (a == "--warm-threads") o.warm_threads = static_cast<unsigned>(std::stoul(next("--warm-threads")));
        else if (a == "--stub-storage-leaves") o.stub_storage_leaves = true;
        else if (a == "--dirty-pages") o.dirty_pages_limit = std::stoull(next("--dirty-pages"));
        else if (a == "-h" || a == "--help") { usage(); return 0; }
        else { std::fprintf(stderr, "unknown argument: %s\n", a.c_str()); usage(); return 2; }
    }
    if (o.db.empty() || o.diffs.empty()) { usage(); return 2; }
    if (!o.checkpoint.empty() && !o.checkpoint_dir.empty()) { usage(); return 2; }
    if (!o.extent_dir.empty() && (o.extent_k == 0 || o.extent_k > 6)) { usage(); return 2; }
    o.sort_buffer_bytes = buf_mb << 20;
    return reconcile::run(o);
}
