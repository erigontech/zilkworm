// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// Cold start: turn an Erigon full-state dump, or a z6m state checkpoint, into
// a z6m state database. See docs/host-exec/impl/09 and
// design-state-checkpoint-format.md §2.

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <string>

#include <zilk_core/core/common/util.hpp>
#include <zilk_core/node/host_cpu/host_cpu.hpp>
#include <zilk_core/node/store_unwind.hpp>
#include <zilk_core/node/checkpoint.hpp>
#include <zilk_core/node/snapshot_import.hpp>
#include <zilk_core/node/cli/uint_flag.hpp>

using namespace zilkworm::host;
using zilkworm::host::cli::uint_flag;

namespace {
void usage() {
    std::puts(
        "z6m_import --dump <prefix> --db <path> [--tmp <dir>] [--sort-buffer-mb <n>]\n"
        "z6m_import --checkpoint <file> | --checkpoint-dir <dir> --db <path> [--tmp <dir>]\n"
        "           [--sort-buffer-mb <n>] [--require-proofs] [--extent-dir <dir> [--extent-k <n>]]\n"
        "           [--import-threads <n>]\n"
        "z6m_import --db <path> --unwind-to <block> [--retention <n>]\n"
        "           [--extent-dir <dir>] [--stub-storage-leaves] [--absent-build]\n"
        "z6m_import --db <path> --absent-build [--extent-dir <dir>] [--stub-storage-leaves]\n"
        "\n"
        "  --dump <prefix>        reads <prefix>.acct/.stor/.code/.hdrs/.meta.json\n"
        "  --checkpoint <file>    reads a .z6s checkpoint (z6m_export --checkpoint)\n"
        "  --checkpoint-dir <dir> reads a chunk directory through its manifest.json\n"
        "                         (z6m_export --checkpoint-dir); every file's SHA-256 is checked\n"
        "  --db <path>            state database to create\n"
        "  --tmp <dir>            sort spill directory (default <db>.tmp)\n"
        "  --sort-buffer-mb <n>   per sorter; FOUR are live at once (default 1024)\n"
        "  --require-proofs       refuse a checkpoint whose ranges carry no proofs\n"
        "  --extent-dir <dir>     checkpoint: also build the account trie's extent\n"
        "                         region there (as z6m_dbcopy --extent-dir does); the\n"
        "                         store must then be opened with --extent-dir\n"
        "  --extent-k <n>         the depth the region starts at (default 5)\n"
        "  --import-threads <n>   checkpoint only: threads that check the storage ranges\n"
        "                         beside the one that writes (default 0: half the cores, <= 8)\n"
        "  --page-size <n>        mdbx page size, fixed at creation (default 4096)\n"
        "  --unwind-to <block>    roll the database back to <block> and exit. A store\n"
        "                         z6m_node runs with --extent-dir / --stub-storage-leaves\n"
        "                         is unwound with the same two flags; the unwind commits\n"
        "                         in slices, so a killed run loses one slice, not the work.\n"
        "                         <db>.absent (z6m_node --absent-filter) tagged above\n"
        "                         <block> gets the keys the unwind restores and is\n"
        "                         retagged at <block>; one at or below it is left\n"
        "  --absent-build         make <db>.absent complete at the head (after any\n"
        "                         unwind): load it, resume a partial one, or scan the\n"
        "                         store; the node must be stopped\n"
        "  --stub-storage-leaves  --unwind-to only: the store keeps storage leaves as stubs\n"
        "  --retention <n>        --unwind-to only: the undo window the store was run with\n"
        "                         (z6m_node's --retention; default 512). The window is not\n"
        "                         recorded in the store, so it must be told here, and it is\n"
        "                         a ceiling: anything at or above the window the node ran\n"
        "                         with behaves the same. --save-diff raises that window on\n"
        "                         its own (run-z6m-node.sh runs it at 1200)\n"
        "\n"
        "Rebuilds every trie from flat state and refuses the import unless the\n"
        "computed state root equals the one the dump claims. A checkpoint's ranges\n"
        "are each rebuilt from their leaves and proof and checked against the root\n"
        "first, and the store is written with storage stubs (schema 3).\n");
}

std::string hex32(const evmc::bytes32& h) { return silkworm::to_hex(silkworm::ByteView{h.bytes, 32}); }

}  // namespace

int main(int argc, char** argv) {
    if (const char* why = host_march_error(); why != nullptr) {
        std::fprintf(stderr, "z6m_import: %s\n", why);
        return 1;
    }
    std::string prefix, db_path, tmp, checkpoint_file, checkpoint_dir, extent_dir;
    uint64_t unwind_to = 0;
    size_t buf_mb = 1024;
    uint32_t page_size = 0;
    unsigned extent_k = 5;
    unsigned import_threads = 0;
    bool require_proofs = false;
    bool stub_storage_leaves = false;
    uint32_t retention = 0;
    bool absent_build = false;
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
        else if (a == "--checkpoint") checkpoint_file = next("--checkpoint");
        else if (a == "--checkpoint-dir") checkpoint_dir = next("--checkpoint-dir");
        else if (a == "--db") db_path = next("--db");
        else if (a == "--tmp") tmp = next("--tmp");
        else if (a == "--sort-buffer-mb") {
            // Capped so the MB -> bytes shift below cannot wrap.
            if (!uint_flag("--sort-buffer-mb", next("--sort-buffer-mb"), 0, UINT64_MAX >> 20, buf_mb)) return 2;
        } else if (a == "--page-size") {
            if (!uint_flag("--page-size", next("--page-size"), 0, UINT32_MAX, page_size)) return 2;
        } else if (a == "--unwind-to") {
            if (!uint_flag("--unwind-to", next("--unwind-to"), 1, UINT64_MAX, unwind_to)) return 2;
        } else if (a == "--require-proofs") require_proofs = true;
        else if (a == "--stub-storage-leaves") stub_storage_leaves = true;
        else if (a == "--absent-build") absent_build = true;
        else if (a == "--retention") {
            if (!uint_flag("--retention", next("--retention"), 1, UINT32_MAX, retention)) return 2;
        } else if (a == "--extent-dir") extent_dir = next("--extent-dir");
        else if (a == "--extent-k") {
            if (!uint_flag("--extent-k", next("--extent-k"), 0, UINT32_MAX, extent_k)) return 2;
        } else if (a == "--import-threads") {
            if (!uint_flag("--import-threads", next("--import-threads"), 0, UINT32_MAX, import_threads)) return 2;
        } else if (a == "-h" || a == "--help") { usage(); return 0; }
        else { std::fprintf(stderr, "unknown argument: %s\n", a.c_str()); return 2; }
    }
    const bool checkpoint = !checkpoint_file.empty() || !checkpoint_dir.empty();
    if (db_path.empty()) { usage(); return 2; }
    if (prefix.empty() && !checkpoint && unwind_to == 0 && !absent_build) { usage(); return 2; }
    if (absent_build && (!prefix.empty() || checkpoint)) { usage(); return 2; }
    const bool reopen = unwind_to != 0 || absent_build;  // an existing store, opened as the node opens it
    if ((!prefix.empty() + !checkpoint_file.empty() + !checkpoint_dir.empty()) > 1) { usage(); return 2; }
    if (!extent_dir.empty() && (!(checkpoint || reopen) || extent_k == 0 || extent_k > 6)) { usage(); return 2; }
    if ((stub_storage_leaves || retention != 0) && !reopen) { usage(); return 2; }
    if (tmp.empty()) tmp = db_path + ".tmp";

    HostDb::Options dbo{};
    dbo.page_size = page_size;
    // A checkpoint carries every slot's preimage, so the store it builds
    // holds its storage leaves as stubs (impl/18 §18.5).
    if (checkpoint) dbo.stub_storage_leaves = true;
    // An unwind opens the store as the node does: with its extent region (the
    // undo journal's trie rows for it are written there) and its storage stubs.
    if (reopen) {
        dbo.extent_dir = extent_dir;
        dbo.stub_storage_leaves = stub_storage_leaves;
        if (retention != 0) dbo.retention = retention;
    }
    // The store is opened WITHOUT a region even when one is asked for: the
    // importer builds it in bulk on the side (checkpoint.hpp, ImportOptions::
    // extent_dir) and stamps the meta last; HostDb's own route would write
    // the rows through the write-ahead log a second time.
    auto db = HostDb::open(db_path, dbo);
    if (!db) {
        std::fprintf(stderr, "cannot open %s\n", db_path.c_str());
        return 1;
    }

    if (unwind_to != 0) {
        if (const int rc = unwind_store(**db, unwind_to, std::min<uint64_t>(dbo.retention, 256)); rc != 0 || !absent_build)
            return rc;
    }

    if (absent_build) return build_absent(**db);

    if (checkpoint) {
        checkpoint::ImportOptions co{};
        co.in = checkpoint_file;
        co.in_dir = checkpoint_dir;
        co.tmp_dir = tmp;
        co.sort_buffer_bytes = buf_mb << 20;
        co.require_proofs = require_proofs;
        co.extent_dir = extent_dir;
        co.extent_k = static_cast<uint8_t>(extent_k);
        co.threads = import_threads;
        std::printf("{\"import\":\"checkpoint\",\"in\":\"%s\",\"in_dir\":\"%s\",\"db\":\"%s\",\"tmp\":\"%s\","
                    "\"sort_buffer_mb\":%zu,\"require_proofs\":%s,\"extent_dir\":\"%s\",\"extent_k\":%u}\n",
                    checkpoint_file.c_str(), checkpoint_dir.c_str(), db_path.c_str(), tmp.c_str(), buf_mb,
                    require_proofs ? "true" : "false", extent_dir.c_str(), extent_dir.empty() ? 0u : extent_k);
        std::fflush(stdout);
        auto rep = checkpoint::import_checkpoint(**db, co);
        if (!rep) {
            std::printf("{\"import\":\"failed\",\"error\":\"%s\"}\n", to_string(rep.error()));
            return 1;
        }
        std::printf(
            "{\"import\":\"done\",\"chain_id\":%llu,\"block\":%llu,\"block_hash\":\"0x%s\",\"expected_root\":\"0x%s\","
            "\"computed_root\":\"0x%s\",\"root_ok\":%s,\"accounts\":%llu,\"slots\":%llu,\"codes\":%llu,"
            "\"code_bytes\":%llu,\"headers\":%llu,\"ranges_checked\":%llu,\"preimages_addr\":%llu,"
            "\"preimages_slot\":%llu,\"node_rows\":%llu,\"extent_rows\":%llu,\"seconds\":%.1f}\n",
            static_cast<unsigned long long>(rep->chain_id), static_cast<unsigned long long>(rep->block_number),
            hex32(rep->block_hash).c_str(), hex32(rep->expected_root).c_str(), hex32(rep->computed_root).c_str(),
            rep->root_ok ? "true" : "false", static_cast<unsigned long long>(rep->accounts),
            static_cast<unsigned long long>(rep->slots), static_cast<unsigned long long>(rep->codes),
            static_cast<unsigned long long>(rep->code_bytes), static_cast<unsigned long long>(rep->headers),
            static_cast<unsigned long long>(rep->ranges_checked),
            static_cast<unsigned long long>(rep->preimages_addr),
            static_cast<unsigned long long>(rep->preimages_slot), static_cast<unsigned long long>(rep->node_rows),
            static_cast<unsigned long long>(rep->extent_rows), rep->seconds);
        return rep->root_ok ? 0 : 1;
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
