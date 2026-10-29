// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// Write a state dump or a state checkpoint out of a z6m database.
// See docs/host-exec/impl/09 §9.2 and design-state-checkpoint-format.md §2.

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <string>

#include <zilk_core/core/common/util.hpp>
#include <zilk_core/node/checkpoint.hpp>
#include <zilk_core/node/snapshot_export.hpp>

using namespace zilkworm::host;

namespace {
void usage() {
    std::puts(
        "z6m_export --db <path> --out <prefix>\n"
        "z6m_export --db <path> --checkpoint <file> | --checkpoint-dir <dir> [--chunk-bytes <n>]\n"
        "           [--range-bytes <n>] [--max-account-ranges <n>] [--only-owner <addr>]...\n"
        "           [--no-preimages] [--at-boundary <n> [--at-boundary-wait <seconds>]] [--read-ahead]\n"
        "           [--accounts-from-flat] [--storage-threads <n>]\n"
        "\n"
        "  --db <path>       state database to read\n"
        "  --extent-dir <d>  the extent region of a schema-3 store (impl/18 §18.5)\n"
        "  --out <prefix>    writes <prefix>.acct/.stor/.code/.hdrs/.meta.json (the flat dump)\n"
        "  --checkpoint <file>\n"
        "                    writes one .z6s checkpoint: keccak-ordered account and storage\n"
        "                    ranges with boundary proofs, codes, preimages, headers\n"
        "  --checkpoint-dir <dir>\n"
        "                    the same checkpoint as a directory of one-section files cut at\n"
        "                    record boundaries (accounts-NNNN.z6s, storage-NNNN.z6s, ...) and a\n"
        "                    manifest.json; refused if the directory holds a manifest already\n"
        "  --chunk-bytes <n> chunk budget in bytes (default 2040109465, under GitHub's 2 GiB;\n"
        "                    floor 1 MiB); a chunk overshoots by at most one record\n"
        "  --at-boundary <n> wait (polling, --at-boundary-wait seconds, default 4 h) for a head that is a multiple of n, so\n"
        "                    the checkpoint sits where the node's diff files start\n"
        "  --range-bytes <n> leaf bytes per range (default 524288, snap's convention)\n"
        "  --max-account-ranges <n>\n"
        "                    stop after n account ranges (a bounded file: not importable)\n"
        "  --only-owner <addr>\n"
        "                    storage only for this contract; repeatable (bounded)\n"
        "  --no-preimages    omit PREA/PRES (a trie-only consumer)\n"
        "  --recovery-meta <0|1|2>\n"
        "                    read the store at that meta page, read-only and exclusive, as\n"
        "                    `mdbx_chk -<n>` does: for a store an unclean shutdown left with a\n"
        "                    weak head (MDBX_WANNA_RECOVERY), without rolling it back\n"
        "  --accounts-from-flat\n"
        "                    the account ranges come from the flat accounts table, sorted by\n"
        "                    keccak, without proofs: the only snapshot-consistent source beside\n"
        "                    a running node whose account trie has an extent region; the\n"
        "                    importer recomputes the root\n"
        "  --storage-threads <n>\n"
        "                    walk the storage tries on n threads, each on its own read\n"
        "                    transaction of the same snapshot, written in owner order (the\n"
        "                    same bytes as one thread); 0 = half the cores, at most 8; 1 = one\n"
        "\n"
        "The dump is what the importer's --dump mode reads; the checkpoint is what\n"
        "its --checkpoint mode reads. Neither carries trie rows: the receiver\n"
        "rebuilds them and checks the root, and a checkpoint range is checked\n"
        "against its proof before that.\n");
}

std::string hex32(const evmc::bytes32& h) { return silkworm::to_hex(silkworm::ByteView{h.bytes, 32}); }
}  // namespace

int main(int argc, char** argv) {
    std::string db_path, out, checkpoint_file, checkpoint_dir, extent_dir;
    checkpoint::ExportOptions co{};
    bool read_ahead_flag = false;  // --read-ahead: kernel readahead on the mapping (the walks are sequential in key space)
    int recovery_meta = -1;        // --recovery-meta: open at that meta page (HostDb::Options::recovery_meta)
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
        else if (a == "--extent-dir") extent_dir = next("--extent-dir");
        else if (a == "--out") out = next("--out");
        else if (a == "--checkpoint") checkpoint_file = next("--checkpoint");
        else if (a == "--checkpoint-dir") checkpoint_dir = next("--checkpoint-dir");
        else if (a == "--chunk-bytes") co.chunk_bytes = std::max<uint64_t>(std::stoull(next("--chunk-bytes")), 1u << 20);
        else if (a == "--at-boundary") co.at_boundary = std::stoull(next("--at-boundary"));
        else if (a == "--at-boundary-wait") co.at_boundary_wait_s = std::stoull(next("--at-boundary-wait"));
        else if (a == "--read-ahead") read_ahead_flag = true;
        else if (a == "--range-bytes") co.range_bytes = std::stoul(next("--range-bytes"));
        else if (a == "--max-account-ranges") co.max_account_ranges = std::stoull(next("--max-account-ranges"));
        else if (a == "--no-preimages") co.preimages = false;
        else if (a == "--recovery-meta") recovery_meta = std::stoi(next("--recovery-meta"));
        else if (a == "--accounts-from-flat") co.accounts_from_flat = true;
        else if (a == "--storage-threads") co.storage_threads = static_cast<unsigned>(std::stoul(next("--storage-threads")));
        else if (a == "--only-owner") {
            const auto raw = silkworm::from_hex(next("--only-owner"));
            if (!raw || raw->size() != 20) {
                std::fprintf(stderr, "--only-owner wants a 20-byte hex address\n");
                return 2;
            }
            evmc::address addr{};
            std::memcpy(addr.bytes, raw->data(), 20);
            co.only_owners.push_back(addr);
        }
        else if (a == "-h" || a == "--help") { usage(); return 0; }
        else { std::fprintf(stderr, "unknown argument: %s\n", a.c_str()); return 2; }
    }
    const int modes = !out.empty() + !checkpoint_file.empty() + !checkpoint_dir.empty();
    if (db_path.empty() || modes != 1) { usage(); return 2; }
    const bool checkpoint = !checkpoint_file.empty() || !checkpoint_dir.empty();

    HostDb::Options o{};
    o.read_ahead = read_ahead_flag || !checkpoint;  // the dump scans front to back; the walk descends
    o.extent_dir = extent_dir;
    o.read_only = true;  // an export never writes, and a live node may own the store
    o.recovery_meta = recovery_meta;
    auto db = HostDb::open(db_path, o);
    if (!db) {
        std::fprintf(stderr, "cannot open %s\n", db_path.c_str());
        return 1;
    }

    if (checkpoint) {
        co.out = checkpoint_file;
        co.out_dir = checkpoint_dir;
        std::printf("{\"export\":\"checkpoint\",\"db\":\"%s\",\"out\":\"%s\",\"out_dir\":\"%s\",\"chunk_bytes\":%llu,"
                    "\"range_bytes\":%zu,\"at_boundary\":%llu,\"accounts_from_flat\":%s,\"storage_threads\":%u}\n",
                    db_path.c_str(), checkpoint_file.c_str(), checkpoint_dir.c_str(),
                    static_cast<unsigned long long>(checkpoint_dir.empty() ? 0 : co.chunk_bytes), co.range_bytes,
                    static_cast<unsigned long long>(co.at_boundary), co.accounts_from_flat ? "true" : "false",
                    co.storage_threads);
        std::fflush(stdout);
        auto rep = checkpoint::export_checkpoint(**db, co);
        if (!rep) {
            std::printf("{\"export\":\"failed\",\"error\":\"%s\"}\n", to_string(rep.error()));
            return 1;
        }
        for (const auto& [owner, why] : rep->incomplete) {
            std::printf("{\"export\":\"incomplete\",\"owner\":\"0x%s\",\"stopped_at\":\"%s\"}\n", hex32(owner).c_str(),
                        why.c_str());
        }
        std::printf(
            "{\"export\":\"done\",\"chain_id\":%llu,\"block\":%llu,\"block_hash\":\"0x%s\",\"state_root\":\"0x%s\","
            "\"accounts\":%llu,\"account_ranges\":%llu,\"owners\":%llu,\"slots\":%llu,\"storage_ranges\":%llu,"
            "\"codes\":%llu,\"code_bytes\":%llu,\"codes_missing\":%llu,\"code_hashes_repaired\":%llu,"
            "\"preimages_addr\":%llu,\"preimages_slot\":%llu,\"headers\":%llu,"
            "\"proof_nodes\":%llu,\"incomplete\":%zu,\"owners_from_flat\":%llu,\"holes_from_flat\":%llu,\"files\":%llu,\"bytes\":%llu,\"seconds\":%.1f}\n",
            static_cast<unsigned long long>(rep->chain_id), static_cast<unsigned long long>(rep->block_number),
            hex32(rep->block_hash).c_str(), hex32(rep->state_root).c_str(),
            static_cast<unsigned long long>(rep->accounts), static_cast<unsigned long long>(rep->account_ranges),
            static_cast<unsigned long long>(rep->owners), static_cast<unsigned long long>(rep->slots),
            static_cast<unsigned long long>(rep->storage_ranges), static_cast<unsigned long long>(rep->codes),
            static_cast<unsigned long long>(rep->code_bytes), static_cast<unsigned long long>(rep->codes_missing),
            static_cast<unsigned long long>(rep->code_hashes_repaired),
            static_cast<unsigned long long>(rep->preimages_addr),
            static_cast<unsigned long long>(rep->preimages_slot), static_cast<unsigned long long>(rep->headers),
            static_cast<unsigned long long>(rep->proof_nodes), rep->incomplete.size(),
            static_cast<unsigned long long>(rep->owners_from_flat),
            static_cast<unsigned long long>(rep->holes_from_flat),
            static_cast<unsigned long long>(rep->files), static_cast<unsigned long long>(rep->bytes), rep->seconds);
        return 0;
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
