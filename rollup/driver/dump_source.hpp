// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <chrono>
#include <filesystem>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>

#include "witness_source.hpp"

namespace zilk::rollup {

struct DumpEntry {
    Bytes32 hash{};
    uint64_t bytes = 0;
    bool removed = false;
};

// Incremental index.jsonl reader; the last line per block wins.
class DumpIndex {
public:
    DumpIndex(std::filesystem::path file, uint64_t keep) : file_(std::move(file)), keep_(keep < 1 ? 1 : keep) {}
    void refresh();
    std::optional<DumpEntry> entry(uint64_t number) const;
    // Kept run below the top, keep-bounded.
    std::optional<std::pair<uint64_t, uint64_t>> window() const;
    uint64_t bad_lines() const { return bad_; }

    static constexpr uint64_t kChunk = uint64_t{8} << 20;

private:
    void parse_lines();
    void prune();
    std::optional<uint64_t> highest_kept_below(uint64_t n) const;

    std::filesystem::path file_;
    uint64_t keep_;
    uint64_t offset_ = 0;
    uint64_t inode_ = 0, dev_ = 0;
    std::optional<uint64_t> top_kept_;
    std::string partial_;
    std::map<uint64_t, DumpEntry> entries_;
    uint64_t bad_ = 0;
};

struct DumpSourceOptions {
    std::filesystem::path dir;
    uint64_t keep = 1024;  // the node's --witness-dump-keep
    std::chrono::milliseconds wait{120000};
    std::chrono::milliseconds poll{50};
};

using SourceFactory = std::function<WitnessResult<std::unique_ptr<WitnessSource>>()>;

// Read-only <dir>/<n>.mfbd plus index.jsonl; misses use the fallback.
class DumpWitnessSource final : public WitnessSource {
public:
    DumpWitnessSource(DumpSourceOptions options, SourceFactory fallback = {});
    static bool is_dump_dir(const std::filesystem::path& dir);

    std::string_view id() const override { return "dump"; }
    WitnessResult<BlockWitness> fetch(uint64_t number) override;
    WitnessResult<BlockRef> header(uint64_t number) override;
    bool tracks_canonical_chain() const override { return true; }
    void release_connections() override;

    static constexpr unsigned kMaxMisreads = 20;
    static constexpr uint64_t kRefsKeep = 1024;

private:
    enum class Look { found, below, above };
    Look lookup(uint64_t number, DumpEntry* e, std::string* window);
    std::optional<BlockWitness> read(uint64_t number, const DumpEntry& e, std::string* why);
    WitnessResult<WitnessSource*> fallback(const std::string& why);

    DumpSourceOptions opts_;
    SourceFactory factory_;
    std::mutex mu_;
    DumpIndex index_;
    std::map<uint64_t, BlockRef> refs_;
    std::mutex fb_mu_;
    std::unique_ptr<WitnessSource> fb_;
    std::string fb_error_;
};

}  // namespace zilk::rollup
