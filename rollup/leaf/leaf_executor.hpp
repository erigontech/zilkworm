// SPDX-License-Identifier: Apache-2.0
// Leaf-executor contract: docs/rollup (M5 brief). Driver-facing, host only.
#pragma once

#include <atomic>
#include <chrono>
#include <cstdint>
#include <expected>
#include <filesystem>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "public_values.hpp"

namespace zilk::rollup {

using Stream256 = Stream;

// Blocks per leaf proof: the guest's Z6M_ROLLUP_MAX_BLOCKS default.
inline constexpr uint64_t kGuestMaxBlocks = 64;

enum class LeafErrorKind {
    spawn_failed, exit_nonzero, timeout, no_output, wrong_size, all_zero, decode_failed, io_failed, fake_untagged, interrupted
};
std::string_view to_string(LeafErrorKind);

struct LeafError {
    LeafErrorKind kind = LeafErrorKind::spawn_failed;
    std::string message;
    int exit_code = -1;       // valid for exit_nonzero
    std::string stderr_tail;  // bounded capture of stdout+stderr
};

struct LeafJob {
    std::filesystem::path mfbd;
    std::filesystem::path witness_json;
    std::filesystem::path out;  // final stream path, written only on success
    uint64_t chain_id = kChiadoChainId;
    std::optional<uint64_t>* steps = nullptr;
    const std::atomic<bool>* cancel = nullptr;  // kills the leaf when set
};

class LeafExecutor {
public:
    virtual ~LeafExecutor() = default;
    virtual std::expected<Stream256, LeafError> run(const LeafJob&) = 0;
    // Value of the "leaf" tag recorded in artifacts and events.
    virtual std::string_view tag() const = 0;
};

struct ExternalCommandOptions {
    std::vector<std::string> argv;  // program then fixed leading args, no shell
    std::chrono::seconds timeout{600};
    size_t max_capture = 16384;
    std::string leaf_tag = "external";
};

class ExternalCommandLeafExecutor final : public LeafExecutor {
public:
    explicit ExternalCommandLeafExecutor(ExternalCommandOptions o) : opt_(std::move(o)) {}
    std::expected<Stream256, LeafError> run(const LeafJob&) override;
    std::string_view tag() const override { return opt_.leaf_tag; }

private:
    ExternalCommandOptions opt_;
};

// Path of an executable regular file: a name with '/' as given, a bare name through PATH; empty when none.
std::string resolve_command(const std::string& name);

// Resets an inherited SIG_IGN on SIGCHLD to the default; called at startup and before each leaf.
void ensure_sigchld_default();

// SIGINT, SIGTERM and SIGHUP kill the running leaf's process group and make later runs fail as interrupted.
class ScopedStopHandlers {
public:
    ScopedStopHandlers();
    ~ScopedStopHandlers();
    ScopedStopHandlers(const ScopedStopHandlers&) = delete;
    ScopedStopHandlers& operator=(const ScopedStopHandlers&) = delete;
    static bool stop_requested();
    static int stop_signal();  // first stop signal, 0 if none
    static void clear();  // tests only

private:
    struct Saved;
    Saved* saved_;
};

// Parent header (last witness header) of the block in a witness JSON, checked against the block's parentHash.
std::expected<BlockRef, std::string> witness_parent_ref(std::string_view witness_json);

// Fake leaf: derives the v1 stream from a witness JSON text (block and parent header RLP).
std::expected<RangePublics, std::string> derive_fake_publics(std::string_view witness_json, uint64_t chain_id);

// Same from an MFBD bundle (raw or ZisK-framed): first block and last ancestor.
std::expected<RangePublics, std::string> derive_fake_publics_mfbd(std::span<const uint8_t> mfbd, uint64_t chain_id);

}  // namespace zilk::rollup
