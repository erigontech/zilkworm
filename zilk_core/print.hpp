// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
#pragma once
#ifdef SP1
#include <sp1_syscalls.hpp>
#elif defined(QEMU_DEBUG)
#include <semihosting.hpp>
#elif defined(AIRBENDER)
#include <airbender_csr.hpp>
#else
#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <iostream>
#include <mutex>
#include <string>
#include <string_view>

namespace zilk_print_detail {
//! 0 = operator output (info), 1 = every line (debug).
inline std::atomic<int>& log_level() {
    static std::atomic<int> level{[] {
        const char* e = std::getenv("Z6M_LOG_LEVEL");  // a tool or a test sees everything unless told otherwise
        return e != nullptr && std::string_view{e} != "debug" ? 0 : 1;
    }()};
    return level;
}
inline int level() { return log_level().load(std::memory_order_relaxed); }
inline bool debug_on() { return level() != 0; }
inline void set_level(int l) { log_level().store(l != 0 ? 1 : 0, std::memory_order_relaxed); }

inline std::mutex& stdout_mu() {
    static std::mutex mu;
    return mu;
}

//! A failure, an off switch or an exception is the operator's line whatever its meter prefix (`fillwarm` can also
//! fail, `db_trace` can be off, `stub_fault` can be hash_bad).
inline bool has_failure_marker(std::string_view msg) {
    //! Not a bare "bad": the hex of an owner or payload contains it by chance (11 stub_fault lines of one rig run did).
    static constexpr std::string_view kBad[]{"failed", "exception", "cannot", "error", "unavailable", "no such",
                                           "\"off\"", "\"ok\":false", "hash_bad", "false_negative", "mismatch", "invalid",
                                           "corrupt", "timeout", "dropped", "lost", "refused"};
    for (const auto m : kBad) {
        if (msg.find(m) != std::string_view::npos) return true;
    }
    return false;
}

//! The node's internal component status, per block or per tick: hidden at info.
//! The value is part of the prefix where the same tag also carries a keep line (`warmrefill":"start_failed"`).
inline bool json_tag_is_debug(std::string_view msg) {
    static constexpr std::string_view kDebug[]{
        "{\"flat_cache\":", "{\"diff_saver\":\"written\"", "{\"diff_saver\":\"skipped\"", "{\"stub_fault\":",
        "{\"warmrec\":\"hook", "{\"warmrec\":\"snapshot\"", "{\"warmrec\":\"load\"", "{\"warmrec\":\"dump\"",
        "{\"warmrefill\":\"tier\"", "{\"warmrefill\":\"nodes\"", "{\"warmrefill\":\"start\"", "{\"warmrefill\":\"rebuild\"",
        "{\"warmrefill\":\"deferred\"", "{\"warmrefill\":\"off\"", "{\"absent_filter\":\"scan\"",
        "{\"absent_filter\":\"ready\"", "{\"absent_filter\":\"resumed\"", "{\"absent_filter\":\"loaded\"",
        "{\"fillwarm\":", "{\"ancestor_cache\":", "{\"reuse_fallback\":",
        "{\"fold_stat\":", "{\"db_trace\":", "{\"pool_warm_dump\":", "{\"pool_warm_landed\":"};
    if (has_failure_marker(msg)) return false;
    for (const auto p : kDebug) {
        if (msg.starts_with(p)) return true;
    }
    return false;
}

//! A line of the node's own diagnostic JSON (`{"<tag>":"<value>"...`) for a component's status.
inline bool debug_json(std::string_view msg) {
    return msg.size() >= 4 && msg[0] == '{' && msg[1] == '"' && json_tag_is_debug(msg);
}

//! Where --debug-log sends what stdout drops at info: append, one rollover to <path>.1 at the cap.
inline std::string& debug_path() {
    static std::string p;
    return p;
}
inline std::FILE*& debug_fp() {
    static std::FILE* f = nullptr;
    return f;
}
inline bool debug_log_on() { return debug_fp() != nullptr; }
inline uint64_t& debug_bytes() {
    static uint64_t n = 0;
    return n;
}
inline uint64_t& debug_cap() {
    static uint64_t n = 0;
    return n;
}
inline bool debug_log_open(const std::string& path, uint64_t cap) {
    std::lock_guard<std::mutex> g{stdout_mu()};
    std::FILE* f = std::fopen(path.c_str(), "ab");
    if (f == nullptr) return false;
    std::setvbuf(f, nullptr, _IOLBF, 64 * 1024);  // line-buffered: a reader sees each line whole
    std::fseek(f, 0, SEEK_END);
    debug_path() = path;
    debug_fp() = f;
    debug_bytes() = static_cast<uint64_t>(std::ftell(f));
    debug_cap() = cap;
    return true;
}
inline void debug_log_close() {
    std::lock_guard<std::mutex> g{stdout_mu()};
    if (debug_fp() != nullptr) std::fclose(debug_fp());
    debug_fp() = nullptr;
}
//! One line, flushed; at the cap the file rolls over once (<path>.1 keeps the older lines, <path> the newest).
inline void debug_log_write(std::string_view msg) {
    if (debug_fp() == nullptr) return;
    std::lock_guard<std::mutex> g{stdout_mu()};
    if (debug_bytes() != 0 && debug_bytes() + msg.size() + 1 > debug_cap()) {
        std::fclose(debug_fp());
        const std::string old = debug_path() + ".1";
        std::remove(old.c_str());
        std::rename(debug_path().c_str(), old.c_str());
        debug_fp() = std::fopen(debug_path().c_str(), "ab");
        debug_bytes() = 0;
        if (debug_fp() == nullptr) return;
    }
    std::fwrite(msg.data(), 1, msg.size(), debug_fp());
    std::fputc('\n', debug_fp());
    std::fflush(debug_fp());
    debug_bytes() += msg.size() + 1;
}

//! One write per line: a concurrent writer cannot split this line's bytes.
inline void println(std::string_view msg) {
    if (!debug_on() && debug_json(msg)) {
        debug_log_write(msg);
        return;
    }
    std::string s;
    s.reserve(8 + msg.size() + 1);
    s.append("stdout: ").append(msg).push_back('\n');
    std::lock_guard<std::mutex> g{stdout_mu()};
    std::cout.write(s.data(), static_cast<std::streamsize>(s.size()));
    std::cout.flush();
}
inline void print(std::string_view msg) {
    std::string s;
    s.reserve(8 + msg.size());
    s.append("stdout: ").append(msg);
    std::lock_guard<std::mutex> g{stdout_mu()};
    std::cout.write(s.data(), static_cast<std::streamsize>(s.size()));
}
}  // namespace zilk_print_detail

inline void sys_println(const char* msg) { zilk_print_detail::println(std::string_view{msg}); }
inline void sys_print(const char* msg) { zilk_print_detail::print(std::string_view{msg}); }
inline void sys_println(std::string_view msg) { zilk_print_detail::println(msg); }
inline void sys_print(std::string_view msg) { zilk_print_detail::print(msg); }

//! The node sets 0 for --log-level info (its default), 1 for debug.
inline void sys_set_log_level(int level) { zilk_print_detail::set_level(level); }
inline bool sys_debug_on() { return zilk_print_detail::debug_on(); }
//! A debug line is wanted somewhere: on stdout at --log-level debug, or in the --debug-log file. Every debug-gated
//! build site tests this before building its line.
inline bool sys_debug_wanted() { return zilk_print_detail::debug_on() || zilk_print_detail::debug_log_on(); }
//! A debug line: stdout at --log-level debug, else the --debug-log file; nowhere when neither is set.
inline void sys_debugln(std::string_view msg) {
    if (zilk_print_detail::debug_on()) {
        sys_println(msg);
    } else if (zilk_print_detail::debug_log_on()) {
        zilk_print_detail::debug_log_write(msg);
    }
}
//! --debug-log <path>: the lines info would drop go here instead (append; 256 MiB, one rollover to <path>.1).
inline bool sys_open_debug_log(const char* path) { return zilk_print_detail::debug_log_open(path, 256ull << 20); }

[[noreturn]] inline void syscall_halt(uint8_t exit_code) {
    std::exit(exit_code);
}

#endif

[[noreturn]] inline void fatal(const char* msg) {
    sys_println(msg);
    syscall_halt(1);
}
