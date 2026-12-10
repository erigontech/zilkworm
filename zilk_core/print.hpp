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

//! The node's internal component status, per block or per tick: hidden at info.
//! The value is part of the prefix where the same tag also carries a failure line (`warmrefill":"start_failed"`).
inline bool json_tag_is_debug(std::string_view msg) {
    static constexpr std::string_view kDebug[]{
        "{\"flat_cache\":", "{\"diff_saver\":\"written\"", "{\"diff_saver\":\"skipped\"", "{\"stub_fault\":",
        "{\"warmrec\":\"hook", "{\"warmrec\":\"snapshot\"", "{\"warmrec\":\"load\"", "{\"warmrec\":\"dump\"",
        "{\"warmrefill\":\"tier\"", "{\"warmrefill\":\"nodes\"", "{\"warmrefill\":\"start\"", "{\"warmrefill\":\"rebuild\"",
        "{\"warmrefill\":\"deferred\"", "{\"warmrefill\":\"off\"", "{\"absent_filter\":\"scan\"",
        "{\"absent_filter\":\"ready\"", "{\"absent_filter\":\"resumed\"", "{\"absent_filter\":\"loaded\"",
        "{\"fillwarm\":", "{\"ancestor_cache\":", "{\"reuse_fallback\":", "{\"blockhash_window_miss\":",
        "{\"fold_stat\":", "{\"db_trace\":", "{\"pool_warm_dump\":", "{\"pool_warm_landed\":"};
    for (const auto p : kDebug) {
        if (msg.starts_with(p)) return true;
    }
    return false;
}

//! A line of the node's own diagnostic JSON (`{"<tag>":"<value>"...`) for a component's status.
inline bool debug_json(std::string_view msg) {
    return msg.size() >= 4 && msg[0] == '{' && msg[1] == '"' && json_tag_is_debug(msg);
}

inline std::mutex& stdout_mu() {
    static std::mutex mu;
    return mu;
}
//! One write per line: a concurrent writer cannot split this line's bytes.
inline void println(std::string_view msg) {
    if (!debug_on() && debug_json(msg)) return;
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

[[noreturn]] inline void syscall_halt(uint8_t exit_code) {
    std::exit(exit_code);
}

#endif

[[noreturn]] inline void fatal(const char* msg) {
    sys_println(msg);
    syscall_halt(1);
}
