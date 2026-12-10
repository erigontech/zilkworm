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
#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <iostream>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>
#include <utility>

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
    for (const auto p : kDebug) {
        if (msg.starts_with(p)) return !has_failure_marker(msg);  // prefix first: the VALID line scans no markers
    }
    return false;
}

//! A line of the node's own diagnostic JSON (`{"<tag>":"<value>"...`) for a component's status.
inline bool debug_json(std::string_view msg) {
    return msg.size() >= 4 && msg[0] == '{' && msg[1] == '"' && json_tag_is_debug(msg);
}

//! --debug-log: callers append to an in-memory queue; one writer thread owns the file (append, one rollover to
//! <path>.1 at the cap). A block thread never takes the stdout lock or makes a syscall for a debug line.
//! A crash loses at most the lines queued in the last kPeriod plus the batch being written.
struct DebugLog {
    static constexpr size_t kQueueCap = 16u << 20;  // bytes; beyond it lines are counted and dropped
    static constexpr auto kPeriod = std::chrono::milliseconds{10};
    std::mutex mu;  // q, dropped, stop; with no writer thread (sync) also the file
    std::condition_variable cv;
    std::string q;
    uint64_t dropped{0};
    bool stop{false};
    bool sync{false};  // the writer thread did not start: callers write under mu
    size_t qcap{kQueueCap};
    std::atomic<bool> on{false};
    std::atomic<uint64_t> lost{0};  // lines lost to a failed rollover reopen
    std::thread writer;
    // the writer thread only (open/close run while it is not)
    std::FILE* f{nullptr};
    std::string path;
    uint64_t bytes{0}, cap{0};

    void put(std::string_view b) {
        if (f == nullptr || b.empty()) return;
        std::fwrite(b.data(), 1, b.size(), f);
        bytes += b.size();
    }
    //! False when <path> cannot be reopened: the file is off from here on.
    bool roll() {
        std::fclose(f);
        const std::string old = path + ".1";
        std::remove(old.c_str());
        std::rename(path.c_str(), old.c_str());
        f = std::fopen(path.c_str(), "ab");
        bytes = 0;
        if (f != nullptr) return true;
        on.store(false, std::memory_order_relaxed);
        return false;
    }
    //! Whole lines; rolls over before the line that would pass the cap (a non-empty file only).
    void write_lines(std::string_view b) {
        if (f == nullptr || b.empty()) return;
        size_t start = 0, i = 0;
        while (i < b.size()) {
            size_t e = b.find('\n', i);
            e = e == std::string_view::npos ? b.size() : e + 1;
            const uint64_t run = i - start;
            if (bytes + run != 0 && bytes + run + (e - i) > cap) {
                put(b.substr(start, run));
                if (!roll()) {
                    const auto rest = b.substr(i);
                    const uint64_t n = static_cast<uint64_t>(std::count(rest.begin(), rest.end(), '\n'));
                    lost.fetch_add(n, std::memory_order_relaxed);
                    std::fprintf(stderr, "warning: --debug-log: cannot reopen %s after rollover; %llu lines lost, file off\n",
                                 path.c_str(), static_cast<unsigned long long>(n));
                    return;
                }
                start = i;
            }
            i = e;
        }
        put(b.substr(start));
        std::fflush(f);
    }
    void run() {
        std::string batch;
        std::unique_lock<std::mutex> lk{mu};
        for (;;) {
            cv.wait_for(lk, kPeriod, [&] { return stop; });
            batch.clear();
            batch.swap(q);
            const uint64_t n_drop = std::exchange(dropped, 0);
            const bool last = stop;
            lk.unlock();
            if (n_drop != 0) batch += "{\"debug_log\":\"queue_full\",\"lines\":" + std::to_string(n_drop) + "}\n";
            write_lines(batch);
            lk.lock();
            if (last && q.empty()) return;
        }
    }
};
inline DebugLog& dlog() {
    static DebugLog* d = new DebugLog;  // never destroyed: a late line at exit finds it alive
    return *d;
}
inline bool debug_log_on() { return dlog().on.load(std::memory_order_relaxed); }
inline uint64_t debug_log_lost() { return dlog().lost.load(std::memory_order_relaxed); }
inline void debug_log_close() {
    auto& d = dlog();
    std::lock_guard<std::mutex> g{stdout_mu()};  // serializes open/close
    d.on.store(false, std::memory_order_relaxed);
    {
        std::lock_guard<std::mutex> lk{d.mu};
        d.stop = true;
    }
    if (d.writer.joinable()) {
        d.cv.notify_one();
        d.writer.join();  // drains the queue
    }
    if (d.f != nullptr) std::fclose(d.f);
    d.f = nullptr;
    d.sync = false;
}
//! `queue_cap`: queued bytes beyond which a line is dropped (counted, then one queue_full line in the file).
inline bool debug_log_open(const std::string& path, uint64_t cap, size_t queue_cap = DebugLog::kQueueCap) {
    debug_log_close();
    auto& d = dlog();
    std::lock_guard<std::mutex> g{stdout_mu()};
    std::FILE* f = std::fopen(path.c_str(), "ab");
    if (f == nullptr) return false;
    std::fseek(f, 0, SEEK_END);
    d.path = path;
    d.f = f;
    d.bytes = static_cast<uint64_t>(std::ftell(f));
    d.cap = cap;
    d.qcap = queue_cap;
    d.lost.store(0, std::memory_order_relaxed);
    {
        std::lock_guard<std::mutex> lk{d.mu};
        d.q.clear();
        d.dropped = 0;
        d.stop = false;
        d.sync = false;
    }
#if __cpp_exceptions
    try {
        d.writer = std::thread{[&d] { d.run(); }};
    } catch (...) {
        std::fprintf(stderr, "warning: --debug-log: no writer thread; lines are written by the caller\n");
        d.sync = true;
    }
#else
    d.writer = std::thread{[&d] { d.run(); }};
#endif
    static const bool at_exit = [] { return std::atexit([] { debug_log_close(); }) == 0; }();  // exit drains the queue
    (void)at_exit;
    d.on.store(true, std::memory_order_relaxed);
    return true;
}
//! Queued for the writer thread (the file shows it within kPeriod); O(1) under mu, never waits on the disk.
inline void debug_log_write(std::string_view msg) {
    auto& d = dlog();
    if (!d.on.load(std::memory_order_relaxed)) return;
    std::lock_guard<std::mutex> lk{d.mu};
    if (d.stop) return;
    if (d.sync) {
        std::string s{msg};
        s.push_back('\n');
        d.write_lines(s);
        return;
    }
    if (d.q.size() + msg.size() + 1 > d.qcap) {
        ++d.dropped;
        return;
    }
    d.q.append(msg).push_back('\n');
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
