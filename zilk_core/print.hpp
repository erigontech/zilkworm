// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
#pragma once
#ifdef SP1
#include <sp1_syscalls.hpp>
#elif defined(QEMU_DEBUG)
#include <semihosting.hpp>
#elif defined(AIRBENDER)
#include <airbender_csr.hpp>
#elif defined(ZISK)
#include <zisk_syscalls.hpp>
#else
#include <iostream>
#include <mutex>
#include <string>
#include <string_view>

namespace zilk_print_detail {
inline std::mutex& stdout_mu() {
    static std::mutex mu;
    return mu;
}
//! One write per line: a concurrent writer cannot split this line's bytes.
inline void println(std::string_view msg) {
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

[[noreturn]] inline void syscall_halt(uint8_t exit_code) {
    std::exit(exit_code);
}

#endif

[[noreturn]] inline void fatal(const char* msg) {
    sys_println(msg);
    syscall_halt(1);
}
