// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// Strict parsing for the CLI tools' numeric flags, shared by z6m_node,
// z6m_import and z6m_warm. A value that is not a number in range is refused
// with a message (the caller exits 2) -- never thrown on, truncated or
// wrapped, the way std::stoul and a static_cast round trip mishandles them
// ("-1" -> 4294967295, "4294967296" -> 0, "1e3" -> 1, "1200x" -> 1200).

#pragma once

#include <algorithm>
#include <charconv>
#include <cstdint>
#include <cstdio>
#include <limits>
#include <string>
#include <type_traits>

namespace zilkworm::host::cli {

inline bool bad_flag(const char* flag, const std::string& v, const char* why) {
    std::fprintf(stderr, "%s: '%s' %s\n", flag, v.c_str(), why);
    return false;
}

//! An unsigned decimal in [lo, hi] (hi is also capped at what T holds).
template <class T>
inline bool uint_flag(const char* flag, const std::string& v, uint64_t lo, uint64_t hi, T& out) {
    static_assert(std::is_unsigned_v<T>);
    hi = std::min<uint64_t>(hi, std::numeric_limits<T>::max());
    if (!v.empty() && v[0] == '-') return bad_flag(flag, v, "must not be negative");
    uint64_t x = 0;
    const char* const last = v.data() + v.size();
    const auto [stop, ec] = std::from_chars(v.data(), last, x);
    if (ec == std::errc::result_out_of_range) return bad_flag(flag, v, "is too large");
    if (ec != std::errc{} || stop != last) return bad_flag(flag, v, "is not a whole number");
    if (x < lo || x > hi) {
        std::fprintf(stderr, "%s: '%s' is out of range (%llu to %llu)\n", flag, v.c_str(),
                     static_cast<unsigned long long>(lo), static_cast<unsigned long long>(hi));
        return false;
    }
    out = static_cast<T>(x);
    return true;
}

//! A decimal double in [lo, hi] (NaN and a trailing character are refused).
inline bool dbl_flag(const char* flag, const std::string& v, double lo, double hi, double& out) {
    double x = 0;
    try {
        size_t stop = 0;
        x = std::stod(v, &stop);
        if (stop != v.size()) return bad_flag(flag, v, "is not a number");
    } catch (...) {
        return bad_flag(flag, v, "is not a number");
    }
    if (!(x >= lo && x <= hi)) {
        std::fprintf(stderr, "%s: '%s' is out of range (%g to %g)\n", flag, v.c_str(), lo, hi);
        return false;
    }
    out = x;
    return true;
}

}  // namespace zilkworm::host::cli