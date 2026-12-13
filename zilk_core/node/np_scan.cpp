// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#include "np_scan.hpp"

#ifdef HOST_EXEC

#include <algorithm>
#include <cstring>

#if defined(__SSE2__)
#include <emmintrin.h>
#endif

namespace zilkworm::host {

namespace {

    constexpr int unhex(unsigned char c) noexcept {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    }

    bool is_ws(char c) noexcept { return c == ' ' || c == '\n' || c == '\r' || c == '\t'; }

    // Payload keys: the 17 string fields by ScannedRequest index, then the two lists.
    constexpr std::array<std::string_view, 19> kPayloadKeys{
        "parentHash", "stateRoot", "receiptsRoot", "prevRandao", "blockNumber", "gasLimit", "gasUsed",
        "timestamp", "feeRecipient", "logsBloom", "extraData", "baseFeePerGas", "blobGasUsed",
        "excessBlobGas", "blockHash", "slotNumber", "blockAccessList", "transactions", "withdrawals"};
    constexpr int kTxsKey = 17, kWdsKey = 18;
    constexpr std::array<std::string_view, 4> kWdKeys{"index", "validatorIndex", "address", "amount"};

}  // namespace

const char* np_string_end(const char* p, const char* e) noexcept {
#if defined(__SSE2__)
    const __m128i q = _mm_set1_epi8('"');
    const __m128i bs = _mm_set1_epi8('\\');
    const __m128i sp = _mm_set1_epi8(0x20);
    while (e - p >= 16) {
        const __m128i v = _mm_loadu_si128(reinterpret_cast<const __m128i*>(p));
        // signed: bytes >= 0x80 are negative, so < 0x20 catches them too
        const __m128i m = _mm_or_si128(_mm_or_si128(_mm_cmpeq_epi8(v, q), _mm_cmpeq_epi8(v, bs)), _mm_cmplt_epi8(v, sp));
        const int bits = _mm_movemask_epi8(m);
        if (bits != 0) return p + __builtin_ctz(static_cast<unsigned>(bits));
        p += 16;
    }
#endif
    for (; p < e; ++p) {
        const auto c = static_cast<unsigned char>(*p);
        if (c == '"' || c == '\\' || c < 0x20 || c >= 0x80) return p;
    }
    return e;
}

const char* np_count_to_close(const char* p, const char* e, size_t& quotes) noexcept {
    size_t q = 0;
#if defined(__SSE2__)
    // Per-byte quote counts in acc (cmpeq is -1 per hit), summed by SAD before a byte can wrap:
    // no popcnt in baseline x86-64.
    const __m128i dq = _mm_set1_epi8('"');
    const __m128i cb = _mm_set1_epi8(']');
    const __m128i zero = _mm_setzero_si128();
    auto fold = [&](__m128i acc) {
        const __m128i s = _mm_sad_epu8(acc, zero);
        q += static_cast<size_t>(_mm_cvtsi128_si32(s)) + static_cast<size_t>(_mm_extract_epi16(s, 4));
    };
    __m128i acc = zero;
    unsigned rounds = 0;
    while (e - p >= 16) {
        const __m128i v = _mm_loadu_si128(reinterpret_cast<const __m128i*>(p));
        if (_mm_movemask_epi8(_mm_cmpeq_epi8(v, cb)) != 0) break;  // the close is in this block: bytewise below
        acc = _mm_sub_epi8(acc, _mm_cmpeq_epi8(v, dq));
        p += 16;
        if (++rounds == 255) {
            fold(acc);
            acc = zero;
            rounds = 0;
        }
    }
    fold(acc);
#endif
    for (; p < e; ++p) {
        if (*p == ']') {
            quotes = q;
            return p;
        }
        if (*p == '"') ++q;
    }
    quotes = q;
    return nullptr;
}

bool hex_strict(std::string_view s, silkworm::Bytes& out) {
    if (s.size() < 2 || s[0] != '0' || s[1] != 'x' || (s.size() & 1) != 0) return false;
    const char* p = s.data() + 2;
    size_t n = s.size() - 2;
    out.resize(n / 2);
    uint8_t* d = out.data();
#if defined(__SSE2__)
    const __m128i c0 = _mm_set1_epi8('0' - 1), c9 = _mm_set1_epi8('9' + 1);
    const __m128i ca = _mm_set1_epi8('a' - 1), cf = _mm_set1_epi8('f' + 1);
    const __m128i x20 = _mm_set1_epi8(0x20), d0 = _mm_set1_epi8('0'), da = _mm_set1_epi8('a' - 10);
    const __m128i lo8 = _mm_set1_epi16(0x00F0);
    while (n >= 16) {
        const __m128i v = _mm_loadu_si128(reinterpret_cast<const __m128i*>(p));
        const __m128i dig = _mm_and_si128(_mm_cmpgt_epi8(v, c0), _mm_cmplt_epi8(v, c9));
        const __m128i lc = _mm_or_si128(v, x20);
        const __m128i alp = _mm_and_si128(_mm_cmpgt_epi8(lc, ca), _mm_cmplt_epi8(lc, cf));
        if (_mm_movemask_epi8(_mm_or_si128(dig, alp)) != 0xFFFF) return false;
        const __m128i nib = _mm_or_si128(_mm_and_si128(dig, _mm_sub_epi8(v, d0)), _mm_and_si128(alp, _mm_sub_epi8(lc, da)));
        // lane k = chars 2k (high nibble, low byte) and 2k+1 (low nibble, high byte)
        const __m128i b = _mm_or_si128(_mm_and_si128(_mm_slli_epi16(nib, 4), lo8), _mm_srli_epi16(nib, 8));
        _mm_storel_epi64(reinterpret_cast<__m128i*>(d), _mm_packus_epi16(b, b));
        p += 16;
        d += 8;
        n -= 16;
    }
#endif
    for (; n >= 2; n -= 2, p += 2) {
        const int hi = unhex(static_cast<unsigned char>(p[0]));
        const int lo = unhex(static_cast<unsigned char>(p[1]));
        if (hi < 0 || lo < 0) return false;
        *d++ = static_cast<uint8_t>((hi << 4) | lo);
    }
    return true;
}

void NpScan::ws() noexcept {
    while (p_ < e_ && is_ws(*p_)) ++p_;
}

bool NpScan::lit(char c) noexcept {
    ws();
    if (p_ >= e_ || *p_ != c) return false;
    ++p_;
    ws();
    return true;
}

bool NpScan::str(Sv& out) noexcept {
    if (p_ >= e_ || *p_ != '"') return false;
    const char* s = p_ + 1;
    const char* q = np_string_end(s, e_);
    if (q >= e_ || *q != '"') return false;
    out = Sv{s, static_cast<size_t>(q - s)};
    p_ = q + 1;
    return true;
}

bool NpScan::str_array(std::vector<Sv>& out) {
    if (!lit('[')) return false;
    if (p_ < e_ && *p_ == ']') {
        ++p_;
        return true;
    }
    for (;;) {
        Sv v;
        if (!str(v)) return false;
        out.push_back(v);
        ws();
        if (p_ < e_ && *p_ == ',') {
            ++p_;
            ws();
            continue;
        }
        if (p_ < e_ && *p_ == ']') {
            ++p_;
            return true;
        }
        return false;
    }
}

bool NpScan::id_value() {
    if (p_ >= e_) return false;
    const char c = *p_;
    if (c == '"') {
        Sv v;
        if (!str(v)) return false;
        id = std::string{v};
        return true;
    }
    auto word = [&](Sv w) {
        if (static_cast<size_t>(e_ - p_) < w.size() || Sv{p_, w.size()} != w) return false;
        p_ += w.size();
        return true;
    };
    if (c == 'n') return word("null") && (id = nullptr, true);
    if (c == 't') return word("true") && (id = true, true);
    if (c == 'f') return word("false") && (id = false, true);
    if (c == '-' || (c >= '0' && c <= '9')) {
        // The token goes to nlohmann itself: the same number, or a throw (and the full parser's answer).
        const char* s = p_;
        while (p_ < e_ && ((*p_ >= '0' && *p_ <= '9') || *p_ == '-' || *p_ == '+' || *p_ == '.' || *p_ == 'e' ||
                           *p_ == 'E')) {
            ++p_;
        }
        try {
            id = nlohmann::json::parse(s, p_);
        } catch (...) {
            return false;
        }
        return id.is_number();
    }
    return false;
}

bool NpScan::transactions() {
    if (!lit('[')) return false;
    // Hex has no '"' or ']': the list's quotes before its first ']' count it; the scan below holds it to that.
    size_t quotes = 0;
    if (np_count_to_close(p_, e_, quotes) == nullptr || (quotes & 1) != 0) return false;
    const size_t n = quotes / 2;
    if (n > kMaxTxs) return false;
    txs.reserve(n);
    if (sink_ != nullptr) sink_->begin(n);
    if (*p_ == ']') {
        ++p_;
        return n == 0;
    }
    for (;;) {
        Sv v;
        if (txs.size() == n || !str(v)) return false;
        if (sink_ != nullptr) sink_->tx(txs.size(), v);
        txs.push_back(v);
        ws();
        if (p_ < e_ && *p_ == ',') {
            ++p_;
            ws();
            continue;
        }
        if (p_ < e_ && *p_ == ']') {
            ++p_;
            return txs.size() == n;
        }
        return false;
    }
}

bool NpScan::withdrawals() {
    if (!lit('[')) return false;
    if (p_ < e_ && *p_ == ']') {
        ++p_;
        return true;
    }
    for (;;) {
        if (!lit('{')) return false;
        auto& w = wds.emplace_back();
        unsigned seen = 0;
        if (p_ < e_ && *p_ == '}') {
            ++p_;
        } else {
            for (;;) {
                Sv k, v;
                if (!str(k) || !lit(':') || !str(v)) return false;
                const auto it = std::find(kWdKeys.begin(), kWdKeys.end(), k);
                if (it == kWdKeys.end()) return false;
                const auto i = static_cast<unsigned>(it - kWdKeys.begin());
                if ((seen & (1u << i)) != 0) return false;
                seen |= 1u << i;
                w[i] = v;
                ws();
                if (p_ < e_ && *p_ == ',') {
                    ++p_;
                    ws();
                    continue;
                }
                if (p_ < e_ && *p_ == '}') {
                    ++p_;
                    break;
                }
                return false;
            }
        }
        ws();
        if (p_ < e_ && *p_ == ',') {
            ++p_;
            continue;
        }
        if (p_ < e_ && *p_ == ']') {
            ++p_;
            return true;
        }
        return false;
    }
}

bool NpScan::payload() {
    if (!lit('{')) return false;
    if (p_ < e_ && *p_ == '}') {
        ++p_;
        return true;
    }
    uint32_t seen = 0;
    for (;;) {
        Sv k;
        if (!str(k) || !lit(':')) return false;
        const auto it = std::find(kPayloadKeys.begin(), kPayloadKeys.end(), k);
        if (it == kPayloadKeys.end()) return false;
        const auto i = static_cast<int>(it - kPayloadKeys.begin());
        if ((seen & (1u << i)) != 0) return false;
        seen |= 1u << i;
        if (i == kTxsKey) {
            have_txs = true;
            if (!transactions()) return false;
        } else if (i == kWdsKey) {
            have_wds = true;
            if (!withdrawals()) return false;
        } else {
            // V5's fields are read for V5 alone; before the method is known they are the full parser's.
            if (i >= 15 && version != 5) return false;
            Sv v;
            if (!str(v)) return false;
            f[static_cast<size_t>(i)] = v;
        }
        ws();
        if (p_ < e_ && *p_ == ',') {
            ++p_;
            ws();
            continue;
        }
        if (p_ < e_ && *p_ == '}') {
            ++p_;
            return true;
        }
        return false;
    }
}

bool NpScan::params() {
    if (!lit('[')) return false;
    for (;;) {
        switch (n_params) {
            case 0:
                if (!payload()) return false;
                break;
            case 1:
                have_vhs = true;
                if (!str_array(vhs)) return false;
                break;
            case 2: {
                Sv v;
                if (!str(v)) return false;
                pbbr = v;
                break;
            }
            case 3:
                have_requests = true;
                if (!str_array(requests)) return false;
                break;
            default:
                return false;
        }
        ++n_params;
        ws();
        if (p_ < e_ && *p_ == ',') {
            ++p_;
            ws();
            continue;
        }
        if (p_ < e_ && *p_ == ']') {
            ++p_;
            return true;
        }
        return false;
    }
}

// body = {jsonrpc: str, method: engine_newPayloadV3-5, id: str|num|null|bool, params: [payload, [str], str, [str]] (1-4)},
// payload = 15 header strs (+ slotNumber/blockAccessList on V5), transactions [str] (<= kMaxTxs), withdrawals [{4 strs}];
// every key once, strings unescaped ASCII >= 0x20.
bool NpScan::run(Sv body, TxSink* sink) {
    p_ = body.data();
    e_ = body.data() + body.size();
    sink_ = sink;
    if (!lit('{')) return false;
    unsigned seen = 0;
    for (;;) {
        Sv k;
        if (!str(k) || !lit(':')) return false;
        const unsigned bit = k == "jsonrpc" ? 1 : k == "method" ? 2 : k == "params" ? 4 : k == "id" ? 8 : 0;
        if (bit == 0 || (seen & bit) != 0) return false;
        seen |= bit;
        if (bit == 1) {
            Sv v;
            if (!str(v)) return false;
        } else if (bit == 2) {
            if (!str(method)) return false;
            if (method != "engine_newPayloadV3" && method != "engine_newPayloadV4" && method != "engine_newPayloadV5") {
                return false;
            }
            version = method.back() - '0';
        } else if (bit == 4) {
            if (!params()) return false;
        } else if (!id_value()) {
            return false;
        }
        ws();
        if (p_ < e_ && *p_ == ',') {
            ++p_;
            ws();
            continue;
        }
        if (p_ < e_ && *p_ == '}') {
            ++p_;
            break;
        }
        return false;
    }
    ws();
    // The method decides the shape; no params is the full parser's -32602.
    return p_ == e_ && (seen & 2) != 0 && n_params > 0;
}

}  // namespace zilkworm::host

#endif  // HOST_EXEC
