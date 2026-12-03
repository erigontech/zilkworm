// SPDX-License-Identifier: Apache-2.0
#include "witness_source.hpp"

#include <algorithm>
#include <atomic>
#include <thread>

namespace zilk::rollup {

std::string_view to_string(WitnessErrorKind k) {
    switch (k) {
        case WitnessErrorKind::unreachable: return "unreachable";
        case WitnessErrorKind::bad_json: return "bad_json";
        case WitnessErrorKind::rpc_error: return "rpc_error";
        case WitnessErrorKind::null_result: return "null_result";
        case WitnessErrorKind::no_raw_block: return "no_raw_block";
        case WitnessErrorKind::convert_failed: return "convert_failed";
        case WitnessErrorKind::not_synced: return "not_synced";
        case WitnessErrorKind::bad_input: return "bad_input";
    }
    return "unknown";
}

int probe_exit_code(WitnessErrorKind k) {
    switch (k) {
        case WitnessErrorKind::unreachable: return 3;
        case WitnessErrorKind::bad_json: return 4;
        case WitnessErrorKind::rpc_error: return 5;
        case WitnessErrorKind::null_result: return 6;
        case WitnessErrorKind::no_raw_block: return 7;
        case WitnessErrorKind::convert_failed: return 8;
        case WitnessErrorKind::not_synced: return 9;
        case WitnessErrorKind::bad_input: return 10;
    }
    return 10;
}

std::unexpected<WitnessError> witness_fail(WitnessErrorKind kind, std::string message) {
    WitnessError e;
    e.message = std::move(message);
    e.kind = kind;
    return std::unexpected<WitnessError>(std::move(e));
}

WitnessResult<BlockRef> WitnessSource::header(uint64_t number) {
    return witness_fail(WitnessErrorKind::bad_input, "source cannot serve the header of block " + std::to_string(number));
}

std::vector<WitnessResult<BlockWitness>> WitnessSource::fetch_range(uint64_t from, uint64_t to, unsigned max_concurrency) {
    std::vector<WitnessResult<BlockWitness>> out;
    if (to < from) return out;
    const uint64_t n = to - from + 1;
    out.reserve(n);
    for (uint64_t i = 0; i < n; ++i) out.push_back(witness_fail(WitnessErrorKind::bad_input, "not fetched"));
    const unsigned workers = static_cast<unsigned>(std::min<uint64_t>(std::max(1u, max_concurrency), n));
    std::atomic<uint64_t> next{0};
    std::vector<std::thread> pool;
    for (unsigned w = 0; w < workers; ++w) {
        pool.emplace_back([&] {
            for (uint64_t i = next.fetch_add(1); i < n; i = next.fetch_add(1)) {
                try {
                    out[i] = fetch(from + i);
                } catch (const std::exception& e) {
                    out[i] = witness_fail(WitnessErrorKind::bad_input, std::string("fetch threw: ") + e.what());
                }
            }
        });
    }
    for (auto& t : pool) t.join();
    return out;
}

}  // namespace zilk::rollup
