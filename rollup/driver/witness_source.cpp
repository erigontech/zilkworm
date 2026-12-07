// SPDX-License-Identifier: Apache-2.0
#include "witness_source.hpp"

namespace zilk::rollup {

std::string_view to_string(WitnessErrorKind k) {
    switch (k) {
        case WitnessErrorKind::unreachable: return "unreachable";
        case WitnessErrorKind::bad_json: return "bad_json";
        case WitnessErrorKind::rpc_error: return "rpc_error";
        case WitnessErrorKind::null_result: return "null_result";
        case WitnessErrorKind::convert_failed: return "convert_failed";
        case WitnessErrorKind::bad_input: return "bad_input";
    }
    return "unknown";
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

}  // namespace zilk::rollup
