// Copyright 2025 The Zilkworm Authors (modifications)
// Copyright 2025 The Original Silkworm Authors
// SPDX-License-Identifier: Apache-2.0

#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "../state_transition.hpp"
#ifdef Z6M_ROLLUP
#include "../public_values_v1.hpp"
#endif
#include <zilk_core/core/common/bytes.hpp>
#include <zilk_core/core/common/endian.hpp>
#include <zilk_core/core/common/util.hpp>
#include <zilk_core/core/types/evmc_bytes32.hpp>
#include <zilk_core/core/types_zz/flat_bundle.hpp>

using namespace silkworm::cmd::state_transition;

namespace {

bool g_result_json = false;

void print_result_json(const StateTransition::Result& r) {
    using silkworm::to_hex;
    std::cout << "{\"success\":" << (r.success ? "true" : "false")
              << ",\"gas_used\":" << r.gas_used
              << ",\"chain_id\":" << r.chain_id
              << ",\"parent_hash\":\"" << to_hex(r.parent_hash, true)
              << "\",\"parent_number\":" << r.parent_number
              << ",\"parent_state_root\":\"" << to_hex(r.pre_state_root, true)
              << "\",\"block_number\":" << r.block_number
              << ",\"block_hash\":\"" << to_hex(r.block_hash, true)
              << "\",\"post_state_root\":\"" << to_hex(r.post_state_root, true) << "\"}\n";
}

#ifdef Z6M_EEZ_GUEST
// The 32-byte publicInputsHash, zeros unless the run succeeded.
std::string public_values_hex(const StateTransition& st, const StateTransition::Result& r) {
    uint8_t pv[32]{};
    if (!st.failed() && r.success) std::memcpy(pv, r.public_inputs_hash.bytes, 32);
    return silkworm::to_hex(silkworm::ByteView{pv, sizeof(pv)});
}
#elif defined(Z6M_ROLLUP)
// Zeros unless the run succeeded.
std::string public_values_hex(const StateTransition& st, const StateTransition::Result& r) {
    uint8_t pv[public_values_v1::kSize];
    public_values_v1::pack(st.failed() ? StateTransition::Result{} : r, pv);
    return silkworm::to_hex(silkworm::ByteView{pv, sizeof(pv)});
}
#else
// Guest public-values layout (docs/architecture.md).
std::string public_values_hex(const StateTransition&, const StateTransition::Result& r) {
    uint8_t pv[112];
    silkworm::endian::store_little_u64(pv, r.gas_used);
    std::memcpy(pv + 8, r.pre_state_root.bytes, 32);
    std::memcpy(pv + 40, r.post_state_root.bytes, 32);
    std::memcpy(pv + 72, r.block_hash.bytes, 32);
    silkworm::endian::store_little_u64(pv + 104, r.chain_id);
    return silkworm::to_hex(silkworm::ByteView{pv, sizeof(pv)});
}
#endif

int run_json_test_file(const std::string& file_path) {
    std::ifstream file(file_path);
    const auto input_str = std::string(std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>());
    if (file.fail()) {
        throw std::runtime_error("Failed to read file: " + file_path);
    }
    std::cout << file_path << "\n";

    std::vector<uint8_t> envelope;
    envelope.resize(zilkworm::kInputHeaderSizeEJSN + input_str.size());
    const uint32_t magic = zilkworm::kInputMagicEJSN;
    const uint32_t version = zilkworm::kInputVersionEJSN;
    std::memcpy(envelope.data() + 0, &magic, sizeof(uint32_t));
    std::memcpy(envelope.data() + 4, &version, sizeof(uint32_t));
    std::memcpy(envelope.data() + zilkworm::kInputHeaderSizeEJSN,
                input_str.data(), input_str.size());

    auto state_transition = StateTransition(std::span<uint8_t>{envelope});
    const auto result = state_transition.run();
    const uint64_t gas_used = result.gas_used;
    if (gas_used == StateTransition::kRunFailure) return 1;
    if (gas_used == StateTransition::kRunSkipped) return 2;
    return 0;
}

int run_flat_bundle_file(const std::string& file_path) {
    std::ifstream file(file_path, std::ios::binary);
    if (file.fail()) {
        std::cerr << "Failed to read file: " << file_path << "\n";
        return 3;
    }
    std::vector<uint8_t> blob(
        std::istreambuf_iterator<char>(file),
        std::istreambuf_iterator<char>{});

    auto state_transition = StateTransition(std::span<uint8_t>{blob});
    const auto result = state_transition.run();
    std::cout << "Public Values: 0x" << public_values_hex(state_transition, result) << "\n";
    const uint64_t gas_used = result.gas_used;
    if (g_result_json) print_result_json(result);
    if (gas_used == StateTransition::kRunFailure) {
        std::cout << "FAIL: " << file_path << "\n";
        return 1;
    }
    if (gas_used == StateTransition::kRunSkipped) {
        std::cout << "SKIP: " << file_path << "\n";
        return 2;
    }
    std::cout << "Cumulative Gas Used: " << gas_used << "\n";
    return 0;
}

}  // namespace

int main(int argc, const char* argv[]) {
    try {
        std::vector<std::string> args;
        for (int i = 1; i < argc; ++i) {
            if (std::string_view{argv[i]} == "--result-json") g_result_json = true;
            else args.emplace_back(argv[i]);
        }
        if (args.empty()) {
            std::cerr << "Usage: " << argv[0]
                      << " [--result-json] <flatWitnessBundle.mfbd>|<test.json>|<test_dir>\n";
            return 1;
        }
        const std::string file_path = args[0];

        if (std::filesystem::is_directory(file_path)) {
            bool any_failed = false;
            bool any_passed = false;
            for (const auto& entry : std::filesystem::recursive_directory_iterator(file_path)) {
                const auto& path = entry.path();
                int rc = -1;
                if (path.extension() == ".json") {
                    rc = run_json_test_file(path.string());
                } else if (path.extension() == ".bin") {
                    std::cout << path << ":\n";
                    rc = run_flat_bundle_file(path.string());
                } else {
                    continue;
                }
                if (rc == 0) any_passed = true;
                else if (rc == 2) { /* skipped: neither pass nor fail */ }
                else any_failed = true;  // rc==1 (fail) or rc==3 (hard error)
            }
            if (any_failed) return 1;
            if (!any_passed) return 2;  // all skipped or empty: ctest SKIP_RETURN_CODE
            return 0;
        }

        if (file_path.ends_with(".json")) {
            return run_json_test_file(file_path);
        }

        return run_flat_bundle_file(file_path);
    } catch (const std::exception& e) {
        const auto desc = e.what();
        std::cerr << "Exception: " << desc << std::endl;
        return 3;
    } catch (...) {
        std::cerr << "An unknown exception occurred" << std::endl;
        return 4;
    }
    return 0;
}
