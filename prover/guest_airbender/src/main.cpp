// Airbender zkVM guest — Ethereum block execution.

#include <zilk_core/dev/state_transition.hpp>
#ifdef Z6M_ROLLUP
#include <zilk_core/dev/public_values_v1.hpp>
#endif
#include <cstdint>
#include <cstring>
#include <span>
#include <string>
#include <utility>

#include "include/airbender_csr.hpp"
#include "include/airbender_input.hpp"

int main()
{
    // Single input blob: an envelope self-described by its leading 4-byte
    // magic — MFBD (flat witness bundle) or EJSN (minified EEST JSON test).
    auto [buf, len] = airbender::read_input_from_csr();

    using silkworm::cmd::state_transition::StateTransition;
    auto st = StateTransition(std::span<uint8_t>{buf, len});
    const auto r = st.run();
    const uint64_t result = r.gas_used;

    if (result == StateTransition::kRunFailure || st.failed()) {
        sys_println("[state_transition] run FAILED");
        airbender::finish_error();
    }
    // A skipped run (an MFBD with no bundles, an EEST test on an unknown network or with a block
    // over the RLP size limit) validated nothing: end it at finish_error, so that it can neither
    // be proven nor pass as a success — its zero block hash would be indistinguishable from a
    // legitimate run that validates no block.
    if (result == StateTransition::kRunSkipped) {
        sys_println("[state_transition] run skipped");
        airbender::finish_error();
    }
    std::string msg = "[state_transition] run successful, gas used: " + std::to_string(result);
    sys_println(msg.c_str());

#ifdef Z6M_ROLLUP
    // keccak256 of the v1 public values.
    namespace pv1 = silkworm::cmd::state_transition::public_values_v1;
    if (!r.success) [[unlikely]] {
        airbender::finish_error();
    }
    uint8_t pv[pv1::kSize];
    pv1::pack(r, pv);
    static constexpr char kHex[] = "0123456789abcdef";
    std::string line = "[rollup] public values: ";
    for (const uint8_t b : pv) {
        line += kHex[b >> 4];
        line += kHex[b & 15];
    }
    sys_println(line);
    const ethash_hash256 digest = ethash_keccak256(pv, sizeof(pv));
    uint32_t out[8];
    std::memcpy(out, digest.bytes, sizeof(out));
    airbender::finish_success(out);
#else
    // The public output is the hash of the last block the run validated, its bytes in order as
    // little-endian words (zero when no block was validated: an EJSN success, or an MFBD whose
    // every block is flagged expected-invalid). The hash binds that block's chain: its bundle's
    // pre-state is anchored at the state root of the header the first block's parent hash names,
    // every later block must extend the one before it, and each header's state root and gas used
    // are checked against the execution.
    uint32_t out[8];
    std::memcpy(out, r.block_hash.bytes, sizeof(out));
    airbender::finish_success(out);
#endif
}
