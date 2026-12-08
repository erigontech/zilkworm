#pragma once
#include <array>
#include <string>

#include "backend.hpp"

namespace eez {

// A postAndVerifyBatch calldata of the single-anchor timeless shape the EEZ guest proves.
struct Settlement {
  uint64_t rollup_id = 0;
  Hash anchor{};    // current root of the anchor entry: the window's parent block hash
  Hash terminal{};  // new root: the window's last block hash
  std::string call_data;
  std::string proof_system;  // 20-byte address of the single proof system asked
  Hash shared{};  // sharedPublicInput, independent of the vkey
};

// The calldata must equal the canonical encoding of that shape for these fields, apart from the proof system address and the proof bytes.
Status decode_settlement(const std::string& abi_calldata, uint64_t expected_rollup_id, Settlement* out);

// publicInputsHash = keccak(shared || keccak(0 || rollupId || vkey)).
Hash settlement_digest(const Settlement& s, const Hash& vkey);

}  // namespace eez
