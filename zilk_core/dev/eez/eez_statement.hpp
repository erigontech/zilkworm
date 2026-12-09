// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// EEZ guest statement: vkey, DA bytes, publicInputsHash.

#pragma once

#ifdef Z6M_EEZ

#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

#include <zilk_core/core/common/bytes.hpp>
#include <zilk_core/core/eez/types.hpp>
#include <zilk_core/core/types/block.hpp>
#include <zilk_core/core/types/receipt.hpp>
#include <zilk_core/dev/eez/eez_envelope.hpp>

namespace zilkworm::eez {

inline constexpr size_t kExtraDataMax = 32;
inline constexpr size_t kPublicValuesSize = 32;

Hash domain_tag();

Hash derive_vkey(uint64_t l1_chain_id, const evmc::address& registry, const Hash& rules_hash);

Hash anchor_rolling_hash(uint64_t rollup_id, const Hash& current_root);

ExecutionEntry anchor_entry(uint64_t rollup_id, const Hash& current_root, const Hash& new_root);

//! P for one rollup, any profile.
Hash public_inputs_batch(uint64_t rollup_id, const Hash& vkey, std::span<const Hash> entry_hashes,
                         std::span<const Hash> blob_hashes, std::span<const uint8_t> call_data,
                         std::span<const uint8_t> custom_data);

Hash public_inputs(uint64_t rollup_id, const Hash& vkey, const Hash& current_root, const Hash& new_root,
                   std::span<const uint8_t> call_data);

//! Raw vkey, as the conformance digest folds it.
Hash public_inputs_raw_vkey(uint64_t rollup_id, const Hash& vkey_word, const Hash& current_root,
                            const Hash& new_root, std::span<const uint8_t> call_data);

void put_uvarint(Buf& out, uint32_t value);

class Window {
  public:
    Window();

    [[nodiscard]] bool add_block(const silkworm::Block& block, std::span<const silkworm::Receipt> receipts);

    [[nodiscard]] bool add_da(const evmc::address& beneficiary, silkworm::ByteView extra_data,
                              std::span<const silkworm::ByteView> txs);

    size_t block_count() const noexcept { return blocks_.size(); }
    bool terminal_empty() const noexcept { return !blocks_.empty() && blocks_.back().tx_count == 0; }

    Buf call_data(uint64_t rollup_id) const;

  private:
    struct BlockRec {
        evmc::address beneficiary;
        uint8_t extra_len;
        uint8_t extra[kExtraDataMax];
        uint32_t tx_count;
    };
    std::vector<BlockRec> blocks_;
    Buf tx_bytes_;
    std::vector<uint32_t> tx_lens_;
    Hash outbound_topic_;
};

}  // namespace zilkworm::eez

#endif
