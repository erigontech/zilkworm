// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// Host-only EIP-4844 blob commitments and proofs.

#pragma once

#include <cstdint>
#include <memory>
#include <string>

namespace zilk::rollup::kzg {

//! c-kzg setup G1 Lagrange points, natural order.
inline constexpr char kG1LagrangeSha256[] = "52c7615a9bd3eb20df67eb5a81ee701c96787c82a5ff638740b54fbadfde960b";

class Setup {
  public:
    //! Empty path: the in-tree copy.
    static std::unique_ptr<Setup> load(const std::string& path, std::string& err);
    ~Setup();

    struct Impl;
    const Impl& impl() const noexcept { return *impl_; }

  private:
    explicit Setup(std::unique_ptr<Impl> impl);
    std::unique_ptr<Impl> impl_;
};

bool blob_to_kzg_commitment(const Setup& s, const uint8_t* blob, uint8_t* commitment48);

bool compute_blob_kzg_proof(const Setup& s, const uint8_t* blob, const uint8_t* commitment48, uint8_t* proof48);

}  // namespace zilk::rollup::kzg
