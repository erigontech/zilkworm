// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <filesystem>

#include "witness_source.hpp"

namespace zilk::rollup {

// Directory laid out as L4/samples: <dir>/<n>/{block,raw_block,witness_raw}.json, else witness.json, else block.mfbd (a node store entry).
class FileWitnessSource final : public WitnessSource {
public:
    explicit FileWitnessSource(std::filesystem::path dir) : dir_(std::move(dir)) {}
    std::string_view id() const override { return "file"; }
    WitnessResult<BlockWitness> fetch(uint64_t number) override;
    WitnessResult<BlockRef> header(uint64_t number) override;  // <n>/block.json only, unverified

private:
    std::filesystem::path dir_;
};

}  // namespace zilk::rollup
