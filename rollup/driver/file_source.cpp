// SPDX-License-Identifier: Apache-2.0
#include "file_source.hpp"

#include <chrono>
#include <fstream>
#include <optional>
#include <sstream>

#include "file_util.hpp"
#include "node_source.hpp"
#include "shaping.hpp"

namespace zilk::rollup {

namespace fs = std::filesystem;

namespace {

}  // namespace

WitnessResult<BlockRef> FileWitnessSource::header(uint64_t number) {
    const fs::path f = dir_ / std::to_string(number) / "block.json";
    auto text = read_file(f);
    if (!text) {
        if (auto m = read_file(dir_ / std::to_string(number) / "block.mfbd")) {
            auto mf = mfbd_facts(std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(m->data()), m->size()));
            if (!mf) return std::unexpected(mf.error());
            return BlockRef{mf->block.number, mf->block.hash, mf->block.state_root};
        }
        if (auto m = read_file(dir_ / std::to_string(number + 1) / "block.mfbd")) {
            auto mf = mfbd_facts(std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(m->data()), m->size()));
            if (!mf) return std::unexpected(mf.error());
            if (mf->parent.number == number) return mf->parent;
        }
        return witness_fail(WitnessErrorKind::bad_input, "cannot read " + f.string());
    }
    auto facts = parse_block_facts(*text);
    if (!facts) return std::unexpected(facts.error());
    if (facts->number != number) return witness_fail(WitnessErrorKind::bad_input, f.string() + " holds block " + std::to_string(facts->number));
    return BlockRef{facts->number, facts->hash, facts->state_root};
}

WitnessResult<BlockWitness> FileWitnessSource::fetch(uint64_t number) {
    const auto t0 = std::chrono::steady_clock::now();
    const fs::path d = dir_ / std::to_string(number);
    auto block = read_file(d / "block.json");
    auto raw = read_file(d / "raw_block.json");
    auto wraw = read_file(d / "witness_raw.json");
    WitnessResult<BlockWitness> bw = witness_fail(WitnessErrorKind::bad_input, "unset");
    if (block && raw && wraw) {
        bw = build_block_witness({std::move(*block), std::move(*raw), std::move(*wraw)});
    } else if (raw && wraw) {
        auto shaped = shape_witness_json(*raw, *wraw);
        if (!shaped) return std::unexpected(shaped.error());
        bw = build_block_witness_from_shaped(std::move(*shaped), {});
    } else if (auto shaped = read_file(d / "witness.json")) {
        bw = build_block_witness_from_shaped(std::move(*shaped), block ? std::string_view(*block) : std::string_view());
    } else if (auto m = read_file(d / "block.mfbd")) {
        auto mf = mfbd_facts(std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(m->data()), m->size()));
        if (!mf) return std::unexpected(mf.error());
        bw.emplace();
        bw->facts = mf->block;
        bw->mfbd.assign(m->begin(), m->end());
    } else {
        return witness_fail(WitnessErrorKind::bad_input, "no {block,raw_block,witness_raw}.json, witness.json or block.mfbd in " + d.string());
    }
    if (!bw) return std::unexpected(bw.error());
    if (bw->facts.number != number) return witness_fail(WitnessErrorKind::bad_input, "sample " + d.string() + " holds block " + std::to_string(bw->facts.number));
    bw->fetch_seconds = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
    return bw;
}

}  // namespace zilk::rollup
