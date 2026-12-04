// SPDX-License-Identifier: Apache-2.0
#include "node_source.hpp"

#include <algorithm>
#include <cstring>
#include <thread>

#include <nlohmann/json.hpp>

#include <zilk_core/core/types_zz/flat_bundle.hpp>

#include "shaping.hpp"

namespace zilk::rollup {

using nlohmann::json;

namespace {

constexpr size_t kEnvelopeBytes = zilkworm::kInputHeaderSizeMFBD;

Bytes32 to_bytes32(const evmc::bytes32& h) {
    Bytes32 out;
    std::memcpy(out.data(), h.bytes, 32);
    return out;
}

}  // namespace

WitnessResult<MfbdFacts> mfbd_facts(std::span<const uint8_t> mfbd) {
    if (mfbd.size() <= kEnvelopeBytes) return witness_fail(WitnessErrorKind::bad_json, "MFBD is too short");
    uint32_t magic = 0, version = 0;
    uint64_t bundles = 0;
    std::memcpy(&magic, mfbd.data(), 4);
    std::memcpy(&version, mfbd.data() + 4, 4);
    std::memcpy(&bundles, mfbd.data() + 8, 8);
    if (magic != zilkworm::kInputMagicMFBD) return witness_fail(WitnessErrorKind::bad_json, "witness is not an MFBD envelope");
    if (version != zilkworm::kInputVersionMFBD) return witness_fail(WitnessErrorKind::bad_json, "MFBD envelope version " + std::to_string(version) + " is not supported");
    if (bundles != 1) return witness_fail(WitnessErrorKind::bad_json, "MFBD holds " + std::to_string(bundles) + " bundles, expected 1");
    std::vector<uint8_t> tail(mfbd.begin() + kEnvelopeBytes, mfbd.end());  // load_flat_bundle wants a writable span
    auto fb = zilkworm::load_flat_bundle(std::span<uint8_t>(tail));
    if (!fb) return witness_fail(WitnessErrorKind::bad_json, "MFBD bundle does not parse");
    if (fb->block_rlps.size() != 1) return witness_fail(WitnessErrorKind::bad_json, "MFBD bundle holds " + std::to_string(fb->block_rlps.size()) + " blocks, expected 1");
    if (fb->ancestors.empty() || !fb->ancestors_well_formed) return witness_fail(WitnessErrorKind::bad_json, "MFBD bundle has no usable ancestor headers");
    auto facts = facts_from_block_rlp(std::span<const uint8_t>(fb->block_rlps[0].data(), fb->block_rlps[0].size()));
    if (!facts) return std::unexpected(facts.error());
    const auto& p = fb->ancestors.back();
    MfbdFacts out;
    out.block = *facts;
    out.parent.number = p.number;
    out.parent.hash = to_bytes32(p.hash());
    out.parent.state_root = to_bytes32(p.state_root);
    if (out.parent.number + 1 != out.block.number || out.parent.hash != out.block.parent_hash)
        return witness_fail(WitnessErrorKind::bad_json, "last ancestor header of block " + std::to_string(out.block.number) + " is not its parent");
    return out;
}

WitnessResult<std::unique_ptr<NodeWitnessSource>> NodeWitnessSource::open(NodeSourceOptions options) {
    auto ep = parse_http_url(options.url);
    if (!ep) return std::unexpected(ep.error());
    const unsigned io = options.io_timeout_s != 0 ? options.io_timeout_s : static_cast<unsigned>(std::max<long long>(1, options.call_deadline.count() / 2));
    auto transport = std::make_shared<HttpRpcTransport>(*ep, io);
    return std::make_unique<NodeWitnessSource>(std::move(transport), std::move(options));
}

NodeWitnessSource::NodeWitnessSource(std::shared_ptr<RpcTransport> transport, NodeSourceOptions options)
    : transport_(std::move(transport)), opts_(std::move(options)) {}

WitnessResult<std::string> NodeWitnessSource::call(std::string_view method, std::string_view params) {
    const auto start = std::chrono::steady_clock::now();
    auto backoff = opts_.backoff;
    for (unsigned attempt = 1;; ++attempt) {
        WitnessResult<std::string> r = witness_fail(WitnessErrorKind::unreachable, "unset");
        try {
            r = transport_->call(method, params);
        } catch (const std::exception& e) {
            r = witness_fail(WitnessErrorKind::unreachable, std::string(method) + ": transport threw: " + e.what());
        } catch (...) {
            r = witness_fail(WitnessErrorKind::unreachable, std::string(method) + ": transport threw");
        }
        if (r || r.error().kind != WitnessErrorKind::unreachable || attempt >= opts_.max_attempts) return r;
        if (std::chrono::steady_clock::now() + backoff - start >= opts_.call_deadline) return r;
        std::this_thread::sleep_for(backoff);
        backoff *= 2;
    }
}

void NodeWitnessSource::remember(const MfbdFacts& f) {
    std::lock_guard lock(mu_);
    refs_[f.block.number] = BlockRef{f.block.number, f.block.hash, f.block.state_root};
    refs_[f.parent.number] = f.parent;
}

WitnessResult<BlockWitness> NodeWitnessSource::fetch(uint64_t number) {
    const auto t0 = std::chrono::steady_clock::now();
    auto body = call("z6m_getWitness", "[" + std::to_string(number) + "]");
    if (!body) return std::unexpected(body.error());
    const std::string at = "z6m_getWitness(" + std::to_string(number) + ") at " + opts_.url;
    json j = json::parse(body->begin(), body->end(), nullptr, false);
    if (j.is_discarded() || !j.is_object()) return witness_fail(WitnessErrorKind::bad_json, at + ": not a JSON object");
    if (j.contains("error")) return witness_fail(WitnessErrorKind::rpc_error, at + ": RPC error: " + j["error"].dump());
    if (!j.contains("result") || j["result"].is_null())
        return witness_fail(WitnessErrorKind::null_result, at + ": block " + std::to_string(number) + " is not retained by the node (outside its witness window or not imported); no fallback to Erigon");
    const json& r = j["result"];
    if (!r.is_object() || !r.contains("witness") || !r["witness"].is_string() || !r.contains("block") || !r["block"].is_number_unsigned() ||
        !r.contains("bytes") || !r["bytes"].is_number_unsigned())
        return witness_fail(WitnessErrorKind::bad_json, at + ": result lacks block, bytes or witness");
    if (r["block"].get<uint64_t>() != number)
        return witness_fail(WitnessErrorKind::bad_json, at + ": node answered for block " + std::to_string(r["block"].get<uint64_t>()));
    auto bytes = from_hex(r["witness"].get_ref<const std::string&>());
    if (!bytes || bytes->empty()) return witness_fail(WitnessErrorKind::bad_json, at + ": witness is not hex");
    if (bytes->size() != r["bytes"].get<uint64_t>()) return witness_fail(WitnessErrorKind::bad_json, at + ": witness length differs from bytes");
    auto facts = mfbd_facts(*bytes);
    if (!facts) return witness_fail(WitnessErrorKind::bad_json, at + ": " + facts.error().message);
    if (facts->block.number != number)
        return witness_fail(WitnessErrorKind::bad_json, at + ": MFBD holds block " + std::to_string(facts->block.number));
    if (r.contains("hash")) {
        const auto h = r["hash"].is_string() ? bytes32_from_hex(r["hash"].get_ref<const std::string&>()) : std::nullopt;
        if (!h) return witness_fail(WitnessErrorKind::bad_json, at + ": hash is not 32 bytes");
        if (*h != facts->block.hash) return witness_fail(WitnessErrorKind::bad_json, at + ": node hash differs from the MFBD block hash");
    }
    remember(*facts);
    BlockWitness bw;
    bw.facts = facts->block;
    bw.mfbd = std::move(*bytes);
    bw.fetch_seconds = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
    return bw;
}

WitnessResult<BlockRef> NodeWitnessSource::header(uint64_t number) {
    {
        std::lock_guard lock(mu_);
        if (auto it = refs_.find(number); it != refs_.end()) return it->second;
    }
    auto w = fetch(number);
    if (!w) {
        auto child = fetch(number + 1);  // its ancestors end at this block
        if (!child) return std::unexpected(w.error());
    }
    std::lock_guard lock(mu_);
    if (auto it = refs_.find(number); it != refs_.end()) return it->second;
    return witness_fail(WitnessErrorKind::bad_input, "no header for block " + std::to_string(number));
}

}  // namespace zilk::rollup
