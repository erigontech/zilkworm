// SPDX-License-Identifier: Apache-2.0
#include "rpc_source.hpp"

#include <algorithm>
#include <atomic>
#include <condition_variable>
#include <cstdio>
#include <mutex>
#include <thread>

namespace zilk::rollup {

using nlohmann::json;

namespace {

std::string hex_quantity(uint64_t n) {
    char buf[24];
    std::snprintf(buf, sizeof buf, "0x%llx", static_cast<unsigned long long>(n));
    return buf;
}

}  // namespace

WitnessResult<std::unique_ptr<RpcWitnessSource>> RpcWitnessSource::open(RpcSourceOptions options) {
    auto ep = parse_http_url(options.url);
    if (!ep) return std::unexpected(ep.error());
    const unsigned io = options.io_timeout_s != 0 ? options.io_timeout_s : static_cast<unsigned>(std::max<long long>(1, options.call_deadline.count() / 2));
    auto transport = std::make_shared<HttpRpcTransport>(*ep, io);
    return std::make_unique<RpcWitnessSource>(std::move(transport), std::move(options));
}

RpcWitnessSource::RpcWitnessSource(std::shared_ptr<RpcTransport> transport, RpcSourceOptions options)
    : transport_(std::move(transport)), opts_(std::move(options)) {}

namespace {

// One limiter for every RpcWitnessSource in the process.
struct Limiter {
    std::mutex mu;
    std::condition_variable cv;
    unsigned in_flight = 0;
    unsigned peak = 0;
};

Limiter& limiter() {
    static Limiter l;
    return l;
}

class Slot {
public:
    Slot() {
        auto& l = limiter();
        std::unique_lock lock(l.mu);
        l.cv.wait(lock, [&] { return l.in_flight < kMaxRpcInFlight; });
        ++l.in_flight;
        l.peak = std::max(l.peak, l.in_flight);
    }
    ~Slot() {
        auto& l = limiter();
        {
            std::lock_guard lock(l.mu);
            --l.in_flight;
        }
        l.cv.notify_one();
    }
    Slot(const Slot&) = delete;
    Slot& operator=(const Slot&) = delete;
};

}  // namespace

unsigned RpcWitnessSource::peak_in_flight() const {
    std::lock_guard lock(limiter().mu);
    return limiter().peak;
}

WitnessResult<std::string> RpcWitnessSource::call(std::string_view method, std::string_view params) {
    const auto start = std::chrono::steady_clock::now();
    auto backoff = opts_.backoff;
    for (unsigned attempt = 1;; ++attempt) {
        WitnessResult<std::string> r = witness_fail(WitnessErrorKind::unreachable, "unset");
        {
            Slot slot;
            try {
                r = transport_->call(method, params);
            } catch (const std::exception& e) {
                r = witness_fail(WitnessErrorKind::unreachable, std::string(method) + ": transport threw: " + e.what());
            } catch (...) {
                r = witness_fail(WitnessErrorKind::unreachable, std::string(method) + ": transport threw");
            }
        }
        if (r || r.error().kind != WitnessErrorKind::unreachable || attempt >= opts_.max_attempts) return r;
        if (std::chrono::steady_clock::now() + backoff - start >= opts_.call_deadline) return r;
        std::this_thread::sleep_for(backoff);
        backoff *= 2;
    }
}

WitnessResult<json> RpcWitnessSource::call_checked(std::string_view method, std::string_view params, std::string* raw) {
    auto body = call(method, params);
    if (!body) return std::unexpected(body.error());
    auto parsed = parse_rpc_response(method, *body);
    if (raw != nullptr) *raw = std::move(*body);
    return parsed;
}

WitnessResult<uint64_t> RpcWitnessSource::latest_block_number() {
    auto r = call_checked("eth_blockNumber", "[]", nullptr);
    if (!r) return std::unexpected(r.error());
    const json& v = (*r)["result"];
    const std::string s = v.is_string() ? v.get<std::string>() : std::string();
    if (s.size() < 3 || s.size() > 18 || s.compare(0, 2, "0x") != 0 || s.find_first_not_of("0123456789abcdefABCDEF", 2) != std::string::npos) {
        return witness_fail(WitnessErrorKind::bad_json, "eth_blockNumber returned a bad value");
    }
    const uint64_t n = std::stoull(s, nullptr, 16);
    if (n == 0) return witness_fail(WitnessErrorKind::not_synced, "node not synced (eth_blockNumber=0x0)");
    return n;
}

WitnessResult<BlockRef> RpcWitnessSource::header(uint64_t number) {
    std::string body;
    auto r = call_checked("eth_getBlockByNumber", "[\"" + hex_quantity(number) + "\",false]", &body);
    if (!r) return std::unexpected(r.error());
    auto facts = parse_block_facts(body);
    if (!facts) return std::unexpected(facts.error());
    if (facts->number != number)
        return witness_fail(WitnessErrorKind::bad_json, "node returned block " + std::to_string(facts->number) + " for request " + std::to_string(number));
    return BlockRef{facts->number, facts->hash, facts->state_root};
}

WitnessResult<BlockWitness> RpcWitnessSource::fetch(uint64_t number) {
    const auto t0 = std::chrono::steady_clock::now();
    const std::string hex = "\"" + hex_quantity(number) + "\"";
    RpcResponses resp;

    auto block = call_checked("eth_getBlockByNumber", "[" + hex + ",true]", &resp.block);
    if (!block) return std::unexpected(block.error());
    if (!(*block)["result"].is_object()) return witness_fail(WitnessErrorKind::bad_json, "eth_getBlockByNumber: result is not an object");
    const json& hj = (*block)["result"].value("hash", json());
    const std::string hash = hj.is_string() ? hj.get<std::string>() : std::string();
    if (!bytes32_from_hex(hash)) return witness_fail(WitnessErrorKind::bad_json, "block has no valid hash");
    const std::string hash_param = "[\"" + hash + "\"]";

    auto raw = call_checked("debug_getRawBlock", hash_param, &resp.raw_block);
    if (!raw) {
        raw = call_checked("eth_getRawBlockByNumber", "[" + hex + "]", &resp.raw_block);
        if (!raw) return witness_fail(WitnessErrorKind::no_raw_block, "no raw block available: " + raw.error().message);
    }

    std::string wparams = "[\"" + hash + "\"";
    if (opts_.mode == WitnessMode::legacy) wparams += ",\"legacy\"";
    if (opts_.mode == WitnessMode::canonical) wparams += ",\"canonical\"";
    wparams += "]";
    auto wit = call_checked("debug_executionWitness", wparams, &resp.witness_raw);
    if (!wit) return std::unexpected(wit.error());

    auto bw = build_block_witness(resp);
    if (!bw) return std::unexpected(bw.error());
    if (bw->facts.number != number) return witness_fail(WitnessErrorKind::bad_json, "node returned block " + std::to_string(bw->facts.number) + " for request " + std::to_string(number));
    bw->fetch_seconds = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
    return bw;
}

}  // namespace zilk::rollup
