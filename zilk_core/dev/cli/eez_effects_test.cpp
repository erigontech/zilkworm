// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// EEZ live-profile effects against reference numbers and the Python oracle.
// testdata/reference/*.json are copied unchanged from eez-rollup0 (feead68b) crates/eez-protocol and
// crates/eez-payload-codec test fixtures; effects_synthetic.json is written by
// rollup/vectors/gen_eez_public_inputs_v1.py --synthetic.

#include <cstdint>
#include <cstring>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include <zilk_core/core/common/util.hpp>
#include <zilk_core/core/eez/hashes.hpp>
#include <zilk_core/core/eez/public_inputs.hpp>
#include <zilk_core/core/protocol/eez_param.hpp>
#include <zilk_core/core/rlp/decode.hpp>
#include <zilk_core/core/rlp/encode.hpp>
#include <zilk_core/core/types/block.hpp>
#include <zilk_core/dev/eez/eez_effects.hpp>
#include <zilk_core/dev/eez/eez_statement.hpp>

#ifndef Z6M_EEZ
int main() { return 77; }
#else

using namespace zilkworm::eez;
using nlohmann::json;

namespace {

int g_fail = 0;
int g_checks = 0;
const std::string kDir = std::string{EEZ_TESTDATA_DIR};

#define CHECK(cond)                                                  \
    do {                                                             \
        ++g_checks;                                                  \
        if (!(cond)) {                                               \
            std::cerr << "FAIL line " << __LINE__ << ": " #cond "\n"; \
            ++g_fail;                                                \
        }                                                            \
    } while (0)

std::string slurp(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    std::stringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

json load(const std::string& name) { return json::parse(slurp(kDir + "/" + name)); }

Buf hex(const std::string& s) {
    const auto b = silkworm::from_hex(s);
    return b ? Buf(b->begin(), b->end()) : Buf{};
}

Hash hash_hex(const std::string& s) {
    const Buf b = hex(s);
    Hash h{};
    if (b.size() == 32) std::memcpy(h.bytes, b.data(), 32);
    return h;
}

evmc::address addr_hex(const std::string& s) {
    const Buf b = hex(s);
    evmc::address a{};
    if (b.size() == 20) std::memcpy(a.bytes, b.data(), 20);
    return a;
}

Hash word(uint64_t v) {
    Hash h{};
    for (int i = 0; i < 8; ++i) h.bytes[31 - i] = static_cast<uint8_t>(v >> (8 * i));
    return h;
}

void reference_vectors() {
    // sourceHash oracle (eez-proof-signer native tests)
    Hash p99;
    std::memset(p99.bytes, 0x99, 32);
    CHECK(source_hash(1, p99, 7) == hash_hex("67fb5da1784078579c726c542563b4577c50fb90652c54566d49b9f170784d37"));

    const json rv = load("reference/rolling_hash_vectors.json");
    const RootUpdate ups[2]{{1, word(0x11)}, {UINT64_MAX, word(0x22)}};
    const Hash l1 = l1_seed(ups, word(0x33));
    CHECK(l1 == hash_hex(rv["l1Seed"]));
    CHECK(l2_seed(word(0x33)) == hash_hex(rv["l2Seed"]));
    const Hash b = call_begin(l1, word(0x44));
    CHECK(b == hash_hex(rv["afterCallBegin"]));
    const Buf ret = hex("aabbcc");
    CHECK(call_end(b, true, ret) == hash_hex(rv["afterCallEnd"]));

    const json pv = load("reference/public_inputs_hash_vectors.json");
    int n = 0;
    for (const json& v : pv["vectors"]) {
        const json& a = v["rollupAssignments"];
        if (a.size() != 1 || !v["staticEntryHashes"].empty() || v["proofSystemCount"] != 1) continue;
        std::vector<Hash> entries, blobs;
        for (const auto& e : v["entryHashes"]) entries.push_back(hash_hex(e));
        for (const auto& e : v["blobHashes"]) blobs.push_back(hash_hex(e));
        const Buf cd = hex(v["callData"]), custom = hex(a[0]["customData"]);
        const Hash p = public_inputs_batch(a[0]["rollupId"], hash_hex(a[0]["vkeys"][0]), entries, blobs, cd, custom);
        CHECK(p == hash_hex(v["expectedPublicInputsHashes"][0]));
        ++n;
    }
    CHECK(n == 2);

    const json am = load("reference/action_manifest_v1_conformance.json");
    int m = 0;
    for (const json& v : am["valid"]) {
        if (v["actions"].empty()) continue;
        std::vector<Action> acts;
        for (const json& x : v["actions"]) {
            Action a;
            a.source_rollup_id = x["sourceRollupId"];
            a.target_rollup_id = x["targetRollupId"];
            a.source = addr_hex(x["sourceAddress"]);
            a.target = addr_hex(x["targetAddress"]);
            a.value = intx::be::unsafe::load<intx::uint256>(hash_hex(x["value"]).bytes);
            a.gas = x["gas"];
            a.data = hex(x["data"]);
            a.success = x["success"];
            a.return_data = hex(x["returnData"]);
            acts.push_back(a);
        }
        Buf out;
        append_actions(out, acts);
        const Buf c = hex(v["container"]);
        CHECK(c.size() >= out.size() && std::equal(out.begin(), out.end(), c.end() - static_cast<long>(out.size())));
        ++m;
    }
    CHECK(m == 3);
    std::cout << "reference: sourceHash 1, rolling 4, public inputs " << n << ", action manifests " << m << "\n";
}

// The synthetic terminal [load, user, delivery] and everything the oracle derived for it.
struct Synthetic {
    json v;
    std::vector<Buf> raw;
    std::vector<Buf> wrapped;  // backing bytes of the decoded transactions
    silkworm::Block block;
    std::vector<silkworm::Receipt> receipts;
    std::vector<ProxyRecord> proxies;
    std::vector<Hash> candidates;
    LiveContext ctx;
};

// Typed transactions sit in a block as RLP strings; `wrapped` must outlive `t`.
bool decode_tx(const Buf& raw, Buf& wrapped, silkworm::Transaction& t) {
    silkworm::Bytes h;
    silkworm::rlp::encode_header(h, {false, raw.size()});
    wrapped.assign(h.begin(), h.end());
    wrapped.insert(wrapped.end(), raw.begin(), raw.end());
    silkworm::ByteView view{wrapped.data(), wrapped.size()};
    return silkworm::rlp::decode_transaction(view, t, silkworm::rlp::Eip2718Wrapping::kString,
                                             silkworm::rlp::Leftover::kProhibit) == silkworm::DecodingResult{};
}

// A signed user transaction from the outbound630 capture, its sender overridden.
Buf user_tx_bytes() {
    std::string t = slurp(kDir + "/outbound630/block-630.rlp.hex");
    while (!t.empty() && (t.back() == '\n' || t.back() == '\r')) t.pop_back();
    const Buf raw = hex(t);
    silkworm::Block b;
    silkworm::ByteView view{raw.data(), raw.size()};
    if (!silkworm::rlp::decode(view, b) || b.transactions.size() < 2) return {};
    const auto e = b.transactions[1].rlp_encoded();
    return Buf(e.begin(), e.end());
}

bool make(Synthetic& s, const std::vector<int>& order) {
    s.v = load("effects_synthetic.json");
    const json& v = s.v;
    const Buf user = user_tx_bytes();
    const std::vector<Buf> pool{hex(v["system_txs"][0]), user, hex(v["system_txs"][1])};
    s.raw.clear();
    for (int i : order) s.raw.push_back(pool[static_cast<size_t>(i)]);
    s.block = {};
    s.block.header.gas_limit = v["gas_limit"];
    s.block.header.timestamp = v["timestamp"];
    s.block.transactions.resize(s.raw.size());
    s.wrapped.assign(s.raw.size(), Buf{});
    for (size_t i = 0; i < s.raw.size(); ++i) {
        if (!decode_tx(s.raw[i], s.wrapped[i], s.block.transactions[i])) return false;
        if (order[i] == 1) s.block.transactions[i].set_sender(addr_hex("0x" + std::string(40, '1')));
    }
    const std::vector<uint64_t> cum = v["cumulative_gas"];
    s.receipts.assign(s.raw.size(), silkworm::Receipt{});
    for (size_t i = 0; i < s.raw.size(); ++i) {
        s.receipts[i].success = true;
        s.receipts[i].cumulative_gas_used = cum[i];
        if (order[i] == 1) {
            silkworm::Log log;
            log.address = silkworm::protocol::eez::kL2Address;
            evmc::bytes32 proxy{};
            std::memcpy(proxy.bytes + 12, addr_hex(v["event"]["proxy"]).bytes, 20);
            log.topics = {hash_hex(v["event"]["topic0"]), hash_hex(v["event"]["call_hash"]), proxy};
            const Buf d = hex(v["event"]["data"]);
            log.data.assign(d.begin(), d.end());
            s.receipts[i].logs.push_back(log);
        }
    }
    s.proxies = {ProxyRecord{addr_hex(v["event"]["proxy"]), hash_hex(v["proxy_word"])}};
    s.candidates.clear();
    for (const auto& c : v["candidates"]) s.candidates.push_back(hash_hex(c));
    s.ctx = LiveContext{v["rollup_id"], v["l2_chain_id"], true, hash_hex(v["l1_parent"])};
    return true;
}

const char* derive(const Synthetic& s, Effects& fx) {
    const auto groups = terminal_groups(s.block);
    if (!groups) return "groups";
    return derive_effects(s.block, s.receipts, *groups, s.candidates, hash_hex(s.v["anchor_parent"]), s.proxies, s.ctx,
                          fx);
}

std::string why(const char* r) { return r ? r : "accepted"; }

void synthetic_positive() {
    Synthetic s;
    CHECK(make(s, {0, 1, 2}));
    for (size_t k = 0; k < 2; ++k) {
        const auto& t = s.block.transactions[k == 0 ? 0 : 2];
        CHECK(t.source_hash == source_hash(s.ctx.l2_chain_id, s.ctx.l1_parent, k));
        CHECK(t.gas_limit == silkworm::protocol::eez::kSystemTxGasCap);
        CHECK(t.rlp_encoded().size() == s.raw[k == 0 ? 0 : 2].size());
    }
    Effects fx;
    const char* r = derive(s, fx);
    CHECK(r == nullptr);
    if (r) std::cerr << "  reason: " << r << "\n";
    const json& v = s.v;
    CHECK(fx.entries.size() == 3);
    std::vector<Hash> hashes;
    for (const auto& e : fx.entries) hashes.push_back(entry_hash(e));
    for (size_t i = 0; i < hashes.size() && i < v["entry_hashes"].size(); ++i) {
        CHECK(hashes[i] == hash_hex(v["entry_hashes"][i]));
    }
    Buf stream = hex(v["da_prefix"]);
    const size_t prefix = stream.size();
    append_actions(stream, fx.actions);
    CHECK(Buf(stream.begin() + static_cast<long>(prefix), stream.end()) == hex(v["actions"]));
    const Buf custom = live_custom_data(v["timestamp"], s.ctx.l1_parent);
    CHECK(custom == hex(v["custom_data"]));
    const Hash p = public_inputs_batch(s.ctx.rollup_id, hash_hex(v["vkey"]), hashes, {}, stream, custom);
    CHECK(p == hash_hex(v["p"]));
    CHECK(fx.retained.size() == 1 && Buf(fx.retained[0].begin(), fx.retained[0].end()) == s.raw[1]);
    std::cout << "synthetic: entries " << hashes.size() << ", P " << silkworm::to_hex(silkworm::ByteView{p.bytes, 32})
              << "\n";

    // A wrong L1 parent changes the custom data and so P.
    Hash other = s.ctx.l1_parent;
    other.bytes[0] ^= 1;
    CHECK(public_inputs_batch(s.ctx.rollup_id, hash_hex(v["vkey"]), hashes, {}, stream,
                              live_custom_data(v["timestamp"], other)) != p);
}

void expect_reject(const std::string& name, const char* r, const std::string& want) {
    const bool ok = r != nullptr && (want.empty() || std::string{r}.find(want) != std::string::npos);
    CHECK(ok);
    std::cout << (ok ? "PASS " : "FAIL ") << name << ": " << why(r) << "\n";
}

void negatives() {
    Effects fx;
    {
        Synthetic s;
        make(s, {0, 1, 2});
        s.ctx.live = false;
        expect_reject("group_without_live", derive(s, fx), "live profile");
    }
    {
        Synthetic s;
        make(s, {0});
        expect_reject("unpaired_load_alone", terminal_groups(s.block) ? nullptr : "no groups", "");
        make(s, {0, 2});
        expect_reject("unpaired_load_before_delivery", terminal_groups(s.block) ? nullptr : "no groups", "");
    }
    {
        Synthetic s;
        make(s, {2, 0, 1});
        const auto g = terminal_groups(s.block);
        CHECK(g.has_value());
        expect_reject("outbound_after_inbound", g ? check_framing(s.block, *g, true) : "groups", "outbound group after");
    }
    {
        Synthetic s;
        make(s, {0, 1, 2});
        s.ctx.l1_parent.bytes[31] ^= 1;
        expect_reject("tampered_source_hash", derive(s, fx), "rebuild");
    }
    {
        Synthetic s;
        make(s, {0, 1, 2});
        s.block.header.gas_limit = 10'000'000;  // under the cap, so the gas field moves
        expect_reject("tampered_gas", derive(s, fx), "rebuild");
    }
    {
        Synthetic s;
        make(s, {0, 1, 2});
        s.ctx.l2_chain_id += 1;
        expect_reject("wrong_chain_id", derive(s, fx), "rebuild");
    }
    {
        Synthetic s;
        make(s, {0, 1, 2});
        s.receipts[2].success = false;
        expect_reject("failed_delivery", derive(s, fx), "system transaction failed");
    }
    {
        Synthetic s;
        make(s, {0, 1, 2});
        s.proxies[0].word.bytes[31] = 0;
        expect_reject("unauthorized_proxy", derive(s, fx), "authorized proxy");
    }
    {
        Synthetic s;
        make(s, {0, 1, 2});
        s.receipts[1].logs[0].data[127] = 1;
        expect_reject("event_call_gas", derive(s, fx), "callGas");
    }
    {
        Synthetic s;
        make(s, {0, 1, 2});
        s.receipts[1].logs.clear();
        expect_reject("missing_event", derive(s, fx), "without its event");
    }
    {
        Synthetic s;
        make(s, {0, 1, 2});
        s.candidates.pop_back();
        expect_reject("checkpoint_count", derive(s, fx), "count");
    }
    {
        Synthetic s;
        make(s, {0, 1, 2});
        s.block.transactions[1].set_sender(silkworm::protocol::eez::kSystemAddress);
        expect_reject("system_sender_user", terminal_groups(s.block) ? nullptr : "no groups", "");
    }
    {
        // Intermediate blocks keep the ordinary-only rules.
        Synthetic s;
        make(s, {0, 1});
        Window w;
        expect_reject("system_tx_in_intermediate_block", w.add_block(s.block, s.receipts) ? nullptr : "refused", "");
    }
    {
        Synthetic s;
        make(s, {1});
        expect_reject("user_without_group", check_framing(s.block, {}, true), "outside an execution group");
    }
}

}  // namespace

int main() {
    reference_vectors();
    synthetic_positive();
    negatives();
    std::cout << (g_fail ? "FAIL" : "PASS") << " checks=" << g_checks << " failures=" << g_fail << "\n";
    return g_fail ? 1 : 0;
}

#endif
