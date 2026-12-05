// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// The Airbender guest commits only the hash of the last block a run validates. A bundle is one
// chain: its first block is anchored at the parent header its parent hash names, and each later
// block runs on the state the one before it left, so StateTransition requires each block to
// extend the one validated before it in the bundle. Bundles are independent chains (the EEST
// conversions pack one test per bundle). These cases drive the public entry point over MFBD
// envelopes built from one honest two-block chain (genesis -> A -> B, a value transfer each,
// complete witnesses):
//
//   1. a single-block run returns A's hash, the genesis state root and A's state root;
//   2. A then B, in one bundle or in two, is accepted and returns B's hash;
//   3. in one bundle, B's execution re-parented onto genesis after A is rejected (it was accepted
//      before the check: its root still matches), while two independent bundles are accepted in
//      either order and return the hash of the last one's block.
//   4. a block rejected after it ran ends its bundle: A after it in a bundle of its own is accepted.

#include <array>
#include <cstdint>
#include <cstring>
#include <initializer_list>
#include <span>
#include <string>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include <zilk_core/core/state_zz/account_read_test_util.hpp>

using namespace zilkworm;
using namespace zilkworm::test_util;
using silkworm::ByteView;
using silkworm::Bytes;
using silkworm::cmd::state_transition::StateTransition;
#ifdef Z6M_ROLLUP
using silkworm::cmd::state_transition::rollup_chain_config;
#endif

namespace {

const evmc::address kRecipient = make_addr(0xee, 0x01);
constexpr uint64_t kBalance = 1'000'000;
constexpr uint64_t kTransferGas = 21'000;

/// The four header fields a producer learns only by executing the block.
silkworm::Block seal(silkworm::Block b, const ShadowRun& sr) {
    b.header.gas_used = sr.gas_used;
    b.header.receipts_root = sr.receipts_root;
    b.header.logs_bloom = sr.logs_bloom;
    b.header.state_root = sr.post.root;
    return b;
}

Bytes encode(const silkworm::Block& b) {
    Bytes out;
    silkworm::rlp::encode(out, b);
    return out;
}

struct Chain {
    Prestate pre_a;  // witness before A (the genesis state)
    Prestate pre_b;  // witness before B (the state after A)
    silkworm::Block genesis, a, b;
    silkworm::Block b_off;  // B's execution, re-parented onto genesis as block 1
    Bytes genesis_rlp, a_rlp, b_rlp, b_off_rlp;
};

Chain make_chain_ab() {
    const auto tx_a = make_legacy_txn(kRecipient, 50'000, /*value=*/1);
    const auto tx_b = make_legacy_txn(kRecipient, 50'000, /*value=*/2);
    const evmc::address s_a = recover_sender(tx_a);
    const evmc::address s_b = recover_sender(tx_b);
    REQUIRE(s_a != evmc::address{});
    REQUIRE(s_b != evmc::address{});
    REQUIRE(s_a != s_b);

    Chain c{};
    c.pre_a = build_prestate({{s_a, 0, kBalance}, {s_b, 0, kBalance}, {kRecipient, 0, 1}});
    const ChainSetup setup = make_chain(c.pre_a.prev_root, tx_a, /*beneficiary=*/s_a);
    c.genesis = setup.genesis;
    c.genesis_rlp = setup.genesis_rlp;
    const ShadowRun sr_a =
        shadow_execute(c.pre_a.blob, c.pre_a.nodestore, c.pre_a.prev_root, setup.base.header, tx_a);
    REQUIRE(sr_a.all_succeeded());
    c.a = seal(setup.base, sr_a);
    c.a_rlp = encode(c.a);

    // Zero gas price: the transfers move only their values.
    c.pre_b = build_prestate({{s_a, 1, kBalance - 1}, {s_b, 0, kBalance}, {kRecipient, 0, 2}});
    REQUIRE(c.pre_b.prev_root == c.a.header.state_root);

    silkworm::Block b{};
    b.header.parent_hash = c.a.header.hash();
    b.header.number = 2;
    b.header.beneficiary = s_b;
    b.header.gas_limit = c.a.header.gas_limit;
    b.header.timestamp = c.a.header.timestamp + 1;
    b.header.ommers_hash = silkworm::kEmptyListHash;
    b.header.difficulty = 0;
    b.header.base_fee_per_gas = silkworm::protocol::expected_base_fee_per_gas(c.a.header);
    b.transactions = {tx_b};
    b.withdrawals = std::vector<silkworm::Withdrawal>{};
    b.header.withdrawals_root = silkworm::protocol::compute_withdrawals_root(b);
    b.header.transactions_root = silkworm::protocol::compute_transaction_root(b);
    const ShadowRun sr_b =
        shadow_execute(c.pre_b.blob, c.pre_b.nodestore, c.pre_b.prev_root, b.header, tx_b);
    REQUIRE(sr_b.all_succeeded());
    c.b = seal(b, sr_b);
    c.b_rlp = encode(c.b);

    // Same transactions, receipts and post-state as B; only its place in the chain differs.
    c.b_off = c.b;
    c.b_off.header.parent_hash = c.genesis.header.hash();
    c.b_off.header.number = 1;
    c.b_off.header.timestamp = c.a.header.timestamp;
    c.b_off.header.base_fee_per_gas = silkworm::protocol::expected_base_fee_per_gas(c.genesis.header);
    REQUIRE(c.b_off.header.base_fee_per_gas == c.b.header.base_fee_per_gas);
    c.b_off_rlp = encode(c.b_off);
    return c;
}

/// One flat bundle: `parent_rlp` is its "genesis" block, whose header anchors the first block.
std::vector<uint8_t> bundle(const Bytes& parent_rlp, std::initializer_list<ByteView> blocks,
                            const Prestate& pre, std::span<const uint8_t> flags = {}) {
    std::vector<uint8_t> flat = build_flat_bundle(
        ByteView{parent_rlp}, std::span<const ByteView>{blocks.begin(), blocks.size()},
        /*ancestors_rlp=*/ByteView{}, pre.blob, pre.nodestore, bundle_network_label("Shanghai"), flags);
    REQUIRE_FALSE(flat.empty());
    return flat;
}

/// MFBD envelope over several bundles, each 8-aligned.
std::vector<uint8_t> envelope(std::initializer_list<std::vector<uint8_t>> bundles) {
    std::vector<uint8_t> env(kInputHeaderSizeMFBD, 0);
    const uint32_t magic = kInputMagicMFBD;
    const uint32_t version = kInputVersionMFBD;
    const uint64_t n = bundles.size();
    std::memcpy(env.data() + 0, &magic, 4);
    std::memcpy(env.data() + 4, &version, 4);
    std::memcpy(env.data() + 8, &n, 8);
    for (const std::vector<uint8_t>& b : bundles) {
        env.insert(env.end(), b.begin(), b.end());
        env.resize((env.size() + 7) & ~size_t{7}, 0);
    }
    return env;
}

struct Outcome {
    StateTransition::Result r;
    bool failed{true};
    std::string log;
};

Outcome run(std::vector<uint8_t> env) {
    StateTransition st{std::span<uint8_t>{env}};
    Outcome o{};
    {
        StdoutCapture cap;  // keep tight: Catch2 writes to std::cout too
        o.r = st.run();
        o.log = cap.str();
    }
    o.failed = st.failed();
    return o;
}

}  // namespace

#ifndef Z6M_ROLLUP
TEST_CASE("a single-block run returns its block hash and both state roots",
          "[state_transition][public_output]") {
    const Chain c = make_chain_ab();
    const Outcome o = run(envelope({bundle(c.genesis_rlp, {ByteView{c.a_rlp}}, c.pre_a)}));
    REQUIRE_FALSE(o.failed);
    CHECK(o.r.gas_used == kTransferGas);
    CHECK(o.r.block_hash == c.a.header.hash());
    CHECK(o.r.pre_state_root == c.pre_a.prev_root);
    CHECK(o.r.post_state_root == c.a.header.state_root);
}

TEST_CASE("the network named in a bundle chooses its rules only without Z6M_CHAIN",
          "[state_transition][public_output][soundness]") {
    const Chain c = make_chain_ab();
    const auto labelled = [&](std::string_view network) {
        const std::array<ByteView, 1> blocks{ByteView{c.a_rlp}};
        return run(envelope({build_flat_bundle(ByteView{c.genesis_rlp}, blocks, ByteView{}, c.pre_a.blob,
                                               c.pre_a.nodestore, network)}));
    };
    const Outcome shanghai = labelled("Shanghai");
    const Outcome unknown = labelled("NoSuchNetwork");
#ifdef Z6M_CHAIN
    const Outcome paris = labelled("Paris");
    CHECK(paris.failed == shanghai.failed);
    CHECK(paris.r.block_hash == shanghai.r.block_hash);
    CHECK(paris.r.chain_id == shanghai.r.chain_id);
    CHECK(unknown.failed == shanghai.failed);
    CHECK(unknown.r.block_hash == shanghai.r.block_hash);
    CHECK(unknown.log.find("unknown network") == std::string::npos);
#else
    REQUIRE_FALSE(shanghai.failed);
    CHECK(shanghai.r.block_hash == c.a.header.hash());
    CHECK(unknown.failed);
    CHECK(unknown.log.find("unknown network in flat bundle") != std::string::npos);
#endif
}

TEST_CASE("a run whose blocks extend each other returns the last block's hash",
          "[state_transition][public_output]") {
    const Chain c = make_chain_ab();
    std::vector<uint8_t> env;
    SECTION("one bundle") {
        env = envelope({bundle(c.genesis_rlp, {ByteView{c.a_rlp}, ByteView{c.b_rlp}}, c.pre_a)});
    }
#ifndef Z6M_SINGLE_BUNDLE
    SECTION("two bundles that do not link") {
        env = envelope({bundle(c.genesis_rlp, {ByteView{c.a_rlp}}, c.pre_a),
                        bundle(c.a_rlp, {ByteView{c.b_rlp}}, c.pre_b)});
    }
#endif
    const Outcome o = run(env);
    REQUIRE_FALSE(o.failed);
    CHECK(o.r.gas_used == 2 * kTransferGas);
    CHECK(o.r.block_hash == c.b.header.hash());
    CHECK(o.r.pre_state_root == c.pre_a.prev_root);
    CHECK(o.r.post_state_root == c.b.header.state_root);
}

TEST_CASE("a block that does not extend the previous one in its bundle is rejected",
          "[state_transition][public_output][soundness]") {
    const Chain c = make_chain_ab();
    // A alone is accepted: what the case below rejects is the broken link.
    REQUIRE_FALSE(run(envelope({bundle(c.genesis_rlp, {ByteView{c.a_rlp}}, c.pre_a)})).failed);

    // B_off's header names genesis as parent, so its hash would bind the genesis state root as
    // its pre-state, yet it runs on the state A left; its root still matches.
    const Outcome o = run(
        envelope({bundle(c.genesis_rlp, {ByteView{c.a_rlp}, ByteView{c.b_off_rlp}}, c.pre_a)}));
    CHECK(o.failed);
    CHECK(o.r.gas_used == StateTransition::kRunFailure);
    CHECK(o.log.find("does not extend the previous block") != std::string::npos);
}

TEST_CASE("an input with more than one bundle is rejected before any bundle runs only with Z6M_SINGLE_BUNDLE",
          "[state_transition][public_output][soundness]") {
    const Chain c = make_chain_ab();
    const Outcome two = run(envelope({bundle(c.genesis_rlp, {ByteView{c.a_rlp}}, c.pre_a),
                                      bundle(c.a_rlp, {ByteView{c.b_rlp}}, c.pre_b)}));
#ifdef Z6M_SINGLE_BUNDLE
    CHECK(two.failed);
    CHECK(two.r.gas_used == StateTransition::kRunFailure);
    CHECK(two.r.pre_state_root == evmc::bytes32{});
    CHECK(two.r.block_hash == evmc::bytes32{});
    CHECK(two.log.find("more than one bundle") != std::string::npos);
#else
    REQUIRE_FALSE(two.failed);
    CHECK(two.r.gas_used == 2 * kTransferGas);
    CHECK(two.r.block_hash == c.b.header.hash());
#endif
    const Outcome none = run(envelope({}));
    CHECK_FALSE(none.failed);
    CHECK(none.r.gas_used == StateTransition::kRunSkipped);
}

#ifndef Z6M_SINGLE_BUNDLE
TEST_CASE("independent bundles return the last bundle's block hash",
          "[state_transition][public_output]") {
    const Chain c = make_chain_ab();
    const auto bundle_a = bundle(c.genesis_rlp, {ByteView{c.a_rlp}}, c.pre_a);
    const auto bundle_b = bundle(c.a_rlp, {ByteView{c.b_rlp}}, c.pre_b);
    // Each bundle is anchored at its own parent header; the output covers the last one's chain.
    const Outcome ba = run(envelope({bundle_b, bundle_a}));
    REQUIRE_FALSE(ba.failed);
    CHECK(ba.r.block_hash == c.a.header.hash());
    CHECK(ba.r.post_state_root == c.a.header.state_root);
    const Outcome aa = run(envelope({bundle_a, bundle_a}));
    REQUIRE_FALSE(aa.failed);
    CHECK(aa.r.block_hash == c.a.header.hash());
}
#endif

TEST_CASE("a rejected block ends its bundle", "[state_transition][public_output][soundness]") {
    const Chain c = make_chain_ab();
    // A with a wrong gas used: rejected only once its transfer has run.
    silkworm::Block r = c.a;
    r.header.gas_used += 1;
    const Bytes r_rlp = encode(r);
#ifndef Z6M_SINGLE_BUNDLE
    const std::array<uint8_t, 1> rejected{kBlockFlagExpectInvalid};
    const Outcome split = run(envelope({bundle(c.genesis_rlp, {ByteView{r_rlp}}, c.pre_a, rejected),
                                        bundle(c.genesis_rlp, {ByteView{c.a_rlp}}, c.pre_a)}));
    REQUIRE_FALSE(split.failed);
    CHECK(split.log.find("block 0 rejected as expected: kWrongBlockGas") != std::string::npos);
    CHECK(split.r.gas_used == kTransferGas);
    CHECK(split.r.block_hash == c.a.header.hash());
    CHECK(split.r.post_state_root == c.a.header.state_root);
#endif

    // In one bundle, A would run on the state the rejected transfer left.
    const std::array<uint8_t, 2> first_rejected{kBlockFlagExpectInvalid, 0};
    const Outcome o = run(envelope(
        {bundle(c.genesis_rlp, {ByteView{r_rlp}, ByteView{c.a_rlp}}, c.pre_a, first_rejected)}));
    CHECK(o.failed);
    CHECK(o.r.gas_used == StateTransition::kRunFailure);
    CHECK(o.log.find("not the last of its bundle") != std::string::npos);
}
#endif  // !Z6M_ROLLUP

namespace {

// Rollup zeroes the result; others keep it.
bool failure_output(const StateTransition::Result& r) {
#ifdef Z6M_ROLLUP
    return !r.success && r.pre_state_root == evmc::bytes32{} && r.post_state_root == evmc::bytes32{} &&
           r.block_hash == evmc::bytes32{} && r.parent_hash == evmc::bytes32{} && r.chain_id == 0 &&
           r.parent_number == 0 && r.block_number == 0;
#else
    return !r.success;
#endif
}

}  // namespace

#ifndef Z6M_ROLLUP
TEST_CASE("a successful run fills the parent and block fields of the result",
          "[state_transition][public_output][result_fields]") {
    const Chain c = make_chain_ab();
    const Outcome one = run(envelope({bundle(c.genesis_rlp, {ByteView{c.a_rlp}}, c.pre_a)}));
    REQUIRE_FALSE(one.failed);
    CHECK(one.r.success);
    CHECK(one.r.parent_hash == c.genesis.header.hash());
    CHECK(one.r.parent_number == c.genesis.header.number);
    CHECK(one.r.pre_state_root == c.genesis.header.state_root);
    CHECK(one.r.block_number == c.a.header.number);
    CHECK(one.r.block_hash == c.a.header.hash());
    CHECK(one.r.post_state_root == c.a.header.state_root);
    CHECK(one.r.chain_id == 1);

    // A longer bundle anchors at its first block's parent and ends at its last block.
    const Outcome two = run(envelope({bundle(c.genesis_rlp, {ByteView{c.a_rlp}, ByteView{c.b_rlp}}, c.pre_a)}));
    REQUIRE_FALSE(two.failed);
    CHECK(two.r.success);
    CHECK(two.r.parent_hash == c.genesis.header.hash());
    CHECK(two.r.parent_number == c.genesis.header.number);
    CHECK(two.r.block_number == c.b.header.number);
    CHECK(two.r.block_hash == c.b.header.hash());
}
#endif

TEST_CASE("a failed run reports no success, and all zero in rollup",
          "[state_transition][public_output][result_fields][soundness]") {
    const Chain c = make_chain_ab();
    SECTION("block number two above its parent") {
        silkworm::Block gap = c.a;
        gap.header.number = c.genesis.header.number + 2;
        const Bytes gap_rlp = encode(gap);
        const Outcome o = run(envelope({bundle(c.genesis_rlp, {ByteView{gap_rlp}}, c.pre_a)}));
        CHECK(o.failed);
        CHECK(failure_output(o.r));
        CHECK(o.r.gas_used == StateTransition::kRunFailure);
    }
    SECTION("corrupted state root") {
        silkworm::Block bad = c.a;
        bad.header.state_root.bytes[0] ^= 1;
        const Bytes bad_rlp = encode(bad);
        const Outcome o = run(envelope({bundle(c.genesis_rlp, {ByteView{bad_rlp}}, c.pre_a)}));
        CHECK(o.failed);
        CHECK(failure_output(o.r));
#ifdef Z6M_ROLLUP
        CHECK(o.log.find("validation error at block 0") != std::string::npos);  // chain lacks chiado fork fields
#else
        CHECK(o.log.find("State Root Mismatch") != std::string::npos);
        CHECK(o.r.chain_id == 1);
#endif
    }
#ifndef Z6M_ROLLUP
    SECTION("a block after a good one is corrupted") {
        silkworm::Block bad = c.b;
        bad.header.state_root.bytes[0] ^= 1;
        const Bytes bad_rlp = encode(bad);
        const Outcome o = run(envelope({bundle(c.genesis_rlp, {ByteView{c.a_rlp}, ByteView{bad_rlp}}, c.pre_a)}));
        CHECK(o.failed);
        CHECK(o.r.block_hash == c.a.header.hash());
        CHECK(o.r.post_state_root == c.a.header.state_root);
        CHECK(o.r.chain_id == 1);
    }
#endif
    SECTION("bundle genesis is not the block's parent") {
        silkworm::Block other = c.genesis;
        other.header.extra_data = Bytes{0x01};
        const Outcome o = run(envelope({bundle(encode(other), {ByteView{c.a_rlp}}, c.pre_a)}));
        CHECK(o.failed);
        CHECK(failure_output(o.r));
#ifdef Z6M_ROLLUP
        CHECK(o.log.find("parent header does not match") != std::string::npos);
#endif
    }
    SECTION("expect-invalid flag on a valid block") {
        const std::array<uint8_t, 1> flags{kBlockFlagExpectInvalid};
        const Outcome o = run(envelope({bundle(c.genesis_rlp, {ByteView{c.a_rlp}}, c.pre_a, flags)}));
        CHECK(o.failed);
        CHECK(failure_output(o.r));
#ifdef Z6M_ROLLUP
        CHECK(o.log.find("flags must be zero") != std::string::npos);
#endif
    }
    SECTION("two blocks in one bundle") {
        const Outcome o = run(envelope({bundle(c.genesis_rlp, {ByteView{c.a_rlp}, ByteView{c.b_rlp}}, c.pre_a)}));
#ifdef Z6M_ROLLUP
        CHECK(o.failed);
        CHECK(failure_output(o.r));
        CHECK(o.log.find("exactly one block") != std::string::npos);
#else
        CHECK(o.r.success);
#endif
    }
}

TEST_CASE("a Gnosis bundle crossing the Balancer time fails with all zero in rollup",
          "[state_transition][public_output][gnosis][soundness]") {
    const silkworm::ChainConfig& cfg = silkworm::kGnosisConfig;
    REQUIRE(cfg.gnosis.has_value());
    REQUIRE(cfg.gnosis->balancer_time.has_value());
    const uint64_t balancer = *cfg.gnosis->balancer_time;
    const Chain c = make_chain_ab();
    const auto run_at = [&](uint64_t parent_time, uint64_t time) {
        silkworm::Block parent = c.genesis;
        parent.header.timestamp = parent_time;
        parent.header.blob_gas_used = 0;
        parent.header.excess_blob_gas = 0;
        parent.header.parent_beacon_block_root = evmc::bytes32{};
        parent.header.requests_hash = evmc::bytes32{};
        silkworm::Block blk = c.a;
        blk.header.parent_hash = parent.header.hash();
        blk.header.timestamp = time;
        blk.header.base_fee_per_gas = silkworm::protocol::expected_base_fee_per_gas(parent.header);
        blk.header.blob_gas_used = 0;
        blk.header.excess_blob_gas = silkworm::protocol::calc_excess_blob_gas(blk.header, parent.header, cfg);
        blk.header.parent_beacon_block_root = evmc::bytes32{};
        blk.header.requests_hash = evmc::bytes32{};
        const Bytes parent_rlp = encode(parent);
        const Bytes blk_rlp = encode(blk);
        const std::array<ByteView, 1> blocks{ByteView{blk_rlp}};
        return run(envelope({build_flat_bundle(ByteView{parent_rlp}, blocks, ByteView{}, c.pre_a.blob,
                                               c.pre_a.nodestore, "gnosis")}));
    };
    const Outcome crossing = run_at(balancer - 5, balancer);
    CHECK(crossing.failed);
    CHECK(failure_output(crossing.r));
    CHECK(crossing.log.find("kGnosisBalancerRewrite") != std::string::npos);
    // Control: same headers after the boundary.
    const Outcome after = run_at(balancer, balancer + 5);
    CHECK(after.log.find("kGnosisBalancerRewrite") == std::string::npos);
}

#ifdef Z6M_ROLLUP
namespace {

std::vector<uint8_t> raw_envelope(uint32_t magic, std::string_view body) {
    std::vector<uint8_t> env(8 + body.size(), 0);
    std::memcpy(env.data(), &magic, 4);
    std::memcpy(env.data() + 8, body.data(), body.size());
    return env;
}

}  // namespace

TEST_CASE("the rollup build rejects what it does not prove",
          "[state_transition][public_output][result_fields][soundness]") {
    const Chain c = make_chain_ab();
    const auto a_only = [&] { return bundle(c.genesis_rlp, {ByteView{c.a_rlp}}, c.pre_a); };

    SECTION("zero bundles fail instead of skipping") {
        const Outcome o = run(envelope({}));
        CHECK(o.failed);
        CHECK(failure_output(o.r));
        CHECK(o.r.gas_used == StateTransition::kRunFailure);
        CHECK(o.log.find("1 to kRollupMaxBlocks bundles") != std::string::npos);
    }
    SECTION("two bundles") {
        const Outcome o = run(envelope({a_only(), a_only()}));
        CHECK(o.failed);
        CHECK(failure_output(o.r));
        CHECK(o.log.find("validation error") != std::string::npos);
    }
    SECTION("an EJSN input") {
        const Outcome o = run(raw_envelope(kInputMagicEJSN, "{}"));
        CHECK(o.failed);
        CHECK(failure_output(o.r));
        CHECK(o.r.gas_used == StateTransition::kRunFailure);
        CHECK(o.log.find("unsupported input magic") != std::string::npos);
    }
    SECTION("a SIB input") {
        std::vector<uint8_t> env(64, 0xab);
        env[0] = kInputMagicSIB >> 8;
        env[1] = kInputMagicSIB & 0xff;
        const Outcome o = run(env);
        CHECK(o.failed);
        CHECK(failure_output(o.r));
        CHECK(o.r.sib == false);
        CHECK(o.log.find("unsupported input magic") != std::string::npos);
    }
    SECTION("a random input") {
        std::vector<uint8_t> env(256);
        uint32_t x = 12345;
        for (auto& b : env) {
            x = x * 1664525u + 1013904223u;
            b = static_cast<uint8_t>(x >> 24);
        }
        const Outcome o = run(env);
        CHECK(o.failed);
        CHECK(failure_output(o.r));
    }
    SECTION("an empty input") {
        const Outcome o = run(std::vector<uint8_t>{});
        CHECK(o.failed);
        CHECK(failure_output(o.r));
    }
    SECTION("a block whose number is not its parent's plus one") {
        silkworm::Block gap = c.a;
        gap.header.number = c.genesis.header.number + 2;
        const Bytes gap_rlp = encode(gap);
        const Outcome o = run(envelope({bundle(c.genesis_rlp, {ByteView{gap_rlp}}, c.pre_a)}));
        CHECK(o.failed);
        CHECK(failure_output(o.r));
        CHECK(o.log.find("parent header does not match") != std::string::npos);
    }
}
#endif

#ifdef Z6M_ROLLUP
namespace {

Outcome run_labelled(const Chain& c, std::string_view network) {
    const std::array<ByteView, 1> blocks{ByteView{c.a_rlp}};
    return run(envelope({build_flat_bundle(ByteView{c.genesis_rlp}, blocks, ByteView{}, c.pre_a.blob,
                                           c.pre_a.nodestore, network)}));
}

}  // namespace

TEST_CASE("the rollup build takes the chain from the input and allows only Chiado and Gnosis",
          "[state_transition][public_output][soundness]") {
    const auto* chiado = rollup_chain_config("chiado");
    REQUIRE(chiado != nullptr);
    CHECK(chiado->chain_id == 10200);
    const auto* gnosis = rollup_chain_config("gnosis");
    REQUIRE(gnosis != nullptr);
    CHECK(gnosis->chain_id == 100);
    for (const char* name : {"Mainnet", "mainnet", "Sepolia", "sepolia", "Chiado", "Gnosis", "Shanghai",
                             "Cancun", "NoSuchNetwork", "chiado ", "gnosis\n", ""}) {
        CHECK(rollup_chain_config(name) == nullptr);
    }

    const Chain c = make_chain_ab();
    for (const char* name : {"Mainnet", "Hoodi", "NoSuchNetwork", "Chiado"}) {
        DYNAMIC_SECTION("rejected: " << name) {
            const Outcome o = run_labelled(c, name);
            CHECK(o.failed);
            CHECK(failure_output(o.r));
            CHECK(o.r.gas_used == StateTransition::kRunFailure);
            CHECK(o.log.find("unknown network in flat bundle") != std::string::npos);
        }
    }
    // Fake chain: past the gate, fails validation.
    for (const char* name : {"chiado", "gnosis"}) {
        DYNAMIC_SECTION("past the network gate: " << name) {
            const Outcome o = run_labelled(c, name);
            CHECK(o.failed);
            CHECK(failure_output(o.r));
            CHECK(o.log.find("unknown network in flat bundle") == std::string::npos);
        }
    }
}
#endif
