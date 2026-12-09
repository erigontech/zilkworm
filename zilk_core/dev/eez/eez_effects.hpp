// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// EEZ live batches: terminal execution groups, effect entries, 0x45 reconstruction, DA actions
// (eez-proof-signer SPEC sections 8 to 12).

#pragma once

#ifdef Z6M_EEZ

#include <cstdint>
#include <optional>
#include <span>
#include <vector>

#include <zilk_core/core/common/bytes.hpp>
#include <zilk_core/core/eez/types.hpp>
#include <zilk_core/core/types/block.hpp>
#include <zilk_core/core/types/receipt.hpp>

namespace zilkworm::eez {

inline constexpr uint8_t kLoadSelector[4]{0xbf, 0x2e, 0xeb, 0xd3};
inline constexpr uint8_t kIncomingSelector[4]{0xc3, 0xfb, 0x5f, 0x3d};

//! One DA action (eez-payload-codec container.rs Action)
struct Action {
    uint64_t source_rollup_id{0};
    uint64_t target_rollup_id{0};
    evmc::address source{};
    evmc::address target{};
    intx::uint256 value{};
    uint64_t gas{0};
    Buf data;
    bool success{true};
    Buf return_data;
};

//! Initiate, Call, Return, Finish per action, appended to a stream.
void append_actions(Buf& stream, std::span<const Action> actions);

//! An outbound `[load, user]` pair or an inbound delivery; `end` is the group's last transaction.
struct Group {
    bool outbound{false};
    uint32_t first{0};
    uint32_t end{0};
};

//! Groups from transaction envelopes and native selectors; nullopt for an unpaired load or another shape.
std::optional<std::vector<Group>> terminal_groups(const silkworm::Block& terminal);

//! EEZL2 `authorizedProxies[proxy]` storage word (slot 0) after the terminal block.
struct ProxyRecord {
    evmc::address proxy{};
    Hash word{};
};

Hash outbound_event_topic();

//! Proxies named by the terminal block's outbound events, for the caller to look up.
std::vector<evmc::address> outbound_event_proxies(std::span<const silkworm::Receipt> receipts);

//! Storage key of `authorizedProxies[proxy]`.
Hash proxy_slot(const evmc::address& proxy);

struct LiveContext {
    uint64_t rollup_id{0};
    uint64_t l2_chain_id{0};
    bool live{false};
    Hash l1_parent{};
};

//! Rules on the terminal's shape that need no execution evidence (SPEC 8.2, 10, 11).
const char* check_framing(const silkworm::Block& terminal, std::span<const Group> groups, bool live);

struct Effects {
    std::vector<ExecutionEntry> entries;
    std::vector<Action> actions;
    std::vector<silkworm::ByteView> retained;
};

//! Entries `[anchor, effects]` and the terminal DA projection, after every rule of SPEC 8 to 11 holds.
//! `candidates` holds the pre-execution candidate then one per group end. Returns the reason on reject.
const char* derive_effects(const silkworm::Block& terminal, std::span<const silkworm::Receipt> receipts,
                           std::span<const Group> groups, std::span<const Hash> candidates, const Hash& anchor_parent,
                           std::span<const ProxyRecord> proxies, const LiveContext& ctx, Effects& out);

//! abi.encode(uint256 timestamp, bytes32 l1Parent)
Buf live_custom_data(uint64_t timestamp, const Hash& l1_parent);

}  // namespace zilkworm::eez

#endif
