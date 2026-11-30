// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// Leaf stubs: a trie leaf row that holds the key's preimage instead of its RLP.
//
// Unit 17 stage 3b planned to make the trie leaf the only copy of an account
// and retire the flat row. This is that pointer reversed: the flat row stays
// authoritative and the leaf row shrinks to `hash(32) ‖ tag ‖ preimage`, from
// which the leaf's RLP is rebuilt on read -- the hp-encoded path suffix comes
// from keccak(preimage) past the row's depth, the value from the flat table.
//
// Measured on the 2026-10-19 mainnet checkpoint: an account leaf row carries
// ~107 B of RLP, of which ~29 B is the hp path suffix and ~70 B repeats the
// flat row; the stub is 21 B. A storage leaf carries ~49 B against a 33 B stub.
//
// The stored hash still rides along, so every read remains checkable: a reader
// that recomputes keccak over the synthesized RLP catches a flat row the trie
// disagrees with -- which is exactly what stage 3a's dual read was for.

#pragma once

#ifdef HOST_EXEC

#include <array>
#include <cstdint>
#include <span>
#include <string>
#include <unordered_map>

#include <evmc/evmc.hpp>
#include <cstring>

#include <zilk_core/core/common/bytes.hpp>
#include <zilk_core/node/host_types.hpp>

namespace zilkworm::host {

//! Row payload (the bytes after the 32-byte hash) discriminator. A node's RLP
//! is a list and so starts at 0xc0 or above; a stub is a tag below that with
//! exactly the preimage behind it. Anything else is handed back as it is, so a
//! row that is neither (a test fixture, say) is the caller's business.
inline constexpr uint8_t kStubAccount = 0x01;  //!< ‖ address(20)
inline constexpr uint8_t kStubStorage = 0x02;  //!< ‖ slot(32)

inline bool is_stub_payload(ByteView payload) noexcept {
    return (payload.size() == 21 && payload[0] == kStubAccount) ||
           (payload.size() == 33 && payload[0] == kStubStorage);
}

//! Longest leaf RLP a stub can expand to: list header, hp string of up to 33
//! bytes, value string of up to kAccRlpBufSize bytes with its header.
inline constexpr size_t kLeafRlpMax = 3 + (1 + 33) + (2 + 112);

//! A decoded leaf: the remaining path nibbles and the value payload.
struct LeafView {
    std::array<uint8_t, 64> path{};
    uint8_t plen{0};
    ByteView value{};
};

//! Decodes `rlp`; true iff it is a leaf node.
bool parse_leaf(ByteView rlp, LeafView& out) noexcept;

//! The 64-nibble key a leaf at `path` names, as 32 bytes. False if the row's
//! path and the leaf's own path do not add up to a whole key.
bool leaf_full_key(std::span<const uint8_t> path, const LeafView&, evmc::bytes32& out) noexcept;

//! Rebuild a leaf's RLP. `depth` is the row's path length, so the hp suffix is
//! nibbles [depth, 64) of `hashed_key`. Returns bytes written to `out`, which
//! must hold kLeafRlpMax.
size_t synth_account_leaf(const evmc::bytes32& hashed_key, size_t depth, const AccountRow&,
                          uint8_t* out) noexcept;
size_t synth_storage_leaf(const evmc::bytes32& hashed_slot, size_t depth,
                          const evmc::bytes32& value, uint8_t* out) noexcept;

//! Preimages a node write may draw on: the accounts and slots a block or diff
//! touched, plus whatever stub rows it is about to overwrite.
class PreimageMap {
  public:
    void add_account(const evmc::address&);
    void add_account_hashed(const evmc::bytes32& hashed, const evmc::address&);
    void add_slot(const evmc::bytes32& owner, const evmc::bytes32& slot);
    void add_slot_hashed(const evmc::bytes32& owner, const evmc::bytes32& hashed,
                         const evmc::bytes32& slot);

    const evmc::address* account(const evmc::bytes32& hashed) const noexcept;
    const evmc::bytes32* slot(const evmc::bytes32& owner, const evmc::bytes32& hashed) const noexcept;

    void erase_account(const evmc::bytes32& hashed);
    void erase_slot(const evmc::bytes32& owner, const evmc::bytes32& hashed);

    //! Learn from an existing row's payload: a stub leaf names its own preimage.
    void harvest(const evmc::bytes32& owner, ByteView payload);

    size_t size() const noexcept { return acct_.size() + slot_.size(); }
    //! A map one large trie grew keeps its bucket array through clear(), which
    //! zeroes every bucket (libstdc++: 2.6 ms per clear after 20 M entries).
    //! The importer clears once per owner, so after 0x06450dee… (172 M slots)
    //! each of the millions of small owners after it paid for wiping that
    //! array (measured on the bench host: 6 MB of STRR a minute, one core at 100%).
    //! Past kShrinkBuckets the map is replaced instead.
    void clear() {
        shrink_clear(acct_);
        shrink_clear(slot_);
    }

  private:
    struct Hash {
        size_t operator()(const std::string& s) const noexcept {
            // Keys are keccak outputs: the first 8 bytes are already uniform.
            uint64_t v = 0;
            std::memcpy(&v, s.data() + (s.size() - 8), 8);
            return static_cast<size_t>(v);
        }
    };
    std::unordered_map<std::string, evmc::address, Hash> acct_;  // keccak(addr) -> addr
    std::unordered_map<std::string, evmc::bytes32, Hash> slot_;  // owner ‖ keccak(slot) -> slot

    static constexpr size_t kShrinkBuckets = size_t{1} << 20;
    template <class M>
    static void shrink_clear(M& m) {
        if (m.bucket_count() > kShrinkBuckets) {
            M{}.swap(m);
        } else {
            m.clear();
        }
    }
};

enum class StubKind : uint8_t { kNone, kAccount, kStorage };

//! Builds the payload for a node write: the stub if `rlp` is a leaf whose key
//! has a known preimage (and storage stubs are allowed for storage tries), else
//! `rlp` itself. `out` receives the payload; the return says which.
StubKind stub_payload(const evmc::bytes32& owner, std::span<const uint8_t> path, ByteView rlp,
                      const PreimageMap&, bool allow_storage, Bytes& out);

}  // namespace zilkworm::host

#endif  // HOST_EXEC
