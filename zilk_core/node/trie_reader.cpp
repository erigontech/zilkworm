// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#include "trie_reader.hpp"

#ifdef HOST_EXEC

#include <array>
#include <cstring>

#include <zilk_core/core/rlp/decode.hpp>
#include <zilk_core/core/trie_zz/mpt.hpp>
#include <zilk_core/core/trie_zz/rlp_sw.hpp>

namespace zilkworm::host {

using ::zilkworm::BranchNode;

namespace {
    using Status = TrieLookup::Status;
}

TrieLookup lookup_trie(const HostDb& db, const HostDb::Txn& txn, const evmc::bytes32& owner,
                       const evmc::bytes32& expected_root, const evmc::bytes32& key) {
    TrieLookup out{};
    const auto nibs = ::zilkworm::nibbles64::from_bytes32(key);

    auto root = db.get_node_at(txn, owner, {});
    if (!root) {
        out.status = Status::kMissingNode;
        return out;
    }
    ++out.reads;
    if (!evmc::is_zero(expected_root) && !node_hash_matches(root->first, expected_root)) {
        out.status = Status::kMalformed;
        return out;
    }

    ByteView rlp = root->second;
    unsigned consumed = 0;

    // Bounded by the trie's own depth; a cycle would need a row to reference an
    // ancestor, which the hash checks below make impossible, so this is a
    // backstop rather than a real limit.
    for (unsigned guard = 0; guard <= 66; ++guard) {
        auto outer = silkworm::rlp::decode_header(rlp);
        if (!outer || !outer->list) {
            out.status = Status::kMalformed;
            return out;
        }
        const ByteView body = rlp.substr(0, outer->payload_length);

        BranchNode br{};
        if (decode_branch(body, br)) {
            if (consumed >= 64) {
                out.status = Status::kMalformed;
                return out;
            }
            const unsigned nib = nibs.nib[consumed];
            if ((br.mask & (1u << nib)) == 0) {
                out.status = Status::kAbsent;
                return out;
            }
            const uint8_t clen = br.child_len[nib];
            if (clen == 0 || (clen == 1 && br.child[nib].bytes[0] == 0x80)) {
                out.status = Status::kAbsent;
                return out;
            }
            ++consumed;
            if (clen == 32) {
                const uint8_t* ref =
                    br.child_ptr[nib] ? br.child_ptr[nib] : br.child[nib].bytes;
                auto row = db.get_node_at(txn, owner, {nibs.nib.data(), consumed});
                if (!row) {
                    out.status = Status::kMissingNode;
                    std::memcpy(out.missing_ref.bytes, ref, 32);
                    return out;
                }
                ++out.reads;
                // The row must be the node the parent referenced. Without this
                // the walk would happily read whatever happens to sit at the
                // position, which is how a path bug becomes silent corruption.
                if (std::memcmp(row->first.bytes, ref, kRowHash) != 0) {
                    out.status = Status::kMalformed;
                    return out;
                }
                rlp = row->second;
                out.row_depth = static_cast<uint8_t>(consumed);
            } else {
                rlp = ByteView{br.child[nib].bytes, clen};  // embedded: no row
            }
            continue;
        }

        bool is_leaf = false;
        std::array<uint8_t, 64> npath{};
        uint8_t plen = 0;
        ByteView second{};
        if (!decode_ext_or_leaf(body, is_leaf, npath, plen, second)) {
            out.status = Status::kMalformed;
            return out;
        }

        if (is_leaf) {
            // A leaf answers only if its remaining path completes the key exactly.
            if (consumed + plen != 64 ||
                std::memcmp(npath.data(), nibs.nib.data() + consumed, plen) != 0) {
                out.status = Status::kAbsent;
                return out;
            }
            out.status = Status::kFound;
            out.value = second;
            return out;
        }

        if (consumed + plen > 64 ||
            std::memcmp(npath.data(), nibs.nib.data() + consumed, plen) != 0) {
            out.status = Status::kAbsent;  // diverges from the key
            return out;
        }
        consumed += plen;
        if (second.size() == 32) {
            auto row = db.get_node_at(txn, owner, {nibs.nib.data(), consumed});
            if (!row) {
                out.status = Status::kMissingNode;
                std::memcpy(out.missing_ref.bytes, second.data(), 32);
                return out;
            }
            ++out.reads;
            if (std::memcmp(row->first.bytes, second.data(), kRowHash) != 0) {
                out.status = Status::kMalformed;
                return out;
            }
            rlp = row->second;
            out.row_depth = static_cast<uint8_t>(consumed);
        } else {
            rlp = second;  // embedded
        }
    }

    out.status = Status::kMalformed;
    return out;
}

}  // namespace zilkworm::host

#endif  // HOST_EXEC
