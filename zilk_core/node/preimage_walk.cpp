// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// The preimage walk (preimage_walk.hpp): read_range's descent over the
// path-keyed trie, reduced to what a preimage page needs. Kept independent
// of checkpoint.cpp's walker on purpose: that one carries the rows on the
// path for the proof and rebuilds every stub into its leaf RLP; this one
// reads rows and nothing else, and the shared part is forty lines of node
// decoding that would not be worth a seam in checkpoint's public surface.

#include "preimage_walk.hpp"

#ifdef HOST_EXEC

#include <bit>
#include <cstring>
#include <span>

#include <zilk_core/core/common/util.hpp>
#include <zilk_core/core/rlp/decode.hpp>
#include <zilk_core/core/trie_zz/mpt.hpp>
#include <zilk_core/core/trie_zz/rlp_sw.hpp>
#include <zilk_core/node/leaf_stub.hpp>
#include <zilk_core/node/node_key.hpp>

namespace zilkworm::host {

using ::zilkworm::BranchNode;

namespace {

    evmc::bytes32 keccak_of(ByteView v) {
        return std::bit_cast<evmc::bytes32>(::silkworm::keccak256(v));
    }

    std::string nibbles_hex(std::span<const uint8_t> path) {
        static constexpr char kDigits[] = "0123456789abcdef";
        std::string s;
        s.reserve(path.size());
        for (const uint8_t n : path) s.push_back(kDigits[n & 0x0F]);
        return s;
    }

    uint8_t nibble_at(const evmc::bytes32& k, size_t i) noexcept {
        return static_cast<uint8_t>((i % 2 == 0 ? k.bytes[i / 2] >> 4 : k.bytes[i / 2]) & 0x0F);
    }

    evmc::bytes32 key_of_nibbles(const uint8_t* path) noexcept {
        evmc::bytes32 k{};
        for (size_t b = 0; b < 32; ++b) {
            k.bytes[b] = static_cast<uint8_t>((path[2 * b] << 4) | (path[2 * b + 1] & 0x0F));
        }
        return k;
    }

    //! key + 1 as a 256-bit integer; false when key is all 0xff (no successor).
    bool next_key(evmc::bytes32& k) noexcept {
        for (size_t i = 32; i-- > 0;) {
            if (++k.bytes[i] != 0) return true;
        }
        return false;
    }

    //! The smallest 64-nibble key above every key that starts with `prefix`:
    //! the prefix incremented in its last nibble and zero-padded. False when
    //! the prefix is all 0xf (nothing lies above it).
    bool key_after_prefix(std::span<const uint8_t> prefix, evmc::bytes32& out) noexcept {
        uint8_t nib[64] = {};
        std::memcpy(nib, prefix.data(), prefix.size());
        size_t i = prefix.size();
        bool carried = false;
        while (i-- > 0) {
            if (nib[i] < 0x0F) {
                ++nib[i];
                carried = true;
                break;
            }
            nib[i] = 0;
        }
        if (!carried) return false;
        out = key_of_nibbles(nib);
        return true;
    }

    //! One decoded trie node, as checkpoint.cpp and trie_reader.cpp read it.
    struct Node {
        enum Kind : uint8_t { kBranch, kExt, kLeaf } kind{kLeaf};
        BranchNode br{};
        std::array<uint8_t, 64> path{};
        uint8_t plen{0};
        ByteView second{};
    };

    //! False on anything that is not exactly one well-formed node.
    bool decode_node(ByteView rlp, Node& n) noexcept {
        ByteView v = rlp;
        auto outer = ::silkworm::rlp::decode_header(v);
        if (!outer || !outer->list || outer->payload_length != v.size()) return false;
        if (::zilkworm::decode_branch(v, n.br)) {
            n.kind = Node::kBranch;
            return true;
        }
        bool is_leaf = false;
        if (!::zilkworm::decode_ext_or_leaf(v, is_leaf, n.path, n.plen, n.second)) return false;
        n.kind = is_leaf ? Node::kLeaf : Node::kExt;
        return true;
    }

    //! The reference a branch holds for a child: the 32-byte hash, or the
    //! embedded node's whole RLP when it is under 32 bytes.
    ByteView branch_child(const BranchNode& br, unsigned nib) noexcept {
        const uint8_t len = br.child_len[nib];
        if (len == 32) {
            return ByteView{br.child_ptr[nib] != nullptr ? br.child_ptr[nib] : br.child[nib].bytes, 32};
        }
        return ByteView{br.child[nib].bytes, len};
    }

    enum class Step : uint8_t { kGo, kLimit, kStop };

    class Walker {
      public:
        Walker(const HostDb& db, const HostDb::Txn& txn, const evmc::bytes32& owner, const evmc::bytes32& from,
               size_t limit)
            : db_{db}, txn_{txn}, owner_{owner}, from_{from},
              from_nib_{::zilkworm::nibbles64::from_bytes32(from)}, limit_{limit} {}

        PreimagePage run() {
            uint8_t path[64];
            // The root is read unchecked: the walker has no expected root and
            // every row below is checked against the reference its parent
            // holds, which is where a flipped byte shows (impl/19 §19.6).
            // A missing root row is an empty trie, not a fault, as for
            // read_range with no expected root.
            if (!db_.get_node_row_raw(txn_, owner_, {})) {
                page_.complete = true;
                return std::move(page_);
            }
            finish(visit_row(path, 0, true, nullptr));
            return std::move(page_);
        }

      private:
        void finish(Step s) {
            switch (s) {
                case Step::kGo:
                    page_.complete = true;
                    break;
                case Step::kLimit:
                    // The successor of the last leaf visited, emitted or not:
                    // a page that skipped full leaves still moves forward.
                    page_.next = last_;
                    page_.complete = !next_key(page_.next);
                    break;
                case Step::kStop:
                    // Resume past the subtree the unresolvable row roots; a
                    // client paging by `next` terminates instead of re-reading
                    // the same damage. Nothing above an all-0xf prefix: the
                    // next request from 0xff..ff is an empty, complete page.
                    if (!key_after_prefix({stop_path_, stop_len_}, page_.next)) {
                        std::memset(page_.next.bytes, 0xff, 32);
                    }
                    page_.complete = false;
                    break;
            }
        }

        Step stop(const char* why, std::span<const uint8_t> at) {
            stop_len_ = at.size();
            if (!at.empty()) std::memcpy(stop_path_, at.data(), at.size());
            page_.stopped_at = std::string{why} + " at " +
                               (evmc::is_zero(owner_) ? "accounts" : ::silkworm::to_hex(ByteView{owner_.bytes, 32})) +
                               "/" + nibbles_hex(at);
            return Step::kStop;
        }

        //! A leaf was visited, with or without a preimage: it counts toward the page.
        Step visited(const evmc::bytes32& key) {
            last_ = key;
            return ++visited_ >= limit_ ? Step::kLimit : Step::kGo;
        }

        //! The row at `path`, checked against `ref` (the parent's 32-byte
        //! reference, or null for the root). A stub row is a leaf and the
        //! record; a node row is decoded and walked.
        Step visit_row(uint8_t* path, size_t depth, bool filter, const uint8_t* ref) {
            const auto raw = db_.get_node_row_raw(txn_, owner_, {path, depth});
            if (!raw || raw->size() <= kRowHash) return stop("row missing", {path, depth});
            if (ref != nullptr && std::memcmp(raw->data(), ref, kRowHash) != 0) {
                return stop("row hash contradicts its parent", {path, depth});
            }
            const ByteView payload = raw->substr(kRowHash);
            if (is_stub_payload(payload)) return stub_leaf(path, depth, filter, payload);
            return walk(payload, path, depth, filter);
        }

        Step stub_leaf(const uint8_t* path, size_t depth, bool filter, ByteView payload) {
            const ByteView pre = payload.substr(1);
            const evmc::bytes32 key = keccak_of(pre);
            // The stub's whole claim is that keccak(preimage) is the key at
            // this position; a row whose payload hashes elsewhere is not this
            // trie's leaf, and the walk says so rather than emit it.
            for (size_t i = 0; i < depth; ++i) {
                if (nibble_at(key, i) != path[i]) return stop("stub preimage does not hash to its position", {path, depth});
            }
            if (filter && std::memcmp(key.bytes, from_.bytes, 32) < 0) return Step::kGo;
            PreimageRecord r{};
            r.keccak = key;
            std::memcpy(r.preimage.data(), pre.data(), pre.size());
            r.preimage_len = static_cast<uint8_t>(pre.size());
            page_.records.push_back(r);
            return visited(key);
        }

        //! `filter` says the path so far equals `from`'s prefix, so keys
        //! below `from` may still lie in this subtree.
        Step walk(ByteView rlp, uint8_t* path, size_t depth, bool filter) {
            Node n{};
            if (!decode_node(rlp, n)) return stop("malformed node", {path, depth});
            switch (n.kind) {
                case Node::kBranch: {
                    if (depth >= 64) return stop("branch below the key length", {path, depth});
                    for (unsigned nib = 0; nib < 16; ++nib) {
                        if ((n.br.mask & (1u << nib)) == 0 || n.br.child_len[nib] == 0) continue;
                        const unsigned want = from_nib_.nib[depth];
                        if (filter && nib < want) continue;
                        path[depth] = static_cast<uint8_t>(nib);
                        const Step s = descend(branch_child(n.br, nib), path, depth + 1, filter && nib == want);
                        if (s != Step::kGo) return s;
                    }
                    return Step::kGo;
                }
                case Node::kExt: {
                    if (depth + n.plen > 64 || n.plen == 0) return stop("extension overruns the key length", {path, depth});
                    bool child_filter = false;
                    if (filter) {
                        const int c = std::memcmp(n.path.data(), from_nib_.nib.data() + depth, n.plen);
                        if (c < 0) return Step::kGo;  // the whole subtree is below `from`
                        child_filter = c == 0;
                    }
                    std::memcpy(path + depth, n.path.data(), n.plen);
                    return descend(n.second, path, depth + n.plen, child_filter);
                }
                case Node::kLeaf: {
                    // A leaf with RLP of its own: embedded in its parent, or a
                    // row written in full for want of a preimage. Either way
                    // the store holds no preimage for it; counted, not emitted.
                    if (depth + n.plen != 64) return stop("leaf does not complete a key", {path, depth});
                    std::memcpy(path + depth, n.path.data(), n.plen);
                    const evmc::bytes32 key = key_of_nibbles(path);
                    if (filter && std::memcmp(key.bytes, from_.bytes, 32) < 0) return Step::kGo;
                    ++page_.no_preimage;
                    page_.no_preimage_keys.push_back(key);
                    return visited(key);
                }
            }
            return stop("malformed node", {path, depth});
        }

        //! A child reference: a hash (a row to read and check) or an embedded node.
        Step descend(ByteView ref, uint8_t* path, size_t depth, bool filter) {
            if (ref.size() == 32) return visit_row(path, depth, filter, ref.data());
            return walk(ref, path, depth, filter);  // embedded: lives in its parent's row
        }

        const HostDb& db_;
        const HostDb::Txn& txn_;
        const evmc::bytes32 owner_;
        const evmc::bytes32 from_;
        const ::zilkworm::nibbles64 from_nib_;
        const size_t limit_;
        size_t visited_{0};
        evmc::bytes32 last_{};
        uint8_t stop_path_[64] = {};
        size_t stop_len_{0};
        PreimagePage page_;
    };

}  // namespace

Result<PreimagePage> walk_preimages(const HostDb& db, const HostDb::Txn& txn, const evmc::bytes32& owner,
                                    const evmc::bytes32& from, size_t limit) {
    if (!txn) return std::unexpected(Error::kDbIo);
    // A limit of zero would visit nothing and report a page that starts where
    // it started; the route refuses it, and a direct caller gets one leaf.
    Walker w{db, txn, owner, from, limit == 0 ? 1 : limit};
    return w.run();
}

}  // namespace zilkworm::host

#endif  // HOST_EXEC
