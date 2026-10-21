// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// The state checkpoint (checkpoint.hpp): ranges walked out of the path-keyed
// trie with their boundary proofs, and the import that rebuilds a store from
// them. See docs/host-exec/design-state-checkpoint-format.md §2.

#include "checkpoint.hpp"

#ifdef HOST_EXEC

#include <algorithm>
#include <array>
#include <bit>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <functional>
#include <unordered_map>

#include <nlohmann/json.hpp>

#include <zilk_core/core/chain/config.hpp>
#include <zilk_core/core/common/util.hpp>
#include <zilk_core/core/rlp/decode.hpp>
#include <zilk_core/core/rlp/encode.hpp>
#include <zilk_core/core/trie_zz/mpt.hpp>
#include <zilk_core/core/trie_zz/rlp_sw.hpp>
#include <zilk_core/core/types/block.hpp>
#include <zilk_core/core/types_zz/account.hpp>
#include <zilk_core/node/external_sort.hpp>
#include <zilk_core/node/leaf_stub.hpp>
#include <zilk_core/node/node_key.hpp>
#include <zilk_core/node/trie_builder.hpp>
#include <zilk_core/node/z6s.hpp>
#include <zilk_core/print.hpp>

namespace zilkworm::host::checkpoint {

using ::zilkworm::BranchNode;

namespace {

    // ---------------------------------------------------------------- small helpers

    evmc::bytes32 keccak_of(ByteView v) {
        return std::bit_cast<evmc::bytes32>(::silkworm::keccak256(v));
    }

    int cmp32(const evmc::bytes32& a, const evmc::bytes32& b) noexcept {
        return std::memcmp(a.bytes, b.bytes, 32);
    }

    std::string hex32(const evmc::bytes32& h) { return ::silkworm::to_hex(ByteView{h.bytes, 32}); }

    std::string nibbles_hex(std::span<const uint8_t> path) {
        static constexpr char kDigits[] = "0123456789abcdef";
        std::string s;
        s.reserve(path.size());
        for (const uint8_t n : path) s.push_back(kDigits[n & 0x0F]);
        return s;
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
        std::array<uint8_t, 64> nib{};
        std::memcpy(nib.data(), prefix.data(), prefix.size());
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
        for (size_t b = 0; b < 32; ++b) {
            out.bytes[b] = static_cast<uint8_t>((nib[2 * b] << 4) | (nib[2 * b + 1] & 0x0F));
        }
        return true;
    }

    std::string iso_now() {
        const std::time_t t = std::time(nullptr);
        std::tm tm{};
        gmtime_r(&t, &tm);
        char buf[32];
        std::strftime(buf, sizeof buf, "%Y-%m-%dT%H:%M:%SZ", &tm);
        return buf;
    }

    // ---------------------------------------------------------------- node decoding

    //! One decoded trie node, as trie_reader.cpp reads it: a branch, or an
    //! extension/leaf with its hp path and second item (a 32-byte hash, an
    //! embedded node's RLP, or a leaf's value payload).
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

    // ---------------------------------------------------------------- the walk

    //! What the walker learnt about a leaf beyond its key and value: the stub
    //! payload of its row, when it had one, which names the key's preimage.
    using LeafSink = std::function<void(const Leaf&, ByteView stub_payload)>;

    struct WalkResult {
        Range range;
        //! When the walk stopped on a row it could not resolve: the position
        //! of that row, so a producer can resume past the subtree it roots.
        bool stopped{false};
        std::array<uint8_t, 64> stop_path{};
        uint8_t stop_len{0};
    };

    enum class Step : uint8_t { kGo, kBudget, kStop };

    //! In-order walk of one trie from the first leaf with key >= `from`.
    //!
    //! Cost: one row read (get_node_at: a B-tree point read, plus for a stub
    //! leaf the flat row behind it) per row on the path to the first leaf,
    //! then one per row in the subtrees visited, in key order -- nodes_p is
    //! path-major, so those reads walk forward through adjacent pages. A leaf
    //! whose RLP is embedded in its parent costs no read of its own.
    class Walker {
      public:
        Walker(const HostDb& db, const HostDb::Txn& txn, const evmc::bytes32& owner,
               const evmc::bytes32& from, size_t max_bytes, const LeafSink* sink)
            : db_{db}, txn_{txn}, owner_{owner}, from_{::zilkworm::nibbles64::from_bytes32(from)},
              max_bytes_{max_bytes}, sink_{sink} {}

        WalkResult run(const evmc::bytes32& expected_root) {
            res_.range.owner = owner_;
            if (!db_.get_node_row_raw(txn_, owner_, {})) {
                // No root row: an empty trie (the storage of a contract that
                // has none, or a store with nothing in it), or a trie whose
                // root is gone. Only the second is a fault, and only a caller
                // who expected a root can tell them apart.
                if (evmc::is_zero(expected_root) || expected_root == ::silkworm::kEmptyRoot) {
                    res_.range.complete = true;
                } else {
                    stop("root row missing", {});
                }
                return std::move(res_);
            }
            // The root is checked against the caller's expectation; every row
            // below it against the reference its parent holds.
            const auto root = read_row({}, evmc::is_zero(expected_root) ? nullptr : expected_root.bytes);
            if (!root) return std::move(res_);
            rows_.push_back(root->first);
            uint8_t path[64];
            const Step s = walk(root->first, path, 0, true, root->second);
            res_.range.complete = s == Step::kGo;
            // The proof: the rows to the first leaf, then those to the last
            // leaf that the first path did not already hold. Root first. A
            // range with no leaves proves only which root it was read from.
            std::vector<ByteView> proof = first_seen_ ? first_rows_ : rows_;
            if (first_seen_) {
                for (const auto& v : last_rows_) {
                    const bool dup = std::any_of(proof.begin(), proof.end(), [&](const ByteView& p) {
                        return p.size() == v.size() && std::memcmp(p.data(), v.data(), v.size()) == 0;
                    });
                    if (!dup) proof.push_back(v);
                }
            }
            res_.range.proof.reserve(proof.size());
            for (const auto& v : proof) res_.range.proof.emplace_back(v.begin(), v.end());
            return std::move(res_);
        }

      private:
        void stop(const char* why, std::span<const uint8_t> at) {
            res_.stopped = true;
            res_.stop_len = static_cast<uint8_t>(at.size());
            if (!at.empty()) std::memcpy(res_.stop_path.data(), at.data(), at.size());
            res_.range.stopped_at = std::string{why} + " at " + (evmc::is_zero(owner_) ? "accounts" : hex32(owner_)) +
                                    "/" + nibbles_hex(at);
        }

        //! Read the row at `path`, checking its hash against `ref` (a 32-byte
        //! reference, or null for an unchecked root). nullopt (after stop())
        //! when the row is missing, unresolvable or not the node `ref` names.
        //! Returns the node's RLP and, for a stub row, the stub payload.
        std::optional<std::pair<ByteView, ByteView>> read_row(std::span<const uint8_t> path, const uint8_t* ref) {
            const auto raw = db_.get_node_row_raw(txn_, owner_, path);
            if (!raw || raw->size() < kRowHash) {
                stop("row missing", path);
                return std::nullopt;
            }
            if (ref != nullptr && std::memcmp(raw->data(), ref, kRowHash) != 0) {
                stop(path.empty() ? "root row hash differs from the expected root" : "row hash contradicts its parent",
                     path);
                return std::nullopt;
            }
            const ByteView payload = raw->substr(kRowHash);
            if (!is_stub_payload(payload)) return std::make_pair(payload, ByteView{});
            // A stub: the RLP is rebuilt from the flat row, in the
            // transaction's scratch, exactly as any reader would hash it.
            const auto row = db_.get_node_at(txn_, owner_, path);
            if (!row) {
                stop("stub row has no flat row behind it", path);
                return std::nullopt;
            }
            return std::make_pair(row->second, payload);
        }

        //! `filter` says the path so far equals `from`'s prefix, so keys
        //! below `from` may still lie in this subtree. `stub` is the row's
        //! stub payload when the node came from one.
        Step walk(ByteView rlp, uint8_t* path, size_t depth, bool filter, ByteView stub) {
            Node n{};
            if (!decode_node(rlp, n)) {
                stop("malformed node", {path, depth});
                return Step::kStop;
            }
            switch (n.kind) {
                case Node::kBranch: {
                    if (depth >= 64) {
                        stop("branch below the key length", {path, depth});
                        return Step::kStop;
                    }
                    for (unsigned nib = 0; nib < 16; ++nib) {
                        if ((n.br.mask & (1u << nib)) == 0 || n.br.child_len[nib] == 0) continue;
                        const unsigned want = from_.nib[depth];
                        if (filter && nib < want) continue;
                        const bool child_filter = filter && nib == want;
                        path[depth] = static_cast<uint8_t>(nib);
                        const Step s = descend(branch_child(n.br, nib), path, depth + 1, child_filter);
                        if (s != Step::kGo) return s;
                    }
                    return Step::kGo;
                }
                case Node::kExt: {
                    if (depth + n.plen > 64 || n.plen == 0) {
                        stop("extension overruns the key length", {path, depth});
                        return Step::kStop;
                    }
                    bool child_filter = false;
                    if (filter) {
                        const int c = std::memcmp(n.path.data(), from_.nib.data() + depth, n.plen);
                        if (c < 0) return Step::kGo;  // the whole subtree is below `from`
                        child_filter = c == 0;
                    }
                    std::memcpy(path + depth, n.path.data(), n.plen);
                    return descend(n.second, path, depth + n.plen, child_filter);
                }
                case Node::kLeaf: {
                    if (depth + n.plen != 64) {
                        stop("leaf does not complete a key", {path, depth});
                        return Step::kStop;
                    }
                    std::memcpy(path + depth, n.path.data(), n.plen);
                    if (filter && std::memcmp(path, from_.nib.data(), 64) < 0) return Step::kGo;
                    Leaf leaf{};
                    for (size_t b = 0; b < 32; ++b) {
                        leaf.key.bytes[b] = static_cast<uint8_t>((path[2 * b] << 4) | (path[2 * b + 1] & 0x0F));
                    }
                    leaf.rlp.assign(n.second.begin(), n.second.end());
                    if (sink_ != nullptr) (*sink_)(leaf, stub);
                    bytes_ += 32 + 2 + leaf.rlp.size();
                    res_.range.leaves.push_back(std::move(leaf));
                    if (!first_seen_) {
                        first_seen_ = true;
                        first_rows_ = rows_;
                    }
                    last_rows_ = rows_;
                    return bytes_ >= max_bytes_ ? Step::kBudget : Step::kGo;
                }
            }
            return Step::kStop;
        }

        //! A child reference: a hash (a row to read and check) or an embedded node.
        Step descend(ByteView ref, uint8_t* path, size_t depth, bool filter) {
            if (ref.size() == 32) {
                const auto row = read_row({path, depth}, ref.data());
                if (!row) return Step::kStop;
                rows_.push_back(row->first);
                const Step s = walk(row->first, path, depth, filter, row->second);
                rows_.pop_back();
                return s;
            }
            return walk(ref, path, depth, filter, {});  // embedded: lives in its parent's row
        }

        const HostDb& db_;
        const HostDb::Txn& txn_;
        const evmc::bytes32 owner_;
        const ::zilkworm::nibbles64 from_;
        const size_t max_bytes_;
        const LeafSink* sink_;
        size_t bytes_{0};
        WalkResult res_{};
        std::vector<ByteView> rows_;  //!< the rows on the path to the node being walked
        std::vector<ByteView> first_rows_, last_rows_;
        bool first_seen_{false};
    };

    WalkResult walk_range(const HostDb& db, const HostDb::Txn& txn, const evmc::bytes32& owner,
                          const evmc::bytes32& expected_root, const evmc::bytes32& from, size_t max_bytes,
                          const LeafSink* sink) {
        Walker w{db, txn, owner, from, max_bytes, sink};
        return w.run(expected_root);
    }

    // ---------------------------------------------------------------- record encoding

    void put_u16(Bytes& out, size_t v) {
        out.push_back(static_cast<uint8_t>(v));
        out.push_back(static_cast<uint8_t>(v >> 8));
    }
    void put_u32(Bytes& out, size_t v) {
        for (int i = 0; i < 4; ++i) out.push_back(static_cast<uint8_t>(v >> (8 * i)));
    }

    //! A bounds-checked reader over a record.
    struct RecIn {
        std::span<const uint8_t> b;
        size_t pos{0};
        bool bad{false};
        const uint8_t* take(size_t n) {
            if (bad || b.size() - pos < n) {
                bad = true;
                return nullptr;
            }
            const uint8_t* p = b.data() + pos;
            pos += n;
            return p;
        }
        uint8_t u8() {
            const uint8_t* p = take(1);
            return p != nullptr ? *p : 0;
        }
        uint16_t u16() {
            const uint8_t* p = take(2);
            return p != nullptr ? static_cast<uint16_t>(p[0] | (p[1] << 8)) : 0;
        }
        uint32_t u32() {
            const uint8_t* p = take(4);
            return p != nullptr ? z6s::get_u32_le(p) : 0;
        }
    };

    // ---------------------------------------------------------------- import plumbing

    //! One write transaction rotated every `batch` rows (snapshot_import.cpp).
    class BatchTxn {
      public:
        BatchTxn(HostDb& db, size_t batch) : db_{db}, batch_{batch} {}
        Result<HostDb::Txn*> get() {
            if (!txn_) {
                auto t = db_.begin_write();
                if (!t) return std::unexpected(t.error());
                txn_.emplace(std::move(*t));
                n_ = 0;
            }
            return &*txn_;
        }
        Result<void> tick() {
            if (++n_ < batch_) return {};
            return commit();
        }
        Result<void> commit() {
            if (!txn_) return {};
            auto r = txn_->commit();
            txn_.reset();
            n_ = 0;
            if (!r) return std::unexpected(r.error());
            return {};
        }

      private:
        HostDb& db_;
        size_t batch_;
        std::optional<HostDb::Txn> txn_;
        size_t n_{0};
    };

    //! A fixed-width section whose records start with a 32-byte key in
    //! ascending order (PREA, PRES). Lookups gallop forward from the last
    //! hit, so a stream of ascending keys costs O(log gap) per key and never
    //! touches memory beyond the mapping; a random lookup is a binary search.
    class SortedSection {
      public:
        SortedSection(std::span<const uint8_t> body, size_t rec) : b_{body}, rec_{rec}, n_{body.size() / rec} {}
        bool well_formed() const noexcept { return b_.size() % rec_ == 0; }
        size_t size() const noexcept { return n_; }

        const uint8_t* find(const evmc::bytes32& key) {
            size_t lo = std::min(pos_, n_);
            if (lo > 0 && std::memcmp(at(lo - 1), key.bytes, 32) >= 0) lo = 0;  // moved backwards: restart
            size_t hi = lo, step = 1;
            while (hi < n_ && std::memcmp(at(hi), key.bytes, 32) < 0) {
                lo = hi + 1;
                hi += step;
                step <<= 1;
            }
            const size_t end = std::min(hi + 1, n_);
            const size_t i = lower_bound(lo, end, key);
            pos_ = i;
            return i < n_ && std::memcmp(at(i), key.bytes, 32) == 0 ? at(i) : nullptr;
        }
        const uint8_t* find_any(const evmc::bytes32& key) const {
            const size_t i = lower_bound(0, n_, key);
            return i < n_ && std::memcmp(at(i), key.bytes, 32) == 0 ? at(i) : nullptr;
        }

      private:
        const uint8_t* at(size_t i) const noexcept { return b_.data() + i * rec_; }
        size_t lower_bound(size_t lo, size_t hi, const evmc::bytes32& key) const {
            while (lo < hi) {
                const size_t mid = lo + (hi - lo) / 2;
                if (std::memcmp(at(mid), key.bytes, 32) < 0) lo = mid + 1;
                else hi = mid;
            }
            return lo;
        }
        std::span<const uint8_t> b_;
        size_t rec_;
        size_t n_;
        size_t pos_{0};
    };

    //! Buffered reader over fixed-width records of a temporary file.
    class RecordReader {
      public:
        RecordReader(const std::filesystem::path& p, size_t rec_len) : rec_{rec_len} {
            f_ = std::fopen(p.c_str(), "rb");
            buf_.resize(rec_len * 4096);
        }
        ~RecordReader() {
            if (f_ != nullptr) std::fclose(f_);
        }
        bool ok() const noexcept { return f_ != nullptr; }
        const uint8_t* next() {
            if (cursor_ >= have_) {
                if (eof_) return nullptr;
                const size_t want = buf_.size() / rec_;
                const size_t got = std::fread(buf_.data(), rec_, want, f_);
                if (got < want) eof_ = true;
                have_ = got;
                cursor_ = 0;
                if (got == 0) return nullptr;
            }
            return buf_.data() + (cursor_++) * rec_;
        }

      private:
        std::FILE* f_{nullptr};
        size_t rec_;
        std::vector<uint8_t> buf_;
        size_t have_{0}, cursor_{0};
        bool eof_{false};
    };

    constexpr size_t kPreaRec = 32 + 20;
    constexpr size_t kPresRec = 32 + 32;
    //! Flat-load spill records (snapshot_import.cpp's layouts).
    constexpr size_t kFlatAcctRec = 20 + 8 + 32 + 32 + 32;
    constexpr size_t kFlatStorRec = 20 + 32 + 32;
    constexpr size_t kSrootRec = 32 + 32;
    //! Sort buffer for the exporter's preimage sections.
    constexpr size_t kExportSortBytes = 128u << 20;

    void log_json(const std::string& s) { sys_println(s); }

}  // namespace

// ---------------------------------------------------------------- read_range

Result<Range> read_range(const HostDb& db, const HostDb::Txn& txn, const evmc::bytes32& owner,
                         const evmc::bytes32& expected_root, const evmc::bytes32& from, size_t max_bytes) {
    return walk_range(db, txn, owner, expected_root, from, max_bytes, nullptr).range;
}

// ---------------------------------------------------------------- encode / decode

void encode_range(const Range& r, Bytes& out) {
    // Field widths are structural, not chosen: an account leaf is at most
    // kAccRlpBufSize bytes, a storage value RLP at most 33, a trie node under
    // 600 (sixteen hashes, or sixteen embedded children of under 32 bytes).
    const bool storage = !evmc::is_zero(r.owner);
    if (storage) out.append(r.owner.bytes, 32);
    put_u32(out, r.leaves.size());
    for (const auto& l : r.leaves) {
        out.append(l.key.bytes, 32);
        if (storage) out.push_back(static_cast<uint8_t>(l.rlp.size()));
        else put_u16(out, l.rlp.size());
        out.append(l.rlp);
    }
    put_u16(out, r.proof.size());
    for (const auto& p : r.proof) {
        put_u16(out, p.size());
        out.append(p);
    }
    out.push_back(r.complete ? 1 : 0);
}

std::optional<Range> decode_range(std::span<const uint8_t> rec, bool storage) {
    RecIn in{rec};
    Range r{};
    if (storage) {
        const uint8_t* o = in.take(32);
        if (o == nullptr) return std::nullopt;
        std::memcpy(r.owner.bytes, o, 32);
    }
    const uint32_t n = in.u32();
    if (in.bad) return std::nullopt;
    // Each leaf costs at least 33 bytes; a count the record cannot hold is
    // rejected before anything is reserved for it.
    if (n > rec.size() / 33) return std::nullopt;
    r.leaves.reserve(n);
    for (uint32_t i = 0; i < n; ++i) {
        Leaf l{};
        const uint8_t* k = in.take(32);
        if (k == nullptr) return std::nullopt;
        std::memcpy(l.key.bytes, k, 32);
        const size_t len = storage ? in.u8() : in.u16();
        const uint8_t* v = in.take(len);
        if (v == nullptr) return std::nullopt;
        l.rlp.assign(v, v + len);
        r.leaves.push_back(std::move(l));
    }
    const uint16_t np = in.u16();
    if (in.bad) return std::nullopt;
    r.proof.reserve(np);
    for (uint16_t i = 0; i < np; ++i) {
        const size_t len = in.u16();
        const uint8_t* v = in.take(len);
        if (v == nullptr) return std::nullopt;
        r.proof.emplace_back(v, v + len);
    }
    const uint8_t c = in.u8();
    if (in.bad || c > 1 || in.pos != rec.size()) return std::nullopt;
    r.complete = c == 1;
    return r;
}

// ---------------------------------------------------------------- check_range

namespace {

    struct HashKey {
        size_t operator()(const evmc::bytes32& h) const noexcept {
            size_t v = 0;
            std::memcpy(&v, h.bytes, sizeof v);
            return v;
        }
    };

    //! Follow `leaf.key` from proof[0] down, resolving every hash reference
    //! through `by_hash` (so each node used is, by construction, the one its
    //! parent's reference names) and the embedded ones in place. Empty on
    //! success; else why the leaf is not reached.
    std::string follow(const std::vector<Bytes>& proof,
                       const std::unordered_map<evmc::bytes32, size_t, HashKey>& by_hash, const Leaf& leaf) {
        const auto nibs = ::zilkworm::nibbles64::from_bytes32(leaf.key);
        ByteView node{proof[0].data(), proof[0].size()};
        size_t depth = 0;
        // An embedded child lives in the decoded parent, which this loop
        // discards each round: it is copied out before the parent goes.
        std::array<uint8_t, 32> emb{};
        for (unsigned guard = 0; guard <= 66; ++guard) {
            Node n{};
            if (!decode_node(node, n)) return "malformed proof node at depth " + std::to_string(depth);
            ByteView next{};
            switch (n.kind) {
                case Node::kBranch: {
                    if (depth >= 64) return "branch below the key length";
                    const unsigned nib = nibs.nib[depth];
                    if ((n.br.mask & (1u << nib)) == 0 || n.br.child_len[nib] == 0) {
                        return "proof path has no child for the leaf key at depth " + std::to_string(depth);
                    }
                    next = branch_child(n.br, nib);
                    ++depth;
                    break;
                }
                case Node::kExt: {
                    if (n.plen == 0 || depth + n.plen > 64 ||
                        std::memcmp(n.path.data(), nibs.nib.data() + depth, n.plen) != 0) {
                        return "extension diverges from the leaf key at depth " + std::to_string(depth);
                    }
                    depth += n.plen;
                    next = n.second;
                    break;
                }
                case Node::kLeaf: {
                    if (depth + n.plen != 64 || std::memcmp(n.path.data(), nibs.nib.data() + depth, n.plen) != 0) {
                        return "proof leaf is not the boundary leaf";
                    }
                    if (n.second.size() != leaf.rlp.size() ||
                        std::memcmp(n.second.data(), leaf.rlp.data(), leaf.rlp.size()) != 0) {
                        return "boundary leaf value differs from its proof";
                    }
                    return {};
                }
            }
            if (next.size() == 32) {
                evmc::bytes32 h{};
                std::memcpy(h.bytes, next.data(), 32);
                const auto it = by_hash.find(h);
                if (it == by_hash.end()) return "proof node missing at depth " + std::to_string(depth);
                node = ByteView{proof[it->second].data(), proof[it->second].size()};
            } else {
                if (next.empty() || next.size() > emb.size()) return "malformed embedded node";
                std::memcpy(emb.data(), next.data(), next.size());
                node = ByteView{emb.data(), next.size()};  // embedded in the node just decoded
            }
        }
        return "proof path too deep";
    }

}  // namespace

ProofCheck check_range(const Range& r, const evmc::bytes32& root, bool allow_unproven) {
    // What this establishes: the leaves ascend strictly; the proof's first
    // node hashes to `root`; from it, following the first leaf's key and the
    // last leaf's key, every hash reference resolves to a proof node with
    // that hash (so each node on the two paths is the one its parent names)
    // and ends at a leaf whose path and value are the range's boundary leaf.
    //
    // What it does not establish: anything about the leaves strictly between
    // the boundaries (a dropped, altered or invented interior leaf passes),
    // that nothing lies beyond the last leaf when `complete` is set, or that
    // the range belongs to the trie its owner field names. The root the
    // import recomputes over every range is what covers those.
    ProofCheck out{};
    for (size_t i = 1; i < r.leaves.size(); ++i) {
        if (cmp32(r.leaves[i - 1].key, r.leaves[i].key) >= 0) {
            out.why = "leaves not strictly ascending at index " + std::to_string(i);
            return out;
        }
    }
    if (r.proof.empty()) {
        if (r.leaves.empty() && root == ::silkworm::kEmptyRoot) {
            out.ok = true;  // the empty trie: nothing to prove
            return out;
        }
        out.ok = allow_unproven;
        if (!out.ok) out.why = "range carries no proof";
        return out;
    }
    std::unordered_map<evmc::bytes32, size_t, HashKey> by_hash;
    by_hash.reserve(r.proof.size());
    for (size_t i = 0; i < r.proof.size(); ++i) {
        by_hash.emplace(keccak_of(ByteView{r.proof[i].data(), r.proof[i].size()}), i);
    }
    if (keccak_of(ByteView{r.proof[0].data(), r.proof[0].size()}) != root) {
        out.why = "proof root does not hash to the expected root";
        return out;
    }
    if (r.leaves.empty()) {
        out.ok = true;  // proves which root the (empty) range was read from, no more
        return out;
    }
    if (auto why = follow(r.proof, by_hash, r.leaves.front()); !why.empty()) {
        out.why = "first leaf: " + why;
        return out;
    }
    if (r.leaves.size() > 1) {
        if (auto why = follow(r.proof, by_hash, r.leaves.back()); !why.empty()) {
            out.why = "last leaf: " + why;
            return out;
        }
    }
    out.ok = true;
    return out;
}

// ---------------------------------------------------------------- export

Result<ExportReport> export_checkpoint(const HostDb& db, const ExportOptions& opt) {
    const auto t0 = std::chrono::steady_clock::now();
    ExportReport rep{};

    auto txn = db.begin_read();
    if (!txn) return std::unexpected(txn.error());

    // One read transaction for the whole walk: the file is one state.
    const Meta m = db.get_meta(*txn);
    if (m.head == 0) return std::unexpected(Error::kBadSnapshot);
    rep.chain_id = m.chain_id;
    rep.block_number = m.head;
    rep.block_hash = m.head_hash;
    rep.state_root = m.state_root;

    z6s::Header hdr{};
    hdr.chain_id = m.chain_id;
    hdr.block_number = m.head;
    hdr.block_hash = m.head_hash;
    hdr.state_root = m.state_root;
    if (!opt.preimages) hdr.flags |= z6s::kFlagNoPreimages;
    {
        // The head header is the anchor: its hash and root must be what the
        // meta claims, or the file would claim a state against the wrong block.
        auto rlp = db.get_header_rlp(*txn, m.head);
        if (!rlp || rlp->empty()) return std::unexpected(Error::kBadSnapshot);
        BlockHeader bh;
        ByteView v{rlp->data(), rlp->size()};
        if (!::silkworm::rlp::decode(v, bh, ::silkworm::rlp::Leftover::kProhibit)) {
            return std::unexpected(Error::kBadSnapshot);
        }
        if (bh.hash() != m.head_hash || bh.state_root != m.state_root) return std::unexpected(Error::kBadSnapshot);
        hdr.timestamp = bh.timestamp;
    }

    const bool bounded = opt.max_account_ranges != 0 || !opt.only_owners.empty();
    std::vector<evmc::bytes32> only;
    for (const auto& a : opt.only_owners) only.push_back(keccak_of(ByteView{a.bytes, 20}));
    std::sort(only.begin(), only.end(), [](const auto& a, const auto& b) { return cmp32(a, b) < 0; });

    const std::filesystem::path tmp = opt.out.string() + ".tmp";
    {
        std::error_code ec;
        std::filesystem::create_directories(tmp, ec);
        if (ec) return std::unexpected(Error::kDbIo);
    }
    struct TmpCleanup {
        std::filesystem::path p;
        ~TmpCleanup() {
            std::error_code ec;
            std::filesystem::remove_all(p, ec);
        }
    } cleanup{tmp};

    z6s::Writer w;
    if (auto r = w.open(opt.out, hdr); !r) return std::unexpected(r.error());

    // Preimages go through a sort rather than straight out: the walk yields
    // them in keccak order already, but PREA/PRES come after CODE in the
    // file and a 100 GB section cannot wait in memory; and PRES needs a
    // global order with duplicates removed (every contract has a slot 0).
    const size_t sort_bytes = std::max<size_t>(kExportSortBytes, 64 * kPresRec);
    ExternalSorter prea{tmp / "prea", kPreaRec, 32, sort_bytes};
    ExternalSorter pres{tmp / "pres", kPresRec, 32, sort_bytes};
    uint64_t addr_no_preimage = 0, slot_no_preimage = 0;
    bool sort_failed = false;

    std::vector<evmc::bytes32> code_hashes;
    Bytes rec;

    // ---- ACCR -------------------------------------------------------------
    {
        if (auto r = w.begin_section(z6s::kind::kAcctRange); !r) return std::unexpected(r.error());
        LeafSink sink = [&](const Leaf& l, ByteView stub) {
            ::zilkworm::Account acc{};
            if (decode_trie_account(ByteView{l.rlp.data(), l.rlp.size()}, acc)) {
                evmc::bytes32 ch{};
                std::memcpy(ch.bytes, acc.code_hash, 32);
                if (ch != ::silkworm::kEmptyHash && !evmc::is_zero(ch)) code_hashes.push_back(ch);
            }
            if (!opt.preimages) return;
            uint8_t pr[kPreaRec];
            std::memcpy(pr, l.key.bytes, 32);
            if (stub.size() == 21 && stub[0] == kStubAccount) {
                std::memcpy(pr + 32, stub.data() + 1, 20);
            } else if (const auto a = db.get_owner(*txn, l.key)) {
                std::memcpy(pr + 32, a->bytes, 20);  // a full leaf, but a contract the index knows
            } else {
                ++addr_no_preimage;
                return;
            }
            if (!prea.add(pr)) sort_failed = true;
            ++rep.preimages_addr;
        };
        evmc::bytes32 from{};
        uint64_t count = 0;
        for (;;) {
            WalkResult wr = walk_range(db, *txn, evmc::bytes32{}, m.state_root, from, opt.range_bytes, &sink);
            if (sort_failed) return std::unexpected(Error::kDbIo);
            Range& r = wr.range;
            if (!r.leaves.empty() || (count == 0 && r.complete)) {
                rec.clear();
                encode_range(r, rec);
                z6s::put_record(w, rec);
                ++count;
                rep.accounts += r.leaves.size();
                rep.proof_nodes += r.proof.size();
            }
            txn->reset_scratch();  // the range copied everything it needs
            if (r.complete) break;
            if (wr.stopped) {
                rep.incomplete.emplace_back(evmc::bytes32{}, r.stopped_at);
                log_json("{\"export\":\"account walk stopped\",\"at\":\"" + r.stopped_at + "\"}");
                // Resume past the unreachable subtree: the trie is exported
                // as it is, and the importer's root check says the rest.
                if (!key_after_prefix({wr.stop_path.data(), wr.stop_len}, from)) break;
            } else {
                from = r.leaves.back().key;
                if (!next_key(from)) break;
            }
            if (opt.max_account_ranges != 0 && count >= opt.max_account_ranges) break;
        }
        rep.account_ranges = count;
        if (auto r = w.end_section(count); !r) return std::unexpected(r.error());
        log_json("{\"export\":\"accounts\",\"n\":" + std::to_string(rep.accounts) +
                 ",\"ranges\":" + std::to_string(count) + "}");
    }

    // ---- STRR -------------------------------------------------------------
    // Per owner in id order, so a store whose ids were allocated in keccak
    // order (the import's) writes its rows out in the order they sit on disk.
    {
        if (auto r = w.begin_section(z6s::kind::kStorRange); !r) return std::unexpected(r.error());
        uint64_t count = 0;
        // Leaves without a stub -- a leaf embedded in its parent has no row
        // of its own, and a store may hold full leaves -- are resolved after
        // the owner's walk from its flat storage, by hashing every slot.
        std::vector<evmc::bytes32> missing_keys;
        LeafSink sink = [&](const Leaf& l, ByteView stub) {
            if (!opt.preimages) return;
            if (stub.size() != 33 || stub[0] != kStubStorage) {
                missing_keys.push_back(l.key);
                return;
            }
            uint8_t pr[kPresRec];
            std::memcpy(pr, l.key.bytes, 32);
            std::memcpy(pr + 32, stub.data() + 1, 32);
            if (!pres.add(pr)) sort_failed = true;
        };
        const uint64_t next_id = db.next_owner_id();
        for (uint64_t id = 1; id < next_id; ++id) {
            const auto ob = db.owner_by_id(*txn, id);
            if (!ob) continue;
            if (!only.empty() && !std::binary_search(only.begin(), only.end(), ob->hashed,
                                                     [](const auto& a, const auto& b) { return cmp32(a, b) < 0; })) {
                continue;
            }
            // The account says which root this trie must have. An owner the
            // index knows by hash only is walked unchecked; one whose account
            // is gone or has no storage has no trie worth a record.
            evmc::bytes32 expected{};
            if (ob->has_addr) {
                const auto row = db.get_account(*txn, ob->addr);
                if (!row || row->storage_root == ::silkworm::kEmptyRoot) continue;
                expected = row->storage_root;
            }
            evmc::bytes32 from{};
            uint64_t owner_ranges = 0;
            for (;;) {
                WalkResult wr = walk_range(db, *txn, ob->hashed, expected, from, opt.range_bytes, &sink);
                if (sort_failed) return std::unexpected(Error::kDbIo);
                Range& r = wr.range;
                if (!r.leaves.empty()) {
                    rec.clear();
                    encode_range(r, rec);
                    z6s::put_record(w, rec);
                    ++owner_ranges;
                    rep.slots += r.leaves.size();
                    rep.proof_nodes += r.proof.size();
                }
                txn->reset_scratch();
                if (r.complete) break;
                if (wr.stopped) {
                    rep.incomplete.emplace_back(ob->hashed, r.stopped_at);
                    log_json("{\"export\":\"storage walk stopped\",\"owner_id\":" + std::to_string(id) +
                             ",\"at\":\"" + r.stopped_at + "\"}");
                    if (!key_after_prefix({wr.stop_path.data(), wr.stop_len}, from)) break;
                } else {
                    from = r.leaves.back().key;
                    if (!next_key(from)) break;
                }
            }
            if (!missing_keys.empty()) {
                std::sort(missing_keys.begin(), missing_keys.end(),
                          [](const auto& a, const auto& b) { return cmp32(a, b) < 0; });
                size_t resolved = 0;
                if (ob->has_addr) {
                    for (const auto& kv : db.storage_of(*txn, ob->addr)) {
                        const evmc::bytes32& slot = kv.first;
                        const auto h = keccak_of(ByteView{slot.bytes, 32});
                        if (!std::binary_search(missing_keys.begin(), missing_keys.end(), h,
                                                [](const auto& a, const auto& b) { return cmp32(a, b) < 0; })) {
                            continue;
                        }
                        uint8_t pr[kPresRec];
                        std::memcpy(pr, h.bytes, 32);
                        std::memcpy(pr + 32, slot.bytes, 32);
                        if (!pres.add(pr)) return std::unexpected(Error::kDbIo);
                        ++resolved;
                    }
                }
                slot_no_preimage += missing_keys.size() - std::min(resolved, missing_keys.size());
                missing_keys.clear();
            }
            if (owner_ranges != 0) {
                ++rep.owners;
                count += owner_ranges;
            }
        }
        rep.storage_ranges = count;
        if (auto r = w.end_section(count); !r) return std::unexpected(r.error());
        log_json("{\"export\":\"storage\",\"owners\":" + std::to_string(rep.owners) +
                 ",\"slots\":" + std::to_string(rep.slots) + ",\"ranges\":" + std::to_string(count) + "}");
    }

    // ---- CODE -------------------------------------------------------------
    {
        std::sort(code_hashes.begin(), code_hashes.end(), [](const auto& a, const auto& b) { return cmp32(a, b) < 0; });
        code_hashes.erase(std::unique(code_hashes.begin(), code_hashes.end()), code_hashes.end());
        if (auto r = w.begin_section(z6s::kind::kCode); !r) return std::unexpected(r.error());
        uint8_t len[4];
        for (const auto& h : code_hashes) {
            const auto c = db.get_code(*txn, h);
            if (!c) {
                // An account commits to code the store does not hold: the
                // file could not rebuild that account's execution, so refuse,
                // as export_dump does.
                log_json("{\"export\":\"code missing\",\"hash\":\"" + hex32(h) + "\"}");
                return std::unexpected(Error::kBadSnapshot);
            }
            w.put(h.bytes, 32);
            z6s::put_u32_le(static_cast<uint32_t>(c->size()), len);
            w.put(len, 4);
            w.put(c->data(), c->size());
            ++rep.codes;
            rep.code_bytes += c->size();
        }
        if (auto r = w.end_section(rep.codes); !r) return std::unexpected(r.error());
    }

    // ---- PREA / PRES ------------------------------------------------------
    if (opt.preimages) {
        if (auto r = w.begin_section(z6s::kind::kPreimAddr); !r) return std::unexpected(r.error());
        if (auto r = prea.merge([&](const uint8_t* p) { w.put(p, kPreaRec); }); !r) return std::unexpected(r.error());
        if (auto r = w.end_section(rep.preimages_addr); !r) return std::unexpected(r.error());

        if (auto r = w.begin_section(z6s::kind::kPreimSlot); !r) return std::unexpected(r.error());
        uint8_t last[32];
        bool have_last = false;
        auto r2 = pres.merge([&](const uint8_t* p) {
            if (have_last && std::memcmp(last, p, 32) == 0) return;  // the same slot, another contract
            std::memcpy(last, p, 32);
            have_last = true;
            w.put(p, kPresRec);
            ++rep.preimages_slot;
        });
        if (!r2) return std::unexpected(r2.error());
        if (auto r = w.end_section(rep.preimages_slot); !r) return std::unexpected(r.error());
    }

    // ---- HDRS -------------------------------------------------------------
    {
        if (auto r = w.begin_section(z6s::kind::kHdrs); !r) return std::unexpected(r.error());
        const uint64_t from = m.head + 1 > opt.header_window ? m.head + 1 - opt.header_window : 0;
        uint8_t h[12];
        for (uint64_t n = from; n <= m.head; ++n) {
            auto rlp = db.get_header_rlp(*txn, n);
            if (!rlp || rlp->empty()) continue;  // pruned; the anchor was checked above
            z6s::put_u64_le(n, h);
            z6s::put_u32_le(static_cast<uint32_t>(rlp->size()), h + 8);
            w.put(h, 12);
            w.put(rlp->data(), rlp->size());
            ++rep.headers;
        }
        if (auto r = w.end_section(rep.headers); !r) return std::unexpected(r.error());
    }

    // ---- metadata ---------------------------------------------------------
    nlohmann::json j;
    j["producer"] = "z6m export_checkpoint";
    j["generated_at"] = iso_now();
    j["bounded"] = bounded;
    j["chain_id"] = rep.chain_id;
    j["block_number"] = rep.block_number;
    j["block_hash"] = "0x" + hex32(rep.block_hash);
    j["state_root"] = "0x" + hex32(rep.state_root);
    {
        nlohmann::json o;
        o["range_bytes"] = opt.range_bytes;
        o["max_account_ranges"] = opt.max_account_ranges;
        nlohmann::json owners = nlohmann::json::array();
        for (const auto& a : opt.only_owners) owners.push_back("0x" + ::silkworm::to_hex(ByteView{a.bytes, 20}));
        o["only_owners"] = owners;
        o["preimages"] = opt.preimages;
        o["header_window"] = opt.header_window;
        j["options"] = o;
    }
    j["accounts"] = rep.accounts;
    j["account_ranges"] = rep.account_ranges;
    j["owners"] = rep.owners;
    j["slots"] = rep.slots;
    j["storage_ranges"] = rep.storage_ranges;
    j["codes"] = rep.codes;
    j["code_bytes"] = rep.code_bytes;
    j["preimages_addr"] = rep.preimages_addr;
    j["preimages_slot"] = rep.preimages_slot;
    j["addr_no_preimage"] = addr_no_preimage;
    j["slot_no_preimage"] = slot_no_preimage;
    j["headers"] = rep.headers;
    j["proof_nodes"] = rep.proof_nodes;
    {
        nlohmann::json inc = nlohmann::json::array();
        for (const auto& [owner, why] : rep.incomplete) {
            inc.push_back({{"owner", "0x" + hex32(owner)}, {"stopped_at", why}});
        }
        j["incomplete"] = inc;
    }
    if (auto r = w.close(j.dump()); !r) return std::unexpected(r.error());

    rep.bytes = w.bytes_written();
    rep.seconds = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
    return rep;
}

// ---------------------------------------------------------------- import

Result<ImportReport> import_checkpoint(HostDb& db, const ImportOptions& opt) {
    const auto t0 = std::chrono::steady_clock::now();
    ImportReport rep{};

    // ---- the file, before anything is written -----------------------------
    z6s::Reader in;
    if (auto r = in.open(opt.in); !r) return std::unexpected(r.error());
    const z6s::Header& hdr = in.header();
    if (!hdr.is_checkpoint()) return std::unexpected(Error::kBadSnapshot);  // a diff is not a state
    if (auto bad = in.verify_all()) {
        log_json("{\"import\":\"section checksum failed\",\"kind\":\"" + *bad + "\"}");
        return std::unexpected(Error::kBadSnapshot);
    }
    try {
        const auto doc = nlohmann::json::parse(in.metadata());
        if (doc.value("bounded", false)) {
            log_json("{\"import\":\"refused\",\"why\":\"bounded export\"}");
            return std::unexpected(Error::kBadSnapshot);
        }
    } catch (...) {
        return std::unexpected(Error::kBadSnapshot);
    }
    if (hdr.block_number == 0) return std::unexpected(Error::kBadSnapshot);
    if (::silkworm::kKnownChainConfigs.find(hdr.chain_id) == nullptr) return std::unexpected(Error::kBadSnapshot);
    if ((hdr.flags & z6s::kFlagNoPreimages) != 0) {
        log_json("{\"import\":\"refused\",\"why\":\"no preimages: a flat store cannot be built\"}");
        return std::unexpected(Error::kBadSnapshot);
    }
    const bool allow_unproven = !opt.require_proofs && (hdr.flags & z6s::kFlagUnproven) != 0;
    rep.chain_id = hdr.chain_id;
    rep.block_number = hdr.block_number;
    rep.block_hash = hdr.block_hash;
    rep.expected_root = hdr.state_root;

    const z6s::SectionEntry* s_accr = in.find(z6s::kind::kAcctRange);
    const z6s::SectionEntry* s_strr = in.find(z6s::kind::kStorRange);
    const z6s::SectionEntry* s_code = in.find(z6s::kind::kCode);
    const z6s::SectionEntry* s_prea = in.find(z6s::kind::kPreimAddr);
    const z6s::SectionEntry* s_pres = in.find(z6s::kind::kPreimSlot);
    const z6s::SectionEntry* s_hdrs = in.find(z6s::kind::kHdrs);
    if (s_accr == nullptr || s_strr == nullptr || s_code == nullptr || s_prea == nullptr || s_pres == nullptr ||
        s_hdrs == nullptr) {
        return std::unexpected(Error::kBadSnapshot);
    }
    SortedSection prea{in.body(*s_prea), kPreaRec};
    SortedSection pres{in.body(*s_pres), kPresRec};
    if (!prea.well_formed() || !pres.well_formed()) return std::unexpected(Error::kBadSnapshot);
    rep.preimages_addr = prea.size();
    rep.preimages_slot = pres.size();

    {
        auto t = db.begin_read();
        if (!t) return std::unexpected(t.error());
        if (db.get_meta(*t).head != 0) {
            log_json("{\"import\":\"refused\",\"why\":\"database is not empty\"}");
            return std::unexpected(Error::kBadSnapshot);
        }
    }
    {
        std::error_code ec;
        std::filesystem::create_directories(opt.tmp_dir, ec);
        if (ec) return std::unexpected(Error::kDbIo);
    }

    // ---- headers ----------------------------------------------------------
    {
        BatchTxn bt{db, opt.txn_batch_rows};
        const auto body = in.body(*s_hdrs);
        size_t pos = 0;
        bool saw_anchor = false;
        while (pos < body.size()) {
            if (body.size() - pos < 12) return std::unexpected(Error::kBadSnapshot);
            const uint64_t num = z6s::get_u64_le(body.data() + pos);
            const uint32_t len = z6s::get_u32_le(body.data() + pos + 8);
            pos += 12;
            if (len == 0 || body.size() - pos < len) return std::unexpected(Error::kBadSnapshot);
            const ByteView rlp{body.data() + pos, len};
            pos += len;
            BlockHeader bh;
            ByteView v = rlp;
            if (!::silkworm::rlp::decode(v, bh, ::silkworm::rlp::Leftover::kProhibit) || bh.number != num) {
                return std::unexpected(Error::kBadSnapshot);
            }
            const auto h = bh.hash();
            auto t = bt.get();
            if (!t) return std::unexpected(t.error());
            if (!db.put_header(**t, num, rlp) || !db.put_canonical(**t, num, h) || !db.put_hash2num(**t, h, num)) {
                return std::unexpected(Error::kDbIo);
            }
            ++rep.headers;
            if (num == hdr.block_number) {
                saw_anchor = true;
                // The header's two claims about the anchor and the anchor
                // itself must agree, or one of them is wrong.
                if (h != hdr.block_hash || bh.state_root != hdr.state_root) return std::unexpected(Error::kBadSnapshot);
            }
            if (auto x = bt.tick(); !x) return std::unexpected(x.error());
        }
        if (!saw_anchor) return std::unexpected(Error::kBadSnapshot);
        if (auto x = bt.commit(); !x) return std::unexpected(x.error());
    }

    // ---- code -------------------------------------------------------------
    {
        BatchTxn bt{db, opt.txn_batch_rows};
        const auto body = in.body(*s_code);
        size_t pos = 0;
        while (pos < body.size()) {
            if (body.size() - pos < 36) return std::unexpected(Error::kBadSnapshot);
            evmc::bytes32 h{};
            std::memcpy(h.bytes, body.data() + pos, 32);
            const uint32_t len = z6s::get_u32_le(body.data() + pos + 32);
            pos += 36;
            if (body.size() - pos < len) return std::unexpected(Error::kBadSnapshot);
            const ByteView code{body.data() + pos, len};
            pos += len;
            if (keccak_of(code) != h) return std::unexpected(Error::kBadSnapshot);  // keyed by its hash
            auto t = bt.get();
            if (!t) return std::unexpected(t.error());
            if (!db.put_code(**t, h, code)) return std::unexpected(Error::kDbIo);
            ++rep.codes;
            rep.code_bytes += len;
            if (auto x = bt.tick(); !x) return std::unexpected(x.error());
        }
        if (auto x = bt.commit(); !x) return std::unexpected(x.error());
        log_json("{\"import\":\"code done\",\"n\":" + std::to_string(rep.codes) + "}");
    }

    // ---- storage tries, from STRR ------------------------------------------
    // Each owner's ranges are consecutive and its leaves ascend across them,
    // so one builder per owner streams the trie out. The root each range's
    // proof claims is checked for consistency here; it is bound to the
    // account that owns the trie when the account ranges are read below,
    // where the computed root must equal the account's storage_root.
    ExternalSorter stor_sort{opt.tmp_dir / "stor", kFlatStorRec, 20 + 32, opt.sort_buffer_bytes};
    ExternalSorter sroot_sort{opt.tmp_dir / "sroot", kSrootRec, 32, opt.sort_buffer_bytes};
    {
        BatchTxn bt{db, opt.txn_batch_rows};
        PreimageMap pre;
        auto writer = [&](const evmc::bytes32& o, std::span<const uint8_t> p, const evmc::bytes32& h, ByteView rlp) {
            auto t = bt.get();
            if (!t) return false;
            if (!db.put_node_at(**t, o, p, h, rlp, pre)) return false;
            return bt.tick().has_value();
        };
        BulkTrieBuilder trie{writer, evmc::bytes32{}};

        z6s::RecordCursor cur{in.body(*s_strr)};
        bool have_owner = false;
        evmc::bytes32 owner{}, claimed{}, last_key{};
        evmc::address owner_addr{};
        bool have_claimed = false, have_last = false;
        uint64_t owner_leaves = 0;

        auto finish_owner = [&]() -> Result<bool> {
            if (!have_owner || owner_leaves == 0) return true;
            auto root = trie.finish();
            pre.clear();
            if (!root) return std::unexpected(root.error());
            if (have_claimed && *root != claimed) {
                log_json("{\"import\":\"storage root mismatch\",\"owner\":\"0x" + hex32(owner) + "\",\"claimed\":\"0x" +
                         hex32(claimed) + "\",\"computed\":\"0x" + hex32(*root) + "\"}");
                return false;
            }
            uint8_t sr[kSrootRec];
            std::memcpy(sr, owner.bytes, 32);
            std::memcpy(sr + 32, root->bytes, 32);
            if (!sroot_sort.add(sr)) return std::unexpected(Error::kDbIo);
            return true;
        };

        Bytes vbuf;
        uint64_t slots_no_preimage = 0;
        while (auto rec = cur.next()) {
            auto r = decode_range(*rec, /*storage=*/true);
            if (!r) return std::unexpected(Error::kBadSnapshot);
            if (!have_owner || r->owner != owner) {
                if (auto ok = finish_owner(); !ok) return std::unexpected(ok.error());
                else if (!*ok) return rep;  // root_ok stays false; nothing further is written
                owner = r->owner;
                have_owner = true;
                have_claimed = have_last = false;
                owner_leaves = 0;
                const uint8_t* pa = prea.find_any(owner);
                if (pa == nullptr) {
                    log_json("{\"import\":\"owner without address preimage\",\"owner\":\"0x" + hex32(owner) + "\"}");
                    return std::unexpected(Error::kBadSnapshot);
                }
                std::memcpy(owner_addr.bytes, pa + 32, 20);
                auto t = bt.get();
                if (!t) return std::unexpected(t.error());
                if (!db.put_owner(**t, owner_addr)) return std::unexpected(Error::kDbIo);  // its id, in file order
                trie.reset(owner);
                pre.clear();
            }
            // Proven ranges of one owner must all claim the same root; the
            // check against that root verifies the chain below it.
            evmc::bytes32 check_root = ::silkworm::kEmptyRoot;
            if (!r->proof.empty()) {
                const auto h = keccak_of(ByteView{r->proof[0].data(), r->proof[0].size()});
                if (have_claimed && h != claimed) return std::unexpected(Error::kBadSnapshot);
                claimed = h;
                have_claimed = true;
                check_root = h;
            }
            if (auto pc = check_range(*r, check_root, allow_unproven); !pc.ok) {
                log_json("{\"import\":\"range rejected\",\"section\":\"STRR\",\"owner\":\"0x" + hex32(owner) +
                         "\",\"why\":\"" + pc.why + "\"}");
                return std::unexpected(Error::kBadSnapshot);
            }
            ++rep.ranges_checked;
            for (const auto& l : r->leaves) {
                if (have_last && cmp32(l.key, last_key) <= 0) return std::unexpected(Error::kBadSnapshot);
                last_key = l.key;
                have_last = true;
                const uint8_t* ps = pres.find(l.key);
                if (ps == nullptr) {
                    // Counted to the end of the section, so one log line says
                    // how incomplete PRES is rather than naming the first hole.
                    if (slots_no_preimage++ == 0) {
                        log_json("{\"import\":\"slot without preimage\",\"owner\":\"0x" + hex32(owner) +
                                 "\",\"key\":\"0x" + hex32(l.key) + "\"}");
                    }
                    continue;
                }
                evmc::bytes32 slot{};
                std::memcpy(slot.bytes, ps + 32, 32);
                // The leaf value is the RLP string of the zeroless value.
                ByteView v{l.rlp.data(), l.rlp.size()};
                vbuf.clear();
                if (!::silkworm::rlp::decode(v, vbuf, ::silkworm::rlp::Leftover::kProhibit) || vbuf.empty() ||
                    vbuf.size() > 32) {
                    // (an empty value is a zero slot, which no trie holds)
                    return std::unexpected(Error::kBadSnapshot);
                }
                const evmc::bytes32 value = pad_left32(ByteView{vbuf.data(), vbuf.size()});
                pre.add_slot_hashed(owner, l.key, slot);
                trie.add_leaf(l.key, ByteView{l.rlp.data(), l.rlp.size()});
                ++owner_leaves;
                uint8_t fr[kFlatStorRec];
                std::memcpy(fr, owner_addr.bytes, 20);
                std::memcpy(fr + 20, slot.bytes, 32);
                std::memcpy(fr + 52, value.bytes, 32);
                if (!stor_sort.add(fr)) return std::unexpected(Error::kDbIo);
                ++rep.slots;
            }
        }
        if (cur.truncated()) return std::unexpected(Error::kBadSnapshot);
        if (slots_no_preimage != 0) {
            log_json("{\"import\":\"refused\",\"why\":\"slots without preimage\",\"missing\":" +
                     std::to_string(slots_no_preimage) + ",\"slots\":" + std::to_string(rep.slots + slots_no_preimage) +
                     "}");
            return std::unexpected(Error::kBadSnapshot);
        }
        if (auto ok = finish_owner(); !ok) return std::unexpected(ok.error());
        else if (!*ok) return rep;
        rep.node_rows += trie.rows_written();
        if (auto x = bt.commit(); !x) return std::unexpected(x.error());
        log_json("{\"import\":\"storage tries done\",\"slots\":" + std::to_string(rep.slots) +
                 ",\"rows\":" + std::to_string(trie.rows_written()) + "}");
    }

    // Storage roots by owner hash, to merge with the account stream (both in
    // keccak order): written to a file and pulled, as import_dump does.
    const auto sroot_path = opt.tmp_dir / "sroot_merged.bin";
    {
        std::FILE* f = std::fopen(sroot_path.c_str(), "wb");
        if (f == nullptr) return std::unexpected(Error::kDbIo);
        bool bad = false;
        auto r = sroot_sort.merge([&](const uint8_t* rec) {
            if (!bad && std::fwrite(rec, 1, kSrootRec, f) != kSrootRec) bad = true;
        });
        if (std::fclose(f) != 0) bad = true;
        if (!r || bad) return std::unexpected(Error::kDbIo);
    }

    // ---- the account trie, from ACCR ---------------------------------------
    ExternalSorter acct_sort{opt.tmp_dir / "acct", kFlatAcctRec, 20, opt.sort_buffer_bytes};
    bool storage_bound = true;  // every storage trie matches the account that owns it
    {
        BatchTxn bt{db, opt.txn_batch_rows};
        PreimageMap pre;
        auto writer = [&](const evmc::bytes32& o, std::span<const uint8_t> p, const evmc::bytes32& h, ByteView rlp) {
            auto t = bt.get();
            if (!t) return false;
            if (!db.put_node_at(**t, o, p, h, rlp, pre)) return false;
            LeafView leaf{};
            evmc::bytes32 key{};
            if (parse_leaf(rlp, leaf) && leaf_full_key(p, leaf, key)) pre.erase_account(key);
            return bt.tick().has_value();
        };
        BulkTrieBuilder trie{writer, evmc::bytes32{}};

        RecordReader sroots{sroot_path, kSrootRec};
        if (!sroots.ok()) return std::unexpected(Error::kDbIo);
        const uint8_t* sr = sroots.next();
        auto unbound = [&](const char* why, const evmc::bytes32& k) {
            log_json(std::string{"{\"import\":\"storage unbound\",\"why\":\""} + why + "\",\"key\":\"0x" + hex32(k) +
                     "\"}");
            storage_bound = false;
        };

        z6s::RecordCursor cur{in.body(*s_accr)};
        evmc::bytes32 last_key{};
        bool have_last = false, saw_complete = false;
        uint64_t accounts_no_preimage = 0;
        while (auto rec = cur.next()) {
            auto r = decode_range(*rec, /*storage=*/false);
            if (!r) return std::unexpected(Error::kBadSnapshot);
            if (auto pc = check_range(*r, hdr.state_root, allow_unproven); !pc.ok) {
                log_json("{\"import\":\"range rejected\",\"section\":\"ACCR\",\"why\":\"" + pc.why + "\"}");
                return std::unexpected(Error::kBadSnapshot);
            }
            ++rep.ranges_checked;
            if (r->complete) saw_complete = true;
            for (const auto& l : r->leaves) {
                if (have_last && cmp32(l.key, last_key) <= 0) return std::unexpected(Error::kBadSnapshot);
                last_key = l.key;
                have_last = true;
                const uint8_t* pa = prea.find(l.key);
                if (pa == nullptr) {
                    // Counted to the end of the section (the exporter counts
                    // the same leaves as addr_no_preimage in its metadata).
                    if (accounts_no_preimage++ == 0) {
                        log_json("{\"import\":\"account without preimage\",\"key\":\"0x" + hex32(l.key) + "\"}");
                    }
                    continue;
                }
                evmc::address addr{};
                std::memcpy(addr.bytes, pa + 32, 20);
                ::zilkworm::Account acc{};
                if (!decode_trie_account(ByteView{l.rlp.data(), l.rlp.size()}, acc)) {
                    return std::unexpected(Error::kBadSnapshot);
                }
                const AccountRow row = AccountRow::from_pod(acc);

                // Bind the storage tries: an owner with rows but no account,
                // an account whose root the rebuilt trie does not produce, a
                // root with no trie in the file -- each is a state the file
                // does not actually carry.
                while (sr != nullptr && std::memcmp(sr, l.key.bytes, 32) < 0) {
                    evmc::bytes32 k{};
                    std::memcpy(k.bytes, sr, 32);
                    unbound("storage trie without an account", k);
                    sr = sroots.next();
                }
                if (sr != nullptr && std::memcmp(sr, l.key.bytes, 32) == 0) {
                    if (std::memcmp(sr + 32, row.storage_root.bytes, 32) != 0) {
                        unbound("storage root differs from the account's", l.key);
                    }
                    sr = sroots.next();
                } else if (row.storage_root != ::silkworm::kEmptyRoot) {
                    unbound("account has storage the file lacks", l.key);
                }

                pre.add_account_hashed(l.key, addr);
                trie.add_leaf(l.key, ByteView{l.rlp.data(), l.rlp.size()});
                uint8_t fr[kFlatAcctRec];
                std::memcpy(fr, addr.bytes, 20);
                z6s::put_u64_le(row.nonce, fr + 20);
                intx::be::store(*reinterpret_cast<uint8_t(*)[32]>(fr + 28), row.balance);
                std::memcpy(fr + 60, row.code_hash.bytes, 32);
                std::memcpy(fr + 92, row.storage_root.bytes, 32);
                if (!acct_sort.add(fr)) return std::unexpected(Error::kDbIo);
                ++rep.accounts;
            }
        }
        if (cur.truncated()) return std::unexpected(Error::kBadSnapshot);
        if (accounts_no_preimage != 0) {
            log_json("{\"import\":\"refused\",\"why\":\"accounts without preimage\",\"missing\":" +
                     std::to_string(accounts_no_preimage) + ",\"accounts\":" +
                     std::to_string(rep.accounts + accounts_no_preimage) + ",\"prea\":" +
                     std::to_string(rep.preimages_addr) + "}");
            return std::unexpected(Error::kBadSnapshot);
        }
        while (sr != nullptr) {
            evmc::bytes32 k{};
            std::memcpy(k.bytes, sr, 32);
            unbound("storage trie without an account", k);
            sr = sroots.next();
        }
        if (!saw_complete) log_json("{\"import\":\"no account range is marked complete\"}");
        auto root = trie.finish();
        if (!root) return std::unexpected(root.error());
        rep.computed_root = *root;
        rep.node_rows += trie.rows_written();
        if (auto x = bt.commit(); !x) return std::unexpected(x.error());
        std::error_code ec;
        std::filesystem::remove(sroot_path, ec);
    }

    rep.root_ok = storage_bound && rep.computed_root == hdr.state_root;
    log_json(std::string{"{\"import\":\"trie done\",\"root_ok\":"} + (rep.root_ok ? "true" : "false") +
             ",\"storage_bound\":" + (storage_bound ? "true" : "false") + ",\"computed\":\"0x" +
             hex32(rep.computed_root) + "\",\"expected\":\"0x" + hex32(hdr.state_root) + "\"}");
    // No flat rows and no head unless the trie is the one the header names:
    // a store that cannot be trusted must not be reachable as a node's state.
    if (!rep.root_ok) return rep;

    // ---- flat tables, in key order -----------------------------------------
    {
        BatchTxn bt{db, opt.txn_batch_rows};
        bool bad = false;
        auto r = acct_sort.merge([&](const uint8_t* rec) {
            if (bad) return;
            evmc::address addr{};
            std::memcpy(addr.bytes, rec, 20);
            AccountRow row{};
            row.nonce = z6s::get_u64_le(rec + 20);
            row.balance = intx::be::load<intx::uint256>(*reinterpret_cast<const uint8_t(*)[32]>(rec + 28));
            std::memcpy(row.code_hash.bytes, rec + 60, 32);
            std::memcpy(row.storage_root.bytes, rec + 92, 32);
            auto t = bt.get();
            if (!t || !db.put_account(**t, addr, row) || !bt.tick()) bad = true;
        });
        if (!r || bad) return std::unexpected(Error::kDbIo);
        auto r2 = stor_sort.merge([&](const uint8_t* rec) {
            if (bad) return;
            evmc::address addr{};
            evmc::bytes32 slot{}, value{};
            std::memcpy(addr.bytes, rec, 20);
            std::memcpy(slot.bytes, rec + 20, 32);
            std::memcpy(value.bytes, rec + 52, 32);
            auto t = bt.get();
            if (!t || !db.put_storage(**t, addr, slot, value) || !bt.tick()) bad = true;
        });
        if (!r2 || bad) return std::unexpected(Error::kDbIo);
        if (auto x = bt.commit(); !x) return std::unexpected(x.error());
    }

    // ---- head -------------------------------------------------------------
    {
        auto txn = db.begin_write();
        if (!txn) return std::unexpected(txn.error());
        Meta m = db.get_meta(*txn);
        m.head = hdr.block_number;
        m.head_hash = hdr.block_hash;
        m.state_root = rep.computed_root;
        m.chain_id = hdr.chain_id;
        m.schema_version = 3;
        if (auto x = db.put_meta(*txn, m); !x) return std::unexpected(x.error());
        if (auto x = txn->commit(); !x) return std::unexpected(x.error());
    }
    rep.seconds = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
    return rep;
}

}  // namespace zilkworm::host::checkpoint

#endif  // HOST_EXEC
