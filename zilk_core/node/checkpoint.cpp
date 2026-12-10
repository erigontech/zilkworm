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
#include <atomic>
#include <bit>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <deque>
#include <functional>
#include <initializer_list>
#include <memory>
#include <mutex>
#include <queue>
#include <thread>
#include <unordered_map>

#include <unistd.h>

#include <mdbx.h>
#include <nlohmann/json.hpp>

#include <zilk_core/core/chain/config.hpp>
#include <zilk_core/core/common/util.hpp>
#include <zilk_core/core/rlp/decode.hpp>
#include <zilk_core/core/rlp/encode.hpp>
#include <zilk_core/core/trie_zz/mpt.hpp>
#include <zilk_core/core/trie_zz/rlp_sw.hpp>
#include <zilk_core/core/types/block.hpp>
#include <zilk_core/core/types_zz/account.hpp>
#include <zilk_core/node/extent_store.hpp>
#include <zilk_core/node/external_sort.hpp>
#include <zilk_core/node/leaf_stub.hpp>
#include <zilk_core/node/node_key.hpp>
#include <zilk_core/node/thread_pool.hpp>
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
        //! The 32-byte reference the parent holds for the row at stop_path,
        //! when the stop was that row (missing, or not the node it names): what
        //! a subtree rebuilt from elsewhere must hash to.
        bool has_stop_ref{false};
        std::array<uint8_t, 32> stop_ref{};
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
            // The proof: the rows to the first leaf, those to the last leaf
            // the first path did not already hold, then those read along
            // `from` (the filtered descent) that neither held. Root first. The
            // `from` rows are what lets a verifier that knows `from` prove
            // nothing lies in [from, first leaf) -- and, for a range with no
            // leaves, that nothing lies at or above `from` at all: they are
            // the rows that showed this walk there was nothing to emit.
            std::vector<ByteView> proof = first_seen_ ? first_rows_ : from_rows_;
            auto merge = [&](const std::vector<ByteView>& rows) {
                for (const auto& v : rows) {
                    const bool dup = std::any_of(proof.begin(), proof.end(), [&](const ByteView& p) {
                        return p.size() == v.size() && std::memcmp(p.data(), v.data(), v.size()) == 0;
                    });
                    if (!dup) proof.push_back(v);
                }
            };
            if (first_seen_) {
                merge(last_rows_);
                merge(from_rows_);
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
            const auto keep_ref = [&] {
                if (ref == nullptr) return;
                res_.has_stop_ref = true;
                std::memcpy(res_.stop_ref.data(), ref, 32);
            };
            if (!raw || raw->size() < kRowHash) {
                stop("row missing", path);
                keep_ref();
                return std::nullopt;
            }
            if (ref != nullptr && std::memcmp(raw->data(), ref, kRowHash) != 0) {
                stop(path.empty() ? "root row hash differs from the expected root" : "row hash contradicts its parent",
                     path);
                keep_ref();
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
            // The filtered descent is a single chain (one child per branch
            // has `from`'s nibble), so the last snapshot is its deepest row.
            if (filter) from_rows_ = rows_;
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
        std::vector<ByteView> from_rows_;  //!< the rows to the deepest node on `from`'s path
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

    //! The storage pass's one writer: a thread that owns the write
    //! transactions (mdbx binds one to the thread that began it) and applies
    //! what the pass hands it, in order -- an owner's address, then the rows
    //! of its trie, each already `fp ‖ payload`. The pass hashes, stubs and
    //! verifies on its own threads meanwhile, and the writer, which is what
    //! bounds the pass, does nothing but the puts. Batches go through a
    //! bounded queue, so the rows in flight stay a few MB.
    class StorageWriter {
      public:
        StorageWriter(HostDb& db, size_t txn_batch_rows) : db_{db}, txn_batch_{txn_batch_rows} {
            cur_.reserve(kBatchBytes + 256);
            thread_ = std::thread([this] { run_(); });
        }
        //! A writer not finished (an early return of the pass) is stopped:
        //! what it has not applied is dropped and its open transaction
        //! aborted, as the serial pass's BatchTxn would have been.
        ~StorageWriter() {
            if (thread_.joinable()) {
                {
                    std::lock_guard lk{m_};
                    abort_ = true;
                    closed_ = true;
                }
                cv_.notify_all();
                thread_.join();
            }
        }
        StorageWriter(const StorageWriter&) = delete;
        StorageWriter& operator=(const StorageWriter&) = delete;

        //! False once the writer has failed: the caller stops producing.
        bool ok() const noexcept { return !failed_.load(std::memory_order_relaxed); }

        bool owner(const evmc::bytes32& owner, const evmc::address& addr) {
            cur_.push_back(kOwner);
            cur_.insert(cur_.end(), owner.bytes, owner.bytes + 32);
            cur_.insert(cur_.end(), addr.bytes, addr.bytes + 20);
            return maybe_flush_();
        }
        bool row(const evmc::bytes32& owner, std::span<const uint8_t> path, const evmc::bytes32& h, ByteView payload) {
            cur_.push_back(kRow);
            cur_.insert(cur_.end(), owner.bytes, owner.bytes + 32);
            cur_.push_back(static_cast<uint8_t>(path.size()));
            cur_.insert(cur_.end(), path.begin(), path.end());
            const uint32_t len = static_cast<uint32_t>(kRowHash + payload.size());
            cur_.insert(cur_.end(), reinterpret_cast<const uint8_t*>(&len), reinterpret_cast<const uint8_t*>(&len) + 4);
            cur_.insert(cur_.end(), h.bytes, h.bytes + kRowHash);
            cur_.insert(cur_.end(), payload.begin(), payload.end());
            return maybe_flush_();
        }

        //! Everything handed over applied and committed; the writer's error
        //! otherwise. The thread is joined either way.
        Result<void> finish() {
            if (ok()) push_(std::move(cur_));
            {
                std::lock_guard lk{m_};
                closed_ = true;
            }
            cv_.notify_all();
            thread_.join();
            if (!ok()) return std::unexpected(error_);
            return {};
        }

      private:
        static constexpr uint8_t kOwner = 1, kRow = 2;
        static constexpr size_t kBatchBytes = 4u << 20;
        static constexpr size_t kQueued = 4;

        bool maybe_flush_() {
            if (cur_.size() >= kBatchBytes) {
                push_(std::move(cur_));
                cur_ = take_free_();
            }
            return ok();
        }
        void push_(std::vector<uint8_t>&& b) {
            if (b.empty()) return;
            std::unique_lock lk{m_};
            cv_.wait(lk, [&] { return q_.size() < kQueued || abort_ || !ok(); });
            if (abort_ || !ok()) return;
            q_.push_back(std::move(b));
            cv_.notify_all();
        }
        std::vector<uint8_t> take_free_() {
            std::lock_guard lk{m_};
            std::vector<uint8_t> b;
            if (!free_.empty()) {
                b = std::move(free_.back());
                free_.pop_back();
            }
            b.clear();
            b.reserve(kBatchBytes + 256);
            return b;
        }
        void fail_(Error e) {
            {
                std::lock_guard lk{m_};
                error_ = e;
                failed_.store(true, std::memory_order_relaxed);
            }
            cv_.notify_all();
        }

        Result<void> apply_(BatchTxn& bt, const std::vector<uint8_t>& b) {
            size_t pos = 0;
            while (pos < b.size()) {
                const uint8_t tag = b[pos++];
                evmc::bytes32 owner{};
                std::memcpy(owner.bytes, b.data() + pos, 32);
                pos += 32;
                auto t = bt.get();
                if (!t) return std::unexpected(t.error());
                if (tag == kOwner) {
                    evmc::address a{};
                    std::memcpy(a.bytes, b.data() + pos, 20);
                    pos += 20;
                    if (!db_.put_owner(**t, a)) return std::unexpected(Error::kDbIo);  // its id, in file order
                } else {
                    const size_t plen = b[pos++];
                    const std::span<const uint8_t> path{b.data() + pos, plen};
                    pos += plen;
                    uint32_t len = 0;
                    std::memcpy(&len, b.data() + pos, 4);
                    pos += 4;
                    if (!db_.put_node_row_raw(**t, owner, path, ByteView{b.data() + pos, len})) {
                        return std::unexpected(Error::kDbIo);
                    }
                    pos += len;
                }
                if (auto x = bt.tick(); !x) return std::unexpected(x.error());
            }
            return {};
        }

        void run_() {
            BatchTxn bt{db_, txn_batch_};
            for (;;) {
                std::vector<uint8_t> b;
                {
                    std::unique_lock lk{m_};
                    cv_.wait(lk, [&] { return !q_.empty() || closed_; });
                    if (abort_) return;  // bt aborts what it holds
                    if (q_.empty()) break;
                    b = std::move(q_.front());
                    q_.pop_front();
                    cv_.notify_all();
                }
                if (auto x = apply_(bt, b); !x) {
                    fail_(x.error());
                    return;
                }
                std::lock_guard lk{m_};
                if (free_.size() < kQueued) free_.push_back(std::move(b));
            }
            if (auto x = bt.commit(); !x) fail_(x.error());
        }

        HostDb& db_;
        size_t txn_batch_;
        std::vector<uint8_t> cur_;
        std::thread thread_;
        std::mutex m_;
        std::condition_variable cv_;
        std::deque<std::vector<uint8_t>> q_;
        std::vector<std::vector<uint8_t>> free_;
        bool closed_{false}, abort_{false};
        std::atomic<bool> failed_{false};
        Error error_{Error::kDbIo};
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
    //! Fill target of a freshly built extent, z6m_dbcopy's --extent-fill
    //! default: room to grow before the first move to a larger class.
    constexpr double kExtentBuildFill = 0.85;
    //! Depths the region can be split at: 16^k directory entries of 8 bytes,
    //! 128 MB at k = 6.
    constexpr uint8_t kExtentKMax = 6;

    void log_json(const std::string& s) { sys_println(s); }

    // ---------------------------------------------------------------- chunked export

    //! One file of a chunked export, as manifest.json lists it.
    struct ChunkEntry {
        std::string kind;
        std::string path;  //!< file name, relative to the directory
        uint32_t index{0};
        uint64_t bytes{0};
        uint64_t records{0};
        std::array<uint8_t, 32> sha256{};
        std::optional<evmc::bytes32> first_key, last_key;      //!< first/last leaf key (ACCR/STRR), record key (CODE/PREA/PRES)
        std::optional<evmc::bytes32> first_owner, last_owner;  //!< STRR only: the owner of the first/last record
    };

    //! What every section of a chunked export shares.
    struct ChunkPlan {
        std::filesystem::path dir;
        uint64_t chunk_bytes{0};
        std::vector<ChunkEntry>* manifest{nullptr};
        z6s::Header hdr{};
        std::string generated_at;
    };

    constexpr const char* kChunkFormat = "z6s-chunks/1";
    //! Room left under the chunk budget for what close() appends after the
    //! last record: the metadata JSON (~150 bytes) and the 8-byte padding.
    constexpr uint64_t kChunkSlack = 4096;

    const char* chunk_stem(std::string_view kind) {
        if (kind == z6s::kind::kAcctRange) return "accounts";
        if (kind == z6s::kind::kStorRange) return "storage";
        if (kind == z6s::kind::kCode) return "code";
        if (kind == z6s::kind::kPreimAddr) return "preimages-addr";
        if (kind == z6s::kind::kPreimSlot) return "preimages-slot";
        if (kind == z6s::kind::kHdrs) return "headers";
        return "section";
    }

    std::string chunk_name(std::string_view kind, uint32_t index) {
        char buf[64];
        std::snprintf(buf, sizeof buf, "%s-%04u.z6s", chunk_stem(kind), index);
        return buf;
    }

    //! One section of the export, written either into the shared single-file
    //! Writer (no rotation) or into a sequence of one-section chunk files
    //! recreated per chunk. A record is never split: the rotation check runs
    //! BEFORE a write and never on an empty chunk, so a chunk overshoots the
    //! budget by at most one record.
    class SectionOut {
      public:
        //! Single-file mode: the section goes into `shared`.
        SectionOut(z6s::Writer& shared, std::string_view kind) : w_{&shared}, kind_{kind} {}
        //! Chunk mode: a file per chunk under the plan; `rotate` false means
        //! one file no matter the size (HDRS).
        SectionOut(ChunkPlan& plan, std::string_view kind, bool rotate = true)
            : plan_{&plan}, kind_{kind}, rotate_{rotate} {}

        Result<void> begin() {
            if (plan_ == nullptr) return w_->begin_section(kind_);
            return open_chunk_();
        }

        //! A framed record (RecordCursor's len ‖ bytes); the keys and the
        //! owner, when given, land in the chunk's manifest entry.
        Result<void> put_record(std::span<const uint8_t> rec, const evmc::bytes32* first_key,
                                const evmc::bytes32* last_key, const evmc::bytes32* owner) {
            if (auto r = before_write_(4 + rec.size()); !r) return r;
            z6s::put_record(*w_, rec);
            note_(first_key, last_key, owner);
            return check_();
        }
        //! Raw bytes of a fixed-layout section (CODE, PREA, PRES, HDRS).
        Result<void> put_raw(std::span<const uint8_t> bytes, const evmc::bytes32* key) {
            if (auto r = before_write_(bytes.size()); !r) return r;
            w_->put(bytes);
            note_(key, key, nullptr);
            return check_();
        }

        //! `count` is what the single-file section records (today's count);
        //! a chunk records its own.
        Result<void> end(uint64_t count) {
            if (plan_ == nullptr) return w_->end_section(count);
            return close_chunk_();
        }
        //! Chunk files this section closed; 0 in single-file mode (the one file is the caller's).
        uint64_t files() const noexcept { return plan_ == nullptr ? 0 : files_; }

      private:
        Result<void> check_() { return w_->ok() ? Result<void>{} : std::unexpected(Error::kDbIo); }

        void note_(const evmc::bytes32* first_key, const evmc::bytes32* last_key, const evmc::bytes32* owner) {
            if (plan_ == nullptr) return;
            if (first_key != nullptr && !cur_.first_key) cur_.first_key = *first_key;
            if (last_key != nullptr) cur_.last_key = *last_key;
            if (owner != nullptr) {
                if (!cur_.first_owner) cur_.first_owner = *owner;
                cur_.last_owner = *owner;
            }
            ++cur_.records;
        }

        Result<void> before_write_(size_t need) {
            if (plan_ == nullptr || !rotate_ || cur_.records == 0) return {};
            if (w_->bytes_written() + need + kChunkSlack <= plan_->chunk_bytes) return {};
            if (auto r = close_chunk_(); !r) return r;
            return open_chunk_();
        }

        Result<void> open_chunk_() {
            cur_ = ChunkEntry{};
            cur_.kind = std::string{kind_};
            cur_.index = next_index_++;
            cur_.path = chunk_name(kind_, cur_.index);
            own_ = std::make_unique<z6s::Writer>();
            w_ = own_.get();
            if (auto r = w_->open(plan_->dir / cur_.path, plan_->hdr); !r) return r;
            return w_->begin_section(kind_);
        }

        Result<void> close_chunk_() {
            if (auto r = w_->end_section(cur_.records); !r) return r;
            nlohmann::json j;
            j["producer"] = "z6m export_checkpoint";
            j["generated_at"] = plan_->generated_at;
            j["chunk"] = {{"format", kChunkFormat}, {"kind", cur_.kind}, {"index", cur_.index}};
            if (auto r = w_->close(j.dump()); !r) return r;
            cur_.bytes = w_->bytes_written();
            own_.reset();
            w_ = nullptr;
            // Hashed by re-reading: close() patched the header at offset 0 last.
            auto sha = z6s::sha256_file(plan_->dir / cur_.path);
            if (!sha) return std::unexpected(sha.error());
            cur_.sha256 = *sha;
            log_json("{\"export\":\"chunk\",\"kind\":\"" + cur_.kind + "\",\"index\":" + std::to_string(cur_.index) +
                     ",\"path\":\"" + cur_.path + "\",\"bytes\":" + std::to_string(cur_.bytes) +
                     ",\"records\":" + std::to_string(cur_.records) + "}");
            plan_->manifest->push_back(cur_);
            ++files_;
            return {};
        }

        ChunkPlan* plan_{nullptr};
        z6s::Writer* w_{nullptr};
        std::unique_ptr<z6s::Writer> own_;
        std::string_view kind_;
        bool rotate_{true};
        uint32_t next_index_{0};
        uint64_t files_{0};
        ChunkEntry cur_;
    };

    nlohmann::json chunk_entry_json(const ChunkEntry& e) {
        nlohmann::json f;
        f["kind"] = e.kind;
        f["index"] = e.index;
        f["path"] = e.path;
        f["bytes"] = e.bytes;
        f["sha256"] = ::silkworm::to_hex(ByteView{e.sha256.data(), 32});
        f["records"] = e.records;
        auto key = [](const std::optional<evmc::bytes32>& k) {
            return k ? nlohmann::json("0x" + hex32(*k)) : nlohmann::json(nullptr);
        };
        f["first_key"] = key(e.first_key);
        f["last_key"] = key(e.last_key);
        f["first_owner"] = key(e.first_owner);
        f["last_owner"] = key(e.last_owner);
        return f;
    }

    //! manifest.json, written to a sibling .tmp, synced and renamed into place.
    Result<void> write_manifest(const std::filesystem::path& dir, const nlohmann::json& j) {
        const auto tmp = dir / "manifest.json.tmp";
        const auto text = j.dump(2);
        std::FILE* f = std::fopen(tmp.c_str(), "wb");
        if (f == nullptr) return std::unexpected(Error::kDbIo);
        bool ok = std::fwrite(text.data(), 1, text.size(), f) == text.size();
        ok = ok && std::fputc('\n', f) != EOF;
        ok = ok && std::fflush(f) == 0 && ::fsync(::fileno(f)) == 0;
        ok = std::fclose(f) == 0 && ok;
        if (!ok) return std::unexpected(Error::kDbIo);
        std::error_code ec;
        std::filesystem::rename(tmp, dir / "manifest.json", ec);
        if (ec) return std::unexpected(Error::kDbIo);
        return {};
    }

    // ---------------------------------------------------------------- chunked import

    //! The checkpoint as the importer reads it: one container, or a chunk
    //! directory through its manifest. Either way the six section kinds map
    //! to their bodies in file order, so the loops below are the same code.
    struct Source {
        z6s::Header hdr{};
        nlohmann::json meta;  //!< the export's metadata object
        std::vector<std::unique_ptr<z6s::Reader>> readers;
        std::map<std::string, std::vector<std::span<const uint8_t>>, std::less<>> bodies;
        uint64_t files{0}, bytes{0};

        const std::vector<std::span<const uint8_t>>& of(std::string_view kind) const {
            static const std::vector<std::span<const uint8_t>> none;
            const auto it = bodies.find(kind);
            return it == bodies.end() ? none : it->second;
        }

        static Result<Source> open_single(const std::filesystem::path& path);
        static Result<Source> open_dir(const std::filesystem::path& dir);
    };

    constexpr std::string_view kSectionKinds[] = {z6s::kind::kAcctRange, z6s::kind::kStorRange, z6s::kind::kCode,
                                                  z6s::kind::kPreimAddr, z6s::kind::kPreimSlot, z6s::kind::kHdrs};

    Result<Source> Source::open_single(const std::filesystem::path& path) {
        Source src;
        auto in = std::make_unique<z6s::Reader>();
        if (auto r = in->open(path); !r) return std::unexpected(r.error());
        src.hdr = in->header();
        if (!src.hdr.is_checkpoint()) return std::unexpected(Error::kBadSnapshot);  // a diff is not a state
        if (auto bad = in->verify_all()) {
            log_json("{\"import\":\"section checksum failed\",\"kind\":\"" + *bad + "\"}");
            return std::unexpected(Error::kBadSnapshot);
        }
        try {
            src.meta = nlohmann::json::parse(in->metadata());
            if (src.meta.contains("chunk")) {
                log_json("{\"import\":\"refused\",\"why\":\"a chunk of a chunked export; import its directory\",\"path\":\"" +
                         path.string() + "\"}");
                return std::unexpected(Error::kBadSnapshot);
            }
            if (src.meta.value("bounded", false)) {
                log_json("{\"import\":\"refused\",\"why\":\"bounded export\"}");
                return std::unexpected(Error::kBadSnapshot);
            }
        } catch (...) {
            return std::unexpected(Error::kBadSnapshot);
        }
        for (const auto kind : kSectionKinds) {
            const z6s::SectionEntry* e = in->find(kind);
            if (e == nullptr) return std::unexpected(Error::kBadSnapshot);
            src.bodies[std::string{kind}].push_back(in->body(*e));
        }
        src.files = 1;
        src.bytes = in->file_size();
        src.readers.push_back(std::move(in));
        return src;
    }

    std::optional<evmc::bytes32> key_from_json(const nlohmann::json& v, bool& bad) {
        if (v.is_null()) return std::nullopt;
        if (!v.is_string()) {
            bad = true;
            return std::nullopt;
        }
        const auto raw = ::silkworm::from_hex(v.get<std::string>());
        if (!raw || raw->size() != 32) {
            bad = true;
            return std::nullopt;
        }
        evmc::bytes32 k{};
        std::memcpy(k.bytes, raw->data(), 32);
        return k;
    }

    bool same_header(const z6s::Header& a, const z6s::Header& b) {
        return a.magic == b.magic && a.flags == b.flags && a.chain_id == b.chain_id &&
               a.block_number == b.block_number && a.from_block == b.from_block && a.timestamp == b.timestamp &&
               a.block_hash == b.block_hash && a.state_root == b.state_root;
    }

    Result<Source> Source::open_dir(const std::filesystem::path& dir) {
        auto refuse = [&](const std::string& why, const std::string& path = {}) -> std::unexpected<Error> {
            log_json("{\"import\":\"refused\",\"why\":\"" + why + "\",\"dir\":\"" + dir.string() + "\"" +
                     (path.empty() ? std::string{} : ",\"path\":\"" + path + "\"") + "}");
            return std::unexpected(Error::kBadSnapshot);
        };
        // The manifest and the cheap checks first: shape, names, sizes.
        nlohmann::json man;
        {
            std::FILE* f = std::fopen((dir / "manifest.json").c_str(), "rb");
            if (f == nullptr) return refuse("no manifest.json");
            std::string text;
            char buf[1 << 16];
            for (;;) {
                const size_t got = std::fread(buf, 1, sizeof buf, f);
                text.append(buf, got);
                if (got < sizeof buf) break;
            }
            std::fclose(f);
            try {
                man = nlohmann::json::parse(text);
            } catch (...) {
                return refuse("manifest.json is not JSON");
            }
        }
        Source src;
        std::map<std::string, std::vector<ChunkEntry>> by_kind;
        try {
            if (man.value("format", "") != kChunkFormat) return refuse("not a z6s-chunks/1 manifest");
            src.meta = man.at("meta");
            if (!src.meta.is_object()) return refuse("manifest meta is not an object");
            if (src.meta.value("bounded", false)) return refuse("bounded export");
            for (const auto& f : man.at("files")) {
                ChunkEntry e;
                e.kind = f.at("kind").get<std::string>();
                e.index = f.at("index").get<uint32_t>();
                e.path = f.at("path").get<std::string>();
                e.bytes = f.at("bytes").get<uint64_t>();
                e.records = f.at("records").get<uint64_t>();
                const auto sha = ::silkworm::from_hex(f.at("sha256").get<std::string>());
                if (!sha || sha->size() != 32) return refuse("bad sha256 in manifest", e.path);
                std::memcpy(e.sha256.data(), sha->data(), 32);
                bool bad = false;
                e.first_key = key_from_json(f.value("first_key", nlohmann::json(nullptr)), bad);
                e.last_key = key_from_json(f.value("last_key", nlohmann::json(nullptr)), bad);
                e.first_owner = key_from_json(f.value("first_owner", nlohmann::json(nullptr)), bad);
                e.last_owner = key_from_json(f.value("last_owner", nlohmann::json(nullptr)), bad);
                if (bad) return refuse("bad key in manifest", e.path);
                by_kind[e.kind].push_back(std::move(e));
            }
        } catch (...) {
            return refuse("manifest.json is malformed");
        }
        for (const auto kind : kSectionKinds) {
            auto it = by_kind.find(std::string{kind});
            if (it == by_kind.end() || it->second.empty()) return refuse("section kind missing", std::string{kind});
            auto& files = it->second;
            std::sort(files.begin(), files.end(), [](const auto& a, const auto& b) { return a.index < b.index; });
            for (size_t i = 0; i < files.size(); ++i) {
                const ChunkEntry& e = files[i];
                // Contiguous from 0 and named exactly: the name check is also
                // the path check (nothing with a separator passes it).
                if (e.index != i) return refuse("chunk indices not contiguous", std::string{kind});
                if (e.path != chunk_name(kind, e.index)) return refuse("chunk path is not its name", e.path);
                std::error_code ec;
                const auto size = std::filesystem::file_size(dir / e.path, ec);
                if (ec) return refuse("chunk file missing", e.path);
                if (size != e.bytes) return refuse("chunk file size differs from the manifest", e.path);
            }
        }
        if (by_kind.size() != std::size(kSectionKinds)) return refuse("unknown section kind in manifest");

        // Then each file: the header, the one section, the chunk's own
        // metadata, and one pass that checks the whole-file and the section
        // hash together.
        bool have_ref = false;
        for (const auto kind : kSectionKinds) {
            const auto& files = by_kind[std::string{kind}];
            for (size_t i = 0; i < files.size(); ++i) {
                const ChunkEntry& e = files[i];
                auto rd = std::make_unique<z6s::Reader>();
                if (auto r = rd->open(dir / e.path); !r) return refuse("chunk file does not open", e.path);
                if (!rd->header().is_checkpoint()) return refuse("chunk is not a checkpoint", e.path);
                if (!have_ref) {
                    src.hdr = rd->header();
                    have_ref = true;
                } else if (!same_header(src.hdr, rd->header())) {
                    return refuse("chunk header differs from the first file's", e.path);
                }
                if (rd->sections().size() != 1 || rd->sections()[0].kind_view() != kind) {
                    return refuse("chunk does not hold exactly its one section", e.path);
                }
                const z6s::SectionEntry& s = rd->sections()[0];
                if (s.count != e.records) return refuse("chunk record count differs from the manifest", e.path);
                try {
                    const auto cm = nlohmann::json::parse(rd->metadata());
                    const auto& c = cm.at("chunk");
                    if (c.value("format", "") != kChunkFormat || c.value("kind", "") != kind ||
                        c.value("index", uint32_t{0xffffffff}) != e.index) {
                        return refuse("chunk metadata does not match the manifest", e.path);
                    }
                } catch (...) {
                    return refuse("chunk metadata is malformed", e.path);
                }
                if (!rd->verify_file(e.sha256)) {
                    log_json("{\"import\":\"checksum failed\",\"path\":\"" + e.path + "\"}");
                    return std::unexpected(Error::kBadSnapshot);
                }
                const auto body = rd->body(s);
                if (kind == z6s::kind::kPreimAddr || kind == z6s::kind::kPreimSlot) {
                    // The lookups are routed by the manifest's first/last
                    // keys, so they must be the records' own.
                    const size_t rec = kind == z6s::kind::kPreimAddr ? kPreaRec : kPresRec;
                    if (body.size() % rec != 0) return refuse("preimage section size is not a record multiple", e.path);
                    const size_t n = body.size() / rec;
                    if (n != e.records) return refuse("preimage record count differs from the manifest", e.path);
                    if (n == 0) {
                        if (e.first_key || e.last_key) return refuse("keys listed for an empty chunk", e.path);
                    } else {
                        if (!e.first_key || !e.last_key || std::memcmp(e.first_key->bytes, body.data(), 32) != 0 ||
                            std::memcmp(e.last_key->bytes, body.data() + (n - 1) * rec, 32) != 0) {
                            return refuse("manifest keys are not the chunk's first and last", e.path);
                        }
                    }
                }
                if (kind == z6s::kind::kAcctRange && i > 0) {
                    const ChunkEntry& prev = files[i - 1];
                    if (prev.last_key && e.first_key && cmp32(*prev.last_key, *e.first_key) >= 0) {
                        return refuse("account chunks out of key order", e.path);
                    }
                }
                src.bodies[std::string{kind}].push_back(body);
                src.bytes += rd->file_size();
                ++src.files;
                src.readers.push_back(std::move(rd));
            }
        }
        log_json("{\"import\":\"chunks\",\"files\":" + std::to_string(src.files) + ",\"bytes\":" + std::to_string(src.bytes) +
                 "}");
        return src;
    }

    //! A sorted fixed-width section split across files (PREA, PRES as
    //! chunked), each file's key span known from its records. find() keeps a
    //! file index that advances with an ascending stream of keys and restarts
    //! by a search over the last keys when a key falls back; find_any() is
    //! the search plus one binary search. Single-file mode is the one-body
    //! case, so the import loops are the same in both.
    class MultiSorted {
      public:
        MultiSorted(const std::vector<std::span<const uint8_t>>& bodies, size_t rec) {
            for (const auto b : bodies) {
                SortedSection s{b, rec};
                if (!s.well_formed()) {
                    ok_ = false;
                    return;
                }
                n_ += s.size();
                if (s.size() == 0) continue;  // an empty chunk has no span to route by
                Part p{s, {}, {}};
                std::memcpy(p.first.bytes, b.data(), 32);
                std::memcpy(p.last.bytes, b.data() + (s.size() - 1) * rec, 32);
                parts_.push_back(p);
            }
        }
        bool well_formed() const noexcept { return ok_; }
        size_t size() const noexcept { return n_; }

        const uint8_t* find(const evmc::bytes32& key) {
            if (parts_.empty()) return nullptr;
            if (cmp32(key, parts_[idx_].first) < 0) {
                idx_ = std::min(seek_(key), parts_.size() - 1);
            } else {
                while (idx_ + 1 < parts_.size() && cmp32(key, parts_[idx_].last) > 0) ++idx_;
            }
            return parts_[idx_].sec.find(key);
        }
        const uint8_t* find_any(const evmc::bytes32& key) const {
            const size_t i = seek_(key);
            return i < parts_.size() ? parts_[i].sec.find_any(key) : nullptr;
        }

      private:
        struct Part {
            SortedSection sec;
            evmc::bytes32 first, last;
        };
        //! The first part whose last key is >= key (inclusive: a key that IS
        //! a part's last key lands in that part).
        size_t seek_(const evmc::bytes32& key) const {
            return static_cast<size_t>(
                std::partition_point(parts_.begin(), parts_.end(),
                                     [&](const Part& p) { return cmp32(p.last, key) < 0; }) -
                parts_.begin());
        }
        std::vector<Part> parts_;
        size_t n_{0};
        size_t idx_{0};
        bool ok_{true};
    };

    //! RecordCursor across the bodies of one kind in file order: the next
    //! body when one ends cleanly, a stop when one is truncated.
    class ChunkCursor {
      public:
        explicit ChunkCursor(const std::vector<std::span<const uint8_t>>& bodies) : bodies_{bodies} {
            if (!bodies_.empty()) cur_.emplace(bodies_[0]);
        }
        std::optional<std::span<const uint8_t>> next() noexcept {
            while (cur_) {
                if (auto r = cur_->next()) return r;
                if (cur_->truncated()) return std::nullopt;
                if (++idx_ >= bodies_.size()) {
                    cur_.reset();
                    return std::nullopt;
                }
                cur_.emplace(bodies_[idx_]);
            }
            return std::nullopt;
        }
        bool truncated() const noexcept { return cur_ && cur_->truncated(); }
        size_t file() const noexcept { return idx_; }

      private:
        const std::vector<std::span<const uint8_t>>& bodies_;
        size_t idx_{0};
        std::optional<z6s::RecordCursor> cur_;
    };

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
        // The leaf is encoded again (RangeBuilder::build, zilkworm's encode_leaf) into a fixed buffer that holds
        // any leaf a trie can have: a value longer than that is refused here, not written past the buffer.
        if (len > ::zilkworm::kMaxLeafValueSize) return std::nullopt;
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

// ---------------------------------------------------------------- check_range / verify_range

namespace {

    struct HashKey {
        size_t operator()(const evmc::bytes32& h) const noexcept {
            size_t v = 0;
            std::memcpy(&v, h.bytes, sizeof v);
            return v;
        }
    };
    using ProofIndex = std::unordered_map<evmc::bytes32, size_t, HashKey>;

    ProofIndex index_proof(const std::vector<Bytes>& proof) {
        ProofIndex by_hash;
        by_hash.reserve(proof.size());
        for (size_t i = 0; i < proof.size(); ++i) {
            by_hash.emplace(keccak_of(ByteView{proof[i].data(), proof[i].size()}), i);
        }
        return by_hash;
    }

    enum class Resolve : uint8_t { kOk, kMissing, kMalformed };

    //! Resolve a child reference against the proof: a 32-byte hash through
    //! `by_hash` (so the node used is, by construction, the one its parent
    //! names), an embedded node in place -- copied into `emb`, because it
    //! lives in a decoded parent the caller is about to discard.
    Resolve resolve_ref(const std::vector<Bytes>& proof, const ProofIndex& by_hash, ByteView ref,
                        std::array<uint8_t, 32>& emb, ByteView& node) {
        if (ref.size() == 32) {
            evmc::bytes32 h{};
            std::memcpy(h.bytes, ref.data(), 32);
            const auto it = by_hash.find(h);
            if (it == by_hash.end()) return Resolve::kMissing;
            node = ByteView{proof[it->second].data(), proof[it->second].size()};
            return Resolve::kOk;
        }
        if (ref.empty() || ref.size() > emb.size()) return Resolve::kMalformed;
        std::memcpy(emb.data(), ref.data(), ref.size());
        node = ByteView{emb.data(), ref.size()};
        return Resolve::kOk;
    }

    //! A sibling reference seen while following a boundary path: the trie
    //! position it roots and the reference its branch holds for it, a
    //! 32-byte hash or an embedded node's RLP. It stands for a whole subtree
    //! outside the range.
    struct SiblingRef {
        std::array<uint8_t, 64> path{};
        uint8_t len{0};
        Bytes ref;
    };

    enum class Side : uint8_t { kLeft, kRight };

    //! Follow `leaf.key` from proof[0] down, resolving every hash reference
    //! through `by_hash` and the embedded ones in place, to a leaf whose path
    //! completes the key and whose value is the leaf's. With `out`, collect
    //! the sibling references on `side` of the path: the children of each
    //! branch at nibbles below (left) or above (right) the key's. Empty on
    //! success; else why the leaf is not reached.
    std::string follow(const std::vector<Bytes>& proof, const ProofIndex& by_hash, const Leaf& leaf,
                       Side side = Side::kLeft, std::vector<SiblingRef>* out = nullptr) {
        const auto nibs = ::zilkworm::nibbles64::from_bytes32(leaf.key);
        ByteView node{proof[0].data(), proof[0].size()};
        size_t depth = 0;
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
                    if (out != nullptr) {
                        for (unsigned c = 0; c < 16; ++c) {
                            if (side == Side::kLeft ? c >= nib : c <= nib) continue;
                            if ((n.br.mask & (1u << c)) == 0 || n.br.child_len[c] == 0) continue;
                            SiblingRef s{};
                            std::memcpy(s.path.data(), nibs.nib.data(), depth);
                            s.path[depth] = static_cast<uint8_t>(c);
                            s.len = static_cast<uint8_t>(depth + 1);
                            const ByteView ref = branch_child(n.br, c);
                            s.ref.assign(ref.begin(), ref.end());  // the node goes out of scope below
                            out->push_back(std::move(s));
                        }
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
            switch (resolve_ref(proof, by_hash, next, emb, node)) {
                case Resolve::kOk: break;
                case Resolve::kMissing: return "proof node missing at depth " + std::to_string(depth);
                case Resolve::kMalformed: return "malformed embedded node at depth " + std::to_string(depth);
            }
        }
        return "proof path too deep";
    }

    // ---- the reconstruction ----
    // As geth's trie.VerifyRangeProof: the trie is rebuilt from the range's leaves plus one opaque reference per subtree outside the range (the
    // sibling references on the two boundary paths), encoded bottom-up with rlp_sw.hpp's encoders, and must hash to the expected root, so the root
    // pins every node inside the range.

    //! One item of the rebuilt trie at a nibble path: a leaf of the range
    //! (its value RLP) or a sibling reference (hash or embedded RLP).
    struct Item {
        std::array<uint8_t, 64> path{};
        uint8_t len{0};
        bool leaf{false};
        ByteView data{};  //!< into the Range or a SiblingRef, both of which outlive the build
    };

    int item_cmp(const Item& a, const Item& b) noexcept {
        const int c = std::memcmp(a.path.data(), b.path.data(), std::min(a.len, b.len));
        if (c != 0) return c;
        return a.len < b.len ? -1 : (a.len > b.len ? 1 : 0);
    }

    //! A rebuilt node as its parent sees it: the RLP this build encoded, or
    //! the opaque reference the proof supplied for it.
    struct Built {
        Bytes bytes;
        bool opaque{false};
    };

    //! The reference a parent holds for a node: the RLP itself when under 32
    //! bytes (embedded), else its keccak; an opaque reference as given.
    Bytes ref_of(const Built& b) {
        if (b.opaque || b.bytes.size() < 32) return b.bytes;
        const auto h = keccak_of(ByteView{b.bytes.data(), b.bytes.size()});
        return Bytes{h.bytes, h.bytes + 32};
    }

    class RangeBuilder {
      public:
        //! `items` sorted by item_cmp, no two equal.
        explicit RangeBuilder(std::span<const Item> items) : items_{items} {}

        //! The node over items [b, e), which all share their first `depth`
        //! nibbles. False, with why(), on input no trie can hold.
        bool build(size_t b, size_t e, size_t depth, Built& out) {
            const Item& first = items_[b];
            if (e - b == 1) {
                if (first.leaf) {
                    ::zilkworm::LeafNode l{};
                    l.path.len = static_cast<uint8_t>(64 - depth);
                    std::memcpy(l.path.nib.data(), first.path.data() + depth, l.path.len);
                    l.value = first.data;
                    out.bytes = ::zilkworm::encode_leaf(l);
                    out.opaque = false;
                    return true;
                }
                if (first.len == depth) {
                    out.bytes.assign(first.data.begin(), first.data.end());
                    out.opaque = true;
                    return true;
                }
                // A lone reference below a branch position. An honest trie
                // has no branch with one child, so this is an extension over
                // it; encoded as such, and the root decides.
                ::zilkworm::ExtensionNode x{};
                x.path.len = static_cast<uint8_t>(first.len - depth);
                std::memcpy(x.path.nib.data(), first.path.data() + depth, x.path.len);
                x.set_child(first.data);
                out.bytes = ::zilkworm::encode_ext(x);
                out.opaque = false;
                return true;
            }
            // The group's common prefix beyond `depth`: in sorted order the
            // first and last items are the extremes, so theirs is the group's.
            const Item& last = items_[e - 1];
            size_t lcp = depth;
            const size_t lim = std::min(first.len, last.len);
            while (lcp < lim && first.path[lcp] == last.path[lcp]) ++lcp;
            if (lcp == first.len || lcp == last.len) {
                // A reference whose position is a prefix of another item's:
                // the proof names a subtree the range's own leaves lie in.
                const Item& r = lcp == first.len ? first : last;
                why_ = "proof reference at " + nibbles_hex({r.path.data(), r.len}) +
                       " roots a subtree that holds leaves of the range";
                return false;
            }
            if (lcp > depth) {
                Built child{};
                if (!build_branch(b, e, lcp, child)) return false;
                ::zilkworm::ExtensionNode x{};
                x.path.len = static_cast<uint8_t>(lcp - depth);
                std::memcpy(x.path.nib.data(), first.path.data() + depth, x.path.len);
                const Bytes ref = ref_of(child);
                x.set_child(ByteView{ref.data(), ref.size()});
                out.bytes = ::zilkworm::encode_ext(x);
                out.opaque = false;
                return true;
            }
            return build_branch(b, e, depth, out);
        }
        const std::string& why() const noexcept { return why_; }

      private:
        bool build_branch(size_t b, size_t e, size_t depth, Built& out) {
            if (depth >= 64) {
                why_ = "branch below the key length";
                return false;
            }
            BranchNode br{};
            size_t i = b;
            while (i < e) {
                if (items_[i].len <= depth) {  // a prefix of the group: build() rules it out
                    why_ = "proof reference at " + nibbles_hex({items_[i].path.data(), items_[i].len}) +
                           " roots a subtree that holds leaves of the range";
                    return false;
                }
                const uint8_t nib = items_[i].path[depth];
                size_t j = i + 1;
                while (j < e && items_[j].len > depth && items_[j].path[depth] == nib) ++j;
                Built child{};
                if (!build(i, j, depth + 1, child)) return false;
                const Bytes ref = ref_of(child);
                br.set_child(nib, ByteView{ref.data(), ref.size()});
                i = j;
            }
            out.bytes = ::zilkworm::encode_branch(br);
            out.opaque = false;
            return true;
        }

        std::span<const Item> items_;
        std::string why_;
    };

    //! Rebuild the trie over `items` (sorted in place) and compare its root
    //! hash with `root`. Empty on a match.
    std::string rebuild_and_compare(std::vector<Item>& items, const evmc::bytes32& root) {
        if (items.empty()) {
            return root == ::silkworm::kEmptyRoot ? std::string{}
                                                  : "nothing to rebuild, but the expected root is not the empty trie's";
        }
        std::sort(items.begin(), items.end(), [](const Item& a, const Item& b) { return item_cmp(a, b) < 0; });
        RangeBuilder rb{items};
        Built top{};
        if (!rb.build(0, items.size(), 0, top)) return rb.why();
        evmc::bytes32 got{};
        if (top.opaque) {
            if (top.bytes.size() != 32) return "the trie's root is an opaque embedded reference";
            std::memcpy(got.bytes, top.bytes.data(), 32);
        } else {
            got = keccak_of(ByteView{top.bytes.data(), top.bytes.size()});
        }
        if (got != root) {
            return "reconstructed root 0x" + hex32(got) +
                   " differs from the expected root: a leaf inside the range is missing, altered or invented";
        }
        return {};
    }

    // ---- the gap --------------------------------------------------------------

    //! Prove, from the proof nodes, that no leaf has a key in [lo, hi) (`hi`
    //! null: no upper bound). Only the subtrees whose prefix can overlap the
    //! interval are entered; one of them the proof cannot resolve is a
    //! failure, because the claim is then unproven. The rows a walk read
    //! along its `from` key are what make the interval below the first leaf
    //! resolvable.
    class GapCheck {
      public:
        GapCheck(const std::vector<Bytes>& proof, const ProofIndex& by_hash, const evmc::bytes32& lo,
                 const evmc::bytes32* hi)
            : proof_{proof}, by_hash_{by_hash}, lo_{::zilkworm::nibbles64::from_bytes32(lo)}, has_hi_{hi != nullptr} {
            if (hi != nullptr) hi_ = ::zilkworm::nibbles64::from_bytes32(*hi);
        }
        std::string run() {
            uint8_t path[64];
            return visit(ByteView{proof_[0].data(), proof_[0].size()}, path, 0);
        }

      private:
        //! Whether a key with this prefix can lie in [lo, hi).
        bool overlaps(const uint8_t* path, size_t n) const noexcept {
            if (std::memcmp(path, lo_.nib.data(), n) < 0) return false;             // every key below lo
            if (has_hi_ && std::memcmp(path, hi_.nib.data(), n) > 0) return false;  // every key above hi
            return true;
        }
        std::string visit(ByteView rlp, uint8_t* path, size_t depth) {
            Node n{};
            if (!decode_node(rlp, n)) return "malformed proof node at " + nibbles_hex({path, depth});
            switch (n.kind) {
                case Node::kBranch: {
                    if (depth >= 64) return "branch below the key length";
                    for (unsigned c = 0; c < 16; ++c) {
                        if ((n.br.mask & (1u << c)) == 0 || n.br.child_len[c] == 0) continue;
                        path[depth] = static_cast<uint8_t>(c);
                        if (!overlaps(path, depth + 1)) continue;
                        if (auto why = descend(branch_child(n.br, c), path, depth + 1); !why.empty()) return why;
                    }
                    return {};
                }
                case Node::kExt: {
                    if (n.plen == 0 || depth + n.plen > 64) return "extension overruns the key length";
                    std::memcpy(path + depth, n.path.data(), n.plen);
                    if (!overlaps(path, depth + n.plen)) return {};
                    return descend(n.second, path, depth + n.plen);
                }
                case Node::kLeaf: {
                    if (depth + n.plen != 64) return "leaf does not complete a key";
                    std::memcpy(path + depth, n.path.data(), n.plen);
                    const bool inside = std::memcmp(path, lo_.nib.data(), 64) >= 0 &&
                                        (!has_hi_ || std::memcmp(path, hi_.nib.data(), 64) < 0);
                    if (inside) return "a leaf at " + nibbles_hex({path, 64}) + " lies in the interval";
                    return {};
                }
            }
            return "malformed proof node";
        }
        std::string descend(ByteView ref, uint8_t* path, size_t depth) {
            std::array<uint8_t, 32> emb{};
            ByteView node{};
            switch (resolve_ref(proof_, by_hash_, ref, emb, node)) {
                case Resolve::kOk: break;
                case Resolve::kMissing:
                    return "proof does not reach " + nibbles_hex({path, depth}) + ", a position inside the interval";
                case Resolve::kMalformed: return "malformed embedded node at " + nibbles_hex({path, depth});
            }
            return visit(node, path, depth);
        }

        const std::vector<Bytes>& proof_;
        const ProofIndex& by_hash_;
        ::zilkworm::nibbles64 lo_{}, hi_{};
        bool has_hi_;
    };

    Item leaf_item(const Leaf& l) {
        Item it{};
        it.path = ::zilkworm::nibbles64::from_bytes32(l.key).nib;
        it.len = 64;
        it.leaf = true;
        it.data = ByteView{l.rlp.data(), l.rlp.size()};
        return it;
    }

    Item ref_item(const SiblingRef& s) {
        Item it{};
        it.path = s.path;
        it.len = s.len;
        it.leaf = false;
        it.data = ByteView{s.ref.data(), s.ref.size()};
        return it;
    }

    std::string ascending(const std::vector<Leaf>& leaves) {
        for (size_t i = 1; i < leaves.size(); ++i) {
            if (cmp32(leaves[i - 1].key, leaves[i].key) >= 0) {
                return "leaves not strictly ascending at index " + std::to_string(i);
            }
        }
        return {};
    }

}  // namespace

ProofCheck check_range(const Range& r, const evmc::bytes32& root, bool allow_unproven) {
    // Establishes: leaves ascend strictly; the proof's first node hashes to `root`; following the first and last leaf's keys every hash
    // reference resolves to a proof node with that hash and ends at a leaf whose path and value are the range's boundary leaf. Does not
    // establish interior leaves, `complete`, or that the range belongs to the owner's trie (verify_range covers the first two).
    ProofCheck out{};
    if (auto why = ascending(r.leaves); !why.empty()) {
        out.why = std::move(why);
        return out;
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
    const ProofIndex by_hash = index_proof(r.proof);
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

ProofCheck verify_range(const Range& r, const evmc::bytes32& root, const evmc::bytes32* from) {
    ProofCheck out{};
    auto fail = [&](std::string why) {
        out.ok = false;
        out.why = std::move(why);
        return out;
    };
    if (auto why = ascending(r.leaves); !why.empty()) return fail(std::move(why));
    if (from != nullptr && !r.leaves.empty() && cmp32(r.leaves.front().key, *from) < 0) {
        return fail("first leaf 0x" + hex32(r.leaves.front().key) + " lies below the range's start key 0x" +
                    hex32(*from));
    }

    std::vector<Item> items;
    items.reserve(r.leaves.size() + 2 * 16 * 8);
    for (const auto& l : r.leaves) items.push_back(leaf_item(l));

    // The whole trie needs no proof: its leaves alone hash to the root, which
    // leaves nothing missing, altered, invented or beyond them. Tried when the
    // range says it is complete and carries no proof beyond the root.
    auto whole_trie = [&]() -> bool {
        if (!r.complete || r.leaves.empty()) return false;
        std::vector<Item> only = items;
        return rebuild_and_compare(only, root).empty();
    };

    if (r.proof.empty()) {
        if (r.leaves.empty()) {
            if (root == ::silkworm::kEmptyRoot) {
                out.ok = true;  // the empty trie: nothing to prove
                return out;
            }
            return fail("empty range carries no proof against a non-empty root");
        }
        if (whole_trie()) {
            out.ok = true;
            return out;
        }
        return fail("range carries no proof");
    }
    const ProofIndex by_hash = index_proof(r.proof);
    if (keccak_of(ByteView{r.proof[0].data(), r.proof[0].size()}) != root) {
        return fail("proof root does not hash to the expected root");
    }

    if (r.leaves.empty()) {
        // An empty range claims, when complete, that nothing lies at or
        // above its start key. That is provable only when the start key is
        // known; without it the proof has shown which root it was read from
        // and no more.
        if (!r.complete || from == nullptr) {
            out.ok = true;
            return out;
        }
        if (auto why = GapCheck{r.proof, by_hash, *from, nullptr}.run(); !why.empty()) {
            return fail("empty range, but keys at or above its start key are not ruled out: " + why);
        }
        out.ok = true;
        return out;
    }

    if (r.proof.size() == 1 && whole_trie()) {
        out.ok = true;
        return out;
    }

    // The two boundary paths, with the references to everything outside
    // the range on their outer sides.
    std::vector<SiblingRef> left, right;
    if (auto why = follow(r.proof, by_hash, r.leaves.front(), Side::kLeft, &left); !why.empty()) {
        return fail("first leaf: " + why);
    }
    if (auto why = follow(r.proof, by_hash, r.leaves.back(), Side::kRight, &right); !why.empty()) {
        return fail("last leaf: " + why);
    }
    if (r.complete && !right.empty()) {
        const auto& s = right.front();
        return fail("range is marked complete but the trie continues right of the last leaf, at " +
                    nibbles_hex({s.path.data(), s.len}));
    }
    for (const auto& s : left) items.push_back(ref_item(s));
    for (const auto& s : right) items.push_back(ref_item(s));
    if (auto why = rebuild_and_compare(items, root); !why.empty()) return fail(std::move(why));

    // Below the first leaf: nothing in [from, first), from the rows the
    // walk read along `from`.
    if (from != nullptr) {
        if (auto why = GapCheck{r.proof, by_hash, *from, &r.leaves.front().key}.run(); !why.empty()) {
            return fail("keys between the start key and the first leaf are not ruled out: " + why);
        }
    }
    out.ok = true;
    return out;
}

// ---------------------------------------------------------------- the storage walk

namespace {

    //! keccak(address) -> address of every flat account with storage, sorted:
    //! the address of an owner the index knows by hash only (a store imported
    //! without storage stubs never named it).
    class OwnerAddrs {
      public:
        static Result<OwnerAddrs> build(const HostDb& db, const HostDb::Txn& txn) {
            OwnerAddrs o;
            auto r = db.for_each_account(txn, [&](const evmc::address& a, const AccountRow& row) {
                if (row.storage_root != ::silkworm::kEmptyRoot && !evmc::is_zero(row.storage_root)) {
                    o.rows_.emplace_back(keccak_of(ByteView{a.bytes, 20}), a);
                }
                return true;
            });
            if (!r) return std::unexpected(r.error());
            std::sort(o.rows_.begin(), o.rows_.end(), [](const auto& x, const auto& y) { return cmp32(x.first, y.first) < 0; });
            return o;
        }
        std::optional<evmc::address> find(const evmc::bytes32& hashed) const {
            const auto it = std::lower_bound(rows_.begin(), rows_.end(), hashed,
                                             [](const auto& x, const evmc::bytes32& h) { return cmp32(x.first, h) < 0; });
            if (it == rows_.end() || it->first != hashed) return std::nullopt;
            return it->second;
        }
        size_t size() const noexcept { return rows_.size(); }

      private:
        std::vector<std::pair<evmc::bytes32, evmc::address>> rows_;
    };

    //! Whether any owner id below next_id has no address in the index.
    bool any_owner_by_hash_only(const HostDb& db, const HostDb::Txn& txn, uint64_t next_id) {
        for (uint64_t id = 1; id < next_id; ++id) {
            const auto ob = db.owner_by_id(txn, id);
            if (ob && !ob->has_addr) return true;
        }
        return false;
    }

    //! One thread's share of export_checkpoint's storage walk: its read
    //! transaction, its preimage sorter, its counters -- and walk_owner, the
    //! per-owner logic, the same whether one thread runs it over every owner
    //! in id order or N threads run it over blocks of ids.
    class StorageWalker {
      public:
        StorageWalker(const HostDb& db, const ExportOptions& opt, const std::vector<evmc::bytes32>& only,
                      const HostDb::Txn& txn, ExternalSorter& pres, std::filesystem::path tmp,
                      const OwnerAddrs* owner_addrs = nullptr)
            : db_{db}, opt_{opt}, only_{only}, txn_{txn}, pres_{pres}, tmp_{std::move(tmp)}, owner_addrs_{owner_addrs} {
            // Leaves without a stub -- a leaf embedded in its parent has no row
            // of its own, and a store may hold full leaves -- are resolved after
            // the owner's walk from its flat storage, by hashing every slot.
            sink_ = [this](const Leaf& l, ByteView stub) {
                if (!opt_.preimages) return;
                if (stub.size() != 33 || stub[0] != kStubStorage) {
                    missing_keys_.push_back(l.key);
                    return;
                }
                uint8_t pr[kPresRec];
                std::memcpy(pr, l.key.bytes, 32);
                std::memcpy(pr + 32, stub.data() + 1, 32);
                if (!pres_.add(pr)) sort_failed_ = true;
            };
        }
        StorageWalker(const StorageWalker&) = delete;
        StorageWalker& operator=(const StorageWalker&) = delete;

        uint64_t owners{0}, slots{0}, ranges{0}, proof_nodes{0}, slot_no_preimage{0}, owners_from_flat{0},
            holes_from_flat{0}, owners_addr_resolved{0}, owners_without_account{0};

        //! Walk owner `id`: its ranges, contiguous, through `emit(rec, first,
        //! last, owner)` (a Result<void>; `rec` is the encoded range record,
        //! unframed); a stop through `stopped(id, owner, at)`; `aborted()`
        //! polled before every range. The account says which root this trie
        //! must have. An owner the index knows by hash only is walked
        //! unchecked; one whose account is gone or has no storage has no trie
        //! worth a record.
        template <class Emit, class Stopped, class Aborted>
        Result<void> walk_owner(uint64_t id, Emit&& emit, Stopped&& stopped, Aborted&& aborted) {
            auto ob = db_.owner_by_id(txn_, id);
            if (!ob) return {};
            if (!ob->has_addr && owner_addrs_ != nullptr) {
                const auto a = owner_addrs_->find(ob->hashed);
                if (!a) {
                    ++owners_without_account;  // no account with storage: no trie in the state
                    return {};
                }
                ob->addr = *a;
                ob->has_addr = true;
                ++owners_addr_resolved;
            }
            if (!only_.empty() && !std::binary_search(only_.begin(), only_.end(), ob->hashed,
                                                      [](const auto& a, const auto& b) { return cmp32(a, b) < 0; })) {
                return {};
            }
            evmc::bytes32 expected{};
            if (ob->has_addr) {
                const auto row = db_.get_account(txn_, ob->addr);
                if (!row || row->storage_root == ::silkworm::kEmptyRoot) return {};
                expected = row->storage_root;
            }
            evmc::bytes32 from{}, last_emitted{};
            bool emitted_any = false, tried_flat = false, flat_resolved = false;
            uint64_t owner_ranges = 0;
            for (;;) {
                if (aborted()) return std::unexpected(Error::kDbIo);
                WalkResult wr = walk_range(db_, txn_, ob->hashed, expected, from, opt_.range_bytes, &sink_);
                if (sort_failed_) return std::unexpected(Error::kDbIo);
                Range& r = wr.range;
                if (!r.leaves.empty()) {
                    rec_.clear();
                    encode_range(r, rec_);
                    if (auto x = emit(std::span<const uint8_t>{rec_.data(), rec_.size()}, r.leaves.front().key,
                                      r.leaves.back().key, r.owner);
                        !x) {
                        return x;
                    }
                    ++owner_ranges;
                    slots += r.leaves.size();
                    proof_nodes += r.proof.size();
                    last_emitted = r.leaves.back().key;
                    emitted_any = true;
                }
                txn_.reset_scratch();
                if (r.complete) break;
                if (wr.stopped) {
                    const bool can_fill = ob->has_addr && opt_.storage_flat_fallback && opt_.accounts_from_flat;
                    // The subtree at the stop, from the flat slots under it,
                    // checked against the parent's reference; then on past it.
                    if (can_fill && wr.has_stop_ref && wr.stop_len != 0) {
                        auto f = fill_hole(id, *ob, {wr.stop_path.data(), wr.stop_len}, wr.stop_ref, emit,
                                           owner_ranges, last_emitted, emitted_any, r.stopped_at);
                        if (!f) return std::unexpected(f.error());
                        if (*f) {
                            ++holes_from_flat;
                            if (!key_after_prefix({wr.stop_path.data(), wr.stop_len}, from)) break;
                            continue;
                        }
                    }
                    // Once per owner: the flat slots either prove themselves
                    // whole (and finish the owner) or the walk goes on as before.
                    if (!tried_flat && can_fill) {
                        tried_flat = true;
                        auto f = finish_from_flat(id, *ob, expected, emitted_any ? &last_emitted : nullptr, emit,
                                                  owner_ranges, r.stopped_at);
                        if (!f) return std::unexpected(f.error());
                        if (*f) {
                            flat_resolved = true;
                            ++owners_from_flat;
                            break;
                        }
                    }
                    stopped(id, ob->hashed, r.stopped_at);
                    if (!key_after_prefix({wr.stop_path.data(), wr.stop_len}, from)) break;
                } else {
                    from = r.leaves.back().key;
                    if (!next_key(from)) break;
                }
            }
            if (!missing_keys_.empty()) {
                std::sort(missing_keys_.begin(), missing_keys_.end(),
                          [](const auto& a, const auto& b) { return cmp32(a, b) < 0; });
                std::vector<bool> found(missing_keys_.size(), false);
                // An owner finished from flat already matched its walked leaves
                // against every flat slot (finish_from_flat); what is left here
                // has no slot, and a second scan would find nothing.
                if (ob->has_addr && !flat_resolved) {
                    bool add_failed = false;
                    auto r = db_.for_each_slot_of(txn_, ob->addr, [&](const evmc::bytes32& slot, const evmc::bytes32&) {
                        const auto h = keccak_of(ByteView{slot.bytes, 32});
                        const auto it = std::lower_bound(missing_keys_.begin(), missing_keys_.end(), h,
                                                         [](const auto& a, const auto& b) { return cmp32(a, b) < 0; });
                        if (it == missing_keys_.end() || *it != h || add_failed) return;
                        uint8_t pr[kPresRec];
                        std::memcpy(pr, h.bytes, 32);
                        std::memcpy(pr + 32, slot.bytes, 32);
                        if (!pres_.add(pr)) add_failed = true;
                        found[static_cast<size_t>(it - missing_keys_.begin())] = true;
                    });
                    if (!r) return std::unexpected(r.error());
                    if (add_failed) return std::unexpected(Error::kDbIo);
                }
                // A leaf whose key no flat slot hashes to: the §18.3 flat-key
                // flips (one bit of the stored slot changed) look exactly so.
                // Every single-bit change of every flat slot is hashed against
                // what is left; a match is the preimage by construction (its
                // keccak is the leaf's key), so nothing is guessed. Bounded:
                // 256 hashes a slot, only for owners of up to kFlipSearchSlots.
                if (ob->has_addr && std::find(found.begin(), found.end(), false) != found.end()) {
                    std::vector<std::pair<evmc::bytes32, size_t>> left;  // key, index into missing_keys_ (sorted)
                    for (size_t i = 0; i < missing_keys_.size(); ++i) {
                        if (!found[i]) left.emplace_back(missing_keys_[i], i);
                    }
                    uint64_t n_slots = 0;
                    if (auto r = db_.for_each_slot_of(txn_, ob->addr,
                                                      [&](const evmc::bytes32&, const evmc::bytes32&) { ++n_slots; });
                        !r) {
                        return std::unexpected(r.error());
                    }
                    if (n_slots > kFlipSearchSlots) {
                        walk_log("{\"export\":\"preimage flip search skipped\",\"owner_id\":" + std::to_string(id) +
                                 ",\"slots\":" + std::to_string(n_slots) + "}");
                    } else {
                        const auto by_key = [](const auto& a, const evmc::bytes32& b) { return cmp32(a.first, b) < 0; };
                        bool add_failed = false;
                        auto r = db_.for_each_slot_of(txn_, ob->addr, [&](const evmc::bytes32& slot, const evmc::bytes32&) {
                            for (unsigned bit = 0; bit < 256 && !add_failed; ++bit) {
                                evmc::bytes32 c = slot;
                                c.bytes[bit / 8] ^= static_cast<uint8_t>(1u << (bit % 8));
                                const auto h = keccak_of(ByteView{c.bytes, 32});
                                const auto it = std::lower_bound(left.begin(), left.end(), h, by_key);
                                if (it == left.end() || it->first != h || found[it->second]) continue;
                                uint8_t pr[kPresRec];
                                std::memcpy(pr, h.bytes, 32);
                                std::memcpy(pr + 32, c.bytes, 32);
                                if (!pres_.add(pr)) add_failed = true;
                                found[it->second] = true;
                                walk_log("{\"export\":\"preimage recovered\",\"owner_id\":" + std::to_string(id) +
                                         ",\"key\":\"0x" + hex32(h) + "\",\"flat_slot\":\"0x" + hex32(slot) +
                                         "\",\"slot\":\"0x" + hex32(c) + "\"}");
                            }
                        });
                        if (!r) return std::unexpected(r.error());
                        if (add_failed) return std::unexpected(Error::kDbIo);
                    }
                }
                // Named, not only counted: the importer refuses a leaf without
                // a preimage, and the count alone does not say where to look.
                for (size_t i = 0; i < missing_keys_.size(); ++i) {
                    if (found[i]) continue;
                    ++slot_no_preimage;
                    if (named_no_preimage_++ < kNameNoPreimage) {
                        walk_log("{\"export\":\"slot without preimage\",\"owner_id\":" + std::to_string(id) +
                                 ",\"owner\":\"0x" + hex32(ob->hashed) + "\"" +
                                 (ob->has_addr ? ",\"addr\":\"0x" + ::silkworm::to_hex(ByteView{ob->addr.bytes, 20}) + "\""
                                               : std::string{}) +
                                 ",\"key\":\"0x" + hex32(missing_keys_[i]) + "\"}");
                    }
                }
                missing_keys_.clear();
            }
            if (owner_ranges != 0) {
                ++owners;
                ranges += owner_ranges;
            }
            return {};
        }

      private:
        //! The subtree under `prefix` (a position the walk could not resolve), rebuilt from the owner's flat slots whose key starts with it; it must
        //! hash to `ref`, the reference the parent row holds, before any leaf is emitted (unproven ranges; the walk then resumes past the prefix).
        //! Local: a flat row wrong elsewhere (0x06450dee... has hundreds) does not refuse it. False, with nothing emitted, when the node is not the
        //! one referenced.
        template <class Emit>
        Result<bool> fill_hole(uint64_t id, const HostDb::OwnerById& ob, std::span<const uint8_t> prefix,
                               const std::array<uint8_t, 32>& ref, Emit& emit, uint64_t& owner_ranges,
                               evmc::bytes32& last_emitted, bool& emitted_any, const std::string& at) {
            const size_t d = prefix.size();
            const auto nib = [](const evmc::bytes32& k, size_t i) {
                return static_cast<uint8_t>(i % 2 == 0 ? k.bytes[i / 2] >> 4 : k.bytes[i / 2] & 0x0F);
            };
            struct Slot {
                evmc::bytes32 key, slot, value;
            };
            std::vector<Slot> under;
            if (auto r = db_.for_each_slot_of(txn_, ob.addr,
                                              [&](const evmc::bytes32& slot, const evmc::bytes32& value) {
                                                  if (evmc::is_zero(value)) return;
                                                  const auto h = keccak_of(ByteView{slot.bytes, 32});
                                                  for (size_t i = 0; i < d; ++i) {
                                                      if (nib(h, i) != prefix[i]) return;
                                                  }
                                                  under.push_back({h, slot, value});
                                              });
                !r) {
                return std::unexpected(r.error());
            }
            std::sort(under.begin(), under.end(), [](const Slot& a, const Slot& b) { return cmp32(a.key, b.key) < 0; });
            const std::string who = "\"owner_id\":" + std::to_string(id) + ",\"owner\":\"0x" + hex32(ob.hashed) +
                                    "\",\"stopped_at\":\"" + at + "\",\"flat_slots_under\":" +
                                    std::to_string(under.size());
            const auto refuse = [&](const std::string& why) {
                walk_log("{\"export\":\"hole fill refused\"," + who + ",\"why\":\"" + why + "\"}");
                return false;
            };
            if (under.empty()) return refuse("no flat slot under the prefix");
            for (size_t i = 1; i < under.size(); ++i) {
                if (under[i].key == under[i - 1].key) return refuse("two slots of one keccak");
            }

            // The node at `prefix`. One leaf: that leaf at depth d. Several:
            // the branch where they part (at q >= d, their common prefix),
            // under an extension when q > d -- the branch from the builder's
            // own rows, which name every node by the path it starts at.
            uint8_t buf[kLeafRlpMax > 160 ? kLeafRlpMax : 160];
            evmc::bytes32 node_hash{};
            if (under.size() == 1) {
                const size_t n = synth_storage_leaf(under[0].key, d, under[0].value, buf);
                node_hash = keccak_of(ByteView{buf, n});
            } else {
                size_t q = d;
                while (q < 64 && nib(under.front().key, q) == nib(under.back().key, q)) ++q;
                std::optional<evmc::bytes32> branch;
                BulkTrieBuilder hb{[&](const evmc::bytes32&, std::span<const uint8_t> p, const evmc::bytes32& h,
                                       ByteView) {
                                       if (p.size() == q) branch = h;
                                       return true;
                                   },
                                   ob.hashed};
                uint8_t v[1 + 32];
                for (const auto& sl : under) {
                    const size_t n = ::silkworm::rlp::encode_into(v, ::silkworm::zeroless_view(ByteView{sl.value.bytes, 32}));
                    hb.add_leaf(sl.key, ByteView{v, n});
                }
                if (auto root = hb.finish(); !root) return std::unexpected(root.error());
                if (!branch) return refuse("no branch row at the common prefix");
                if (q == d) {
                    node_hash = *branch;
                } else {
                    nibbles64 qn{};
                    for (size_t i = 0; i < q; ++i) qn.nib[i] = nib(under.front().key, i);
                    uint8_t hp[1 + 32];
                    const uint8_t* hp_end = ::zilkworm::encode_hp_path(hp, qn.nib.data() + d, q - d, /*leaf=*/false);
                    const ByteView hpv{hp, static_cast<size_t>(hp_end - hp)};
                    const ByteView child{branch->bytes, 32};
                    const size_t payload = ::silkworm::rlp::length(hpv) + ::silkworm::rlp::length(child);
                    Bytes node;
                    ::silkworm::rlp::encode_header(node, {.list = true, .payload_length = payload});
                    ::silkworm::rlp::encode(node, hpv);
                    ::silkworm::rlp::encode(node, child);
                    node_hash = keccak_of(ByteView{node.data(), node.size()});
                }
            }
            if (std::memcmp(node_hash.bytes, ref.data(), 32) != 0) {
                return refuse("rebuilt node 0x" + hex32(node_hash) + " is not the referenced 0x" +
                              ::silkworm::to_hex(ByteView{ref.data(), 32}));
            }

            Range r;
            r.owner = ob.hashed;
            size_t bytes = 0;
            uint8_t v[1 + 32];
            for (size_t i = 0; i < under.size(); ++i) {
                Leaf& l = r.leaves.emplace_back();
                l.key = under[i].key;
                const size_t n = ::silkworm::rlp::encode_into(v, ::silkworm::zeroless_view(ByteView{under[i].value.bytes, 32}));
                l.rlp.assign(v, v + n);
                bytes += 32 + n;
                uint8_t pr[kPresRec];
                std::memcpy(pr, under[i].key.bytes, 32);
                std::memcpy(pr + 32, under[i].slot.bytes, 32);
                if (!pres_.add(pr)) return std::unexpected(Error::kDbIo);
                if (bytes >= opt_.range_bytes || i + 1 == under.size()) {
                    rec_.clear();
                    encode_range(r, rec_);
                    if (auto x = emit(std::span<const uint8_t>{rec_.data(), rec_.size()}, r.leaves.front().key,
                                      r.leaves.back().key, r.owner);
                        !x) {
                        return std::unexpected(x.error());
                    }
                    ++owner_ranges;
                    slots += r.leaves.size();
                    last_emitted = r.leaves.back().key;
                    emitted_any = true;
                    r.leaves.clear();
                    bytes = 0;
                }
            }
            walk_log("{\"export\":\"hole from flat\"," + who + ",\"depth\":" + std::to_string(d) + "}");
            return true;
        }

        //! The rest of owner `id` from its flat slots after the walk stopped on a row it could not resolve: all flat slots are sorted and hashed
        //! into a root, and only when that equals the account's storage_root are the leaves past `after` (the walked part's last key; nullptr when
        //! nothing was walked) emitted, as ranges without proofs, the last complete; the same pass resolves the walked part's full leaves to their
        //! slots. False, with nothing emitted or resolved, when the flat root disagrees too.
        template <class Emit>
        Result<bool> finish_from_flat(uint64_t id, const HostDb::OwnerById& ob, const evmc::bytes32& expected,
                                      const evmc::bytes32* after, Emit& emit, uint64_t& owner_ranges,
                                      const std::string& at) {
            constexpr size_t kRec = 32 + 32 + 32;  // keccak(slot) ‖ slot ‖ value, so the key sorts it
            const auto dir = tmp_ / ("flat-" + std::to_string(id));
            struct Gone {
                std::filesystem::path p;
                ~Gone() {
                    std::error_code ec;
                    std::filesystem::remove_all(p, ec);
                }
            } gone{dir};
            {
                std::error_code ec;
                std::filesystem::create_directories(dir, ec);
                if (ec) return std::unexpected(Error::kDbIo);
            }
            ExternalSorter sorted{dir / "sort", kRec, 32, opt_.flat_fallback_sort_bytes};
            bool add_failed = false;
            if (auto r = db_.for_each_slot_of(txn_, ob.addr,
                                              [&](const evmc::bytes32& slot, const evmc::bytes32& value) {
                                                  if (add_failed || evmc::is_zero(value)) return;
                                                  uint8_t rec[kRec];
                                                  const auto h = keccak_of(ByteView{slot.bytes, 32});
                                                  std::memcpy(rec, h.bytes, 32);
                                                  std::memcpy(rec + 32, slot.bytes, 32);
                                                  std::memcpy(rec + 64, value.bytes, 32);
                                                  if (!sorted.add(rec)) add_failed = true;
                                              });
                !r) {
                return std::unexpected(r.error());
            }
            if (add_failed) return std::unexpected(Error::kDbIo);

            // One pass in key order: the root over every slot, the leaves past
            // `after` to a file (emitted only once the root has spoken), and
            // the walked part's full leaves matched to their slots.
            const auto by_key = [](const auto& a, const auto& b) { return cmp32(a, b) < 0; };
            std::sort(missing_keys_.begin(), missing_keys_.end(), by_key);
            std::vector<std::array<uint8_t, kPresRec>> matched;
            const auto rest_path = dir / "rest.bin";
            std::FILE* rest = std::fopen(rest_path.c_str(), "wb");
            if (rest == nullptr) return std::unexpected(Error::kDbIo);
            BulkTrieBuilder hb{[](const evmc::bytes32&, std::span<const uint8_t>, const evmc::bytes32&, ByteView) {
                                   return true;  // the root is all this build is for
                               },
                               ob.hashed};
            uint64_t total = 0, kept = 0;
            bool write_failed = false, duplicate = false, have_prev = false;
            evmc::bytes32 prev{};
            uint8_t v[1 + 32];
            auto m = sorted.merge([&](const uint8_t* rec) {
                evmc::bytes32 k{};
                std::memcpy(k.bytes, rec, 32);
                // Two slots of one keccak: the table is broken, not the trie.
                if (have_prev && cmp32(k, prev) == 0) {
                    duplicate = true;
                    return;
                }
                prev = k;
                have_prev = true;
                const size_t n = ::silkworm::rlp::encode_into(v, ::silkworm::zeroless_view(ByteView{rec + 64, 32}));
                hb.add_leaf(k, ByteView{v, n});
                ++total;
                if (std::binary_search(missing_keys_.begin(), missing_keys_.end(), k, by_key)) {
                    auto& pr = matched.emplace_back();
                    std::memcpy(pr.data(), rec, kPresRec);  // keccak(slot) ‖ slot
                }
                if (after == nullptr || cmp32(k, *after) > 0) {
                    if (std::fwrite(rec, kRec, 1, rest) != 1) write_failed = true;
                    ++kept;
                }
            });
            const bool closed = std::fclose(rest) == 0;
            if (!m) return std::unexpected(m.error());
            if (write_failed || !closed) return std::unexpected(Error::kDbIo);
            std::optional<evmc::bytes32> flat_root;
            if (total != 0 && !duplicate) {
                auto root = hb.finish();
                if (!root) return std::unexpected(root.error());
                flat_root = *root;
            }
            const std::string who = "\"owner_id\":" + std::to_string(id) + ",\"owner\":\"0x" + hex32(ob.hashed) +
                                    "\",\"addr\":\"0x" + ::silkworm::to_hex(ByteView{ob.addr.bytes, 20}) + "\"";
            if (!flat_root || *flat_root != expected) {
                walk_log("{\"export\":\"flat fallback refused\"," + who + ",\"stopped_at\":\"" + at +
                         "\",\"flat_slots\":" + std::to_string(total) + ",\"duplicate_keys\":" +
                         (duplicate ? "true" : "false") + ",\"flat_root\":\"" +
                         (flat_root ? "0x" + hex32(*flat_root) : std::string{"none"}) + "\",\"storage_root\":\"0x" +
                         hex32(expected) + "\"}");
                return false;
            }

            // The flat side is whole: keep what it resolved of the walked part.
            for (const auto& pr : matched) {
                if (!pres_.add(pr.data())) return std::unexpected(Error::kDbIo);
            }
            {
                std::vector<evmc::bytes32> left;
                size_t j = 0;
                for (const auto& k : missing_keys_) {
                    while (j < matched.size() && std::memcmp(matched[j].data(), k.bytes, 32) < 0) ++j;
                    if (j < matched.size() && std::memcmp(matched[j].data(), k.bytes, 32) == 0) continue;
                    left.push_back(k);
                }
                missing_keys_.swap(left);
            }

            std::FILE* in = std::fopen(rest_path.c_str(), "rb");
            if (in == nullptr) return std::unexpected(Error::kDbIo);
            Range r;
            r.owner = ob.hashed;
            size_t bytes = 0;
            uint64_t emitted = 0, flat_ranges = 0;
            auto flush = [&](bool last) -> Result<void> {
                if (r.leaves.empty()) return {};
                r.complete = last;
                rec_.clear();
                encode_range(r, rec_);
                if (auto x = emit(std::span<const uint8_t>{rec_.data(), rec_.size()}, r.leaves.front().key,
                                  r.leaves.back().key, r.owner);
                    !x) {
                    return x;
                }
                ++owner_ranges;
                ++flat_ranges;
                slots += r.leaves.size();
                emitted += r.leaves.size();
                r.leaves.clear();
                bytes = 0;
                return {};
            };
            uint8_t rec[kRec];
            uint64_t left_n = kept;
            Result<void> fl{};
            while (left_n > 0 && std::fread(rec, kRec, 1, in) == 1) {
                --left_n;
                Leaf& l = r.leaves.emplace_back();
                std::memcpy(l.key.bytes, rec, 32);
                const size_t n = ::silkworm::rlp::encode_into(v, ::silkworm::zeroless_view(ByteView{rec + 64, 32}));
                l.rlp.assign(v, v + n);
                bytes += 32 + n;
                if (!pres_.add(rec)) {
                    std::fclose(in);
                    return std::unexpected(Error::kDbIo);
                }
                if (bytes >= opt_.range_bytes && left_n > 0) {
                    if (fl = flush(false); !fl) break;
                }
            }
            std::fclose(in);
            if (!fl) return std::unexpected(fl.error());
            if (left_n != 0) return std::unexpected(Error::kDbIo);  // the file came back short
            if (auto x = flush(true); !x) return std::unexpected(x.error());
            walk_log("{\"export\":\"owner from flat\"," + who + ",\"stopped_at\":\"" + at +
                     "\",\"after\":\"" + (after ? "0x" + hex32(*after) : std::string{"none"}) +
                     "\",\"flat_slots\":" + std::to_string(total) + ",\"emitted\":" + std::to_string(emitted) +
                     ",\"ranges\":" + std::to_string(flat_ranges) + "}");
            return true;
        }

        //! The walker's own lines, from any worker: sys_println is three
        //! stream insertions, which two threads would interleave.
        static void walk_log(const std::string& line) {
            static std::mutex mu;
            std::lock_guard lk{mu};
            log_json(line);
        }

        static constexpr uint64_t kNameNoPreimage = 64;  // per walker; the count is exact regardless
        static constexpr uint64_t kFlipSearchSlots = 8000000;  // 2 G hashes at most: minutes on one thread

        const HostDb& db_;
        const ExportOptions& opt_;
        const std::vector<evmc::bytes32>& only_;
        const HostDb::Txn& txn_;
        ExternalSorter& pres_;
        std::filesystem::path tmp_;
        const OwnerAddrs* owner_addrs_{nullptr};
        LeafSink sink_;
        std::vector<evmc::bytes32> missing_keys_;
        Bytes rec_;
        bool sort_failed_{false};
        uint64_t named_no_preimage_{0};
    };

    //! Threads of the parallel walk: a request is capped well under the
    //! reader-slot limit (HostDb::Options::max_readers, 128: a live node and
    //! other readers hold slots too); 0 means half the cores, at most 8.
    constexpr unsigned kStorageThreadsMax = 64;
    unsigned resolve_storage_threads(unsigned requested) {
        if (requested != 0) return std::min(requested, kStorageThreadsMax);
        return std::clamp(std::thread::hardware_concurrency() / 2, 1u, 8u);
    }

    //! Threads that check the import's storage ranges: 0 means half the
    //! cores, at most 8 (the single writer bounds the pass well before that).
    unsigned resolve_import_threads(unsigned requested) {
        if (requested != 0) return std::min(requested, 64u);
        return std::clamp(std::thread::hardware_concurrency() / 2, 1u, 8u);
    }

    //! The parallel walk's unit of output: the records of one block of owner
    //! ids, as a worker produced them and the writer consumes them. An entry
    //! is tag u8 ‖ len u32 ‖ payload: kRecord = owner[32] ‖ first[32] ‖
    //! last[32] ‖ range record (unframed; SectionOut frames it), kStopped =
    //! id u64 ‖ owner[32] ‖ stopped_at. Past `spill_bytes` in memory
    //! (ExportOptions::storage_spill_bytes) the block continues in a file the
    //! writer streams back and deletes (one owner's records can run to 12 GB).
    struct StorageBlock {
        enum Tag : uint8_t { kRecord = 1, kStopped = 2 };
        static constexpr size_t kHeader = 5;

        uint64_t index{0};
        uint64_t first_id{0}, end_id{0};  //!< the ids [first_id, end_id)
        std::filesystem::path spill_path;
        size_t spill_bytes{64u << 20};
        std::vector<uint8_t> mem;
        std::FILE* spill{nullptr};
        bool spilled{false};
        bool done{false};  //!< set under StorageBlocks' mutex once the worker is through

        ~StorageBlock() {
            if (spill != nullptr) std::fclose(spill);
            if (spilled) {
                std::error_code ec;
                std::filesystem::remove(spill_path, ec);
            }
        }

        Result<void> put(Tag tag, std::initializer_list<std::span<const uint8_t>> parts) {
            size_t len = 0;
            for (const auto& p : parts) len += p.size();
            uint8_t hdr[kHeader];
            hdr[0] = tag;
            z6s::put_u32_le(static_cast<uint32_t>(len), hdr + 1);
            if (!spilled && mem.size() + kHeader + len > spill_bytes) {
                spill = std::fopen(spill_path.c_str(), "wb");
                if (spill == nullptr) return std::unexpected(Error::kDbIo);
                spilled = true;
                if (!mem.empty() && std::fwrite(mem.data(), 1, mem.size(), spill) != mem.size()) {
                    return std::unexpected(Error::kDbIo);
                }
                mem.clear();
                mem.shrink_to_fit();
            }
            if (spilled) {
                if (std::fwrite(hdr, 1, kHeader, spill) != kHeader) return std::unexpected(Error::kDbIo);
                for (const auto& p : parts) {
                    if (!p.empty() && std::fwrite(p.data(), 1, p.size(), spill) != p.size()) {
                        return std::unexpected(Error::kDbIo);
                    }
                }
            } else {
                mem.insert(mem.end(), hdr, hdr + kHeader);
                for (const auto& p : parts) mem.insert(mem.end(), p.begin(), p.end());
            }
            return {};
        }

        //! The worker is through: a spilled block's file is closed for reading.
        Result<void> finish() {
            if (spill == nullptr) return {};
            const bool ok = std::fclose(spill) == 0;
            spill = nullptr;
            return ok ? Result<void>{} : std::unexpected(Error::kDbIo);
        }
    };

    //! The writer's pass over a finished block: its entries in order, from
    //! memory or from the spill file.
    class StorageBlockReader {
      public:
        explicit StorageBlockReader(const StorageBlock& b) : b_{b} {
            if (b.spilled) f_ = std::fopen(b.spill_path.c_str(), "rb");
        }
        ~StorageBlockReader() {
            if (f_ != nullptr) std::fclose(f_);
        }
        bool ok() const noexcept { return !b_.spilled || f_ != nullptr; }

        //! The next entry into `tag` and `payload`; false at the end.
        Result<bool> next(uint8_t& tag, std::vector<uint8_t>& payload) {
            uint8_t hdr[StorageBlock::kHeader];
            if (b_.spilled) {
                const size_t got = std::fread(hdr, 1, sizeof hdr, f_);
                if (got == 0) return false;
                if (got != sizeof hdr) return std::unexpected(Error::kDbIo);
                const uint32_t len = z6s::get_u32_le(hdr + 1);
                payload.resize(len);
                if (len != 0 && std::fread(payload.data(), 1, len, f_) != len) return std::unexpected(Error::kDbIo);
            } else {
                if (pos_ >= b_.mem.size()) return false;
                if (pos_ + sizeof hdr > b_.mem.size()) return std::unexpected(Error::kDbIo);
                std::memcpy(hdr, b_.mem.data() + pos_, sizeof hdr);
                const uint32_t len = z6s::get_u32_le(hdr + 1);
                if (pos_ + sizeof hdr + len > b_.mem.size()) return std::unexpected(Error::kDbIo);
                payload.assign(b_.mem.begin() + static_cast<std::ptrdiff_t>(pos_ + sizeof hdr),
                               b_.mem.begin() + static_cast<std::ptrdiff_t>(pos_ + sizeof hdr + len));
                pos_ += sizeof hdr + len;
            }
            tag = hdr[0];
            return true;
        }

      private:
        const StorageBlock& b_;
        std::FILE* f_{nullptr};
        size_t pos_{0};
    };

    //! The reorder buffer between the workers and the writer. Blocks are
    //! claimed from a counter and consumed strictly in index order; a worker
    //! may claim block k only while k < (next to write) + cap, so a fast
    //! worker cannot run away from a slow block. Any failure sets `abort`,
    //! which every wait wakes on.
    class StorageBlocks {
      public:
        StorageBlocks(uint64_t next_owner_id, uint64_t block_ids, uint64_t cap)
            : next_id_{next_owner_id}, block_ids_{std::max<uint64_t>(block_ids, 1)}, cap_{std::max<uint64_t>(cap, 1)} {
            const uint64_t owners = next_owner_id > 1 ? next_owner_id - 1 : 0;
            n_blocks_ = (owners + block_ids_ - 1) / block_ids_;
        }
        uint64_t blocks() const noexcept { return n_blocks_; }
        bool aborted() const noexcept { return abort_.load(std::memory_order_relaxed); }

        void fail(Error e) {
            std::lock_guard lk{m_};
            if (!error_) error_ = e;
            abort_.store(true, std::memory_order_relaxed);
            cv_space_.notify_all();
            cv_ready_.notify_all();
        }
        std::optional<Error> error() {
            std::lock_guard lk{m_};
            return error_;
        }

        //! A worker's next block, or null when none is left or the walk aborted.
        StorageBlock* claim() {
            std::unique_lock lk{m_};
            cv_space_.wait(lk, [&] { return aborted() || next_claim_ >= n_blocks_ || next_claim_ - next_write_ < cap_; });
            if (aborted() || next_claim_ >= n_blocks_) return nullptr;
            auto b = std::make_unique<StorageBlock>();
            b->index = next_claim_++;
            b->first_id = 1 + b->index * block_ids_;
            b->end_id = std::min(next_id_, b->first_id + block_ids_);
            StorageBlock* p = b.get();
            blocks_.emplace(p->index, std::move(b));
            return p;
        }
        void complete(StorageBlock* b) {
            std::lock_guard lk{m_};
            b->done = true;
            cv_ready_.notify_all();
        }

        //! The writer's next block in index order, once its worker is
        //! through; null when every block is written or the walk aborted.
        std::unique_ptr<StorageBlock> take() {
            std::unique_lock lk{m_};
            if (next_write_ >= n_blocks_) return nullptr;
            cv_ready_.wait(lk, [&] {
                const auto it = blocks_.find(next_write_);
                return aborted() || (it != blocks_.end() && it->second->done);
            });
            if (aborted()) return nullptr;
            auto b = std::move(blocks_[next_write_]);
            blocks_.erase(next_write_);
            ++next_write_;
            cv_space_.notify_all();
            return b;
        }

      private:
        std::mutex m_;
        std::condition_variable cv_space_, cv_ready_;
        uint64_t next_id_, block_ids_, cap_, n_blocks_{0};
        uint64_t next_claim_{0}, next_write_{0};
        std::map<uint64_t, std::unique_ptr<StorageBlock>> blocks_;
        std::atomic<bool> abort_{false};
        std::optional<Error> error_;
    };

    //! An ExternalSorter's merge written out as one sorted run file.
    Result<void> write_sorted_run(ExternalSorter& sorter, size_t rec_len, const std::filesystem::path& path) {
        std::FILE* f = std::fopen(path.c_str(), "wb");
        if (f == nullptr) return std::unexpected(Error::kDbIo);
        std::vector<uint8_t> staging;
        staging.reserve(4096 * rec_len);
        bool failed = false;
        auto r = sorter.merge([&](const uint8_t* p) {
            if (failed) return;
            staging.insert(staging.end(), p, p + rec_len);
            if (staging.size() >= 4096 * rec_len) {
                if (std::fwrite(staging.data(), 1, staging.size(), f) != staging.size()) failed = true;
                staging.clear();
            }
        });
        if (!failed && !staging.empty() && std::fwrite(staging.data(), 1, staging.size(), f) != staging.size()) {
            failed = true;
        }
        if (std::fclose(f) != 0) failed = true;
        if (!r) return r;
        return failed ? std::unexpected(Error::kDbIo) : Result<void>{};
    }

    //! k-way merge of sorted run files of fixed-width `key ‖ payload` records
    //! (the parallel walk's per-worker PRES runs), ascending by key. Equal
    //! keys come in no defined order, as from ExternalSorter::merge; the
    //! callers' keys determine their payloads, so the bytes are the same.
    Result<void> merge_sorted_runs(const std::vector<std::filesystem::path>& runs, size_t rec_len, size_t key_len,
                                   const std::function<void(const uint8_t*)>& cb) {
        struct Run {
            std::FILE* f{nullptr};
            std::vector<uint8_t> block;
            size_t rec_len{0}, have{0}, cursor{0};
            bool eof{false};
            ~Run() {
                if (f != nullptr) std::fclose(f);
            }
            const uint8_t* peek() {
                if (cursor >= have) {
                    if (eof) return nullptr;
                    const size_t want = block.size() / rec_len;
                    have = std::fread(block.data(), rec_len, want, f);
                    cursor = 0;
                    if (have < want) eof = true;
                    if (have == 0) return nullptr;
                }
                return block.data() + cursor * rec_len;
            }
        };
        std::vector<std::unique_ptr<Run>> readers;
        for (const auto& p : runs) {
            auto r = std::make_unique<Run>();
            r->f = std::fopen(p.c_str(), "rb");
            if (r->f == nullptr) return std::unexpected(Error::kDbIo);
            r->rec_len = rec_len;
            r->block.resize(std::max<size_t>(1, (64 * 1024) / rec_len) * rec_len);
            readers.push_back(std::move(r));
        }
        auto worse = [&](size_t a, size_t b) { return std::memcmp(readers[a]->peek(), readers[b]->peek(), key_len) > 0; };
        std::priority_queue<size_t, std::vector<size_t>, decltype(worse)> heap{worse};
        for (size_t i = 0; i < readers.size(); ++i) {
            if (readers[i]->peek() != nullptr) heap.push(i);
        }
        while (!heap.empty()) {
            const size_t i = heap.top();
            heap.pop();
            cb(readers[i]->peek());
            ++readers[i]->cursor;
            if (readers[i]->peek() != nullptr) heap.push(i);
        }
        return {};
    }

    //! The worker threads of the parallel storage walk. Each holds its own
    //! read transaction, begun, used and aborted on its own thread -- mdbx
    //! binds a transaction to the thread that began it -- and reports the
    //! head and the mdbx txnid it sees, so export_checkpoint can insist that
    //! every transaction is one snapshot. The main thread drives the phases
    //! (open, drop, walk, exit) and is the writer during the walk.
    class StoragePool {
      public:
        struct Job {
            const ExportOptions* opt{nullptr};
            const std::vector<evmc::bytes32>* only{nullptr};
            std::filesystem::path tmp;
            size_t sort_bytes{0};
            StorageBlocks* blocks{nullptr};
            const OwnerAddrs* owner_addrs{nullptr};
        };
        struct Worker {
            unsigned index{0};
            uint64_t head{0}, txnid{0};
            std::optional<Error> error;
            std::filesystem::path run_path;  //!< this worker's sorted PRES run; empty when it has none
            uint64_t owners{0}, slots{0}, ranges{0}, proof_nodes{0}, slot_no_preimage{0}, owners_from_flat{0}, holes_from_flat{0};
            uint64_t owners_addr_resolved{0}, owners_without_account{0};
            std::thread thread;
        };

        StoragePool(const HostDb& db, unsigned n) : db_{db}, workers_(n) {
            for (unsigned i = 0; i < n; ++i) {
                workers_[i].index = i;
                workers_[i].thread = std::thread([this, i] { run_(i); });
            }
        }
        ~StoragePool() {
            issue_(Cmd::kExit);
            for (auto& w : workers_) w.thread.join();
        }
        StoragePool(const StoragePool&) = delete;
        StoragePool& operator=(const StoragePool&) = delete;

        size_t size() const noexcept { return workers_.size(); }
        std::vector<Worker>& workers() noexcept { return workers_; }

        //! Begin a read transaction on every worker: true when every one sees
        //! `head` and `txnid`; an error when one could not begin.
        Result<bool> open_all(uint64_t head, uint64_t txnid) {
            issue_(Cmd::kOpen);
            wait_();
            bool same = true;
            for (auto& w : workers_) {
                if (w.error) return std::unexpected(*w.error);
                same = same && w.head == head && w.txnid == txnid;
            }
            return same;
        }
        void drop_all() {
            issue_(Cmd::kDrop);
            wait_();
        }
        //! Start the walk; the caller is the writer meanwhile, then wait_walk().
        void start_walk(const Job& job) {
            job_ = job;
            issue_(Cmd::kWalk);
        }
        void wait_walk() { wait_(); }

      private:
        enum class Cmd : uint8_t { kNone, kOpen, kDrop, kWalk, kExit };

        void issue_(Cmd c) {
            std::lock_guard lk{m_};
            cmd_ = c;
            ++gen_;
            acked_ = 0;
            cv_.notify_all();
        }
        void wait_() {
            std::unique_lock lk{m_};
            cv_.wait(lk, [&] { return acked_ == workers_.size(); });
        }
        Cmd await_(uint64_t& seen) {
            std::unique_lock lk{m_};
            cv_.wait(lk, [&] { return gen_ != seen; });
            seen = gen_;
            return cmd_;
        }
        void ack_() {
            std::lock_guard lk{m_};
            ++acked_;
            cv_.notify_all();
        }

        void run_(unsigned i) {
            Worker& w = workers_[i];
            HostDb::Txn txn;
            uint64_t seen = 0;
            for (;;) {
                switch (await_(seen)) {
                    case Cmd::kOpen: {
                        txn.abort();
                        w.error.reset();
                        auto t = db_.begin_read();
                        if (!t) {
                            w.error = t.error();
                        } else {
                            txn = std::move(*t);
                            w.head = db_.get_meta(txn).head;
                            w.txnid = mdbx_txn_id(txn.raw());
                        }
                        break;
                    }
                    case Cmd::kDrop:
                        txn.abort();
                        break;
                    case Cmd::kWalk:
                        walk_(w, txn);
                        break;
                    case Cmd::kExit:
                    case Cmd::kNone:
                        txn.abort();
                        return;
                }
                ack_();
            }
        }

        void walk_(Worker& w, const HostDb::Txn& txn) {
            const Job& j = job_;
            StorageBlocks& blocks = *j.blocks;
            ExternalSorter pres{j.tmp / ("pres-" + std::to_string(w.index)), kPresRec, 32, j.sort_bytes};
            StorageWalker walker{db_, *j.opt, *j.only, txn, pres, j.tmp, j.owner_addrs};
            while (StorageBlock* b = blocks.claim()) {
                b->spill_path = j.tmp / ("blk-" + std::to_string(b->index) + ".strr");
                b->spill_bytes = j.opt->storage_spill_bytes;
                std::optional<Error> failed;
                for (uint64_t id = b->first_id; id < b->end_id && !failed; ++id) {
                    auto r = walker.walk_owner(
                        id,
                        [&](std::span<const uint8_t> rec, const evmc::bytes32& first, const evmc::bytes32& last,
                            const evmc::bytes32& owner) -> Result<void> {
                            return b->put(StorageBlock::kRecord, {std::span<const uint8_t>{owner.bytes, 32},
                                                                  std::span<const uint8_t>{first.bytes, 32},
                                                                  std::span<const uint8_t>{last.bytes, 32}, rec});
                        },
                        [&](uint64_t sid, const evmc::bytes32& owner, const std::string& at) {
                            uint8_t idb[8];
                            z6s::put_u64_le(sid, idb);
                            auto x = b->put(StorageBlock::kStopped,
                                            {std::span<const uint8_t>{idb, 8}, std::span<const uint8_t>{owner.bytes, 32},
                                             std::span<const uint8_t>{reinterpret_cast<const uint8_t*>(at.data()), at.size()}});
                            if (!x && !failed) failed = x.error();
                        },
                        [&] { return blocks.aborted(); });
                    if (!r && !failed) failed = r.error();
                }
                if (!failed) {
                    if (auto r = b->finish(); !r) failed = r.error();
                }
                if (failed) {
                    w.error = *failed;
                    blocks.fail(*failed);
                    blocks.complete(b);
                    break;
                }
                blocks.complete(b);
            }
            w.owners = walker.owners;
            w.slots = walker.slots;
            w.ranges = walker.ranges;
            w.proof_nodes = walker.proof_nodes;
            w.slot_no_preimage = walker.slot_no_preimage;
            w.owners_from_flat = walker.owners_from_flat;
            w.holes_from_flat = walker.holes_from_flat;
            w.owners_addr_resolved = walker.owners_addr_resolved;
            w.owners_without_account = walker.owners_without_account;
            if (w.error || blocks.aborted() || pres.records() == 0) return;
            // This worker's preimages as one sorted run, for the k-way merge
            // that writes PRES.
            const auto path = j.tmp / ("pres-run-" + std::to_string(w.index) + ".bin");
            if (auto r = write_sorted_run(pres, kPresRec, path); !r) {
                w.error = r.error();
                blocks.fail(r.error());
                return;
            }
            w.run_path = path;
        }

        const HostDb& db_;
        std::vector<Worker> workers_;
        Job job_;
        std::mutex m_;
        std::condition_variable cv_;
        Cmd cmd_{Cmd::kNone};
        uint64_t gen_{0};
        size_t acked_{0};
    };

}  // namespace

// ---------------------------------------------------------------- export

Result<ExportReport> export_checkpoint(const HostDb& db, const ExportOptions& opt) {
    const auto t0 = std::chrono::steady_clock::now();
    ExportReport rep{};

    // One read transaction for the whole walk: the file is one state. With
    // at_boundary the transaction is the one that sees a head on a boundary
    // of the node's diff files, polled for until it appears. The parallel
    // storage walk's workers begin their own transactions in the same
    // attempt, on their own threads: all N+1 must see the same head and the
    // same mdbx txnid -- one snapshot -- or every one is dropped and the
    // attempt repeats. That check is what makes the file one state.
    const unsigned storage_threads = resolve_storage_threads(opt.storage_threads);
    std::optional<StoragePool> pool;
    if (storage_threads > 1) pool.emplace(db, storage_threads);
    std::optional<HostDb::Txn> txn;
    Meta m{};
    {
        bool said = false, said_moved = false;
        for (;;) {
            auto t = db.begin_read();
            if (!t) return std::unexpected(t.error());
            m = db.get_meta(*t);
            if (opt.at_boundary == 0 || m.head % opt.at_boundary == 0) {
                bool same = true;
                if (pool) {
                    auto r = pool->open_all(m.head, mdbx_txn_id(t->raw()));
                    if (!r) return std::unexpected(r.error());
                    same = *r;
                    if (!same) {
                        pool->drop_all();
                        if (!said_moved) {
                            log_json("{\"export\":\"snapshot moved while opening the workers; retrying\",\"head\":" +
                                     std::to_string(m.head) + ",\"threads\":" + std::to_string(storage_threads) + "}");
                            said_moved = true;
                        }
                    }
                }
                if (same) {
                    txn.emplace(std::move(*t));
                    break;
                }
            } else if (!said) {
                log_json("{\"export\":\"waiting for boundary\",\"head\":" + std::to_string(m.head) +
                         ",\"boundary\":" + std::to_string(opt.at_boundary) + "}");
                said = true;
            }
            const auto waited = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
            if (waited >= static_cast<double>(opt.at_boundary_wait_s)) {
                log_json("{\"export\":\"no boundary head within the wait\",\"head\":" + std::to_string(m.head) +
                         ",\"boundary\":" + std::to_string(opt.at_boundary) +
                         ",\"wait_s\":" + std::to_string(opt.at_boundary_wait_s) + "}");
                return std::unexpected(Error::kNotFound);
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(250));
        }
    }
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
    if (opt.accounts_from_flat) hdr.flags |= z6s::kFlagUnproven;  // fixed here: every chunk file carries this header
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

    // Chunk mode: a directory of one-section files and a manifest, the
    // manifest written last as the commit point. A directory that already
    // holds one is somebody's checkpoint; refused before anything is written.
    const bool chunked = !opt.out_dir.empty();
    std::filesystem::path out_dir = opt.out_dir;
    if (chunked && out_dir.filename().empty()) out_dir = out_dir.parent_path();  // a trailing slash
    if (chunked) {
        if (std::filesystem::exists(out_dir / "manifest.json")) {
            log_json("{\"export\":\"refused\",\"why\":\"manifest.json exists\",\"dir\":\"" + out_dir.string() + "\"}");
            return std::unexpected(Error::kBadSnapshot);
        }
        std::error_code ec;
        std::filesystem::create_directories(out_dir, ec);
        if (ec) return std::unexpected(Error::kDbIo);
    }
    const std::string generated_at = iso_now();
    std::vector<ChunkEntry> manifest;
    ChunkPlan plan{out_dir, opt.chunk_bytes, &manifest, hdr, generated_at};
    // A failed chunk export leaves its files in place: without manifest.json
    // the directory is simply incomplete (a rerun is refused only on a
    // manifest), and the leftovers are the evidence for the diagnosis.
    // The manifest is the commit point either way.

    const std::filesystem::path tmp = (chunked ? out_dir : opt.out).string() + ".tmp";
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
    if (!chunked) {
        if (auto r = w.open(opt.out, hdr); !r) return std::unexpected(r.error());
    }
    auto section = [&](std::string_view kind, bool rotate = true) {
        return chunked ? SectionOut{plan, kind, rotate} : SectionOut{w, kind};
    };

    // Preimages go through a sort rather than straight out: the walk yields
    // them in keccak order already, but PREA/PRES come after CODE in the
    // file and a 100 GB section cannot wait in memory; and PRES needs a
    // global order with duplicates removed (every contract has a slot 0).
    // Code hashes likewise: one per contract account, tens of millions on
    // mainnet, deduplicated on the merge.
    const size_t sort_bytes = std::max<size_t>(kExportSortBytes, 64 * kPresRec);
    ExternalSorter prea{tmp / "prea", kPreaRec, 32, sort_bytes};
    // PRES: the single-threaded walk's one sorter; the parallel walk's
    // workers each own one (StoragePool) and the section is their k-way merge.
    std::optional<ExternalSorter> pres;
    if (!pool) pres.emplace(tmp / "pres", kPresRec, 32, sort_bytes);
    ExternalSorter codes{tmp / "code", 32, 32, sort_bytes};
    uint64_t addr_no_preimage = 0, slot_no_preimage = 0;
    uint64_t accounts_with_storage = 0;  // the owners the storage walk must reach
    bool sort_failed = false;

    Bytes rec;

    // ---- ACCR -------------------------------------------------------------
    {
        SectionOut out = section(z6s::kind::kAcctRange);
        if (auto r = out.begin(); !r) return std::unexpected(r.error());
        uint64_t count = 0;
        if (opt.accounts_from_flat) {
            // The account section from the flat table (ExportOptions): address order, put in keccak (= trie leaf) order by an external sort, each
            // leaf's RLP rebuilt by synth_account_leaf (what a stub read uses, so the bytes are the trie's own). Ranges are cut at the walker's budget
            // and carry no proof: the importer's recomputed root is their check.
            log_json("{\"export\":\"accounts from flat\",\"why\":\"extent region is patched in place; unproven ranges\"}");
            // keccak(addr) ‖ addr ‖ nonce (u64 le) ‖ balance (be) ‖ code_hash ‖ storage_root; the
            // first 52 bytes are a PREA record.
            constexpr size_t kFlatLeafRec = 32 + 20 + 8 + 32 + 32 + 32;
            static_assert(kFlatLeafRec >= kPreaRec);
            ExternalSorter flat{tmp / "flat", kFlatLeafRec, 32, sort_bytes};
            uint64_t scanned = 0;
            auto scan = db.for_each_account(*txn, [&](const evmc::address& a, const AccountRow& row) {
                uint8_t fr[kFlatLeafRec];
                const auto hashed = keccak_of(ByteView{a.bytes, 20});
                std::memcpy(fr, hashed.bytes, 32);
                std::memcpy(fr + 32, a.bytes, 20);
                z6s::put_u64_le(row.nonce, fr + 52);
                intx::be::store(*reinterpret_cast<uint8_t(*)[32]>(fr + 60), row.balance);
                std::memcpy(fr + 92, row.code_hash.bytes, 32);
                std::memcpy(fr + 124, row.storage_root.bytes, 32);
                if (row.storage_root != ::silkworm::kEmptyRoot && !evmc::is_zero(row.storage_root)) {
                    ++accounts_with_storage;
                }
                if (!flat.add(fr)) {
                    sort_failed = true;
                    return false;
                }
                ++scanned;
                return true;
            });
            if (!scan) return std::unexpected(scan.error());
            if (sort_failed) return std::unexpected(Error::kDbIo);
            log_json("{\"export\":\"accounts scanned\",\"n\":" + std::to_string(scanned) +
                     ",\"sort_runs\":" + std::to_string(flat.runs()) + "}");

            // A range is closed after the leaf that reaches the budget, as the
            // walker closes it, but whether it is the last one is known only
            // when the next leaf arrives or the stream ends: so a full range
            // is held, flushed incomplete by the next leaf, or complete at the
            // end. An empty table gives one empty complete range, as the walk does.
            Range cur{}, held{};
            size_t bytes = 0;
            std::optional<Error> failed;
            auto flush = [&](Range& r, bool complete) {
                r.complete = complete;
                rec.clear();
                encode_range(r, rec);
                const evmc::bytes32* first = r.leaves.empty() ? nullptr : &r.leaves.front().key;
                const evmc::bytes32* last = r.leaves.empty() ? nullptr : &r.leaves.back().key;
                if (auto x = out.put_record(rec, first, last, nullptr); !x) {
                    failed = x.error();
                    return;
                }
                ++count;
                rep.accounts += r.leaves.size();
                r.leaves.clear();
            };
            // The code table's keys: an account whose flat row names code the
            // table does not hold is checked against every one-bit change of
            // that hash (impl/18 §18.1's 0xdfad4074… had bit 3 of byte 14 set
            // in its flat row; the leaf built from it broke the state root at
            // import). Exactly one match is the row's true hash, the importer's
            // recomputed root checks it again; none leaves the row as it is.
            std::vector<evmc::bytes32> code_keys;
            if (auto r = db.for_each_code_hash(*txn, [&](const evmc::bytes32& h) { code_keys.push_back(h); }); !r) {
                return std::unexpected(r.error());
            }  // already in key order
            const auto has_code = [&](const evmc::bytes32& h) {
                return std::binary_search(code_keys.begin(), code_keys.end(), h,
                                          [](const auto& a, const auto& b) { return cmp32(a, b) < 0; });
            };
            auto r1 = flat.merge([&](const uint8_t* p) {
                if (failed) return;
                if (!held.leaves.empty()) {
                    flush(held, false);
                    if (failed) return;
                }
                // Bounded (max_account_ranges): the leaves past the last range are skipped.
                if (opt.max_account_ranges != 0 && count >= opt.max_account_ranges) return;
                AccountRow row{};
                row.nonce = z6s::get_u64_le(p + 52);
                row.balance = intx::be::load<intx::uint256>(*reinterpret_cast<const uint8_t(*)[32]>(p + 60));
                std::memcpy(row.code_hash.bytes, p + 92, 32);
                std::memcpy(row.storage_root.bytes, p + 124, 32);
                if (row.code_hash != ::silkworm::kEmptyHash && !evmc::is_zero(row.code_hash) &&
                    !has_code(row.code_hash)) {
                    std::optional<evmc::bytes32> fix;
                    int found = 0;
                    for (unsigned bit = 0; bit < 256; ++bit) {
                        evmc::bytes32 c = row.code_hash;
                        c.bytes[bit / 8] ^= static_cast<uint8_t>(1u << (bit % 8));
                        if (has_code(c)) {
                            fix = c;
                            ++found;
                        }
                    }
                    log_json("{\"export\":\"account code hash not in the code table\",\"addr\":\"0x" +
                             ::silkworm::to_hex(ByteView{p + 32, 20}) + "\",\"code_hash\":\"0x" + hex32(row.code_hash) +
                             "\",\"one_bit_matches\":" + std::to_string(found) +
                             (found == 1 ? ",\"repaired_to\":\"0x" + hex32(*fix) + "\"" : std::string{}) + "}");
                    if (found == 1) {
                        row.code_hash = *fix;
                        ++rep.code_hashes_repaired;
                    }
                }
                Leaf l{};
                std::memcpy(l.key.bytes, p, 32);
                uint8_t buf[kLeafRlpMax];
                const size_t n = synth_account_leaf(l.key, 0, row, buf);
                LeafView lv{};
                if (!parse_leaf(ByteView{buf, n}, lv)) {
                    failed = Error::kBadSnapshot;
                    return;
                }
                l.rlp.assign(lv.value.begin(), lv.value.end());
                // What the walker's sink does per leaf: the code hash and the preimage.
                if (row.code_hash != ::silkworm::kEmptyHash && !evmc::is_zero(row.code_hash) &&
                    !codes.add(row.code_hash.bytes)) {
                    failed = Error::kDbIo;
                    return;
                }
                if (opt.preimages) {
                    if (!prea.add(p)) {  // keccak ‖ addr: the record's first kPreaRec bytes
                        failed = Error::kDbIo;
                        return;
                    }
                    ++rep.preimages_addr;
                }
                bytes += 32 + 2 + l.rlp.size();
                cur.leaves.push_back(std::move(l));
                if (bytes >= opt.range_bytes) {
                    held = std::move(cur);
                    cur = Range{};
                    bytes = 0;
                }
            });
            if (!r1) return std::unexpected(r1.error());
            if (failed) return std::unexpected(*failed);
            if (opt.max_account_ranges == 0 || count < opt.max_account_ranges) {
                flush(held.leaves.empty() ? cur : held, true);
                if (failed) return std::unexpected(*failed);
            }
        } else {
            if (db.extent_region() != nullptr) {
                log_json("{\"export\":\"warning\",\"why\":\"account trie rows below extent_k live in the region and "
                         "are not snapshot-isolated beside a running node; use --accounts-from-flat\"}");
            }
            LeafSink sink = [&](const Leaf& l, ByteView stub) {
                ::zilkworm::Account acc{};
                if (decode_trie_account(ByteView{l.rlp.data(), l.rlp.size()}, acc)) {
                    evmc::bytes32 ch{};
                    std::memcpy(ch.bytes, acc.code_hash, 32);
                    if (ch != ::silkworm::kEmptyHash && !evmc::is_zero(ch) && !codes.add(ch.bytes)) sort_failed = true;
                    evmc::bytes32 sr{};
                    std::memcpy(sr.bytes, acc.storage_root, 32);
                    if (sr != ::silkworm::kEmptyRoot && !evmc::is_zero(sr)) ++accounts_with_storage;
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
            for (;;) {
                WalkResult wr = walk_range(db, *txn, evmc::bytes32{}, m.state_root, from, opt.range_bytes, &sink);
                if (sort_failed) return std::unexpected(Error::kDbIo);
                Range& r = wr.range;
                if (!r.leaves.empty() || (count == 0 && r.complete)) {
                    rec.clear();
                    encode_range(r, rec);
                    const evmc::bytes32* first = r.leaves.empty() ? nullptr : &r.leaves.front().key;
                    const evmc::bytes32* last = r.leaves.empty() ? nullptr : &r.leaves.back().key;
                    if (auto x = out.put_record(rec, first, last, nullptr); !x) return std::unexpected(x.error());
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
        }
        rep.account_ranges = count;
        if (auto r = out.end(count); !r) return std::unexpected(r.error());
        rep.files += out.files();
        log_json("{\"export\":\"accounts\",\"n\":" + std::to_string(rep.accounts) +
                 ",\"ranges\":" + std::to_string(count) + "}");
    }

    // ---- STRR ----
    // Per owner in id order, so a store whose ids were allocated in keccak order (the import's) writes its rows in disk order. An owner's ranges
    // may straddle two chunk files; `from` is the owner's. One thread walks the ids; N threads (StoragePool) walk blocks of storage_block_ids
    // ids, each on its own transaction of the same snapshot, and this thread writes the blocks in id order (StorageBlocks): same bytes.
    {
        SectionOut out = section(z6s::kind::kStorRange);
        if (auto r = out.begin(); !r) return std::unexpected(r.error());
        uint64_t count = 0;
        const uint64_t next_id = db.next_owner_id(*txn);
        log_json("{\"export\":\"storage walk\",\"threads\":" + std::to_string(storage_threads) +
                 ",\"owners\":" + std::to_string(next_id > 1 ? next_id - 1 : 0) + "}");
        auto stopped_line = [](uint64_t id, const std::string& at) {
            log_json("{\"export\":\"storage walk stopped\",\"owner_id\":" + std::to_string(id) + ",\"at\":\"" + at +
                     "\"}");
        };
        // A store imported without storage stubs knows most owners by hash only:
        // their addresses come from the flat accounts, or no slot has a preimage.
        std::optional<OwnerAddrs> owner_addrs;
        if (opt.preimages && any_owner_by_hash_only(db, *txn, next_id)) {
            auto oa = OwnerAddrs::build(db, *txn);
            if (!oa) return std::unexpected(oa.error());
            owner_addrs = std::move(*oa);
            log_json("{\"export\":\"owner addresses from flat accounts\",\"accounts_with_storage\":" +
                     std::to_string(owner_addrs->size()) + "}");
        }
        const OwnerAddrs* oa_ptr = owner_addrs ? &*owner_addrs : nullptr;
        if (!pool) {
            StorageWalker walker{db, opt, only, *txn, *pres, tmp, oa_ptr};
            for (uint64_t id = 1; id < next_id; ++id) {
                auto r = walker.walk_owner(
                    id,
                    [&](std::span<const uint8_t> range_rec, const evmc::bytes32& first, const evmc::bytes32& last,
                        const evmc::bytes32& owner) -> Result<void> {
                        return out.put_record(range_rec, &first, &last, &owner);
                    },
                    [&](uint64_t sid, const evmc::bytes32& owner, const std::string& at) {
                        rep.incomplete.emplace_back(owner, at);
                        stopped_line(sid, at);
                    },
                    [] { return false; });
                if (!r) return std::unexpected(r.error());
            }
            rep.owners += walker.owners;
            rep.slots += walker.slots;
            rep.proof_nodes += walker.proof_nodes;
            slot_no_preimage += walker.slot_no_preimage;
            rep.owners_from_flat += walker.owners_from_flat;
            rep.holes_from_flat += walker.holes_from_flat;
            rep.owners_addr_resolved += walker.owners_addr_resolved;
            rep.owners_without_account += walker.owners_without_account;
            count = walker.ranges;
        } else {
            // In flight at most storage_window_blocks blocks (each at most storage_spill_bytes in
            // memory, the rest in its spill file), so the writer bounds the workers.
            const uint64_t window = opt.storage_window_blocks != 0 ? opt.storage_window_blocks
                                                                  : std::numeric_limits<uint64_t>::max();
            StorageBlocks blocks{next_id, opt.storage_block_ids, window};
            pool->start_walk(StoragePool::Job{&opt, &only, tmp, sort_bytes, &blocks, oa_ptr});
            std::vector<uint8_t> payload;
            uint8_t tag = 0;
            while (auto b = blocks.take()) {
                StorageBlockReader rdr{*b};
                if (!rdr.ok()) {
                    blocks.fail(Error::kDbIo);
                    break;
                }
                for (;;) {
                    auto n = rdr.next(tag, payload);
                    if (!n) {
                        blocks.fail(n.error());
                        break;
                    }
                    if (!*n) break;
                    if (tag == StorageBlock::kRecord && payload.size() >= 96) {
                        evmc::bytes32 owner{}, first{}, last{};
                        std::memcpy(owner.bytes, payload.data(), 32);
                        std::memcpy(first.bytes, payload.data() + 32, 32);
                        std::memcpy(last.bytes, payload.data() + 64, 32);
                        if (auto x = out.put_record({payload.data() + 96, payload.size() - 96}, &first, &last, &owner);
                            !x) {
                            blocks.fail(x.error());
                            break;
                        }
                        ++count;
                    } else if (tag == StorageBlock::kStopped && payload.size() >= 40) {
                        evmc::bytes32 owner{};
                        std::memcpy(owner.bytes, payload.data() + 8, 32);
                        const std::string at{reinterpret_cast<const char*>(payload.data() + 40), payload.size() - 40};
                        rep.incomplete.emplace_back(owner, at);
                        stopped_line(z6s::get_u64_le(payload.data()), at);
                    } else {
                        blocks.fail(Error::kDbIo);
                        break;
                    }
                }
                if (blocks.aborted()) break;
            }
            pool->wait_walk();
            if (const auto e = blocks.error()) return std::unexpected(*e);
            for (const auto& wk : pool->workers()) {
                if (wk.error) return std::unexpected(*wk.error);
                rep.owners += wk.owners;
                rep.slots += wk.slots;
                rep.proof_nodes += wk.proof_nodes;
                slot_no_preimage += wk.slot_no_preimage;
                rep.owners_from_flat += wk.owners_from_flat;
                rep.holes_from_flat += wk.holes_from_flat;
                rep.owners_addr_resolved += wk.owners_addr_resolved;
                rep.owners_without_account += wk.owners_without_account;
            }
        }
        rep.storage_ranges = count;
        // A missed owner leaves its account's root with no trie: the import refuses that file.
        if (!bounded && rep.incomplete.empty() && rep.owners != accounts_with_storage) {
            log_json("{\"export\":\"refused\",\"why\":\"storage walk missed owners\",\"owners\":" +
                     std::to_string(rep.owners) + ",\"accounts_with_storage\":" +
                     std::to_string(accounts_with_storage) + "}");
            return std::unexpected(Error::kBadSnapshot);
        }
        if (auto r = out.end(count); !r) return std::unexpected(r.error());
        rep.files += out.files();
        log_json("{\"export\":\"storage\",\"owners\":" + std::to_string(rep.owners) +
                 ",\"slots\":" + std::to_string(rep.slots) + ",\"ranges\":" + std::to_string(count) +
                 ",\"owners_addr_resolved\":" + std::to_string(rep.owners_addr_resolved) +
                 ",\"owners_without_account\":" + std::to_string(rep.owners_without_account) +
                 ",\"slot_no_preimage\":" + std::to_string(slot_no_preimage) + "}");
    }

    // ---- CODE -------------------------------------------------------------
    {
        SectionOut out = section(z6s::kind::kCode);
        if (auto r = out.begin(); !r) return std::unexpected(r.error());
        uint8_t last[32];
        bool have_last = false;
        std::optional<Error> failed;
        Bytes crec;
        auto r1 = codes.merge([&](const uint8_t* p) {
            if (failed) return;  // the merge cannot be stopped; the rest is skipped
            if (have_last && std::memcmp(last, p, 32) == 0) return;  // the same code, another account
            std::memcpy(last, p, 32);
            have_last = true;
            evmc::bytes32 h{};
            std::memcpy(h.bytes, p, 32);
            const auto c = db.get_code(*txn, h);
            if (!c) {
                // An account commits to code the store does not hold. The
                // state root still verifies — the trie hashes the commitment,
                // not the bytecode — so the export stands; the count lands in
                // the manifest meta and the hash in the log, for the hunt.
                log_json("{\"export\":\"code missing\",\"hash\":\"" + hex32(h) + "\"}");
                ++rep.codes_missing;
                return;
            }
            // hash ‖ u32 len ‖ code as one record, so one call carries the key.
            crec.clear();
            crec.append(h.bytes, 32);
            put_u32(crec, c->size());
            crec.append(c->data(), c->size());
            if (auto x = out.put_raw(crec, &h); !x) {
                failed = x.error();
                return;
            }
            ++rep.codes;
            rep.code_bytes += c->size();
        });
        if (!r1) return std::unexpected(r1.error());
        if (failed) return std::unexpected(*failed);
        if (auto r = out.end(rep.codes); !r) return std::unexpected(r.error());
        rep.files += out.files();
    }

    // ---- PREA / PRES ------------------------------------------------------
    if (opt.preimages) {
        {
            SectionOut out = section(z6s::kind::kPreimAddr);
            if (auto r = out.begin(); !r) return std::unexpected(r.error());
            std::optional<Error> failed;
            auto r1 = prea.merge([&](const uint8_t* p) {
                if (failed) return;
                evmc::bytes32 k{};
                std::memcpy(k.bytes, p, 32);
                if (auto x = out.put_raw({p, kPreaRec}, &k); !x) failed = x.error();
            });
            if (!r1) return std::unexpected(r1.error());
            if (failed) return std::unexpected(*failed);
            if (auto r = out.end(rep.preimages_addr); !r) return std::unexpected(r.error());
            rep.files += out.files();
        }
        {
            SectionOut out = section(z6s::kind::kPreimSlot);
            if (auto r = out.begin(); !r) return std::unexpected(r.error());
            uint8_t last[32];
            bool have_last = false;
            std::optional<Error> failed;
            // The parallel walk's per-worker runs, k-way merged, are the
            // same ascending stream the one sorter yields.
            auto merge_pres = [&](const std::function<void(const uint8_t*)>& cb) -> Result<void> {
                if (!pool) return pres->merge(cb);
                std::vector<std::filesystem::path> runs;
                for (const auto& wk : pool->workers()) {
                    if (!wk.run_path.empty()) runs.push_back(wk.run_path);
                }
                return merge_sorted_runs(runs, kPresRec, 32, cb);
            };
            auto r2 = merge_pres([&](const uint8_t* p) {
                if (failed) return;
                if (have_last && std::memcmp(last, p, 32) == 0) return;  // the same slot, another contract
                std::memcpy(last, p, 32);
                have_last = true;
                evmc::bytes32 k{};
                std::memcpy(k.bytes, p, 32);
                if (auto x = out.put_raw({p, kPresRec}, &k); !x) {
                    failed = x.error();
                    return;
                }
                ++rep.preimages_slot;
            });
            if (!r2) return std::unexpected(r2.error());
            if (failed) return std::unexpected(*failed);
            if (auto r = out.end(rep.preimages_slot); !r) return std::unexpected(r.error());
            rep.files += out.files();
        }
    }

    // ---- HDRS -------------------------------------------------------------
    {
        SectionOut out = section(z6s::kind::kHdrs, /*rotate=*/false);  // one file: 257 headers
        if (auto r = out.begin(); !r) return std::unexpected(r.error());
        const uint64_t from = m.head + 1 > opt.header_window ? m.head + 1 - opt.header_window : 0;
        Bytes hrec;
        for (uint64_t n = from; n <= m.head; ++n) {
            auto rlp = db.get_header_rlp(*txn, n);
            if (!rlp || rlp->empty()) continue;  // pruned; the anchor was checked above
            hrec.clear();
            hrec.resize(12);
            z6s::put_u64_le(n, hrec.data());
            z6s::put_u32_le(static_cast<uint32_t>(rlp->size()), hrec.data() + 8);
            hrec.append(rlp->data(), rlp->size());
            if (auto x = out.put_raw(hrec, nullptr); !x) return std::unexpected(x.error());
            ++rep.headers;
        }
        if (auto r = out.end(rep.headers); !r) return std::unexpected(r.error());
        rep.files += out.files();
    }

    // ---- metadata ---------------------------------------------------------
    nlohmann::json j;
    j["producer"] = "z6m export_checkpoint";
    j["generated_at"] = generated_at;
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
        o["at_boundary"] = opt.at_boundary;
        o["accounts_from_flat"] = opt.accounts_from_flat;
        o["storage_threads"] = storage_threads;
        j["options"] = o;
    }
    j["accounts"] = rep.accounts;
    j["account_ranges"] = rep.account_ranges;
    j["owners"] = rep.owners;
    j["accounts_with_storage"] = accounts_with_storage;
    j["slots"] = rep.slots;
    j["storage_ranges"] = rep.storage_ranges;
    j["codes"] = rep.codes;
    j["code_bytes"] = rep.code_bytes;
    j["codes_missing"] = rep.codes_missing;
    j["code_hashes_repaired"] = rep.code_hashes_repaired;
    j["preimages_addr"] = rep.preimages_addr;
    j["preimages_slot"] = rep.preimages_slot;
    j["addr_no_preimage"] = addr_no_preimage;
    j["slot_no_preimage"] = slot_no_preimage;
    j["owners_from_flat"] = rep.owners_from_flat;
    j["holes_from_flat"] = rep.holes_from_flat;
    j["owners_addr_resolved"] = rep.owners_addr_resolved;
    j["owners_without_account"] = rep.owners_without_account;
    j["headers"] = rep.headers;
    j["proof_nodes"] = rep.proof_nodes;
    {
        nlohmann::json inc = nlohmann::json::array();
        for (const auto& [owner, why] : rep.incomplete) {
            inc.push_back({{"owner", "0x" + hex32(owner)}, {"stopped_at", why}});
        }
        j["incomplete"] = inc;
    }
    if (chunked) {
        nlohmann::json man;
        man["format"] = kChunkFormat;
        man["chunk_bytes"] = opt.chunk_bytes;
        man["meta"] = j;
        nlohmann::json files = nlohmann::json::array();
        for (const auto& e : manifest) {
            files.push_back(chunk_entry_json(e));
            rep.bytes += e.bytes;
        }
        man["files"] = files;
        if (auto r = write_manifest(out_dir, man); !r) return std::unexpected(r.error());
        log_json("{\"export\":\"manifest\",\"dir\":\"" + out_dir.string() + "\",\"files\":" + std::to_string(rep.files) +
                 ",\"bytes\":" + std::to_string(rep.bytes) + "}");
    } else {
        if (auto r = w.close(j.dump()); !r) return std::unexpected(r.error());
        rep.bytes = w.bytes_written();
        rep.files = 1;
    }
    rep.seconds = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
    return rep;
}

// ---------------------------------------------------------------- import

Result<ImportReport> import_checkpoint(HostDb& db, const ImportOptions& opt) {
    const auto t0 = std::chrono::steady_clock::now();
    ImportReport rep{};

    // ---- the file(s), before anything is written --------------------------
    auto src = opt.in_dir.empty() ? Source::open_single(opt.in) : Source::open_dir(opt.in_dir);
    if (!src) return std::unexpected(src.error());
    const z6s::Header& hdr = src->hdr;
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

    MultiSorted prea{src->of(z6s::kind::kPreimAddr), kPreaRec};
    MultiSorted pres{src->of(z6s::kind::kPreimSlot), kPresRec};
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

    // ---- the extent region, when asked for ---------------------------------
    // Built on the side with the bulk builder, as z6m_dbcopy --extent-dir
    // builds it: the store's own route into a region (HostDb::Options::
    // extent_dir) goes through the write-ahead log one batch at a time,
    // which is the right path for a block and the wrong one for 10^8 rows.
    // So the HostDb must have been opened without a region, or every row at
    // depth >= k would be written twice, once by each route.
    const bool build_region = !opt.extent_dir.empty();
    std::unique_ptr<ExtentRegion> region;
    std::unique_ptr<ExtentRegion::Builder> ext_builder;
    if (build_region) {
        if (db.extent_region() != nullptr) {
            log_json("{\"import\":\"refused\",\"why\":\"the store already routes rows to a region; open it without one\"}");
            return std::unexpected(Error::kBadSnapshot);
        }
        if (opt.extent_k == 0 || opt.extent_k > kExtentKMax) {
            log_json("{\"import\":\"refused\",\"why\":\"extent_k out of range\",\"extent_k\":" +
                     std::to_string(opt.extent_k) + "}");
            return std::unexpected(Error::kBadSnapshot);
        }
        ExtentRegion::Options eo{};
        eo.prefix_nibbles = opt.extent_k;
        eo.build_fill = kExtentBuildFill;
        auto reg = ExtentRegion::open(opt.extent_dir, "account", eo);
        if (!reg) return std::unexpected(reg.error());
        region = std::move(*reg);
        if (region->stats().extents != 0) {
            log_json("{\"import\":\"refused\",\"why\":\"extent region is not empty\",\"dir\":\"" +
                     opt.extent_dir.string() + "\"}");
            return std::unexpected(Error::kBadSnapshot);
        }
        ext_builder = std::make_unique<ExtentRegion::Builder>(*region);
    }

    // ---- headers ----------------------------------------------------------
    {
        BatchTxn bt{db, opt.txn_batch_rows};
        bool saw_anchor = false;
        for (const auto body : src->of(z6s::kind::kHdrs)) {
        size_t pos = 0;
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
        }
        if (!saw_anchor) return std::unexpected(Error::kBadSnapshot);
        if (auto x = bt.commit(); !x) return std::unexpected(x.error());
    }

    // ---- code -------------------------------------------------------------
    {
        BatchTxn bt{db, opt.txn_batch_rows};
        for (const auto body : src->of(z6s::kind::kCode)) {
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

    // Every leaf's slot by sort-merge, not a PRES lookup per leaf: a lookup is a random read into a section larger than a host's memory (72 GB
    // for 1.13 G slots; the storage pass was still in chunk 1 of 42 after 75 min on a 62 GB host). Each leaf's key and STRR position are sorted
    // by key and merged against PRES in one sequential pass (pres.find sees ascending keys, what its galloping search wants); the slots, sorted
    // back into STRR order, are read beside the leaves below. Positions are big-endian, so memcmp orders them.
    constexpr size_t kKeySeqRec = 32 + 8;
    constexpr size_t kSeqSlotRec = 8 + 32;
    const auto put_be64 = [](uint8_t* p, uint64_t v) {
        for (int i = 7; i >= 0; --i, v >>= 8) p[i] = static_cast<uint8_t>(v);
    };
    const auto get_be64 = [](const uint8_t* p) {
        uint64_t v = 0;
        for (int i = 0; i < 8; ++i) v = (v << 8) | p[i];
        return v;
    };
    const auto slots_path = opt.tmp_dir / "strr-slots.bin";
    {
        uint64_t n_leaves = 0, n_found = 0, n_missed = 0;
        ExternalSorter by_key{opt.tmp_dir / "strr-keys", kKeySeqRec, 32, opt.sort_buffer_bytes};
        {
            ChunkCursor c1{src->of(z6s::kind::kStorRange)};
            uint8_t rec[kKeySeqRec];
            while (auto body = c1.next()) {
                auto r = decode_range(*body, /*storage=*/true);
                if (!r) return std::unexpected(Error::kBadSnapshot);
                for (const auto& l : r->leaves) {
                    std::memcpy(rec, l.key.bytes, 32);
                    put_be64(rec + 32, n_leaves++);
                    if (!by_key.add(rec)) return std::unexpected(Error::kDbIo);
                }
            }
            if (c1.truncated()) return std::unexpected(Error::kBadSnapshot);
        }
        ExternalSorter by_seq{opt.tmp_dir / "strr-seq", kSeqSlotRec, 8, opt.sort_buffer_bytes};
        bool add_failed = false;
        auto joined = by_key.merge([&](const uint8_t* p) {
            if (add_failed) return;
            evmc::bytes32 k{};
            std::memcpy(k.bytes, p, 32);
            const uint8_t* ps = pres.find(k);
            if (ps == nullptr) {
                // Named here, an hour in, rather than when the storage pass
                // reaches the leaf; whether PRES really lacks it is then a
                // lookup away.
                if (++n_missed <= 16) {
                    log_json("{\"import\":\"leaf key not in PRES\",\"key\":\"0x" + hex32(k) + "\",\"seq\":" +
                             std::to_string(get_be64(p + 32)) + "}");
                }
                return;
            }
            uint8_t out[kSeqSlotRec];
            std::memcpy(out, p + 32, 8);
            std::memcpy(out + 8, ps + 32, 32);
            if (!by_seq.add(out)) add_failed = true;
            ++n_found;
        });
        if (!joined) return std::unexpected(joined.error());
        if (add_failed) return std::unexpected(Error::kDbIo);
        std::FILE* f = std::fopen(slots_path.c_str(), "wb");
        if (f == nullptr) return std::unexpected(Error::kDbIo);
        bool write_failed = false;
        auto ordered = by_seq.merge([&](const uint8_t* p) {
            if (!write_failed && std::fwrite(p, kSeqSlotRec, 1, f) != 1) write_failed = true;
        });
        const bool closed = std::fclose(f) == 0;
        if (!ordered) return std::unexpected(ordered.error());
        if (write_failed || !closed) return std::unexpected(Error::kDbIo);
        log_json("{\"import\":\"slot preimages joined\",\"leaves\":" + std::to_string(n_leaves) +
                 ",\"with_preimage\":" + std::to_string(n_found) + "}");
    }
    struct RemoveSlots {
        std::filesystem::path p;
        ~RemoveSlots() {
            std::error_code ec;
            std::filesystem::remove(p, ec);
        }
    } remove_slots{slots_path};
    {
        RecordReader slots{slots_path, kSeqSlotRec};
        if (!slots.ok()) return std::unexpected(Error::kDbIo);
        const uint8_t* pending = nullptr;  // the next joined slot, not yet reached
        uint64_t leaf_seq = 0;
        uint64_t join_stale = 0, join_wrong = 0, join_fallback = 0, join_lookups = 0;
        constexpr uint64_t kMaxJoinLookups = 100'000;
        // The rows go to the writer thread, every mdbx write of this pass
        // with them; this thread hashes and stubs, and the pool checks the
        // ranges of a batch ahead of it (the pass is bounded by the writer).
        StorageWriter out{db, opt.txn_batch_rows};
        const bool stub_storage = db.options().stub_storage_leaves;
        PreimageMap pre;
        Bytes payload;
        // HashBuilder writes a leaf as soon as the next key diverges, so its
        // slot preimage is dropped right after: the map stays a few entries
        // deep instead of holding a whole owner (0x06450dee... has 172 M
        // slots, ~31 GB). A preimage missing at lookup only costs a full leaf
        // instead of a stub.
        auto writer = [&](const evmc::bytes32& o, std::span<const uint8_t> p, const evmc::bytes32& h, ByteView rlp) {
            LeafView leaf{};
            evmc::bytes32 key{};
            const bool is_leaf = parse_leaf(rlp, leaf) && leaf_full_key(p, leaf, key);
            // The payload HostDb::put_node_at would write: a stub when the
            // leaf's preimage is known. Its fallback for a miss (the rows one
            // nibble below) finds nothing in a trie being built: a leaf has none.
            stub_payload(o, p, rlp, pre, stub_storage, payload);
            if (!out.row(o, p, h, ByteView{payload.data(), payload.size()})) return false;
            if (is_leaf) pre.erase_slot(o, key);
            return true;
        };
        BulkTrieBuilder trie{writer, evmc::bytes32{}};

        // A batch of ranges in file order, with what the pool computes for
        // each (pure: the proof check, the slot binding, the value) and what
        // the join said for each leaf. Bounded by leaves, not ranges: one
        // owner's ranges carry ~13 k leaves each.
        struct LeafWork {
            evmc::bytes32 slot{};
            bool have_slot{false};  // the join had a record at this leaf's position
            bool bound{false};      // keccak(slot) == the leaf's key
            bool value_ok{false};
            evmc::bytes32 value{};
        };
        struct RangeWork {
            Range r;
            bool unproven{false};
            bool gap_check{false};
            evmc::bytes32 from{};
            evmc::bytes32 proof_root{};
            ProofCheck pc{};
            size_t leaf0{0};
            size_t file{0};  // the chunk it came from, for the log
        };
        constexpr size_t kBatchLeaves = size_t{1} << 18;
        constexpr size_t kBatchRanges = 4096;
        std::vector<RangeWork> batch;
        std::vector<LeafWork> lw;
        const unsigned threads = resolve_import_threads(opt.threads);
        std::unique_ptr<ThreadPool> pool;
        if (threads > 1) pool = std::make_unique<ThreadPool>(threads);
        const std::function<void(unsigned)> check_one = [&](unsigned i) {
            RangeWork& w = batch[i];
            const Range& r = w.r;
            w.proof_root = r.proof.empty() ? ::silkworm::kEmptyRoot
                                           : keccak_of(ByteView{r.proof[0].data(), r.proof[0].size()});
            w.pc = w.unproven ? check_range(r, w.proof_root, true)
                              : verify_range(r, w.proof_root, w.gap_check ? &w.from : nullptr);
            Bytes vbuf;
            for (size_t j = 0; j < r.leaves.size(); ++j) {
                const Leaf& l = r.leaves[j];
                LeafWork& x = lw[w.leaf0 + j];
                if (x.have_slot) x.bound = keccak_of(ByteView{x.slot.bytes, 32}) == l.key;
                // The leaf value is the RLP string of the zeroless value (an
                // empty value is a zero slot, which no trie holds).
                ByteView v{l.rlp.data(), l.rlp.size()};
                vbuf.clear();
                x.value_ok = ::silkworm::rlp::decode(v, vbuf, ::silkworm::rlp::Leftover::kProhibit) && !vbuf.empty() &&
                             vbuf.size() <= 32;
                if (x.value_ok) x.value = pad_left32(ByteView{vbuf.data(), vbuf.size()});
            }
        };

        ChunkCursor cur{src->of(z6s::kind::kStorRange)};
        // The batch's reading side: where each range's proof check starts. An owner's next range starts at 0, then the last key + 1, verified against
        // each range's proof, so ranges chain without a gap. A range after an unproven one (a hole or tail filled from flat) is checked without it:
        // its proof cannot rule out the keys between its end and the next start; the owner's rebuilt root, bound to its account below, covers them.
        bool c_have_owner = false, c_prev_unproven = false;
        evmc::bytes32 c_owner{}, c_from{};
        bool eof = false;

        bool have_owner = false;
        evmc::bytes32 owner{}, claimed{}, last_key{};
        evmc::address owner_addr{};
        bool have_claimed = false, have_last = false;
        uint64_t owner_leaves = 0;
        evmc::bytes32 from{};
        bool owner_done = false;  // a range said the trie ends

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

        uint64_t slots_no_preimage = 0;
        // Leaves the export walked under a verified root but found no slot
        // for anywhere (impl/18 §18.3's two unexplained owners; Erigon's state
        // has no such slot either). The manifest says how many: those keep
        // their trie leaf -- the root must still come out -- and get no flat
        // row, which is how the store they came from ran. One more is refused.
        const uint64_t declared_no_preimage = src->meta.value("slot_no_preimage", uint64_t{0});
        while (!eof) {
            // ---- read a batch, in order: the ranges and each leaf's joined slot
            batch.clear();
            lw.clear();
            while (batch.size() < kBatchRanges && lw.size() < kBatchLeaves) {
                auto rec = cur.next();
                if (!rec) {
                    eof = true;
                    break;
                }
                auto r = decode_range(*rec, /*storage=*/true);
                if (!r) return std::unexpected(Error::kBadSnapshot);
                RangeWork& w = batch.emplace_back();
                w.r = std::move(*r);
                w.file = cur.file();
                if (!c_have_owner || w.r.owner != c_owner) {
                    c_owner = w.r.owner;
                    c_have_owner = true;
                    c_from = evmc::bytes32{};
                    c_prev_unproven = false;
                }
                // The full check for a proven range: rebuilt from its leaves
                // and its proof at the key that follows the previous range.
                // The cheap one only for an unproven file the caller allowed.
                w.unproven = allow_unproven && w.r.proof.empty();
                w.gap_check = !c_prev_unproven;
                w.from = c_from;
                c_prev_unproven = w.unproven;
                if (!w.r.leaves.empty()) {
                    c_from = w.r.leaves.back().key;
                    (void)next_key(c_from);
                }
                w.leaf0 = lw.size();
                for (size_t j = 0; j < w.r.leaves.size(); ++j) {
                    LeafWork& x = lw.emplace_back();
                    // This leaf's slot: the next joined record, if it is this
                    // leaf's position (pass 1 numbered the leaves in this order).
                    const uint64_t seq = leaf_seq++;
                    if (pending == nullptr) pending = slots.next();
                    // A record behind this leaf cannot belong to any later one.
                    // None should exist; one did on the bench host (run 4 of 26,276,965:
                    // every leaf after one point missed, where run 3 over the same
                    // files had matched them), so they are dropped, not trusted.
                    while (pending != nullptr && get_be64(pending) < seq) {
                        if (++join_stale <= 8) {
                            log_json("{\"import\":\"slot join record out of order\",\"seq\":" +
                                     std::to_string(get_be64(pending)) + ",\"leaf\":" + std::to_string(seq) + "}");
                        }
                        pending = slots.next();
                    }
                    if (pending != nullptr && get_be64(pending) == seq) {
                        std::memcpy(x.slot.bytes, pending + 8, 32);  // seq[8] ‖ slot[32]
                        x.have_slot = true;
                        pending = nullptr;
                    }
                }
            }
            if (cur.truncated()) return std::unexpected(Error::kBadSnapshot);

            // ---- check it, on the pool
            if (pool) {
                pool->parallel_for(static_cast<unsigned>(batch.size()), check_one);
            } else {
                for (unsigned i = 0; i < batch.size(); ++i) check_one(i);
            }

            // ---- apply it, in order
            for (RangeWork& w : batch) {
                const Range& r = w.r;
                if (!have_owner || r.owner != owner) {
                    if (auto ok = finish_owner(); !ok) return std::unexpected(ok.error());
                    else if (!*ok) return rep;  // root_ok stays false; nothing further is written
                    owner = r.owner;
                    have_owner = true;
                    have_claimed = have_last = false;
                    owner_leaves = 0;
                    from = evmc::bytes32{};
                    owner_done = false;
                    const uint8_t* pa = prea.find_any(owner);
                    if (pa == nullptr) {
                        log_json("{\"import\":\"owner without address preimage\",\"owner\":\"0x" + hex32(owner) + "\"}");
                        return std::unexpected(Error::kBadSnapshot);
                    }
                    std::memcpy(owner_addr.bytes, pa + 32, 20);
                    if (!out.owner(owner, owner_addr)) return std::unexpected(Error::kDbIo);  // its id, in file order
                    trie.reset(owner);
                    pre.clear();
                }
                // Proven ranges of one owner must all claim the same root; the
                // check against that root verifies the chain below it.
                if (!r.proof.empty()) {
                    if (have_claimed && w.proof_root != claimed) return std::unexpected(Error::kBadSnapshot);
                    claimed = w.proof_root;
                    have_claimed = true;
                }
                if (owner_done) {
                    log_json("{\"import\":\"range rejected\",\"section\":\"STRR\",\"file\":" +
                             std::to_string(w.file) + ",\"owner\":\"0x" + hex32(owner) +
                             "\",\"why\":\"a range after the one that reached the trie's end\"}");
                    return std::unexpected(Error::kBadSnapshot);
                }
                if (!w.pc.ok) {
                    log_json("{\"import\":\"range rejected\",\"section\":\"STRR\",\"file\":" +
                             std::to_string(w.file) + ",\"owner\":\"0x" + hex32(owner) + "\",\"why\":\"" +
                             w.pc.why + "\"}");
                    return std::unexpected(Error::kBadSnapshot);
                }
                ++rep.ranges_checked;
                if (r.complete) owner_done = true;
                if (!r.leaves.empty()) {
                    from = r.leaves.back().key;
                    if (!next_key(from)) owner_done = true;  // nothing can follow the last possible key
                }
                for (size_t j = 0; j < r.leaves.size(); ++j) {
                    const Leaf& l = r.leaves[j];
                    const LeafWork& x = lw[w.leaf0 + j];
                    if (have_last && cmp32(l.key, last_key) <= 0) return std::unexpected(Error::kBadSnapshot);
                    last_key = l.key;
                    have_last = true;
                    const evmc::bytes32* ps = nullptr;
                    evmc::bytes32 fallback{};  // a slot found by lookup
                    // Every slot is bound to its key, so a join that went
                    // wrong costs a lookup rather than a wrong flat row.
                    if (x.have_slot && x.bound) {
                        ps = &x.slot;
                    } else if (x.have_slot && ++join_wrong <= 8) {
                        log_json("{\"import\":\"slot join record for another key\",\"leaf\":" +
                                 std::to_string(leaf_seq - lw.size() + w.leaf0 + j) + ",\"key\":\"0x" + hex32(l.key) +
                                 "\"}");
                    }
                    if (ps == nullptr) {
                        // A lookup is a random read into PRES: a join that has
                        // lost its place for good would make every leaf one, run
                        // 1's days-long pattern. Past this many the join file is
                        // what is broken; fail and rerun instead.
                        if (++join_lookups > kMaxJoinLookups) {
                            log_json("{\"import\":\"failed\",\"why\":\"slot join lost its place\",\"lookups\":" +
                                     std::to_string(join_lookups) + ",\"leaf\":" +
                                     std::to_string(leaf_seq - lw.size() + w.leaf0 + j) + "}");
                            return std::unexpected(Error::kDbIo);
                        }
                        if (const uint8_t* f = pres.find_any(l.key);
                            f != nullptr && keccak_of(ByteView{f + 32, 32}) == l.key) {
                            std::memcpy(fallback.bytes, f + 32, 32);
                            ps = &fallback;
                            ++join_fallback;
                        }
                    }
                    if (ps == nullptr) {
                        // Counted to the end of the section, so the refusal says
                        // how incomplete PRES is rather than naming the first hole.
                        if (++slots_no_preimage <= 64) {
                            log_json("{\"import\":\"slot without preimage\",\"owner\":\"0x" + hex32(owner) +
                                     "\",\"key\":\"0x" + hex32(l.key) + "\",\"declared\":" +
                                     std::to_string(declared_no_preimage) + "}");
                        }
                        if (slots_no_preimage <= declared_no_preimage) {
                            trie.add_leaf(l.key, ByteView{l.rlp.data(), l.rlp.size()});
                            ++owner_leaves;
                        }
                        continue;
                    }
                    if (!x.value_ok) return std::unexpected(Error::kBadSnapshot);
                    pre.add_slot_hashed(owner, l.key, *ps);
                    trie.add_leaf(l.key, ByteView{l.rlp.data(), l.rlp.size()});
                    ++owner_leaves;
                    uint8_t fr[kFlatStorRec];
                    std::memcpy(fr, owner_addr.bytes, 20);
                    std::memcpy(fr + 20, ps->bytes, 32);
                    std::memcpy(fr + 52, x.value.bytes, 32);
                    if (!stor_sort.add(fr)) return std::unexpected(Error::kDbIo);
                    ++rep.slots;
                }
                if (!out.ok()) break;  // the writer failed: finish() says why
            }
            if (!out.ok()) break;
        }
        if (join_stale != 0 || join_wrong != 0 || join_fallback != 0) {
            log_json("{\"import\":\"slot join repaired\",\"stale\":" + std::to_string(join_stale) +
                     ",\"wrong_key\":" + std::to_string(join_wrong) + ",\"by_lookup\":" +
                     std::to_string(join_fallback) + "}");
        }
        if (out.ok() && slots_no_preimage > declared_no_preimage) {
            log_json("{\"import\":\"refused\",\"why\":\"slots without preimage\",\"declared\":" +
                     std::to_string(declared_no_preimage) + ",\"missing\":" +
                     std::to_string(slots_no_preimage) + ",\"slots\":" + std::to_string(rep.slots + slots_no_preimage) +
                     "}");
            return std::unexpected(Error::kBadSnapshot);
        }
        if (slots_no_preimage != 0) {
            log_json("{\"import\":\"leaves kept without a flat row\",\"n\":" + std::to_string(slots_no_preimage) + "}");
        }
        if (out.ok()) {
            if (auto ok = finish_owner(); !ok) return std::unexpected(ok.error());
            else if (!*ok) return rep;
        }
        if (auto x = out.finish(); !x) return std::unexpected(x.error());
        rep.node_rows += trie.rows_written();
        log_json("{\"import\":\"storage tries done\",\"slots\":" + std::to_string(rep.slots) +
                 ",\"rows\":" + std::to_string(trie.rows_written()) + ",\"threads\":" + std::to_string(threads) + "}");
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
        Bytes payload, ext_row;
        auto writer = [&](const evmc::bytes32& o, std::span<const uint8_t> p, const evmc::bytes32& h, ByteView rlp) {
            LeafView leaf{};
            evmc::bytes32 key{};
            const bool is_leaf = parse_leaf(rlp, leaf) && leaf_full_key(p, leaf, key);
            if (ext_builder && p.size() >= opt.extent_k) {
                // Below the split: the row goes to the region, never to nodes_p, exactly the row HostDb::put_node_at would have written: fp(8) | payload
                // (node_key.hpp), a stub when the leaf's preimage is known (always here: PREA was required complete). HashBuilder emits every node under a
                // prefix before it reads a leaf of the next, so rows arrive prefix by prefix; within a prefix the builder sorts.
                stub_payload(o, p, rlp, pre, /*allow_storage=*/false, payload);
                ext_row.clear();
                ext_row.append(h.bytes, kRowHash);
                ext_row.append(payload);
                if (auto x = ext_builder->add(p, ByteView{ext_row.data(), ext_row.size()}); !x) {
                    // Said here, since the builder's failure reaches the
                    // caller as the trie builder's bare kDbIo.
                    log_json(std::string{"{\"import\":\"extent builder failed\",\"error\":\""} + to_string(x.error()) +
                             "\",\"path\":\"" + nibbles_hex(p) + "\"}");
                    return false;
                }
                ++rep.extent_rows;
            } else {
                auto t = bt.get();
                if (!t) return false;
                if (!db.put_node_at(**t, o, p, h, rlp, pre)) return false;
                if (!bt.tick()) return false;
            }
            if (is_leaf) pre.erase_account(key);
            return true;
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

        ChunkCursor cur{src->of(z6s::kind::kAcctRange)};
        evmc::bytes32 last_key{}, from{};
        bool have_last = false, saw_complete = false;
        uint64_t accounts_no_preimage = 0;
        while (auto rec = cur.next()) {
            auto r = decode_range(*rec, /*storage=*/false);
            if (!r) return std::unexpected(Error::kBadSnapshot);
            if (saw_complete) {
                log_json("{\"import\":\"range rejected\",\"section\":\"ACCR\",\"file\":" + std::to_string(cur.file()) +
                         ",\"why\":\"a range after the one that reached the trie's end\"}");
                return std::unexpected(Error::kBadSnapshot);
            }
            const ProofCheck pc = allow_unproven && r->proof.empty() ? check_range(*r, hdr.state_root, true)
                                                                     : verify_range(*r, hdr.state_root, &from);
            if (!pc.ok) {
                log_json("{\"import\":\"range rejected\",\"section\":\"ACCR\",\"file\":" + std::to_string(cur.file()) +
                         ",\"why\":\"" + pc.why + "\"}");
                return std::unexpected(Error::kBadSnapshot);
            }
            ++rep.ranges_checked;
            if (r->complete) saw_complete = true;
            if (!r->leaves.empty()) {
                from = r->leaves.back().key;
                if (!next_key(from)) saw_complete = true;
            }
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
        if (ext_builder) {
            // Seal the last extent, fsync, write the directory, truncate the
            // log: the region is complete and closed before anything says
            // the store has one, so a reopen recovers nothing.
            if (auto x = ext_builder->finish(); !x) return std::unexpected(x.error());
            const auto es = region->stats();
            log_json("{\"import\":\"extent region built\",\"rows\":" + std::to_string(rep.extent_rows) +
                     ",\"record_bytes\":" + std::to_string(es.record_bytes) + ",\"extents\":" +
                     std::to_string(es.extents) + ",\"file_bytes\":" + std::to_string(es.file_bytes) + "}");
            ext_builder.reset();
            region.reset();
        }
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
        if (build_region) {
            // The stamp z6m_dbcopy writes last, when every row is in: the
            // split depth and a zero region sequence (host_db.cpp reads both
            // at open; HostDb::put_meta does not carry them, and HostDb only
            // writes extent_k itself when a fresh store is opened with a
            // region, which this store was not). Raw, under the names
            // host_db.cpp uses, through the transaction's own handle. From
            // here on the store opens only with Options::extent_dir.
            MDBX_dbi meta_dbi = 0;
            int rc = mdbx_dbi_open(txn->raw(), "meta", MDBX_DB_ACCEDE, &meta_dbi);
            const uint8_t ek = opt.extent_k;
            const uint8_t zero8[8]{};
            MDBX_val kk{const_cast<char*>("extent_k"), 8}, kv{const_cast<uint8_t*>(&ek), 1};
            MDBX_val sk{const_cast<char*>("extent_seq"), 10}, sv{const_cast<uint8_t*>(zero8), 8};
            if (rc == MDBX_SUCCESS) rc = mdbx_put(txn->raw(), meta_dbi, &kk, &kv, MDBX_UPSERT);
            if (rc == MDBX_SUCCESS) rc = mdbx_put(txn->raw(), meta_dbi, &sk, &sv, MDBX_UPSERT);
            if (rc != MDBX_SUCCESS) return std::unexpected(Error::kDbIo);
        }
        if (auto x = txn->commit(); !x) return std::unexpected(x.error());
    }
    rep.seconds = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
    return rep;
}

}  // namespace zilkworm::host::checkpoint

#endif  // HOST_EXEC
