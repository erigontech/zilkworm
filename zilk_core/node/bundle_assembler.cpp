// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#include "bundle_assembler.hpp"

#include <algorithm>
#include <atomic>
#include <bit>
#include <chrono>
#include <cstring>
#include <exception>
#include <functional>
#include <mutex>
#include <optional>
#include <system_error>
#include <thread>
#include <unordered_set>

#include <zilk_core/core/common_zz/mphf_builder.hpp>
#include <zilk_core/core/rlp/encode.hpp>
#include <zilk_core/core/rlp/encode_vector.hpp>
#include <zilk_core/core/types_zz/flat_bundle.hpp>
#include <zilk_core/core/types_zz/flat_kv.hpp>
#include <zilk_core/node/thread_pool.hpp>

namespace zilkworm::host {

namespace {
    thread_local AssemblyTiming g_timing{};
    std::atomic<size_t> g_helper_min_nodes{kHelperMinNodes};

    // ---- the code-identity check (the node's own sanitize of the witness) ----
    // The stateless sanitize the guest runs over the served witness begins by
    // binding every code entry's identity to its trie-key hash, and a witness
    // that fails it is rejected by the prover: a code entry whose bytes do not
    // hash to its key is our bug, never the block's. The check runs where the
    // code store is built -- on the assembler's helper thread, inside the
    // codes_ms window the VALID line already carries -- and costs one keccak
    // pass over the code bytes the block read, fanned out over short-lived
    // threads when the store is big so that its wall time stays under half a
    // millisecond. The last mismatch the process saw is kept for the pipeline's
    // log, which sends the block through rerun_without_reuse so that the witness
    // that is served is one a plain execution produced.
    std::mutex g_mismatch_mu;
    CodeMismatchReport g_mismatch;
    bool g_mismatch_set{false};

    void record_code_mismatch(const evmc::bytes32& key, const evmc::bytes32& got, uint32_t len,
                              const std::vector<::zilkworm::DirectState::AccountInfo>& accounts) noexcept {
        // The report is best effort: it is built inside a noexcept check on a
        // helper thread, and a mismatch must fail the assembly, never the process.
        std::vector<evmc::address> addrs;
        try {
            for (const auto& a : accounts) {
                if (std::memcmp(a.account.code_hash, key.bytes, 32) == 0) addrs.push_back(a.addr);
            }
        } catch (...) {
            addrs.clear();
        }
        try {
            std::lock_guard lk{g_mismatch_mu};
            // The LAST mismatch is the one to keep: the pipeline reads the report as soon as its own
            // assembly failed, and helpers are joined before that, so the last is the one it failed on.
            g_mismatch = CodeMismatchReport{key, got, len, std::move(addrs)};
            g_mismatch_set = true;
        } catch (...) {
        }
    }

    // One chunk of the check: keccak over every entry's bytes in [from, to). False on the first
    // mismatch, which is recorded (the accounts that carry the key are named once, by the loser).
    bool verify_code_identity_chunk(const std::vector<std::pair<evmc::bytes32, Bytes>>& codes,
                                    const std::vector<::zilkworm::DirectState::AccountInfo>& accounts,
                                    size_t from, size_t to) noexcept {
        for (size_t i = from; i < to; ++i) {
            const auto& [h, code] = codes[i];
            if (code.empty()) continue;  // dropped before the store, never looked up
            const auto got = silkworm::keccak256(ByteView{code.data(), code.size()});
            if (std::memcmp(got.bytes, h.bytes, 32) != 0) [[unlikely]] {
                record_code_mismatch(h, std::bit_cast<evmc::bytes32>(got),
                                     static_cast<uint32_t>(code.size()), accounts);
                return false;
            }
        }
        return true;
    }

    //! The whole check, fanned out over short-lived threads when the code store is large: one
    //! keccak pass over the block's code bytes is more than the budget for a big block (a mainnet
    //! block's ~1-4 MB of bytecode is milliseconds of keccak single-threaded), and the check must
    //! stay under half a millisecond. Small stores, the common case, run on the calling thread.
    bool verify_code_identity(const std::vector<std::pair<evmc::bytes32, Bytes>>& codes,
                              const std::vector<::zilkworm::DirectState::AccountInfo>& accounts) noexcept {
        if (codes.empty()) return true;
        uint64_t bytes = 0;
        for (const auto& [h, code] : codes) bytes += code.size();
        // ~1.3 ms of keccak per thread measured (770 MB/s); 512 KB per thread keeps the wall time
        // of the fan-out near the budget. Fewer chunks than entries, and only over a threshold:
        // a small block is cheaper checked where it stands.
        const size_t per_chunk = 512u << 10;
        size_t threads = static_cast<size_t>(std::min<uint64_t>(bytes / per_chunk, 7));
        if (bytes % per_chunk != 0) ++threads;
        threads = std::min(threads, codes.size());
        if (threads <= 1) return verify_code_identity_chunk(codes, accounts, 0, codes.size());
        const size_t per_thread = (codes.size() + threads - 1) / threads;
        std::atomic<bool> ok{true};
        {
            std::vector<std::thread> pool;
            pool.reserve(threads - 1);
            size_t spawned = 1;  // chunk 0 is always the calling thread's
            for (size_t t = 1; t < threads; ++t) {
                try {
                    pool.emplace_back([&, t] {
                        const size_t from = t * per_thread;
                        if (from >= codes.size()) return;
                        if (!verify_code_identity_chunk(codes, accounts, from,
                                                        std::min(codes.size(), from + per_thread))) {
                            ok.store(false, std::memory_order_relaxed);
                        }
                    });
                    spawned = t + 1;
                } catch (...) {
                    // A thread the process could not give (a live node runs this
                    // under cgroup limits) is no reason to die inside a noexcept
                    // check: the chunks without threads are checked here instead,
                    // after the join, and the check still covers every entry.
                    break;
                }
            }
            if (!verify_code_identity_chunk(codes, accounts, 0, std::min(codes.size(), per_thread))) {
                ok.store(false, std::memory_order_relaxed);
            }
            for (auto& t : pool) t.join();
            for (size_t t = spawned; t < threads; ++t) {
                const size_t from = t * per_thread;
                if (from >= codes.size()) break;
                if (!verify_code_identity_chunk(codes, accounts, from,
                                                std::min(codes.size(), from + per_thread))) {
                    ok.store(false, std::memory_order_relaxed);
                }
            }
        }
        return ok.load(std::memory_order_relaxed);
    }

    inline uint32_t ms_between(std::chrono::steady_clock::time_point a, std::chrono::steady_clock::time_point b) {
        return static_cast<uint32_t>(std::chrono::duration_cast<std::chrono::milliseconds>(b - a).count());
    }
    inline uint32_t us_between(std::chrono::steady_clock::time_point a, std::chrono::steady_clock::time_point b) {
        return static_cast<uint32_t>(std::chrono::duration_cast<std::chrono::microseconds>(b - a).count());
    }

    bool hash_less(const evmc::bytes32& a, const evmc::bytes32& b) noexcept {
        return std::memcmp(a.bytes, b.bytes, 32) < 0;
    }

    // Deterministic ordering. FlatHashMap iteration order is unspecified, and
    // two producers of the same witness must emit identical bytes or the parity
    // check in §15.5 becomes untestable. MphfBuilder places every key by its
    // value, so the order of the adds shows in its output only among records
    // with the same 64-bit key (those it keeps in arrival order); and
    // build_blob_from_accounts sorts accounts and slots itself -- so the codes
    // and nodes, listed in hash order, are the only sort that is needed.
    void sort_by_hash(std::vector<std::pair<evmc::bytes32, Bytes>>& v) {
        std::sort(v.begin(), v.end(), [](const auto& a, const auto& b) { return hash_less(a.first, b.first); });
    }

    // `b` made n bytes long and filled by fill(data, n), which must write every byte and not throw.
    // The point is to skip the zero-fill that resize() does and fill() makes useless (a witness is
    // ~9 MB: ~0.6 ms): C++23's resize_and_overwrite gives the uninitialised memory. A library
    // without it zero-fills first, which costs that and nothing else.
    template <class Fill>
    void fill_buffer(Bytes& b, size_t n, Fill&& fill) {
#ifdef __cpp_lib_string_resize_and_overwrite
        b.resize_and_overwrite(n, [&fill](uint8_t* p, size_t m) noexcept {
            fill(p, m);
            return m;
        });
#else
        b.resize(n);
        fill(b.data(), n);
#endif
    }

    // ---- the node store ----------------------------------------------------

    // A node, where it is: the store is built over the bodies in place, in hash order.
    struct NodeRef {
        const evmc::bytes32* hash;
        const Bytes* rlp;
    };

    // The refs in hash order (memcmp), for hashes that are all different. Different hashes have one
    // order, so any sort gives it and this one is picked for speed: a scatter on the top 11 bits of
    // the hash (a keccak output, spread evenly), then an insertion sort inside each bucket (about
    // five refs) -- the shape of sort_by_key_stable() in mphf_builder.cpp. std::sort of the same
    // refs took ~1 ms for the 11k nodes of a mainnet block, nearly all of it in memcmp, and this
    // sort is on the longest path of the witness.
    void sort_distinct(std::vector<NodeRef>& refs) {
        constexpr unsigned kTopBits = 11;
        constexpr size_t kBuckets = size_t{1} << kTopBits;
        constexpr size_t kInsertionMax = 32;
        const auto less = [](const NodeRef& a, const NodeRef& b) { return hash_less(*a.hash, *b.hash); };
        const size_t n = refs.size();
        if (n < 256) {
            std::sort(refs.begin(), refs.end(), less);
            return;
        }
        const auto bucket_of = [](const NodeRef& r) {
            return (size_t{r.hash->bytes[0]} << 3) | (size_t{r.hash->bytes[1]} >> 5);
        };
        std::vector<uint32_t> start(kBuckets + 1, 0);
        for (const NodeRef& r : refs) ++start[bucket_of(r) + 1];
        for (size_t b = 0; b < kBuckets; ++b) start[b + 1] += start[b];
        std::vector<uint32_t> cur(start.begin(), start.end() - 1);
        std::vector<NodeRef> out(n);
        for (const NodeRef& r : refs) out[cur[bucket_of(r)]++] = r;
        for (size_t b = 0; b < kBuckets; ++b) {
            const size_t lo = start[b];
            const size_t hi = start[b + 1];
            if (hi - lo < 2) continue;
            if (hi - lo <= kInsertionMax) {
                for (size_t k = lo + 1; k < hi; ++k) {
                    const NodeRef v = out[k];
                    size_t m = k;
                    while (m > lo && less(v, out[m - 1])) {
                        out[m] = out[m - 1];
                        --m;
                    }
                    out[m] = v;
                }
            } else {
                // Not what keccak output does; a crafted list could.
                std::sort(out.begin() + static_cast<std::ptrdiff_t>(lo), out.begin() + static_cast<std::ptrdiff_t>(hi), less);
            }
        }
        refs.swap(out);
    }

    // The nodes of a witness, from whichever side supplied them: the recorder's own map (keys are
    // distinct, and nothing is copied or re-listed), or BundleInputs::nodes, a list that may hold
    // anything. Exactly one of the two is filled.
    struct NodeSource {
        FlatHashMap<evmc::bytes32, Bytes> map;
        std::vector<std::pair<evmc::bytes32, Bytes>> list;
    };

    struct NodeStage {
        std::vector<uint8_t> blob;
        uint32_t ms{0}, us{0};
        std::exception_ptr error;  // rethrown by the caller once the rest is in
    };

    // The node store depends on nothing but the nodes. Empty blob for no nodes.
    void run_node_stage(const NodeSource& src, NodeStage& out) {
        const auto t0 = std::chrono::steady_clock::now();
        try {
            std::vector<NodeRef> refs;
            refs.reserve(src.map.size() + src.list.size());
            if (!src.map.empty()) {
                for (const auto& kv : src.map) refs.push_back({&kv.first, &kv.second});
                sort_distinct(refs);
            } else {
                for (const auto& kv : src.list) refs.push_back({&kv.first, &kv.second});
                // The list may repeat a hash, and then the order of the repeats is whatever the sort
                // leaves. Sorting the refs with std::sort in list order permutes them exactly as
                // std::sort of the pairs did (the algorithm sees only comparisons), so the bytes stay
                // what they were.
                std::sort(refs.begin(), refs.end(), [](const NodeRef& a, const NodeRef& b) { return hash_less(*a.hash, *b.hash); });
            }
            if (!refs.empty()) {
                ::zilkworm::MphfBuilder<32> nb{::zilkworm::kMphfNodeStoreMagic, ::zilkworm::kMphfMapVersion};
                // Body is hash ++ rlp (FlatKv layout), referenced in place: the source outlives
                // nb.finalize().
                for (const NodeRef& r : refs) {
                    nb.add_ref(::zilkworm::hash_key8(*r.hash), ByteView{r.hash->bytes, 32}, ByteView{*r.rlp});
                }
                out.blob = std::move(nb).finalize();
            }
        } catch (...) {
            out.error = std::current_exception();
        }
        const auto t1 = std::chrono::steady_clock::now();
        out.ms = ms_between(t0, t1);
        out.us = us_between(t0, t1);
    }

    // ---- the rest of the witness -------------------------------------------

    // What the witness is made of besides the nodes, by reference, valid for the whole call.
    struct Fixed {
        const std::vector<BlockHeader>& ancestors;  // strictly ascending by number, not empty
        std::span<const ByteView> block_rlps;       // not empty
        ByteView genesis_rlp;
        std::string_view network;
        std::span<const uint8_t> block_flags;
    };

    // What the chain consumes: the pre-state's accounts and the codes by hash.
    struct Material {
        std::vector<::zilkworm::DirectState::AccountInfo> accounts;  // present accounts only
        std::vector<std::pair<evmc::bytes32, Bytes>> codes;
    };
    // Fills a Material. It runs on the helper, as the chain's first step, so that reading the
    // recorder is not on the path of the node store.
    using Gather = std::function<void(Material&)>;

    // The recorder's read set as the chain consumes it: the accounts that are present, each with the slots that read
    // non-zero, and the codes -- moved out (the recorder is reset before the next block anyway), or, with `take` false,
    // copied and left where they are, for a first half that may have to be built again if the read set grows before the
    // second begins (PendingWitness).
    Gather recorder_gather(WitnessRecorder& rec, bool take = true) {
        return [&rec, take](Material& m) {
            m.accounts.reserve(rec.accounts().size());
            for (const auto& [addr, r] : rec.accounts()) {
                if (!r.present) continue;  // §6.4: omit, do not zero-fill
                ::zilkworm::DirectState::AccountInfo info{};
                info.addr = addr;
                info.account = r.pre;
                info.storage.reserve(r.slots.size());
                for (const auto& [k, v] : r.slots) {
                    // A slot that read zero has no pre-trie leaf; emitting one would
                    // make check_root insert a leaf that should not exist.
                    if (evmc::is_zero(v)) continue;
                    info.storage.emplace_back(k, v);
                }
                m.accounts.push_back(std::move(info));
            }
            if (take) {
                auto codes = rec.take_codes();
                m.codes.reserve(codes.size());
                for (auto& [h, code] : codes) m.codes.emplace_back(h, std::move(code));
            } else {
                m.codes.reserve(rec.codes().size());
                for (const auto& [h, code] : rec.codes()) m.codes.emplace_back(h, code);
            }
        };
    }

    // Everything the witness holds that needs no trie node: the code store and the pre-state (the
    // accounts, their slots, the block hashes, and the code store inside), and the ancestors.
    struct Chain {
        std::vector<uint8_t> direct_blob;
        Bytes ancestors_rlp;
        uint32_t codes_ms{0}, blob_ms{0}, us{0};
        std::optional<Error> error;
        std::exception_ptr exception;  // rethrown by the caller
    };

    // Runs beside the node store and never throws, so that it can be a thread's whole body.
    void run_chain(const Fixed& fx, const Gather& gather, Chain& out) noexcept {
        const auto t_start = std::chrono::steady_clock::now();
        try {
            // ancestors.back() is trusted as the immediate parent downstream, so verify
            // it here rather than letting a mis-ordered header feed a bogus pre-root.
            // The CLI converter performs the same check
            // (json_witness_to_flat_bundle.cpp:188-208); this is where it now lives.
            {
                silkworm::Block cur;
                ByteView v{fx.block_rlps.front()};
                if (!silkworm::rlp::decode(v, cur, silkworm::rlp::Leftover::kAllow).has_value()) {
                    out.error = Error::kBadRlp;
                    return;
                }
                const BlockHeader& parent = fx.ancestors.back();
                if (parent.number + 1 != cur.header.number || parent.hash() != cur.header.parent_hash) {
                    out.error = Error::kBadPayload;
                    return;
                }
            }

            Material in;
            gather(in);
            sort_by_hash(in.codes);

            const auto t_codes = std::chrono::steady_clock::now();
            // ---- 1. code store -------------------------------------------------
            std::vector<uint8_t> code_blob;
            if (!in.codes.empty()) {
                ::zilkworm::MphfBuilder<32> cb{::zilkworm::kMphfCodeStoreMagic, ::zilkworm::kMphfMapVersion};
                for (const auto& [h, code] : in.codes) {
                    if (code.empty()) continue;  // the guest never looks up empty code
                    // Body is hash ++ code, the FlatKv wire layout, referenced in place:
                    // in.codes outlives cb.finalize() below.
                    cb.add_ref(::zilkworm::hash_key8(h), ByteView{h.bytes, 32}, ByteView{code});
                }
                // The identity check: every entry's bytes must hash to the key they are filed
                // under, which is what the guest's sanitize will demand of the bundle. Fanned
                // out over threads when the store is big; the code store is the helper's, so
                // the block's thread waits for the node store either way.
                if (!verify_code_identity(in.codes, in.accounts)) [[unlikely]] {
                    out.error = Error::kWitnessCodeMismatch;
                    return;
                }
                code_blob = std::move(cb).finalize();
                if (code_blob.empty()) {
                    out.error = Error::kWitnessIncomplete;
                    return;
                }
            }

            const auto t_blob = std::chrono::steady_clock::now();
            // ---- 2. resolve each account's code length -------------------------
            for (auto& a : in.accounts) {
                const auto ch = std::bit_cast<evmc::bytes32>(a.account.code_hash);
                if (ch == silkworm::kEmptyHash) continue;
                const auto it = std::lower_bound(
                    in.codes.begin(), in.codes.end(), ch, [](const auto& p, const evmc::bytes32& k) {
                        return std::memcmp(p.first.bytes, k.bytes, 32) < 0;
                    });
                if (it == in.codes.end() || it->first != ch) {
                    // Not an error: the recorder only holds code that was actually
                    // READ, and a contract can appear in the read set without its code
                    // being fetched -- receiving value touches the account, not the
                    // code. Leaving code_store_len at 0 is correct and keeps the
                    // witness smaller.
                    //
                    // Safe because the guest performs the same execution over the same
                    // block and pre-state, so any code it reads is code the host read,
                    // and is therefore present. The account's code_hash lives in its
                    // leaf RLP either way, so the root is unaffected.
                    continue;
                }
                a.account.code_store_len = static_cast<uint32_t>(it->second.size());
            }
            // The bytecode has been copied into the code store, and nothing reads it again: free it
            // here, where it costs the node store's thread nothing.
            std::vector<std::pair<evmc::bytes32, Bytes>>{}.swap(in.codes);

            // ---- 3. prestate blob ----------------------------------------------
            std::vector<::zilkworm::BlockHashEntry> block_hashes;
            block_hashes.reserve(fx.ancestors.size());
            for (const auto& h : fx.ancestors) {
                ::zilkworm::BlockHashEntry e{};
                e.block_number = h.number;
                const auto hash = h.hash();
                std::memcpy(e.block_hash, hash.bytes, 32);
                block_hashes.push_back(e);
            }
            // build_blob_from_accounts sorts by address and by slot key itself, and sets
            // slot.initial == slot.current -- exactly the semantics of a pre-state.
            out.direct_blob = ::zilkworm::DirectState::build_blob_from_accounts(
                std::move(in.accounts), std::move(block_hashes), std::move(code_blob));
            if (out.direct_blob.empty()) {
                out.error = Error::kWitnessIncomplete;
                return;
            }
            out.codes_ms = ms_between(t_codes, t_blob);
            out.blob_ms = ms_between(t_blob, std::chrono::steady_clock::now());

            // ---- 4. ancestors RLP list -----------------------------------------
            std::vector<Bytes> encoded;
            size_t payload = 0;
            encoded.reserve(fx.ancestors.size());
            for (const auto& h : fx.ancestors) {
                Bytes one;
                silkworm::rlp::encode(one, h);
                payload += one.size();
                encoded.push_back(std::move(one));
            }
            silkworm::rlp::encode_header(out.ancestors_rlp, {.list = true, .payload_length = payload});
            for (const auto& e : encoded) out.ancestors_rlp.append(e.begin(), e.end());
        } catch (...) {
            out.exception = std::current_exception();
        }
        out.us = us_between(t_start, std::chrono::steady_clock::now());
    }

    // Joins the helper on every exit path, so it never outlives what it reads.
    struct JoinOnExit {
        std::thread& t;
        ~JoinOnExit() {
            if (t.joinable()) t.join();
        }
    };

    // What the calling thread does of the second half of an assembly beside the helper: the node store, built from `nodes`
    // (which are freed once it is: nothing reads the bodies any more, the blob has its own copy, and the helper may still
    // be working).
    struct NodePhase {
        NodeStage node;
        bool has_nodes{false};
        std::chrono::steady_clock::time_point t_end;
    };
    NodePhase run_node_phase(NodeSource&& nodes) {
        NodePhase np;
        np.has_nodes = !nodes.map.empty() || !nodes.list.empty();
        run_node_stage(nodes, np.node);
        nodes = NodeSource{};
        np.t_end = std::chrono::steady_clock::now();
        return np;
    }

    // The rest, after the node store: the helper's join (if it is still working), the checks in the order they have always
    // been made, and the envelope, written once. The caller owns `helper`; this joins it.
    Result<Bytes> finish_envelope(const Fixed& fx, Chain& chain, NodePhase& np, std::thread& helper) {
        NodeStage& node = np.node;
        // ---- join the helper ---------------------------------------------------
        if (helper.joinable()) helper.join();
        const auto t_joined = std::chrono::steady_clock::now();
        if (chain.exception) std::rethrow_exception(chain.exception);
        if (chain.error) return std::unexpected(*chain.error);
        if (node.error) std::rethrow_exception(node.error);
        if (np.has_nodes && node.blob.empty()) return std::unexpected(Error::kWitnessIncomplete);

        // ---- the envelope, written once ----------------------------------------
        // Every step that can fail is behind us, so the buffer is sized exactly and each section goes
        // where it belongs: no bundle vector to fill and copy, and no zero-fill of either.
        const size_t bundle_size = ::zilkworm::flat_bundle_size(fx.genesis_rlp.size(), fx.block_rlps, chain.ancestors_rlp.size(),
                                                                chain.direct_blob.size(), node.blob.size(), fx.network.size(),
                                                                fx.block_flags.size());
        Bytes envelope;
        bool written = false;
        fill_buffer(envelope, ::zilkworm::kInputHeaderSizeMFBD + bundle_size, [&](uint8_t* p, size_t n) noexcept {
            const uint32_t magic = ::zilkworm::kInputMagicMFBD;
            const uint32_t version = ::zilkworm::kInputVersionMFBD;
            const uint64_t n_bundles = 1;
            std::memcpy(p + 0, &magic, sizeof magic);
            std::memcpy(p + 4, &version, sizeof version);
            std::memcpy(p + 8, &n_bundles, sizeof n_bundles);
            written = ::zilkworm::write_flat_bundle(
                std::span<uint8_t>{p + ::zilkworm::kInputHeaderSizeMFBD, n - ::zilkworm::kInputHeaderSizeMFBD},
                fx.genesis_rlp, fx.block_rlps, ByteView{chain.ancestors_rlp}, chain.direct_blob, node.blob, fx.network,
                fx.block_flags);
        });
        if (!written) return std::unexpected(Error::kWitnessIncomplete);
        const auto t_end = std::chrono::steady_clock::now();
        // The code store, the pre-state and the node store are built side by side, so their times
        // overlap; rest_ms is this thread's wall time after the node store (the wait for the helper,
        // if it was not done, and the envelope).
        g_timing = AssemblyTiming{chain.codes_ms, chain.blob_ms, node.ms, ms_between(np.t_end, t_end),
                                  node.us, chain.us, us_between(np.t_end, t_joined), us_between(t_joined, t_end)};
        return envelope;
    }

    // The same order of checks as ever -- validation, then the code store and pre-state, then the
    // nodes -- so the same input gets the same error: here that is the helper's result first (it
    // runs the validation), the node store's after.
    Result<Bytes> assemble(const Fixed& fx, const Gather& gather, NodeSource&& nodes) {
        // The node store is the longest of the work, so this thread builds it and a helper builds
        // the rest. It matters which: the same node store (11k nodes, 4.4 MB) took 5.5 ms on a thread
        // started for it and 3.6 ms on the calling one, and with every thread pinned to one kind of
        // core the difference was gone. The machine has 4 performance and 8 efficiency cores, and a
        // new thread often lands on an efficiency core; the engine thread has been on a fast one.
        // The helper's work has slack to give.
        // The helper reads `fx` and the recorder and this thread owns `nodes`; neither touches the
        // other's until the join. If no thread can be created, the same work runs inline.
        Chain chain;
        std::thread helper;
        // A small witness is not worth a thread. The ancestors alone are ~0.4 ms of work every
        // witness has, and a thread's start (a cold core, ~0.4 ms more) costs more than the node store
        // it would overlap. Measured on a mainnet witness thinned out to a given number of nodes,
        // with the helper and without: 560 nodes 1.3 ms against 0.9, 1900 1.8 against 1.6, 2800 2.2
        // against 2.5, 5600 3.3 against 4.5. The crossover is about 2500 nodes (~1 MB).
        if (nodes.map.size() + nodes.list.size() >= g_helper_min_nodes.load(std::memory_order_relaxed)) {
            try {
                helper = std::thread([&fx, &gather, &chain] {
                    // The caller is the thread that executes blocks, pinned to one CPU
                    // when --engine-cpu is set, and a new thread starts with its mask:
                    // without this the helper would share that core with the node store
                    // it is meant to overlap.
                    cpus::restore_startup();
                    run_chain(fx, gather, chain);
                });
            } catch (const std::system_error&) {
            }
        }
        // No helper, by size or because none could be created: the same work runs here.
        if (!helper.joinable()) run_chain(fx, gather, chain);
        const JoinOnExit join_helper{helper};

        auto np = run_node_phase(std::move(nodes));
        return finish_envelope(fx, chain, np, helper);
    }

    // Strictly ascending by number, which is what assemble() wants and what the callers have: then
    // sorting would change nothing, and is skipped.
    bool strictly_ascending(const std::vector<BlockHeader>& v) {
        return std::adjacent_find(v.begin(), v.end(), [](const BlockHeader& a, const BlockHeader& b) {
                   return a.number >= b.number;
               }) == v.end();
    }

    void sort_by_number(std::vector<BlockHeader>& v) {
        std::sort(v.begin(), v.end(), [](const BlockHeader& a, const BlockHeader& b) { return a.number < b.number; });
    }

}  // namespace

Result<Bytes> assemble_mfbd(BundleInputs&& in) {
    if (in.ancestors.empty()) return std::unexpected(Error::kBadPayload);
    if (in.block_rlps.empty()) return std::unexpected(Error::kBadPayload);

    if (!strictly_ascending(in.ancestors)) sort_by_number(in.ancestors);

    std::vector<ByteView> block_views;
    block_views.reserve(in.block_rlps.size());
    for (const auto& b : in.block_rlps) block_views.emplace_back(b);
    const Fixed fx{in.ancestors, block_views, ByteView{in.genesis_rlp}, in.network, in.block_flags};

    NodeSource nodes;
    nodes.list = std::move(in.nodes);
    return assemble(
        fx,
        [&in](Material& m) {
            m.accounts = std::move(in.accounts);
            m.codes = std::move(in.codes);
        },
        std::move(nodes));
}

const AssemblyTiming& last_assembly_timing() noexcept { return g_timing; }

void set_helper_min_nodes_for_test(size_t nodes) noexcept { g_helper_min_nodes.store(nodes, std::memory_order_relaxed); }

std::optional<CodeMismatchReport> last_code_mismatch() noexcept {
    std::lock_guard lk{g_mismatch_mu};
    if (!g_mismatch_set) return std::nullopt;
    return g_mismatch;
}

Result<Bytes> assemble_from_recorder(WitnessRecorder& rec, ByteView block_rlp,
                                     ByteView genesis_rlp,
                                     const std::vector<BlockHeader>& ancestors,
                                     std::string_view network) {
    if (ancestors.empty()) return std::unexpected(Error::kBadPayload);

    // The callers pass the ancestors in order; a list that is not is sorted as a copy.
    std::vector<BlockHeader> sorted;
    const std::vector<BlockHeader>* ordered = &ancestors;
    if (!strictly_ascending(ancestors)) {
        sorted = ancestors;
        sort_by_number(sorted);
        ordered = &sorted;
    }
    const Fixed fx{*ordered, std::span<const ByteView>{&block_rlp, 1}, genesis_rlp, network, {}};

    // The recorder's own map goes to the node store as it is: no list is built from it and no
    // body is moved. This is the one thing taken from the recorder before the helper starts.
    NodeSource nodes;
    nodes.map = rec.take_nodes();
    return assemble(fx, recorder_gather(rec), std::move(nodes));
}

// ---- the half of the witness that does not wait for the fold ---------------------------------------------------

struct PendingWitness::State {
    State(WitnessRecorder& r, std::string_view net, EncodeFn e) : rec{r}, network{net}, encode{std::move(e)} {}

    WitnessRecorder& rec;
    std::vector<BlockHeader> sorted;                       // the ancestors, as a copy, if they were not in order
    const std::vector<BlockHeader>* ordered{nullptr};
    std::string_view network;
    EncodeFn encode;
    bool refused{false};                                   // no ancestors: assemble_from_recorder's error
    uint64_t generation{0};                                // the recorder's read set when the helper began (read_set_generation)
    Bytes genesis_rlp, block_rlp;                          // written by `encode`
    ByteView block_view;                                   // block_rlp, once it is
    Chain chain;
    std::thread helper;
    bool threaded{false};                                  // a thread was made for the first half
    bool used{false};                                      // ...and what it built went into the witness
    uint32_t us{0};                                        // what the helper's first half took: the two encodes and the chain
    std::atomic<bool> done{false};

    // The first half, built from the recorder as it is now; the helper's whole body, and what finish() runs inline if no thread
    // could be made or the read set has grown since. It reads the recorder's accounts, slots and codes and the ancestors, which
    // nothing writes while it runs (the fold beside it notes trie nodes, into a map of the recorder's of its own, and the pipeline
    // joins the helper before anything else can note). Returns the microseconds it took.
    uint32_t build() noexcept {
        const auto t0 = std::chrono::steady_clock::now();
        chain = Chain{};
        genesis_rlp.clear();
        block_rlp.clear();
        try {
            encode(genesis_rlp, block_rlp);
            block_view = ByteView{block_rlp.data(), block_rlp.size()};
            const Fixed fx{*ordered, std::span<const ByteView>{&block_view, 1}, ByteView{genesis_rlp.data(), genesis_rlp.size()},
                           network, {}};
            run_chain(fx, recorder_gather(rec, /*take=*/false), chain);
        } catch (...) {
            chain.exception = std::current_exception();  // rethrown by finish(), as the chain's own is
        }
        return us_between(t0, std::chrono::steady_clock::now());
    }
};

PendingWitness::PendingWitness(WitnessRecorder& rec, const std::vector<BlockHeader>& ancestors, std::string_view network,
                               EncodeFn encode)
    : s_{std::make_unique<State>(rec, network, std::move(encode))} {
    State& st = *s_;
    if (ancestors.empty()) {
        st.refused = true;
        return;
    }
    // The callers pass the ancestors in order; a list that is not is sorted as a copy.
    st.ordered = &ancestors;
    if (!strictly_ascending(ancestors)) {
        st.sorted = ancestors;
        sort_by_number(st.sorted);
        st.ordered = &st.sorted;
    }
    st.generation = rec.read_set_generation();
    try {
        st.helper = std::thread([&st] {
            // As the assembler's own helper: the caller may be pinned to one CPU, and a thread starts with its mask.
            cpus::restore_startup();
            st.us = st.build();
            st.done.store(true, std::memory_order_release);
        });
        st.threaded = true;
    } catch (const std::system_error&) {
        // No thread: finish() does the same work, first.
    }
}

PendingWitness::~PendingWitness() { wait(); }

void PendingWitness::wait() noexcept {
    if (s_ && s_->helper.joinable()) s_->helper.join();
}

bool PendingWitness::on_helper() const noexcept { return s_ && s_->threaded; }

bool PendingWitness::used() const noexcept { return s_ && s_->used; }

uint32_t PendingWitness::overlap_us() const noexcept {
    return s_ && s_->done.load(std::memory_order_acquire) ? s_->us : 0u;
}

Result<Bytes> PendingWitness::finish() {
    State& st = *s_;
    if (st.refused) return std::unexpected(Error::kBadPayload);
    // The read set is what the helper read when it began. If an account, a slot or a code has been added since (the write set's
    // reads, say, of a key the block never read), what it built is of a set that is not the witness's, and is built again here,
    // from the set as it is: what assemble_from_recorder would have made of it. The helper is joined first, so that nothing
    // reads the recorder as it is written to. With no thread at all the same work is done here, before the node store, as
    // assemble() does without a helper.
    wait();
    const bool stale = st.threaded && st.rec.read_set_generation() != st.generation;
    if (!st.threaded || stale) (void)st.build();
    st.used = st.threaded && !stale;
    NodeSource nodes;
    nodes.map = st.rec.take_nodes();
    std::thread no_helper;  // joined: finish_envelope has nothing to wait for
    auto np = run_node_phase(std::move(nodes));
    const Fixed fx{*st.ordered, std::span<const ByteView>{&st.block_view, 1},
                   ByteView{st.genesis_rlp.data(), st.genesis_rlp.size()}, st.network, {}};
    return finish_envelope(fx, st.chain, np, no_helper);
}

}  // namespace zilkworm::host
