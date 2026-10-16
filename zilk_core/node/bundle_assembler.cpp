// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#include "bundle_assembler.hpp"

#include <algorithm>
#include <chrono>
#include <cstring>
#include <exception>
#include <functional>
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
    inline uint32_t ms_between(std::chrono::steady_clock::time_point a, std::chrono::steady_clock::time_point b) {
        return static_cast<uint32_t>(std::chrono::duration_cast<std::chrono::milliseconds>(b - a).count());
    }

    // Deterministic ordering. FlatHashMap iteration order is unspecified, and
    // two producers of the same witness must emit identical bytes or the parity
    // check in §15.5 becomes untestable. MphfBuilder is already deterministic
    // (it keeps a std::map internally), and build_blob_from_accounts sorts
    // accounts and slots itself -- so this is the only sort that is needed.
    void sort_by_hash(std::vector<std::pair<evmc::bytes32, Bytes>>& v) {
        std::sort(v.begin(), v.end(), [](const auto& a, const auto& b) {
            return std::memcmp(a.first.bytes, b.first.bytes, 32) < 0;
        });
    }

    // The node store depends on nothing but the node list, so it runs on a worker
    // while the calling thread builds the code store and the pre-state.
    struct NodeStage {
        std::vector<uint8_t> blob;
        uint32_t ms{0};
        std::exception_ptr error;  // rethrown on the calling thread after the join
    };

    void run_node_stage(std::vector<std::pair<evmc::bytes32, Bytes>>& nodes, NodeStage& out) {
        const auto t0 = std::chrono::steady_clock::now();
        try {
            sort_by_hash(nodes);
            if (!nodes.empty()) {
                ::zilkworm::MphfBuilder<32> nb{::zilkworm::kMphfNodeStoreMagic, ::zilkworm::kMphfMapVersion};
                // Body is hash ++ rlp (FlatKv layout), referenced in place: `nodes`
                // outlives nb.finalize() (the join precedes its last use).
                for (const auto& [h, rlp] : nodes) {
                    nb.add_ref(::zilkworm::hash_key8(h), ByteView{h.bytes, 32}, ByteView{rlp});
                }
                out.blob = std::move(nb).finalize();
            }
        } catch (...) {
            out.error = std::current_exception();
        }
        out.ms = ms_between(t0, std::chrono::steady_clock::now());
    }

    // Joins the worker on every exit path, so it never outlives `in` or the stage.
    struct JoinOnExit {
        std::thread& t;
        ~JoinOnExit() {
            if (t.joinable()) t.join();
        }
    };

}  // namespace

Result<Bytes> assemble_mfbd(BundleInputs&& in) {
    if (in.ancestors.empty()) return std::unexpected(Error::kBadPayload);
    if (in.block_rlps.empty()) return std::unexpected(Error::kBadPayload);

    std::sort(in.ancestors.begin(), in.ancestors.end(),
              [](const BlockHeader& a, const BlockHeader& b) { return a.number < b.number; });

    // ancestors.back() is trusted as the immediate parent downstream, so verify
    // it here rather than letting a mis-ordered header feed a bogus pre-root.
    // The CLI converter performs the same check
    // (json_witness_to_flat_bundle.cpp:188-208); this is where it now lives.
    {
        silkworm::Block cur;
        ByteView v{in.block_rlps.front()};
        if (!silkworm::rlp::decode(v, cur, silkworm::rlp::Leftover::kAllow).has_value()) {
            return std::unexpected(Error::kBadRlp);
        }
        const BlockHeader& parent = in.ancestors.back();
        if (parent.number + 1 != cur.header.number || parent.hash() != cur.header.parent_hash) {
            return std::unexpected(Error::kBadPayload);
        }
    }

    sort_by_hash(in.codes);

    // Node store on a worker. From here until the join, this thread must not
    // touch in.nodes. If no thread can be created, the same work runs inline.
    NodeStage node;
    std::thread node_worker;
    try {
        node_worker = std::thread([&in, &node] {
            // The caller is the thread that executes blocks, pinned to one CPU
            // when --engine-cpu is set, and a new thread starts with its mask:
            // without this the worker would share that core with the code store
            // and pre-state build it is meant to overlap.
            cpus::restore_startup();
            run_node_stage(in.nodes, node);
        });
    } catch (const std::system_error&) {
        run_node_stage(in.nodes, node);
    }
    const JoinOnExit join_node{node_worker};

    const auto t_codes = std::chrono::steady_clock::now();
    // ---- 1. code store -----------------------------------------------------
    std::vector<uint8_t> code_blob;
    if (!in.codes.empty()) {
        ::zilkworm::MphfBuilder<32> cb{::zilkworm::kMphfCodeStoreMagic, ::zilkworm::kMphfMapVersion};
        for (const auto& [h, code] : in.codes) {
            if (code.empty()) continue;  // the guest never looks up empty code
            // Body is hash ++ code, the FlatKv wire layout, referenced in place:
            // in.codes outlives cb.finalize() below.
            cb.add_ref(::zilkworm::hash_key8(h), ByteView{h.bytes, 32}, ByteView{code});
        }
        code_blob = std::move(cb).finalize();
        if (code_blob.empty()) return std::unexpected(Error::kWitnessIncomplete);
    }

    const auto t_blob = std::chrono::steady_clock::now();
    // ---- 2. resolve each account's code length -----------------------------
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

    // ---- 3. prestate blob --------------------------------------------------
    std::vector<::zilkworm::BlockHashEntry> block_hashes;
    block_hashes.reserve(in.ancestors.size());
    for (const auto& h : in.ancestors) {
        ::zilkworm::BlockHashEntry e{};
        e.block_number = h.number;
        const auto hash = h.hash();
        std::memcpy(e.block_hash, hash.bytes, 32);
        block_hashes.push_back(e);
    }
    // build_blob_from_accounts sorts by address and by slot key itself, and sets
    // slot.initial == slot.current -- exactly the semantics of a pre-state.
    std::vector<uint8_t> direct_blob = ::zilkworm::DirectState::build_blob_from_accounts(
        std::move(in.accounts), std::move(block_hashes), std::move(code_blob));
    if (direct_blob.empty()) return std::unexpected(Error::kWitnessIncomplete);

    const auto t_main_end = std::chrono::steady_clock::now();
    // ---- 4. node store: join the worker -------------------------------------
    if (node_worker.joinable()) node_worker.join();
    if (node.error) std::rethrow_exception(node.error);
    if (!in.nodes.empty() && node.blob.empty()) return std::unexpected(Error::kWitnessIncomplete);

    // ---- 5. ancestors RLP list --------------------------------------------
    Bytes ancestors_rlp;
    {
        std::vector<Bytes> encoded;
        size_t payload = 0;
        encoded.reserve(in.ancestors.size());
        for (const auto& h : in.ancestors) {
            Bytes one;
            silkworm::rlp::encode(one, h);
            payload += one.size();
            encoded.push_back(std::move(one));
        }
        silkworm::rlp::encode_header(ancestors_rlp, {.list = true, .payload_length = payload});
        for (const auto& e : encoded) ancestors_rlp.append(e.begin(), e.end());
    }

    // ---- 6. bundle + envelope ---------------------------------------------
    std::vector<ByteView> block_views;
    block_views.reserve(in.block_rlps.size());
    for (const auto& b : in.block_rlps) block_views.emplace_back(b);

    std::vector<uint8_t> bundle = ::zilkworm::build_flat_bundle(
        ByteView{in.genesis_rlp}, std::span<const ByteView>{block_views},
        ByteView{ancestors_rlp}, direct_blob, node.blob, in.network, in.block_flags);
    if (bundle.empty()) return std::unexpected(Error::kWitnessIncomplete);

    Bytes envelope;
    envelope.resize(::zilkworm::kInputHeaderSizeMFBD + bundle.size());
    const uint32_t magic = ::zilkworm::kInputMagicMFBD;
    const uint32_t version = ::zilkworm::kInputVersionMFBD;
    const uint64_t n_bundles = 1;
    std::memcpy(envelope.data() + 0, &magic, sizeof magic);
    std::memcpy(envelope.data() + 4, &version, sizeof version);
    std::memcpy(envelope.data() + 8, &n_bundles, sizeof n_bundles);
    std::memcpy(envelope.data() + ::zilkworm::kInputHeaderSizeMFBD, bundle.data(), bundle.size());
    const auto t_end = std::chrono::steady_clock::now();
    // codes_ms + blob_ms + rest_ms cover this thread's wall time, including any wait for
    // the node worker; nodes_ms is the worker's own duration and overlaps the others.
    g_timing = AssemblyTiming{ms_between(t_codes, t_blob), ms_between(t_blob, t_main_end),
                              node.ms, ms_between(t_main_end, t_end)};
    return envelope;
}

const AssemblyTiming& last_assembly_timing() noexcept { return g_timing; }

Result<Bytes> assemble_from_recorder(WitnessRecorder& rec, ByteView block_rlp,
                                     ByteView genesis_rlp,
                                     const std::vector<BlockHeader>& ancestors,
                                     std::string_view network) {
    BundleInputs in{};
    in.accounts.reserve(rec.accounts().size());
    for (const auto& [addr, r] : rec.accounts()) {
        if (!r.present) continue;  // §6.4: omit, do not zero-fill
        ::zilkworm::DirectState::AccountInfo info{};
        info.addr = addr;
        info.account = r.pre;
        for (const auto& [k, v] : r.slots) {
            // A slot that read zero has no pre-trie leaf; emitting one would
            // make check_root insert a leaf that should not exist.
            if (evmc::is_zero(v)) continue;
            info.storage.emplace_back(k, v);
        }
        in.accounts.push_back(std::move(info));
    }
    {
        auto codes = rec.take_codes();
        in.codes.reserve(codes.size());
        for (auto& [h, code] : codes) in.codes.emplace_back(h, std::move(code));
        auto nodes = rec.take_nodes();
        in.nodes.reserve(nodes.size());
        for (auto& [h, rlp] : nodes) in.nodes.emplace_back(h, std::move(rlp));
    }

    in.ancestors = ancestors;
    in.block_rlps.emplace_back(block_rlp.data(), block_rlp.size());
    in.genesis_rlp.assign(genesis_rlp.data(), genesis_rlp.size());
    in.network = std::string{network};
    return assemble_mfbd(std::move(in));
}

}  // namespace zilkworm::host
