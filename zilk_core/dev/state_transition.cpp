// Copyright 2026 The Zilkworm Authors (modifications)
// Copyright 2025 The Original Silkworm Authors
// SPDX-License-Identifier: Apache-2.0

#include <zilk_core/core/common/host_exec.hpp>
#include "state_transition.hpp"

#include "root_checker.hpp"

#include <algorithm>
#include <bit>
#include <cassert>
#include <cstring>
#include <fstream>
#include <memory>
#include <new>
#include <string_view>
#include <type_traits>
#include <unordered_map>
#include <utility>
#include <vector>

#include <magic_enum/magic_enum.hpp>
#include <zilk_core/core/chain/genesis.hpp>
#include <zilk_core/core/common/test_util.hpp>
#include <zilk_core/core/common/util.hpp>
#include <zilk_core/core/common_zz/keyed_hash_seed.hpp>
#include <zilk_core/core/common_zz/inline_vec.hpp>
#include <zilk_core/core/protocol/blockchain.hpp>
#include <zilk_core/core/protocol/param.hpp>
#include <zilk_core/core/protocol/rule_set.hpp>
#include <zilk_core/core/rlp/encode_vector.hpp>
#include <zilk_core/core/trie/hash_builder.hpp>
#include <zilk_core/core/trie/nibbles.hpp>
#include <zilk_core/core/trie_zz/mpt.hpp>
#include <zilk_core/core/types/address.hpp>
#include <zilk_core/core/types/evmc_bytes32.hpp>
#include <zilk_core/core/types_zz/flat_bundle.hpp>
#include <zilk_core/print.hpp>

#ifdef Z6M_HASH_STATE
// The slib runner arm (S6): parse blocks[i].statelessInputBytes -> HashState -> execute ->
// gather -> accept. These headers are HashState-only (each guarded so the DirectState build
// pulls in nothing from them).
#include <zilk_core/core/state_zz/hash_state.hpp>      // HashState, HashStateView
#include <zilk_core/core/state_zz/slib_input.hpp>      // run_slib, SlibRunResult
#include <zilk_core/dev/check_root_hashstate.hpp>      // check_root_hashstate gather overload
#endif
#ifdef Z6M_ROLLUP
#include <zilk_core/core/eez/public_inputs.hpp>
#include <zilk_core/dev/eez/eez_blob.hpp>
#endif

namespace silkworm::cmd::state_transition {

using silkworm::protocol::Blockchain;
using silkworm::protocol::kMaxRlpBlockSize;

#ifdef Z6M_ROLLUP
const ChainConfig* rollup_chain_config(std::string_view network) noexcept {
    if (network == "chiado") return &kChiadoConfig;
    if (network == "gnosis") return &kGnosisConfig;
    return nullptr;
}
#endif

StateTransition::StateTransition(std::span<uint8_t> envelope) noexcept
    : envelope_{envelope} {
}

namespace {
    // Witness headers decode exactly. A stateless new-payload input (one carrying engine records) also
    // has them chain contiguously up to the parent, as validate_headers requires; elsewhere they only
    // feed the BLOCKHASH walk, which ignores a header no child names (get_block_hash).
    [[maybe_unused]] bool witness_headers_valid(const ::zilkworm::FlatBundle& bundle) {
        if (!bundle.ancestors_well_formed) {
            sys_println("ERROR: malformed witness header");
            return false;
        }
        if (bundle.engine_records.empty() || bundle.ancestor_rlps.empty()) return true;
        std::vector<evmc::bytes32> hashes;
        hashes.reserve(bundle.ancestor_rlps.size());
        for (const auto& h : bundle.ancestor_rlps) hashes.push_back(std::bit_cast<evmc::bytes32>(silkworm::keccak256(h)));
        for (size_t i = 1; i < hashes.size(); ++i) {
            if (bundle.ancestors[i].parent_hash != hashes[i - 1]) {
                sys_println("ERROR: witness headers are not contiguous");
                return false;
            }
        }
        if (bundle.genesis.header.hash() != hashes.back()) {
            sys_println("ERROR: parent header is not the last witness header");
            return false;
        }
        return true;
    }

}  // namespace

const char* engine_mismatch(const Block& block, const ::zilkworm::BlockEngineRecord& rec) {
    if (block.header.hash() != rec.block_hash) return "block hash";
    size_t off = 0;
    for (const auto& txn : block.transactions) {
        if (txn.type != TransactionType::kBlob) continue;
        for (const auto& vh : txn.blob_versioned_hashes) {
            if (off + 32 > rec.versioned_hashes.size() ||
                std::memcmp(vh.bytes, rec.versioned_hashes.data() + off, 32) != 0)
                return "versioned hashes";
            off += 32;
        }
    }
    return off == rec.versioned_hashes.size() ? nullptr : "versioned hashes";
}

std::pair<uint64_t, bool> StateTransition::run_one_bundle(::zilkworm::FlatBundle& bundle) {
#ifdef Z6M_HASH_STATE
    // The MFBD flat-bundle path is DirectState-only: FlatBundle::direct is a DirectState and
    // Blockchain binds ActiveState==HashState under the flag, so this arm cannot execute. It
    // is disabled under Z6M_HASH_STATE (the slib path runs through blockchain_test's slib arm,
    // S6); reject fail-closed.
    (void)bundle;
    sys_println("ERROR: flat-bundle (MFBD) path disabled under Z6M_HASH_STATE");
    failed_ = true;
    return {0, false};
#else
    if (!bundle.direct.sanitize()) {
        sys_println("ERROR: Witness sanitize failed (identity↔hash mismatch)");
        failed_ = true;
        return {0, false};
    }
    for (const auto& h : bundle.ancestors) {
        bundle.direct.insert_header(h);
    }

#ifdef Z6M_ROLLUP
    // EEZ1 input: its rules record; MFBD: the Gnosis list.
    const ChainConfig* const chain_cfg =
        eez_config_ ? (bundle.network == zilkworm::eez::kNetworkName ? &*eez_config_ : nullptr)
                    : rollup_chain_config(bundle.network);
#else
    const auto cfg_it = test::kNetworkConfig.find(std::string{bundle.network});
    const ChainConfig* const chain_cfg = cfg_it == test::kNetworkConfig.end() ? nullptr : &cfg_it->second;
#endif
    if (chain_cfg == nullptr) [[unlikely]] {
        sys_println("ERROR: unknown network in flat bundle");
        failed_ = true;
        return {0, false};
    }
#ifdef Z6M_ROLLUP
    if (bundle_index_ > 0 && chain_cfg->chain_id != chain_id_) [[unlikely]] {
        sys_println("ERROR: bundle is on another chain than the previous one");
        failed_ = true;
        return {0, false};
    }
#endif
    chain_id_ = chain_cfg->chain_id;
#ifdef Z6M_ROLLUP
    if (bundle.block_rlps.size() != 1) [[unlikely]] {
        sys_println("ERROR: rollup bundle must hold exactly one block");
        failed_ = true;
        return {0, false};
    }
    for (const uint8_t flag : bundle.block_flags) {
        if (flag != 0) [[unlikely]] {
            sys_println("ERROR: rollup block flags must be zero");
            failed_ = true;
            return {0, false};
        }
    }
#endif
    bundle.direct.set_multi_block(bundle.block_rlps.size() > 1);
    bundle.direct.require_block_hash_headers(!bundle.engine_records.empty());
    Blockchain blockchain{bundle.direct, *chain_cfg, bundle.genesis};
    const bool headers_valid = witness_headers_valid(bundle);
    uint64_t cumulative_gas = 0;
    bool first_root_check = true;
    for (size_t i = 0; i < bundle.block_rlps.size(); ++i) {
        const bool expect_invalid =
            i < bundle.block_flags.size() &&
            (bundle.block_flags[i] & ::zilkworm::kBlockFlagExpectInvalid);
        // Nothing undoes a rejected block, so a block expected invalid has to be the bundle's last.
        if (expect_invalid && i + 1 < bundle.block_rlps.size()) [[unlikely]] {
            sys_println("ERROR: a block expected invalid is not the last of its bundle");
            failed_ = true;
            return {0, false};
        }
        // The witness headers anchor the first block only.
        if (i == 0 && !headers_valid) {
            if (expect_invalid) {
                sys_println("block 0 rejected as expected: witness headers");
                continue;
            }
            failed_ = true;
            return {0, false};
        }
        Block block;
        ByteView view{bundle.block_rlps[i]};
        if (!rlp::decode(view, block).has_value()) {
            if (expect_invalid) {
                sys_println(("block " + std::to_string(i) + " rejected as expected: decode").c_str());
                continue;
            }
            sys_println(("ERROR: block " + std::to_string(i) + " RLP decode failed").c_str());
            failed_ = true;
            return {0, false};
        }
        // Only after decode: the fork gate needs the block's number/timestamp.
        if (bundle.block_rlps[i].size() > kMaxRlpBlockSize && chain_cfg->revision(block.header.number, block.header.timestamp) >= EVMC_OSAKA) {
            if (expect_invalid) {
                sys_println(("block " + std::to_string(i) + " rejected as expected: size").c_str());
                continue;
            } else {
                sys_println(("ERROR: block " + std::to_string(i) + " RLP size exceeds kMaxRlpBlockSize").c_str());
                failed_ = true;
                return {0, false};
            }
        }

        if (i < bundle.engine_records.size() && bundle.engine_records[i]) {
            if (const char* why = engine_mismatch(block, *bundle.engine_records[i])) {
                if (expect_invalid) {
                    sys_println(("block " + std::to_string(i) + " rejected as expected: " + why).c_str());
                    continue;
                }
                sys_println(("ERROR: block " + std::to_string(i) + " " + why + " mismatch").c_str());
                failed_ = true;
                return {0, false};
            }
        }

#ifdef Z6M_ROLLUP
        {
            const auto parent = bundle.direct.read_header(block.header.number - 1, block.header.parent_hash);
            if (!parent || parent->hash() != block.header.parent_hash || block.header.number == 0 ||
                parent->number != block.header.number - 1) [[unlikely]] {
                sys_println("ERROR: parent header does not match the block's parent hash and number");
                failed_ = true;
                return {0, false};
            }
        }
        if (bundle_index_ > 0 && (block.header.parent_hash != block_hash_ || block.header.number != block_number_ + 1)) [[unlikely]] {
            sys_println("ERROR: block does not extend the previous bundle's block");
            failed_ = true;
            return {0, false};
        }
#endif
        bundle.direct.reset_witness_incomplete();
        const ValidationResult err{blockchain.insert_block(block, false)};
        // Execution that read data the witness omits (code, or the hash of an ancestor its headers do not
        // lead to) is invalid whatever its outcome.
        if (bundle.direct.witness_incomplete() || bundle.direct.ancestor_missing()) {
            if (expect_invalid) {
                sys_println(("block " + std::to_string(i) + " rejected as expected: witness incomplete").c_str());
                continue;
            }
            sys_println(("ERROR: block " + std::to_string(i) +
                         (bundle.direct.ancestor_missing() ? " read the hash of an ancestor the witness does not hold"
                                                           : " needs data the witness omits")).c_str());
            failed_ = true;
            return {0, false};
        }
        if (err != ValidationResult::kOk) {
            if (expect_invalid) {
                sys_println(("block " + std::to_string(i) + " rejected as expected: "
                             + std::string(magic_enum::enum_name(err))).c_str());
                continue;
            }
            sys_println(("ERROR: validation error at block " + std::to_string(i) + ": "
                         + std::string(magic_enum::enum_name(err)) + " ("
                         + std::to_string(magic_enum::enum_integer(err)) + ")").c_str());
            failed_ = true;
            return {0, false};
        }
        // A bundle is one chain: its first block is anchored at the parent header its parent hash
        // names (check_root), each later block runs on the state the one before it left. So the
        // committed block hash binds the bundle's earlier blocks, and with them its pre-state
        // root, only if each block extends the one validated before it (block_hash_).
        if (!first_root_check && block.header.parent_hash != block_hash_) {
            sys_println(("ERROR: block " + std::to_string(i) + " does not extend the previous block").c_str());
            failed_ = true;
            return {0, false};
        }
        // The post-state root walks the witness trie, so a block is accepted only after it.
        const evmc_revision rev = chain_cfg->revision(block.header.number, block.header.timestamp);
        const bool was_anchored = pre_root_set_;
        const bool root_ok = first_root_check
                                 ? check_root(bundle.direct, block.header, rev)
                                 : check_root_new_block(bundle.direct, block.header);
        if (!root_ok) {
            if (expect_invalid) {
                // A rejected block anchors nothing in the public values.
                if (!was_anchored) {
                    pre_root_set_ = false;
                    pre_state_root_ = {};
                    parent_hash_ = {};
                    parent_number_ = 0;
                }
                first_root_check = false;
                sys_println(("block " + std::to_string(i) + " rejected as expected: state root").c_str());
                continue;
            }
            sys_println(("ERROR: State Root Mismatch at block " + std::to_string(i)
                         + ": expected " + to_hex(block.header.state_root)).c_str());
            failed_ = true;
            return {0, false};
        }
        // A later block's root is rebuilt from the accounts and slots the guest holds (check_root_new_block): the
        // witness's records, and those the first block created or, with USE_HASH_KEY, recovered from the node
        // store. So it is the root of the state that block ran on only if they are all of it: an account or slot
        // the witness left out was absent to the block, and no trie was asked. The walk of the first block binds
        // what the witness carries, not that it carries everything, so the state it leaves has to rebuild to its
        // root from those records alone too.
        if (first_root_check && bundle.block_rlps.size() > 1 &&
            bundle.direct.state_root_hash() != block.header.state_root) [[unlikely]] {
            sys_println(("ERROR: the witness is not the whole state of block " + std::to_string(i)).c_str());
            failed_ = true;
            return {0, false};
        }
#ifdef Z6M_ROLLUP
        if (bundle_index_ > 0 && checked_prev_root_ != post_state_root_) [[unlikely]] {
            sys_println("ERROR: parent state root is not the previous bundle's post-state root");
            failed_ = true;
            return {0, false};
        }
#endif
        first_root_check = false;
        if (expect_invalid) {
            sys_println(("ERROR: expected-invalid block " + std::to_string(i) + " was accepted").c_str());
            failed_ = true;
            return {0, false};
        }
        // Last validated block in the run is the committed post-state root / block hash.
        post_state_root_ = block.header.state_root;
        block_hash_ = block.header.hash();
        block_number_ = block.header.number;
        bundle.direct.insert_header(block.header);
        cumulative_gas += block.header.gas_used;
#ifdef Z6M_ROLLUP
        if (eez_window_) [[unlikely]] {
            if (bundle_index_ + 1 == bundle_count_) {
                // Effects are bound after the run, from the terminal as executed.
                auto& t = eez_terminal_.emplace();
                t.proxies = ::zilkworm::eez::read_proxies(blockchain.receipts(), bundle.direct);
                t.receipts = blockchain.receipts();
                t.block = std::move(block);
                t.bundle = std::move(eez_terminal_bundle_);
            } else if (!eez_window_->add_block(block, blockchain.receipts())) {
                sys_println(("ERROR: block " + std::to_string(i) + " is outside the EEZ intermediate-block rules").c_str());
                failed_ = true;
                return {0, false};
            }
        }
#endif
    }
    return {cumulative_gas, true};
#endif  // Z6M_HASH_STATE
}

bool StateTransition::check_root(DirectState& direct_state, BlockHeader& header,
                                 evmc_revision rev) {
    RootChecker checker{direct_state};
    const auto r = checker.check(header, rev);
#ifdef Z6M_ROLLUP
    checked_prev_root_ = r.prev_root_valid ? r.prev_root : evmc::bytes32{};
#endif
    // First check in the run anchors the whole transition: commit its parent
    // root as the pre-state root in the guest public values.
    if (r.prev_root_valid && !pre_root_set_) {
        pre_state_root_ = r.prev_root;
        parent_hash_ = header.parent_hash;
        parent_number_ = r.prev_number;
        pre_root_set_ = true;
    }
    return r.ok;
}

bool StateTransition::check_root_new_block(DirectState& direct_state, BlockHeader& header) {
    RootChecker checker{direct_state};
    return checker.check_incremental(header).ok;
}

StateTransition::Result StateTransition::run() {
    uint64_t gas = kRunFailure;
    uint32_t magic = 0;
    if (envelope_.size() >= sizeof(uint32_t)) {
        std::memcpy(&magic, envelope_.data(), sizeof(uint32_t));
    }
#ifndef Z6M_ROLLUP
    if (envelope_.size() >= 2 && envelope_[0] == (::zilkworm::kInputMagicSIB >> 8) &&
        envelope_[1] == (::zilkworm::kInputMagicSIB & 0xff)) {
        magic = ::zilkworm::kInputMagicSIB;
    }
#endif
#if defined(ZISK) && defined(Z6M_KEYED_HASH) && !defined(Z6M_ROLLUP)
    if (magic != ::zilkworm::kInputMagicMFBD)
        ::zilkworm::seed_keyed_hash(silkworm::ByteView{envelope_.data(), envelope_.size()});
#endif
    switch (magic) {
#ifndef Z6M_ROLLUP
        case ::zilkworm::kInputMagicSIB:
            gas = run_sib();
            break;
        case ::zilkworm::kInputMagicEJSN:
            gas = run_ejsn();
            break;
#else
        case ::zilkworm::eez::kInputMagicEEZ1:
            gas = run_eez();
            break;
#endif
        case ::zilkworm::kInputMagicMFBD:
            gas = run_mfbd();
            break;
        default:
#if defined(Z6M_HASH_STATE) && !defined(Z6M_ROLLUP)
            // The HashState guest answers any other input, too short or of another schema, as an
            // undecodable stateless input: the all-zero StatelessValidationResult, not a failed run.
            gas = run_sib();
#else
            sys_println("ERROR: unsupported input magic");
            failed_ = true;
#endif
            break;
    }
    bool success = !failed_ && gas != kRunFailure && gas != kRunSkipped;
#ifdef Z6M_ROLLUP
    if (block_hash_ == evmc::bytes32{} || !pre_root_set_ || post_state_root_ == evmc::bytes32{}) [[unlikely]] {
        success = false;
        if (!failed_) sys_println("ERROR: rollup run produced no block hash or state roots");
        failed_ = true;
        gas = kRunFailure;
    }
#endif
    if (sib_) success = success && successful_validation_;
#ifdef Z6M_ROLLUP
    if (!sib_ && !success) {
        return Result{.gas_used = gas};
    }
#endif
    return Result{
        .gas_used = gas,
        .success = success,
        .pre_state_root = pre_state_root_,
        .post_state_root = post_state_root_,
        .block_hash = block_hash_,
        .chain_id = chain_id_,
        .parent_hash = parent_hash_,
        .parent_number = parent_number_,
        .block_number = block_number_,
        .sib = sib_,
        .new_payload_request_root = new_payload_request_root_,
        .successful_validation = successful_validation_,
        .schema_id = schema_id_,
#ifdef Z6M_ROLLUP
        .eez = eez_config_.has_value(),
        .public_inputs_hash = public_inputs_hash_,
#endif
    };
}

#ifdef Z6M_ROLLUP
[[gnu::noinline]] static std::optional<::zilkworm::FlatBundle> load_bundle(std::span<uint8_t> tail) {
    return ::zilkworm::load_flat_bundle(tail);
}

uint64_t StateTransition::run_eez() {
    const auto env = ::zilkworm::eez::parse_envelope(envelope_);
    if (!env) [[unlikely]] {
        sys_println("ERROR: EEZ1 envelope invalid");
        failed_ = true;
        return kRunFailure;
    }
    uint32_t inner_magic = 0;
    if (env->mfbd.size() >= sizeof(inner_magic)) std::memcpy(&inner_magic, env->mfbd.data(), sizeof(inner_magic));
    if (inner_magic != ::zilkworm::kInputMagicMFBD) [[unlikely]] {
        sys_println("ERROR: EEZ1 envelope does not carry an MFBD envelope");
        failed_ = true;
        return kRunFailure;
    }
    eez_config_ = ::zilkworm::eez::chain_config(env->rules);
    eez_window_.emplace();
    eez_live_ = env->live();
    envelope_ = env->mfbd;
    const uint64_t gas = run_mfbd();
    if (failed_ || gas == kRunFailure) [[unlikely]] return kRunFailure;
    const ::zilkworm::eez::LiveContext ctx{env->rollup_id, env->rules.l2_chain_id, env->live(), env->l1_parent_hash};
    ::zilkworm::eez::Batch batch;
    const char* why = eez_terminal_ ? ::zilkworm::eez::build_batch(*eez_terminal_, *eez_config_, *eez_window_, ctx,
                                                                   parent_hash_, batch)
                                    : "no terminal block";
    if (why != nullptr) [[unlikely]] {
        sys_println((std::string{"ERROR: EEZ terminal block: "} + why).c_str());
        failed_ = true;
        return kRunFailure;
    }
    const auto vkey = ::zilkworm::eez::derive_vkey(env->l1_chain_id, env->registry, env->rules_hash);
    std::vector<::zilkworm::eez::Hash> blob_hashes;
    if (env->blob() && !::zilkworm::eez::verify_blob_stream(batch.stream, env->blob_records, blob_hashes)) [[unlikely]] {
        sys_println("ERROR: EEZ blob count or KZG proof invalid");
        failed_ = true;
        return kRunFailure;
    }
    std::vector<::zilkworm::eez::Hash> entry_hashes;
    for (const auto& e : batch.entries) entry_hashes.push_back(::zilkworm::eez::entry_hash(e));
    public_inputs_hash_ = ::zilkworm::eez::public_inputs_batch(
        env->rollup_id, vkey, entry_hashes, blob_hashes,
        env->blob() ? std::span<const uint8_t>{} : std::span<const uint8_t>{batch.stream}, batch.custom_data);
    return gas;
}
#endif

uint64_t StateTransition::run_mfbd() {
#ifdef Z6M_HASH_STATE
    // MFBD is the DirectState flat-bundle path (see run_one_bundle); disabled under the
    // HashState build. Reject early rather than parse bundles that cannot execute.
    sys_println("ERROR: MFBD path disabled under Z6M_HASH_STATE");
    failed_ = true;
    return kRunFailure;
#else
    auto align8 = [](size_t v) noexcept { return (v + 7u) & ~size_t{7u}; };

    if (envelope_.size() < ::zilkworm::kInputHeaderSizeMFBD) [[unlikely]] {
        sys_println("ERROR: MFBD envelope too small");
        failed_ = true;
        return kRunFailure;
    }
    uint32_t version = 0;
    std::memcpy(&version, envelope_.data() + 4, sizeof(uint32_t));
    if (version != ::zilkworm::kInputVersionMFBD) [[unlikely]] {
        sys_println("ERROR: MFBD envelope bad version");
        failed_ = true;
        return kRunFailure;
    }
    uint64_t n_bundles = 0;
    std::memcpy(&n_bundles, envelope_.data() + 8, sizeof(uint64_t));
#ifdef Z6M_ROLLUP
    if (n_bundles == 0 || n_bundles > kRollupMaxBlocks) [[unlikely]] {
        sys_println("ERROR: rollup input must hold 1 to kRollupMaxBlocks bundles");
        failed_ = true;
        return kRunFailure;
    }
#endif

    const std::size_t end = envelope_.size();
    std::size_t cursor = ::zilkworm::kInputHeaderSizeMFBD;
    uint64_t cumulative_gas = 0;

    for (uint64_t i = 0; i < n_bundles; ++i) {
#ifdef Z6M_ROLLUP
        if (cursor > end || end - cursor < sizeof(::zilkworm::FlatBundleHeader)) [[unlikely]] {
            sys_println("ERROR: MFBD envelope truncated");
            failed_ = true;
            return kRunFailure;
        }
#endif
        std::span<uint8_t> tail{envelope_.data() + cursor, end - cursor};
#ifdef Z6M_ROLLUP
        bundle_index_ = i;
        bundle_count_ = n_bundles;
        // A live terminal is re-executed for its checkpoints from these bytes.
        if (eez_live_ && i + 1 == n_bundles) [[unlikely]] {
            eez_terminal_bundle_.assign(tail.begin(), tail.end());
        }
        auto fb = load_bundle(tail);
#else
        auto fb = ::zilkworm::load_flat_bundle(tail);
#endif
        if (!fb) [[unlikely]] {
            sys_println("ERROR: MFBD bundle parse failed");
            failed_ = true;
            return kRunFailure;
        }
        auto [gas, ok] = run_one_bundle(*fb);
        if (!ok) [[unlikely]] {
            failed_ = true;
            return kRunFailure;
        }
        cumulative_gas += gas;
#ifdef Z6M_ROLLUP
        const std::size_t bundle_end = cursor + fb->blob.size();
        if (i + 1 == n_bundles && bundle_end != end && align8(bundle_end) != end) [[unlikely]] {
            sys_println("ERROR: MFBD envelope has trailing bytes");
            failed_ = true;
            return kRunFailure;
        }
#endif
        cursor = align8(cursor + fb->blob.size());
    }
    if (n_bundles == 0)
        return kRunSkipped;
    return cumulative_gas;
#endif  // Z6M_HASH_STATE
}

}  // namespace silkworm::cmd::state_transition

namespace {
// Link-time ABI guard: ODR-uses the BuildConfig tag as seen by *this* library.
// If this translation unit is compiled with a different HOST_EXEC setting than
// silkworm_core (which defines the tag), the link fails with
//   undefined reference to `zilkworm::abi::BuildConfig<...>::tag'
// rather than silently disagreeing about the layout of DirectState.
[[maybe_unused]] const char* const kAbiGuard = ::zilkworm::abi::build_tag();
}  // namespace
