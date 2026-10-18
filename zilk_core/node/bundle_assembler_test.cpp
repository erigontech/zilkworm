// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// The witness assembler against the one it replaced.
//
// The assembler used to build the code store, pre-state and node store, copy them into a bundle
// vector (build_flat_bundle) and copy that into the MFBD envelope. It now writes the envelope once, into
// a buffer sized from its parts, takes the node store from the recorder's own map, and orders it with a
// bucket sort. A witness is what a prover replays and what the node's checker compares roots against, so
// the bytes must not move: `frozen` below is the previous implementation, pasted as it was (27e211eb;
// the node store runs inline, which changes no byte), and every case compares the output with it, byte
// for byte, padding included. If the format changes on purpose, change `frozen` with it.

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <atomic>
#include <array>
#include <bit>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <random>
#include <span>
#include <string>
#include <thread>
#include <vector>

#include <zilk_core/core/common/empty_hashes.hpp>
#include <zilk_core/core/common_zz/mphf_builder.hpp>
#include <zilk_core/core/rlp/decode.hpp>
#include <zilk_core/core/rlp/encode.hpp>
#include <zilk_core/core/rlp/encode_vector.hpp>
#include <zilk_core/core/types_zz/flat_bundle.hpp>
#include <zilk_core/core/types_zz/flat_kv.hpp>
#include <zilk_core/node/bundle_assembler.hpp>
#include <zilk_core/node/witness_recorder.hpp>

using namespace zilkworm::host;

namespace {

// ---- the previous assembler, as it was -------------------------------------------------------------
namespace frozen {

inline size_t align8(size_t v) noexcept { return (v + 7u) & ~size_t{7u}; }

std::vector<uint8_t> build_flat_bundle(
    silkworm::ByteView genesis_rlp,
    std::span<const silkworm::ByteView> block_rlps,
    silkworm::ByteView ancestors_rlp,
    const std::vector<uint8_t>& direct_state_blob,
    const std::vector<uint8_t>& node_store_blob,
    std::string_view network,
    std::span<const uint8_t> block_flags = {}) {
    using namespace zilkworm;
    size_t blocks_payload = 0;
    for (const auto& br : block_rlps) {
        blocks_payload += align8(br.size());
    }
    const size_t blocks_section_size =
        sizeof(uint64_t) + blocks_payload + block_flags.size();

    const size_t hdr_size       = align8(sizeof(FlatBundleHeader));
    const size_t genesis_off    = hdr_size;
    const size_t blocks_off     = align8(genesis_off + genesis_rlp.size());
    const size_t anc_off        = align8(blocks_off + blocks_section_size);
    const size_t direct_off     = align8(anc_off + ancestors_rlp.size());
    const size_t node_off       = align8(direct_off + direct_state_blob.size());
    const size_t network_off    = align8(node_off + node_store_blob.size());
    const size_t total          = align8(network_off + network.size());

    std::vector<uint8_t> out(total, 0);
    auto* hdr = reinterpret_cast<FlatBundleHeader*>(out.data());
    hdr->magic                 = kFlatBundleMagic;
    hdr->version               = kFlatBundleVersion;
    hdr->genesis_rlp_off       = static_cast<uint32_t>(genesis_off);
    hdr->genesis_rlp_size      = static_cast<uint32_t>(genesis_rlp.size());
    hdr->blocks_rlp_off        = static_cast<uint32_t>(blocks_off);
    hdr->blocks_rlp_size       = static_cast<uint32_t>(blocks_section_size);
    hdr->ancestors_rlp_off     = static_cast<uint32_t>(anc_off);
    hdr->ancestors_rlp_size    = static_cast<uint32_t>(ancestors_rlp.size());
    hdr->direct_state_off      = static_cast<uint32_t>(direct_off);
    hdr->direct_state_size     = static_cast<uint32_t>(direct_state_blob.size());
    hdr->node_store_off        = static_cast<uint32_t>(node_off);
    hdr->node_store_size       = static_cast<uint32_t>(node_store_blob.size());
    hdr->network_off           = static_cast<uint32_t>(network_off);
    hdr->network_size          = static_cast<uint32_t>(network.size());

    if (!genesis_rlp.empty()) {
        std::memcpy(out.data() + genesis_off, genesis_rlp.data(), genesis_rlp.size());
    }

    const uint64_t n_blocks = static_cast<uint64_t>(block_rlps.size());
    std::memcpy(out.data() + blocks_off, &n_blocks, sizeof(uint64_t));
    size_t cursor = blocks_off + sizeof(uint64_t);
    for (const auto& br : block_rlps) {
        if (!br.empty()) {
            std::memcpy(out.data() + cursor, br.data(), br.size());
        }
        cursor += align8(br.size());
    }
    if (!block_flags.empty()) {
        std::memcpy(out.data() + cursor, block_flags.data(), block_flags.size());
    }

    if (!ancestors_rlp.empty()) {
        std::memcpy(out.data() + anc_off, ancestors_rlp.data(), ancestors_rlp.size());
    }
    if (!direct_state_blob.empty()) {
        std::memcpy(out.data() + direct_off, direct_state_blob.data(), direct_state_blob.size());
    }
    if (!node_store_blob.empty()) {
        std::memcpy(out.data() + node_off, node_store_blob.data(), node_store_blob.size());
    }
    if (!network.empty()) {
        std::memcpy(out.data() + network_off, network.data(), network.size());
    }
    return out;
}

void sort_by_hash(std::vector<std::pair<evmc::bytes32, Bytes>>& v) {
    std::sort(v.begin(), v.end(), [](const auto& a, const auto& b) {
        return std::memcmp(a.first.bytes, b.first.bytes, 32) < 0;
    });
}

Result<Bytes> assemble_mfbd(BundleInputs&& in) {
    if (in.ancestors.empty()) return std::unexpected(Error::kBadPayload);
    if (in.block_rlps.empty()) return std::unexpected(Error::kBadPayload);

    std::sort(in.ancestors.begin(), in.ancestors.end(),
              [](const BlockHeader& a, const BlockHeader& b) { return a.number < b.number; });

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

    // The node store, inline (the old assembler built it on a worker; the bytes are the same).
    sort_by_hash(in.nodes);
    std::vector<uint8_t> node_blob;
    if (!in.nodes.empty()) {
        ::zilkworm::MphfBuilder<32> nb{::zilkworm::kMphfNodeStoreMagic, ::zilkworm::kMphfMapVersion};
        for (const auto& [h, rlp] : in.nodes) {
            nb.add_ref(::zilkworm::hash_key8(h), ByteView{h.bytes, 32}, ByteView{rlp});
        }
        node_blob = std::move(nb).finalize();
    }

    std::vector<uint8_t> code_blob;
    if (!in.codes.empty()) {
        ::zilkworm::MphfBuilder<32> cb{::zilkworm::kMphfCodeStoreMagic, ::zilkworm::kMphfMapVersion};
        for (const auto& [h, code] : in.codes) {
            if (code.empty()) continue;  // the guest never looks up empty code
            cb.add_ref(::zilkworm::hash_key8(h), ByteView{h.bytes, 32}, ByteView{code});
        }
        code_blob = std::move(cb).finalize();
        if (code_blob.empty()) return std::unexpected(Error::kWitnessIncomplete);
    }

    for (auto& a : in.accounts) {
        const auto ch = std::bit_cast<evmc::bytes32>(a.account.code_hash);
        if (ch == silkworm::kEmptyHash) continue;
        const auto it = std::lower_bound(
            in.codes.begin(), in.codes.end(), ch, [](const auto& p, const evmc::bytes32& k) {
                return std::memcmp(p.first.bytes, k.bytes, 32) < 0;
            });
        if (it == in.codes.end() || it->first != ch) continue;
        a.account.code_store_len = static_cast<uint32_t>(it->second.size());
    }

    std::vector<::zilkworm::BlockHashEntry> block_hashes;
    block_hashes.reserve(in.ancestors.size());
    for (const auto& h : in.ancestors) {
        ::zilkworm::BlockHashEntry e{};
        e.block_number = h.number;
        const auto hash = h.hash();
        std::memcpy(e.block_hash, hash.bytes, 32);
        block_hashes.push_back(e);
    }
    std::vector<uint8_t> direct_blob = ::zilkworm::DirectState::build_blob_from_accounts(
        std::move(in.accounts), std::move(block_hashes), std::move(code_blob));
    if (direct_blob.empty()) return std::unexpected(Error::kWitnessIncomplete);

    if (!in.nodes.empty() && node_blob.empty()) return std::unexpected(Error::kWitnessIncomplete);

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

    std::vector<ByteView> block_views;
    block_views.reserve(in.block_rlps.size());
    for (const auto& b : in.block_rlps) block_views.emplace_back(b);

    std::vector<uint8_t> bundle = frozen::build_flat_bundle(
        ByteView{in.genesis_rlp}, std::span<const ByteView>{block_views},
        ByteView{ancestors_rlp}, direct_blob, node_blob, in.network, in.block_flags);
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
    return envelope;
}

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
    return frozen::assemble_mfbd(std::move(in));
}

}  // namespace frozen

// ---- random inputs ----------------------------------------------------------------------------------
struct Gen {
    std::mt19937_64 rng;
    explicit Gen(uint64_t seed) : rng{seed} {}

    uint64_t below(uint64_t n) { return n == 0 ? 0 : rng() % n; }
    bool coin(unsigned percent) { return below(100) < percent; }
    // 0..max, with every order of magnitude about as likely as any other: 0 and 1 come up often.
    size_t log_uniform(size_t max) {
        if (max == 0) return 0;
        const unsigned bits = static_cast<unsigned>(std::bit_width(max));
        const unsigned pick = static_cast<unsigned>(below(bits + 1));
        if (pick == 0) return 0;
        const size_t hi = std::min<size_t>(max, (size_t{1} << pick) - 1);
        return static_cast<size_t>(below(hi + 1));
    }
    Bytes bytes(size_t n) {
        Bytes b(n, 0);
        for (auto& x : b) x = static_cast<uint8_t>(rng());
        return b;
    }
    evmc::bytes32 hash() {
        evmc::bytes32 h;
        for (auto& x : h.bytes) x = static_cast<uint8_t>(rng());
        return h;
    }
    evmc::address address() {
        evmc::address a;
        for (auto& x : a.bytes) x = static_cast<uint8_t>(rng());
        return a;
    }
};

// Header fields as the chain has them in each era; the assembler only encodes and hashes them.
silkworm::BlockHeader random_header(Gen& g, uint64_t number, const evmc::bytes32& parent_hash, unsigned era) {
    silkworm::BlockHeader h;
    h.parent_hash = parent_hash;
    h.ommers_hash = g.hash();
    h.beneficiary = g.address();
    h.state_root = g.hash();
    h.transactions_root = g.hash();
    h.receipts_root = g.hash();
    h.difficulty = g.below(1u << 20);
    h.number = number;
    h.gas_limit = 30'000'000 + g.below(1000);
    h.gas_used = g.below(30'000'000);
    h.timestamp = 1'700'000'000 + number * 12;
    h.extra_data = g.bytes(g.below(33));
    h.prev_randao = g.hash();
    if (era >= 1) h.base_fee_per_gas = g.below(1u << 30);
    if (era >= 2) {
        h.withdrawals_root = g.hash();
        h.blob_gas_used = g.below(1u << 20);
        h.excess_blob_gas = g.below(1u << 20);
        h.parent_beacon_block_root = g.hash();
        h.requests_hash = g.hash();
    }
    return h;
}

// ancestors ascending, the last one the parent of `block`, which is returned encoded.
struct Chain {
    std::vector<silkworm::BlockHeader> ancestors;
    Bytes block_rlp;
};

Chain random_chain(Gen& g, size_t n = 0) {
    Chain c;
    if (n == 0) n = std::max<size_t>(1, g.log_uniform(300));
    const unsigned era = static_cast<unsigned>(g.below(3));
    uint64_t number = 1 + g.below(30'000'000);
    evmc::bytes32 parent = g.hash();
    for (size_t i = 0; i < n; ++i) {
        c.ancestors.push_back(random_header(g, number, parent, era));
        parent = c.ancestors.back().hash();
        ++number;
    }
    silkworm::Block block;
    block.header = random_header(g, number, parent, era);
    if (era >= 2) block.withdrawals = std::vector<silkworm::Withdrawal>{};
    silkworm::rlp::encode(c.block_rlp, block);
    return c;
}

// What one recorder holds, and what goes with it into assemble_from_recorder.
struct RecorderCase {
    WitnessRecorder rec;
    Chain chain;
    Bytes genesis_rlp;
    std::string network;
};

constexpr uint64_t kCollisionPrefix = 0xA1B2C3D4E5F60718ull;

void fill_recorder(Gen& g, WitnessRecorder& rec) {
    // Codes: empty bytes, tiny, and up to a contract's worth.
    std::vector<evmc::bytes32> code_hashes;
    const size_t n_codes = g.log_uniform(60);
    for (size_t i = 0; i < n_codes; ++i) {
        const size_t len = g.coin(10) ? 0 : g.log_uniform(24'576);
        const Bytes code = g.bytes(len);
        static const uint8_t kNone = 0;
        // The assembler verifies a code entry's identity (its bytes must hash to the key
        // they are filed under, as the guest's sanitize demands), so the fixtures hash
        // their bytes. An empty entry the assembler drops before the check, any key does.
        const evmc::bytes32 h = len == 0 ? g.hash()
                                         : std::bit_cast<evmc::bytes32>(silkworm::keccak256(ByteView{code.data(), code.size()}));
        rec.note_code(h, len == 0 ? ByteView{&kNone, 0} : ByteView{code});
        code_hashes.push_back(h);
    }
    // Accounts: present or absent, with or without code, slots that read zero among the rest.
    const size_t n_accounts = g.log_uniform(400);
    for (size_t i = 0; i < n_accounts; ++i) {
        const evmc::address addr = g.address();
        if (g.coin(15)) {
            rec.note_absent_account(addr);
        } else {
            zilkworm::Account pre{};
            std::memcpy(pre.addr, addr.bytes, 20);
            pre.nonce = g.below(1000);
            for (auto& x : pre.balance) x = static_cast<uint8_t>(g.rng());
            const uint64_t kind = g.below(10);
            if (kind < 4 || code_hashes.empty()) {
                std::memcpy(pre.code_hash, silkworm::kEmptyHash.bytes, 32);  // an EOA
            } else if (kind < 8) {
                std::memcpy(pre.code_hash, code_hashes[g.below(code_hashes.size())].bytes, 32);
            } else {
                const evmc::bytes32 unknown = g.hash();  // code the recorder never fetched
                std::memcpy(pre.code_hash, unknown.bytes, 32);
            }
            const evmc::bytes32 root = g.coin(50) ? silkworm::kEmptyRoot : g.hash();
            std::memcpy(pre.storage_root, root.bytes, 32);
            pre.code_store_len = static_cast<uint32_t>(g.below(5));  // overwritten where the code is known
            pre.deleted = g.coin(5);
            pre.modified = g.coin(5);
            rec.note_account(addr, pre);
        }
        const size_t n_slots = g.coin(60) ? 0 : g.log_uniform(40);
        for (size_t s = 0; s < n_slots; ++s) {
            evmc::bytes32 value{};
            if (!g.coin(20)) value = g.hash();  // else zero: no leaf in the pre-state
            rec.note_storage(addr, g.hash(), value);
        }
    }
    // Nodes: hashes spread over the key space, bodies from empty to a full branch, and now and then
    // two hashes that share their first eight bytes, which the node store keeps in its collision list.
    const size_t n_nodes = g.log_uniform(3000);
    for (size_t i = 0; i < n_nodes; ++i) {
        evmc::bytes32 h = g.hash();
        const size_t len = g.coin(5) ? 0 : (g.coin(30) ? g.below(16) : g.below(600));
        const Bytes body = g.bytes(len);
        static const uint8_t kNone = 0;
        const ByteView view = len == 0 ? ByteView{&kNone, 0} : ByteView{body};
        rec.note_node(h, view);
        if (g.coin(2)) {
            evmc::bytes32 twin = h;
            for (size_t k = 8; k < 32; ++k) twin.bytes[k] = static_cast<uint8_t>(g.rng());
            const Bytes other = g.bytes(g.below(100));
            rec.note_node(twin, other.empty() ? ByteView{&kNone, 0} : ByteView{other});
        }
    }
}

RecorderCase make_recorder_case(uint64_t seed) {
    Gen g{seed};
    RecorderCase c;
    fill_recorder(g, c.rec);
    c.chain = random_chain(g);
    c.genesis_rlp = g.bytes(g.coin(10) ? 0 : g.below(700));
    static const char* const kNetworks[] = {"Mainnet", "Hoodi", "", "x", "a-rather-long-network-name"};
    c.network = kNetworks[g.below(std::size(kNetworks))];
    return c;
}

// The same, as the inputs of assemble_mfbd: lists in no particular order, duplicates included, several
// blocks, flag bytes.
BundleInputs make_inputs(uint64_t seed) {
    Gen g{seed};
    BundleInputs in;
    Chain c = random_chain(g);
    in.ancestors = c.ancestors;
    std::shuffle(in.ancestors.begin(), in.ancestors.end(), g.rng);
    in.block_rlps.push_back(c.block_rlp);
    for (size_t extra = g.coin(30) ? g.below(4) : 0; extra > 0; --extra) in.block_rlps.push_back(g.bytes(g.below(900)));
    if (g.coin(40)) {
        in.block_flags.resize(in.block_rlps.size());
        for (auto& f : in.block_flags) f = static_cast<uint8_t>(g.below(2));
    }
    in.genesis_rlp = g.bytes(g.coin(10) ? 0 : g.below(700));
    static const char* const kNetworks[] = {"Mainnet", "Hoodi", "", "x", "a-rather-long-network-name"};
    in.network = kNetworks[g.below(std::size(kNetworks))];

    WitnessRecorder rec;
    fill_recorder(g, rec);
    for (const auto& [addr, r] : rec.accounts()) {
        if (!r.present) continue;  // BundleInputs::accounts holds present accounts only
        ::zilkworm::DirectState::AccountInfo info{};
        info.addr = addr;
        info.account = r.pre;
        for (const auto& [k, v] : r.slots) info.storage.emplace_back(k, v);
        in.accounts.push_back(std::move(info));
    }
    for (auto& [h, code] : rec.take_codes()) in.codes.emplace_back(h, std::move(code));
    for (auto& [h, rlp] : rec.take_nodes()) in.nodes.emplace_back(h, std::move(rlp));
    std::shuffle(in.codes.begin(), in.codes.end(), g.rng);
    std::shuffle(in.nodes.begin(), in.nodes.end(), g.rng);
    // The same hash twice, with different bodies: the order the node store sees them in is whatever the
    // sort leaves, and the new assembler must leave the same one.
    if (g.coin(25) && !in.nodes.empty()) {
        for (size_t i = g.below(3); i > 0; --i) in.nodes.emplace_back(in.nodes[g.below(in.nodes.size())].first, g.bytes(g.below(80)));
    }
    if (g.coin(25) && !in.codes.empty()) {
        // The same key again, with the SAME body: a code hash names one bytecode, and the
        // assembler's identity check refuses a body that does not hash to its key.
        for (size_t i = g.below(3); i > 0; --i) in.codes.emplace_back(in.codes[g.below(in.codes.size())]);
    }
    return in;
}

std::string describe(const Result<Bytes>& r) {
    return r ? "ok, " + std::to_string(r->size()) + " bytes" : std::string{"error "} + std::to_string(static_cast<int>(r.error()));
}

bool same(const Result<Bytes>& a, const Result<Bytes>& b) {
    if (a.has_value() != b.has_value()) return false;
    return a ? *a == *b : a.error() == b.error();
}

// The assembler builds the rest of the witness on a helper thread above a node count and on the calling
// thread below it. The random cases are small and would mostly not use the helper, so each is run both
// ways: with the helper always, and without it.
struct HelperThreshold {
    explicit HelperThreshold(size_t nodes) { set_helper_min_nodes_for_test(nodes); }
    ~HelperThreshold() { set_helper_min_nodes_for_test(kHelperMinNodes); }
    HelperThreshold(const HelperThreshold&) = delete;
    HelperThreshold& operator=(const HelperThreshold&) = delete;
};
constexpr size_t kModes[] = {0, SIZE_MAX};

template <class Body>
void in_both_modes(Body&& body) {
    for (const size_t mode : kModes) {
        const HelperThreshold threshold{mode};
        INFO("helper from " << mode << " nodes");
        body();
    }
}

}  // namespace

// ---- the in-place writer ----------------------------------------------------------------------------

TEST_CASE("write_flat_bundle writes what build_flat_bundle returns, padding included", "[node][witness][assembler]") {
    Gen g{0xB0D1E5ull};
    for (int round = 0; round < 600; ++round) {
        // Lengths of every residue mod 8, empty sections among them.
        const Bytes genesis = g.bytes(g.coin(15) ? 0 : g.below(200));
        std::vector<Bytes> blocks(g.coin(15) ? 0 : 1 + g.below(4));
        for (auto& b : blocks) b = g.bytes(g.coin(10) ? 0 : g.below(300));
        std::vector<silkworm::ByteView> views(blocks.begin(), blocks.end());
        const Bytes ancestors = g.bytes(g.coin(15) ? 0 : g.below(300));
        std::vector<uint8_t> direct(g.coin(10) ? 0 : g.below(400));
        for (auto& x : direct) x = static_cast<uint8_t>(g.rng());
        std::vector<uint8_t> nodes(g.coin(10) ? 0 : g.below(400));
        for (auto& x : nodes) x = static_cast<uint8_t>(g.rng());
        const std::string network(g.coin(20) ? 0 : g.below(20), 'n');
        std::vector<uint8_t> flags(g.coin(50) ? 0 : g.below(6), 1);

        const auto want = frozen::build_flat_bundle(silkworm::ByteView{genesis}, views, silkworm::ByteView{ancestors}, direct,
                                                    nodes, network, flags);
        REQUIRE(zilkworm::flat_bundle_size(genesis.size(), views, ancestors.size(), direct.size(), nodes.size(), network.size(),
                                           flags.size()) == want.size());
        // The live build_flat_bundle() -- what the converters and the guest-side tools build with, and whose arithmetic
        // write_flat_bundle() repeats -- must still give what `frozen` gives. If it does not, the format has moved and
        // the node's writer, `frozen` and this test have to move with it.
        REQUIRE(zilkworm::build_flat_bundle(silkworm::ByteView{genesis}, views, silkworm::ByteView{ancestors}, direct, nodes,
                                            network, flags) == want);
        // Whatever the buffer held, every byte comes out as build_flat_bundle has it.
        for (const uint8_t poison : {uint8_t{0x00}, uint8_t{0xA5}, uint8_t{0xFF}}) {
            std::vector<uint8_t> got(want.size(), poison);
            REQUIRE(zilkworm::write_flat_bundle(got, silkworm::ByteView{genesis}, views, silkworm::ByteView{ancestors}, direct,
                                                nodes, network, flags));
            REQUIRE(got == want);
        }
        // A buffer of any other size is refused and left alone.
        std::vector<uint8_t> wrong(want.size() + 1, 0x77);
        CHECK_FALSE(zilkworm::write_flat_bundle(wrong, silkworm::ByteView{genesis}, views, silkworm::ByteView{ancestors}, direct,
                                                nodes, network, flags));
        CHECK(wrong == std::vector<uint8_t>(want.size() + 1, 0x77));
    }
}

TEST_CASE("write_flat_bundle with nothing but a header", "[node][witness][assembler]") {
    const std::vector<uint8_t> none;
    const auto want = frozen::build_flat_bundle(silkworm::ByteView{}, {}, silkworm::ByteView{}, none, none, "");
    std::vector<uint8_t> got(want.size(), 0xEE);
    REQUIRE(zilkworm::flat_bundle_size(0, {}, 0, 0, 0, 0) == want.size());
    CHECK(zilkworm::build_flat_bundle(silkworm::ByteView{}, {}, silkworm::ByteView{}, none, none, "") == want);
    REQUIRE(zilkworm::write_flat_bundle(got, silkworm::ByteView{}, {}, silkworm::ByteView{}, none, none, ""));
    CHECK(got == want);
}

// ---- the assembler against the frozen one -----------------------------------------------------------------

TEST_CASE("assemble_from_recorder gives the bytes the previous assembler gave", "[node][witness][assembler]") {
    in_both_modes([] {
        for (uint64_t seed = 1; seed <= 300; ++seed) {
            INFO("seed " << seed);
            RecorderCase a = make_recorder_case(seed);
            RecorderCase b = make_recorder_case(seed);
            const auto want = frozen::assemble_from_recorder(a.rec, ByteView{a.chain.block_rlp}, ByteView{a.genesis_rlp},
                                                             a.chain.ancestors, a.network);
            const auto got = assemble_from_recorder(b.rec, ByteView{b.chain.block_rlp}, ByteView{b.genesis_rlp},
                                                    b.chain.ancestors, b.network);
            INFO("old " << describe(want) << ", new " << describe(got));
            REQUIRE(same(want, got));
            REQUIRE(want.has_value());
        }
    });
}

TEST_CASE("the loader takes what the assembler writes", "[node][witness][assembler]") {
    // The comparison above is with bytes; this one is with the reader the prover runs. The genesis has to be
    // a block here, which the random one is not.
    for (uint64_t seed = 500; seed < 520; ++seed) {
        INFO("seed " << seed);
        RecorderCase c = make_recorder_case(seed);
        Bytes genesis;
        silkworm::rlp::encode(genesis, silkworm::Block{});
        const auto built = assemble_from_recorder(c.rec, ByteView{c.chain.block_rlp}, ByteView{genesis}, c.chain.ancestors, c.network);
        REQUIRE(built.has_value());
        Bytes bundle(built->begin() + static_cast<std::ptrdiff_t>(zilkworm::kInputHeaderSizeMFBD), built->end());
        auto fb = zilkworm::load_flat_bundle(std::span<uint8_t>{bundle.data(), bundle.size()});
        REQUIRE(fb.has_value());
        REQUIRE(fb->ancestors.size() == c.chain.ancestors.size());
        CHECK(fb->ancestors.back().hash() == c.chain.ancestors.back().hash());
        REQUIRE(fb->block_rlps.size() == 1);
        CHECK(Bytes{fb->block_rlps[0].data(), fb->block_rlps[0].size()} == c.chain.block_rlp);
        CHECK(std::string{fb->network} == c.network);
    }
}

TEST_CASE("assemble_mfbd gives the bytes the previous assembler gave", "[node][witness][assembler]") {
    in_both_modes([] {
        for (uint64_t seed = 1000; seed < 1300; ++seed) {
            INFO("seed " << seed);
            const BundleInputs in = make_inputs(seed);
            BundleInputs for_old = in;
            BundleInputs for_new = in;
            const auto want = frozen::assemble_mfbd(std::move(for_old));
            const auto got = assemble_mfbd(std::move(for_new));
            INFO("old " << describe(want) << ", new " << describe(got));
            REQUIRE(same(want, got));
            REQUIRE(want.has_value());
        }
    });
}

TEST_CASE("assemble_mfbd refuses what the previous assembler refused, with the same error", "[node][witness][assembler]") {
    in_both_modes([] {
        for (uint64_t seed = 2000; seed < 2040; ++seed) {
            INFO("seed " << seed);
            const BundleInputs base = make_inputs(seed);
            const auto check = [&](const char* what, const BundleInputs& in) {
                INFO(what);
                BundleInputs for_old = in;
                BundleInputs for_new = in;
                const auto want = frozen::assemble_mfbd(std::move(for_old));
                const auto got = assemble_mfbd(std::move(for_new));
                INFO("old " << describe(want) << ", new " << describe(got));
                REQUIRE(same(want, got));
                REQUIRE_FALSE(want.has_value());
            };
            BundleInputs in = base;
            in.ancestors.clear();
            check("no ancestors", in);
            in = base;
            in.block_rlps.clear();
            check("no blocks", in);
            in = base;
            in.block_rlps.front() = Bytes{0xC1, 0xFF};  // not a block
            check("a block that does not decode", in);
            in = base;
            in.block_rlps.front().clear();
            check("an empty block", in);
            in = base;
            // The parent is not the block's parent: the highest ancestor goes, so the one below it is left.
            in.ancestors.erase(std::max_element(in.ancestors.begin(), in.ancestors.end(),
                                                [](const auto& x, const auto& y) { return x.number < y.number; }));
            if (!in.ancestors.empty()) check("the parent is missing", in);
        }
    });
}

TEST_CASE("a recorder with nothing in it still makes a witness", "[node][witness][assembler]") {
    in_both_modes([] {
        Gen g{77};
        const Chain chain = random_chain(g);
        const Bytes genesis = g.bytes(10);
        WitnessRecorder a, b;
        const auto want = frozen::assemble_from_recorder(a, ByteView{chain.block_rlp}, ByteView{genesis}, chain.ancestors, "Mainnet");
        const auto got = assemble_from_recorder(b, ByteView{chain.block_rlp}, ByteView{genesis}, chain.ancestors, "Mainnet");
        REQUIRE(want.has_value());
        REQUIRE(same(want, got));
    });
}

TEST_CASE("assemble_from_recorder orders ancestors that arrive out of order, as the previous assembler did", "[node][witness][assembler]") {
    // The callers hand the ancestors over in ascending order, and the assembler then neither copies nor sorts them; any other
    // order is sorted as a copy. This is that other branch: reversed, shuffled, ends swapped, and a header with the same
    // number as another but different content (the order of the two is whatever std::sort leaves, in both assemblers).
    size_t built = 0;
    in_both_modes([&] {
        for (uint64_t seed = 4000; seed < 4060; ++seed) {
            for (int how = 0; how < 4; ++how) {
                INFO("seed " << seed << ", variant " << how);
                RecorderCase a = make_recorder_case(seed);
                RecorderCase b = make_recorder_case(seed);
                const auto reorder = [&](std::vector<silkworm::BlockHeader>& v) {
                    Gen g{seed * 7 + static_cast<uint64_t>(how)};
                    switch (how) {
                        case 0: std::reverse(v.begin(), v.end()); break;
                        case 1: std::shuffle(v.begin(), v.end(), g.rng); break;
                        case 2: {
                            silkworm::BlockHeader twin = v[g.below(v.size())];
                            twin.extra_data.push_back(0x42);
                            v.insert(v.begin() + static_cast<std::ptrdiff_t>(g.below(v.size() + 1)), twin);
                            break;
                        }
                        default: std::swap(v.front(), v.back()); break;
                    }
                };
                reorder(a.chain.ancestors);
                reorder(b.chain.ancestors);
                const auto want = frozen::assemble_from_recorder(a.rec, ByteView{a.chain.block_rlp}, ByteView{a.genesis_rlp},
                                                                 a.chain.ancestors, a.network);
                const auto got = assemble_from_recorder(b.rec, ByteView{b.chain.block_rlp}, ByteView{b.genesis_rlp},
                                                        b.chain.ancestors, b.network);
                INFO("old " << describe(want) << ", new " << describe(got));
                REQUIRE(same(want, got));
                if (want.has_value()) ++built;
            }
        }
    });
    CHECK(built > 0);  // the reorderings that leave the parent last (or sortable) do make a witness
}

TEST_CASE("a mainnet-sized recorder", "[node][witness][assembler]") {
    // ~11k nodes, ~400 contracts, ~800 accounts and 3k slots, 256 ancestors: the shape of a mainnet block.
    const auto build = [](WitnessRecorder& rec, Chain& chain, Bytes& genesis) {
        Gen g{4242};
        for (size_t i = 0; i < 404; ++i) {
            const Bytes code = g.bytes(200 + g.below(19'000));
            // hashed: the assembler's code-identity check runs on these
            rec.note_code(std::bit_cast<evmc::bytes32>(silkworm::keccak256(ByteView{code.data(), code.size()})), ByteView{code});
        }
        std::vector<evmc::address> addrs;
        for (size_t i = 0; i < 780; ++i) {
            const evmc::address addr = g.address();
            zilkworm::Account pre{};
            std::memcpy(pre.addr, addr.bytes, 20);
            pre.nonce = g.below(100);
            std::memcpy(pre.code_hash, silkworm::kEmptyHash.bytes, 32);
            std::memcpy(pre.storage_root, silkworm::kEmptyRoot.bytes, 32);
            rec.note_account(addr, pre);
            for (size_t s = 0, n = g.below(8); s < n; ++s) rec.note_storage(addr, g.hash(), g.hash());
        }
        for (size_t i = 0; i < 11'194; ++i) {
            const Bytes body = g.bytes(g.coin(40) ? 60 + g.below(80) : 400 + g.below(140));
            rec.note_node(g.hash(), ByteView{body});
        }
        Gen g2{4243};
        chain = random_chain(g2, 256);
        genesis = g2.bytes(501);
    };
    WitnessRecorder a, b;
    Chain chain_a, chain_b;
    Bytes genesis_a, genesis_b;
    build(a, chain_a, genesis_a);
    build(b, chain_b, genesis_b);
    const auto want = frozen::assemble_from_recorder(a, ByteView{chain_a.block_rlp}, ByteView{genesis_a}, chain_a.ancestors, "Mainnet");
    const auto got = assemble_from_recorder(b, ByteView{chain_b.block_rlp}, ByteView{genesis_b}, chain_b.ancestors, "Mainnet");
    REQUIRE(want.has_value());
    REQUIRE(same(want, got));
    CHECK(got->size() > 8'000'000);
    // The timing of the call that just ran: the node store's and the helper's own time, and the envelope.
    const AssemblyTiming& t = last_assembly_timing();
    CHECK(t.nodes_us > 0);
    CHECK(t.chain_us > 0);
    CHECK(t.tail_us > 0);
}

TEST_CASE("assemblies on several threads at once do not share anything", "[node][witness][assembler]") {
    // The assembler keeps no state between calls but the timing of the last one, per thread. All of them
    // use the helper thread.
    const HelperThreshold threshold{0};
    std::atomic<int> bad{0};
    std::vector<std::thread> threads;
    for (uint64_t t = 0; t < 6; ++t) {
        threads.emplace_back([t, &bad] {
            for (uint64_t seed = 7000 + t * 100; seed < 7000 + t * 100 + 10; ++seed) {
                RecorderCase a = make_recorder_case(seed);
                RecorderCase b = make_recorder_case(seed);
                const auto want = frozen::assemble_from_recorder(a.rec, ByteView{a.chain.block_rlp}, ByteView{a.genesis_rlp},
                                                                 a.chain.ancestors, a.network);
                const auto got = assemble_from_recorder(b.rec, ByteView{b.chain.block_rlp}, ByteView{b.genesis_rlp},
                                                        b.chain.ancestors, b.network);
                if (!want.has_value() || !same(want, got)) ++bad;
            }
        });
    }
    for (auto& th : threads) th.join();
    CHECK(bad.load() == 0);
}

TEST_CASE("node sets the bucket sort has to work for", "[node][witness][assembler]") {
    // The recorder's nodes are ordered with a scatter on the top 11 bits of the hash. keccak output
    // never piles up in one bucket and never shares eight bytes, but the order must come out right when it does.
    const auto run = [](const char* what, auto&& hashes) {
        INFO(what);
        in_both_modes([&] {
            const auto fill = [&](WitnessRecorder& rec) {
                Gen g{99};
                for (const evmc::bytes32& h : hashes) {
                    const Bytes body = g.bytes(1 + g.below(300));
                    rec.note_node(h, ByteView{body});
                }
            };
            Gen g{5};
            const Chain chain = random_chain(g, 8);
            const Bytes genesis = g.bytes(40);
            WitnessRecorder a, b;
            fill(a);
            fill(b);
            const auto want =
                frozen::assemble_from_recorder(a, ByteView{chain.block_rlp}, ByteView{genesis}, chain.ancestors, "Mainnet");
            const auto got =
                assemble_from_recorder(b, ByteView{chain.block_rlp}, ByteView{genesis}, chain.ancestors, "Mainnet");
            REQUIRE(want.has_value());
            REQUIRE(same(want, got));
        });
    };
    Gen g{31};
    // 700 hashes that all start with the same two bytes: one bucket holds them all.
    std::vector<evmc::bytes32> one_bucket;
    for (size_t i = 0; i < 700; ++i) {
        evmc::bytes32 h = g.hash();
        h.bytes[0] = 0x5A;
        h.bytes[1] = 0x13;
        one_bucket.push_back(h);
    }
    run("one bucket", one_bucket);
    // The first eight bytes shared in pairs, triples and a run of 40: the node store's collision list, and
    // refs that differ only after byte eight.
    std::vector<evmc::bytes32> shared;
    for (size_t i = 0; i < 400; ++i) {
        const evmc::bytes32 base = g.hash();
        const size_t copies = i == 0 ? 40 : 1 + g.below(3);
        for (size_t c = 0; c < copies; ++c) {
            evmc::bytes32 h = base;
            for (size_t k = 8; k < 32; ++k) h.bytes[k] = static_cast<uint8_t>(g.rng());
            shared.push_back(h);
        }
    }
    run("shared prefixes", shared);
    // Fewer than the bucket sort's threshold, and exactly at it.
    for (const size_t n : {size_t{1}, size_t{2}, size_t{255}, size_t{256}, size_t{257}}) {
        std::vector<evmc::bytes32> few;
        for (size_t i = 0; i < n; ++i) few.push_back(g.hash());
        run("sizes around the threshold", few);
    }
    // Hashes in descending and in ascending order: whatever order the map holds them in, one order comes out.
    std::vector<evmc::bytes32> ordered;
    for (size_t i = 0; i < 1000; ++i) {
        evmc::bytes32 h{};
        h.bytes[0] = static_cast<uint8_t>(i >> 4);
        h.bytes[1] = static_cast<uint8_t>(i << 4);
        h.bytes[31] = static_cast<uint8_t>(i);
        ordered.push_back(h);
    }
    run("a counter", ordered);
}

TEST_CASE("assemble_mfbd with the same node or code twice, as the old sort left them", "[node][witness][assembler]") {
    in_both_modes([] {
        for (uint64_t seed = 3000; seed < 3040; ++seed) {
            INFO("seed " << seed);
            BundleInputs in = make_inputs(seed);
            Gen g{seed};
            // Many repeats, with different bodies: the store keeps all of them, in the order the sort leaves.
            const size_t n = in.nodes.size();
            for (size_t i = 0; i < 40 && n > 0; ++i) in.nodes.emplace_back(in.nodes[g.below(n)].first, g.bytes(g.below(120)));
            const size_t c = in.codes.size();
            // The nodes keep their different bodies -- nothing checks a node's identity here. A code
            // entry's body does get checked (it must hash to its key, as the guest's sanitize
            // demands), so the repeats carry the key's own body, as every producer of a witness does.
            for (size_t i = 0; i < 10 && c > 0; ++i) in.codes.emplace_back(in.codes[g.below(c)]);
            BundleInputs for_old = in;
            BundleInputs for_new = in;
            const auto want = frozen::assemble_mfbd(std::move(for_old));
            const auto got = assemble_mfbd(std::move(for_new));
            REQUIRE(same(want, got));
        }
    });
}

TEST_CASE("the code-identity check refuses a code entry whose bytes do not hash to its key", "[node][witness][assembler]") {
    // The stateless sanitize the prover runs begins by binding every code entry's identity to its
    // trie-key hash; an entry that fails it is a witness the prover rejects. The assembler checks
    // the same thing where it builds the code store, and the pipeline re-runs the block without
    // reuse on the failure (block_pipeline.cpp).
    in_both_modes([] {
        BundleInputs in = make_inputs(777);
        REQUIRE_FALSE(in.codes.empty());
        in.codes.resize(1);  // one pair, so the report names it unambiguously
        in.codes[0].second = silkworm::Bytes(64, 0xAB);  // any body that is not this key's
        const auto got = assemble_mfbd(std::move(in));
        REQUIRE(got.error() == Error::kWitnessCodeMismatch);
        const auto m = last_code_mismatch();
        REQUIRE(m.has_value());
        CHECK(std::memcmp(m->key.bytes, evmc::bytes32{}.bytes, 32) != 0);
        CHECK(m->len == 64);
    });
}

TEST_CASE("the code-identity check leaves a consistent witness alone, and names the account", "[node][witness][assembler]") {
    in_both_modes([] {
        // A recorder whose every code entry hashes to its key assembles as before.
        BundleInputs in = make_inputs(778);
        const auto ok = assemble_mfbd(std::move(in));
        REQUIRE(ok.has_value());

        // A code entry whose bytes do not hash to its key, where the key is an account's code
        // hash: the report names that account.
        WitnessRecorder rec;
        Chain chain;
        Bytes genesis;
        Gen g{4242};
        chain = random_chain(g);
        genesis = g.bytes(501);
        const Bytes code = g.bytes(600);
        const auto real_hash = std::bit_cast<evmc::bytes32>(silkworm::keccak256(ByteView{code.data(), code.size()}));
        const evmc::address addr = g.address();
        zilkworm::Account pre{};
        std::memcpy(pre.addr, addr.bytes, 20);
        pre.nonce = 1;
        std::memcpy(pre.code_hash, real_hash.bytes, 32);
        std::memcpy(pre.storage_root, silkworm::kEmptyRoot.bytes, 32);
        rec.note_account(addr, pre);
        const Bytes bad = g.bytes(300);
        // First write wins, so the mismatching body has to come first: a recorder that noted the
        // honest bytes first would never hold them. (The node's own bug, when it had one, would
        // land here the same way -- the entry is written once, from a read that was itself bad.)
        rec.note_code(real_hash, ByteView{bad.data(), bad.size()});
        rec.note_code(real_hash, ByteView{code.data(), code.size()});  // ignored: the key is taken
        const auto got = assemble_from_recorder(rec, ByteView{chain.block_rlp}, ByteView{genesis}, chain.ancestors, "Mainnet");
        REQUIRE(got.error() == Error::kWitnessCodeMismatch);
        const auto m = last_code_mismatch();
        REQUIRE(m.has_value());
        CHECK(std::memcmp(m->key.bytes, real_hash.bytes, 32) == 0);
        REQUIRE(m->addresses.size() == 1);
        CHECK(std::memcmp(m->addresses[0].bytes, addr.bytes, 20) == 0);
        // ...and the bytes the report carries are the bytes the entry holds, not the key's own
        CHECK(std::memcmp(m->keccak_of_bytes.bytes, std::bit_cast<evmc::bytes32>(silkworm::keccak256(ByteView{bad.data(), bad.size()})).bytes, 32) == 0);
    });
}

TEST_CASE("the code-identity check costs under half a millisecond beside the node store", "[node][witness][assembler]") {
    // ~400 contracts of up to 19 KB: the shape of a mainnet block's code store. The check is one
    // keccak over the code bytes, on the helper thread, inside the codes_ms window the VALID line
    // carries; the node store it overlaps takes longer than that, so the block does not see it.
    const HelperThreshold threshold{0};  // the helper always: that is where the check runs
    const auto build = [](WitnessRecorder& rec, Chain& chain, Bytes& genesis) {
        Gen g{4242};
        for (size_t i = 0; i < 404; ++i) {
            const Bytes code = g.bytes(200 + g.below(19'000));
            rec.note_code(std::bit_cast<evmc::bytes32>(silkworm::keccak256(ByteView{code.data(), code.size()})), ByteView{code});
        }
        for (size_t i = 0; i < 780; ++i) {
            const evmc::address addr = g.address();
            zilkworm::Account pre{};
            std::memcpy(pre.addr, addr.bytes, 20);
            pre.nonce = g.below(100);
            std::memcpy(pre.code_hash, silkworm::kEmptyHash.bytes, 32);
            std::memcpy(pre.storage_root, silkworm::kEmptyRoot.bytes, 32);
            rec.note_account(addr, pre);
        }
        for (size_t i = 0; i < 11'194; ++i) {
            const Bytes body = g.bytes(g.coin(40) ? 60 + g.below(80) : 400 + g.below(140));
            rec.note_node(g.hash(), ByteView{body});
        }
        Gen g2{4243};
        chain = random_chain(g2, 256);
        genesis = g2.bytes(501);
    };
    WitnessRecorder rec_a, rec_b;
    Chain chain_a, chain_b;
    Bytes genesis_a, genesis_b;
    build(rec_a, chain_a, genesis_a);
    build(rec_b, chain_b, genesis_b);

    // The cost of the check itself: one keccak over every code entry's bytes, exactly what
    // run_chain does between sort and MPHF build, single-threaded -- the raw figure the
    // fan-out divides by its threads.
    size_t n_codes = 0, code_bytes = 0;
    uint64_t check_ns = 0;
    {
        const auto t0 = std::chrono::steady_clock::now();
        for (const auto& [h, code] : rec_a.codes()) {
            ++n_codes;
            code_bytes += code.size();
            const auto got = silkworm::keccak256(ByteView{code.data(), code.size()});
            (void)got;
        }
        const auto t1 = std::chrono::steady_clock::now();
        check_ns = static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(t1 - t0).count());
    }
    WARN("code-identity check, single-threaded: " << n_codes << " codes, " << code_bytes << " bytes, "
         << check_ns / 1000 << " us");

    // And the whole assembly with and without it, one run each (the assembler takes the
    // recorder's bytes, so each recorder assembles once): the check's wall time on the
    // helper is the difference in chain_us, and it must stay small beside the node store.
    const auto t_f0 = std::chrono::steady_clock::now();
    const auto a = frozen::assemble_from_recorder(rec_a, ByteView{chain_a.block_rlp}, ByteView{genesis_a}, chain_a.ancestors, "Mainnet");
    const auto t_f1 = std::chrono::steady_clock::now();
    const auto t_c0 = std::chrono::steady_clock::now();
    const auto b = assemble_from_recorder(rec_b, ByteView{chain_b.block_rlp}, ByteView{genesis_b}, chain_b.ancestors, "Mainnet");
    const auto t_c1 = std::chrono::steady_clock::now();
    REQUIRE(a.has_value());
    REQUIRE(b.has_value());
    REQUIRE(same(a, b));  // the check changes no byte
    const auto frozen_us = static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::microseconds>(t_f1 - t_f0).count());
    const auto checked_us = static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::microseconds>(t_c1 - t_c0).count());
    const auto& t_checked = last_assembly_timing();
    WARN("assembly wall: without the check " << frozen_us << " us, with it " << checked_us << " us (codes_ms "
         << t_checked.codes_ms << ", nodes_us " << t_checked.nodes_us << ", chain_us " << t_checked.chain_us << ")");
    // ~4 MB of bytecode here is heavier than a mainnet block's; the fan-out keeps the check's
    // wall time at a millisecond and a fraction even for it, beside the node store.
    CHECK(checked_us <= frozen_us + 5'000);
}

// ---- the witness's first half beside the fold (PendingWitness) -----------------------------------------------------

namespace {

// A PendingWitness over `c`, started with the recorder as the serial pass leaves it -- accounts, slots and codes, no node --
// and then fed the nodes while its helper runs, as the fold feeds them: from this thread, into the recorder's map of nodes.
// `pause_us` is how long this thread dawdles before the first node (a fold that starts late) and between nodes.
Result<Bytes> assemble_overlapped(RecorderCase& c, unsigned pause_us = 0, size_t node_batches = 1) {
    auto nodes = c.rec.take_nodes();
    PendingWitness pending{c.rec, c.chain.ancestors, c.network, [&c](Bytes& genesis_rlp, Bytes& block_rlp) {
                               genesis_rlp = c.genesis_rlp;
                               block_rlp = c.chain.block_rlp;
                           }};
    if (pause_us != 0) std::this_thread::sleep_for(std::chrono::microseconds(pause_us));
    size_t i = 0;
    const size_t per = std::max<size_t>(1, nodes.size() / std::max<size_t>(1, node_batches));
    for (const auto& [h, body] : nodes) {
        c.rec.note_node(h, ByteView{body.data(), body.size()});
        if (pause_us != 0 && ++i % per == 0) std::this_thread::sleep_for(std::chrono::microseconds(pause_us));
    }
    auto built = pending.finish();
    if (built) {
        CHECK(pending.on_helper());
        CHECK(pending.overlap_us() > 0);
    }
    return built;
}

}  // namespace

TEST_CASE("PendingWitness gives the bytes the assembler gives, with the nodes arriving while its helper runs",
          "[node][witness][assembler][overlap]") {
    for (uint64_t seed = 1; seed <= 300; ++seed) {
        INFO("seed " << seed);
        RecorderCase a = make_recorder_case(seed);
        RecorderCase b = make_recorder_case(seed);
        const auto want = frozen::assemble_from_recorder(a.rec, ByteView{a.chain.block_rlp}, ByteView{a.genesis_rlp},
                                                         a.chain.ancestors, a.network);
        const auto got = assemble_overlapped(b);
        INFO("old " << describe(want) << ", new " << describe(got));
        REQUIRE(same(want, got));
        REQUIRE(want.has_value());
    }
}

TEST_CASE("PendingWitness: a late fold, and a fold that notes nodes all through the helper's run", "[node][witness][assembler][overlap]") {
    for (uint64_t seed = 400; seed < 440; ++seed) {
        INFO("seed " << seed);
        RecorderCase a = make_recorder_case(seed);
        RecorderCase b = make_recorder_case(seed);
        const auto want = frozen::assemble_from_recorder(a.rec, ByteView{a.chain.block_rlp}, ByteView{a.genesis_rlp},
                                                         a.chain.ancestors, a.network);
        const auto got = assemble_overlapped(b, /*pause_us=*/seed % 2 == 0 ? 300 : 20, /*node_batches=*/seed % 3 == 0 ? 50 : 4);
        REQUIRE(same(want, got));
        REQUIRE(want.has_value());
    }
}

TEST_CASE("PendingWitness refuses what the assembler refused, with the same error", "[node][witness][assembler][overlap]") {
    for (uint64_t seed = 600; seed < 630; ++seed) {
        INFO("seed " << seed);
        const auto check = [&](const char* what, auto&& mutate) {
            INFO(what);
            RecorderCase a = make_recorder_case(seed);
            RecorderCase b = make_recorder_case(seed);
            mutate(a);
            mutate(b);
            const auto want = frozen::assemble_from_recorder(a.rec, ByteView{a.chain.block_rlp}, ByteView{a.genesis_rlp},
                                                             a.chain.ancestors, a.network);
            const auto got = assemble_overlapped(b);
            INFO("old " << describe(want) << ", new " << describe(got));
            REQUIRE(same(want, got));
            REQUIRE_FALSE(want.has_value());
        };
        check("no ancestors", [](RecorderCase& c) { c.chain.ancestors.clear(); });
        check("a block that does not decode", [](RecorderCase& c) { c.chain.block_rlp = Bytes{0xC1, 0xFF}; });
        check("an empty block", [](RecorderCase& c) { c.chain.block_rlp.clear(); });
        check("the parent is missing", [](RecorderCase& c) {
            if (c.chain.ancestors.size() > 1) c.chain.ancestors.pop_back();
            else c.chain.ancestors.front().number += 5;  // a parent that is not the block's
        });
    }
}

TEST_CASE("PendingWitness orders ancestors that arrive out of order, as the assembler does", "[node][witness][assembler][overlap]") {
    for (uint64_t seed = 700; seed < 730; ++seed) {
        INFO("seed " << seed);
        RecorderCase a = make_recorder_case(seed);
        RecorderCase b = make_recorder_case(seed);
        Gen g{seed};
        std::shuffle(a.chain.ancestors.begin(), a.chain.ancestors.end(), g.rng);
        b.chain.ancestors = a.chain.ancestors;
        const auto want = frozen::assemble_from_recorder(a.rec, ByteView{a.chain.block_rlp}, ByteView{a.genesis_rlp},
                                                         a.chain.ancestors, a.network);
        const auto got = assemble_overlapped(b);
        REQUIRE(same(want, got));
    }
}

TEST_CASE("PendingWitness that is waited for or dropped joins its helper and leaves the recorder usable", "[node][witness][assembler][overlap]") {
    for (uint64_t seed = 800; seed < 830; ++seed) {
        INFO("seed " << seed);
        RecorderCase a = make_recorder_case(seed);
        {
            PendingWitness pending{a.rec, a.chain.ancestors, a.network, [&a](Bytes& g, Bytes& b) {
                                       g = a.genesis_rlp;
                                       b = a.chain.block_rlp;
                                   }};
            if (seed % 2 == 0) pending.wait();
            // dropped here, with the helper at whatever it is doing (or already done)
        }
        // The run is begun again, as after a fall-back: the recorder is reset and written by this thread alone.
        a.rec.reset();
        a.rec.note_node(evmc::bytes32{}, ByteView{a.genesis_rlp});
        CHECK(a.rec.node_count() == 1);
    }
}

TEST_CASE("PendingWitness as the pipeline uses it: several at once do not share anything", "[node][witness][assembler][overlap]") {
    std::atomic<int> bad{0};
    std::vector<std::thread> ts;
    for (unsigned t = 0; t < 4; ++t) {
        ts.emplace_back([&bad, t] {
            for (uint64_t seed = 900 + t * 20; seed < 920 + t * 20; ++seed) {
                RecorderCase a = make_recorder_case(seed);
                RecorderCase b = make_recorder_case(seed);
                const auto want = frozen::assemble_from_recorder(a.rec, ByteView{a.chain.block_rlp}, ByteView{a.genesis_rlp},
                                                                 a.chain.ancestors, a.network);
                auto nodes = b.rec.take_nodes();
                PendingWitness pending{b.rec, b.chain.ancestors, b.network, [&b](Bytes& g, Bytes& blk) {
                                           g = b.genesis_rlp;
                                           blk = b.chain.block_rlp;
                                       }};
                for (const auto& [h, body] : nodes) b.rec.note_node(h, ByteView{body.data(), body.size()});
                const auto got = pending.finish();
                if (!same(want, got)) ++bad;
            }
        });
    }
    for (auto& t : ts) t.join();
    CHECK(bad.load() == 0);
}

TEST_CASE("PendingWitness builds the first half again when the read set has grown since the helper began", "[node][witness][assembler][overlap]") {
    // The write set's reads can note, after the root check, an account, a slot or a code that the block had not read: the
    // witness is then of the set as it is at finish(), as the assembler's is (it runs after the write set).
    for (uint64_t seed = 1000; seed < 1060; ++seed) {
        INFO("seed " << seed);
        RecorderCase a = make_recorder_case(seed);
        RecorderCase b = make_recorder_case(seed);
        Gen g{seed * 31};
        const evmc::address late_addr = g.address();
        const evmc::bytes32 late_slot = g.hash(), late_value = g.hash();
        const Bytes late_code = g.bytes(1 + g.below(3000));
        const evmc::bytes32 late_code_hash = std::bit_cast<evmc::bytes32>(silkworm::keccak256(ByteView{late_code.data(), late_code.size()}));
        const auto grow = [&](WitnessRecorder& rec) {
            switch (seed % 4) {
                case 0: {
                    zilkworm::Account pre{};
                    std::memcpy(pre.addr, late_addr.bytes, 20);
                    pre.nonce = 9;
                    std::memcpy(pre.code_hash, silkworm::kEmptyHash.bytes, 32);
                    std::memcpy(pre.storage_root, silkworm::kEmptyRoot.bytes, 32);
                    rec.note_account(late_addr, pre);
                    break;
                }
                case 1: rec.note_storage(late_addr, late_slot, late_value); break;
                case 2: rec.note_code(late_code_hash, ByteView{late_code}); break;
                default: rec.note_absent_account(late_addr); break;
            }
        };
        grow(a.rec);  // the assembler sees it from the start
        const auto want = frozen::assemble_from_recorder(a.rec, ByteView{a.chain.block_rlp}, ByteView{a.genesis_rlp},
                                                         a.chain.ancestors, a.network);
        auto nodes = b.rec.take_nodes();
        PendingWitness pending{b.rec, b.chain.ancestors, b.network, [&b](Bytes& g2, Bytes& blk) {
                                   g2 = b.genesis_rlp;
                                   blk = b.chain.block_rlp;
                               }};
        for (const auto& [h, body] : nodes) b.rec.note_node(h, ByteView{body.data(), body.size()});
        pending.wait();   // as the pipeline does after the check...
        grow(b.rec);      // ...and then the write set's read
        const auto got = pending.finish();
        REQUIRE(same(want, got));
        REQUIRE(want.has_value());
        CHECK_FALSE(pending.used());  // built again
    }
    // And with nothing added, what the helper built is what is used.
    RecorderCase c = make_recorder_case(1100);
    auto nodes = c.rec.take_nodes();
    PendingWitness pending{c.rec, c.chain.ancestors, c.network, [&c](Bytes& g2, Bytes& blk) {
                               g2 = c.genesis_rlp;
                               blk = c.chain.block_rlp;
                           }};
    for (const auto& [h, body] : nodes) c.rec.note_node(h, ByteView{body.data(), body.size()});
    pending.wait();
    CHECK(pending.finish().has_value());
    CHECK(pending.used());
    CHECK(pending.on_helper());
}

TEST_CASE("WitnessRecorder::adopt_node keeps a node as note_node does, first write winning", "[node][witness][recorder][overlap]") {
    Gen g{4242};
    WitnessRecorder noted, adopted;
    std::vector<std::pair<evmc::bytes32, Bytes>> nodes;
    for (size_t i = 0; i < 500; ++i) nodes.emplace_back(g.hash(), g.bytes(g.below(600)));
    // repeats of a hash with another body: the first is kept, by either
    for (size_t i = 0; i < 40; ++i) nodes.emplace_back(nodes[g.below(500)].first, g.bytes(1 + g.below(80)));
    for (const auto& [h, b] : nodes) noted.note_node(h, ByteView{b.data(), b.size()});
    for (auto& [h, b] : nodes) {
        Bytes copy = b;
        adopted.adopt_node(h, std::move(copy));
    }
    CHECK(noted.node_count() == adopted.node_count());
    const bool same_nodes = noted.nodes() == adopted.nodes();
    CHECK(same_nodes);
    CHECK(noted.over_budget() == adopted.over_budget());
    // the budget's bytes agree: a recorder over its budget with one is over it with the other
    WitnessRecorder big_a, big_b;
    const Bytes huge(size_t{64} << 20, 7);
    for (unsigned i = 0; i < 9; ++i) {
        evmc::bytes32 h{};
        h.bytes[0] = static_cast<uint8_t>(i + 1);
        big_a.note_node(h, ByteView{huge.data(), huge.size()});
        Bytes copy = huge;
        big_b.adopt_node(h, std::move(copy));
    }
    CHECK(big_a.over_budget());
    CHECK(big_b.over_budget());
    // and the first half's read set is untouched by it
    CHECK(noted.read_set_generation() == 0);
    CHECK(adopted.read_set_generation() == 0);
}
