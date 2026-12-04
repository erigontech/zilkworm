// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// The recorded block access lists (bal_recorder.hpp), the `bal` table, the
// hash_tree_root and the RLP form (bal.hpp). The SSZ primitives the htr tests
// compare against are written here from the spec, naively (a full tree of
// zero-padded leaves), not by calling the implementation.

#ifdef HOST_EXEC

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <array>
#include <cstring>
#include <set>
#include <vector>

#include <evmone_precompiles/sha256.hpp>
#include <zilk_core/core/common/empty_hashes.hpp>
#include <zilk_core/core/common/util.hpp>
#include <zilk_core/core/common_zz/data_byte_count.hpp>
#include <zilk_core/core/protocol/intrinsic_gas.hpp>
#include <zilk_core/core/types/address.hpp>
#include <zilk_core/node/bal.hpp>
#include <zilk_core/node/fork_test_util.hpp>

using namespace zilkworm::host;
using silkworm::ByteView;
using silkworm::Bytes;

namespace {

// ---- SSZ, from the spec --------------------------------------------------------

using Chunk = std::array<uint8_t, 32>;

Chunk sha(const Chunk& a, const Chunk& b) {
    std::byte in[64];
    std::memcpy(in, a.data(), 32);
    std::memcpy(in + 32, b.data(), 32);
    Chunk out;
    evmone::crypto::sha256(reinterpret_cast<std::byte*>(out.data()), in, 64);
    return out;
}

//! merkleize(chunks, limit): the chunks padded with zero chunks to the next
//! power of two at or above `limit`, hashed pairwise up to one root. Naive on
//! purpose: every padding leaf is materialized.
Chunk merkleize(std::vector<Chunk> leaves, size_t limit) {
    size_t n = 1;
    while (n < limit) n *= 2;
    REQUIRE(leaves.size() <= n);
    leaves.resize(n, Chunk{});
    while (leaves.size() > 1) {
        std::vector<Chunk> up(leaves.size() / 2);
        for (size_t i = 0; i < up.size(); ++i) up[i] = sha(leaves[2 * i], leaves[2 * i + 1]);
        leaves = std::move(up);
    }
    return leaves[0];
}

Chunk mix_in_length(const Chunk& root, uint64_t len) {
    Chunk l{};
    for (size_t i = 0; i < 8; ++i) l[i] = static_cast<uint8_t>(len >> (8 * i));
    return sha(root, l);
}

Chunk u16(uint16_t v) {
    Chunk c{};
    c[0] = static_cast<uint8_t>(v & 0xFF);
    c[1] = static_cast<uint8_t>(v >> 8);
    return c;
}
Chunk u64(uint64_t v) {
    Chunk c{};
    for (size_t i = 0; i < 8; ++i) c[i] = static_cast<uint8_t>(v >> (8 * i));
    return c;
}
Chunk u128(const intx::uint128& v) {
    Chunk c{};
    for (size_t i = 0; i < 16; ++i) c[i] = static_cast<uint8_t>(v >> (8 * i));
    return c;
}
Chunk b32(const evmc::bytes32& v) {
    Chunk c;
    std::memcpy(c.data(), v.bytes, 32);
    return c;
}
Chunk addr20(const evmc::address& a) {
    Chunk c{};
    std::memcpy(c.data(), a.bytes, 20);
    return c;
}
//! A ByteList[MAX_CODE_SIZE]: the bytes packed into chunks, merkleized to the
//! chunk count of the bound, the byte length mixed in.
Chunk bytelist(const Bytes& b) {
    std::vector<Chunk> chunks((b.size() + 31) / 32, Chunk{});
    for (size_t i = 0; i < b.size(); ++i) chunks[i / 32][i % 32] = b[i];
    return mix_in_length(merkleize(std::move(chunks), (bal::kMaxCodeSize + 31) / 32), b.size());
}

evmc::bytes32 as_hash(const Chunk& c) {
    evmc::bytes32 h;
    std::memcpy(h.bytes, c.data(), 32);
    return h;
}

// ---- blocks with transactions of any gas ----------------------------------------
//
// fork_test::make_block charges every transaction 21,000 gas; a block that
// deploys a contract and calls it needs the gas each transaction really uses.

silkworm::Block make_block_gas(const silkworm::BlockHeader& parent, std::vector<silkworm::Withdrawal> withdrawals,
                               std::vector<silkworm::Transaction> txs, const std::vector<uint64_t>& gas,
                               const evmc::bytes32& state_root) {
    REQUIRE(gas.size() == txs.size());
    silkworm::Block b = fork_test::make_block(parent, std::move(withdrawals), std::move(txs), state_root);
    std::vector<silkworm::Receipt> receipts;
    uint64_t cumulative = 0;
    for (size_t i = 0; i < b.transactions.size(); ++i) {
        cumulative += gas[i];
        silkworm::Receipt r;
        r.type = b.transactions[i].type;
        r.success = true;
        r.cumulative_gas_used = cumulative;
        receipts.push_back(r);
    }
    b.header.gas_used = cumulative;
    static constexpr auto kEncoder = [](Bytes& to, const silkworm::Receipt& r) { silkworm::rlp::encode(to, r); };
    b.header.receipts_root = receipts.empty() ? silkworm::kEmptyRoot : silkworm::trie::root_hash(receipts, kEncoder);
    return b;
}

struct Spec {
    std::vector<silkworm::Withdrawal> withdrawals;
    std::vector<silkworm::Transaction> txs;
    std::vector<uint64_t> gas;
};

//! build_branch with per-transaction gas: each block's root found on an oracle.
std::vector<silkworm::Block> build(const std::vector<silkworm::Block>& prefix, const std::vector<Spec>& specs) {
    fork_test::Rig oracle{"bal_rec_oracle", 512};
    silkworm::BlockHeader parent = fork_test::base_header();
    for (const auto& b : prefix) {
        REQUIRE(oracle.pipe->execute(silkworm::Block{b}).status == BlockPipeline::Outcome::Status::kValid);
        parent = b.header;
    }
    std::vector<silkworm::Block> out;
    for (const auto& s : specs) {
        auto probe = oracle.pipe->execute(make_block_gas(parent, s.withdrawals, s.txs, s.gas, evmc::bytes32{}));
        INFO("block " << parent.number + 1 << ": " << probe.validation_error);
        REQUIRE(probe.status == BlockPipeline::Outcome::Status::kInvalid);
        REQUIRE(probe.validation_error == "state root mismatch");  // anything else: the gas is wrong
        silkworm::Block b = make_block_gas(parent, s.withdrawals, s.txs, s.gas, probe.state_root);
        REQUIRE(oracle.pipe->execute(silkworm::Block{b}).status == BlockPipeline::Outcome::Status::kValid);
        out.push_back(b);
        parent = b.header;
    }
    return out;
}

silkworm::Transaction tx(const fork_test::Signer& from, uint64_t nonce, std::optional<evmc::address> to,
                         uint64_t value, uint64_t gas_limit, Bytes data = {}) {
    silkworm::Transaction t;
    t.type = silkworm::TransactionType::kDynamicFee;
    t.chain_id = intx::uint256{1337};
    t.nonce = nonce;
    t.max_priority_fee_per_gas = 1'000'000'000ull;
    t.max_fee_per_gas = 50'000'000'000ull;
    t.gas_limit = gas_limit;
    t.to = to;
    t.value = value;
    t.set_data(std::move(data));
    from.sign(t);
    return t;
}

silkworm::Withdrawal pay(uint64_t index, const evmc::address& to, uint64_t gwei) {
    silkworm::Withdrawal w;
    w.index = index;
    w.validator_index = 1000 + index;
    w.address = to;
    w.amount = gwei;
    return w;
}

//! The init code: SSTORE(1, 2), then return the 4-byte runtime `PUSH1 1
//! SLOAD STOP` (a call reads slot 1 and does nothing else).
//!   60 02 60 01 55            PUSH1 2, PUSH1 1, SSTORE        3 + 3 + 22,100 (cold, zero to 2)
//!   63 60015400 60 00 52      PUSH4 code, PUSH1 0, MSTORE     3 + 3 + 6 (3 + one word of memory)
//!   60 04 60 1c f3            PUSH1 4, PUSH1 28, RETURN       3 + 3 + 0
//! 22,124 to run, plus 200 a byte of code deposited: 22,924 over the intrinsic gas.
const Bytes kInitCode = *silkworm::from_hex("6002600155636001540060005260046" "01cf3");
const Bytes kRuntime = *silkworm::from_hex("60015400");
constexpr uint64_t kInitExecGas = 22'124 + 4 * 200;
//! A call to the runtime: PUSH1 (3), a cold SLOAD (2,100), STOP.
constexpr uint64_t kCallGas = 21'000 + 3 + 2'100;

uint64_t deploy_gas(const silkworm::Transaction& t) {
    return static_cast<uint64_t>(silkworm::protocol::intrinsic_gas(t, EVMC_CANCUN, zilkworm::count_nonzero_bytes(t.data))) +
           kInitExecGas;
}

const evmc::address kBeaconRoots = [] {
    const auto b = *silkworm::from_hex("000F3df6D732807Ef1319fB7B8bB8522d0Beac02");  // EIP-4788
    evmc::address a{};
    std::memcpy(a.bytes, b.data(), 20);
    return a;
}();

const bal::AccountChanges* find(const bal::BlockAccessList& l, const evmc::address& a) {
    for (const auto& x : l) {
        if (x.address == a) return &x;
    }
    return nullptr;
}

std::set<evmc::address> addresses(const bal::BlockAccessList& l) {
    std::set<evmc::address> s;
    for (const auto& x : l) s.insert(x.address);
    return s;
}

//! The list names exactly `want`, plus at most the beacon-roots address: the
//! Cancun block-start system call loads it to see whether it has code, which
//! records it as an access (nothing is at that address on this chain).
void check_addresses(const bal::BlockAccessList& l, const std::set<evmc::address>& want) {
    const auto got = addresses(l);
    for (const auto& a : want) {
        INFO("missing " << silkworm::to_hex(ByteView{a.bytes, 20}));
        CHECK(got.contains(a));
    }
    for (const auto& a : got) {
        INFO("unexpected " << silkworm::to_hex(ByteView{a.bytes, 20}));
        CHECK((want.contains(a) || a == kBeaconRoots));
    }
}

bool sorted_list(const bal::BlockAccessList& l) {
    for (size_t i = 1; i < l.size(); ++i) {
        if (!(l[i - 1].address < l[i].address)) return false;
    }
    for (const auto& a : l) {
        if (!std::is_sorted(a.storage_reads.begin(), a.storage_reads.end())) return false;
        for (size_t i = 1; i < a.storage_changes.size(); ++i) {
            if (!(a.storage_changes[i - 1].slot < a.storage_changes[i].slot)) return false;
        }
    }
    return true;
}

}  // namespace

// ---------------------------------------------------------------- hash_tree_root

TEST_CASE("bal: the empty list's hash_tree_root is its length mixed into the zero tree", "[node][bal]") {
    const Chunk want = mix_in_length(merkleize({}, bal::kMaxAccounts), 0);
    CHECK(bal::hash_tree_root({}) == as_hash(want));
    // The depth is 19: 2^18 < 300,000 <= 2^19. One level more or less is a different root.
    CHECK(bal::hash_tree_root({}) != as_hash(mix_in_length(merkleize({}, 1u << 18), 0)));
    CHECK(bal::hash_tree_root({}) != as_hash(mix_in_length(merkleize({}, 1u << 20), 0)));
}

TEST_CASE("bal: hash_tree_root of a small list, computed from the spec's primitives", "[node][bal]") {
    bal::AccountChanges a;
    a.address = fork_test::addr(5);
    a.storage_changes.push_back(bal::SlotChanges{fork_test::word(9), {bal::StorageChange{1, fork_test::word(7)},
                                                                      bal::StorageChange{3, fork_test::word(0)}}});
    a.storage_reads = {fork_test::word(2), fork_test::word(4)};
    a.balance_changes = {bal::BalanceChange{2, intx::uint128{1'000'000}}};
    a.nonce_changes = {bal::NonceChange{2, 11}, bal::NonceChange{3, 12}};
    Bytes code(40, 0xAB);
    code[39] = 0x01;
    a.code_changes = {bal::CodeChange{3, code}};
    bal::AccountChanges empty;
    empty.address = fork_test::addr(6);
    const bal::BlockAccessList list{a, empty};

    // AccountChanges = Container[address, List[SlotChanges, MAX_SLOTS], List[Bytes32, MAX_SLOTS],
    //   List[BalanceChange, MAX_TXS], List[NonceChange, MAX_TXS], List[CodeChange, MAX_CODE_CHANGES]]
    auto storage_change = [](const bal::StorageChange& c) { return merkleize({u16(c.block_access_index), b32(c.new_value)}, 2); };
    auto slot_changes = [&](const bal::SlotChanges& s) {
        std::vector<Chunk> items;
        for (const auto& c : s.changes) items.push_back(storage_change(c));
        const Chunk changes = mix_in_length(merkleize(items, bal::kMaxTxs), s.changes.size());
        return merkleize({b32(s.slot), changes}, 2);
    };
    auto account = [&](const bal::AccountChanges& x) {
        std::vector<Chunk> f;
        f.push_back(addr20(x.address));
        {
            std::vector<Chunk> items;
            for (const auto& s : x.storage_changes) items.push_back(slot_changes(s));
            f.push_back(mix_in_length(merkleize(items, bal::kMaxSlots), x.storage_changes.size()));
        }
        {
            std::vector<Chunk> items;
            for (const auto& r : x.storage_reads) items.push_back(b32(r));
            f.push_back(mix_in_length(merkleize(items, bal::kMaxSlots), x.storage_reads.size()));
        }
        {
            std::vector<Chunk> items;
            for (const auto& b : x.balance_changes) {
                items.push_back(merkleize({u16(b.block_access_index), u128(b.post_balance)}, 2));
            }
            f.push_back(mix_in_length(merkleize(items, bal::kMaxTxs), x.balance_changes.size()));
        }
        {
            std::vector<Chunk> items;
            for (const auto& n : x.nonce_changes) {
                items.push_back(merkleize({u16(n.block_access_index), u64(n.new_nonce)}, 2));
            }
            f.push_back(mix_in_length(merkleize(items, bal::kMaxTxs), x.nonce_changes.size()));
        }
        {
            std::vector<Chunk> items;
            for (const auto& c : x.code_changes) {
                items.push_back(merkleize({u16(c.block_access_index), bytelist(c.new_code)}, 2));
            }
            f.push_back(mix_in_length(merkleize(items, bal::kMaxCodeChanges), x.code_changes.size()));
        }
        return merkleize(f, 6);  // six fields: padded to eight
    };
    const Chunk want = mix_in_length(merkleize({account(a), account(empty)}, bal::kMaxAccounts), 2);
    CHECK(bal::hash_tree_root(list) == as_hash(want));

    // Every field reaches the root.
    auto differs = [&](auto mutate) {
        bal::BlockAccessList m = list;
        mutate(m[0]);
        return bal::hash_tree_root(m) != bal::hash_tree_root(list);
    };
    CHECK(differs([](bal::AccountChanges& x) { x.storage_changes[0].changes[1].block_access_index = 4; }));
    CHECK(differs([](bal::AccountChanges& x) { x.storage_reads.pop_back(); }));
    CHECK(differs([](bal::AccountChanges& x) { x.balance_changes[0].post_balance += 1; }));
    CHECK(differs([](bal::AccountChanges& x) { x.nonce_changes[1].new_nonce = 13; }));
    CHECK(differs([](bal::AccountChanges& x) { x.code_changes[0].new_code.push_back(0); }));
    CHECK(differs([](bal::AccountChanges& x) { x.code_changes[0].new_code[0] ^= 1; }));
    CHECK(differs([](bal::AccountChanges& x) { x.address.bytes[19] ^= 1; }));
}

// ---------------------------------------------------------------- the RLP form

TEST_CASE("bal: the RLP form hashes an empty list to the empty-list hash and lays a small one out as the EIP says",
          "[node][bal]") {
    CHECK(bal::rlp_hash({}) == silkworm::kEmptyListHash);
    CHECK(bal::encode_rlp({}) == Bytes{0xc0});

    bal::AccountChanges a;
    a.address = fork_test::addr(1);
    a.storage_changes = {bal::SlotChanges{fork_test::word(1), {bal::StorageChange{2, fork_test::word(5)}}}};
    a.balance_changes = {bal::BalanceChange{2, intx::uint128{7}}};
    a.nonce_changes = {bal::NonceChange{2, 1}};
    // [[addr, [[1, [[2, 5]]]], [], [[2, 7]], [[2, 1]], []]]
    Bytes want{0xe7, 0xe6, 0x94};
    want.append(a.address.bytes, 20);
    const Bytes rest = *silkworm::from_hex("c6c501c3c20205" "c0" "c3c20207" "c3c20201" "c0");
    want.append(rest);
    CHECK(bal::encode_rlp({a}) == want);
    CHECK(bal::rlp_hash({a}) == std::bit_cast<evmc::bytes32>(silkworm::keccak256(ByteView{want})));
}

TEST_CASE("bal: a stored row is the EIP's hash and the SSZ behind a version; a first-generation row still reads",
          "[node][bal]") {
    bal::AccountChanges a;
    a.address = fork_test::addr(1);
    a.storage_reads = {fork_test::word(3)};
    const bal::BlockAccessList list{a};
    const Bytes ssz = bal::encode_ssz(list);
    const Bytes row = bal::stored_row(list);
    REQUIRE(row.size() == 36 + ssz.size());
    CHECK(row.substr(0, 4) == Bytes{'B', 'A', 'L', bal::kStoredRowVersion});
    const auto r = bal::decode_stored_row(std::span<const uint8_t>{row.data(), row.size()});
    REQUIRE(r.has_value());
    CHECK(r->version == bal::kStoredRowVersion);
    CHECK(r->hash == bal::rlp_hash(list));
    CHECK(r->hash != bal::hash_tree_root(list));
    CHECK(Bytes(r->ssz.data(), r->ssz.size()) == ssz);
    CHECK_FALSE(bal::decode_stored_row(std::span<const uint8_t>{row.data(), 31}).has_value());

    // The rows written before the prefix: hash_tree_root(32) ‖ SSZ.
    Bytes legacy;
    legacy.append(bal::hash_tree_root(list).bytes, 32);
    legacy.append(ssz);
    const auto l = bal::decode_stored_row(std::span<const uint8_t>{legacy.data(), legacy.size()});
    REQUIRE(l.has_value());
    CHECK(l->version == 0);
    CHECK(l->hash == bal::hash_tree_root(list));
    CHECK(Bytes(l->ssz.data(), l->ssz.size()) == ssz);
}

// ---------------------------------------------------------------- recorded on the pipeline

TEST_CASE("bal: the pipeline records each block's list with reads, indices and post-values, and stores it",
          "[node][bal]") {
    const fork_test::Signer alice{1};
    const auto bob = fork_test::addr(2), carol = fork_test::addr(3), coinbase = fork_test::addr(7);
    const auto contract = silkworm::create_address(alice.address, 2);
    const auto slot1 = fork_test::word(1);

    const auto deploy = tx(alice, 2, std::nullopt, 0, 200'000, kInitCode);
    std::vector<Spec> specs;
    specs.push_back({{pay(1, alice.address, 10'000'000'000ull), pay(2, bob, 10)}, {}, {}});          // 2
    specs.push_back({{pay(3, bob, 20)},
                     {tx(alice, 0, bob, 1000, 21'000), tx(alice, 1, carol, 5, 21'000)},
                     {21'000, 21'000}});                                                            // 3
    specs.push_back({{}, {deploy, tx(alice, 3, contract, 0, 50'000)}, {deploy_gas(deploy), kCallGas}});  // 4
    specs.push_back({{}, {tx(alice, 4, contract, 0, 50'000)}, {kCallGas}});                        // 5
    const auto blocks = build({}, specs);
    REQUIRE(blocks.size() == 4);

    fork_test::Rig node{"bal_rec", 64};
    fork_test::feed(node, blocks);
    node.settle();
    REQUIRE(node.head().number == 5);

    auto rt = node.db->begin_read();
    REQUIRE(rt.has_value());
    auto stored = [&](uint64_t n) {
        bal::ListSource src{};
        auto l = bal::block_access_list(*node.db, *rt, n, &src);
        REQUIRE(l.has_value());
        CHECK(src == bal::ListSource::kStored);
        CHECK(sorted_list(*l));
        // The row round-trips: its SSZ decodes to the list, its hash is the list's.
        const auto ssz = bal::stored_bal_ssz(*node.db, *rt, n);
        REQUIRE(ssz.has_value());
        const auto again = bal::decode_ssz(std::span<const uint8_t>{ssz->data(), ssz->size()});
        REQUIRE(again.has_value());
        CHECK(bal::encode_ssz(*again) == *ssz);
        CHECK(bal::encode_ssz(*l) == *ssz);
        CHECK(bal::stored_bal_hash(*node.db, *rt, n) == bal::rlp_hash(*l));  // the header's hash, stored
        CHECK(bal::stored_bal_htr(*node.db, *rt, n) == bal::hash_tree_root(*l));  // the SSZ root, on demand
        return *l;
    };
    auto balance = [&](const evmc::address& a) {
        const auto row = node.db->get_account(*rt, a);
        REQUIRE(row.has_value());
        return static_cast<intx::uint128>(row->balance);
    };

    SECTION("block 2: withdrawals only, at index n + 1 = 1") {
        const auto l = stored(2);
        check_addresses(l, {alice.address, bob});
        const auto* a = find(l, alice.address);
        REQUIRE(a != nullptr);
        REQUIRE(a->balance_changes.size() == 1);
        CHECK(a->balance_changes[0].block_access_index == 1);
        CHECK(a->balance_changes[0].post_balance == intx::uint128{10'000'000'000ull} * silkworm::kGiga);
        CHECK(a->nonce_changes.empty());
        CHECK(a->code_changes.empty());
        const auto* b = find(l, bob);
        REQUIRE(b != nullptr);
        REQUIRE(b->balance_changes.size() == 1);
        CHECK(b->balance_changes[0].block_access_index == 1);
        CHECK(b->balance_changes[0].post_balance == intx::uint128{10} * silkworm::kGiga);
    }

    SECTION("block 3: two transfers at 1 and 2, the withdrawal at 3, every post-value the transaction's") {
        const auto l = stored(3);
        check_addresses(l, {alice.address, bob, carol, coinbase});
        const auto* a = find(l, alice.address);
        REQUIRE(a != nullptr);
        REQUIRE(a->nonce_changes.size() == 2);
        CHECK(a->nonce_changes[0].block_access_index == 1);
        CHECK(a->nonce_changes[0].new_nonce == 1);
        CHECK(a->nonce_changes[1].block_access_index == 2);
        CHECK(a->nonce_changes[1].new_nonce == 2);
        REQUIRE(a->balance_changes.size() == 2);
        CHECK(a->balance_changes[0].block_access_index == 1);
        CHECK(a->balance_changes[1].block_access_index == 2);
        CHECK(a->balance_changes[0].post_balance > a->balance_changes[1].post_balance);
        // Transaction 2 paid 5 wei and 21,000 gas at the block's price; the difference is that.
        const auto price = intx::uint128{*blocks[1].header.base_fee_per_gas} + intx::uint128{1'000'000'000ull};
        CHECK(a->balance_changes[0].post_balance - a->balance_changes[1].post_balance == 5 + 21'000 * price);
        const auto* b = find(l, bob);
        REQUIRE(b != nullptr);
        REQUIRE(b->balance_changes.size() == 2);
        CHECK(b->balance_changes[0].block_access_index == 1);
        CHECK(b->balance_changes[0].post_balance == intx::uint128{10} * silkworm::kGiga + 1000);
        CHECK(b->balance_changes[1].block_access_index == 3);
        CHECK(b->balance_changes[1].post_balance == intx::uint128{30} * silkworm::kGiga + 1000);
        CHECK(b->nonce_changes.empty());
        const auto* c = find(l, carol);
        REQUIRE(c != nullptr);
        REQUIRE(c->balance_changes.size() == 1);
        CHECK(c->balance_changes[0].block_access_index == 2);
        CHECK(c->balance_changes[0].post_balance == 5);
        const auto* cb = find(l, coinbase);
        REQUIRE(cb != nullptr);
        REQUIRE(cb->balance_changes.size() == 2);
        CHECK(cb->balance_changes[0].block_access_index == 1);
        CHECK(cb->balance_changes[0].post_balance == intx::uint128{21'000} * silkworm::kGiga);
        CHECK(cb->balance_changes[1].block_access_index == 2);
        CHECK(cb->balance_changes[1].post_balance == intx::uint128{42'000} * silkworm::kGiga);
        for (const auto& x : l) CHECK(x.storage_reads.empty());
    }

    SECTION("block 4: a contract deployed at 1 (nonce, code, a slot written) and read at 2") {
        const auto l = stored(4);
        check_addresses(l, {alice.address, contract, coinbase});
        const auto* c = find(l, contract);
        REQUIRE(c != nullptr);
        REQUIRE(c->nonce_changes.size() == 1);
        CHECK(c->nonce_changes[0].block_access_index == 1);
        CHECK(c->nonce_changes[0].new_nonce == 1);
        REQUIRE(c->code_changes.size() == 1);
        CHECK(c->code_changes[0].block_access_index == 1);
        CHECK(c->code_changes[0].new_code == kRuntime);
        CHECK(c->balance_changes.empty());  // deployed with no value
        REQUIRE(c->storage_changes.size() == 1);
        CHECK(c->storage_changes[0].slot == slot1);
        REQUIRE(c->storage_changes[0].changes.size() == 1);
        CHECK(c->storage_changes[0].changes[0].block_access_index == 1);
        CHECK(c->storage_changes[0].changes[0].new_value == fork_test::word(2));
        CHECK(c->storage_reads.empty());  // the slot the call read was written in this block: one list only
        const auto* a = find(l, alice.address);
        REQUIRE(a != nullptr);
        REQUIRE(a->nonce_changes.size() == 2);
        CHECK(a->nonce_changes[1].new_nonce == 4);
        REQUIRE(a->balance_changes.size() == 2);
        CHECK(a->balance_changes[0].post_balance > a->balance_changes[1].post_balance);
        CHECK(a->balance_changes[1].post_balance > balance(alice.address));  // block 5 moves it again
    }

    SECTION("block 5: the slot is read, the contract is listed without a change; the head's values") {
        const auto l = stored(5);
        check_addresses(l, {alice.address, contract, coinbase});
        const auto* c = find(l, contract);
        REQUIRE(c != nullptr);
        CHECK(c->storage_changes.empty());
        CHECK(c->balance_changes.empty());
        CHECK(c->nonce_changes.empty());
        CHECK(c->code_changes.empty());
        REQUIRE(c->storage_reads.size() == 1);
        CHECK(c->storage_reads[0] == slot1);
        const auto* a = find(l, alice.address);
        REQUIRE(a != nullptr);
        REQUIRE(a->balance_changes.size() == 1);
        CHECK(a->balance_changes[0].block_access_index == 1);
        CHECK(a->balance_changes[0].post_balance == balance(alice.address));
        REQUIRE(a->nonce_changes.size() == 1);
        CHECK(a->nonce_changes[0].new_nonce == 5);
        const auto* cb = find(l, coinbase);
        REQUIRE(cb != nullptr);
        REQUIRE(cb->balance_changes.size() == 1);
        CHECK(cb->balance_changes[0].post_balance == balance(coinbase));
    }

    SECTION("the journal-derived list stands in for a block without a row") {
        rt->abort();
        {
            auto w = node.db->begin_write();
            REQUIRE(w.has_value());
            node.db->del_bal(*w, 3);
            REQUIRE(w->commit().has_value());
        }
        auto rt2 = node.db->begin_read();
        REQUIRE(rt2.has_value());
        CHECK_FALSE(bal::stored_bal_hash(*node.db, *rt2, 3).has_value());
        CHECK(bal::stored_bal_hash(*node.db, *rt2, 4).has_value());
        bal::ListSource src{};
        const auto l = bal::block_access_list(*node.db, *rt2, 3, &src);
        REQUIRE(l.has_value());
        CHECK(src == bal::ListSource::kJournal);
        // Writes only, index 0, no reads: the movers of block 3 are there, nothing else is attributed.
        CHECK(addresses(*l) == std::set<evmc::address>{alice.address, bob, carol, coinbase});
        for (const auto& x : *l) {
            CHECK(x.storage_reads.empty());
            REQUIRE(x.balance_changes.size() == 1);
            CHECK(x.balance_changes[0].block_access_index == 0);
        }
        CHECK(find(*l, bob)->balance_changes[0].post_balance == intx::uint128{30} * silkworm::kGiga + 1000);
        CHECK(find(*l, alice.address)->nonce_changes.size() == 1);
        CHECK(find(*l, alice.address)->nonce_changes[0].new_nonce == 2);
        // A block above the head has no list of either kind.
        CHECK_FALSE(bal::block_access_list(*node.db, *rt2, 6).has_value());
    }
}

TEST_CASE("bal: an unwound block loses its row, and a reorg replaces it with the new branch's", "[node][bal]") {
    const auto bob = fork_test::addr(2), carol = fork_test::addr(3);
    const auto common = fork_test::build_branch({}, {fork_test::pay(1, 1, 10), fork_test::pay(2, 1, 20)});
    const auto a = fork_test::build_branch(common, {fork_test::pay(3, 2, 100)});  // block 4: pays bob
    const auto b = fork_test::build_branch(common, {fork_test::pay(4, 3, 200)});  // block 4: pays carol

    SECTION("unwind_to deletes the rows of the blocks it undoes") {
        fork_test::Rig node{"bal_unwind", 8};
        fork_test::feed(node, fork_test::cat(common, a));
        node.settle();
        {
            auto rt = node.db->begin_read();
            REQUIRE(rt.has_value());
            CHECK(bal::stored_bal_hash(*node.db, *rt, 2).has_value());
            CHECK(bal::stored_bal_hash(*node.db, *rt, 3).has_value());
            CHECK(bal::stored_bal_hash(*node.db, *rt, 4).has_value());
        }
        {
            auto w = node.db->begin_write();
            REQUIRE(w.has_value());
            REQUIRE(node.db->unwind_to(*w, 2).has_value());
            REQUIRE(w->commit().has_value());
        }
        node.pipe->refresh_head();  // as the engine does after its unwind
        auto rt = node.db->begin_read();
        REQUIRE(rt.has_value());
        CHECK(bal::stored_bal_hash(*node.db, *rt, 2).has_value());
        CHECK_FALSE(bal::stored_bal_hash(*node.db, *rt, 3).has_value());
        CHECK_FALSE(bal::stored_bal_hash(*node.db, *rt, 4).has_value());
        CHECK_FALSE(node.db->get_bal(*rt, 4).has_value());
        // Nothing stands in: the journal of an unwound block is gone with it, and 4 is above the head.
        const auto gone = bal::block_access_list(*node.db, *rt, 4);
        REQUIRE_FALSE(gone.has_value());
        CHECK(gone.error() == Error::kNotFound);
    }

    SECTION("the rows are pruned with the undo journal") {
        fork_test::Rig node{"bal_prune", /*retention=*/2};
        fork_test::feed(node, fork_test::cat(common, a));
        node.settle();
        auto rt = node.db->begin_read();
        REQUIRE(rt.has_value());
        // Block 4's commit dropped 4 - 2 = 2; block 3's dropped 1 (the base, which had none).
        CHECK_FALSE(node.db->get_bal(*rt, 2).has_value());
        CHECK(node.db->get_bal(*rt, 3).has_value());
        CHECK(node.db->get_bal(*rt, 4).has_value());
        CHECK_FALSE(node.db->get_undo(*rt, 2).has_value());
        CHECK(node.db->get_undo(*rt, 3).has_value());
    }

    SECTION("a forkchoice reorg leaves the new branch's row at the height") {
        fork_test::Rig node{"bal_reorg", 8};
        fork_test::feed(node, common);
        REQUIRE(node.np(a[0])["status"] == "VALID");
        REQUIRE(node.np(b[0])["status"] == "ACCEPTED");
        node.settle();
        {
            auto rt = node.db->begin_read();
            REQUIRE(rt.has_value());
            const auto l = bal::block_access_list(*node.db, *rt, 4);
            REQUIRE(l.has_value());
            CHECK(find(*l, bob) != nullptr);
            CHECK(find(*l, carol) == nullptr);
        }
        REQUIRE(node.fcu(b[0].header.hash())["status"] == "VALID");
        node.settle();
        REQUIRE(node.head().hash == b[0].header.hash());
        auto rt = node.db->begin_read();
        REQUIRE(rt.has_value());
        bal::ListSource src{};
        const auto l = bal::block_access_list(*node.db, *rt, 4, &src);
        REQUIRE(l.has_value());
        CHECK(src == bal::ListSource::kStored);
        CHECK(find(*l, carol) != nullptr);
        CHECK(find(*l, bob) == nullptr);
        CHECK(bal::stored_bal_hash(*node.db, *rt, 4) == bal::rlp_hash(*l));
    }

    SECTION("a row of any size round-trips through the chunked table, and a shorter one replaces a longer one") {
        fork_test::Rig node{"bal_chunks", 8};
        Bytes big(3 * 32 * 1024 + 17, 0);
        for (size_t i = 0; i < big.size(); ++i) big[i] = static_cast<uint8_t>(i * 7);
        {
            auto w = node.db->begin_write();
            REQUIRE(w.has_value());
            REQUIRE(node.db->put_bal(*w, 9, ByteView{big}).has_value());
            REQUIRE(w->commit().has_value());
        }
        {
            auto rt = node.db->begin_read();
            REQUIRE(rt.has_value());
            CHECK(node.db->get_bal(*rt, 9) == big);
            CHECK_FALSE(node.db->get_bal(*rt, 8).has_value());
        }
        const Bytes small(10, 1);
        {
            auto w = node.db->begin_write();
            REQUIRE(w.has_value());
            REQUIRE(node.db->put_bal(*w, 9, ByteView{small}).has_value());
            REQUIRE(w->commit().has_value());
        }
        {
            auto rt = node.db->begin_read();
            REQUIRE(rt.has_value());
            CHECK(node.db->get_bal(*rt, 9) == small);  // no tail chunk of the big row left behind
        }
        {
            auto w = node.db->begin_write();
            REQUIRE(w.has_value());
            node.db->del_bal(*w, 9);
            REQUIRE(w->commit().has_value());
        }
        auto rt = node.db->begin_read();
        REQUIRE(rt.has_value());
        CHECK_FALSE(node.db->get_bal(*rt, 9).has_value());
    }
}

TEST_CASE("bal: the fork gate -- kAuto records Amsterdam+ only, kOn forces, kOff kills", "[node][bal]") {
    BlockPipeline::Config gate;
    gate.record_bal = BlockPipeline::Config::Bal::kAuto;
    CHECK_FALSE(gate.bal_on(EVMC_CANCUN));
    CHECK(gate.bal_on(EVMC_AMSTERDAM));
    BlockPipeline::Config on;
    on.record_bal = BlockPipeline::Config::Bal::kOn;
    CHECK(on.bal_on(EVMC_CANCUN));
    BlockPipeline::Config off;
    off.record_bal = BlockPipeline::Config::Bal::kOff;
    CHECK_FALSE(off.bal_on(EVMC_AMSTERDAM));

    // kAuto on the test chain (Cancun from block 1): the serial pass attaches no recorder, no row.
    const fork_test::Signer alice{1};
    std::vector<Spec> specs;
    specs.push_back({{pay(1, alice.address, 10'000'000'000ull)}, {}, {}});  // 2
    fork_test::Rig node{"bal_gate", 64, false, 0, false, 1, 0, false, false, false, false, false,
                        BlockPipeline::Config::Bal::kAuto};
    fork_test::feed(node, build({}, specs));
    node.settle();
    auto rt = node.db->begin_read();
    REQUIRE(rt.has_value());
    CHECK_FALSE(node.db->get_bal(*rt, 2).has_value());
}

#endif  // HOST_EXEC
