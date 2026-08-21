# 05 — `RootChecker`: extraction and the initial-aware branch

`zilk_core/dev/root_checker.{hpp,cpp}` · depends on 03, 04 · consumed by 08, and by the existing
`StateTransition`

Two jobs, in this order. First move `check_root` out of `StateTransition` **with no behaviour
change at all**, prove that with the existing corpus, and land it. Only then add the
`HOST_EXEC` branch. Doing both in one change makes a regression impossible to attribute.

## 5.1 Why extraction is not optional

Design §5.2's completeness argument is: *the host runs the same function over the same updates
from the same root, so it unfolds the same nodes*. A second implementation for the node path
would leave every test passing while quietly producing witnesses that do not prove. This is
design §12 R2, and extraction is the mitigation.

## 5.2 The shape

```cpp
namespace silkworm::cmd::state_transition {

struct RootCheckResult {
    bool          ok;
    evmc::bytes32 computed_root;
    evmc::bytes32 prev_root;
    unsigned      missing_nodes;      // GridMPT::missing_count(), summed
};

class RootChecker {
  public:
    explicit RootChecker(DirectState& s) noexcept;
#ifdef HOST_EXEC
    void set_node_sink(NodeSink* s) noexcept;
#endif
    RootCheckResult check(BlockHeader& header, evmc_revision rev);            // full path
    RootCheckResult check_incremental(BlockHeader& header, evmc_revision rev); // ex-check_root_new_block
};

}
```

`StateTransition::check_root` becomes:

```cpp
bool StateTransition::check_root(DirectState& s, BlockHeader& h, evmc_revision rev) {
    RootChecker rc{s};
    auto r = rc.check(h, rev);
    if (!pre_root_set_) { pre_state_root_ = r.prev_root; pre_root_set_ = true; }
    return r.ok;
}
```

The `pre_root_set_` bookkeeping stays on `StateTransition` — it is envelope/public-values
concern, not root-check concern. `sys_println("New Root: ...")` moves into the checker behind a
verbosity flag so the node does not print a line per block to stdout (and so
`account_read_spoof_test.cpp`, which asserts on that exact string, keeps working — check its
expectations before moving the line).

Everything else moves verbatim: the merge walk, the `created_acc_hashes` insertion sort, the
clash check, the storage-trie loop, the end-of-block `rlp_into_cache` re-stamp.

**Acceptance for step one:** the full EEST corpus and `zilkworm.tests` pass unchanged, and
`git diff` on the moved body is pure relocation.

## 5.3 The `HOST_EXEC` branch

Three edits inside the merge walk. Under the flag the blob is empty, so `addr_hashes()` is empty
and every account arrives through `created_acc_hashes`.

### (a) Account initial

```cpp
        } else {                                   // created / DB-resident branch
            auto& node = acc_updates.emplace_back(
                std::bit_cast<bytes32>(it_created_hashes->addr_hash));
#ifdef HOST_EXEC
            if (direct_state.is_db_resident(addr)) {
                node.ext_initial = ByteView{pa->acc_rlp_buf, pa->acc_rlp_len};
                readonly = !pa->modified;
            }
#endif
            ++it_created_hashes;
        }
```

`pa->acc_rlp_buf` holds the pre-block encoding by unit 03 I-7. `readonly` then suppresses the
`current_off/current_len` write below exactly as it does for blob accounts, which turns an
untouched DB-resident account into a **read-only proof**: it forces GridMPT to unfold the path
to that leaf (producing the node reads the witness needs) without changing anything.

### (b) Slot initials

The per-account slot loop currently walks `existing_slots` (inline `Slot`s, which have
`initial`) and `created_slots` (overlay, current only). Under the flag, DB-resident slots live in
`overflow_slots_` with their initials mirrored in `db_initial_slots_`, so the created-slot loop
becomes a walk over the **union of key sets**:

```cpp
#ifdef HOST_EXEC
    const auto* db_init = direct_state.db_initial_slots_for(addr);
    if (db_init != nullptr) {
        for (const auto& [k, init] : *db_init) {
            auto& node = storage_updates.emplace_back(keccak_bytes32(k));
            if (!evmc::is_zero(init))
                node.self_initial_len = rlp::encode_into_small(
                    node.buf + 0, zeroless_view(ByteView{init.bytes, 32}));
            evmc::bytes32 cur{};
            if (created_slots) if (auto it = created_slots->find(k); it != created_slots->end())
                cur = it->second;
            if (cur != init) {                       // changed: emit current
                node.current_off = 40;
                node.current_len = evmc::is_zero(cur)
                    ? (node.buf[40] = 0x80, 1)       // delete marker
                    : rlp::encode_into_small(node.buf + 40,
                                             zeroless_view(ByteView{cur.bytes, 32}));
            }
        }
    }
    // slots written but never read (pure SSTORE to a fresh key) are in created_slots
    // but not db_init: emit them as pure insertions.
    if (created_slots) for (const auto& [k, v] : *created_slots) {
        if (db_init && db_init->contains(k)) continue;
        auto& node = storage_updates.emplace_back(keccak_bytes32(k));
        node.current_off = 40;
        node.current_len = rlp::encode_into_small(node.buf + 40,
                                                  zeroless_view(ByteView{v.bytes, 32}));
    }
#endif
```

Three cases the union has to get right, and each is a test:

| Slot | in `db_init` | in `created` | emit |
|---|---|---|---|
| read only | yes (value V) | yes (V) | initial V, no current — a read proof |
| read then changed | yes (V) | yes (W≠V) | initial V, current W |
| read then zeroed | yes (V≠0) | yes (0) — unit 03 §3.7 | initial V, current `0x80` (delete) |
| never read, written | no | yes (W) | no initial, current W — insertion |
| read, absent, written | yes (0) | yes (W) | no initial (zero ⇒ none), current W — insertion |
| read, absent, **not** written | yes (0) | yes (0) or absent | **nothing — skip the entry entirely** |

That last row is not an optimisation. An entry with neither an initial nor a current reaches
`calc_root_from_updates`, which only treats an empty `current` as a read-only check when all 64
nibbles match an existing leaf; an absent key diverges before that, falls through, and **inserts
a leaf holding the empty value**. The trie is reshaped, branches collapse that should not, and
the collapses demand sibling nodes no witness carries. Verified against a real mainnet block.

The last row is why `db_initial_slots_` records zeros: without the entry, the union would still
be right, but the *read* would be unproven, and a stateless verifier could not tell an absent
slot from an omitted one.

### (c) Deleted DB-resident accounts

The existing `rec->deleted` early-out has a `has_existing` branch that emits a `0x80` deletion
and a created branch that emits nothing (created-then-destructed has no pre-trie leaf). Under
the flag a `db_resident_` account that was destructed **does** have a pre-trie leaf:

```cpp
            if (rec->deleted) {
                bool has_pre_leaf = has_existing;
#ifdef HOST_EXEC
                has_pre_leaf = has_pre_leaf || direct_state.is_db_resident(addr);
#endif
                if (has_pre_leaf) { /* emit ext_initial + 0x80, as the blob path does */ }
                else              { ++it_created_hashes; }
                continue;
            }
```

The `ext_initial` for that leaf is still in `acc_rlp_buf` (unit 03 I-7), which is precisely why
`revive_if_deleted_slow` must not clobber it.

## 5.4 What deliberately does not change

- **The clash check.** Under the flag `addr_hashes()` is empty, so the merge never compares and
  never clashes. Leave the code: it costs nothing and it stays correct if a hybrid blob+DB mode
  ever appears.
- **`check_incremental`.** The node never calls it (one block per `DirectState`). It moves for
  completeness and stays dead on the host path.
- **The end-of-block `rlp_into_cache` re-stamp loop.** Harmless under the flag — the
  `DirectState` is destroyed after the block — but leaving it in keeps one code path.

## 5.5 Failure handling

`RootCheckResult` carries `missing_nodes` so unit 08 can distinguish:

| Result | Meaning | Unit 08 response |
|---|---|---|
| `ok == true` | root matches | commit |
| `ok == false`, `missing_nodes == 0` | the block is genuinely invalid | `INVALID` to the CL |
| `ok == false`, `missing_nodes > 0` | our node store is missing data | `kWitnessIncomplete`, abort txn, log loudly |

Today the release build swallows unfold failures and relies on the final root compare
(`grid_mpt.cpp` `#else` branch). That is right for the guest and wrong for the node: both
failures look identical, and one is "the CL sent a bad block" while the other is "our database is
broken". `missing_count()` is the discriminator. It already existed but did **not** cover
`init_from_root` — a previous root that cannot be unfolded is precisely the missing-data case,
and it returned `missing_nodes == 0` while printing `{"err":"no_rlp"}`. Now counted
(`grid_mpt.cpp`).

## 5.6 Tests

- **regression, step one** — full EEST corpus + `zilkworm.tests` green after extraction, with the
  moved body diff-verified as a pure move.
- **unit** — the five slot cases in §5.3(b) as a table-driven test against a hand-built
  `DirectState` with synthetic `db_initial_slots_`/`overflow_slots_`.
- **unit** — a DB-resident account read and not written produces exactly one `acc_updates` entry
  with `ext_initial` set and `current_len == 0`.
- **unit** — destructed DB-resident account emits the `0x80` deletion (§5.3c).
- **differential, the big one** — for every EEST fixture: load the fixture pre-state into a
  `HostDb`, run the block through the DB path, and assert the computed root equals the root the
  blob path computes. Run it over the corpus in CI. Anything that breaks the equivalence in
  §5.3 shows up here as a root mismatch on a specific named fixture.
