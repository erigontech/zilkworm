# 03 — `DirectState` under `HOST_EXEC`

`zilk_core/core/state_zz/direct_state.{hpp,cpp}` · depends on 00, 01 · consumed by 05, 06, 08

The core change. Every EVM-visible read becomes a DB lookup on a miss, and every DB lookup is
recorded. The design's claim that this is small rests on one existing property: all six read
entry points already bottom out in `lookup_account_` / `observe_account_`.

## 3.1 New members

```cpp
#ifdef HOST_EXEC
    host::HostDb*         db_{nullptr};
    host::HostDb::Reader* reader_{nullptr};        // the block's snapshot
    WitnessRecorder*      recorder_{nullptr};
    mutable FlatHashSet<evmc::address> db_resident_;
    mutable FlatHashMap<evmc::address,
                        FlatHashMap<evmc::bytes32, evmc::bytes32>> db_initial_slots_;
    mutable FlatHashSet<evmc::address> db_probed_;   // addresses already looked up (hit or miss)
#endif
```

All `mutable`, for the same reason `created_accounts_` already is: a read-only accessor
materialises an observation, and that observation is logically const.

`db_probed_` is not redundant with `db_resident_`. An address that misses in the DB must not be
looked up again on every subsequent access — `materialize_absent_account_` leaves a
`deleted = true` record so `lookup_account_` will find it, but `revive_if_deleted` can later
clear that, and without `db_probed_` the next read would hit mdbx again and, worse, re-record.

## 3.2 The account read path

Exactly one function changes. `direct_state.cpp:327`:

```cpp
Account* DirectState::materialize_absent_account_(const evmc::address& addr) const {
#ifdef HOST_EXEC
    if (db_ != nullptr && db_probed_.insert(addr).second) {
        if (auto row = db_->get_account(*reader_, addr)) {
            Account rec = row->to_pod(addr);                 // stamps acc_rlp_buf, §3.3
            recorder_->note_account(addr, rec);
            db_resident_.insert(addr);
            return &created_accounts_.emplace(addr, rec).first->second;
        }
        recorder_->note_absent_account(addr);
    }
#endif
    Account fresh{};
    std::memcpy(fresh.addr, addr.bytes, 20);
    copy32(fresh.code_hash, kEmptyHash);
    copy32(fresh.storage_root, kEmptyRoot);
    fresh.deleted = true;
    return &created_accounts_.emplace(addr, fresh).first->second;
}
```

Because `observe_account_` and `find_or_create_account` both route here, this edit gives DB
backing to `read_code`, `has_storage`, `read_storage` and every mutating accessor, with no call
site changes.

**It does NOT cover `get_balance`, `get_nonce`, `is_dead`, `is_empty_account` or `read_account`.**
An earlier draft of this section claimed it did. Those five resolve through the plain
`lookup_account_`, deliberately, so that they never insert — `check_root_new_block()` and
`state_root_hash()` call them *while iterating* `created_accounts_`, and a mid-iteration insert
invalidates the iterator (`docs/flat_witness_bundle.md` §2.3.2).

That is correct for the guest, where the blob already holds every account. On the host path it
means a transaction sender whose first access is `get_nonce` reads **nonce 0**, and the block
dies with `kWrongNonce` — which is exactly how it failed on the first real mainnet block. So
`lookup_account_` carries the DB fallback too, guarded by `host_no_load_` and its `NoLoadScope`
RAII guard so the two iterating callers stay safe:

```cpp
    if (db_ != nullptr && !host_no_load_ && !db_probed_.contains(addr)) {
        const Account* loaded = materialize_absent_account_(addr);
        return loaded->deleted ? nullptr : loaded;  // preserve "absent" semantics
    }
```

**I-6** The record placed in `created_accounts_` for a DB hit has `deleted = false` and
`modified = false`. `modified` is what unit 05 uses to decide read-only-proof versus update; a
DB load must not pre-set it.

## 3.3 `to_pod` stamps the pre-block leaf RLP

```cpp
Account AccountRow::to_pod(const evmc::address& a) const {
    Account p{};
    memcpy(p.addr, a.bytes, 20);
    p.nonce = nonce; store_be_u256(p.balance, balance);
    copy32(p.code_hash, code_hash); copy32(p.storage_root, storage_root);
    p.deleted = false; p.modified = false;
    p.code_store_len = 0;                       // resolved lazily by read_code, §3.5
    p.rlp_into_cache(storage_root);             // <-- the pre-block leaf RLP
    return p;
}
```

This mirrors what `sanitize()` does for blob accounts, and it is the whole reason unit 05's fix
is three lines rather than a rewrite. It survives execution because `set_account_from_diff`
(`direct_state.cpp:337`) only clears `acc_rlp_sroot_off` — it invalidates the *cache validity
flag*, never the buffer contents.

**I-7** `acc_rlp_buf` / `acc_rlp_len` on a `db_resident_` record hold the pre-block encoding from
load until unit 05 re-stamps them at the end of `check_root`. Nothing in between may overwrite
them. `revive_if_deleted_slow` is the one function that comes close — see §3.6.

## 3.4 The storage read path

`direct_state.cpp:299`, after the existing inline-slot lookup and overlay lookup both miss:

```cpp
#ifdef HOST_EXEC
    if (db_ != nullptr) {
        const auto* pa = observe_account_(addr);       // ensures the account is loaded first
        if (!pa->deleted) {
            auto& probed = db_probed_slots_[addr];
            if (probed.insert(key).second) {
                evmc::bytes32 v{};
                if (auto got = db_->get_storage(*reader_, addr, key)) v = *got;
                recorder_->note_storage(addr, key, v);
                db_initial_slots_[addr][key] = v;      // the pre-block value, for unit 05
                if (!evmc::is_zero(v)) overflow_slots_[addr][key] = v;
                return v;
            }
        }
    }
#endif
    return {};
```

Two subtleties:

- **A zero pre-value is still recorded.** `db_initial_slots_` gets the entry even when the slot
  is absent, because unit 05 needs to know the read happened (a read-only slot proof) and
  because §3.7's zero-write rule depends on distinguishing "absent" from "never read".
- **`overflow_slots_` only gets non-zero values**, preserving the existing invariant that
  iterating it never yields a stale zero.

`db_probed_slots_` is a `FlatHashMap<address, FlatHashSet<bytes32>>` alongside the members in
§3.1; it is what makes repeated `SLOAD` of the same slot one DB hit.

## 3.5 The code read path

`read_code` (inline in `direct_state.hpp`) currently returns `{}` when `code_store_len == 0`.
Under the flag, that is where the DB load goes:

```cpp
    if (pa->code_store_len == 0) {
#ifdef HOST_EXEC
        if (db_ != nullptr && !eq_hash32(pa->code_hash, kEmptyHash.bytes)) {
            const auto& ch = *reinterpret_cast<const evmc::bytes32*>(pa->code_hash);
            if (auto code = db_->get_code(*reader_, ch)) {
                recorder_->note_code(ch, *code);
                return host_code_cache_.intern(ch, *code);   // stable ByteView for the block
            }
            return {};                                        // §3.8
        }
#endif
        return {};
    }
```

`host_code_cache_` is a `FlatHashMap<bytes32, Bytes>` owned by `DirectState`; `intern` returns a
view valid for the block. It cannot return the mdbx view directly, because unit 08 may commit
and drop the reader while an `evmone` `bytes` copy is still expected to be valid.

The commented-out abort in the existing `read_code` (witness dropped this account's bytecode)
becomes live under the flag as `kWitnessIncomplete` — see §3.8.

## 3.6 `revive_if_deleted_slow` and the selfdestruct hazard

`direct_state.cpp:355` resets a record and calls `overflow_slots_.erase(addr)`. For a
`db_resident_` account with real storage that erases the *current* values but must not erase the
*initials*, or unit 05 will not emit the leaf deletions and the root will be wrong.

```cpp
bool DirectState::revive_if_deleted_slow(const evmc::address& addr, Account& pa) {
    ...
    overflow_slots_.erase(addr);
#ifdef HOST_EXEC
    // db_initial_slots_[addr] is deliberately NOT erased: those slots exist in the
    // pre-block trie and their deletion must still reach check_root.
#endif
    ...
}
```

Post-EIP-6780 this only fires for accounts created in the same transaction, which by
construction are not `db_resident_` — so on mainnet at tip the branch is unreachable. It matters
for pre-Cancun replay and it is cheap to get right, so get it right and test it (§3.10).

**I-8** `db_initial_slots_` is append-only for the lifetime of a block. Nothing clears it except
`reset_for_block()`.

## 3.7 The zero-write rule

`set_storage_slot` (`direct_state.cpp:391`) erases from `overflow_slots_` on a zero write. Under
the flag that is wrong for a slot whose pre-block value was non-zero:

```cpp
    if (evmc::is_zero(value)) {
#ifdef HOST_EXEC
        if (db_ != nullptr) {
            auto it = db_initial_slots_.find(addr);
            if (it != db_initial_slots_.end()) {
                auto kt = it->second.find(key);
                if (kt != it->second.end() && !evmc::is_zero(kt->second)) {
                    overflow_slots_[addr][key] = evmc::bytes32{};   // keep, current == 0
                    pa.modified = true;
                    return;
                }
            }
        }
#endif
        ... existing erase path ...
    }
```

This makes `overflow_slots_` able to hold a zero under the flag, which the existing comment says
it must not. Unit 05 is the only consumer and it handles zero as "deleted leaf"; every other
reader (`read_storage`) returns zero for a missing entry anyway, so the semantics are unchanged.
Note it in the member's comment — it is exactly the kind of relaxed invariant that bites later.

## 3.8 Missing data is a bug, not a state

Under the flag, three conditions mean the DB is inconsistent with itself and must not be papered
over:

| Condition | Meaning |
|---|---|
| account has non-empty `code_hash`, `code` table has no row | import or commit lost bytecode |
| `get_node` misses a hash reachable from the head root | node store lost a node |
| `storage_root != kEmptyRoot` but the account has no storage rows | flat/trie disagreement |

Each returns `kWitnessIncomplete` up through unit 08, which aborts the transaction and logs
loudly. The guest's `std::abort()` is wrong here (§00 conventions): losing the process on a
recoverable DB fault turns a bug into an outage.

## 3.9 Lifecycle

```cpp
void DirectState::attach_host(host::HostDb& db, host::HostDb::Reader& r, WitnessRecorder& rec);
void DirectState::reset_for_block();     // clears created_/overflow_/db_*/code cache/journals
```

Unit 08 constructs one `DirectState` per block over an empty prestate span and calls
`attach_host`. `reset_for_block` exists so the pipeline can reuse the allocation across blocks;
it must clear every container in §3.1 plus the existing overlays, and unit 14's ASAN build is
what catches a forgotten one.

The journal (`set_multi_block`) is forced on: unit 08 needs `changed_addresses_journal()` and
`changed_storage_journal()` as the write set.

## 3.10 Tests

- **unit** — `to_pod` stamps an `acc_rlp_buf` byte-identical to what `sanitize()` produces for
  the same account in a blob (I-7). This is the single most load-bearing equivalence in the unit.
- **unit** — repeated `SLOAD`/`BALANCE` of one key issues exactly one DB read (probe sets work).
- **unit** — a slot read then written to zero leaves an `overflow_slots_` entry with value zero
  and `db_initial_slots_` intact (§3.7).
- **unit** — selfdestruct-then-revive of a `db_resident_` account preserves `db_initial_slots_`
  (§3.6).
- **differential** — load an existing EEST fixture's pre-state into a temp `HostDb`, execute the
  same block through the blob path and the DB path, and assert: identical post-state root,
  identical `changed_addresses_journal()`, identical recorder account set. This is the test that
  proves the unit, and it should run over the whole fixture corpus in CI.
