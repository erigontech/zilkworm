# 06 — `WitnessRecorder`

`zilk_core/node/witness_recorder.{hpp,cpp}` · depends on 00, 03, 04 · consumed by 07, 08

Capture of the read set, on the execution hot path. The interface is §0.5; this is how it is
built and why.

## 6.1 Storage

```cpp
class WitnessRecorder {
    struct AccRec {
        Account pre;                                       // POD as loaded, acc_rlp stamped
        std::vector<std::pair<bytes32, bytes32>> slots;    // key -> PRE-block value
        bool present;                                      // false => omit from the bundle
    };
    FlatHashMap<address, AccRec> accounts_;
    FlatHashMap<bytes32, Bytes>  codes_;
    FlatHashMap<bytes32, Bytes>  nodes_;
    std::vector<BlockHeader>     ancestors_;
    size_t node_bytes_{0}, code_bytes_{0};                 // for the size guard, §6.5
};
```

Slots are a `vector` rather than a map because they are appended once each (unit 03's probe set
guarantees no duplicates), read once by unit 07, and typically number 0–20 per account. The
vector is sorted by unit 07, not here.

## 6.2 First-write-wins

Every `note_*` is `if (!container.contains(k)) container.emplace(k, v);`. This is §0.5's central
invariant and it is guaranteed structurally rather than by discipline: units 03 and 04 call the
recorder **only from inside the DB-miss path**, guarded by a probe set (`db_probed_`,
`db_probed_slots_`) or by the natural once-per-block property of a node unfold. A second
observation never reaches the recorder at all.

Belt and braces: the `emplace`-only form means that even if a caller were added that violates
this, the first value wins rather than the last. Assert-on-differing-value under `NDEBUG` off, so
a violation is caught in CI rather than becoming a silently wrong witness.

**I-11** For every address in `accounts_`, `pre` is the state at the *parent block's* state root.
Every downstream property — the bundle, the undo journal, the completeness argument — rests on
this one line.

## 6.3 What is and is not recorded

| Read | Recorded | Why |
|---|---|---|
| account hit in DB | yes, `present = true` | it is a trie leaf the guest must see |
| account miss in DB | yes, `present = false` | the *fact of the read* is needed for the undo journal; the bundle omits it (§6.4) |
| storage slot, any value incl. zero | yes | unit 05 §5.3(b) needs the initial, zero included |
| code by hash | yes | `sanitize()` in the guest requires the preimage |
| trie node from DB | yes | pre-block by construction, unit 04 §4.1 |
| trie node produced by a fold | **no** | it is in the write set, not the read set |
| ancestor header (BLOCKHASH) | depth only | `blockhash_floor`: the lowest number read in the window; the bundle ships the parent back to it (§6.3.1) |

### 6.3.1 BLOCKHASH depth

| Item | Behavior |
|---|---|
| What is tracked | the lowest block number `DirectState::get_block_hash` answered inside the 256-block window (`blockhash_floor`), not the headers |
| Out-of-window lookups | zero, no header, do not lower the floor |
| Speculative workers | each transaction's capture carries its floor (`TxCapture::blockhash_floor`); the serial pass folds it in when it applies the capture |
| Re-runs | a re-run executes the block again on a fresh state and recorder, so only its own reads count |
| Handoff | the pipeline copies the state's floor into the recorder after execution; the deferred assembly reads it there |
| Shipped headers | the parent back to the floor, contiguous; no read means the parent alone; the block-hash table holds the same entries |
| Unset floor | all ancestors given to the assembler are shipped |
| Header at the floor | shipped too; the guest walk needs only its hash, bundles with engine records need the header |
| Captures in a transaction run | the run exchanges the state's floor for `UINT64_MAX`, stores its own in the capture, then merges the old floor back with min |
| EIP-2935 | the block-start system call asks for the parent hash only (depth 0); BLOCKHASH itself is still served from the header table |

## 6.4 Absent accounts are recorded but not bundled

An account read that misses the DB is `present = false`. Unit 07 **omits** it from the
`direct_state` blob entirely. Including it as a zero-valued record would make `check_root` emit a
leaf for a non-existent account and produce a wrong root; omitting it makes the guest's
`materialize_absent_account_` produce the same `deleted = true` record the host produced.

This is the "pure omission" gap documented in `docs/flat_witness_bundle.md` §2.3.2 — a property
of the format, not something introduced here. It is recorded anyway because unit 08's undo
journal needs to know the key was touched.

## 6.5 Size guard

A pathological block (a contract that `SLOAD`s a million slots) could grow the recorder without
bound. Cap it:

```cpp
    static constexpr size_t kMaxWitnessBytes = 512u << 20;   // 512 MB, configurable
    bool over_budget() const noexcept { return node_bytes_ + code_bytes_ > kMaxWitnessBytes; }
```

Unit 08 checks `over_budget()` after execution. Over budget means: **still commit the block**
(execution and the root check are unaffected — this is a witness-emission limit, not a
consensus one), but store no witness for it and record the block number in a
`meta.witness_skipped` list so unit 12 can answer honestly rather than serve a truncated bundle.

## 6.6 Reuse across blocks

`reset()` clears every container while keeping capacity. The pipeline owns one recorder for the
process lifetime. Measure the steady-state high-water mark and `reserve()` to it at construction;
a mainnet block touches on the order of 1–3 k accounts, 5–20 k slots and 5–15 k nodes, so the
allocations amortise to nothing after the first few blocks.

## 6.7 Tests

- **unit** — first-write-wins under a scripted sequence of note calls with differing values;
  assert the first survives and the debug assert fires on the second.
- **unit** — `reset()` leaves every container empty and capacity non-zero.
- **unit** — `over_budget()` trips at the boundary and unit 08's response is exercised (block
  commits, witness absent, `witness_skipped` recorded).
- **integration** — execute a fixture block; assert `accounts_` is exactly the set of addresses
  the blob path's `DirectState` ends up with, minus in-block-created accounts. This is the
  read-set equivalence that unit 07's output depends on.
