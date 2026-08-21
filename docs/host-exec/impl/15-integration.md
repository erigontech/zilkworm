# 15 — How it comes together

The units in 01–14 are separable on purpose. This is the document that says how they compose:
the life of a block, the four seams where a mistake in one unit shows up as a symptom in
another, the order to build in, and the tests that only exist at the joins.

## 15.1 The life of a block

One `newPayload` from Lighthouse, end to end. Unit numbers in brackets.

```
[11] engine_newPayloadV4
      │  version gate, shape check, blockHash recompute, blob-hash check
      ▼
[08] BlockPipeline::execute
      │
      ├─ parent guard: block.parent_hash == head           ── else SYNCING ──►[11]
      ├─ [01] WriteTxn w = db.begin_write();  Reader r = w
      ├─ [03] state.reset_for_block(); state.attach_host(db, r, recorder)
      ├─ [06] recorder.reset();  [04] sink.reset()
      ├─ [01] load headers n-256..n-1 ──► [03] insert_header ──► [06] note_ancestor
      │
      ├─ EXECUTE ─────────────────────────────────────────────────────────────┐
      │    evmone ──► [03] DirectState                                        │
      │                 │  miss ──► [01] get_account / get_storage / get_code │
      │                 │             └──► [06] note_* (PRE-block value)      │
      │                 └─ writes ──► overlay + change journal                │
      │                                                                       │
      ├─ ROOT CHECK ──────────────────────────────────────────────────────────┤
      │    [05] RootChecker::check                                            │
      │      │  builds acc_updates from journal + db_resident_ + db_initial_  │
      │      ▼                                                                │
      │    [04] GridMPT<true>                                                 │
      │      │  unfold ──► [03] find_node_rlp ──► [01] get_node               │
      │      │                                    └──► [06] note_node         │
      │      └─ fold   ──► [04] NodeSink::put / unlink                        │
      │    ══► computed_root == header.state_root ?                           │
      └───────────────────────────────────────────────────────────────────────┘
      │
      ├─ [07] assemble_from_recorder ──► MFBD          (skipped if over budget)
      ├─ [08] collect_write_set  (journal + sink)
      ├─ [08] project_undo       (recorder)
      ├─ [01] commit_block(w, ws)   ──► [02] node_store_apply (refcount ±)
      └─ publish head atomically
      ▼
[11] {status: VALID, latestValidHash}
```

Read it as three sweeps over the same block: **execution** produces the read set and the change
journal, **the root check** turns the change journal into trie updates and the trie walk into the
node read set, and **commit** turns all of it into one atomic write. Nothing loops back.

## 15.2 The four seams

Almost every cross-unit bug will be one of these. Each has a named owner and a test that lives at
the join rather than inside either unit.

### Seam A — `to_pod` stamps the pre-block leaf RLP

`[01] AccountRow` → `[03] Account` → `[05] node.ext_initial`

Unit 03 §3.3 stamps `acc_rlp_buf` at load; unit 05 §5.3(a) reads it as the update's initial value
hundreds of lines later, after execution has mutated the record. The link is invisible at both
ends, and the failure is "GridMPT: Pre value mismatch in existing leaf" pointing at the trie —
the one place that is not at fault.

*Guard:* unit 03's test asserting `to_pod`'s buffer is byte-identical to `sanitize()`'s for the
same account, plus I-7 stated in the header next to the member.

### Seam B — the recorder holds pre-values, the write set holds post-values

`[06] WitnessRecorder` → `[07] bundle` and `[08] undo`

Both consumers want the *same* map read two different ways: the bundle wants pre-values because a
witness is a pre-state, and the undo journal wants pre-values because that is what unwind
restores. The write set, built from the same `DirectState`, wants post-values. Mixing them
produces a bundle that fails replay (loud) or an undo journal that silently restores the wrong
thing (quiet, and only observable after a reorg).

*Guard:* first-write-wins is structural (unit 06 §6.2), and unit 08 I-14 asserts every written key
was recorded. The reorg integration test in §15.5 is what catches the quiet direction.

### Seam C — the node sink's buffers are borrowed

`[04] encode_line` → `[04] CollectingNodeSink` → `[08] BlockWriteSet` → `[01] commit`

`encode_line` returns a reference to a static buffer the next fold overwrites
(`trie_zz/rlp_sw.hpp:166`). `get_node` returns a view into the mmap valid only for the
transaction. Both flow into containers that outlive them.

*Guard:* `NodeSink::put` and `WitnessRecorder::note_node` copy, unconditionally, and say why in a
comment. ASAN in the `host-debug` CI job is the backstop.

### Seam D — flat state and trie must agree about storage roots and empty accounts

`[05] check_root` → `[08] collect_write_set` → `[01] accounts table`

`check_root` computes each account's storage root and decides which accounts are in the trie
(EIP-158 empty-account clearing). `collect_write_set` must write *those* values, not the stale
`Account::storage_root` POD field, and must apply the same emptiness predicate. Disagreement
here corrupts the *next* block's trie walk — the symptom is one block late and looks like a
GridMPT bug.

*Guard:* unit 08 §8.3's two traps, and the per-block reference-state assertion in §15.5.

## 15.3 Build order

Each row is independently shippable behind the flag, with the flag off in the default build.

| Step | Units | Green when | Maps to design milestone |
|---|---|---|---|
| 1 | 14 (flag + CI skeleton), 01 | both builds compile; mdbx round-trips; guest ELF hash unchanged | — |
| 2 | 02 | refcount/sweeper unit tests; forced-collision suite under the 2-byte mask | — |
| 3 | 05 **extraction only** | full EEST corpus green, diff is a pure move | prerequisite for M2 |
| 4 | 03, 04 | fixture pre-state loaded into `HostDb` reaches the same root via the DB path | M2 |
| 5 | 05 **HOST_EXEC branch** | the differential suite over the whole corpus | M2 |
| 6 | 06, 07 | assembled MFBD replays through `StateTransition::run` to the right root | M3 |
| 7 | 08 | N blocks advance the DB; unwind and replay reproduce roots | M4 |
| 8 | 09 | `.z6s` round-trip; `rebuild_trie` hits a known state root | M1 (late, deliberately) |
| 9 | 10, 12 | the prover's fetcher points at `z6m_node` and proves identically | M5 |
| 10 | 11 | Lighthouse drives us on a devnet, then Hoodi | M6 |
| 11 | 13 | backfill 100 blocks from a local EL with matching roots | M7 |
| 12 | 09 at scale | mainnet import, tip-following | M8 |
| — | 13's HTTP half + 16 | **built out of order**: a continuous witness service over live mainnet | — |

Two deliberate departures from the design's milestone order:

- **Unit 05's extraction is split out and goes first** (step 3). It is a pure refactor validated
  by the existing corpus, and doing it in the same change as the `HOST_EXEC` branch makes any
  regression unattributable. Design §12 R2 is the reason this refactor exists at all.
- **Unit 09 lands at step 8, not step 1.** The design lists it as M1 because it is conceptually
  first, but every earlier step can be tested by loading a fixture pre-state directly into
  `HostDb` with a thirty-line test helper. Building the full `.z6s` pipeline before there is
  anything to snapshot delays the units that carry the actual risk.

## 15.4 What can be tested without a network

Steps 1–8 — everything load-bearing — need no CL, no EL and no mainnet. The whole of units 01–09
is exercised by:

```
EEST fixture pre-state ──► HostDb  ──┐
                                     ├──► execute ──► root ──► witness ──► replay
EEST fixture pre-state ──► blob    ──┘                            (same root, same nodes)
```

Two loaders, one execution path, and the assertion that the two agree. That single harness covers
seams A, B and C and every algorithm in units 03, 04, 05, 06 and 07.

The test helper to write first, before any of them:

```cpp
// test_util/host_db_fixture.hpp
HostDb make_host_db_from_prestate(std::span<const uint8_t> blob, const Path& tmp);
```

It walks an existing prestate blob's `addr_hashes` and inline slots and writes them into a temp
`HostDb`, plus the node store from the bundle's `node_store` section. Thirty lines, and it is what
makes steps 4–7 testable a month before unit 09 exists.

## 15.5 Integration tests that only exist at the joins

- **Dual-path equivalence** (seams A, D). For every EEST fixture: run the blob path and the DB
  path, assert identical post-state root, identical `changed_addresses_journal()`, and identical
  recorder-account set. Label `differential`, run on every PR touching units 03–05.
- **Node-set equality** (design §5.2, mechanised). For a fixture block, assert the set of node
  hashes the DB path read equals the set of node hashes present in the fixture's own witness
  bundle. This is the completeness argument as an assertion rather than a paragraph.
- **Witness replay** (seam B, forward direction). Assemble from the recorder, feed to
  `StateTransition::run()`, assert the post root. Every block, in `--verify-witness` mode.
- **Chain replay with a reference state** (seams B and D). Execute 100 fixture blocks against a
  real `HostDb` while maintaining an independent `std::map` reference of the flat state; after
  each block, assert the DB equals the reference. Catches stale storage roots and mis-applied
  empty-account clearing one block after they happen rather than a hundred.
- **Reorg round-trip** (seam B, reverse direction). Build 10 blocks, unwind 5, build a different
  5, then unwind back and re-apply the original 5. Assert both final roots. The re-apply is the
  half that catches an undo journal that restores plausible-but-wrong values.
- **Crash consistency** (unit 01 §1.7, unit 08 §8.7). `kill -9` at each of the four points in
  §15.1 after `begin_write`; reopen; assert head is a clean boundary and re-execution succeeds.
- **Garbage convergence** (unit 02 §2.5). 1 000 blocks of churn; assert `db_size` growth per block
  converges once the sweeper is caught up, and record the leaked-row count as a regression
  baseline rather than asserting it is zero.

## 15.6 Where the risk actually is

Ranked by "likely to be discovered late and expensive to fix then", which is not the same as the
design's risk list ordered by severity.

1. **Seam D** — flat/trie disagreement surfacing one block later. Mitigated only by the
   reference-state test in §15.5; without it this is a multi-day debugging session.
2. **Unit 05's slot union** (§5.3b). Five cases, and the two involving zero are the ones a
   hand-written test will skip. The differential corpus run is the real coverage.
3. **Unit 02's leak** — invisible until the disk fills weeks in. Needs the `estimated_live` metric
   emitted from day one, not added after the first incident.
4. **Unit 09's mainnet import** — 3–5 hours, and every failure mode is discovered at hour 3.
   Resumability per section is not a nicety.
5. **Unit 11's Engine API semantics** — cheap to get wrong, cheap to fix, but only Lighthouse
   tells the truth about it. Do not defer that integration test.

The things that look risky and are not: the DirectState read path (one function, §3.2), the node
sink hooks (one site each, §4.1–4.2), and the bundle assembler (already written, just moving).

## 15.7 A risk this list did not anticipate

**Anything observable only against an incomplete node store.** The absent-slot bug
(`impl/STATUS.md`) is invisible with full state: the spurious empty leaf is inserted, recognised
as empty, cascade-deleted, and the trie ends up correct. No unit test with a complete store can
fail on it, and two attempts to build one confirmed that the hard way.

The consequence for the plan: the witness-fed service (unit 16) is not a stepping stone to be
replaced by unit 09's full-state sync — it is the canary that keeps that class of bug observable.
After unit 09, run both.

The related lesson on ordering: unit 16 was built out of sequence because its dependencies
already existed, and it found a real bug within three live blocks that the single-block fixture
could not (§16.4). A continuously running check over real data finds a different class of defect
than any fixture, and it was cheap once unit 08 was done.
