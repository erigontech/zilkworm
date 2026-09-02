# Implementation status

Against the 12-step build order in [`15-integration.md`](15-integration.md) §15.3.
Branch: `host-exec`.

| Step | Units | State | Evidence |
|---|---|---|---|
| 1 | 14 flag + CI | **done** | dual-build; ABI guard negative-tested and since fired for real |
| 1 | 01 HostDb | **done** | libmdbx pinned to Silkworm's revision |
| 2 | 02 node store + GC | **done** | truncated keys, refcount, deferred sweeper |
| 3 | 05 extraction | **done** | move diff-verified |
| 4 | 03 DirectState, 04 NodeSink | **done** | |
| 5 | 05 HOST_EXEC branch | **done** | differential tests + real mainnet block |
| 6 | 06 recorder, 07 assembler | **done** | witness round-trip |
| 7 | 08 pipeline | **done** | drives real mainnet blocks end to end |
| 8 | 13 EL fetch (HTTP half) | **done** | minimal HTTP/1.1 client, chunked + content-length |
| 9 | 09 snapshot / full state | **done** | mainnet and hoodi imported root-verified; exporter round-trips |
| 10 | 10–12 transport, Engine API, eth/debug | **done** | hoodi node runs as Lighthouse's execution client |
| — | 17 path-keyed trie | **done** | §17.9 resolved; running with the hash-keyed write off |
| — | 18 state diffs + serve | **done** | export/apply verified against a full rebuild; paged over JSON-RPC |
| — | **16 continuous witness service** | **down** | not restarted since the mainnet stack was retired |

Test totals: HOST_EXEC **115,022 assertions / 95 cases**.

## Where the node actually is

Hoodi, 2026-09-02: z6m is the execution client under lighthouse-hoodi, at the tip and
non-optimistic — the consensus client accepts its head as verified. Erigon-hoodi runs alongside
under its own Caplin, not as a second opinion but because a z6m that falls behind cannot recover
from a CL that reconstructs payloads by asking it (impl [11](11-engine-api.md) §11.8).

Mainnet is retired: the stack was stopped and its 533 GB deleted, so everything below that refers
to mainnet is history rather than a running system.

## Continuous service

`z6m_witness_service` follows the local Erigon and generates a witness for every block, requiring
the header's state root each time. Started via `../ethnode/run-witness-service.sh`; witnesses and
any failures land under `/mnt/Nodes_Nuc/z6m-service/`.

**Currently down.** It followed mainnet Erigon, which no longer exists. Pointing it at
erigon-hoodi would restart it; nobody has. See [16-witness-service.md](16-witness-service.md).

It found a real bug within three blocks: `assemble_mfbd` demanded bytecode for every account with
a non-empty `code_hash`, but the recorder only holds code that was actually **read** — a contract
that merely receives value is in the read set with its code untouched. That is the argument for
the service in one sentence: the single-block fixture never hit it because it happened to carry
code for everything.

## The result that matters

`zilk_core/node/host_differential_test.cpp` runs the identical mutation twice — once against a
witness blob, once against a `HostDb` with an empty blob — and requires the roots to agree.
Design §5.2 as an assertion rather than a paragraph.

```
accounts only:  blob_root == db_root == 5a739c6f...
with storage:   blob_root == db_root == 77673591...   (slot changed AND slot deleted)
```

The storage case is the one the initial-aware branch exists for: on the DB path every account
arrives through the created set, so without `ext_initial` GridMPT rejects the update with
*"Pre value mismatch in existing leaf"*, and a deleted slot needs a non-zero `initial` to emit
its `0x80` marker at all.

## What landed

**Unit 14 — the flag and its guard.**

- `ZILK_HOST_EXEC` / `ZILK_NODE` options in the top-level `CMakeLists.txt`, with `ZILK_NODE`
  refusing to configure without `ZILK_HOST_EXEC`.
- `HOST_EXEC` attached **PUBLIC** to `silkworm_core` and `silkworm_dev`, so it propagates to
  every consumer and the two configurations cannot be mixed by accident.
- `zilk_core/core/common/host_exec.{hpp,cpp}` — `kHostExecBuild` plus the
  `abi::BuildConfig<bool>::tag` link-time guard. Verified in both directions: the matched
  combination links, the mismatched one fails with
  `undefined reference to zilkworm::abi::BuildConfig<true>::tag`.
- `tools/lint/check_layering.sh` — rejects `node/` includes, mdbx references and networking
  headers under `zilk_core/core` and `zilk_core/dev`. Negative-tested.
- `make guest-tests`, `host-tests`, `layering`, `dual-build`.

**Unit 05 step one — `RootChecker` extraction.**

- `zilk_core/dev/root_checker.{hpp,cpp}`. `check_root` → `RootChecker::check`,
  `check_root_new_block` → `RootChecker::check_incremental`, both returning `RootCheckResult`
  (`ok`, `computed_root`, `prev_root`, `prev_root_valid`, `missing_nodes`).
- `StateTransition::check_root` / `::check_root_new_block` are now four-line delegates. The
  `pre_root_set_` / `pre_state_root_` anchoring stays on `StateTransition`, where it belongs —
  it is a public-values concern, not a root-check concern.
- `missing_nodes` accumulates `GridMPT::missing_count()` across the storage and account tries.
  Additive and unread on the guest path; it is what will let the node distinguish "this block is
  invalid" from "our database is missing a node" (§05 §5.5).
- **Verified as a pure move**: normalising away the signature, the `RootCheckResult` plumbing and
  the anchoring block, 222 original body lines reduce to 219 identical lines plus three diffs
  that are all artifacts of the filter (a brace from the deleted `if (!pre_root_set_)` block, a
  signature continuation line, the namespace close). The trie logic is untouched.
- The `sys_println("New Root: ...")` and `"Created and existing hashes clash"` lines are
  preserved verbatim — `account_read_spoof_test.cpp:403,427` and
  `account_read_honest_test.cpp:131` assert on those exact strings.

## Environment findings

- **Submodules were not checked out.** `third_party/evmone` and `third_party/intx` were empty;
  `git submodule update --init --recursive` fixed it. The tree could not build before that.
- **A pre-existing build break, unrelated to this work.** `zilk_core/dev/cli/witness_hide_node_test.cpp`
  includes `<print>`, which needs GCC 14; this box has GCC 13.3, so the default `all` target
  fails there. Every other target builds. Worth either guarding the include or raising the
  documented minimum compiler.
- `temp/` is gitignored, so these plans are scratch space and will not be committed. Intentional
  per the original instruction, but worth knowing if they should outlive the branch.

## Settled: libmdbx

Added as a submodule at `third_party/mdbx-go`, pinned to
`aab789d15716460c36950ddb3b9f3b7a7c4c8089` — **the same revision Silkworm uses**
(`third_party/erigon-mdbx-go/mdbx-go`), libmdbx 0.12.9.16 from `mdbxdist/`.

Why that source rather than upstream: the canonical libmdbx repo moved off GitHub, and the
remaining `erthink/libmdbx` GitHub URL now redirects to a third-party fork — not somewhere to
take a storage engine from. `erigontech/mdbx-go` is maintained inside the same ecosystem, is
current (pushed 2026-08-17), and ships the amalgamated distribution that Erigon and Silkworm
both run in production. `erigontech/libmdbx` exists but is stale (2023).

Built from `third_party/CMakeLists.txt`, gated on `ZILK_HOST_EXEC`, and linked only into
`zilk_node`. Two build details worth keeping:

- It lives in `third_party/` because that directory is added **before**
  `compiler_warnings.cmake`, so mdbx's C sources escape the project's `-Werror` set.
- `zilk_node` includes `mdbxdist` as a **SYSTEM** include, because `mdbx.h` itself trips
  `-Werror=sign-conversion` and `zilk_core/` does inherit the strict set.

Verified end to end with a standalone C smoke test: create → put → commit → MVCC read-back on
libmdbx 0.12.9.

## Next step

Units 03 + 04 (step 4) — the `DirectState` DB-backed read path and the GridMPT node
source/sink. These carry the real design risk (seams A and C).

## Bugs the tests caught, worth keeping in mind

- **`kAccountRowMaxEncoded` was 105, should be 107.** The nonce and balance are each written
  as `[len][bytes]`, and I had omitted the two length prefixes. Every caller sizes a stack
  buffer from that constant, so `encode()` could overflow it by two bytes. Now `static_assert`ed.
- **mdbx binds a transaction to its thread.** `begin_write()` fails on a thread already holding
  a reader. That is fine — it matches the intended shape (pipeline owns the sole writer, RPC
  handlers take readers) — so the constraint is documented in `host_db.hpp` rather than worked
  around with `MDBX_NOSTICKYTHREADS`. The MVCC test now uses a real second thread.
- **Never dereference an unchecked `std::expected`.** The first draft of the tests did
  `*db->begin_write()` without checking, which turned the above into a segfault rather than a
  clean failure.

---

## Session 2 additions (2026-08-20)

### Toolchain: GCC 15.2.0 (xPack)

Installed at `~/.local/xPacks/xpack-gcc-15.2.0-1`, SHA256-verified against the published
`.sha`. This **fixes the pre-existing build break**: `witness_hide_node_test.cpp` includes
`<print>`, which needs GCC 14+, and the box had 13.3. The full `all` target now builds clean
under `-Werror -Wall -Wextra -pedantic` with a two-major-version-newer compiler, which is a
better signal than the old partial build.

```bash
XP=~/.local/xPacks/xpack-gcc-15.2.0-1
cmake -S . -B build-gcc15 -DCMAKE_C_COMPILER=$XP/bin/gcc -DCMAKE_CXX_COMPILER=$XP/bin/g++
```

Not made the default: switching the project compiler is the user's call. `make dual-build`
still uses the system compiler and stays green on both.

### The ODR bug, and why it is the most useful thing found so far

Adding `HOST_EXEC` per-target (`silkworm_core`, `silkworm_dev`) missed **`silkworm_types_zz`**,
which is a separate library and holds a `DirectState` **by value** inside `FlatBundle`. The two
libraries disagreed about the size of `DirectState` by six containers. The symptom was a
SIGSEGV inside `~DirectState` destroying `overflow_slots_` with a garbage hashtable pointer —
about as far from the cause as a bug gets.

Two fixes, both now in:

1. `add_compile_definitions(HOST_EXEC)` at **directory scope**, so the guarantee is structural
   rather than an enumeration someone has to remember to extend.
2. The ABI guard now actually fires. It never had, because nothing ODR-used it —
   `flat_bundle.cpp` and `state_transition.cpp` each carry
   `namespace { const char* const kAbiGuard = ::zilkworm::abi::build_tag(); }`. Reproducing the
   original mismatch against the fixed tree gives
   `undefined reference to 'zilkworm::abi::BuildConfig<false>::tag'` at link time.

This is design §12 R1 landing in practice on day one, which is roughly what R1 predicted.

### Node infrastructure

`../ethnode/` — Erigon v3.5.5 (`--prune.mode=minimal --externalcl`) + Lighthouse v8.2.2
(checkpoint sync), both under `setsid nohup`, with `run-*.sh` / `status.sh` / `stop.sh` and a
README recording every decision. See that README; the two non-obvious ones were Erigon's default
private-API port 9090 being occupied on this host, and the guide's `beaconstate.info` checkpoint
endpoint being down.

Erigon downloads ~369 GB of snapshots before it serves the Engine API, so Lighthouse reports
`el_offline: true` and logs forkchoice timeouts until that finishes. Expected, not a fault.

### Other bugs the tests caught

- **`kAccountRowMaxEncoded` was 105, should be 107** — the nonce and balance each carry a length
  prefix I had not counted. Every caller sizes a stack buffer from it, so `encode()` could
  overflow by two bytes. Now `static_assert`ed.
- **mdbx binds a transaction to its thread.** `begin_write()` fails on a thread already holding
  a reader. Kept rather than worked around: it matches the intended shape exactly (pipeline owns
  the sole writer, RPC handlers take readers). Documented in `host_db.hpp`; the MVCC test uses a
  real second thread.
- **`MDBX_CREATE` on the unnamed main DBI segfaults.** Named sub-DBs also need
  `mdbx_env_set_option(MDBX_opt_max_db, N)` *before* `mdbx_env_open`.
- **A `#` comment inside a `\`-continued shell command swallows every remaining argument.** That
  is how Lighthouse first started without its `--checkpoint-sync-url`.

### A fixture gotcha worth knowing

`build_blob_from_accounts` sets `slot.initial == slot.current`, which `check_root` reads as a
**read-only proof**. So a test fixture that pre-loads storage into the blob never builds a
storage trie and leaves `storage_root` empty. Genesis fixtures have to *write* their slots.
This cost an hour of chasing a `{"err":"no_rlp"}` that was really "the trie you are asking me to
unfold was never built".

### Next

Unit 07 (bundle assembler) then unit 08 (block pipeline). The assembler is mostly extraction
from `json_witness_to_flat_bundle.cpp:250-412`, and once it exists the round-trip test —
assemble from the recorder, replay through `StateTransition::run`, assert the post root — closes
the loop end to end.

---

## Session 2, later: units 06/07 and the write set

Added: `witness_recorder.hpp`, `bundle_assembler.{hpp,cpp}`, `collecting_node_sink.hpp`,
`host_backend_db.hpp`, `write_set.{hpp,cpp}`, plus `host_differential_test.cpp` and
`chain_replay_test.cpp`.

**The witness round-trip closes.** `[witness]` assembles an MFBD from the recorder, loads it with
`load_flat_bundle`, passes `sanitize()`, and re-checks to the *same root* the DB path computed
(`22aeb05e…`). That is the read set proving itself through the real format — MPHF address map,
addr_hashes, node store, identity↔hash binding — one step short of a full guest replay.

**The chain replay closes seam D.** `[chain]` runs five blocks in sequence, each reading what its
predecessor committed, comparing the entire flat state against an independently maintained
reference after every block, then unwinding.

### Three real bugs, all found by tests rather than review

1. **`account_storage_root()` is unusable on the host path.** It rebuilds the trie
   (`direct_state.cpp:658`) from the account's inline blob slots plus `overflow_slots_` — and on
   the host path there are no inline slots and `overflow_slots_` holds only the slots *this
   block touched*. It therefore returns the root of a trie containing a fraction of the
   account's storage. It also assumes `overflow_slots_` never holds a zero, which §3.7's change
   made false. **Impl §8.3 told me to use exactly this function.** Fixed by having `RootChecker`
   publish `computed_storage_roots()` — the root it actually put in each leaf — and correcting
   the doc.

2. **`check_root` clears the change journal, and the plan collects the write set afterwards.**
   §8.2 orders the root check before the write-set collection (correct: the storage roots do not
   exist until the check runs), but the journal *is* the write set's input. The block committed
   nothing and failed one block later. Fixed with `RootChecker::retain_journal(true)`.

3. **`init_from_root` did not count its miss.** A previous root that cannot be unfolded is
   exactly the "our database lost a node" case that `missing_nodes` exists to distinguish from
   "this block is invalid" — and it reported `missing_nodes == 0` while printing
   `{"err":"no_rlp"}`. Now counted.

### And one bug the tests initially hid

`Account::balance` is **native-endian** — `store_be_u256`/`load_be_u256` (`direct_state.cpp:204`)
are a plain `memcpy` of intx's in-memory form despite their names, matching the `// native-endian`
comment on the field. `AccountRow::to_pod`/`from_pod` used `intx::be::store`, byte-swapping every
balance.

The seam-A test did not catch it, because it compared `to_pod`'s output against a fixture *I*
built the same wrong way — self-consistent and wrong. Worth remembering as a test-design lesson:
a round-trip against your own construction proves round-tripping, not correctness. The chain
test caught it only because it compares against an independent reference.

### Deferred, with reasons

- **`bundle_assembler` lives in `node/`, not `core/types_zz/`.** §7.5 wants it in core so the CLI
  converter shares it, but adding a TU to `silkworm_types_zz` or `silkworm_dev` adds object code
  to the *guest* link, and the guest-ELF invariance check cannot run here — there is no
  RISC-V/SP1 toolchain on this machine. Move it and rewire the CLI where `make z6m_guest` runs.
- **Unit 08's pipeline** (driving `Blockchain::insert_block`) is not written. The collection and
  undo halves are, and are tested; what remains needs real blocks, which is what the Erigon node
  will supply.

---

## Session 2, final: reorg and GC coverage

Two more tests, both from §15.5's list:

- **`[reorg]`** — seam B's *reverse* direction. Build 2..5, unwind to 3, build a **different**
  4'..5', unwind to 3 again, and require the flat state to be byte-identical both times; then
  replay the original block 4 and require the original root back. A journal that restored
  plausible-but-wrong values passes a single unwind and fails this.
- **`[gc]` chain** — twelve blocks of churn, then a sweep. Asserts the store shrinks, the head
  root survives, and — the check that actually matters — **the chain still advances afterwards**,
  which requires every node the next block unfolds. The leaked-row count is characterised rather
  than asserted to zero, since structural rewrites leak by design (§2.4).

`HostDb::node_row_count()` / `gc_candidate_count()` added, which is also the store-growth metric
§2.6 asks for from day one.

Test totals now: guest **1500 / 23**, HOST_EXEC **2285 / 45**.

## Where this leaves the plan

Units 01–07 are implemented and tested; unit 08 is half done (collection and undo, tested;
the `Blockchain::insert_block` driver is not written). The three seams that §15.6 ranked as the
expensive ones now have tests that would have caught each bug I actually hit:

| Seam | Test | Bug it caught |
|---|---|---|
| A — pre-block leaf RLP | `[differential]` | (held) |
| B — pre vs post values | `[reorg]`, `[chain]` | native-endian balance |
| C — borrowed buffers | (copies enforced at the sink) | — |
| D — flat/trie agreement | `[chain]` | `account_storage_root`, cleared journal |

The one seam without a dedicated test is C, which is enforced structurally (both sinks copy) and
would be caught by ASAN in the `host-debug` CI job — that job is defined in the plan but not yet
wired up.

---

## Session 2, end: node up, pipeline written

### The Erigon/Lighthouse pair is live

```
erigon      SYNCED, head 25772999
lighthouse  distance 0, el_offline false
```

`debug_getRawBlock` and `eth_getBlockByNumber` both serve, which is what units 08 and 13 need.

**`debug_executionWitness` needed a flag and a chaindata rebuild.** `--prune.mode=minimal` does
not keep commitment history, and Erigon records the setting in `chaindata` and refuses to change
it on restart. Deleting chaindata sounds worse than it is: it was 1.4 GB against 369 GB of
snapshots, so the expensive download survived and the rebuild took about a minute. Done now
rather than later. Verified on block 25772999:

```
state    16702 nodes   6.3 MB
codes      237         2.0 MB
keys      3194        90.5 KB   <- Erigon supplies preimages; geth does not
headers      4         2.6 KB
```

That is ~8.4 MB of witness for one real mainnet block — useful empirical input for the design's
sizing, and the reference the unit 12 parity check will compare against.

### `BlockPipeline` written, not yet driven

`block_pipeline.{hpp,cpp}` composes the whole path: parent guard → write txn → attach host →
preload ancestors → `Blockchain::insert_block(check_state_root=false)` → `RootChecker` with sink
and `retain_journal` → witness → write set → undo → commit. It compiles and encodes the
decisions §8.2 argues for, in particular that an internal fault (missing node, failed witness
assembly) becomes `kInternalError` and never `INVALID` — answering INVALID would tell the
consensus layer a good block is bad.

It is **not yet exercised against a real block**. That needs either a fixture chain whose empty
blocks pass full header validation, or real blocks pulled from the Erigon node now running. The
latter is the better test and is the obvious next step.

### Two small API frictions worth knowing

- `ValidationResult` is in namespace `silkworm`, not `silkworm::protocol`, despite
  `protocol::Blockchain::insert_block` returning it (`protocol/validation.hpp:14,20`).
- `DirectState::account_storage_root` is safe on a state that wrote *all* of an account's slots
  (a genesis fixture) and unsafe on one that wrote only this block's — the difference is not
  visible at the call site, which is why the tests that use it legitimately now say so inline.

---

## Session 2, real mainnet block: `z6m_replay_block`

`zilk_core/node/cli/replay_block.cpp` takes an Erigon `debug_executionWitness` response plus the
raw block, rebuilds the flat pre-state into a `HostDb` (walking the witness trie's leaves and
resolving them through the `keys` preimages), and runs the block through `BlockPipeline`.

Target: **mainnet block 25773447 — 574 transactions, 41 M gas, 10 of them EIP-7702 SetCode.**

### What it established

**The pre-state import is complete.** All 557 distinct senders imported. The 50 addresses that
have preimages but no imported leaf were each checked against Erigon at the parent block and are
genuinely absent (nonce 0, balance 0) — accounts created during the block, which correctly have
no pre-trie leaf.

**The blob path handles this block perfectly.** Converting the same witness to MFBD and running
the ordinary `state_transition` runner gives
`New Root: c5dea9ef…3426f7c` — the header's exact state root — and gas 41035194. So zilk_core
executes 574 real transactions including EIP-7702 correctly. That made the differential decisive:
anything the host path got wrong was **mine**, not pre-existing.

### The bug that found

`kWrongNonce`. `get_nonce` and `get_balance` resolve through `lookup_account_`, which
**deliberately does not materialize** — documented in `flat_witness_bundle.md` §2.3.2, because
`check_root_new_block()` and `state_root_hash()` call the sibling accessors while iterating
`created_accounts_` and an insert would invalidate their iterator.

Impl §3.2 asserted the single `materialize_absent_account_` hook gave "get_balance / get_nonce"
their DB backing. It does not: those two never reach it. On the host path, where the blob is
empty, a transaction sender whose first access is `get_nonce` reads **nonce 0** and the block
dies at validation.

Fixed by adding the DB fallback inside `lookup_account_` itself, guarded by a `host_no_load_`
flag with a `NoLoadScope` RAII guard so the two iterating callers stay safe. Doc §3.2 corrected.

### Where it stands now, and what is still open

After the fix, execution clears all 574 transactions and reaches the trie fold, where it fails:

```
{"err":"node_store_get_rlp_failed"}
Error: fold_line unexpected error unfolding non_emtpy_nib
```

A node the host traversal needs is not in the witness-derived store. **Working hypothesis, not
yet proven:** the blob path emits a read-only proof for every one of the 1871 accounts in the
blob, whereas the host path emits updates only for accounts actually observed during execution —
a strictly smaller set. A smaller update set changes which branches `fold_line` has to collapse,
and a collapse needs to unfold siblings that a *minimal* witness need not contain.

If that is right, it is a limitation of **this harness** (a witness is minimal for its producer's
traversal) rather than of the design: in production the host DB holds the full trie, so no node is
ever absent. Proving it needs the missing hash logged, which is the next step.

### A robustness finding worth raising on its own

The missing node behaves very differently by build type:

| Build | Behaviour |
|---|---|
| Debug | clean `Assertion !failed()` at `grid_mpt.cpp:377` |
| Release | continues, corrupts the heap, SIGSEGV later inside an unrelated container |

Release deliberately relies on "soundness rests on the final `new_root == state_root` compare"
(`grid_mpt.cpp`), but the code between the failed unfold and that compare is not safe against a
broken grid. **The guest runs Release**, and `docs/flat_witness_bundle.md` §2.3.2 treats the
witness as untrusted — so a malformed or incomplete witness can corrupt memory rather than fail
cleanly. Worth a decision independent of this project.

### Two smaller things

- The ABI guard fired for real on a stale `build-host-dbg`, which is what it is for.
- It also exposed an archive-ordering dependency: `flat_bundle.cpp` (types_zz) now references a
  symbol in silkworm_core, so GNU ld needs `--start-group` for any target linking both. The
  existing `zilkworm.tests` target already did this; `z6m_replay_block` now does too.

### The missing nodes: a real correctness bug, and the end-to-end result

Both hashes were genuinely absent from Erigon's 19809-node witness, so the import was complete
and the host traversal really did need nodes the witness did not carry.

**Two wrong explanations before the right one.** Worth recording because each was refuted by a
measurement rather than by argument:

1. *"The host update set is smaller than the blob path's."* Preloaded all 1871 accounts — same
   two hashes. Preloaded all 1810 slots — same two hashes. Refuted.
2. *"The host update set is larger, by the 444 absent-slot reads, and that is correct
   behaviour."* Half right and half wrong. It **is** larger by exactly those 444
   (`preloaded_slots=1810  initial_slots_at_check=2254`), but calling that correct was the
   mistake. Refuted by `eth_getProof`: fetching proofs for every account and slot the host
   actually read returned 19760 nodes, **all of which the witness already contained**. If the
   witness proves every read, the extra requirement cannot come from the reads. It came from the
   fold.

**The bug.** A slot read as absent (`init == 0`) and never written (`cur == 0`) was still emitted
into the storage update set, with neither an initial nor a current value.
`calc_root_from_updates` only treats an empty `current` as a read-only check on the branch where
all 64 nibbles match an existing leaf; on divergence — which is what an absent key does — it
falls through and **inserts a leaf carrying that empty value**. That silently reshapes the trie,
forces branch collapses, and those collapses demand sibling nodes no witness carries.

`docs/flat_witness_bundle.md` §2.3.2 had already reached this conclusion for absent *account*
reads: a non-membership probe "was prototyped and removed — real witnesses carry no
exclusion-proof nodes for absent-account reads, so there is nothing to prove non-membership
against." Absent *slot* reads are the same case, and §5.3b's union walk had to skip them. One
`continue`.

This was a **host-path correctness bug**, not a harness artefact: the trie was being reshaped, so
the root would have been wrong against mainnet. The guest is unaffected — its blob never contains
absent slots, so it never emitted them.

### End-to-end on a real mainnet block

```
block      25773447  txs=574  gas=41035194   (10 of them EIP-7702)
expected   c5dea9efeae067179908c560e8be9c739e54ec816112caac689b6f73c3426f7c
status     VALID
computed   c5dea9efeae067179908c560e8be9c739e54ec816112caac689b6f73c3426f7c
missing    0
witness    11839584 bytes
```

State read from mdbx, 574 real transactions executed, trie folded, **root matches mainnet
consensus exactly**, and an 11.8 MB witness emitted as a byproduct. With `preload` off — that
option was a crutch for the bug and is now opt-in (`Z6M_PRELOAD=1`) purely for comparison.

### Claims from earlier in this file that are now retracted

- *"the 444 extra entries are correct behaviour, not a bug"* — they were the bug.
- *"a third-party witness is not a valid pre-state source for this path"* — it is; the replay
  now succeeds against Erigon's witness unmodified.
- *"a real-mainnet end-to-end test needs full state (unit 09)"* — it does not. Unit 09 is still
  wanted for cold-starting a node, but not for this validation.



### The regression test, and a claim I had to walk back within the hour

I said the obvious next step was a unit test for the absent-and-unchanged slot case. I wrote one,
and then checked it the way a regression test should be checked: reverted the one-line fix and
re-ran it.

**It passed either way.** No teeth. A 4-slot storage trie with no deletions never reaches the
`fold_line` branch-collapse path where the spurious empty-valued leaf does damage — the mainnet
case needed depth 11-12 and real deletions to get there.

The test is kept (renamed to what it actually checks: blob and DB paths agree on absent reads,
and a read-then-written absent slot still inserts) with the limitation written into the file
rather than left implied.

The check that **does** have teeth is `make replay-fixture`: it replays the stored mainnet block
25773447 end to end and requires the header's state root. It failed before the fix and passes
after, which is the definition being asked for.

```
$ make replay-fixture
expected    c5dea9efeae067179908c560e8be9c739e54ec816112caac689b6f73c3426f7c
status     VALID
computed   c5dea9efeae067179908c560e8be9c739e54ec816112caac689b6f73c3426f7c
```

Still worth doing: a synthetic trie deep enough to reproduce the collapse, so the suite does not
depend on a 21 MB fixture and a running Erigon. Not done.

### Fixtures — settled

`/mnt/Nodes_Nuc/z6m-fixtures/` (33 MB, on the 7.3 TB node-data mount) holds block 25773447's raw
RLP, its Erigon witness, and the derived MFBD, with a README covering what each file is and how
to regenerate. `make replay-fixture` reads `FIXTURES`, which defaults there and is overridable;
a missing directory produces an explanatory failure rather than a confusing one.

Dropped in the move: the `mfbd_input` / `.topped` experiment files and an empty `conv.err`. The
`.mfbd` is kept although it is regenerable from the witness, since it makes the blob-path
comparison a one-liner.

The README carries the one warning that matters: **the witness's incompleteness is the point.**
It is what makes this the only check with teeth for the absent-slot bug class, so it must not be
"improved" by topping it up with extra proof nodes.

### Second reproduction attempt also failed — and what that means

Built a deeper synthetic case: slots whose keccak shares a 3-nibble prefix (found by search,
since the trie is keyed by the hash and its shape cannot be chosen directly), several of them
deleted in the block so `fold_line` must collapse branches, and an absent slot read descending
into the same subtree. Reverted the fix and re-ran.

**It passed too.** Two constructions, neither reproduces the bug.

The fix itself is not in doubt — verified in both directions on the real block:

| root_checker.cpp | `make replay-fixture` |
|---|---|
| fix reverted | **SIGSEGV** (missing node → corrupted grid) |
| fix present | `status VALID`, root `c5dea9ef…3426f7c` |

But the *explanation* is now only a model that fits the evidence, not something demonstrated in
isolation. It is written into `host_differential_test.cpp` next to both failed attempts so the
next person does not mistake plausibility for proof. If the mechanism is not what I think, the
one-line skip may be right for the wrong reason, and the real defect could resurface in a shape
the mainnet fixture happens not to cover.

Both synthetic tests are kept: they pin the easy half (blob and DB agree on absent reads;
read-then-written absent slots still insert) even though they do not pin the hard half.

### Process note

I nearly left the tree with the fix reverted. The restore was run in a command whose working
directory had been reset, so the `cp` silently did nothing while a later `grep -c` reported `1`
from a stale path — and the follow-up build had its output sent to `/dev/null`, hiding that
nothing had changed. `make replay-fixture` segfaulting is what caught it.

Two habits worth keeping: verify a restore by grepping the file **with line numbers** rather than
a count, and do not suppress build output on a step whose whole purpose is to change behaviour.


### Mechanism: fully established, and an earlier characterisation retracted

Instrumenting the two insert sites in `calc_root_from_updates` and running the real block with
the fix reverted settles it. On block 25773447:

```
57 "spurious":"branch_empty_slot"     (absent key lands on an empty branch slot)
32 "spurious":"leaf_split"            (absent key diverges against an existing leaf)
```

all with `initial_empty: true`. With the fix, zero. The full chain:

1. A slot read as absent and never written emits an update entry with **empty initial and empty
   current**.
2. The seek inserts a leaf carrying that empty value — 89 times on this block.
3. `fold_line` then sees `is_empty(line)`, which for a leaf is exactly `value.empty()`
   (`rlp_sw.hpp:377`), and **cascade-deletes it**.
4. The cascade collapses the parent branch, and the collapse calls `unfold_slot` on the
   surviving sibling — a node a *minimal* witness has no reason to carry.
5. Missing node → in Release the grid is left broken → heap corruption.

**Retraction.** I called this "a host-path correctness bug ... the root would have been wrong
against mainnet". That is wrong. Steps 2-4 are **self-correcting given a complete node store**:
the leaf goes in, is recognised as empty, comes straight back out, and the trie returns to the
right shape. That is precisely why both synthetic tests pass with the fix reverted — they have
complete stores, so there is no root to disagree about. They *do* reach the code path; they
simply cannot fail on it.

So the fix is not a correctness fix for a node with full state. What it actually buys:

- removes 89 pointless insert-then-cascade-delete cycles per block;
- removes a dependency on sibling nodes that only exist in a *complete* store, which is what
  made the witness-derived replay fail;
- shrinks the emitted witness, since those sibling unfolds were being recorded into it.

The last point is the one with downstream value: without the fix the generated witness carries
nodes proving nothing, and the guest replaying it would repeat the same insert/delete churn.

**Corollary for testing:** no synthetic test with a full node store can catch this class of bug.
`make replay-fixture` catches it only because the witness-derived store is deliberately
incomplete. That is an argument for keeping a *witness-backed* replay in the suite permanently,
not just a full-state one.

## Session 3: cold start, and the node running under a consensus client

The node runs as the only execution client. On hoodi, with Erigon stopped, Lighthouse reports
`is_optimistic: false`, `sync_distance: 0` and the execution hash `(verified)`, while z6m logs
`newPayload VALID` per block — **215 blocks, 0 invalid, 0 auth failures, 0 path-store faults** at
the time of writing.

Path taken: export mainnet state from Erigon → import and rebuild every trie → verify the computed
state root against the block's real one → run the node → have the CL drive it.

### Hoodi was the right call, and it is worth saying why

Mainnet's import takes hours; hoodi's takes 36 minutes with a tenth the state (44.6 M accounts,
280 M slots against 412 M and 1.64 B). Every bug below was found on hoodi and would otherwise have
cost a full mainnet cycle each. The instinct to develop against the real chain because it is the
real chain is wrong when the loop is measured in hours.

### Four bugs, three of which the existing tests could not see

**1. Balance byte order in the import.** `Account::balance` holds the *native* representation of
an `intx::uint256`; the dump carries big-endian. The import memcpy'd it in directly, reversing
every nonzero balance and so every leaf that had one. Both chains produced a wrong state root with
every count matching the dump exactly.

The synthetic end-to-end import test could not catch this and did not: it built its expected
leaves with the same encoder under test, so both sides agreed for the same wrong reason —
confirmed by reinstating the bug and watching the test still pass. Its own fixture had the
identical error. The replacement uses ground truth: a real account's fields read back from
`eth_getProof`, its leaf RLP computed with an independent keccak and RLP encoder.

*A test whose expectation is produced by the code it tests is checking self-consistency, not
correctness.* This is the second time that exact trap has been walked into in this project (see
seam A above), which suggests the rule needs to be applied when writing the test, not recalled
after the failure.

**2. The block write path never wrote path-keyed rows.** Unit 17 stage 2 changed the read path and
the importer but not `apply_write_set`, which still called `node_link` alone. The witness service
could not see it — every block gets a freshly imported database, so its path rows were always
exactly one block old and correct. A node *following* the chain freezes its path store at whatever
the import wrote, and 700 blocks still executed correctly because reads fell through to the
hash-keyed fallback. Found by running the node, not by testing it. Two stores where one backs the
other is a shape tests are bad at: the stale one degrades into correct answers by a slower route.

**3. The dump was torn.** `RangeLatest` returns the current latest value for each key *as the scan
reaches it*, so on an advancing node the result spans however many blocks the scan takes. A dump
taken while Erigon was staged-syncing recorded the deposit contract's balance ~4000 blocks ahead
of the block it claimed. Now pinned with `RangeAsOf` at `TxNums.Max(block)+1`. The dump that did
verify only worked because the node happened to be quiet.

`z6m_dump_verify` is what found this and is worth keeping: it samples accounts with storage,
computes their storage roots from the dump, and checks nonce, balance, code hash and storage root
against `eth_getProof`. Minutes against an oracle that is not ours, rather than hours of import
yielding one bit. `--skip` matters as much as the tool — sampling only the head of the file checks
the first seconds of a half-hour scan, which is exactly where a torn dump still looks clean.

**4. The Engine API alone cannot sync a node from behind.** Not a bug, an architectural fact worth
recording. A fresh import is behind by the time it finishes; the CL only ever offers the current
head; `newPayload`'s parent check correctly refuses anything that does not extend ours. Stopping
the peer EL stranded the node. Real clients close that gap over p2p.

`--catchup-cl` closes it from the consensus client itself, which already holds the payloads: walk
beacon blocks back from the head by `parent_root` until reaching the one that extends ours, then
apply forward. By parent root rather than by slot, so empty slots are a non-issue.

### Numbers

| | hoodi | mainnet |
|---|---|---|
| accounts | 44,583,673 | 412,285,073 |
| storage slots | 279,759,878 | 1,636,865,607 |
| contracts with code | 6,023,437 | 87,594,027 |
| dump size | 32.8 GB | 219 GB |
| export time | 4 min | 27 min |
| path-keyed node rows | 442,045,035 | ~2.79 B |
| import time | 36 min | hours |

Code deduplicates 2.2x on import (mainnet: 41.6 GB of address-keyed dump code becomes a 19.1 GB
store) — real, but well short of the order of magnitude guessed at before measuring.
