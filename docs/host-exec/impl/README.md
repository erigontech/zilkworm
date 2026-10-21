# HOST_EXEC — Implementation Plans

Unit-level plans for the witness-generator node designed in
[`../design-host-exec-node.md`](../design-host-exec-node.md). One document per unit: the data
structures, the algorithms, the invariants that must hold, the failure modes, and the tests
that pin them. [`15-integration.md`](15-integration.md) is how they come together.

Read [`00-interfaces.md`](00-interfaces.md) first. Every unit below is written against those
type and interface contracts, and nothing else crosses a unit boundary.

| # | Unit | Header | Depends on |
|---|---|---|---|
| [00](00-interfaces.md) | Cross-unit contracts | — | — |
| [01](01-host-db.md) | `HostDb` — mdbx, tables, transactions | `node/host_db.hpp` | 00 |
| [02](02-node-store-and-gc.md) | Node store, truncated keys, refcount GC | `node/host_db_gc.hpp` | 01 |
| [03](03-direct-state-hostexec.md) | `DirectState` under the flag | `state_zz/direct_state.hpp` | 00, 01 |
| [04](04-trie-node-sink.md) | GridMPT node source + sink | `trie_zz/node_sink.hpp` | 00, 01 |
| [05](05-root-checker.md) | `RootChecker` extraction + initial-aware branch | `dev/root_checker.hpp` | 03, 04 |
| [06](06-witness-recorder.md) | Read-set capture | `node/witness_recorder.hpp` | 00, 03, 04 |
| [07](07-bundle-assembler.md) | Recorder → MFBD | `types_zz/bundle_assembler.hpp` | 06 |
| [08](08-block-pipeline.md) | decode → execute → root → witness → commit | `node/block_pipeline.hpp` | 01–07 |
| [09](09-snapshot-export-import.md) | `.z6s`, bulk trie build, GC compaction | `node/snapshot.hpp` | 01, 02 |
| [10](10-http-jsonrpc-jwt.md) | Transport | `node/http_server.hpp` | — |
| [11](11-engine-api.md) | Engine API | `node/engine_api.hpp` | 08, 10 |
| [12](12-eth-debug-api.md) | `eth_*`, `debug_executionWitness` | `node/debug_api.hpp` | 07, 08, 10 |
| [13](13-el-fetch.md) | HTTP/WS block source | `node/el_fetch.hpp` | 08 |
| [16](16-witness-service.md) | Continuous witness service | `node/cli/service.cpp` | 08, 13 |
| [14](14-build-and-ci.md) | `ZILK_HOST_EXEC`, dual build, mdbx vendoring | — | all |
| [15](15-integration.md) | Wiring, sequencing, end-to-end tests | — | all |
| [18](18-leaf-stubs-and-extent-store.md) | Leaf stubs (stage 3b reversed), prefix-allocated extent store | `node/leaf_stub.hpp`, `node/extent_store.hpp` | 01, 17 |
| [19](19-state-checkpoint-and-diff.md) | State checkpoint and diff: `.z6s` v2 container, keccak-ordered ranges with proofs, EIP-7928 diffs, the checkpoint API | `node/z6s.hpp`, `node/checkpoint.hpp`, `node/bal.hpp`, `node/diff_api.hpp` | 09, 16, 17, 18 |
| [STATUS](STATUS.md) | What is built, and every wrong turn on the way | — | — |

## Dependency order

```
                     00 interfaces
                          │
        ┌─────────────────┼───────────────────┬──────────────┐
        ▼                 ▼                   ▼              ▼
    01 HostDb        03 DirectState      04 NodeSink     10 Transport
        │                 │                   │              │
        ├──► 02 GC        └────────┬──────────┘              │
        │                          ▼                         │
        ├──► 09 Snapshot      05 RootChecker                 │
        │                          │                         │
        │                          ▼                         │
        │                    06 Recorder ──► 07 Assembler    │
        │                          │              │          │
        └──────────────────────────┴──────┬───────┘          │
                                          ▼                  │
                                   08 BlockPipeline ◄────────┘
                                          │
                        ┌─────────────────┼─────────────────┐
                        ▼                 ▼                 ▼
                  11 EngineAPI      12 eth/debug        13 el_fetch
```

Units 01–08 are the load-bearing half and are testable with no network. 10–13 are
conventional service code whose only risk is Engine API semantics.

## Conventions used in every plan

**Flag discipline.** Everything under `HOST_EXEC` is additive. No member is reordered, no
existing hot path grows a branch that survives with the flag off, and no header that the guest
includes gains a dependency on mdbx or sockets. Unit 14 enforces this with a byte-identical
guest ELF check.

**Errors.** Host-side code returns `std::expected<T, Error>`; there are no exceptions across a
unit boundary. The one exception is unit 08, which catches everything at the block boundary and
converts it to `INVALID`, because a thrown exception must never take the node down.

**`abort()` is guest-only.** `sys_println` + `std::abort()` is correct in the guest, where the
proof simply fails. In the node the same condition must abort a *transaction*, not the process.
Any shared code path that can abort needs a host-side branch — called out per unit.

**Naming.** `db_` for the `HostDb*`, `recorder_` for the `WitnessRecorder*`, `node_sink_` for
the `NodeSink*`. All are raw non-owning pointers, null when the flag is off or the feature is
unused, and always null-checked at the call site rather than defaulted to a no-op object — the
guest must see a null compare it can fold away, not a virtual call.

**Test tiers.** Each plan ends with `unit` (Catch2, in `zilkworm.tests`), `integration`
(fixture-driven, real mdbx in a temp dir), and `differential` (host path vs. blob path, or host
witness vs. third-party witness) where applicable.

See also `docs/host-exec/design-state-checkpoint-format.md`: the checkpoint, export and diff format draft; unit 19 is its implementation and records where it departs from the draft.
