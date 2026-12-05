# The slice driver turns a block range into submit calldata

`z6m_rollup` runs one contiguous block range through witness, leaf, fold tree, wrap and calldata, and writes the result into a restartable store. Public values: `docs/rollup/public_inputs.md`. Fold tree: `docs/rollup/aggregator.md`. Wrapper and gas: `docs/rollup/wrapper.md`. Contract: `docs/rollup/settlement.md`. Quick start: `rollup/README.md`. Code: `rollup/driver/`, `rollup/leaf/`, `rollup/backend/`.

## The driver is host-only C++ behind ZILK_ROLLUP_BACKEND

| Item | Detail |
|---|---|
| Build option | `-DZILK_ROLLUP_BACKEND=ON` (host only; `FATAL_ERROR` when cross-compiling) |
| Targets | `z6m_rollup` (driver CLI), `z6m_fake_leaf` (test-only leaf), `z6m_rollup_backend` (backend CLI), `rollup_driver.tests`, `rollup_leaf.tests`, `rollup_backend.tests` |
| Libraries | `zilk_rollup_driver` (witness sources), `zilk_rollup_leaf` (leaf executor), `zilk_rollup_slice` (the driver loop), `zilk_rollup_backend` (backend, store, fold rule) |
| Out of scope | The real leaf executor (ZisK emulator on the Chiado guest, M5 part 2), proving, guest and evmone edits |
| Dependencies | C++ only. The optional circuit cross-check calls the circom-generated C++ witness generator as a subprocess |

## The pipeline has five stages

| Stage | Input | Output | Run by |
|---|---|---|---|
| Witness | Block number | Witness JSON, MFBD blob, verified block facts | `WitnessSource` (concurrent, up to 4 for RPC) |
| Leaf | MFBD blob, witness JSON | 256-byte v1 stream, leaf proof artifact | Leaf executor, then `ProofBackend::prove_leaf` (sequential, block order) |
| Fold | Two adjacent proof artifacts | One proof artifact over the joined range | `ProofBackend::fold` (sequential, bottom-up) |
| Wrap | The root artifact | One wrapped artifact | `ProofBackend::wrap` (`mock` for the mock backend, `pilfflonk` for zisk) |
| Calldata | The wrapped artifact | `calldata.json`, `anchor.json` | `export_calldata` |

In every table below `<store>` is `--store`, `<chain>` is the chain id of `--chain` (`10200` Chiado, `100` Gnosis; see "The chain is chosen by `--chain`"), `<n>` a block number, `<a>-<b>` an anchor and terminal block number, `<backend>` is `mock` or `zisk`, `<from>-<to>` the CLI range.

### The witness stage writes facts.json last

| Item | Detail |
|---|---|
| Inputs | Block number `<n>` |
| Outputs | `<store>/<chain>/jobs/block/<n>/witness.json`, `block.mfbd`, `facts.json` (written last) |
| `facts.json` written | `number`, `hash`, `parentHash`, `stateRoot`, `gasUsed`, `timestamp`, `txCount`, `witnessSha256`, `mfbdSha256`, `witnessBytes`, `mfbdBytes`, `rawBlockBytes`, `source` |
| `facts.json` loaded | All of the above except `source`, which is informational and never read back. A missing or mistyped field refetches the block |
| Validation on load | `number == <n>`, both files exist with the recorded sizes and SHA-256 (`witness.json` is not required when `witnessBytes` is 0), MFBD non-empty. Any failure refetches the block |

### The leaf stage binds each stream to its witness and anchor

| Item | Detail |
|---|---|
| Inputs | `block.mfbd`, `witness.json` |
| Outputs | `jobs/block/<n>/leaf.stream` (256 bytes), `leaf.json`; proof store `<store>/<chain>/<backend>/leaf/<n-1>-<n>.{json,bin,driver.json}`; scratch `<chain>/work/leaf-<n>.slots` |
| `leaf.json` | `block`, `leaf`, `backend`, `streamSha256`, `witnessSha256`, `mfbdSha256`, `publics`, `anchor`, `terminal`, `steps` (optional) |
| Validation on load | `leaf.json` matches the stream hash, the witness and MFBD hashes, the backend and the leaf tag; the stream decodes with anchor `<n-1>`, terminal `<n>`, and the block hash, state root and parent hash of `facts.json`, and for the first block of the range the whole anchor (number, hash, state root) equals the parent header of the block; the proof store artifact has the same publics, carries the same leaf tag and passes `backend.verify`. Any failure reruns the leaf (stale `leaf.json` and `leaf.stream` are removed first) |
| Binding to the input | A changed witness or MFBD changes `witnessSha256` or `mfbdSha256`, so the leaf is redone |
| Backend check | `ProofBackend::prove_leaf` must return publics equal to the stream; any difference fails the leaf (`failed` event) before anything is saved or folded |

### Stop points end the run after a stage

| `--stop-after` | Run ends after | Line and exit |
|---|---|---|
| `calldata` (default) | The calldata stage | Exit 0 |
| `leaf` | The leaves: no fold, wrap or calldata | `range <from>-<to> leaf=<tag> backend=<b> stopped after leaf`, exit 0 |

The live loop's block jobs use `leaf`; a later full run reuses the leaves.

### The fold stage re-derives every fold in C++

| Item | Detail |
|---|---|
| Inputs | Left and right artifacts, adjacent ranges |
| Outputs | `<chain>/<backend>/fold/<a>-<b>.{json,bin,driver.json}`; `<chain>/ranges/<from>-<to>/tree.json` |
| Validation on load | Leaf tag matches, the fold rule recomputed in C++ from the two inputs equals the stored publics, `backend.verify` passes |
| Cross-check | With `--witness-generator`, the mock backend also folds with the circom witness generator and fails on any disagreement with the C++ rule |

### The wrap stage seals the root artifact

| Item | Detail |
|---|---|
| Inputs | The root artifact of the tree |
| Outputs | `<chain>/<backend>/wrap/<a>-<b>.{json,bin,driver.json}` with `<a>-<b>` the root range |
| Validation on load | Leaf tag matches, publics equal the root's, `isAggregate` equals "more than one leaf", wrapper id equals `mock` or `pilfflonk` (`plonk` is refused as ZisK 1.3.2), `backend.verify` passes |

### The calldata stage writes the submittable files

| Item | Detail |
|---|---|
| Inputs | The wrapped artifact |
| Outputs | `<chain>/ranges/<from>-<to>/calldata.json`, `anchor.json`; proof store `<chain>/<backend>/calldata/<a>-<b>.{json,driver.json}` |
| `calldata.json` | `backend`, `wrapperId`, `publicValues` (0x-hex of 256 bytes), `proof` (24 words mock, 211 words pilfflonk blake3, 69 poseidon1), `proofBytes` (the same words as one hex string), `isAggregate`, `leaf` |
| `anchor.json` | `number`, `hash`, `stateRoot` of the block before the range, plus `chainId` and `leaf`. It is the constructor anchor for a deployment that starts at this range |
| Validation on load | `calldata.json` and `anchor.json` equal the freshly exported values, the proof store entry exists, the leaf tag matches |

## Witness sources share one interface

| Source | Flag | Behaviour |
|---|---|---|
| Node (default) | `--witness-source node`, `--node URL` (default `http://127.0.0.1:18572`) | `z6m_node` `z6m_getWitness` JSON-RPC (see the node source table). MFBD only, no witness JSON; facts, the block hash and the parent header come from the MFBD itself. No Erigon call is made. The node keeps about the latest 256 blocks (`--keep-witness 256`, retention seen up to about 300); a block outside that window is a `null_result` error, never a fallback to Erigon. `--rpc-concurrency` caps requests in flight |
| RPC | `--witness-source rpc`, `--rpc URL` (default `http://127.0.0.1:18545`) | Erigon JSON-RPC, an explicit choice. Facts and window of Erigon, no node needed. Shaping equals the probe script of the witness tooling: `eth_getBlockByNumber`, then the raw block (`debug_getRawBlock`, falling back to `eth_getRawBlockByNumber`), then `debug_executionWitness`. Facts are read from the block RLP and cross-checked against the JSON header. Process-wide cap of 4 requests in flight (`kMaxRpcInFlight`, shared by all instances); `--rpc-concurrency` is 1 to 4, default 4 |
| Node dump | `--witness-source dir --witness-dir DIR` where `DIR/index.jsonl` exists; `--node URL` is then allowed as the fallback | The node's witness dump, read only (dump source table below). Event and `facts.json` source `dump`. `--rpc-concurrency` caps parallel reads |
| File | `--witness-dir DIR` (no `index.jsonl`) | A samples directory, one block at a time (`--rpc-concurrency` is ignored). Offline and deterministic. Accepted layouts are in the next table. It cannot detect reorgs |
| Source flags | `--witness-source node\|rpc\|dir` | Optional; `--node`, `--rpc` and `--witness-dir` imply their source, at most one of them (a dump dir may add `--node`), a contradiction exits 2. With none of the four the source is the node at its default URL |

| Dump source (`DumpWitnessSource`) | Detail |
|---|---|
| Layout | `<dir>/<n>.mfbd` (atomic rename by the node) and `<dir>/index.jsonl`, one line per write: `{block, hash, bytes, asm_us, dump_us, unix_ms}`, or `{block, hash, removed: true}` when a reorg drops the block. The last line per block wins. The source never writes there |
| Retention | The node keeps its newest `--witness-dump-keep` files (default 1024) and unlinks older ones without an index line, so the index keeps naming pruned blocks. The source assumes the default: `DumpSourceOptions::keep` 1024 |
| Index | Read incrementally from the last offset in 8 MiB chunks; a partial last line waits for its newline; a shorter or replaced file (inode or device change) restarts from offset 0; a same-inode rewrite that does not shrink the file is unsupported; unparsable lines are counted and skipped. The keep window is the run of kept entries ending at the highest kept block, at most `keep` blocks long; entries below it are dropped, so memory follows the window |
| Checks | File size (stat before the read) equals the line's `bytes`; MFBD facts as for the node source; block hash equals the line's `hash`. Inside the window a mismatch (a reorg line, or a file mid-replace) or a missing file re-reads the index and the file, every 50 ms, up to 20 times, then falls back to the node. Below the window a block is absent at once: no retry |
| Waiting | A block at or above the highest kept block, including a reorg-removed tip, is polled for every 50 ms (no busy loop) up to 120 s; `witnessWaitMs` is that wait |
| Fallback | A block below the keep window (pruned by the node, or older than `keep` blocks under the top), marked `removed`, or not dumped within the wait goes to the node source at `--node` (default per chain), opened on first use; the event and `facts.json` then say `node` |
| Reorgs | `tracks_canonical_chain()` is true: `header(n)` answers from the index's last hash for `n` (state root from the MFBD), so cached witnesses are re-checked as for RPC. A `removed` line drops the cached refs of `n` and `n-1` |
| Real dump, read once (2026-12-04) | `$DUMP_DIR`: window 49617106..49617254, 0 bad lines; block 49617253, 3,098,016 bytes, read and checked in 7 ms, wait 0.2 ms |

| File source layout in `<dir>/<n>/` | Facts check |
|---|---|
| `block.mfbd` alone (a node store entry) | Facts from the MFBD's block RLP; `header(n)` reads the MFBD of `n`, else the parent entry of the MFBD of `n+1`; no witness JSON |
| `block.json`, `raw_block.json`, `witness_raw.json` | Header facts of `block.json` cross-checked against the block RLP |
| `raw_block.json`, `witness_raw.json` (no `block.json`) | No cross-check; facts come from the block RLP only |
| `witness.json` alone (shaped JSON) | No cross-check; facts come from the block RLP only |
| `witness.json` and `block.json` | Header facts of `block.json` cross-checked against the block RLP |

| `WitnessSource` method | Use |
|---|---|
| `fetch(n)` | Witness JSON (may be empty), MFBD, facts |
| `header(n)` | Number, hash and state root of block `n`. Node: from the ancestors of an MFBD already fetched (the block itself or its child), else one `z6m_getWitness` for `n`, then `n+1`; a miss is the node error. RPC: one `eth_getBlockByNumber` call. File: `<n>/block.json`, unverified, fails closed when absent. Used for the first leaf's anchor when a source serves no witness JSON, and for the reorg check |
| `tracks_canonical_chain()` | True for RPC and the node dump: `header()` then reflects the current chain. The node source answers false, so cached node witnesses are not re-checked for reorgs |
| `release_connections()` | Closes idle keep-alive connections. Each fetch thread calls it when it runs out of blocks, and the witness phase once more at its end, so no idle connection holds a node worker (the node served one connection per worker until its idle timeout) |

| Node source (`z6m_getWitness`) | Detail |
|---|---|
| Interface | JSON-RPC `z6m_getWitness [n]` on the node's diff port, chosen over `GET /witness/<n>` because it answers with the block hash (checked against the MFBD's block hash), the byte count (checked against the decoded length) and an explicit `null` for a block outside the window. `GET` returns raw bytes with no hash and a bare 404 for every miss. The cost is hex and JSON, about twice the bytes (about 320 KB on Chiado) |
| Checks | `result.block == n`; `bytes` equals the decoded length; MFBD envelope version 1 with one bundle and one block; the block RLP number is `n`; the last ancestor header is block `n-1` and hashes to `parentHash`; `result.hash`, when present, equals the block hash |
| Errors | `null` result: `null_result`, "not retained by the node ... no fallback to Erigon". JSON-RPC error: `rpc_error`. Any malformed field or MFBD: `bad_json`. Connection failure or non-200: `unreachable`, retried as for RPC |
| Still from Erigon | Nothing in the driver. `e2e_anvil.sh` uses Erigon as its block-info oracle (hash, state root, gas, tx count of the ranges it checks), not as a witness source |
| Window | The node MFBD carries a 256-header ancestor window: about twice the RPC MFBD size, never byte-identical, about 3.77 times the leaf steps on empty blocks (1,741,427 vs 462,398) and about 3.5 times on the 80-block average (next table) |
| Rerun | Every run re-derives the first anchor with `header(<from>-1)`, so a rerun of a range needs the node to still retain block `<from>-1` or `<from>`, even when everything is cached. Later blocks need no node call |

| Node vs RPC witnesses, 80 Chiado blocks 24305120..24305199 (8 with transactions, 1,250,531 gas) | Node | RPC |
|---|---|---|
| Public values (256-byte v1 stream, ziskemu, Chiado-only rollup ELF `bc19bd8b`, before the chain came from the input) | equal byte for byte on 80 of 80, and equal to the driver's `leaf.stream` | same |
| MFBD size, empty block | about 324 KB | about 151 KB |
| Leaf steps, average | 1,790,553 | 511,738 |
| Leaf steps, median | 1,740,554 | 461,825 |
| Leaf steps, worst (24305180) | 2,685,524 | 1,406,183 |

| RPC policy | Value |
|---|---|
| Retried | Transport errors only (`unreachable`), at most 3 attempts |
| Backoff | 250 ms, doubled per attempt |
| Call deadline | 120 s per RPC method call (a block needs three or four calls), not per block. It only stops a further retry from starting: a retry starts only when attempt start plus backoff stays below 120 s |
| Single attempt | Bounded only by the transport: 60 s per receive (half the deadline), and the HTTP client resends a request once on a failed write or header read, so one attempt can wait about 120 s. Waiting for one of the 4 in-flight slots is not counted |
| Server load | After a client timeout the node may still be working on the abandoned request while the resend or a retry runs, so the node can see more than 4 requests from one driver |
| Not retried | Malformed JSON, JSON-RPC error objects, null results (unknown block or outside the node's witness window), missing raw block, conversion failure |
| HTTP status | Every non-200 maps to `unreachable`. Erigon answers JSON-RPC errors with HTTP 200 |

| Error kind | Meaning |
|---|---|
| `unreachable` | Transport failure; the only retried kind |
| `bad_json` | Non-JSON or malformed response |
| `rpc_error` | JSON-RPC error object |
| `null_result` | Unknown block or outside the witness window |
| `no_raw_block` | Neither raw-block method answered |
| `convert_failed` | Witness JSON to MFBD conversion failed |
| `not_synced` | `eth_blockNumber` is 0 |
| `bad_input` | Local file missing or malformed |

The node source fills `mfbd` only and leaves `witness_json` empty. Its facts are decoded from the MFBD's own block RLP, not from a header call. The driver then passes a `witness.json` path that does not exist and the real leaf never reads it. The fake leaf needs the witness JSON and the driver refuses to run it on a source without one.

## HTTP client and MFBD conversion are compiled in

| Decision | Choice | Reason |
|---|---|---|
| HTTP client | `zilk_core/node/http_client.cpp` compiled into `zilk_rollup_driver` | Its only project include is `host_types.hpp`, so no `zilk_node` link, which would pull in the whole node (mdbx, engine API). No new dependency |
| MFBD conversion | Link `z6m_json_witness_to_mfbd` (target `silkworm_dev`, in a link group with `silkworm_core` and `silkworm_types_zz`) | Builds in the `ZILK_ROLLUP_BACKEND` configuration without `ZILK_HOST_EXEC`, and avoids a subprocess per block |
| JSON | `nlohmann_json` | Already a dependency of the tree |

## The leaf executor is an external command

| Item | Decision |
|---|---|
| Program lookup | A bare `--leaf-cmd` name is resolved through `PATH` in the driver before the fork; the child calls `execv` on the result |
| Invocation | `<cmd> [--leaf-arg ...] --mfbd <path> --witness-json <path> --out <path> --chain-id <chain>`, no shell. `--leaf-cmd` is one executable path; wrap a longer command line in a script |
| Success | Exit 0 and `<out>` holds exactly 256 bytes that decode as a v1 stream and are not all zero |
| Failure | Any non-zero exit, a signal, a missing or wrong-size output, an all-zero stream, a stream that does not decode, or fake-leaf output under a non-fake tag (the captured output contains `FAKE LEAF: proves nothing` and the tag is not `fake`; kind `fake_untagged`). The block is "not provable" and the range stops there |
| Waiting | The executor waits on the child through a pidfd and the output pipe. After the leaf closes its output the pipe is no longer polled, so a quiet leaf costs no CPU (without `pidfd_open` it sleeps in 50 ms steps) |
| Stale input | When a source supplies no witness JSON for a block, the driver removes that block's `witness.json` before the leaf runs, so the leaf is never handed an old file |
| Timeout | `--leaf-timeout`, default 600 s, 1 to 31,536,000 s; expiry is a failure and the process group is killed |
| Process group | The leaf runs in its own process group, killed when the leaf ends, so stray descendants do not outlive the job |
| Driver stops | SIGINT, SIGTERM and SIGHUP (unless ignored at start) kill the running leaf's process group, then the driver leaves through the failure path: no later job starts, the leaf event is `interrupted`, outputs are dropped, the `run` event is `stopped` with error `interrupted`, exit 128 + signal (143 for SIGTERM). SIGKILL of the driver cannot run handlers: the direct leaf child dies through `PR_SET_PDEATHSIG`, but descendants of the leaf script may survive. Every child (leaf, ZisK commands, resident prover, witness generator) starts with an empty signal mask, also when it is spawned from the thread that prepares block N+1 with stop signals blocked |
| Output path | `<out>` is a temporary name next to `leaf.stream` (`leaf.stream.leaf.tmp.<pid>.<seq>`, unique per run); the driver validates it, fsyncs it and renames it |
| Cross-check | The driver checks the stream against the block's own facts: anchor `<n-1>`, terminal `<n>`, block hash, state root and parent hash. A leaf that proves another block is rejected. For the first block of the range the anchor state root is checked too, see the trust table below |
| Capture | Stdout and stderr, bounded to 16 KiB, are kept in the failure event |
| Steps line | A leaf may print one line `z6m_zisk_leaf: steps <n>` (decimal, whole line) on success. The driver takes the last such line of the captured output as `steps`, writes it to `leaf.json` and adds it to the leaf `done` event; a `skipped` leaf event reads it back from `leaf.json`. No line, no `steps` field (the fake leaf prints none) |
| Descriptors | The leaf is started with `fork` and `exec`; every descriptor above 2 is marked close-on-exec first (including RPC sockets and the proof store's files), so the child inherits only stdin from `/dev/null` and stdout and stderr on the capture pipe |

| Fake leaf `z6m_fake_leaf` | Detail |
|---|---|
| Purpose | Test-only. Proves nothing |
| Derivation | Reads the block and parent headers in the witness JSON: anchor = parent number, parent hash (keccak of the parent header RLP) and parent state root; terminal = block number, hash and state root |
| Guard 1 | Refuses to run (exit 64) without `--fake-leaf-i-understand-this-proves-nothing` |
| Guard 2 | The driver passes that flag only when it was given `--allow-fake-leaf`. A `--leaf-arg` that starts with `--fake-leaf` is a usage error (exit 2) without it. With it, a duplicate is dropped and the driver adds the flag once |
| Banner heuristic | Prints `FAKE LEAF: proves nothing` and `FAKE stream: ...` on stderr for every stream. The driver refuses that banner under a tag other than `fake`. This is a heuristic, not a guard: a wrapper that hides the fake leaf's output defeats it. The guard is guard 2 (the driver passes the fake flag only with `--allow-fake-leaf`) |
| Chain id | Accepts `--chain-id N` (digits only, else exit 2) and writes it into the stream |
| Tag | The driver records `"leaf":"fake"` in every artifact sidecar, `leaf.json`, `tree.json`, `calldata.json`, `anchor.json` and every event. A real leaf is recorded as `"external"`. A store holding fake artifacts never validates for a run with another tag, so the stages are redone |

The real leaf (ZisK emulator on the rollup guest, M5 part 2) plugs in as one more executable. The Gnosis execution rules it runs are in `docs/rollup/gnosis_differences.md`; the ZisK guest built with `Z6M_ROLLUP=ON` commits the 256-byte v1 stream once, on success only, and nothing otherwise (`docs/architecture.md`, "Rollup public output").

| Step | Real leaf: `rollup/leaf/z6m_zisk_leaf.sh` |
|---|---|
| Interface | `[--elf PATH] --mfbd P --witness-json P --out P --chain-id N`; never reads the witness JSON. Env: `Z6M_ZISK_ELF` (default ELF), `Z6M_ZISK_ELF_SHA256` (optional pin), `ZISKEMU` (default `ziskemu` on `PATH`) |
| Work | Frames the MFBD as `[u64 LE len][raw][pad8]`, runs ziskemu (`-m`) on the rollup ELF, writes the first 256 output bytes to `--out`, then prints `z6m_zisk_leaf: steps <n>` on stdout with `n` from the `process_rom() steps=<n>` line of the ziskemu log (no line when the log has none) |
| Refusals | Exit non-zero for a chain id other than 10200 or 100, a stream whose chain id differs from the one passed, a missing ELF or ziskemu, an emulator failure or a guest halt with error, and an all-zero stream, a stream whose first 12 bytes are not the v1 header of the expected chain (a non-rollup ELF), and a `Z6M_ZISK_ELF_SHA256` pin mismatch (no output file is written) |
| Build the ELF | `make z6m_guest_zisk_rollup` gives `prover/guest_zisk/build-rollup/z6m_guest.elf` |
| Wiring | `Z6M_ZISK_ELF=<ELF> z6m_rollup --leaf-cmd rollup/leaf/z6m_zisk_leaf.sh`, omit `--allow-fake-leaf`. `e2e_anvil.sh` uses this real leaf by default (ELF `prover/guest_zisk/build-rollup/z6m_guest.elf`, `ROLLUP_ELF` overrides, `ZISKEMU` or `ziskemu` on `PATH`); it exits 2 when either is missing and prints the ELF sha256. The fake leaf runs only with `LEAF=fake` or `--allow-fake-leaf` |
| Test | `rollup_zisk_leaf.test` (ctest, skips without the ELF unless `-DZILK_ZISK_LEAF_REQUIRED=ON`): `-DZILK_ZISK_LEAF_ELF=<ELF> -DZILK_ZISK_LEAF_NATIVE_DIR=<Z6M_ROLLUP build dir> -DZILK_ZISK_LEAF_ZISKEMU=<ziskemu>`; `make rollup-leaf-test` builds both guest ELFs and runs it required, including the refusal of the non-rollup ELF |
| Rust host | `z6m_prover_zisk --rollup-v1` (or `Z6M_ZISK_V1` set to `1`, `true`, `yes` or `on`; `0`, `false` or `off` disable; `make` sets `Z6M_ZISK_V1=1` and `Z6M_ZISK_V1_CHAIN_ID` when `Z6M_ROLLUP=ON`; v1 mode needs `--rollup-chain-id 10200` or `100` and refuses a stream of another chain) reads the 256-byte stream; an all-zero or non-v1 stream is a failed run: `verify` exits non-zero without "Verified" and `prove` saves no proof for it |
| Backend | `--backend zisk` drives `cargo-zisk`, `cargo-zisk-dev` and `z6m_prover_zisk inspect` (flags in `rollup/backend/README.md`); each leaf job writes `jobs/block/<n>/zisk.input` and proves it with `--leaf-elf`. Run on a GPU box with `live_proving.md` |
| Keys | `--keys-json` (from `rollup/scripts/zisk_keys.sh`) or `--leaf-vk`, `--root-c`, `--recurser-vk` replace `--test-keys` |
| Guest build | The leaf needs the `make z6m_guest_zisk_rollup` ELF. A non-rollup ELF (for example the default `prover/guest_zisk/build/z6m_guest.elf`) is refused by the leaf's header check; the driver labels JSON witnesses `chiado` or `gnosis` from `--chain`, and a witness that already names another network fails the job (`label_network`, `rollup/driver/shaping.cpp:202`). A node MFBD without witness JSON passes unchanged; the guest takes the chain from its input network and returns all zero for any network other than `chiado` or `gnosis` |

| Part 2 item | State |
|---|---|
| `LeafInput.input` and `LeafInput.elf` set by the driver | Set with `--backend zisk`: the framed `zisk.input` and `--leaf-elf` |
| A zisk backend that proves leaves, folds and wraps | Implemented over the ZisK CLI; tested against the fake toolchain only, never on a GPU (`live_proving.md` step 16) |
| Real keys instead of `--test-keys` | `--keys-json`; `--test-keys` exits 2 with `zisk` |

The leaf executor still produces the stream; the zisk backend proves the same block and the driver requires the proof's publics to equal that stream.

### The driver trusts only what it can re-derive from the block

| Item | Check | Trusted from the leaf |
|---|---|---|
| Terminal number, hash, state root | Equal the RLP-verified facts of the block | Nothing |
| Anchor of the first block | Whole anchor (number, hash, state root) equals the parent header: the last `headers` entry of the block's witness JSON when the source supplies one (its keccak must equal the block's `parentHash`), else `header(n-1)` from the source. A mismatch makes block A not provable | Nothing |
| Anchor of later blocks | Number is `<n-1>`, hash is the block's `parentHash`; the fold rule then requires its state root to equal the previous terminal state root | Nothing beyond the fold rule |
| Backend publics | `prove_leaf` must return publics equal to the stream | Nothing |
| That the state transition is valid | Not checked by the driver | Everything: this is what a leaf proof will establish. The fake leaf proves nothing |

## The fold tree is balanced and built bottom-up

| Rule | Detail |
|---|---|
| Leaves | One per block, `(n-1, n)`, in block order |
| Pairing | Level by level, pairs `(0,1)`, `(2,3)`, ... |
| Odd node | The last node of an odd level is carried up unchanged to the next level |
| Root | The range aggregate, folds of folds are normal folds |
| Single block | Leaf path: the leaf is wrapped directly with `isAggregate=false` |
| Shape independence | Any tree over a contiguous list yields the same publics (anchor of the first leaf, terminal of the last), see the associativity vectors in `docs/rollup/aggregator.md`. The tree is recorded in `tree.json` for the record, not for validation |

| Leaves | Levels (range names) |
|---|---|
| 3 | `[a-b, b-c, c-d]`, `[a-c, c-d]`, `[a-d]` |

## The store is a directory of atomic, validated files

| Path | Content |
|---|---|
| `<store>/driver.lock` | Exclusive non-blocking `flock`; a second driver on the same store exits 3 |
| `<store>/events.jsonl` | Append-only event log, one JSON object per line, shared by every run on the store |
| `<store>/<chain>/jobs/block/<n>/` | `witness.json`, `block.mfbd`, `facts.json`, `leaf.stream`, `leaf.json` |
| `<store>/<chain>/<backend>/{leaf,fold,wrap,calldata}/` | Proof store entries `<a>-<b>.json` (manifest), `<a>-<b>.bin` (blob), `<a>-<b>.driver.json` (leaf tag sidecar). A sidecar is removed before its artifact is rewritten and written after it |
| `<store>/<chain>/ranges/<from>-<to>/` | `tree.json`, `calldata.json`, `anchor.json` |
| `<store>/<chain>/work/` | Scratch: slot files and backend working files |

## Every job emits one JSON event

An event is one line of `events.jsonl`. Every line has the base fields, plus the fields of its kind. If the file ends in a torn line (no trailing newline), the driver writes one newline before its first event, so every later line parses on its own.

| Base field | Content |
|---|---|
| `event` | `job` (or `warning`) |
| `kind` | `witness`, `leaf`, `fold`, `wrap`, `calldata`, `run` |
| `result` | `done`, `skipped`, `failed`, `not_provable` (leaf only), `interrupted` (witness, leaf, fold: a stop signal, not a verdict on the block), `stopped` (run only), `warning` |
| `chainId`, `from`, `to` | Chain and CLI range |
| `backend`, `leaf` | Backend tag (`mock`, `zisk`) and leaf tag (`fake`, `external`) |
| `startedAt`, `endedAt` | UTC ISO-8601 with milliseconds |
| `durationMs` | Monotonic duration |

A cell is `y` when the field is present, `-` when absent.

| Field | witness done | witness skipped | witness failed | leaf done | leaf skipped | leaf failed or not_provable |
|---|---|---|---|---|---|---|
| `block` | y | y | y | y | y | y |
| `blockHash` | y | y | - | y | y | y |
| `gasUsed` | y | y | - | y | y | y |
| `txCount` (transactions in the block, from `facts.json`) | y | y | - | y | y | y |
| `steps` (emulator steps, only when the leaf reports them) | - | - | - | y | y | - |
| `inputBytes` | y (raw block bytes) | y (witness bytes) | - | y (MFBD bytes) | - | y (MFBD bytes) |
| `outputBytes` | y (MFBD bytes) | y (MFBD bytes) | - | y (256) | - | - |
| `witnessBytes` (JSON witness bytes, as in `facts.json`) | y | - | - | - | - | - |
| `fetchedBytes` (JSON plus MFBD bytes) | y | - | - | - | - | - |
| `source` | y (`node`, `rpc`, `dump` or `file`: the source asked) | - | - | - | - | - |
| `witnessSource` | y (the source that served the block: differs from `source` after a dump fallback) | - | - | - | - | - |
| `witnessFetchMs`, `witnessWaitMs` | y (wait: dump source only, else 0) | - | - | - | - | - |
| `error` | - | - | y | - | - | y |

An `interrupted` event has the same fields as the `failed` event of its kind, with `error` `interrupted`; a leaf `interrupted` event never means the block is not provable.

| Field | fold done | fold skipped | fold failed | wrap done | wrap skipped | wrap failed | calldata done | calldata skipped | calldata failed |
|---|---|---|---|---|---|---|---|---|---|
| `anchorNumber`, `terminalNumber` | y | y | y | y | y | y | y | y | y |
| `left`, `right` (range names) | y | y | y | - | - | - | - | - | - |
| `isAggregate` | - | - | - | y | y | y | y | y | y |
| `terminalHash` (from the publics) | y | y | y | y | y | y | y | y | y |
| `inputBytes` | y (both blobs) | - | - | y (blob) | - | - | - | - | - |
| `outputBytes` | y (blob) | - | - | y (blob) | - | - | y (`calldata.json`) | - | - |
| `error` | - | - | y | - | - | y | - | - | y |

| Field | run done | run stopped | warning |
|---|---|---|---|
| `error` | - | y (the reason) | - |
| `removedOutputs` | - | y (array, may be empty) | - |
| `code`, `message` | - | - | y |

| Warning `code` | When |
|---|---|
| `no_witness_generator` | `--witness-generator` is absent: the circuit cross-check of folds is skipped. Written before any job; the same text goes to stderr |
| `reorg_detected` | Cached witnesses were dropped because they do not chain to the canonical chain (RPC source only); `message` names the blocks and the reason |

### Stage timers ride on the events and manifests

Every timer is integer milliseconds or bytes, top level on the job event; the backend's own timers are also saved in the proof manifest under `timing`. Absent means not measured on that path.

| Field | Event | Meaning |
|---|---|---|
| `witnessFetchMs`, `witnessWaitMs`, `fetchedBytes` | witness | Fetch wall time, the part spent waiting for a dump, JSON plus MFBD bytes |
| `localExecuteMs`, `framingMs` | leaf | Local leaf run (emulator) and the framing of `zisk.input` |
| `uploadBytes`, `rawBytes`, `uploadMs`, `uploadConnectMs`, `compressMs`, `uploadMBps` | leaf (remote) | Body bytes sent, before compression, the POST round trip, its connect part, zstd time, MB/s |
| `uploadAhead`, `aheadMs` | leaf (remote) | 1 when the block was uploaded while the previous block proved; how long that ran |
| `serverUploadMs` | leaf (remote) | Server time from request start to full body |
| `queueMs`, `startMs`, `executeMs`, `executeWaitMs` | leaf, fold, wrap (remote) | From the server's `stageMs`: queue wait, resident start (absent for one-shot), execute, wait for execute |
| `proveMs` | leaf, fold, wrap | Prove time |
| `downloadBytes`, `downloadMs`, `pollGapMs` | remote | Proof download; time from job end to the client seeing it (server clock) |
| `inspectMs` | remote with local inspect | Local `inspect` of the fetched proof |
| `foldMs`, `verifyMs`, `verifyWaitMs` | fold | Fold excluding verify; verify time; how long the driver waited for it (0 when it overlapped the next fold) |
| `wrapMs`, `verifyMs` | wrap | Wrap excluding verify; verify time |
| `calldataMs` | calldata | Calldata stage |
| `submitMs`, `confirmMs` | settle (live loop) | Hooks only: `stage-report` reads them when a settle event carries them |

| Pipelining (remote zisk) | Behaviour | Off with |
|---|---|---|
| Upload ahead | While block N proves, block N+1's leaf run, framing and upload run, at most one block ahead. Ordering, checks and failure handling are unchanged: block N+1 is still proven, inspected and saved after block N. When block N stops the range, block N+1's leaf run and upload are cancelled; a job it already uploaded stays queued on the server | `--no-pipeline` |
| Fold verify | A fold's remote verify runs while the next fold proves; the fold's tag and event are written when its verify returns, and the last verify overlaps the wrap. A failed verify fails the range as before | `--no-pipeline` or a backend hook |

`z6m_rollup stage-report STORE [--from A --to B]` reads `events.jsonl` and prints one markdown row per stage (witness fetch, local execute, framing, upload, server queue, gpu lock, start, server pre-execute, server execute, prove, download, poll gap, inspect, fold, fold gpu lock, fold verify, wrap, wrap gpu lock, wrap verify, calldata, submit, confirm) with count, total seconds, mean seconds and share of the summed stage time, for the last run of the range (default: the last range run in the store). For a `--range-job` run, download and inspect come from the `proof_fetch` events, and a closing line gives the server's first-PUT-to-result wall time, the client's, GPU busy card-seconds, the GPU lock wait and the cards used. A witness wait row (inside witness fetch, not summed) and the witness sources follow; stages overlap under pipelining, so the sum can exceed the wall time. A range job with multi-block proofs adds a line with the block proofs, the blocks they cover and the GPU prove seconds per proof and per block.

No `run` event is written when `events.jsonl` cannot be opened, nor after a failed events write on a run that otherwise succeeded.

| PRD FR-TEL-2 field | Driver field |
|---|---|
| Block number | `block` (witness, leaf); `anchorNumber`, `terminalNumber` (fold, wrap, calldata) |
| Hash | `blockHash` |
| Gas used | `gasUsed` (witness, leaf) |
| Timings | `startedAt`, `endedAt`, `durationMs` |
| Sizes | `inputBytes`, `outputBytes`, `witnessBytes` |
| Result | `result`, `error` |
| Hardware id | Not emitted. The slice runs on one machine; the scheduler adds it |

## Restart safety follows from atomic writes and validation on load

| Mechanism | Detail |
|---|---|
| Atomic write | Every artifact is written to a temporary name in its directory, fsynced, renamed, then the directory is fsynced |
| Temporary names | Driver files: `<name>.tmp.<pid>.<seq>`. Proof store files: `<name>.tmp.<pid>`. Leaf stream: `<out>.leaf.tmp.<pid>.<seq>`. `<pid>` is the writing driver, `<seq>` a per-process counter |
| Final artifact last | `facts.json` is removed before a witness is refetched and written last. `calldata.json` is removed before it is regenerated. A job is done only when its final artifact exists and validates |
| Sidecar order | The leaf-tag sidecar `<a>-<b>.driver.json` is removed before its artifact is rewritten and written after it, so a crash never pairs a new artifact with an old tag |
| Validation on load | Each stage table above lists what is checked. A mismatch redoes that stage, and everything built on it re-validates |
| Resume | A rerun on the same store and range skips every job that validates (`result: skipped`) and redoes the rest. The e2e script reruns a finished range and finds all 10 jobs skipped and identical calldata bytes |
| Store lock | One driver per store, an exclusive `flock` on `<store>/driver.lock`. A second one exits 3. Before exiting it has created `<store>` and an empty `driver.lock` and touched nothing else |
| Stale temp sweep | At start, every file under `<store>/<chain>` whose name contains `.tmp.<pid>` is removed unless `<pid>` is another live process. The driver's own pid counts as stale (nothing of this run exists yet). A name without a parseable pid is removed |
| Failed run | Every non-zero exit after the lock is taken drops the range's outputs (table below), so a failed range never leaves submittable output |
| Event write errors | A short or failed write to `events.jsonl` prints an error and the run exits 1 with its outputs dropped |
| Reorgs | Under `--rpc`, cached witnesses are checked against the node's canonical chain before reuse (next section). The file source cannot detect reorgs |

| Exit after the lock | Outputs dropped | `run` event |
|---|---|---|
| Witness, leaf, fold, wrap or calldata failure; stop signal; canonical chain not confirmable | Yes | `stopped`, `error`, `removedOutputs` |
| Uncaught exception during the run | Yes | `stopped`, `error` `exception: ...`, `removedOutputs` |
| Backend cannot be constructed (library use; the CLI validates the name first) | Yes | `stopped`, exit 2 |
| `events.jsonl` cannot be opened | Yes | None: nothing can be written |
| Events write error on an otherwise successful run | Yes | None after the failed write |
| Store locked (exit 3) | No: nothing is touched | None |

| Dropped output | Path |
|---|---|
| `calldata.json` | `<store>/<chain>/ranges/<from>-<to>/calldata.json` |
| `anchor.json` | `<store>/<chain>/ranges/<from>-<to>/anchor.json` |
| Proof store calldata copy | `<store>/<chain>/<backend>/calldata/<from-1>-<to>.json`, with its sidecar. `removedOutputs` lists it as `<backend>/calldata/<from-1>-<to>.json` |

### Cached witnesses are checked for reorgs under --rpc

Before any witness is reused, the driver splits the cached blocks of the range into segments of consecutive blocks (an uncached block is a hole). It fetches the canonical header of the top block of each segment, one call per segment, serially (the number of segments is bounded by the 10000-block range cap), and of block `<from>-1` only when a segment reaches `<from>`. In a segment, the top block is kept if it has the canonical hash, and each block below it is kept while it chains (its hash is the `parentHash` its successor names). The segment that starts at `<from>` must also name the canonical `<from>-1`. Cached blocks that do not chain are dropped with a `reorg_detected` warning naming them; a hole alone drops nothing and warns about nothing. Leaves, folds, wrap and calldata are not removed: they validate by content hash on load, so they are redone exactly when a refetched witness differs.

If any header cannot be fetched, the driver deletes nothing and fails the run: error `cannot confirm the canonical chain: ...`, exit 1, `run` event `stopped`. The cache is neither confirmed nor disproved, so a later run with a reachable node can still use it.

### A stop signal ends the run through the failure path

SIGINT, SIGTERM and SIGHUP set a stop flag and kill the leaf's process group. A signal that was ignored when the driver started (`nohup`, background jobs) stays ignored and gets no handler. No further witness, leaf or fold starts, the interrupted job is recorded with result `interrupted`, and the run ends as a failure with error `interrupted` and exit code 128 + signal, the shell convention, so callers can tell a stop from a failed block. The leaf child also carries a parent-death signal, so killing the driver with SIGKILL kills the direct leaf child (not necessarily its descendants), and the store lock is released with the process.

## A block that cannot be proven stops the range

| Case | Result |
|---|---|
| Witness fetch fails for block `k` | Blocks before `k` still get their leaves; no fold, wrap or calldata; exit 1 |
| Leaf executor fails, times out, writes a bad stream, proves another block, or the first block's anchor differs from its parent header | `leaf` event `not_provable`, no later block is folded past it; exit 1 |
| Backend error in leaf, fold, wrap or calldata, or backend publics differing from the stream | Event `failed`, exit 1 |

The `error` of a `not_provable` event holds the reason only: `<kind>: <message>` plus ` | <captured leaf output>` when there is any, or the mismatch text. The line `block <k> stops the range (<result>): <reason>` is printed on stderr only; a witness failure prints `block <k> stops the range (witness): <reason>`.

### Flag defaults are fixed by the CLI

| Flag | Default | Range |
|---|---|---|
| `--backend` | `mock` | `mock`, `zisk` |
| `--rpc-concurrency` | 4 (node and RPC sources) | 1 to 4; the file source always uses 1 |
| `--node` | `http://127.0.0.1:18572` | `http://host:port`, no TLS |
| `--leaf-timeout` | 600 s | 1 to 31,536,000 s (one year) |
| `--stop-after` | `calldata` | `leaf`, `calldata` |
| `--prover-url` | none (local ZisK tools) | `http://HOST:PORT`, loopback only unless `--prover-url-allow-remote`; needs `--backend zisk` |
| `--prover-poll-ms` | 2000 | Job status poll interval |
| `--prover` | `zisk` | Prover on the server, `zisk`; sent as `prover=` on `/v1/leaf`; job events and manifests carry it as `prover`. The driver cannot drive Airbender (it needs the ZisK keys at connect); Airbender is reached through the HTTP API only (`proving_api.md`) |
| `--range-job` | off | Streams the range to the server as one range job (`proving_api.md` "A range job streams blocks"); needs `--backend zisk --prover-url`, not with `--stop-after leaf`; the server may prove several blocks in one block proof, then the `leaf` event is per block proof with `firstBlock`, `lastBlock`, `blocks` and `block` the last block (`proving_api.md` "Several pending blocks of a range prove as one block proof") |
| `--prover-url-allow-remote` | off | Accepts a non-loopback `--prover-url`; the `Host` header stays `127.0.0.1:PORT` |
| `--prover-max-proof-mib` | 64 | 1 to 4096; cap on a downloaded proof |
| `--remote-no-local-inspect` | off | Skips the local `inspect` of fetched proofs (on when `--zisk-host` is given or `z6m_prover_zisk` is on `PATH`) |
| Range length | none | `<from>` at least 1, `<to>` at least `<from>`, at most 10000 blocks |

Remote mode (`--prover-url`) and its HTTP contract: `proving_api.md`.

### Exit codes cover every usage cause

| Exit code | Meaning |
|---|---|
| 0 | Range done, `calldata.json` and `anchor.json` written |
| 1 | Range not completed: a witness, leaf, fold, wrap or calldata failure, an uncaught exception, an `events.jsonl` open or write error, an RPC source that cannot start (bad URL), canonical headers that cannot be fetched for the reorg check. The `zisk` backend exits 1 at the first leaf (`failed`, "not available") |
| 2 | Usage error before any work: unknown, incomplete or repeated flag (except `--leaf-arg`); missing `--chain`, `--from`, `--to`, `--store` or `--leaf-cmd`; `--chain` other than `chiado` or `gnosis`; unparsable `--from` or `--to`; `from` of 0 or above `to`; more than 10000 blocks; `--backend` other than `mock` or `zisk`; both or neither of `--rpc` and `--witness-dir`; missing or malformed keys without `--test-keys`; `--witness-generator` not a file; `--leaf-cmd` not an executable regular file and not a command on `PATH` (checked before the lock and any fetch); `--leaf-timeout` unparsable, 0 or above one year; `--rpc-concurrency` outside 1 to 4; `--stop-after` other than `leaf` or `calldata`; a fake-leaf flag in `--leaf-arg` without `--allow-fake-leaf`. The library entry point also returns 2 when the backend cannot be constructed |
| 3 | Store locked by another `z6m_rollup` |
| 128 + signal | Range not completed because of a stop signal: 130 for SIGINT, 143 for SIGTERM, 129 for SIGHUP. The first signal counts, also when an exception ends the run. A run that finished before the signal still exits 0 |

## The tip-following scheduler reuses the driver parts

| Part | Scheduler use |
|---|---|
| `WitnessSource` interface and sources | Reused; a node source implements it |
| `LeafExecutor` contract and the external command | Reused; the real leaf is one more executable |
| `ProofBackend`, mock, ZisK backend | Reused |
| Proof store layout and atomic writes | Reused |
| Event schema | Reused, extended with hardware id |
| Fold rule and tree builder | Reused; the scheduler picks the tree shape (`docs/rollup/aggregator.md`) |
| Range CLI loop (`--from`, `--to`) | Replaced by a continuous scheduler that follows the head |
| Aggregation size `n` and reorg depth policy | New: decided after M1 timing data (PRD question 5) |
| Single store, one lock | Replaced by multi-machine stores and a job queue |
| JSON event file | Supplemented by Prometheus metrics (FR-TEL-1) |

## The chain is chosen by `--chain`

| Item | Chiado | Gnosis |
|---|---|---|
| `--chain` | `chiado` | `gnosis` |
| Chain id (stream slots 1..2, store directory, leaf `--chain-id`) | 10200 | 100 |
| Default z6m_node (`--node`) | `http://127.0.0.1:18572` | `http://127.0.0.1:28572` |
| Default Erigon (`--rpc`) | `http://127.0.0.1:18545` | `http://127.0.0.1:28545` |

The driver requires `--chain`; `e2e_anvil.sh` defaults to Chiado. One fold circuit and one leaf guest serve both chains. The defaults live in `rollup/driver/chain_defaults.hpp`.

## Measured numbers come from the Chiado node and the e2e run

All runs: fake leaf, mock backend, circuit cross-check on, release build, one machine, Erigon on loopback. The timing ranges start about 200 blocks below the head, so witnesses are inside the node's window. The e2e script scans the 1500 blocks ending at `LATEST-100` (that is `LATEST-100-1500+1` to `LATEST-100`) and picks the window with the most transactions.

| Measurement | Value |
|---|---|
| RPC fetch per block, 1 connection | 15 ms median, 24 ms for the first (cold) block; 8 blocks of about 271 KB witness JSON and 151 KB MFBD (the last block 380 KB and 212 KB) |
| RPC fetch per block, 4 in flight | 20 to 25 ms each |
| 8-block range, RPC, 1 connection | 0.34 s wall (`run` event 346 ms) |
| 8-block range, RPC, 4 in flight | 0.26 s wall (`run` event 260 ms) |
| 8-block range, file source | 0.32 s wall (`run` event 319 ms) |
| Rerun of the finished 8-block range | 6 ms; all 25 jobs skipped |
| Mean job time, 8-block range | Leaf 15 ms (includes spawning the fake leaf), fold 9 ms (7 folds), wrap 6 ms, calldata 8 ms |
| `submitRange` gas, mock verifier, anvil | About 67.2k with `proof` as `bytes` (67,230 to 67,242 in the offline e2e run, 67,240 in `contracts/script/anvil_demo.sh`); about 68.8k before, with `uint256[24]` |
| `submitRange` gas, real pilfflonk verify (blake3) | Roughly 0.45M to 0.5M. An estimate, not a measurement: 304k verify execution, 3.2k adapter, about 115k for 7.3 KB of calldata, plus the settlement logic (`docs/rollup/wrapper.md`, section on one real verify) |
| e2e script wall time | 7.1 s live, 6.3 s offline, including a 1500-block scan, anvil start, two deployments and the negative cases |

Gas is independent of the number of blocks because one range is one wrap and one verify. The first real-proof figures come with the ZisK leaf and wrapper on the GPU machine.

## The slice has seven known limits

| Limit | Detail |
|---|---|
| Fake leaf proves nothing | A fake-tagged run is a pipeline test only |
| One range, one process | No scheduler and no multi-machine work. Reorgs are detected only for cached witnesses under `--rpc` (anchored at the highest cached block), not during a run |
| Real proofs never run | The `zisk` backend has run only against the fake toolchain (`e2e_anvil.sh` with `BACKEND=zisk`). The GPU run is `live_proving.md` |
| Chain | `--chain chiado` or `gnosis`; no `eth_chainId` check of an explicit `--rpc` or `--node` endpoint |
| Range size | At most 10000 blocks per run |
| Leaf and fold are sequential | Only witness fetching is concurrent |
| Descendants of a leaf after SIGKILL | Only the direct leaf child dies with the driver |
