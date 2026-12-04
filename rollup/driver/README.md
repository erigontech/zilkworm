# The rollup driver library serves witnesses and runs the slice

`zilk_rollup_driver` (static) holds the witness sources; `zilk_rollup_slice` holds the driver loop and the `z6m_rollup` CLI. Design record: `docs/rollup/driver.md`.

## The chain is chosen by `--chain`

| Item | Behaviour |
|---|---|
| Names | `--chain` is required: `--chain chiado` (10200, default endpoints `127.0.0.1:18545` and `127.0.0.1:18572`) or `--chain gnosis` (100, `127.0.0.1:28545` and `127.0.0.1:28572`); anything else exits 2 |
| Effect | Chain id in every stream, store directory `<store>/<chain id>/`, `--chain-id` passed to the leaf, fold checks and calldata |
| Fold circuit | The one circuit serves both chains; `--witness-generator` cross-checks every fold whichever chain |
| Defaults | `--node` and `--rpc` default per chain (`rollup/driver/chain_defaults.hpp`) |
| Witness network | A JSON witness (RPC or witness directory) gets `fork` set to the chain name before conversion, so the MFBD names the network the rollup guest selects its config by; a witness naming another network fails the block. Node MFBDs are labelled by `z6m_node` and pass unchanged |

## The library has one file per concern

| File | Content |
|---|---|
| `witness_source.hpp` | `WitnessSource` (`fetch(number)`, `header(number)`, `tracks_canonical_chain()`), `BlockWitness`, `BlockFacts`, `WitnessError` (kind plus message) |
| `shaping.{hpp,cpp}` | Probe-equivalent shaping, header facts, MFBD conversion; shared by every JSON source |
| `node_source.{hpp,cpp}` | `NodeWitnessSource` (default): `z6m_getWitness` on `z6m_node`, MFBD only, facts from the MFBD; `mfbd_facts()` |
| `rpc_source.{hpp,cpp}` | `RpcWitnessSource`: Erigon JSON-RPC, retries, 4-in-flight cap, `fetch_range` |
| `rpc_transport.hpp`, `http_transport.cpp` | `RpcTransport` seam and the HTTP implementation |
| `file_source.{hpp,cpp}` | `FileWitnessSource` over an L4-style samples directory (layouts in `docs/rollup/driver.md`) |
| `driver.{hpp,cpp}`, `z6m_rollup.cpp` | Driver loop, CLI, events, store |

## The design decisions are fixed

| Item | Decision | Reason |
|---|---|---|
| HTTP client | Option (a): compile `zilk_core/node/http_client.cpp` into the library | Its only project include is `host_types.hpp` (header-only use here), so no `zilk_node` link; no new dependency |
| MFBD conversion | Link `z6m_json_witness_to_mfbd` (target `silkworm_dev`, in a link group with `silkworm_core`, `silkworm_types_zz`) | Builds in the `ZILK_ROLLUP_BACKEND` configuration without `ZILK_HOST_EXEC`; no subprocess |
| Node source | A `WitnessSource` that fills `mfbd`, leaves `witness_json` empty, takes facts from the MFBD's own block RLP and implements `header(n)` from the MFBD's ancestors | The driver reads facts and `mfbd`, `witness_json` only for the leaf's `--witness-json`, and `header(<from>-1)` for the first anchor |
| Errors | `WitnessErrorKind` mirrors the probe exit codes; `WitnessError` derives from `rollup::Error` | Only `unreachable` is retried |
| HTTP status | `HttpClient` maps every non-200 to `unreachable` (the probe used curl without `-f`) | Erigon answers JSON-RPC errors with HTTP 200 |

## The tests read one samples variable

`rollup_driver.tests` and `rollup_leaf.tests` need `-DZILK_ROLLUP_SAMPLES_DIR=<L4/samples>` (or env `ROLLUP_SAMPLES_DIR`); they fail with that hint when unset. `[rpc]` uses `ZILK_ROLLUP_RPC_URL` or env `ROLLUP_RPC_URL`, and its tests skip when that URL is unreachable.

## The CLI is hardened

| Item | Behaviour |
|---|---|
| Flags | Explicit allow-list; an unknown flag or a repeated flag (except `--leaf-arg`) exits 2 |
| ZisK backend | `--backend zisk` takes the ZisK flags of `rollup/backend/README.md` and keys from `--keys-json` or the three key flags; `--test-keys` exits 2, as does a missing `--leaf-elf`, or a missing `--aggregation-toml` for a range of more than one block. Each leaf job writes the framed guest input `jobs/block/<n>/zisk.input` and proves it with `--leaf-elf`; the proved publics must equal the leaf stream |
| Fake leaf | `--leaf-arg` carrying `--fake-leaf-...` exits 2 unless `--allow-fake-leaf` is given; with it, a duplicate is dropped and the driver adds the flag once |
| Range cap | More than 10000 blocks (`kMaxRangeBlocks`) exits 2 before any allocation |
| Exceptions | An uncaught `std::exception` after the lock drops the outputs, emits a `stopped` `run` event and exits 1 |
| File descriptors | The leaf is forked and every fd above 2 is made close-on-exec before exec, so it inherits none (lock, events, artifacts, RPC sockets, proof store files) |
| Stop signals | SIGINT, SIGTERM, SIGHUP (not when ignored at start) kill the leaf's process group and end the run as a failure; SIGKILL of the driver kills the direct leaf child |
| First anchor | The first leaf's anchor (number, hash, state root) must equal the parent header of its block |
| Reorgs | Under `--rpc`, cached witnesses are checked before reuse against the canonical header of the top block of each run of cached blocks (one serial call per run, bounded by the 10000-block cap) and of `<from>-1` when a run reaches it; an unanswered check fails the run without deleting anything; the file source cannot detect reorgs |
| Leaf binding | `leaf.json` records `streamSha256`, `witnessSha256` and `mfbdSha256`; any mismatch redoes the leaf |
| Failed run | Every non-zero exit after the lock drops the range's `calldata.json`, `anchor.json` and the proof store calldata copy. The `run` event lists them in `removedOutputs`, except when `events.jsonl` cannot be opened or written |
| Events write | A short or failed write to `events.jsonl` prints an error and the run exits 1; a torn last line is closed with a newline first |

## Job events carry the tool, proof size, prove time and host

| Field | Events | Meaning |
|---|---|---|
| `tool` | leaf, fold, wrap, calldata | `mock`, `fake`, or `cargo-zisk <version>` (1.4.0-alpha by default) |
| `proofBytes` | same, done and skipped | Size of the stage's proof file from the artifact manifest (leaf: the proof, not the 256-byte stream in `outputBytes`; calldata: the wrapped proof) |
| `proveMs` | leaf, fold, wrap, done and skipped | Wall time of the proving command(s) from the manifest; absent on calldata; `durationMs` stays the whole job |
| `hardwareId` | every event after backend start | `host:<hostname>/gpu:<model>x<count>/cuda:<ver>` (mixed GPUs: `<modelA>x<n>+<modelB>x<m>`; no CUDA version: `cuda:unknown`) or `host:<hostname>/cpu:<model>` |

Each run writes `<store>/hardware.json`: `{hostname, cpuModel, cpuCores, memGiB, gpus:[{model, memMiB, driver}], cuda, zisk}` from `/proc/cpuinfo`, `/proc/meminfo` and `nvidia-smi` when on `PATH` (exit 0 required, 10 s limit, logs under `<chain>/work/hardware/`); `zisk` is the backend tool.

## The warning event marks a skipped cross-check

Without `--witness-generator` the fold circuit cross-check is skipped. The driver prints a stderr line and appends one event before any job (`reorg_detected` warnings use the same shape):

```json
{"event":"warning","kind":"run","result":"warning","code":"no_witness_generator","message":"circuit cross-check of folds is skipped","chainId":10200,"from":1,"to":2,"backend":"mock","leaf":"fake","startedAt":"...","endedAt":"...","durationMs":0}
```
