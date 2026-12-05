# The aggregator folds block proofs into one range proof

How block proofs (one or several blocks each) become one range proof. Public values layout: `docs/rollup/public_inputs.md`. Circuit and commands: `rollup/circuits/README.md`. Pinned ZisK version: `v1.4.0-alpha` (`docs/rollup/wrapper.md`). Citations written `path@v1.4.0-alpha:lines` were re-read at that tag; those written `path@v1.3.2-alpha:lines` were not re-checked at 1.4.

## Each submission is p block proofs, p-1 folds and one wrap

A range of n blocks is covered by p block proofs, 1 <= p <= n. Each block proof (a leaf of the fold tree) covers K consecutive blocks, 1 <= K <= `kRollupMaxBlocks` (64), so n = the sum of the K of its p proofs. The proving service picks K per proof (`docs/rollup/proving_api.md`, "Several pending blocks of a range prove as one block proof"); n stays the settlement range size.

| Stage | Count | Output |
|---|---|---|
| Block proof (leaf) | p | One VadcopFinal proof per run of K blocks, `terminalNumber = anchorNumber + K` |
| Fold | p-1 | One Recurser proof per binary fold (any tree over p leaves has p-1 folds) |
| Wrap | 1 (the "+1") | One pilfflonk proof over BN254, see `docs/rollup/wrapper.md` |
| Settlement | 1 | One `submitRange` call, see `docs/rollup/settlement.md` |

Folding runs inside the ZisK Recurser, outside the zkVM. The circuit is `AggregatePublics` in `rollup/circuits/aggregate_publics.circom`. For p = 1 the block proof is wrapped directly and `isAggregate` is false, whatever its K (one block proof of all 10 blocks is one proof and one wrap, no fold).

## The fold rule is one table

| Step | Rule |
|---|---|
| Input validity | `schema` constant, padding zero, slots below `2^32`, `anchorNumber < terminalNumber`; both inputs carry the same `chainId`, which passes to the output (one circuit for every chain) |
| Link | `a.terminal == b.anchor` for number, hash and state root |
| Output | Anchor triple from `a`, terminal triple from `b` |

The full rule is in `docs/rollup/public_inputs.md` (Fold rule). The constraints and the 2634 non-linear constraint count are in `rollup/circuits/README.md`.

## Folds are binary and order-sensitive

| Input | Meaning |
|---|---|
| `a` | The older range |
| `b` | The newer range |

Swapping `a` and `b` fails the link or the order check (vectors `reversed_order`, `gap`).

| Property | Evidence |
|---|---|
| Any tree over a contiguous sequence gives the same output | Associativity vectors `(L1+L2)+L3`, `L1+(L2+L3)`, `(L1+L2)+(L3+L4)`, `((L1+L2)+(L3+L4))+L5` in `rollup/vectors/public_values_v1.json`, run by `rollup/circuits/test/run_vectors.sh` and `contracts/test/GnosisRangeVerifier.t.sol` |
| The output never depends on tree shape | The output copies the anchor of the first leaf and the terminal of the last leaf |

## Block proofs of several blocks need no circuit or contract change

| Component | Why K > 1 is accepted as is | Evidence |
|---|---|---|
| Fold circuit | Input validity is `anchorNumber < terminalNumber` (strict) and the link `a.terminal == b.anchor`; no input has to span one block, and fold outputs already feed later folds with spans over 1 | `AggregatePublics`, vectors `(L1+L2)+L3` and the range sweep |
| Recurser VK and allow-list | One entry, the block proof program; K does not change the program, only the ELF build does | `gnosis.toml`, `check_config.sh` |
| `GnosisRangeVerifier.submitRange` | Checks anchor equals the stored terminal, `terminalNumber > anchorNumber`, then the proof with the leaf keys (`isAggregate` false) or the recurser keys (true); it never reads the number of blocks | `contracts/src/GnosisRangeVerifier.sol` |
| Public values | Anchor of the first block's parent, terminal of the last block, one schema; a K-block proof and the fold of its K single-block proofs have the same public values | `public_inputs.md`, "Multi-block input" |

The multi-block guest is a new ELF, so its keys change; nothing else in the aggregation path does.

| Key | Multi-block ELF (sha256 `6026c8a3437308c621d94866d53ef947fec90d1f59e09bb64a6c3a412461ef6b`) |
|---|---|
| `leafProgramVK` | `0x276e7b9a552759d729b2a92b8a1dbbc79d33cb8f19c831eaf1c0c6d601f9d0f6` |
| `leafRootC` | `0xedf3a1f810d95764e99c0db7affc52918f3bbc7444f222891d1675897a63cb2d` |
| `recurserVK` | `0x3ac9ab65b4e37a7c477a3535aaef50f7dce893d1995d365e07dd00407a0b6fc8` |
| `pilfflonkVk` | `0xf5fa4273a47771d2631184b7cdcc87001827bba3eb515c8a8499af1443b38836` |

Measured (MB S2, one card, resident prover): a block proof costs about 6.1 s plus 0.123 s per million steps, so K = 10 takes 20 s against 8 s for K = 1.

## Tree shape trades latency against parallelism

| Shape | Fold depth | Parallel folds | Use |
|---|---|---|---|
| Balanced | ceil(log2 n) | Up to n/2 at the first level | Proving a backlog across several GPUs |
| Left-deep | n-1 | 1 | Streaming: fold each new leaf into the running aggregate as it arrives |
| Mixed | Between the two | Between the two | Balanced inside a batch, left-deep across batches |

After the last block proof is done, a left-deep tree has one fold left. A balanced tree has up to ceil(log2 p) folds left. The service folds a binary counter over the block proofs that cannot change shape (`proving_api.md`).

## Aggregates of aggregates need one recurser VK

| Rule | Source |
|---|---|
| Two fold inputs must share one recurser VK; the circuit rejects a mismatch | `recurser/templates/aggregator.circom.tera@v1.4.0-alpha:241-245` |
| Fold output carries the VK of a fold input; two leaf inputs use the free `rootCRecurserAgg` input | `recurser/templates/aggregator.circom.tera@v1.4.0-alpha:247-262` |
| Catch-up after downtime folds existing aggregates | Same `aggregate` command with fold proofs as `--proof-a` and `--proof-b` |
| The allow-list covers leaves only | Folds are exempt, so an aggregate is accepted as an input without being listed |

A fold produced by a different recurser would bypass the leaf allow-list. Only the final-verifier pin stops it (`examples/recurser/l2/README.md@v1.3.2-alpha:147-158`; the file changed at 1.4, lines unchecked). The contract pins `programVK = rootC = recurserVK` for every aggregate (`contracts/src/GnosisRangeVerifier.sol`, `submitRange`).

## Scheduler parameters are fixed later

| Parameter | Meaning | Slice value |
|---|---|---|
| `n` | Leaves per submission | Chosen after M1 timing data |
| Reorg depth | Only blocks this far behind the head are proven | Configurable, prove behind it |
| Initial anchor | Block before the first proven block | Constructor argument of `GnosisRangeVerifier` |

| Bound | Value |
|---|---|
| EIP-2935 window | 8191 blocks. Inner hashes of a range stay provable only if `n` is below the window |
| Gas per L1 call | Independent of n (one wrap, one verify), so `n` trades latency for L1 transactions |

## Two fields stay out of the publics

| Field | Reason | Where it lives |
|---|---|---|
| `gas_used` | No consumer on chain | Off-chain job record |
| `blockHashesRoot` | Each inner hash is provable from `terminalStateRoot` | EIP-2935 history storage |

The EIP-2935 history contract keeps the last 8191 block hashes in a ring buffer. The address is `0x0000F90827F1C53a10cb7A02335B175320002935`. The slot of block `k` is `k % 8191`, and the value is the hash of block `k`. A reader proves the storage slot against `terminalStateRoot` with a Merkle proof. Constants and slot formula are from EIP-2935 (Specification table: `HISTORY_SERVE_WINDOW` 8191, `HISTORY_STORAGE_ADDRESS`; Block hash history contract, `set`: slot `(block.number-1) % HISTORY_SERVE_WINDOW`). Chiado deploys the predeploy with Prague; EIP-2935 history storage must be confirmed against a Chiado state proof of the 2935 address before the claim is used.

## The leaf allow-list is baked into the recurser VK

| Item | Detail |
|---|---|
| Allow-list | `programs` in `rollup/circuits/aggregations/gnosis.toml` |
| Commitment | The leaf VKs are circuit constants, part of `recurser_id`, hence of the recurser VK |
| New leaf build | New leaf VK, new recurser VK, new `GnosisRangeVerifier` deployment |
| Empty list | 1.4 refuses an empty or absent `programs` unless `any-program = true` is set; both together are an error too (`ziskbuild/src/aggregation.rs@v1.4.0-alpha:10-18,197-207`). Scaffold gate `{% if n_programs > 0 %}` in `recurser/templates/aggregator.circom.tera@v1.4.0-alpha:8,24,88`. Never set `any-program` |
| Required list | Exactly one entry, the leaf program whose VK is the contract's `leafProgramVK` |
| Current state | The entry is `z6m_gnosis_leaf`, the bin target of `rollup/circuits/Cargo.toml`; `check_config.sh` passes. The VK behind it is not derived yet, see the next section |

## The recurser finds the leaf ELF by bin target name

| Fact | Detail |
|---|---|
| Entry meaning | A bin target name in the guest workspace, not a package name and not a VK (`ziskbuild/src/aggregation.rs@v1.3.2-alpha:177-230`, unchecked at 1.4; `build.rs` `generate_elf_paths`) |
| Workspace | The directory two levels above the TOML (`cli/src/commands/user/recurser_common.rs@v1.4.0-alpha:17-33`). Here that is `rollup/circuits/`, which holds `Cargo.toml` (one stub bin, `leaf_stub/main.rs`), `aggregations/gnosis.toml` and `aggregate_publics.circom`, so no copy step is needed |
| ELF path | `<cargo target dir>/elf/riscv64ima-zisk-zkvm-elf/<release or debug>/z6m_gnosis_leaf`; release is tried first. The target dir comes from `cargo metadata` (honours `CARGO_TARGET_DIR`) |
| Our ELF | The C++ rollup ELF is not built by cargo. `rollup/circuits/stage_leaf_elf.sh <rollup ELF>` copies it to that path (release) and runs `check_config.sh`. The stub binary is not used |
| Failure modes | Unknown name: `references unknown guest program`; ELF absent: `Failed to read ELF` |
| Profile | The CLI builds the name map for release and falls back to debug only when that `cargo metadata` call fails; it never checks that the release file exists, so a missing release ELF is an error, not a debug pick (`recurser_common.rs@v1.4.0-alpha:24-30`). Per-entry release-then-debug fallback exists only in the `build.rs` path |
| Rust stub | Unavoidable: the resolver needs a cargo package with a bin target. Stage the ELF after any cargo build in `rollup/circuits/`, which would write the stub to the same path |
| Not checked here | The resolver itself needs `cargo-zisk` (not installable here); the layout is read from the 1.3.2 source (the resolver function is re-read at 1.4) and `cargo metadata` on the stub manifest lists exactly one bin, `z6m_gnosis_leaf` |

## The leaf program VK is derived on the GPU box

The leaf program is the rollup ELF built by `make z6m_guest_zisk_rollup` (`Z6M_ROLLUP=ON`, no `Z6M_CHAIN`): one ELF for Chiado and Gnosis, the chain comes from its input. Its sha256 was `2f20d4a807a0a99ff203d61f05cd283e84a1dd82a9221377ddc7f82f155a0a5b` with evmone `80f227e02` on the 1.3.2 memory map; the 1.4 ELF (ROM at `0x9000_0000`, input at `0x1000_0000`) is a new file with a new VK. Any other ELF is another program with another VK.

| Item | Detail |
|---|---|
| Definition | The Merkle root of the ROM trace of the ELF (4 Goldilocks limbs); the hash family and blowup come from the proving key (`rom-setup/src/rom_merkle.rs@v1.4.0-alpha:65-110`, unchanged from 1.3.2). The VK differs per hash family (blake3 or poseidon1) |
| Command | `cargo-zisk setup -e <rollup ELF> [-k <proving key dir>]`; it caches ROM and verkey and prints the program name and the ELF blake3, not the VK. `z6m_prover_zisk --elf <rollup ELF> setup` (`--elf` is a top-level flag, `setup --elf` is rejected) prints `program VK` (4 decimal u64 limbs) and works without a rebuild |
| Inputs | A ZisK 1.4.0-alpha proving key directory of the chosen family (default `~/.zisk/provingKey`, from `ziskup --provingkey`), metadata files at least; no GPU needed for this step |
| Cache | `$ZISK_CACHE_DIR`, else `$ZISK_HOME/cache`, else `~/.zisk/cache`, file `<blake3(elf)>_..._.verkey.bin`; the recurser setup reads it. Clear it after upgrading ZisK (`cargo-zisk utils clean-cache -a`) |
| Cross-check | `cargo-zisk-dev export-solidity-calldata -p <snark.proof>` prints `programVK` from any pilfflonk proof of the leaf |
| Encoding | `bytes32`: 4 u64 big-endian, limb 0 first |
| Cannot run here | No `cargo-zisk`, `cargo-zisk-dev` or `ziskup` on `PATH`, no `~/.zisk`, no proving key. `z6m_prover_zisk setup` with `ZISK_HOME` pointing at an empty directory fails with `Error: ZisK proving key not found at <ZISK_HOME>/provingKey` (`src/service.rs:244`). Log: `temp/runtime/gnosis/M3/logs/B/20_vk_evidence.log` and `21_vk_setup_attempt.log` |

| Step on the GPU box | Command |
|---|---|
| Stage the ELF | `rollup/circuits/stage_leaf_elf.sh prover/guest_zisk/build-rollup/z6m_guest.elf` |
| Leaf VK | `cargo-zisk setup -e prover/guest_zisk/build-rollup/z6m_guest.elf` |
| Recurser | `cargo-zisk setup --aggregation rollup/circuits/aggregations/gnosis.toml` |

| Consumer of the VK | Value |
|---|---|
| `GnosisRangeVerifier` constructor `leafProgramVK_` (`LEAF_VK` in `DeployAndSubmit.s.sol`) | The leaf VK as `bytes32` |
| Driver `--leaf-vk` (and backend CLI) | Same 32 bytes as hex; `--test-keys` stays test-only |
| Recurser allow-list | Not typed in: the VK is derived from the staged ELF through the bin target name, then baked into the recurser circuit; settlement check 8 compares it with `leafProgramVK` |
| `e2e_anvil.sh` | Uses the shared example keys; the mock verifier checks the digest only, so the leaf VK is not exercised there |

## An empty allow-list lets any guest be folded

| Fact | Consequence |
|---|---|
| With no allow-list, any valid VadcopFinal leaf is accepted | Anyone can prove a guest that prints GNV1 publics, fold it, and have the fold accepted under `recurserVK` |
| The contract pins only the recurser pair for aggregates | The contract cannot tell such a fold from an honest one |
| Folds are exempt from the allow-list | The leaf entry is the only program check on the aggregate path |

The deployment checklist is in `docs/rollup/settlement.md` (Deployment needs nine checks before the first submission). The TOML preflight is `rollup/circuits/aggregations/check_config.sh`.

## Range checks on slots 0..2 and b[3..20] are redundant

About 768 of the 2634 non-linear constraints come from range checks on slots 0..2 and `b[3..20]`. Other constraints already bound those values. They stay as defense in depth.

## Commands live in the circuits README

All setup, prove, aggregate and wrap commands are in `rollup/circuits/README.md` (GPU box setup). The backend wrappers are in `rollup/backend/README.md` (ZisK operations).
