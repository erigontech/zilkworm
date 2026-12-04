# The aggregator folds n leaves into one range proof

How single-block proofs become one range proof. Public values layout: `docs/rollup/public_inputs.md`. Circuit and commands: `rollup/circuits/README.md`. Upstream citations use `path@v1.3.2-alpha:lines`.

## Each submission is n leaves, n-1 folds and one wrap

| Stage | Count | Output |
|---|---|---|
| Leaf | n | One VadcopFinal proof per block, `terminalNumber = anchorNumber + 1` |
| Fold | n-1 | One Recurser proof per binary fold (any tree over n leaves has n-1 folds) |
| Wrap | 1 (the "+1") | One PLONK proof over BN254, see `docs/rollup/wrapper.md` |
| Settlement | 1 | One `submitRange` call, see `docs/rollup/settlement.md` |

Folding runs inside the ZisK Recurser, outside the zkVM. The circuit is `AggregatePublics` in `rollup/circuits/aggregate_publics.circom`. For n = 1 the leaf is wrapped directly and `isAggregate` is false.

## The fold rule is one table

| Step | Rule |
|---|---|
| Input validity | `schema` and `chainId` constants, padding zero, slots below `2^32`, `anchorNumber < terminalNumber` |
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

## Tree shape trades latency against parallelism

| Shape | Fold depth | Parallel folds | Use |
|---|---|---|---|
| Balanced | ceil(log2 n) | Up to n/2 at the first level | Proving a backlog across several GPUs |
| Left-deep | n-1 | 1 | Streaming: fold each new leaf into the running aggregate as it arrives |
| Mixed | Between the two | Between the two | Balanced inside a batch, left-deep across batches |

After the last leaf is proven, a left-deep tree has one fold left. A balanced tree has up to ceil(log2 n) folds left. Timings are not measured yet (PRD question 5, decided after M1 data).

## Aggregates of aggregates need one recurser VK

| Rule | Source |
|---|---|
| Two fold inputs must share one recurser VK; the circuit rejects a mismatch | `recurser/templates/aggregator.circom.tera@v1.3.2-alpha:214-217` |
| Fold output carries the VK of a fold input; two leaf inputs use the free `rootCRecurserAgg` input | `recurser/templates/aggregator.circom.tera@v1.3.2-alpha:219-235` |
| Catch-up after downtime folds existing aggregates | Same `aggregate` command with fold proofs as `--proof-a` and `--proof-b` |
| The allow-list covers leaves only | Folds are exempt, so an aggregate is accepted as an input without being listed |

A fold produced by a different recurser would bypass the leaf allow-list. Only the final-verifier pin stops it (`examples/recurser/l2/README.md@v1.3.2-alpha:147-158`). The contract pins `programVK = rootC = recurserVK` for every aggregate (`contracts/src/GnosisRangeVerifier.sol`, `submitRange`).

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
| Allow-list | `programs` in `rollup/circuits/aggregations/gnosis_chiado.toml` |
| Commitment | The leaf VKs are circuit constants, part of `recurser_id`, hence of the recurser VK |
| New leaf build | New leaf VK, new recurser VK, new `GnosisRangeVerifier` deployment |
| Empty list | An empty or absent `programs` makes the recurser accept leaves from any program (`ziskbuild/src/aggregation.rs@v1.3.2-alpha:11-15`; scaffold gate `{% if n_programs > 0 %}` in `recurser/templates/aggregator.circom.tera@v1.3.2-alpha:8,21,85`) |
| Required list | Exactly one entry, the leaf program whose VK is the contract's `leafProgramVK` |
| Current state | The entry is `gnosis_chiado_leaf_PLACEHOLDER` until the rollup leaf guest exists (the ZisK guest refuses `Z6M_ROLLUP` builds until its output layout is defined); setup fails until it is replaced |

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
