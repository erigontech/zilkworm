# Gnosis Chain as an EEZ rollup (GIP-153)

The demo proves today's Gnosis Chain blocks as a rollup in the EEZ registry on Sepolia, the L1 here. Each Gnosis range that the range prover proves with ZisK and Airbender is forwarded to the registry and accepted 2 of 2. Execution is proved; data and consensus are still Gnosis's own.

## What EEZ is, in short

The Ethereum Economic Zone (EEZ) is a protocol for synchronous composability between Ethereum and the rollups that join it: a call to a contract on another member chain returns its result inside the caller's transaction, resolved against execution tables that a composer prepares in advance. GnosisDAO approved the move of Gnosis Chain into the EEZ as a rollup in [GIP-153](https://forum.gnosis.io/t/gip-153-should-gnosis-chain-transition-into-the-ethereum-economic-zone/12397). The registry used here is EEZ's contract (pinned `eez-rollup0`), deployed on Sepolia for this demo.

| Role | What it is |
|---|---|
| Registry | The contract `EEZ`. It registers each rollup with an id and a root, takes a rollup's batch in `postAndVerifyBatch`, verifies it with the proof systems the rollup selects, then applies the batch's entries |
| Manager | The rollup's policy contract. It lists the allowed proof systems, one verification key each, and the threshold; `checkProofSystemsAndGetVkeys` reverts with `ThresholdNotMet` when a batch lists fewer proof systems than the threshold |
| Proof system | A contract with `verify(proof, publicInputsHash)`. The registry calls it once per listed proof system; a false result or a revert aborts the whole batch |
| Threshold | The least number of proof systems a batch must list; every listed proof must verify. Here 2 of 2 |
| P | For proof system k, `P = keccak256(shared ‖ acc_k)`: `shared` binds the hashes of the batch's entries, its call data and, when bound, the sender; `acc_k` binds the rollup ids and verification keys assigned to k |
| Forwarder | The poster below: it reads each settled range from Sepolia and posts the same public values and proofs to the registry. The range prover itself posts only to the range verifier |

The EEZ page of the dashboard shows this step only: its About notes hold the short form of this file, and "Exactly what the registry checks" there is the table below in words.

## What binds what

| Item | Value |
|---|---|
| Rollup root | `keccak256(abi.encode(uint64 number, bytes32 blockHash, bytes32 stateRoot))` of a Gnosis block |
| Batch | One immediate entry that moves the root from root(anchor) to root(terminal) of one range. No cross-chain calls, no ether, no static entries |
| Data placeholders | No blobs, empty `callData`, no L1 block context (`blockNumber` 0). The data is Gnosis Chain itself, off Sepolia; the registry only binds data commitments |
| Sender | Bound: the batch sets `bindMsgSenderInPublicInput`, and each proof system pins the poster (the EEZ key) in P |
| Proof systems | Two `GnosisEezProofSystem` contracts, one over the `ZiskVerifierAdapter`, one over the `AirbenderVerifierAdapter`, with the same keys as the legs of the range verifier (`GnosisRangeVerifierMulti`) |
| Proof per leg | 256-byte GNV1 public-values frame, one aggregate flag byte, the leg's proof |
| `verify(proof, P)` | Caller is the manager's registry; frame chain id 100; P equals the registry's hash of the one batch above for (rollup id, this system's vkey, root(anchor), root(terminal)) of the frame; the leg proof verifies over the frame |
| Manager | EEZ reference `Rollup`, threshold 2, vkeys = each leg's program key, owner = the EEZ key |
| Re-anchor | When the next range does not start at the current root (range prover jump, poster behind), the owner sets the root to root(anchor) with `setRoot`. Recorded as "anchor not proved" |

A proof pair for one range fits only the batch that moves this rollup's root from that range's anchor to its terminal, in this registry: P carries the rollup id, the vkey and both roots, the proof system checks the caller, and the registry checks the live root before it applies the update. One leg's proof does not pass the other leg's verifier, and the registry needs two distinct proof systems.

## Processes

| Process | Script | Signs |
|---|---|---|
| Poster guard | `poster_guard.py` (`start.sh forwarder`) | nothing; EEZ key as only sender, 0.05 gwei, 0.05 ETH per transaction, stops below 0.005 ETH |
| Deploy | `gnosis_deploy.sh` (manager, registration, both proof systems) | through `forge_launch.sh` |
| Poster | `gnosis_poster.sh` runs `gnosis_eez_poster.py`: reads each `RangeVerified` and its `submitRange` calldata on Sepolia, posts it with `contracts/script/GnosisEez.s.sol` | through `forge_launch.sh` |

The range prover and its settlement to `GnosisRangeVerifierMulti` run unchanged; the poster only reads them.

## Sepolia deployment

| Item | Value |
|---|---|
| Registry | [`0x9598d57a9240247fa6f7da9ea9497c92a11053ed`](https://sepolia.etherscan.io/address/0x9598d57a9240247fa6f7da9ea9497c92a11053ed) |
| Rollup id | 2, registered 2026-12-10 in Sepolia block 12310556, initial root = Gnosis block 49720700 |
| Manager | [`0x4f59073d48f2e7c1378c418e1cbf208b5923c5bf`](https://sepolia.etherscan.io/address/0x4f59073d48f2e7c1378c418e1cbf208b5923c5bf), threshold 2 |
| ZisK proof system | [`0x21964e036dd33937d7ad905ad5051f92767b006c`](https://sepolia.etherscan.io/address/0x21964e036dd33937d7ad905ad5051f92767b006c) |
| Airbender proof system | [`0x673724d4ada93797a8298cf034be65b5dd5e4b7a`](https://sepolia.etherscan.io/address/0x673724d4ada93797a8298cf034be65b5dd5e4b7a) |
| First range accepted 2 of 2 | Gnosis 49720701..49720710, tx [`0x6443245a...d97a`](https://sepolia.etherscan.io/tx/0x6443245a261d31523bbc0f1fed9d03ad0fb1a25f45c728a6bf97d8355937d97a), block 12310565 |
| Gas per range | 4,727,704 through the registry; 4,625,304 for the same range on `GnosisRangeVerifierMulti` |

## What "settled" means

With `settlement_source` set to `eez` in the tracker config, a Gnosis range is settled when the EEZ registry on Sepolia has accepted it 2 of 2 for rollup id 2. "Settled 2 of 2" on Proofs is that acceptance, and the registry transaction is the range's transaction.

| Range state | Meaning |
|---|---|
| Settled | Batch accepted by the registry (`L2ExecutionPerformed` for rollup 2, root = root(terminal) of the range) |
| Confirming | Proved; the standalone verifier may have verified it, the registry has not accepted it yet |
| Proving, posting | As before |

The standalone `GnosisRangeVerifierMulti` posting keeps running as a fallback. Its transaction is a secondary fact in the expanded row (`settlement.standalone`). Setting `settlement_source` to `multi` restores the standalone contract as the settlement. Counts, percentiles and charts follow the setting. The pages start at Gnosis block 49,720,701, the first range of rollup 2.

## Cost and funding

| Path | Signer | Gas per range | Paid per range | Per day (about 1,750 ranges) |
|---|---|---|---|---|
| EEZ registry | EEZ key | 4,727,704 | about 0.0000033 ETH at 0.0007 gwei | about 0.006 ETH |
| `GnosisRangeVerifierMulti` | posting wallet | 4,625,304 | about 0.0000015 ETH at 0.0003 gwei | about 0.0025 ETH |

Both posters price from the base fee: the node's tip (eth_maxPriorityFeePerGas) and a max fee of 2 x base + tip, under the 0.05 gwei cap. The EEZ poster replaces a batch not included within 60 s at the same nonce with both fees raised 25%. Before 2026-12-10 19:17 UTC the EEZ poster paid a 0.01 gwei tip, about 0.0104 gwei per gas and 0.085 ETH per day.

| Funding of the EEZ key | Amount | Transaction |
|---|---|---|
| First transfer | 0.2 ETH | [`0x2fe45ae8...a199`](https://sepolia.etherscan.io/tx/0x2fe45ae8a27122076eb26b2d7a571c4a1318a11c350c143d0c57c46b25a7a199) |
| Top-up, owner approved 2026-12-10 | 1.0 ETH | [`0xc68430bc...5bc8`](https://sepolia.etherscan.io/tx/0xc68430bc40e16a3f5591b0ed6cdeaa9bcf304f445b88df2597a04d3d00ac5bc8), block 12310750 |
| Cumulative | 1.2 ETH of the 5 ETH allowance | `status.sh` shows it |

After the top-up the EEZ key held 1.195118 ETH. At today's base fee it lasts about 200 days. The poster stops below 0.005 ETH. There is no automatic top-up.

## Follower

The node's blocks come from Lighthouse through Engine API `newPayload`. The tracker follows the registry: for each accepted batch it computes the root of the same Gnosis block from the node's own chain and records whether the registry root matches (`/api/eez_gnosis`, `follower`). That is what a follower concludes without deriving blocks: L1's accepted state equals the state the node executed.

A deriving EEZ follower is the next step, not built: it needs each range's block data on L1 (blobs instead of the empty placeholder) and a node mode that takes derived blocks through the same `newPayload` path Lighthouse uses. The pinned `eez-follower` derives blocks from blob data under an EEZ L2 genesis, so it cannot follow Gnosis as deployed here.
