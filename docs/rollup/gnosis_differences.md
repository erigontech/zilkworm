# Gnosis execution differences

This record lists every place where Gnosis (Chiado, chain id 10200) executes a block differently from Ethereum, and where the code implements and tests each one. Only post-merge blocks are in scope.

## Reference clients

| Client | Version | Commit | Role |
|---|---|---|---|
| Erigon | v3.8.3 | `0c8ba465` | Reference, and the source of witnesses |
| reth_gnosis | v2.2.1 | `93feca7a` | Cited only where it disagrees with Erigon |
| Nethermind | 2.3.0 | `8b187c8c` | Cited only where it disagrees with Erigon |

Upstream links point at the tagged source. Implementation and test paths are repo-relative. evmone paths are in the `third_party/evmone` submodule. Test paths in the Test column that omit a directory sit next to the row's implementation: `config_test.cpp` is `zilk_core/core/chain/config_test.cpp`, `reuse_test.cpp` is `zilk_core/core/execution/reuse_test.cpp`.

## Differences implemented

| # | Difference | Gnosis behaviour | Ethereum behaviour | Upstream source | Implementation | Test |
|---|---|---|---|---|---|---|
| 1 | Chain config and fork times | Chain id 10200 ("chiado"). Homestead through London at block 0. Shanghai 1684934220, Cancun 1706724940, Prague 1741254220, Osaka 1773653580. No BPO forks, no Amsterdam | Per-chain mainnet schedule with BPO forks | [`chiado.json:3,6-20`](https://github.com/erigontech/erigon/blob/v3.8.3/execution/chain/spec/chainspecs/chiado.json#L3); [`config.go:199`](https://github.com/erigontech/erigon/blob/v3.8.3/execution/chain/spec/config.go#L199) | `zilk_core/core/chain/config.cpp:332` (`kChiadoConfig`); `zilk_core/core/chain/config.hpp:175,188` (name and config tables) | `config_test.cpp:141,152` |
| 2 | Blob schedule | Cancun, Prague and Osaka all use target 1, max 2, update fraction 1112826 | Cancun 3/6/3338477, Prague 6/9/5007716 | [`chiado.json:23-37`](https://github.com/erigontech/erigon/blob/v3.8.3/execution/chain/spec/chainspecs/chiado.json#L23-L37) | `zilk_core/core/chain/config.cpp:349-354`; lookup `ChainConfig::blob_params` `config.cpp:209` | `config_test.cpp:166`; `[blob_schedule]` at `config_test.cpp:104,117,128` |
| 3 | Minimum blob gas price | 1 gwei is the `factor` of `fake_exponential` | Factor 1 | [`chiado.json:21`](https://github.com/erigontech/erigon/blob/v3.8.3/execution/chain/spec/chainspecs/chiado.json#L21); [`chain_config.go:429-434`](https://github.com/erigontech/erigon/blob/v3.8.3/execution/chain/chain_config.go#L429-L434); [`eip4844.go:136-138`](https://github.com/erigontech/erigon/blob/v3.8.3/execution/protocol/misc/eip4844.go#L136-L138) | `config.cpp:355`; `config.hpp:125`; `calc_blob_gas_price` `zilk_core/core/types/block.cpp:59`; `BlockHeader::blob_gas_price` `block.cpp:67` | `config_test.cpp:166,218` |
| 4 | EIP-7918 reserve price | Same rule as Ethereum from Osaka, but the reference price uses the 1 gwei floor and the Chiado fraction. `BLOB_BASE_COST` is 8192 | Same rule, floor 1 | [`eip4844.go:66-76`](https://github.com/erigontech/erigon/blob/v3.8.3/execution/protocol/misc/eip4844.go#L66-L76); [`protocol.go:191`](https://github.com/erigontech/erigon/blob/v3.8.3/execution/protocol/params/protocol.go#L191) | `calc_excess_blob_gas` `zilk_core/core/protocol/validation.cpp:290-312`; header check `zilk_core/core/protocol/rule_set.cpp:190` | `config_test.cpp:195` |
| 5 | Blob transaction fee check | `max_fee_per_blob_gas` must cover the header price built with the 1 gwei floor | Header price with floor 1 | [`eip4844.go:136-138`](https://github.com/erigontech/erigon/blob/v3.8.3/execution/protocol/misc/eip4844.go#L136-L138) | `zilk_core/core/protocol/validation.cpp:206`, price from `BlockHeader::blob_gas_price` (`validation.cpp:116`) | `config_test.cpp:218` pins the price; no transaction-level test of the check |
| 6 | BLOBBASEFEE opcode | Returns the Gnosis header price (floor 1 gwei) | Floor 1 | [`eip4844.go:136-138`](https://github.com/erigontech/erigon/blob/v3.8.3/execution/protocol/misc/eip4844.go#L136-L138) | `zilk_core/core/execution/processor.cpp:107` (`blob_base_fee`) | `config_test.cpp:218` pins the price; no opcode-level test |
| 7 | Blobs per transaction | The block cap of 2 blobs (262144 blob gas) is the effective limit. Erigon also admits up to 6 per tx at Osaka, but the block cap binds. reth_gnosis and Nethermind use 2 per tx (D3) | 6 per tx at Osaka, 9 per block | [`block_exec.go:91`](https://github.com/erigontech/erigon/blob/v3.8.3/execution/protocol/block_exec.go#L91); [`gaspool.go:162-172`](https://github.com/erigontech/erigon/blob/v3.8.3/execution/protocol/gaspool.go#L162-L172); [`txn_executor.go:275-277`](https://github.com/erigontech/erigon/blob/v3.8.3/execution/protocol/txn_executor.go#L275-L277); [`blobs.rs:27`](https://github.com/gnosischain/reth_gnosis/blob/v2.2.1/src/blobs.rs#L27); [`ReleaseSpec.cs:115`](https://github.com/NethermindEth/nethermind/blob/2.3.0/src/Nethermind/Nethermind.Specs/ReleaseSpec.cs#L115) | Block cap `zilk_core/core/protocol/rule_set.cpp:54-57` (`kTooManyBlobs`) from the schedule. No separate per-tx limit | None specific to Chiado |
| 8 | EIP-6110 deposit contract | `0xb97036A26259B7147018913bD58a774cf91acf25` | `0x00000000219ab540356cBB839Cbe05303d7705Fa` | [`chiado.json:42`](https://github.com/erigontech/erigon/blob/v3.8.3/execution/chain/spec/chainspecs/chiado.json#L42); [`merge.go:226`](https://github.com/erigontech/erigon/blob/v3.8.3/execution/protocol/rules/merge/merge.go#L226); [`eip6110.go:121-127`](https://github.com/erigontech/erigon/blob/v3.8.3/execution/protocol/misc/eip6110.go#L121-L127) | `config.cpp:357`; `config.hpp:131`; `zilk_core/core/execution/processor.cpp:871` | `zilk_core/core/types/receipt_logs_test.cpp:198`; requests hash in the replay |
| 9 | Base fee to the collector | `gas_used * base_fee` of every transaction is credited to the collector instead of burned. `gas_used` is the receipt value (after refund and the EIP-7623 floor). The collector is credited after the coinbase tip. A zero amount still touches the collector | Burned | [`txn_executor.go:722-753,784-810`](https://github.com/erigontech/erigon/blob/v3.8.3/execution/protocol/txn_executor.go#L784-L810); [`intra_block_state.go:1094-1096`](https://github.com/erigontech/erigon/blob/v3.8.3/execution/state/intra_block_state.go#L1094-L1096). Nethermind skips the touch on a zero sum (D5) | `third_party/evmone/test/state/state.cpp:820` (`credit_fee_collectors`), called at `state.cpp:915`; `FeeCollectors` `third_party/evmone/test/state/block.hpp:35`. Filled by `set_fee_collectors` `processor.cpp:68-80`, called at `processor.cpp:110` | `reuse_test.cpp:4575,4633,4642,4651,4687,4703` |
| 10 | Blob fee to the collector from Prague | `blob_base_fee * blob_gas` goes to the same collector in the same step as the base fee, for Gnosis at Prague or later. Before Prague the blob fee is burned | Burned | [`txn_executor.go:395-396,800-803`](https://github.com/erigontech/erigon/blob/v3.8.3/execution/protocol/txn_executor.go#L395-L396). reth_gnosis credits at tx validation (D4) | `processor.cpp:78-79` (`config.gnosis && rev >= EVMC_PRAGUE`); evmone `credit_fee_collectors` blob leg | `reuse_test.cpp:4584,4594,4695` |
| 11 | Collector lookup | Greatest `burntContract` key <= block number. Below the first key the lookup yields the zero address, which Erigon credits because it differs from `NilAddress` | Not applicable | [`chain_config.go:421-427,909-920`](https://github.com/erigontech/erigon/blob/v3.8.3/execution/chain/chain_config.go#L421-L427); [`key_types.go:31-34,55-67`](https://github.com/erigontech/erigon/blob/v3.8.3/execution/types/accounts/key_types.go#L31-L34) | `processor.cpp:72-77`; table `config.cpp:344` (key 0 maps to `0x1559...0000`) | `reuse_test.cpp:4662,4678` |
| 12 | Reward call | Every block, after all transactions: `reward(address[],uint16[])` on `0x2000...0001` with `[coinbase]` and `[0]`. Selector `0xf91c2898` | No call | [`aura.go:1119-1138`](https://github.com/erigontech/erigon/blob/v3.8.3/execution/protocol/rules/aura/aura.go#L1119-L1138); [`merge.go:148-165`](https://github.com/erigontech/erigon/blob/v3.8.3/execution/protocol/rules/merge/merge.go#L148-L165); [`block_reward.json:14-27`](https://github.com/erigontech/erigon/blob/v3.8.3/execution/protocol/rules/aura/contracts/block_reward.json#L14-L27) | `gnosis_post_tx_calls` `zilk_core/core/protocol/gnosis_rule_set.cpp:99`; `encode_reward_call` `gnosis_rule_set.cpp:54` | `reuse_test.cpp:4816` (exact calldata) |
| 13 | Reward mint | Each returned `(receiver, amount)` pair is added to the receiver balance, in order, before the withdrawals call. An empty return or a target without code mints nothing | None | [`merge.go:169-182`](https://github.com/erigontech/erigon/blob/v3.8.3/execution/protocol/rules/merge/merge.go#L169-L182); [`contract_abi.go:46-63`](https://github.com/erigontech/erigon/blob/v3.8.3/execution/protocol/rules/aura/contract_abi.go#L46-L63) | `gnosis_rule_set.cpp:111-118`; `decode_reward_answer` `gnosis_rule_set.cpp:80` | `reuse_test.cpp:4816,4945,4981,5031,5057` |
| 14 | Withdrawals | `executeSystemWithdrawals(uint256,uint64[],address[])` (selector `0x79d0c0bc`) on `0xb97036...cf25` with max failed 4, amounts in gwei, block order. Called for any non-nil list, including an empty one. No native balance credit | Native credit of `amount * 1 gwei` | [`merge.go:184-197`](https://github.com/erigontech/erigon/blob/v3.8.3/execution/protocol/rules/merge/merge.go#L184-L197); [`aura.go:1159-1182`](https://github.com/erigontech/erigon/blob/v3.8.3/execution/protocol/rules/aura/aura.go#L1159-L1182); [`withdrawal.json:2-22`](https://github.com/erigontech/erigon/blob/v3.8.3/execution/protocol/rules/aura/contracts/withdrawal.json#L2-L22) | `gnosis_rule_set.cpp:120-125`; `encode_withdrawals_call` `gnosis_rule_set.cpp:66`; no credit because `GnosisRuleSet::finalize` is a no-op (`zilk_core/core/protocol/gnosis_rule_set.hpp:17`) | `reuse_test.cpp:4844,4873,4899` |
| 15 | Order of block-end calls | Reward call, reward mint, withdrawals call, then EIP-6110 parse, 7002, 7251. Block start: 4788 then 2935 | Withdrawal credit, then 6110, 7002, 7251 | [`merge.go:157-280`](https://github.com/erigontech/erigon/blob/v3.8.3/execution/protocol/rules/merge/merge.go#L157-L280); block start [`merge.go:477-490`](https://github.com/erigontech/erigon/blob/v3.8.3/execution/protocol/rules/merge/merge.go#L477-L490). reth_gnosis runs requests first and the reward last (D1) and 2935 before 4788 (D2). Nethermind matches Erigon | `processor.cpp:840-849` (Gnosis calls) before `processor.cpp:866-884` (requests) | `reuse_test.cpp:4863`; requests hash in the replay |
| 16 | System-call parameters | Caller `0xff..fe`, block coinbase `SYSTEM_ADDRESS` (not the header coinbase), 30,000,000 gas, value 0, no nonce check, gas not counted in block gas, no receipt | Same caller and gas for 4788 and 2935; header coinbase | [`block_exec.go:51`](https://github.com/erigontech/erigon/blob/v3.8.3/execution/protocol/block_exec.go#L51); [`block_exec.go:221-267`](https://github.com/erigontech/erigon/blob/v3.8.3/execution/protocol/block_exec.go#L221-L267). Nethermind runs the reward call with unlimited gas ([`AuRaRewardCalculator.cs:26`](https://github.com/NethermindEth/nethermind/blob/2.3.0/src/Nethermind/Nethermind.Consensus.AuRa/Rewards/AuRaRewardCalculator.cs#L26), D7) | `gnosis_rule_set.cpp:104-105`; evmone `execute_system_call` `third_party/evmone/test/state/system_contracts.cpp:87` (30M gas, `SYSTEM_ADDRESS` sender) and `system_call` `:157`; block gas untouched in `processor.cpp:840-849` | `reuse_test.cpp:4936,5019` |
| 17 | Failure semantics | A call that fails, or a reward answer that does not decode, rejects the block. A target with no code is skipped without touching anything. Erigon panics on a reward failure, here the block is rejected | Not applicable | [`contract_abi.go:42-52`](https://github.com/erigontech/erigon/blob/v3.8.3/execution/protocol/rules/aura/contract_abi.go#L42-L52); [`aura.go:1177-1181`](https://github.com/erigontech/erigon/blob/v3.8.3/execution/protocol/rules/aura/aura.go#L1177-L1181); [`evm.go:433-441`](https://github.com/erigontech/erigon/blob/v3.8.3/execution/vm/evm.go#L433-L441) (zero-value call to a missing account is a no-op) | `gnosis_rule_set.cpp:112-115,124` (`kBlockRewardCallFailed`, `kWithdrawalsCallFailed`); evmone `system_call` returns `nullopt` when the target has no code | `reuse_test.cpp:4887,4954,4968,5043`; `zilk_core/dev/cli/gnosis_omitted_system_code_test.cpp:24` |
| 18 | SYSTEM_ADDRESS | Erigon keeps `0xff..fe` as an empty account after a system call (EIP-161 exemption). This line never touches it. The result is equal because the account already exists on Chiado. ORIGIN inside a system call is the zero address here and `SYSTEM_ADDRESS` in Erigon | Swept like any empty account | [`intra_block_state.go:2594-2596,1508-1519`](https://github.com/erigontech/erigon/blob/v3.8.3/execution/state/intra_block_state.go#L2594-L2596); [`evm.go:446-455`](https://github.com/erigontech/erigon/blob/v3.8.3/execution/vm/evm.go#L446-L455). reth_gnosis forces it to exist; Nethermind creates it when missing (D8) | `gnosis_rule_set.cpp:104-107` (never touched) | `reuse_test.cpp:4887,5019` |
| 19 | Rule-set selection | A config with `gnosis` set gets `GnosisRuleSet`, a `MergeRuleSet` without a pre-merge rule set. `Z6M_POST_MERGE_ONLY` builds also drop Ethash | `MergeRuleSet` over `EthashRuleSet` | [`rulesconfig/config.go:117-142`](https://github.com/erigontech/erigon/blob/v3.8.3/node/rulesconfig/config.go#L117-L142) (AuRa wrapped by `merge.New`) | `rule_set_factory` `zilk_core/core/protocol/rule_set.cpp:267-273`; `zilk_core/core/protocol/gnosis_rule_set.hpp:13-18` | `reuse_test.cpp:4792` (helper builds rules through the factory) |
| 20 | Node bundle label | Bundles for chain 10200 carry network name `chiado`, so the guest picks the Chiado rules | `Mainnet` or `sepolia` | None (local naming) | `zilk_core/node/network_name.hpp:12-14`; `zilk_core/node/cli/z6m_node.cpp:94,1670` | `zilk_core/node/spec_chains_test.cpp:2738` (asserts at `:2742`) |
| 21 | Txpool blob cap | Max blobs per transaction is capped at the largest `max` in the blob schedule: min(configured 9, 2) = 2 | min(configured 9, 9) = 9, unchanged | [`txn_executor.go:275-277`](https://github.com/erigontech/erigon/blob/v3.8.3/execution/protocol/txn_executor.go#L275-L277) (Erigon admits 6, the block cap makes more than 2 unusable) | `zilk_core/node/txpool.cpp:40-44` | `zilk_core/node/txpool_test.cpp:800` ("TxPool on Chiado caps a blob transaction at 2 blobs") |
| 22 | Header number | A header number must equal parent number plus one (all chains, new in this change) | Same rule, not enforced by this code before | [`merge.go:346-349`](https://github.com/erigontech/erigon/blob/v3.8.3/execution/protocol/rules/merge/merge.go#L346-L349) | `zilk_core/core/protocol/rule_set.cpp:138-140` (`kUnknownParent`) | `zilk_core/core/protocol/post_merge_difficulty_test.cpp:69` |
| 23 | Rollup build | `Z6M_ROLLUP` requires an allow-listed `Z6M_CHAIN`, implies one bundle and post-merge only, rejects non-zero block flags, more than one bundle or block, and a parent not bound by hash, and exposes `success`, `parent_hash`, `parent_number`, `block_number` in the result. All fields are zero on failure | Not applicable (not an execution rule) | None | `cmake/z6m_rollup.cmake:1-16`; `zilk_core/dev/state_transition.cpp:136-148,210-220,419-425`; `Result` `zilk_core/dev/state_transition.hpp:54` | `zilk_core/dev/cli/state_transition_chain_test.cpp:316,341,409` |

## Unsupported, fails closed

| Case | Behaviour here | Reason |
|---|---|---|
| Free (service) transactions with a zero fee cap | Rejected with `kMaxFeeLessThanBase` (`zilk_core/core/protocol/validation.cpp:61`), so the run fails. Test: `reuse_test.cpp:4612` | Erigon-only certifier path ([`txn_executor.go:192-205`](https://github.com/erigontech/erigon/blob/v3.8.3/execution/protocol/txn_executor.go#L192-L205)). reth_gnosis and Nethermind reject such transactions after the merge (D6) |
| Gnosis at Amsterdam or later | `kUnsupportedGnosisRevision` (`processor.cpp:841`). Test: `reuse_test.cpp:5077` | Gnosis rules are not defined from Amsterdam |
| SYSTEM_ADDRESS sweep difference | Erigon keeps an empty `0xff..fe`. This line never touches it, so a user transaction that touches an empty `0xff..fe` sweeps it here and the block is rejected | Liveness gap, not soundness. The account exists on Chiado, which the replay confirms |
| Gnosis mainnet (chain 100) | Not registered, so an unknown network fails (`zilk_core/core/chain/config.hpp:173-189`) | Needs the Balancer hardfork rewrite ([`gnosis.json:81`](https://github.com/erigontech/erigon/blob/v3.8.3/execution/chain/spec/chainspecs/gnosis.json#L81)) and its own config |
| Paris between the merge and Shanghai | Would run as London | `ChainConfig::revision` (`config.cpp:187`) never returns Paris. Outside the proven range |
| Pre-merge AuRa blocks | Rejected with `kPoWBlockAfterMerge` (`zilk_core/core/protocol/merge_rule_set.cpp:44`) | The Chiado config has no pre-merge rule set |

## Client disagreements

| # | Topic | Erigon | reth_gnosis | Nethermind | This code follows |
|---|---|---|---|---|---|
| D1 | Finalize order | Reward, mint, withdrawals, then 6110, 7002, 7251 | 6110, 7002, 7251, withdrawals, reward | Same as Erigon | Erigon |
| D2 | Block-start order | 4788 then 2935 | 2935 then 4788 | Same as Erigon | Erigon (the targets are independent) |
| D3 | Max blobs per tx at Osaka | 6 in pre-check, block cap 2 | 2 | 2 | Block cap of 2 only |
| D4 | Blob fee credit timing | End of tx with the base fee, Prague+ | At validation, Prague+ | End of tx | Erigon |
| D5 | Zero collector amount | `AddBalance(0)` touches | Touches | No credit, no touch | Erigon (touch) |
| D6 | Free tx rule | Certifier call when fee cap is 0 | Rejected post-merge | Rejected post-merge | Fail closed |
| D7 | Reward call gas | 30,000,000 | 30,000,000 | Unlimited | Erigon |
| D8 | SYSTEM_ADDRESS | Touched only if the target exists, kept when empty | Forced to exist | Created when missing | Erigon outcome, by not touching |
| D9 | 7002 or 7251 target with empty code | Block error | Not examined | Not examined | Existing 7002/7251 path |

## Rollup result contract

Build with `-DZ6M_ROLLUP=ON -DZ6M_CHAIN=chiado` (this pins `USE_HASH_KEY=ON`; an explicit OFF fails configure). `StateTransition::Result` (`zilk_core/dev/state_transition.hpp:54`) carries the fields below. A consumer commits public values only when `success` is true. On failure every field is zero except `gas_used`, which is `kRunFailure`.

| Field | Type | Source | On failure |
|---|---|---|---|
| `success` | bool | The run completed and every check passed | false |
| `chain_id` | u64 | Baked config (`Z6M_CHAIN`) | 0 |
| `parent_hash` | bytes32 | Block `parent_hash`; the parent header is verified by `parent.hash() == parent_hash` | 0 |
| `parent_number` | u64 | Hash-bound parent header | 0 |
| `block_number` | u64 | Block header | 0 |
| `block_hash` | bytes32 | Block hash, non-zero enforced | 0 |
| `post_state_root` | bytes32 | Recomputed, equal to the header | 0 |
| `pre_state_root` | bytes32 | State root of the parent header | 0 |
| `gas_used` | u64 | Block gas, off-chain only | `kRunFailure` |

`success` means the whole run finished: the input was well formed, the parent matched its hash and number, the block executed, no witness data was missing, and the recomputed post state root equals the header. Tests: `zilk_core/dev/cli/state_transition_chain_test.cpp:316` (fields on success), `:341` (all-zero on failure), `:409` (inputs the rollup build rejects).

## Replay evidence

| Check | Result |
|---|---|
| Chiado blocks 24294600..24295849 (1250 consecutive), native `state_transition` | 1250 PASS, state roots match |
| Same blocks, rollup build, public fields compared with the node's `block.json` | 1250 PASS (chain id, parent number and hash, pre and post state roots, block number and hash, gas used) |
| Window content | All 1250 blocks carry withdrawals, 52 carry blob transactions, 1070 are empty |
| Rule discrimination, block 24295794 | Fails with network `Mainnet`, fails with `Prague`, passes with `chiado` |
| Reward mint probe | `eth_call` of `reward([coinbase],[0])` at the parent state of 10 sampled blocks returns two empty arrays, so no mint occurs in the window |

To rerun, point `tools/scripts/chiado_replay.sh` at a build directory, a samples directory and a block range. Add `--check-result` for a build with `Z6M_ROLLUP`, which compares the public fields through `tools/scripts/check_result.py`.

```
tools/scripts/chiado_replay.sh --build build --samples SAMPLES --from 24294600 --to 24295849
```

Each sample directory `<n>/` holds `witness.json` and `block.json` from an Erigon node with witness RPC. `--fetch --probe SCRIPT --rpc URL` fetches missing samples through a probe script.

## Not proven by replay

| Path | Why the replay misses it | Covering test |
|---|---|---|
| Non-empty reward mints | The probed rewards were empty | `reuse_test.cpp:4816,4981,5057` |
| Reward call or decode failure | No block in the window fails | `reuse_test.cpp:4954,4968` |
| Zero-amount collector touch | The collector is never empty in the window | `reuse_test.cpp:4633` |
| Amsterdam guard | Chiado has no Amsterdam time | `reuse_test.cpp:5077` |
| SYSTEM_ADDRESS gap | No user transaction touches an empty `0xff..fe` | `reuse_test.cpp:4887,5019` (not created, origin). The sweep itself has no test |
| Free (service) transactions | None occur in the window | `reuse_test.cpp:4612` |

## Not a difference

| Item | Why it is the same |
|---|---|
| Maximum contract code size | EIP-170 is disabled in the chiado spec, but EIP-3860 applies from Shanghai, so the limit is 24576 bytes on both ([`common.go:84-98`](https://github.com/erigontech/erigon/blob/v3.8.3/execution/vm/common.go#L84-L98)) |
| EIP-1559 parameters | Denominator 8, elasticity 2, initial base fee 1 gwei ([`protocol.go:144-146`](https://github.com/erigontech/erigon/blob/v3.8.3/execution/protocol/params/protocol.go#L144-L146)) |
| EIP-7825 transaction gas cap | 16,777,216 from Osaka, no exception ([`txn_executor.go:363-373`](https://github.com/erigontech/erigon/blob/v3.8.3/execution/protocol/txn_executor.go#L363-L373)) |
| EIP-7934 block RLP cap | Applies from Osaka ([`chain_config.go:489-494`](https://github.com/erigontech/erigon/blob/v3.8.3/execution/chain/chain_config.go#L489-L494)) |
| Predeploy addresses | 4788, 2935, 7002 and 7251 equal Ethereum ([`protocol.go:271-280`](https://github.com/erigontech/erigon/blob/v3.8.3/execution/protocol/params/protocol.go#L271-L280)) |
| Header checks after the merge | Standard proof-of-stake checks ([`merge.go:320-410`](https://github.com/erigontech/erigon/blob/v3.8.3/execution/protocol/rules/merge/merge.go#L320-L410)); AuRa seal, step and validator checks do not run |
| Precompiles, EIP-7702, EIP-7623, opcode set | `IsAura` ([`rules.go:49`](https://github.com/erigontech/erigon/blob/v3.8.3/execution/vm/evmtypes/rules.go#L49)) is read in `execution/vm` only for the system-call touch ([`evm.go:450-455`](https://github.com/erigontech/erigon/blob/v3.8.3/execution/vm/evm.go#L450-L455)) |
