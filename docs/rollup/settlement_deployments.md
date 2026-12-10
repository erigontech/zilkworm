# Sepolia settlement runbook and deployment records

This file holds the runbook for deploying the settlement contracts to Sepolia and posting range proofs, then the records that `rollup/scripts/deploy_settlement.sh` appends below the last line. No key material. The loop flags, events and status files are in `live_loop.md`. Contract trust model: `settlement.md`.

| Item | Value |
|---|---|
| Chain | Sepolia, chain id 11155111, entry `sepolia` in `rollup/live/settlement_chains.json` |
| Allowed chain ids | 11155111 and 31337 only; the signer, poster and deploy script refuse every other id |
| Pinned poster | The entry's `wallet`; a key file that derives to another address is refused |
| Key | `$POSTER_KEY_FILE`: one hex line, regular file, owner-only mode 600. Only `rollup/live/settle_signer.py` opens it, by path |
| Guards | Max fee 5 gwei, 0.05 ETH per transaction (gas limit times max fee), stop below 2 ETH balance. Flags can tighten these, never loosen them |
| Contracts | `ZiskVerifier` (blake3 or poseidon1 pilfflonk), `ZiskVerifierAdapter`, `GnosisRangeVerifier`; one separate deployment per hash family |

## Variables

```
export T=<repo root>
export STATE=<directory for the deployment JSON, journals and records>
export POSTER_KEY_FILE=<key file path>
export POSTER=<the pinned wallet address of the sepolia entry>
export GNOSIS_RPC=http://127.0.0.1:<loopback Gnosis node port>
export ANCHOR=<Gnosis block number the contract starts from>
export KEYS=<keys.json of the proving box>
export ELF_SHA=$(jq -r .guestElfSha256 $KEYS)
export CALLDATA=<a range's calldata.json>
mkdir -p $STATE
```

## 1. Pre-checks pass before anything is sent

| Check | Command | Expect |
|---|---|---|
| Gnosis node is up | `cast chain-id --rpc-url $GNOSIS_RPC` | `100` |
| Anchor block readable | `cast block $ANCHOR --rpc-url $GNOSIS_RPC` | hash and state root; they become the contract anchor |
| Keys match the ELF | `jq -c '{programVK,rootC,recurserVK,guestElfSha256}' $KEYS` | The values you pass in step 2 |
| Sepolia reachable | `cast chain-id --rpc-url https://ethereum-sepolia-rpc.publicnode.com` | `11155111` |
| Tools | `cast`, `forge`, `python3` on `PATH` | Foundry 1.x |
| Balance | wallet balance on Sepolia | Above 2 ETH |

The deploy reads the anchor's hash and state root from the loopback Gnosis node (`--gnosis-rpc` must be loopback and report chain id 100); `--beacon-api URL` reads them from a loopback beacon API instead (the execution payload header of the canonical block); `--anchor-json FILE` with `number`, `hash`, `stateRoot` is the offline form.

## 2. Deploy the three contracts

```
$T/rollup/scripts/deploy_settlement.sh --chain sepolia --poster-key-file $POSTER_KEY_FILE --poster $POSTER \
  --guest-elf-sha256 $ELF_SHA \
  --program-vk $(jq -r .programVK $KEYS) --root-c $(jq -r .rootC $KEYS) --recurser-vk $(jq -r .recurserVK $KEYS) \
  --zisk-version 1.4.0-alpha --hash-family blake3 \
  --anchor-block $ANCHOR --gnosis-rpc $GNOSIS_RPC \
  --out $STATE/sepolia_deployment.json --state-dir $STATE --record $STATE/settlement_deployments.md --no-tree-record
```

`--no-tree-record` keeps the working tree clean; drop it to append the record to this file. Standard output ends with `VERIFIER=`, `RANGE_VERIFIER=` and `deployment: <file>`.

| What the deploy asserts | Else |
|---|---|
| `eth_chainId` of the RPC equals the entry's 11155111 | Exit 1 before any transaction |
| Key file derives to the entry's wallet; `--poster` equals it | Exit 1 |
| After `ZiskVerifier`: `getRootCVadcopFinal()` equals `--root-c`, `VERSION()` equals `--zisk-version` | Exit 1 before the adapter |
| After the adapter: `FAMILY()` and `proofSystem()` match `--hash-family`, `proofWords()` is 211 (69 for poseidon1), `zisk()` is the verifier | Exit 1 before `GnosisRangeVerifier` |
| Range verifier readback: chain id, three keys, verifier, poster, terminal number, hash, state root, `proofSystem()` | Exit 1 |
| Fee and cost caps hold for each transaction | `fee_cap` or `cost_cap`, exit 4, nothing sent |
| Rerun with the same contract set | Prints `resumed` per contract, sends nothing; the journal is under `$STATE/journal/` |

## 2b. Deploy the poseidon1 stack as a second, separate deployment

Same command with `--hash-family poseidon1` and the poseidon1 keys. The script builds the poseidon1 variant under the `poseidon1` foundry profile (own `out-poseidon1/` and `cache-poseidon1/`, tracked `foundry.toml` untouched), so it deploys next to the blake3 stack with its own addresses, journal and output file. Every gate in the table below applies per family.

| Poseidon1 key | Value |
|---|---|
| Program VK | `0xfa748ad20f11a0485806b5e8790a8add7e3addc7fcf8f3b220139f61227e6dc1` |
| rootC | `0xe9414e134bb6945a148a79d44c8e850e5ef582a2b0e8dbfb2428ff0a515a6e66` |
| Recurser VK | `0x23e49291989dc0cde509ccbb42589b4aa7be8741c0a5071ba6ec7a12f32824c7` |

```
export KEYS_P1=<keys.json of the poseidon1 proving run>
$T/rollup/scripts/deploy_settlement.sh --chain sepolia --poster-key-file $POSTER_KEY_FILE --poster $POSTER \
  --guest-elf-sha256 $ELF_SHA \
  --program-vk 0xfa748ad20f11a0485806b5e8790a8add7e3addc7fcf8f3b220139f61227e6dc1 \
  --root-c 0xe9414e134bb6945a148a79d44c8e850e5ef582a2b0e8dbfb2428ff0a515a6e66 \
  --recurser-vk 0x23e49291989dc0cde509ccbb42589b4aa7be8741c0a5071ba6ec7a12f32824c7 \
  --zisk-version 1.4.0-alpha --hash-family poseidon1 \
  --anchor-block $ANCHOR --gnosis-rpc $GNOSIS_RPC \
  --out $STATE/sepolia_deployment_poseidon1.json --state-dir $STATE --record $STATE/settlement_deployments.md --no-tree-record
```

Submit with the poseidon1 deployment's `rangeVerifier.address` and a poseidon1 proof (69 words); a blake3 proof is refused with `BadProofLength`, and the reverse.

## 3. Submit one range proof

```
RV=$(jq -r .rangeVerifier.address $STATE/sepolia_deployment.json)
python3 $T/rollup/live/settle_poster.py submit --chain sepolia --contract $RV --key-file $POSTER_KEY_FILE \
  --calldata $CALLDATA --journal $STATE/submit.journal.json --tmp-dir $STATE
```

Before sending, the poster reads the contract terminal: it must equal the range's anchor block and hash, a range already settled sends nothing, and a mismatch is refused (`terminal_mismatch`; override only with `--no-precheck`). A killed run resumes from the journal and never sends a second transaction for the same range.

## 4. Read the terminal

```
python3 $T/rollup/live/settle_poster.py terminal --chain sepolia --contract $RV
```

Expect the last block of the submitted range in `terminalNumber`.

## 5. Settle from the live loop instead

Add `--settle-chain sepolia --settle-contract $RV --poster-key-file $POSTER_KEY_FILE --range-size 10` to the live loop flags (flags in `live_loop.md`). `--deploy-verifier` and `--verifier-address` are refused in that mode. The loop resumes from the contract terminal.

## Rehearse on an anvil that reports 11155111

The `sepolia-rehearsal` entry has the same chain id, accepts only a loopback RPC and is pinned to the anvil dev account 1. Use an anvil key file, never the real key.

```
anvil --host 127.0.0.1 --port 28910 --chain-id 11155111 --hardfork osaka > $STATE/anvil.log 2>&1 &
printf '<anvil dev account 1 private key>\n' > $STATE/anvil_dev1.key && chmod 600 $STATE/anvil_dev1.key
$T/rollup/scripts/deploy_settlement.sh --chain sepolia-rehearsal --rpc http://127.0.0.1:28910 \
  --poster-key-file $STATE/anvil_dev1.key <the same --guest-elf-sha256, key, version, anchor flags as step 2> \
  --out $STATE/rehearsal.json --state-dir $STATE/rehearsal --no-tree-record
python3 $T/rollup/live/settle_poster.py submit --chain sepolia-rehearsal --rpc http://127.0.0.1:28910 \
  --contract $(jq -r .rangeVerifier.address $STATE/rehearsal.json) --key-file $STATE/anvil_dev1.key --calldata $CALLDATA \
  --journal $STATE/rehearsal.journal.json --tmp-dir $STATE
```

`--hardfork osaka` is needed: anvil defaults 11155111 to Amsterdam, whose 30M block limit refuses the 36M-gas verifier deploy at the estimate (Sepolia's own limit is 200M).

| Failure | Exit | Meaning |
|---|---|---|
| `chain_id` | 3 | The RPC reports another chain id |
| `fee_cap`, `cost_cap` | 4 | Caps exceeded, nothing sent |
| `low_balance` | 5 | Below the floor |
| `stuck` | 6 | Fee bump would pass a cap |
| `pending_other`, `refused` | 7 | The wallet has pending transactions that are not in the journal, or the signer refused the transaction |
| `rpc` | 8 | RPC errors after retries |
| `revert` | 1 | `eth_estimateGas` reverted; the custom error is named (`InvalidProof`, `AnchorMismatch`) |

## Loop deployments are recorded outside this file

| Item | Value |
|---|---|
| Contract in use | The deployment record on the Proofs page, and `/api/ranges` (`contract`, `contracts_24h`). This file does not name it: test mode replaces it within hours |
| Loop deployments | One `GnosisRangeVerifierMulti` per anchor in test mode: per restart, failed range, lag jump or continuity gap. 10 on Sepolia in the 24 h to 2026-12-09 23:13 UTC, 15 in the 24 h to 2026-12-10 10:00 UTC |
| Loop's own copy | `deployment.json` in the run's `live/` directory, each replaced one moved to `live/old/` with `retiredAt` (the 50 newest kept) |
| This file | The hand deployments; it is not the record of loop deployments |

## Deployment records

## 20261204T223946Z sepolia (11155111)

| Item | Value |
|---|---|
| ZiskVerifier | [`0xcd55d585fd559a49fae3fbe70cbef7fe502c5206`](https://sepolia.etherscan.io/address/0xcd55d585fd559a49fae3fbe70cbef7fe502c5206), tx [`0x82addc8da6bb1af8f626f37931ada5a1001938342dda6f2684e89a9b3586031b`](https://sepolia.etherscan.io/tx/0x82addc8da6bb1af8f626f37931ada5a1001938342dda6f2684e89a9b3586031b), block 12272242, gas 36418365 |
| ZiskVerifierAdapter | [`0x8f5d08aab240abba7d77ee0d3180f0740d7f736b`](https://sepolia.etherscan.io/address/0x8f5d08aab240abba7d77ee0d3180f0740d7f736b), tx [`0xaab8f56bc1a987fde122cd7cbe590068208388259f068d88c986b5392fd40a1f`](https://sepolia.etherscan.io/tx/0xaab8f56bc1a987fde122cd7cbe590068208388259f068d88c986b5392fd40a1f), block 12272243, gas 2101418 |
| GnosisRangeVerifier | [`0xeef981960d7868a825509527b11b8ce5c6bcc275`](https://sepolia.etherscan.io/address/0xeef981960d7868a825509527b11b8ce5c6bcc275), tx [`0x59c054dbe7195ae7d797e5931016dd078c7f1c1ae12b01d1cadf83069db53753`](https://sepolia.etherscan.io/tx/0x59c054dbe7195ae7d797e5931016dd078c7f1c1ae12b01d1cadf83069db53753), block 12272244, gas 4645869 |
| Adapter constructor | ziskVerifier `0xcd55d585fd559a49fae3fbe70cbef7fe502c5206` |
| Range verifier constructor | chainId 100, leafProgramVK `0x3a2b72d7132979c1911c5e9263599f3a6451cab1f09e11d66fe4964777b33e83`, leafRootC `0xedf3a1f810d95764e99c0db7affc52918f3bbc7444f222891d1675897a63cb2d`, recurserVK `0x4b33d3a609f831a420c676f9f83890b9b63e632b10aa62e22116494b2f2c5ec8`, verifier `0x8f5d08aab240abba7d77ee0d3180f0740d7f736b`, poster `0xa3cc6116991f3616008ad1ccaec53ee64691f1c9`, anchor 49621925 `0x601b5cbd37b38c33ee5194e7239f137704f33c082bada9fab9cb16c00735cbf1` stateRoot `0x8ebf96446198484d54a4fc6c901494e39e61d4e0c401671119a4693e15db2b0b` |
| Leaf ELF sha256 | `69bcee2f9e4b4d4b1b791f1f89251ce13719aa71f00532c7bb3754ce1cfeb21c`; gated block-proof ELF 69bcee2f (Z14 069fab081) |
| ZisK | verifier VERSION v1.4.0-alpha, proofSystem zisk-pilfflonk-blake3-v1.4.0, family blake3 |
| Journal | Resume journal kept on the deploying machine, not in the tree |
| Anchor source | Loopback Gnosis node |
| Explorer source verification | Not submitted |

First accepted range (single-block guest, ELF 69bcee2f): 49621926..49621935 in tx [`0xbc40f79b35a11b25335e039b75d2e92a9f5b19bd5ed1c4c244a8779e14d71fdf`](https://sepolia.etherscan.io/tx/0xbc40f79b35a11b25335e039b75d2e92a9f5b19bd5ed1c4c244a8779e14d71fdf), gas 490,008.

## 20261205T015920Z sepolia (11155111)

| Item | Value |
|---|---|
| ZiskVerifier | [`0x49c14d81e151488268d2643dd22b0ba64fb553dc`](https://sepolia.etherscan.io/address/0x49c14d81e151488268d2643dd22b0ba64fb553dc), tx [`0x14e0920b2c8b2d5c6f9d95e20da479e52651be4fe96e36ec3d82a1de12c4189b`](https://sepolia.etherscan.io/tx/0x14e0920b2c8b2d5c6f9d95e20da479e52651be4fe96e36ec3d82a1de12c4189b), block 12273142, gas 36418365 |
| ZiskVerifierAdapter | [`0x39f37851f80982f0484f03643afca141b3e1c26f`](https://sepolia.etherscan.io/address/0x39f37851f80982f0484f03643afca141b3e1c26f), tx [`0xc52518cbedc862fe6a3db9ffd6fc240253bb13e1a95466d71a56cac6bd54c5ee`](https://sepolia.etherscan.io/tx/0xc52518cbedc862fe6a3db9ffd6fc240253bb13e1a95466d71a56cac6bd54c5ee), block 12273143, gas 2101418 |
| GnosisRangeVerifier | [`0xd095e9ad762ab4554db4ba2c2640439111891dcd`](https://sepolia.etherscan.io/address/0xd095e9ad762ab4554db4ba2c2640439111891dcd), tx [`0x0ecd535abdd126193da7803c9aa8229f49515ec840f0b3bfd63cfab2f678e9a2`](https://sepolia.etherscan.io/tx/0x0ecd535abdd126193da7803c9aa8229f49515ec840f0b3bfd63cfab2f678e9a2), block 12273147, gas 4645869 |
| Adapter constructor | ziskVerifier `0x49c14d81e151488268d2643dd22b0ba64fb553dc` |
| Range verifier constructor | chainId 100, leafProgramVK `0x13a0b9fb8bcda6f00613c67db045ca48994dc0a5e72f9dc4bafd4079c34403e0`, leafRootC `0xedf3a1f810d95764e99c0db7affc52918f3bbc7444f222891d1675897a63cb2d`, recurserVK `0x470d70f3f231ba285f2fa2a0af9551e3db7832c94b1f840dbbeb336897a228b1`, verifier `0x39f37851f80982f0484f03643afca141b3e1c26f`, poster `0xa3cc6116991f3616008ad1ccaec53ee64691f1c9`, anchor 49624240 `0x220725125c4b6c1d7416b87b14be1bb417ed179648722a1a33be971544dfc2e1` stateRoot `0x13dd428f3d3fbf8dff9bdc96f64449745416ed5d77a84dad86bd82fee330e460` |
| Leaf ELF sha256 | `ef8ae343eca1d88179c980e08d70926a0111553d8a9129d33316c290f274db1f`; multi-block block-proof ELF ef8ae343 (MB S1) |
| ZisK | verifier VERSION v1.4.0-alpha, proofSystem zisk-pilfflonk-blake3-v1.4.0, family blake3 |
| Journal | Resume journal kept on the deploying machine, not in the tree |
| Anchor source | Loopback Gnosis node |
| Explorer source verification | Not submitted |

First accepted range (multi-block guest, ELF ef8ae343): 49624241..49624250 in tx [`0x209e3ce4d5e51d33d8bab2c1c7dfbc3db32b7184212865ce8b479d16ac814b91`](https://sepolia.etherscan.io/tx/0x209e3ce4d5e51d33d8bab2c1c7dfbc3db32b7184212865ce8b479d16ac814b91), gas 490,140.

## 20261207T214816Z sepolia (11155111)

| Item | Value |
|---|---|
| ZiskVerifier | [`0x49c14d81e151488268d2643dd22b0ba64fb553dc`](https://sepolia.etherscan.io/address/0x49c14d81e151488268d2643dd22b0ba64fb553dc), reused (deployed earlier) |
| ZiskVerifierAdapter | [`0x39f37851f80982f0484f03643afca141b3e1c26f`](https://sepolia.etherscan.io/address/0x39f37851f80982f0484f03643afca141b3e1c26f), reused (deployed earlier) |
| GnosisRangeVerifier | [`0xdfb529558974d2005dbfecb3870ec52044f67738`](https://sepolia.etherscan.io/address/0xdfb529558974d2005dbfecb3870ec52044f67738), tx [`0xd29e156e67292f403003caa103f89e89a2b066ce0e8d4f30e32ba044e55af56d`](https://sepolia.etherscan.io/tx/0xd29e156e67292f403003caa103f89e89a2b066ce0e8d4f30e32ba044e55af56d), block 12291298, gas 4645881 |
| Adapter constructor | ziskVerifier `0x49c14d81e151488268d2643dd22b0ba64fb553dc` |
| Range verifier constructor | chainId 100, programVK `0x61ea941f0861fe8e59c4e03e7d894bc34eb88d67d4df263078d5464b2f223e88`, rootC `0xedf3a1f810d95764e99c0db7affc52918f3bbc7444f222891d1675897a63cb2d`, recurserVK `0x93999d559c475be5716f223603c933fca15c5c29d06461ac8c88c6ec76676bec`, verifier `0x39f37851f80982f0484f03643afca141b3e1c26f`, poster `0xa3cc6116991f3616008ad1ccaec53ee64691f1c9`, anchor 49672329 `0x25e64f4b82c88bfd9e3988ff0908e3245a4c72c276cf0b3f04b03447069e14d1` stateRoot `0xb81d1389099d091f0dcd33b5b11000933c9afe28ee112ed2ee1af39a793c644c` |
| Guest ELF sha256 | `ebe6c54c8e4a9ffa28987e218c81dbdca48dd144f2b0c8a37bb1e6e14d51f562`; rollup guest program ebe6c54c (Gnosis ranges and EEZ batches) |
| ZisK | verifier VERSION v1.4.0-alpha, proofSystem zisk-pilfflonk-blake3-v1.4.0, family blake3 |
| Journal | Resume journal `sepolia-0xa3cc6116991f3616008ad1ccaec53ee64691f1c9-b1253db34efc5a60` kept on the deploying machine, not in the tree |
| Anchor source | Loopback Gnosis beacon API, slot 31537309 |
| Explorer source verification | Not submitted |

First accepted range (guest program ebe6c54c, fold of two 5-block proofs): 49672330..49672339 in tx [`0xc5a00514aced8e49fe1b27edc81093495479b6221827db175550a4c8ea9a370a`](https://sepolia.etherscan.io/tx/0xc5a00514aced8e49fe1b27edc81093495479b6221827db175550a4c8ea9a370a), block 12291303, gas 490,188.

## 20261207T224259Z sepolia (11155111)

| Item | Value |
|---|---|
| ZiskVerifier | [`0x49c14d81e151488268d2643dd22b0ba64fb553dc`](https://sepolia.etherscan.io/address/0x49c14d81e151488268d2643dd22b0ba64fb553dc), reused (deployed earlier) |
| ZiskVerifierAdapter | [`0x39f37851f80982f0484f03643afca141b3e1c26f`](https://sepolia.etherscan.io/address/0x39f37851f80982f0484f03643afca141b3e1c26f), reused (deployed earlier) |
| AirbenderSetupData | [`0x10c963273eff6c6175ce5be7b9929ac9b6a8a7de`](https://sepolia.etherscan.io/address/0x10c963273eff6c6175ce5be7b9929ac9b6a8a7de), tx [`0x183dc45253d0bea075c1e651979074b4557abea3ca51e0bc861cba4e03b891ab`](https://sepolia.etherscan.io/tx/0x183dc45253d0bea075c1e651979074b4557abea3ca51e0bc861cba4e03b891ab), block 12291540, gas 25577254 |
| AirbenderNullRegistry | [`0x430113b35dc405f645ad81f7894163254194adf7`](https://sepolia.etherscan.io/address/0x430113b35dc405f645ad81f7894163254194adf7), tx [`0xc7a347c010fb37d5a61772055f82e942b0e25cc155891d1c14f5b6e484465aad`](https://sepolia.etherscan.io/tx/0xc7a347c010fb37d5a61772055f82e942b0e25cc155891d1c14f5b6e484465aad), block 12291541, gas 430729 |
| GkrWhirVerifier | [`0x6f9fb703e4cf752a4a5ce985eed3811d7fab6e4a`](https://sepolia.etherscan.io/address/0x6f9fb703e4cf752a4a5ce985eed3811d7fab6e4a), tx [`0x093fe21989106d81b5adf2b8c6600dfd929ff97b8f87059aa5745e0d5393928f`](https://sepolia.etherscan.io/tx/0x093fe21989106d81b5adf2b8c6600dfd929ff97b8f87059aa5745e0d5393928f), block 12291542, gas 31585239 |
| AirbenderVerifierAdapter | [`0xcd4f815894b61e061bd18aa2a0f81e4fea7b7fad`](https://sepolia.etherscan.io/address/0xcd4f815894b61e061bd18aa2a0f81e4fea7b7fad), tx [`0xf0712093c7a03d2a2311d29ec5ff1aa0fbd2824e3b9583c08389b17a290bf530`](https://sepolia.etherscan.io/tx/0xf0712093c7a03d2a2311d29ec5ff1aa0fbd2824e3b9583c08389b17a290bf530), block 12291546, gas 2325246 |
| GnosisRangeVerifierMulti | [`0x8cdbdc8e0f645b5479546f22f1cd3213391e9234`](https://sepolia.etherscan.io/address/0x8cdbdc8e0f645b5479546f22f1cd3213391e9234), tx [`0x6c7644e37b6a7c2d78bf1d7dcff4fc98c1df951758138b9795b30a0f53f7fd69`](https://sepolia.etherscan.io/tx/0x6c7644e37b6a7c2d78bf1d7dcff4fc98c1df951758138b9795b30a0f53f7fd69), block 12291547, gas 6397980 |
| Adapter constructor | ziskVerifier `0x49c14d81e151488268d2643dd22b0ba64fb553dc` |
| Wrap verifier constructor | registry `0x430113b35dc405f645ad81f7894163254194adf7`, setup `0x10c963273eff6c6175ce5be7b9929ac9b6a8a7de`, setupHash `0x472fae200436f46ef61c0639942254a120424d59ac293dd323824aa9ac722fed`, finalPc 261596; code hash (Airbender rootC) `0x11e036fdfd62490ff03b6fc143b288159e74f4211177355d4d517e6d55a12feb` |
| Range verifier constructor | 2 of 2; chainId 100; ZisK leg (`0x39f37851f80982f0484f03643afca141b3e1c26f`, programVK `0x61ea941f0861fe8e59c4e03e7d894bc34eb88d67d4df263078d5464b2f223e88`, rootC `0xedf3a1f810d95764e99c0db7affc52918f3bbc7444f222891d1675897a63cb2d`, recurserVK `0x93999d559c475be5716f223603c933fca15c5c29d06461ac8c88c6ec76676bec`); Airbender leg (`0xcd4f815894b61e061bd18aa2a0f81e4fea7b7fad`, programVK `0x46414bf7c4765cdcd58ab161d1dd2c50c6cf95b25f29f1f75bf774b63a41d05a`, rootC `0x11e036fdfd62490ff03b6fc143b288159e74f4211177355d4d517e6d55a12feb`, no aggregate key); poster `0xa3cc6116991f3616008ad1ccaec53ee64691f1c9`, anchor 49672609 `0xbd78965456d1933dd22a4cf3c0074cb9741a5041b9cf04742ce868776c3bf194` stateRoot `0x5b78fe44339282f503ec2fff1e7afb77f7a58f170c1d0ed923480f1f7d1b5afc` |
| Guest ELF sha256 | `ebe6c54c8e4a9ffa28987e218c81dbdca48dd144f2b0c8a37bb1e6e14d51f562`; rollup guest program ebe6c54c (Gnosis ranges and EEZ batches) |
| ZisK | verifier VERSION v1.4.0-alpha, proofSystem zisk-pilfflonk-blake3-v1.4.0, family blake3 |
| Airbender | proofSystem airbender-l1-pessimistic-7c1e269, zksync-airbender 7c1e269 (PR #609 head, merged as 1132405b with the same tree), pessimistic conjecture |
| Airbender guest program | Rollup guest program `b7afee01d8b8318a4545901016e0c71da85938d1cd70009ea3c04e0d2f4cc106` (.bin sha256), programVK above is its L1 wrap chain hash |
| Journal | Resume journal `sepolia-0xa3cc6116991f3616008ad1ccaec53ee64691f1c9-f4914cdda30af62a` kept on the deploying machine, not in the tree |
| Anchor source | Loopback Gnosis beacon API, slot 31537594 |
| Explorer source verification | Not submitted |

## 20261209T174517Z sepolia (11155111)

Guest program e7b2144b (ZisK) and ea808cc9 (Airbender), Airbender batches joined in the proof. Deployed by the live loop (`z6m_live.py`, test mode, `settle_reuse`): only the range verifier is new, the six verifier contracts of 20261207T224259Z are reused; the loop deploys a new one on every restart or jump, at the same constructor apart from the anchor.

| Item | Value |
|---|---|
| GnosisRangeVerifierMulti | [`0xe7d1e1f62c522b79a3e6aee20a41d56a608901dc`](https://sepolia.etherscan.io/address/0xe7d1e1f62c522b79a3e6aee20a41d56a608901dc), tx [`0x76f2f5f9c89266dbb46a1b4a2db791aebcc2cb268dfc0dc35745fd15bb419598`](https://sepolia.etherscan.io/tx/0x76f2f5f9c89266dbb46a1b4a2db791aebcc2cb268dfc0dc35745fd15bb419598), block 12303679, gas 6397980 |
| Reused | ZiskVerifier `0x49c14d81e151488268d2643dd22b0ba64fb553dc`, ZiskVerifierAdapter `0x39f37851f80982f0484f03643afca141b3e1c26f`, AirbenderSetupData `0x10c963273eff6c6175ce5be7b9929ac9b6a8a7de`, AirbenderNullRegistry `0x430113b35dc405f645ad81f7894163254194adf7`, GkrWhirVerifier `0x6f9fb703e4cf752a4a5ce985eed3811d7fab6e4a`, AirbenderVerifierAdapter `0xcd4f815894b61e061bd18aa2a0f81e4fea7b7fad` |
| Range verifier constructor | 2 of 2; chainId 100; ZisK leg (`0x39f37851f80982f0484f03643afca141b3e1c26f`, programVK `0xb97e71d121d3e1be08686bf1b639792b957949202d2c1b36f9b0c959b9b5ce66`, rootC `0xedf3a1f810d95764e99c0db7affc52918f3bbc7444f222891d1675897a63cb2d`, recurserVK `0xaacb59144d6955799598d59e13063bbcb8810ce7db827a3c5fc71a6cce55b582`); Airbender leg (`0xcd4f815894b61e061bd18aa2a0f81e4fea7b7fad`, programVK `0x060bc8877e95d9bbc53b4a9de7a5336307b05e5a3174f57346321a413d8cd454`, rootC `0x11e036fdfd62490ff03b6fc143b288159e74f4211177355d4d517e6d55a12feb`); poster `0xa3cc6116991f3616008ad1ccaec53ee64691f1c9`, anchor 49703370 `0xe6a218716c07e2a0db1c08551cd5536e9216e4f87ff853acae5899eb58e54d43` stateRoot `0x6eba9fd7513a5b37b8d634b0894532c96bcf7d5216c6f9c7dd4c14759e3cd9e9` |
| Guest ELF sha256 | `e7b2144bfbe1a06bdd29a8b101e5132ae0f08ad1739bede9031742c9edc5bb19`; rollup guest program e7b2144b (Gnosis ranges, EEZ calldata, blob and live batches) |
| Airbender guest program | Rollup guest program `ea808cc964e25d65bd8fa76df8068844c953845ea143a862d14032d977e0056d` (.bin sha256); programVK above is its joined range key (`aggregated-key`); its single range key is `0x0b6ee826bec5a4d6d6bf47fbbbb52389f9a4c7943f99bc5e73d46751100b6708` |
| First ranges | 49703371..49703490, 12 consecutive ranges 2 of 2, first in tx [`0xc9594ad52a31703ef662d1a77ddd40dbb416c6316f10cba0b0a05f5dfd9fd0f9`](https://sepolia.etherscan.io/tx/0xc9594ad52a31703ef662d1a77ddd40dbb416c6316f10cba0b0a05f5dfd9fd0f9) (block 12303683), 4,625,304 gas each |
| Explorer source verification | Not submitted |

## 20261210T141050Z sepolia (11155111) EEZ rollup, 2 of 2

Timeless blob batches of an EEZ rollup proved by ZisK and Airbender (`docs/eez/sepolia.md`). Deployed by `rollup/ops/eez_sepolia/deploy.sh` through the poster guard at 0.05 gwei, from a key used only for this rollup. No ECDSA proof system, no mock.

| Step | Contract | Tx | Block | Gas |
|---|---|---|---|---|
| Funding, 0.2 ETH from the posting wallet | [`0x8c6fbd03b96cd7e3bd5028c6f465175e53baa099`](https://sepolia.etherscan.io/address/0x8c6fbd03b96cd7e3bd5028c6f465175e53baa099) | [`0x2fe45ae8a27122076eb26b2d7a571c4a1318a11c350c143d0c57c46b25a7a199`](https://sepolia.etherscan.io/tx/0x2fe45ae8a27122076eb26b2d7a571c4a1318a11c350c143d0c57c46b25a7a199) | 12309392 | 204,600 |
| EEZ registry | [`0x9598d57a9240247fa6f7da9ea9497c92a11053ed`](https://sepolia.etherscan.io/address/0x9598d57a9240247fa6f7da9ea9497c92a11053ed) | [`0xd325928c91da9ad6a038c443e42c318289152e98137ff2748536fb26fc795d64`](https://sepolia.etherscan.io/tx/0xd325928c91da9ad6a038c443e42c318289152e98137ff2748536fb26fc795d64) | 12309420 | 37,257,638 |
| ZilkwormProofSystem (ZisK) | [`0x053da74882d32a207f1d35ca7021aee6a05be7a5`](https://sepolia.etherscan.io/address/0x053da74882d32a207f1d35ca7021aee6a05be7a5) | [`0xa64d4463735556fb2d038531a8c3e4706fc110b2ddf6a5991a4c7782a3f074fd`](https://sepolia.etherscan.io/tx/0xa64d4463735556fb2d038531a8c3e4706fc110b2ddf6a5991a4c7782a3f074fd) | 12309423 | 1,824,432 |
| ZilkwormProofSystem (Airbender) | [`0xa37774bc98a454543b07733d076c475348ae7ede`](https://sepolia.etherscan.io/address/0xa37774bc98a454543b07733d076c475348ae7ede) | [`0xf3f46d07d74f19de2265dcc454858e6996cc5eb792f4996aea90bbb6f86c7bee`](https://sepolia.etherscan.io/tx/0xf3f46d07d74f19de2265dcc454858e6996cc5eb792f4996aea90bbb6f86c7bee) | 12309427 | 1,824,432 |
| Rollup implementation | [`0xc2a263ac70c6a626122c4a7d2a3419aee8ed807b`](https://sepolia.etherscan.io/address/0xc2a263ac70c6a626122c4a7d2a3419aee8ed807b) | [`0x655ca94f6830e3b483bf2bf1900e26a3cee80bb27bdb30436f330f093dcd7ca8`](https://sepolia.etherscan.io/tx/0x655ca94f6830e3b483bf2bf1900e26a3cee80bb27bdb30436f330f093dcd7ca8) | 12309430 | 5,501,251 |
| Rollup manager (proxy) | [`0x20a0ca3b306af7b88004e02c1ac02645f7cb1525`](https://sepolia.etherscan.io/address/0x20a0ca3b306af7b88004e02c1ac02645f7cb1525) | [`0xbef1f54ade74636a0d8d966770b4f6ec84219652800ff9c4f0faf0589dd1ed25`](https://sepolia.etherscan.io/tx/0xbef1f54ade74636a0d8d966770b4f6ec84219652800ff9c4f0faf0589dd1ed25) | 12309431 | 3,609,389 |
| registerRollup | [`0x9598d57a9240247fa6f7da9ea9497c92a11053ed`](https://sepolia.etherscan.io/address/0x9598d57a9240247fa6f7da9ea9497c92a11053ed) | [`0x05681aedfe1be9fc30cd033cf91f3d1bd5984196cfcfcd1d00dab02e8d5973e3`](https://sepolia.etherscan.io/tx/0x05681aedfe1be9fc30cd033cf91f3d1bd5984196cfcfcd1d00dab02e8d5973e3) | 12309432 | 473,150 |
| addProofSystem (ZisK) | [`0x20a0ca3b306af7b88004e02c1ac02645f7cb1525`](https://sepolia.etherscan.io/address/0x20a0ca3b306af7b88004e02c1ac02645f7cb1525) | [`0x71c430fa9286901b128e05e4696b5e3acacfedd8fa05c1e2ca012c228ea7da9d`](https://sepolia.etherscan.io/tx/0x71c430fa9286901b128e05e4696b5e3acacfedd8fa05c1e2ca012c228ea7da9d) | 12309433 | 135,601 |
| addProofSystem (Airbender) | [`0x20a0ca3b306af7b88004e02c1ac02645f7cb1525`](https://sepolia.etherscan.io/address/0x20a0ca3b306af7b88004e02c1ac02645f7cb1525) | [`0x1f8b2a0d63ad2b469e2bf29867c4763757a22115e83cd1f9c6473f459f899845`](https://sepolia.etherscan.io/tx/0x1f8b2a0d63ad2b469e2bf29867c4763757a22115e83cd1f9c6473f459f899845) | 12309434 | 135,601 |
| setThreshold(2) | [`0x20a0ca3b306af7b88004e02c1ac02645f7cb1525`](https://sepolia.etherscan.io/address/0x20a0ca3b306af7b88004e02c1ac02645f7cb1525) | [`0x99b909b6048a13620c32503d450d52ce22d85634244d5640ca8e86afd9757295`](https://sepolia.etherscan.io/tx/0x99b909b6048a13620c32503d450d52ce22d85634244d5640ca8e86afd9757295) | 12309435 | 26,111 |

| Item | Value |
|---|---|
| Rollup id | 1, threshold 2 |
| Guest-derived vkey | `0xa1fef9b83c708dc78b414aec15ca4312868a3d6f094c75aa3d37b6196fc848dc` (`eez_input --print-vkey`, this registry, chain 11155111), added to both proof systems |
| ZisK proof system | programVK `0xb97e71d121d3e1be08686bf1b639792b957949202d2c1b36f9b0c959b9b5ce66`, rootC `0xedf3a1f810d95764e99c0db7affc52918f3bbc7444f222891d1675897a63cb2d`, over `ZiskVerifierAdapter` `0x39f37851f80982f0484f03643afca141b3e1c26f` |
| Airbender proof system | programVK `0x0b6ee826bec5a4d6d6bf47fbbbb52389f9a4c7943f99bc5e73d46751100b6708` (rollup guest program), rootC `0x11e036fdfd62490ff03b6fc143b288159e74f4211177355d4d517e6d55a12feb` (wrap verifier code hash), over `AirbenderVerifierAdapter` `0xcd4f815894b61e061bd18aa2a0f81e4fea7b7fad` |
| L2 genesis | state root `0x1b90637345daa215f389594e638fe8e9ff98666f732e117aa9e26693e8c1b718`, block hash `0xf529f91385261a2555c0cf7cc379432ca40a244a113f542bfa1e6c959f1bf312`, L2 block time 6 s |
| Composer | eez-rollup0 `4c20a5bb` with `rollup/eez_prover/devnet/patches/0001` to `0007` |
| Explorer source verification | Not submitted |

## 20261210T181900Z sepolia (11155111) Gnosis Chain as an EEZ rollup (GIP-153), 2 of 2

Signed by the EEZ key through the poster guard (0.05 gwei cap). Rollup 1 above is retired (2026-12-10 18:01 UTC). Design: `docs/eez/gnosis.md`.

| Item | Value |
|---|---|
| Rollup | id 2 in registry `0x9598d57a9240247fa6f7da9ea9497c92a11053ed`, initial root = root of Gnosis block 49720700 `0x7c548257994e640982ab0e4b72d9ed93b51a1de7df27d1c47f36d99e752a2cd8` |
| Manager | [`0x4f59073d48f2e7c1378c418e1cbf208b5923c5bf`](https://sepolia.etherscan.io/address/0x4f59073d48f2e7c1378c418e1cbf208b5923c5bf) (EEZ reference `Rollup` behind a transparent proxy, threshold 2): impl tx [`0x1bda9cfd...4c1e`](https://sepolia.etherscan.io/tx/0x1bda9cfded1faa17645a67ff203e93e25d25ea655aca6438be2c4b3356134c1e) gas 5,501,251; proxy tx [`0xf183f0f5...bcf4`](https://sepolia.etherscan.io/tx/0xf183f0f54e75925972fb1d77b6b9fe45e3bf2ef1eb87463b3d39de66d2fabcf4) gas 3,609,389; `registerRollup` tx [`0xd64a2966...c090`](https://sepolia.etherscan.io/tx/0xd64a296683e9c290b01b2fb12c7c22ffb03c997a74252a626153abe2e225c090) block 12310556 gas 375,230 |
| ZisK proof system | [`0x21964e036dd33937d7ad905ad5051f92767b006c`](https://sepolia.etherscan.io/address/0x21964e036dd33937d7ad905ad5051f92767b006c), `GnosisEezProofSystem` over `ZiskVerifierAdapter` `0x39f37851f80982f0484f03643afca141b3e1c26f`; programVK `0xb97e71d121d3e1be08686bf1b639792b957949202d2c1b36f9b0c959b9b5ce66`, rootC `0xedf3a1f810d95764e99c0db7affc52918f3bbc7444f222891d1675897a63cb2d`, recurserVK `0xaacb59144d6955799598d59e13063bbcb8810ce7db827a3c5fc71a6cce55b582`; tx [`0xa2fbbc42...7d84`](https://sepolia.etherscan.io/tx/0xa2fbbc422722e9456bc01ab304cf12621cc8f81242c443d21666166e8e817d84) gas 7,589,484 |
| Airbender proof system | [`0x673724d4ada93797a8298cf034be65b5dd5e4b7a`](https://sepolia.etherscan.io/address/0x673724d4ada93797a8298cf034be65b5dd5e4b7a), over `AirbenderVerifierAdapter` `0xcd4f815894b61e061bd18aa2a0f81e4fea7b7fad`; programVK `0x060bc8877e95d9bbc53b4a9de7a5336307b05e5a3174f57346321a413d8cd454`, rootC `0x11e036fdfd62490ff03b6fc143b288159e74f4211177355d4d517e6d55a12feb`, no aggregate key; tx [`0x801a75dc...abe5`](https://sepolia.etherscan.io/tx/0x801a75dc0fb56f856b147bc69b170a6f92fa2c81502b2fd5b152e891d226abe5) gas 7,589,100 |
| Manager vkeys | each proof system's programVK; `addProofSystem` gas 135,589 and 135,601 |
| Pinned poster | `0x8c6fbd03b96cd7e3bd5028c6f465175e53baa099` (EEZ key; batches are sender-bound) |
| First accepted range | Gnosis 49720701..49720710, tx [`0x6443245a...d97a`](https://sepolia.etherscan.io/tx/0x6443245a261d31523bbc0f1fed9d03ad0fb1a25f45c728a6bf97d8355937d97a), block 12310565, gas 4,727,704 |
| Explorer source verification | Not submitted |
