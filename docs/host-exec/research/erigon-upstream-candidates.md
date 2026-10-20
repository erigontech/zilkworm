# Research/Plan — Upstream candidates for erigontech

**Date:** 2026-10-19 · **Status:** research/plan · **Scope:** what z6m should upstream to erigontech/erigon, what to keep local, and what needs no negotiation at all.

**Note (2026-10-19):** the evmone z6m-reuse push resolved the same day this was researched — pushed host-exec 70a298a0..186a748e, zevmone z6m-reuse tip now a5ceda0a. The "must push before host-exec" item below is historical record.

## TL;DR

Zero source patches are carried: the Erigon build tree is a pristine clone at release 8c1e3893d7 with exactly four untracked additions (our own files, copied in so they build against Erigon's go.mod), and all binaries were built from unpatched sources. Three PRs are ranked to upstream now: the dump_state `--latest` RangeAsOf fix (trivial fix to a stock file), `integration dump_state_full` (highest value-per-line, uncontroversial), and a sentry README docs PR (near-zero effort). `dump_state_diff` is upstream-later, design-first via issue; z6m-txfeed needs nothing upstream and the planned block-body fetcher requires zero negotiation. The evmone z6m-reuse submodule push — the one blocker to pushing host-exec — is resolved as of 2026-10-19.

---

## Baseline facts (verified locally)

- The Erigon build tree /mnt/Nodes_Nuc/erigon-v371 is a pristine clone at release commit 8c1e3893d7 ("[r3.7] release: Erigon v3.7.1 (#24488)", 2026-10-01). `git status --short` shows exactly four untracked additions and ZERO modified files: cmd/integration/commands/dump_state_diff.go, cmd/integration/commands/dump_state_full.go, cmd/z6m-txfeed/main.go, cmd/z6m-txsign/main.go. These are our files, copied in only so they build against Erigon's go.mod. All binaries in /home/somnath/Documents/code/ethnode/bin/ (erigon, sentry, integration-371, z6m-txfeed) were built from unpatched sources. Conclusion: we carry no source patches to Erigon at all — everything Erigon-side is either stock or additive files.
- In 3.7.x there is no separate erigon-lib: go.mod is `module github.com/erigontech/erigon` with no erigon-lib require, sentryproto lives inside the erigon repo at node/gointerfaces/sentryproto/, and github.com/erigontech/erigon-lib now 404s. Single upstream target: erigontech/erigon.
- The copies in /home/somnath/Documents/code/z6m/docs/host-exec/erigon/ are byte-identical (md5-verified) to the untracked worktree copies; docs/host-exec/ is the provenance record, the worktree is where they compile.

## Ranked candidates

### 1. "Always as-of" read pinning for dump_state's --latest (fix to stock file) — UPSTREAM NOW

- What: stock /mnt/Nodes_Nuc/erigon-v371/cmd/integration/commands/dump_state.go (598 lines) uses `tx.Debug().RangeLatest(...)` when the target block is the execution tip (lines 397-406, comment "At the execution tip the latest-state iterator is enough"). It is not, on a node that keeps executing: our dump_state_full.go (lines 177-192, comment block) records the incident — a dump taken while Erigon was staged-syncing recorded the deposit contract's balance ~4000 blocks ahead of the block the metadata claimed, unreproducible root. Our tool always uses `RangeAsOf(..., Max(block)+1)` even at the tip, "costs nothing at the tip and makes the dump mean what its metadata says".
- Where it lives today: the fix is embodied in our dump_state_full.go:177-196; the fix to stock is a ~5-line change in openAccountsIterator/its caller in dump_state.go.
- Upstream status: absent; the torn-scan assumption is live in master.
- Effort/risk: trivial PR, tiny blast radius, easy to justify with the incident.
- Recommendation: upstream now — cheapest correct-first PR, builds credibility for the two bigger ones.

### 2. `integration dump_state_full` — full flat-state export with preimages, safe on a live node — UPSTREAM NOW (generalized)

- What: 378-line new cobra command (docs/host-exec/erigon/dump_state_full.go). Emits .acct (addr[20] nonce[8] balance[32] code_hash[32]), .stor (addr‖slot‖value, i.e. storage preimages, which geth's snapshot cannot give), .code (by address), .hdrs (257-header window for BLOCKHASH), .meta.json; flags --block/--latest/--dry-run. Two non-obvious properties: opens the DB read-only with applyMigrations=false so it never takes EXCLUSIVE against a running node (comment at lines 105-112; stock dump_state passes true), and EnableReadAhead for full-domain scans (line 117). It deliberately does NOT emit trie nodes: kv.CommitmentDomain holds Erigon's nibble-prefix BranchData, not portable hash-keyed RLP (comment lines 37-39); the receiver rebuilds the trie and root-checks.
- Why we need it: mainnet bootstrap (ethnode/mainnet-import.sh runs `integration-371 dump_state_full --latest` against the live mainnet Erigon) and the hoodi export/import (ethnode/hoodi-export-import.sh). The root-verified rebuild is what let us swap a 1,070 GB damaged database for a clean 612 GB one (ops-log 2026-10-15 "database rebuilt and swapped").
- Upstream status: absent from master (verified: cmd/integration/commands/ on main has no dump_state_full.go). Closest: merged PR #9414 "dump_state" (kvio accounts/storage/codes dump) — but it explicitly requires a FRESH Erigon3 DB, refuses historical DBs, and has no live-node AsOf pinning; open PRs #17371/#17408 (incremental dump) extend that same fresh-DB design. Our tool's differentiators: works on a live, months-old node; tear-free; preimage-bearing; anchorable (headers).
- Effort/risk: small-medium PR. The record layout is already Erigon-neutral (fixed-width binary derived from the domains); the main generalization is adopting Erigon's own output conventions (e.g. kvio or the snapshots/ layout) and arguing the applyMigrations=false open path.
- Recommendation: upstream now, right after item 1 — highest value-per-line, uncontroversial capability (nothing upstream can do this today).

### 3. `integration dump_state_diff` — range state-diff export + resident --serve mode — UPSTREAM LATER (design first)

- What: 448-line new command (docs/host-exec/erigon/dump_state_diff.go). Walks Accounts/Storage/Code domain history via `HistoryRange(domain, fromTx, toTx)` to collect touched keys, reads each key's end-of-range value via `GetAsOf(domain, key, toTx)`, and emits the NET change over (from, to]: .dacct/.dstor/.dcode/.dhdrs/.dmeta.json, including deletion spelling, headers for every block in the range (snapshot-aware under --prune.mode=minimal — comment lines 125-128), and from/to state roots so the receiver can root-verify. Plus --serve: stays resident, reads "<from> <to> <out>" lines on stdin, answers OK/ERR (lines 100, 405-438), because the cold datadir open costs 25-90 s against 9-23 s of real work per range.
- Why we need it: it IS z6m's catch-up mechanism (the 2026-10-14 redesign, design-review-catchup-throughput.md; ops-log "2026-10-14 — catch-up redesigned"). Before: per-block replay at 0.66 blocks/s and 81.4 MB written/block. After: 2,770-block diff dumped in 18 s, apply end-to-end 1.83 -> 3.2+ blocks/s, 6.3 MB/block, root-verified. z6m_node keeps the tool resident as a child process (DumpServer, zilk_core/node/cli/z6m_node.cpp:69-140) speaking the stdio protocol; --catchup-erigon drives it (run-z6m-node.sh:65-70).
- Upstream status: absent (verified master). Nothing upstream walks domain history to export a range diff; the snapshot pipeline is torrent-based full snapshots instead.
- Effort/risk: the Erigon-side logic (HistoryRange + GetAsOf + serve protocol) is fully Erigon-generic and would land cleanly in cmd/integration/commands/; the one z6m-specific part is the byte-exact record encoding (dacctRecordLen/dstorRecordLen constants, the emptyCodeHash substitution rule, lines 58-67). To upstream, that must be generalized: either an Erigon-native diff format, or a pluggable encoder with our z6m encoder kept local. Medium risk of being contested: upstream may prefer range-diff export built into their snapshot/torrent stack, and a resident-daemon mode is a new shape for an integration command.
- Recommendation: upstream later — propose the design (issue first) after items 1-2 establish the relationship. Carrying it locally has a real recurring cost: ops-log 2026-10-12 records "integration refreshed to match" on the 3.5.5 -> 3.7.1 upgrade, and import paths churn between minors.

### 4. Standalone-sentry usage pattern — ALREADY UPSTREAM; only a docs gap — UPSTREAM NOW (docs only)

- What we run: Erigon's stock `sentry` binary with no execution client — ethnode/run-sentry.sh (24 lines): --sentry.api.addr=127.0.0.1:9091 --port=30304 --maxpeers=100 --nat=none --discovery.dns=enrtree://...@all.mainnet.ethdisco.net --staticpeers=<two bootnodes>. The sentry "learns the chain (genesis, forks, head) from whoever calls SetStatus — z6m-txfeed — so no execution client is involved". Peer acquisition needed configuration (DNS discovery + static peers), not code (speed-loop.md row 3: pool fills at ~1,000 txs/min once the sentry has peers; 41-46% of block txs in-pool).
- Upstream status: fully supported by stock code (worktree has zero sentry modifications). Gap: /mnt/Nodes_Nuc/erigon-v371/cmd/sentry/README.md only documents the sentry-as-adjunct-to-erigon modes and does not mention that a standalone sentry with no chain DB gets its eth/68 status entirely from a gRPC client's SetStatus (status_data_provider.go is DB-backed and empty-dir-safe only in the sense that the feeder supplies status).
- Recommendation: upstream now as a small README/docs PR — near-zero effort, genuinely useful to anyone building an out-of-process consumer.

### 5. z6m-txfeed and the planned historical body fetcher — NO UPSTREAM CHANGES NEEDED

- Today: docs/host-exec/erigon/z6m-txfeed/main.go (327 lines) plays the EL side against the stock sentry gRPC: SetStatus with ForkData from `forkid.GatherForks` (eth/68 status, lines 87-108), subscribes Messages for TRANSACTIONS_66 / POOLED_TRANSACTIONS_66 / NEW_POOLED_TRANSACTION_HASHES_66/68 (lines 249-254), requests announced txs via SendMessageById with GET_POOLED_TRANSACTIONS_66 (lines 315-317), forwards to z6m's `z6m_pendingTransactions` JSON-RPC with blob sidecars.
- For the planned GetBlockBodies_66 extension, everything required already exists in 3.7.1 and current master:
  - MessageId_GET_BLOCK_BODIES_66 = 23 (node/gointerfaces/sentryproto/sentry.pb.go:54).
  - SendMessageById accepts ANY resolvable message id — no allowlist (p2p/sentry/sentry_grpc_server.go:1136-1163); SendMessageByMinBlock explicitly allows GetBlockBodiesMsg (line ~1116) so peer selection by height also works.
  - Inbound BlockBodiesMsg is forwarded to subscribers (sentry_grpc_server.go:471-481) — the only gate is `hasSubscribers` (line ~1140): the fetcher MUST include BLOCK_BODIES_66 in its MessagesRequest or responses are silently dropped.
  - Constraint to respect: SendMessageToRandomPeers and SendMessageToAll forbid request-type messages (broadcast-only allowlists, lines ~1190-1240) — use ById/ByMinBlock.
  - Peer management is complete: Peers/PeerCount/PeerById/AddPeer/RemovePeer/TrustedPeer/PenalizePeer/SetPeerLatestBlock/SetPeerMinimumBlock/SetPeerBlockRange (sentry_grpc.pb.go interface, lines 51-77).
  - Upstream itself does exactly the planned call: execution/p2p/message_sender.go:50-52 SendGetBlockBodies sends sentryproto.MessageId_GET_BLOCK_BODIES_66, and p2p/protocols/eth/protocol.go:300 has GetBlockBodiesPacket66. So the pattern is first-party; a standalone fetcher is the same shape as upstream PR #12728's stated use of sentinel standalone mode ("can be used for out-of-sentry operations, like fetching block bodies ... in external tools").
  - One small convenience missing: there is no EncodeGetBlockBodies66 helper in txnprovider/txpool (only EncodeGetPooledTransactions66, txnprovider/txpool/pool_txn_packets.go:68). The RLP is trivial or use the eth package types; an upstream PR adding the encoder+decoder with round-trip tests would be a trivial, uncontroversial goodwill PR.
- Recommendation: keep z6m-txfeed local (it is z6m's integration glue — it posts to z6m_pendingTransactions); optionally upstream the encoding helper now. The body-fetcher work itself needs zero upstream negotiation — that de-risks the catch-up plan.

## Deliberately not to upstream

- The z6m diff byte format (.dacct/.dstor/.dcode layouts and the emptyCodeHash rule) — z6m's own contract with z6m_diff apply; the receiver root-verifies so the format only has to satisfy one consumer. Generalize to an Erigon-native format in any upstream PR (item 3) and keep the byte-exact encoder local.
- z6m_diff apply, z6m_export/z6m_import, --no-hash-nodes — all z6m-internal. --no-hash-nodes specifically is about z6m's path-keyed trie store (design-z6m-as-built.md §2.1/§17.12), not about Erigon's format; the only Erigon relation is that our dump tools refuse to emit Erigon's CommitmentDomain because it is not portable.
- z6m-txfeed as a whole and z6m-txsign (39-line test-signature printer) — z6m-specific integration and fixtures.
- The engine_getBlobs passthrough — z6m Engine API behavior (zilk_core/node/engine_api.cpp:343-475): forwards V1/V2 to Erigon's authrpc (ops-log 2026-10-12: fixed 417k Lighthouse GetBlobsNotSupported errors), encodes Erigon behaviors like the 128-blob cap answered -38004 and null-for-mismatched-proof-kind. Worth at most a docs note upstream; the Lighthouse capability-cache gotcha (must restart the CL, not just z6m, after changing advertised capabilities) is operational, not code.

## Appendix. Also surfaced — submodule push blocker (resolved)

Before pushing the z6m host-exec branch, the evmone submodule's local branch `z6m-reuse` (4 commits on top of public 152ce4d0, tip 038a5f2d) had to be pushed to erigontech/zevmone (the submodule's origin) — otherwise every fresh clone fails `git submodule update` with "not our ref 038a5f2d" (speed-loop.md "Before this branch is pushed", state at fc679159). [RESOLVED 2026-10-19: pushed; tip now a5ceda0a; host-exec pushed the same day.]

## Sources

- PR #9414 — integration dump_state (kvio, fresh-DB only): https://github.com/erigontech/erigon/pull/9414
- PR #17371 — dump_state incremental mode (--intx): https://github.com/erigontech/erigon/pull/17371
- PR #17408 — dump_state incremental via snaptype: https://github.com/erigontech/erigon/pull/17408
- PR #12728 — sentinel standalone mode ("fetching block bodies ... in external tools"): https://github.com/erigon/erigon/pull/12728
- Erigon docs — integration CLIs: https://docs.erigon.tech/advanced/integration-clis
