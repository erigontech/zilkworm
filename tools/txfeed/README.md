# txfeed

Feeds pending transactions from an Erigon standalone sentry into a zilkworm-node's pool (JSON-RPC `z6m_pendingTransactions`, the node's wire name). The binary is `z6m-txfeed`.

- Posts go through a ring buffer (90 s, 20k txs, 64 MiB of blobs). A failed post is retried with backoff (0.2 s to 2 s, 2 s HTTP timeout); hashes count as seen only once posted. A lost reply can cause one repeat post; the pool ignores repeats.
- One log line per outage (start, end, buffered, dropped); counters every 30 s (received, requested, posted, dropped, buffered, buffered_max). All lines carry a UTC timestamp.
- Announced hashes are tracked for 5 s and re-requested from another announcer; announcements over 256 hashes are sent in chunks. `seen` has two generations of 150k hashes.

Build, vet and test need an Erigon 3.7.x checkout (the sources are copied to `cmd/txfeed` there for the run and removed after):

    ERIGON_SRC=<erigon checkout> [OUT=<binary>] tools/txfeed/make.sh [build|vet|test]

Flags: `-node URL` (node JSON-RPC, required; `-z6m` is the old name), `-chain NAME` (mainnet; also gnosis, chiado, or a chain id 1, 100, 10200), `-sentry ADDR` (127.0.0.1:9091), `-cl URL` (beacon API, 127.0.0.1:5053), `-el URL` (execution client JSON-RPC; when set, the head comes from its `eth_getBlockByNumber latest` instead of `-cl`), `-max-age 90s`, `-max-txs 20000`, `-max-blob-mb 64`, `-post-timeout 2s`, `-inflight-ttl 5s`, `-status-every 30s`, `-stats-every 30s`.

Tests: `feed/` has unit tests and an outage test against a mock node (`TestOutage60s`, 60 s of refused posts, skipped with `-short`); `main_test.go` runs the program against a mock sentry, CL and node, checks each chain's status (network id, chain id, genesis, fork ids against Erigon's own vectors) and runs Chiado with the head from a mock EL.

`-chain` takes genesis hash, fork schedule (block and time forks), network id, terminal total difficulty and the tx parse chain id from Erigon's chain specs (`execution/chain/spec`); mainnet keeps its total difficulty at the merge block. Other post-merge chains (Gnosis, Chiado) send the spec's terminal total difficulty, not the chain's real one: eth/69 has no TD field and peers do not check it on eth/68. The sentry has no chain flag: it learns the chain from the feeder's status.

## RPC poller for Gnosis chains

`rpc_feed.py` feeds a node from an execution client's own txpool over JSON-RPC instead of from a sentry. Python (stdlib only) is a tooling choice. It needs no sentry and no Erigon checkout; `z6m-txfeed -chain gnosis` with a sentry is the p2p alternative.

| Item | Value |
|---|---|
| Source | `txpool_content` (pending and queued hashes), then batched `eth_getRawTransactionByHash` for new hashes; one request at a time |
| Sink | `z6m_pendingTransactions` on the node's diff port, posts of `--chunk` txs |
| Batch size | `--chunk` (100) caps each `eth_getRawTransactionByHash` batch; Erigon refuses batches above `--rpc.batch.limit` (default 100) |
| Chains | Any: the EL has already checked the chain id. At start the EL's `eth_chainId` is compared with the node's `/checkpoint` `chain_id`, retried each poll until the node answers; nothing is fetched or posted before that; a mismatch exits 64 |
| Dedupe | By hash: raw bytes are fetched once per tx and held while the EL's pool lists it, so memory follows the EL's pool size |
| Node restart | Every `--repost-every` s (60) all held txs are posted again, so a restarted node's empty pool refills; the pool ignores repeats |
| Failure | A failed EL poll or node post is retried at the next poll; a batch error fails the whole poll; a hash missing from a batch reply is fetched again; only an explicit null counts as `gone`. One log line per distinct error, per path |
| Blob txs | Sidecars are not forwarded: the raw tx goes to the pool without blobs, commitments or proofs |
| Load | Each poll reads the whole `txpool_content`, tx bodies included; on a large pool raise `--poll` |
| Log | One JSON line every `--status-every` s: `polls`, `el_pool`, `gone`, `posted`, `accepted`, `reposts`, `node_pending`, `el_err`, `node_err` |
| Stop | SIGTERM or SIGINT, exit 0 |
| Run | `python3 -I tools/txfeed/rpc_feed.py --el http://127.0.0.1:<el-rpc> --node http://127.0.0.1:<diff-port>` |
| Flags | `--poll 1.0` (min 1 s), `--chunk 100`, `--status-every 30`, `--repost-every 60` (0: never), `--timeout 10`, `--pending-only` |
| EL needs | HTTP JSON-RPC with the `txpool` and `eth` namespaces (Erigon `--http.api=eth,txpool,...`) |
