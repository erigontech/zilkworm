# txfeed

Feeds pending transactions from an Erigon standalone sentry into a zilkworm-node's pool (JSON-RPC `z6m_pendingTransactions`, the node's wire name). The binary is `z6m-txfeed`.

- Posts go through a ring buffer (90 s, 20k txs, 64 MiB of blobs). A failed post is retried with backoff (0.2 s to 2 s, 2 s HTTP timeout); hashes count as seen only once posted. A lost reply can cause one repeat post; the pool ignores repeats.
- One log line per outage (start, end, buffered, dropped); counters every 30 s (received, requested, posted, dropped, buffered, buffered_max). All lines carry a UTC timestamp.
- Announced hashes are tracked for 5 s and re-requested from another announcer; announcements over 256 hashes are sent in chunks. `seen` has two generations of 150k hashes.

Build, vet and test need an Erigon 3.7.x checkout (the sources are copied to `cmd/txfeed` there for the run and removed after):

    ERIGON_SRC=<erigon checkout> [OUT=<binary>] tools/txfeed/make.sh [build|vet|test]

Flags: `-node URL` (node JSON-RPC, required; `-z6m` is the old name), `-sentry ADDR` (127.0.0.1:9091), `-cl URL` (beacon API, 127.0.0.1:5053), `-max-age 90s`, `-max-txs 20000`, `-max-blob-mb 64`, `-post-timeout 2s`, `-inflight-ttl 5s`, `-status-every 30s`, `-stats-every 30s`.

Tests: `feed/` has unit tests and an outage test against a mock node (`TestOutage60s`, 60 s of refused posts, skipped with `-short`); `main_test.go` runs the program against a mock sentry, CL and node.
