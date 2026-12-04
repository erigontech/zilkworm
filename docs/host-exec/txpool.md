# Standalone transaction pool for z6m

z6m has no p2p stack. The pool is split in two pieces that stay consistent
because only z6m ever validates:

```
mainnet p2p ──▶ Erigon standalone sentry (bin/sentry, gRPC 9091, p2p 30304)
                       │  gossip: Transactions, NewPooledTransactionHashes, PooledTransactions
                       ▼
                 z6m-txfeed (Go; plays the EL side of the sentry protocol)
                       │  sets status from the CL's head; requests announced txs;
                       │  forwards raw txs + blob sidecars
                       ▼  JSON-RPC z6m_pendingTransactions (diff port 8571)
                 z6m TxPool (C++): validates against z6m's own state
                       │  chain id, signature, nonce ≥ account nonce, balance ≥ worst-case cost;
                       │  replacement at +10 % fee; bounded; blob sidecars kept
                       ├──▶ engine_getBlobs answered from the pool (passthrough as fallback)
                       ├──▶ between blocks: pre-execute pending txs on the head, warm rows + trie paths
                       └──▶ on each block: drop included txs, stamp their senders, sweep stale nonces after commit
```

Why not Erigon's standalone txpool binary: it validates against an Erigon
execution node's state over Erigon's remote-KV gRPC and takes its state-change
stream from that node. Implementing those two services in z6m is a larger job
than the feeder, and the pool must agree with *z6m's* state anyway.

## Running

```
./run-sentry.sh      # Erigon sentry, DNS discovery for mainnet, no EL needed
./run-txfeed.sh      # feeder: sentry -> z6m (needs Lighthouse-3 on 5053 for the head)
```

As deployed beside the live node (docker, restart policy, paths, checks): [txfeed-setup.md](txfeed-setup.md).

The feeder is built from [tools/txfeed](../../tools/txfeed/README.md); it buffers and retries posts while the node is down.

z6m keeps the pool by default (`--no-txpool` disables; `--txpool-max`,
default 50,000). `txpool_status` on the diff port reports counters. The
newPayload VALID log line carries `txs`, `pool_hits` (block transactions the
pool held) and `pool_warmed` (those it had already pre-executed on the head);
the status line carries the pool and pre-warm counters.

## What it buys

A block's transactions that were already pre-executed on the head arrive with
their rows and trie paths in memory and their senders recovered: the
per-block speculative pass and the sender recovery shrink with coverage, and
the critical path tends toward execution + fold + witness.

## Limits

- Sidecars arrive only for transactions the feeder fetched as pooled
  transactions (eth/68); gossip-only blob transactions have no sidecar.
- The pool's view of balances is the head's; it does not simulate pending
  spending across a sender's queued transactions.
- No gossip out: z6m never announces or relays.
