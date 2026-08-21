# 12 — `eth_*` and `debug_executionWitness`

`zilk_core/node/eth_api.{hpp,cpp}`, `debug_api.{hpp,cpp}` · depends on 07, 08, 10

The public port. `debug_executionWitness` is the reason the whole project exists; the `eth_`
methods are the minimum to keep Lighthouse and the prover's fetcher happy.

## 12.1 `eth_*` surface

| Method | Source |
|---|---|
| `eth_chainId` | config |
| `eth_syncing` | `false` when head is fresh; `{startingBlock, currentBlock, highestBlock}` otherwise |
| `eth_blockNumber` | `pipeline.head()`, atomic, no DB |
| `eth_getBlockByNumber` / `ByHash` | `headers` + stored bodies; `fullTransactions` supported |
| `web3_clientVersion`, `net_version`, `net_listening` | static |

Not implemented, and the error message should say why: `eth_call`, `eth_getBalance`,
`eth_getStorageAt`, `eth_getLogs`. They are all trivially serviceable from the flat DB and will
be asked for — but each one is a new consistency surface (historical state, log indices) and none
is needed by the CL or the prover. Add on demand.

## 12.2 `debug_executionWitness(blockNrOrHash, mode?)`

```
debug_executionWitness(spec, mode = "geth"):
 1 resolve spec -> block_number (hash via `canonical` reverse lookup, tags via head/finalized)
 2 if number > head or number < head - retention:
       -32000 "witness not retained: available range [head-512, head]"
 3 bytes = db.get(witness, number)                    # the byproduct cache, unit 08 step 7
 4 if miss (evicted, or witness_skipped):
       bytes = reexecute_for_witness(number)          # §12.3
 5 mode == "mfbd" -> {"mfbd": "0x..."}                # hex, one field
    mode == "geth" -> decode the bundle and re-emit {state, codes, keys, headers}   # §12.4
```

Two modes because there are two consumers. The prover wants `mfbd` — it is what it feeds the
guest, and it skips a JSON encode/decode round trip of tens of MB. Everything else in the
ecosystem speaks geth's shape. Default is `geth` for compatibility; the prover passes `mfbd`.

## 12.3 Re-execution for an in-window miss

```
reexecute_for_witness(n):
    r = db.begin_read()                      # MVCC snapshot at the CURRENT head
    unwind a scratch overlay from head down to n-1 using `undo` records n..head
    execute block n against that overlay with a fresh recorder
    assemble and return; do not commit anything
```

This runs on an RPC worker, not the pipeline, and it must not touch the writer. The overlay is a
read-through layer over the snapshot: `undo` records give the pre-images, so the overlay is
`{key -> pre-value}` accumulated backwards from head to `n-1`, and reads consult it before the
snapshot.

**The node store needs no unwinding** — nodes are immutable and nothing within the retention
window is swept, so block `n`'s trie walk finds its nodes exactly where it left them. That is the
second place hash-keying pays off (the first is unit 01 §1.5), and it is what makes this feature
cheap enough to bother with.

Cost is one block execution plus the overlay build. Rate-limit it: at most one concurrent
re-execution, queue depth 4, `-32000` beyond that. Otherwise a caller sweeping a range of blocks
starves the pipeline of CPU.

## 12.4 Emitting geth's shape from an MFBD

The bundle is our format; geth's `{state, codes, keys, headers}` is a flat list of RLP nodes,
bytecodes, preimages and ancestor headers. Projecting back out:

```
state   <- every node_store body's FlatKv payload
codes   <- every code_store body's FlatKv payload
keys    <- every account address (20 B) + every slot key (32 B) from the prestate blob
headers <- the ancestors_rlp section
```

`keys` is where we are strictly better than geth, whose witness carries no preimages at all —
`prover/common/src/fetcher.rs` logs a warning about exactly that. Ours has them because the flat
DB is plain-keyed, so the preimage is the key we looked up.

Erigon's `ExecutionWitnessResult` (`rpc/jsonrpc/debug_execution_witness.go:538`) is the field-name
and semantics reference: `codes` is "bytecodes accessed via GetCode/GetCodeSize", not everything
deployed. Ours matches, since the recorder only sees code that was actually read.

## 12.5 `debug_executionWitnessRange` (extension)

The prover wants blocks in bulk. `debug_executionWitnessRange(from, to, mode)` streams a
concatenated MFBD envelope with `n_bundles = to - from + 1`, which the guest already supports
(`docs/flat_witness_bundle.md` §3.1 multi-block). Cap the range at 32 and at 512 MB.

This is worth having early: it turns "prove a range" from N HTTP round trips into one.

## 12.6 Tests

- **unit** — range boundaries: `head + 1`, `head - retention - 1`, and a hash that is not
  canonical, all produce the documented error rather than a wrong witness.
- **unit** — geth-shape projection from a known bundle equals a golden JSON fixture.
- **integration** — `mode: "mfbd"` output fed to `StateTransition::run()` replays to the block's
  state root, for every block in a 100-block test chain.
- **integration** — `reexecute_for_witness` for block `head - 100` produces a witness
  byte-identical to the one cached at execution time. This pins the overlay logic in §12.3, and
  it is the test most likely to fail first.
- **differential** — against a third-party `debug_executionWitness` for the same mainnet block:
  assert our node set is a superset of theirs and both bundles replay to the same root. Erigon's
  `CompareWitnessNodeSets` (`rpc/jsonrpc/witness_parity.go:45`) is a ready-made model for the
  report shape.
