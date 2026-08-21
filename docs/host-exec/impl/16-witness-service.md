# 16 — Continuous witness service

`zilk_core/node/http_client.{hpp,cpp}`, `el_fetch.{hpp,cpp}`, `cli/service.cpp`
· depends on 08, 13 · **running**

Not in the original plan. It exists because the pieces needed for it were already built and it
turns the one-shot mainnet replay into something that runs against every new block — which is how
the absent-slot bug would have been caught in hours rather than found by hand.

## 16.1 What it does

```
poll eth_blockNumber  →  for each block, `lag` behind the tip:
    debug_getRawBlock(n)            the canonical RLP, no JSON round trip
    debug_executionWitness(n)       the parent-state witness
    import_witness()                rebuild the flat pre-state in a fresh HostDb
    BlockPipeline::execute()         execute, fold, emit the MFBD
    require header.state_root
```

The MFBD is the product; the root match is the check. A failure keeps the block RLP and a summary
so it can be reproduced offline without a running EL.

```
$ ./run-witness-service.sh
block 25796482  VALID    txs=271  gas=25257346  witness=7733432   acc=687   slots=1197
block 25796483  VALID    txs=137  gas=12642068  witness=4443840   acc=402   slots=714
block 25796484  VALID    txs=349  gas=43134060  witness=11425536  acc=959   slots=2266
```

## 16.2 What it is not

It sources its pre-state from a **third party's** witness, not from its own state. So it cannot
serve `debug_executionWitness` for arbitrary history, and it is not the node.

But that is also the reason to keep it after full-state sync lands: a received witness is
*minimal for its producer's traversal*, so any divergence in ours shows up immediately as a
missing node. **Against a complete node store the absent-slot class of bug is invisible** — the
spurious empty leaf is inserted, recognised as empty, cascade-deleted, and the trie ends up
correct. This is the only configuration in which it is observable at all (STATUS.md).

Corollary: after unit 09, run **both** — full-state for the real service, witness-fed as the
canary.

## 16.3 Design notes worth keeping

**Erigon frames large responses chunked.** `Content-Length` for small replies,
`Transfer-Encoding: chunked` for anything big — so a mainnet witness arrives chunked every time.
The client has to implement both; chunked is the common path here, not the exception.

**A keep-alive socket closed while idle is indistinguishable from a fault** until the first
write, so `post_json` reconnects once before reporting an error.

**Stay `lag` blocks behind the tip** (default 6). A block at the very head can be reorged out
from under the witness fetch, which would read as a spurious failure. The service also re-checks
that `witness.headers.back()` really is the fetched block's parent and retries if not.

**A fresh store per block.** Carrying the previous block's store forward would mask exactly the
gaps this service exists to find.

## 16.4 The bug it found on its first run

`assemble_mfbd` refused any account whose `code_hash` was non-empty but whose code was not in the
recorder, returning `kWitnessIncomplete`. That is wrong: the recorder only holds code that was
actually **read**, and a contract can be in the read set without its code being fetched —
receiving value touches the account, not the code. Leaving `code_store_len` at 0 is correct and
smaller.

Safe because the guest performs the same execution over the same pre-state, so any code it reads
is code the host read. The `code_hash` is in the leaf RLP either way, so the root is unaffected.

The single-block replay never hit this because its fixture happened to carry code for everything
it touched. Three live blocks found it immediately — which is the argument for the service.

## 16.5 Still to do

- WS `newHeads` instead of polling (§13.5). Polling at 4 s against a 12 s slot is adequate, so
  this is not urgent.
- Reuse one store across blocks once full state exists, rather than rebuilding per block.
- Prometheus-shaped counters; today it prints a totals line every 25 blocks.
