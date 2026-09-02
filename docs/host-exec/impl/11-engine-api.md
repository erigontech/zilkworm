# 11 — Engine API

`zilk_core/node/engine_api.{hpp,cpp}` · depends on 08, 10 · drives the chain

The EL never builds blocks, which removes most of the surface. What remains is
`newPayload`, `forkchoiceUpdated`, and enough metadata for a CL to accept us.

Reference while writing this: `silkworm/rpc/commands/engine_api.hpp` for the method list and
`silkworm/rpc/engine/validation.cpp` for the ordering of payload checks — design §12 R7 is that
the ordering is easy to get subtly wrong, and Silkworm has already made those mistakes.

## 11.1 Methods

| Method | Behaviour |
|---|---|
| `engine_newPayloadV1..V4` (V5 when it lands) | §11.2 |
| `engine_forkchoiceUpdatedV1..V3` | §11.3 |
| `engine_getPayloadV*` | `-32601`; we do not build |
| `engine_getPayloadBodiesByHashV1` / `ByRangeV1` | from `headers` + stored bodies; `null` for unknown |
| `engine_exchangeCapabilities` | intersect the caller's list with ours |
| `engine_getClientVersionV1` | `{code:"Z6", name:"zilkworm", version, commit}` |
| `engine_exchangeTransitionConfigurationV1` | echo back; deprecated but some CLs still probe |

## 11.2 `newPayload`

```
newPayload(payload, [versioned_hashes], [parent_beacon_root]):
 1 version gate : the method version must match the fork at payload.timestamp
                  else -38005 unsupported fork
 2 shape        : required fields present for this version
                  (V2 withdrawals, V3 blob gas + parent_beacon_root, V4 requests)
                  else -32602
 3 block hash   : rebuild the header from the payload, compute its hash,
                  compare to payload.blockHash        else INVALID{latestValidHash: null,
                                                                   validationError: "blockhash mismatch"}
 4 blob check   : versioned_hashes must equal the ordered hashes from the payload's
                  type-3 transactions                 else INVALID
 5 parent known : if we lack payload.parentHash -> SYNCING (no error)
 6 execute      : pipeline.execute(block) -> VALID | INVALID | SYNCING | error
 7 map          : kValid         -> {VALID,   latestValidHash: blockHash}
                  kInvalid       -> {INVALID, latestValidHash: parent, validationError}
                  kSyncing       -> {SYNCING, latestValidHash: null}
                  kInternalError -> -32603     # never INVALID: see below
```

**Steps 3 and 4 must precede execution.** They are cheap, and a payload that fails them is
malformed rather than invalid-by-execution — the spec distinguishes the responses.

**Step 7's last line is the one to get right.** An internal fault (mdbx failure, missing node,
witness assembly failure) must surface as a JSON-RPC error, never as `INVALID`. Answering
`INVALID` tells the consensus layer a valid block is bad, and a CL that believes us will not
re-offer it. Unit 08 already separates the two; this just must not collapse them.

`latestValidHash` on `INVALID` is the parent hash when the parent is valid, which it always is
here — we only execute blocks whose parent is our head.

## 11.3 `forkchoiceUpdated`

```
forkchoiceUpdated(state, attributes):
 1 if state.headBlockHash is unknown       -> {payloadStatus: SYNCING, payloadId: null}
 2 if attributes present:
       validate them (timestamp > head.timestamp, withdrawals present for the fork)
       else -38003 invalid payload attributes
       # we do not build: proceed, then return payloadId: null
 3 pipeline.set_head(head, safe, finalized)
       - same head            -> update safe/finalized only
       - known, lower number  -> unwind_to (unit 08 §8.5)
       - unknown              -> SYNCING
 4 return {payloadStatus: {status: VALID, latestValidHash: head}, payloadId: null}
```

Returning `payloadId: null` with a `VALID` status when attributes were supplied is the honest
answer for a non-building EL: the CL asked us to start a build, we did not, and it will not
subsequently call `getPayload`. A CL configured to expect block production from this node will
log errors — document that this node is validation-only.

**Do not treat `finalized == 0x0` as an error** during the first slots after a restart; it is
normal.

## 11.4 The fixed starting point

The node begins at the block its snapshot names. Until the CL sends a payload whose parent is our
head, every `newPayload` answers `SYNCING` and every `forkchoiceUpdated` answers `SYNCING`. This
is exactly the protocol's "EL is behind" signalling and needs no special mode.

Consequence worth stating in `--help`: **this node cannot backfill from a CL.** If the snapshot
is 10 000 blocks behind the tip, the CL will not walk it forward — it only offers the head. Use
unit 13's EL fetch mode to catch up, then attach the CL. That is a real operational constraint
and it should be discovered from documentation, not from a node that sits at `SYNCING` forever.

## 11.5 Concurrency

Engine API calls arrive on RPC worker threads; the pipeline is single-threaded. A mutex around
`execute` / `set_head` is sufficient — the CL issues these serially per slot anyway. Hold the
lock for the whole block execution (hundreds of ms); `newPayload` has no timeout that this
threatens, and a second concurrent `newPayload` is a CL bug.

`head()` is read without the lock via an atomic snapshot, so `eth_blockNumber` and friends never
block behind a block execution.

## 11.6 Tests

- **unit** — version gating: V2 payload at a Cancun timestamp → `-38005`; V3 without
  `parent_beacon_root` → `-32602`.
- **unit** — block-hash mismatch → `INVALID` with `latestValidHash: null`.
- **unit** — versioned-hash mismatch → `INVALID`.
- **unit** — unknown parent → `SYNCING`, and the pipeline is not invoked at all.
- **unit** — pipeline `kInternalError` → JSON-RPC `-32603`, **not** `INVALID`. Worth its own test
  because it is the one that would be wrong by default.
- **unit** — FCU with attributes returns `payloadId: null` and `VALID`.
- **integration, the real one** — Lighthouse against this node on a devnet, then on Hoodi.
  Assert: it accepts us at startup, drives us through 100 slots, and a deliberate one-block
  reorg is followed correctly. Testing against our own reading of the spec proves nothing.

## 11.7 Measured: driving it with a real mainnet payload

Probed a running `z6m_node` over its actual socket with a real block's payload
(block 25804390, 437 transactions). The whole request path is confirmed end to
end: `eth_chainId`, `eth_blockNumber` reporting the imported head,
`engine_exchangeCapabilities`, a missing bearer token answering 401,
`engine_getPayloadV3` answering -38004, and `engine_newPayloadV4` accepting the
payload — meaning the reconstructed header hashed to the claimed `blockHash`,
with `requestsHash` recomputed from an empty `executionRequests` list to
`sha256("")`, which is what an empty-request block commits to.

Two things the probe taught, both worth keeping.

**V3 is the wrong method for a Prague block, and the node says so correctly.**
The first attempt used `engine_newPayloadV3`, which has no field for
`requestsHash`. The header reconstructed without it, so it did not hash to the
claimed `blockHash`, and the node answered INVALID with "blockHash does not match
payload". That is the hash check earning its place: a payload sent under a method
that cannot express the block is genuinely invalid, and the alternative —
reconstructing a header that silently omits a field the real one commits to — is
how a node ends up disagreeing with the chain while believing it agrees.

**An incomplete store can produce INVALID where SYNCING is the honest answer.**
The probe ran against a witness-derived database, which holds exactly one block's
pre-state. Executing the *next* block reads accounts that database never had, and
an absent account reads as an empty one — nonce zero — rather than as missing
data. Execution failed `kWrongNonce`, a validation error, and the node reported
INVALID: precisely the outcome §11.2 sets out to avoid, reached by a route the
missing-node counter cannot see, because nothing was *missing*, it was *absent*.

On a store built by a verified import this cannot arise: absent means absent, and
`z6m_node` refuses to start without a head, so an unimported database is never
served from. The witness-derived database is a test artefact, not a supported
configuration. It is recorded because the shape generalises — any future path
that lets the node serve partial state re-opens it, and the guard that would
otherwise catch it is blind to this case by construction.


## 11.8 The consensus client cannot backfill an execution client far behind

`--catchup-cl` walks the CL's beacon blocks forward and applies their execution
payloads, which is what let a freshly imported node rejoin the chain without a
second execution client. It has a hard limit, and the limit is structural.

Lighthouse does not keep execution payloads for older beacon blocks. It prunes
them and **reconstructs them on demand by asking the execution layer for the
bodies**, via `engine_getPayloadBodiesByRangeV1`. So a request for a beacon block
outside that window turns into a request to *us* for exactly the data we are
trying to obtain from it. Measured on hoodi: the head slot served fine, head-2000
returned

```
500 ExecutionLayerErrorPayloadReconstruction(...
      EngineError("method not found: engine_getPayloadBodiesByRangeV1"))
```

The circularity cannot be engineered away: the CL genuinely does not have the
payloads, and the only other holder is an execution client. A node far behind
needs a peer EL (`--catchup-el`) or p2p.

**Correction: it does not close a tail either.** This section used to end by
saying `--catchup-cl` closes the tens of blocks between an import finishing and
the CL's head, and that is wrong. Measured on hoodi with z6m as Lighthouse's
only EL, a **189-block** gap failed exactly as a 3,788-block one did:

```
500 ExecutionLayerErrorPayloadReconstruction(0xfebb50f5…,
      PayloadBodiesByRangeNotSupported)
```

The window in which Lighthouse serves a payload from its own store is not "the
last few hundred blocks" — it is the blocks it has not yet blinded, which in
practice means the head. `--catchup-cl` worked earlier the same day only because
Lighthouse was pointed at Erigon at the time, so the reconstruction it fell back
on reached an execution client that *had* the blocks. Against its own z6m it has
never worked at any distance.

### The deadlock this produces

The failure is not that catch-up is slow. It is that the stack stops, and stops
looking broken:

1. z6m falls behind — an import, a restart, anything.
2. It answers `SYNCING` to a forkchoice, so Lighthouse backs off and stops
   sending payloads until the EL catches up.
3. z6m tries to catch up from the CL and gets 500s forever.

Both sides are then waiting for the other. Observed for 39 minutes: the process
alive, listening, 0% CPU, workers idle on a futex, one keep-alive connection open
to a Lighthouse that had nothing more to say.

So a z6m acting as a CL's execution client needs a peer EL that stays at the tip
**independently of where that CL is pointed**. Erigon under its own Caplin is
that peer (`run-erigon-hoodi.sh`, `CL=internal`); anything that requires moving
the CL over to Erigon to un-stick z6m re-creates the deadlock the next time.

**A capability list is a promise.** `engine_exchangeCapabilities` advertised
`engine_getPayloadBodiesByHashV1` and `engine_getPayloadBodiesByRangeV1`, which
were never implemented. That was not cosmetic: Lighthouse took the advertisement
at its word, and every historical beacon-block request failed with a 500 rather
than returning a block. Now the list contains only what exists.

Implementing them properly is possible for blocks this node has executed, since
it would only need the bodies stored alongside the headers. It would not fix the
circularity -- the blocks a catching-up node lacks are exactly the ones it could
not answer for -- but it would let a *synced* z6m serve a CL that is itself
backfilling, which is the direction that does work.
