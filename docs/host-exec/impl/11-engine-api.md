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
