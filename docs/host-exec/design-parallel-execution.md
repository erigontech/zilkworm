# Design note — optimistic parallel execution from the speculative pass

**Status:** design, not implemented. Written 2026-10-15 after the speed loop
(`speed-loop.md`) brought the payload-to-witness path to ~110 ms, of which
EVM execution is ~32 ms and the only term no cache or prefetch can move.

## What we already have

Every block is executed twice: once speculatively, in parallel, against the
parent state (`--prewarm-threads` workers, one sender's transactions on one
worker in order), purely to warm the read set; then for real, serially. The
pool pre-executes a third of a block's transactions before the payload even
arrives. The speculative results are thrown away.

## The idea

Keep them. For transaction *i*, the speculative worker can record:

- its **read set** with the values it observed: accounts (nonce, balance,
  code hash) and storage slots, as of the parent state;
- its **write set**: the account and slot values it left behind, plus created
  code and self-destructs;
- its **receipt**: gas used, status, logs, and the sender's fee.

The real pass then walks the block in order and, for each transaction, checks
whether every value in its read set still equals the current state (parent
state plus the writes of transactions 0..i−1 applied so far). If so, its write
set and receipt are applied without executing it again. If not, it is
executed normally on the current state. This is the validate-then-apply core
of Block-STM, without the re-execution scheduler: the speculation is a single
pass, conflicts fall back to serial execution.

## Why it should pay

Mainnet blocks are mostly independent transfers and swaps on different pools;
measurements elsewhere put the share of transactions whose read set is not
touched by an earlier transaction in the same block at 60–85 %. At 32 ms of
serial execution, reusing 70 % of it leaves ~10 ms of serial work plus the
validation walk (hash-map lookups over ~2,500 keys: ~1 ms).

## The two things that break the simple version

1. **The coinbase.** Every transaction pays its priority fee to the block's
   fee recipient, so a naive read set includes the coinbase balance and every
   transaction after the first "conflicts". The fee payment must be recorded
   as a commutative delta (`coinbase += fee`), not a read-modify-write, and
   the same for the sender's gas refund. Block-STM does exactly this; in our
   ExecutionProcessor the fee transfer is the one place to special-case.
2. **Reads of values written by an earlier speculative transaction on the same
   worker.** A worker executes its sender's transactions in order on its own
   overlay, so transaction *j* of the same sender reads *i*'s writes. Those
   reads must be recorded against the overlay's origin: the observed value is
   what the real pass will see only if *i* was also applied as-is. Simplest:
   validate per worker chain, not per transaction — if any transaction in a
   worker's chain fails validation, execute the rest of that chain serially.

## What has to change

- `DirectState`: per-transaction checkpoints of the overlay so a worker can
  emit (read set, write set) per transaction instead of per block. The
  recorder already captures first-touch reads with pre-values; it needs
  per-transaction boundaries and the write side.
- `ExecutionProcessor::execute_transaction`: return the receipt and expose the
  fee transfer as a delta.
- `BlockPipeline::execute`: the real pass becomes the validate-or-execute
  walk; the receipts root and gas accounting are recomputed from the
  (reused or fresh) receipts, so the block's validation stays exactly what
  it is today — a wrong reuse produces a wrong root and the block is
  rejected, never a silently wrong state.
- The witness: reads reused from speculation must still be recorded in the
  real pass's recorder (they are state reads of the block), so the recorder
  takes the speculative read sets of applied transactions.

## Risks

- Correctness hinges on the validation covering every read, including code,
  BLOCKHASH, and precompile inputs; anything missed is caught by the root
  check but costs the block.
- Memory: read/write sets for ~250 transactions are small (tens of KB).
- Determinism of the witness: unaffected, since the witness is assembled from
  the union of reads, not from execution order.

## Estimate

Three to five days of work with tests against the differential harness, then
a measured window. Expected: execution 32 → 10–15 ms, payload-to-witness
~110 → ~85–90 ms. It is the largest remaining software gain; the drive sets
the rest.
