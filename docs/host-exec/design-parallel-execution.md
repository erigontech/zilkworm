# Design note — optimistic parallel execution from the speculative pass

**Status:** implemented, and on in production (`--reuse-speculation on --reuse-deltas`).
Shadow mode landed in iteration 20, applying with a block-level fallback in 21, general
deltas in 26, threshold records in 29 (`speed-loop.md`). The note was written on
2026-10-15, after iteration 18 and before any of this existed, and rewritten on
2026-10-16 to describe what was built; where the original was wrong it says so
(the last section). The limits that are open are under "What the root check does not
cover" and "Known limits".

## The idea

Before the loop every block was executed twice: once speculatively, in parallel,
against the parent state (`--prewarm-threads` workers, one sender's transactions on
one worker, in order), only to warm the read set; then for real, serially. The
speculative results were thrown away. Keep them: for each transaction, record what
the speculative run **observed** (the answers its state view gave) and what it
**produced** (state diff, receipt, gas). The serial pass walks the block in order and,
for each transaction whose observations are all still the current answers, applies the
recorded result instead of executing. This is the validate-then-apply core of
Block-STM without its re-execution scheduler: one speculative pass, and a conflict
falls back to executing that transaction serially.

## What was built

**Capture** (`zilk_core/core/execution/tx_capture.hpp`). A worker runs its senders'
transactions in order on its own `DirectState` overlay over a read snapshot of the
parent state, so a later transaction of the same sender sees the earlier one's writes.
`ExecutionProcessor::execute_transaction` runs evmone's `state::transition` against a
`CapturingStateView`, which records every question the EVM asks the state: each account
(the answer, or that it is absent), each storage slot with its value, and which
accounts' code was read. evmone's `Host` adds the balances the code *observed*:
`balance_reads` (BALANCE, SELFBALANCE, SELFDESTRUCT), `balance_thresholds` (the
sufficiency checks of value-carrying CALL/CALLCODE and CREATE endowments, recorded as
"balance was at least v", not as a value) and `coinbase_balance_read`. The capture also
keeps the transaction's diff, receipt and gas used. Host builds only.

**Validate and apply** (`ExecutionProcessor::execute_block`, the serial pass). For
transaction *i* with a published capture, `capture_holds` compares every recorded
answer with what the real state gives now (the parent plus everything the serial pass
has applied so far). If all hold, `rebased_diff` adapts the diff to today's values of
the fields that were never observed and `apply_state_diff` applies it; the receipt comes
from the capture, with the cumulative gas set by the serial pass. Otherwise the
transaction executes normally. In shadow mode it always executes and `compare_results`
checks that the capture would have produced the same gas, status, logs and diff.

**What counts as observed.** The design's two problems both came out as "a field is
compared exactly only if something observed it; otherwise it is a delta".
1. *The beneficiary.* Every transaction credits the fee recipient, so its balance (and
   the nonce its own transactions bump) cannot be read-modify-write. Iterations 20-21
   rebase them as deltas unless the code read the balance (`coinbase_balance_read`), the
   transaction is the beneficiary's own or carries EIP-7702 authorizations, or the
   beneficiary runs code or is empty.
2. *Everything else.* From iteration 26 (`--reuse-deltas`) every account's balance and
   nonce is a delta unless observed: a balance by `balance_reads` or as the transaction's
   sender; a nonce as the sender's or one the diff shows changed (a CREATE bumps its
   creator's). Every field of every account a type-4 transaction (EIP-7702
   authorizations) touches is compared exactly. Emptiness (nonce 0, balance 0, no code)
   and "nonce is zero" are still compared, because EXTCODEHASH, the new-account gas of a
   value transfer and EIP-161 deletion see them. Threshold records (29) re-check
   "balance >= v" against today's balance plus the transaction's own changes instead of
   requiring the exact balance.

Same-worker reads need no per-chain validation: transaction *j* of a sender that read
*i*'s writes recorded the overlay's value, and that recorded read is compared with the
real state like any other. It holds only if *i*'s real execution (applied or serial) left
the value *j* saw, so a conflict of *i* usually, but not necessarily, conflicts *j*.

**The witness.** It is assembled from the recorder of the real pass. A reused
transaction does not execute there, so its reads reach the recorder only because
`capture_holds` asks the recorded questions again of the real state (`get_account`,
`get_storage`, and `read_code` for every recorded code read) and `apply_state_diff` then
touches what the diff changes. What the capture did not record is not in the witness.

**Modes and flags.** `--reuse-speculation off|shadow|on`, `--reuse-deltas`, and the test
flag `--reuse-fallback-every N`, which forces the fallback below on every N-th block. A
block with fewer than four transactions, or `--prewarm-threads 1`, runs without reuse.

## The fallback: a wrong reuse never becomes a verdict

A capture applied that should not have been is our bug, never the block's. So before any
verdict `BlockPipeline::execute` runs the block again from scratch without reuse
(`rerun_without_reuse`) when, after at least one capture was applied:
- `insert_block` returns a validation error (gas used, receipts root, logs bloom, ...), or
- the fold's root check fails (state root mismatch or missing nodes);

and, independent of reuse, when the cross-block node cache (`--node-cache-mb`) is on and
the root check fails (the cache is cleared first). The re-run's answer is the answer.
The original text of this note said a wrong reuse "produces a wrong root and the block
is rejected": on mainnet that is INVALID for a valid block, which a consensus client
must never be told. The fallback is what replaced it. It has been exercised by hand with
`--reuse-fallback-every` (mainnet blocks 26198616 and 26198618: 138 and 140 applied
captures discarded, the block re-run, answered VALID, witnesses replayed with matching
roots); no automated test covers it.

## What the root check does not cover

The state root, the receipts root and the bloom validate the state transition's
*result*. They say nothing about the **witness**: whether it contains every account,
slot, code and trie node a stateless replay will read, including the nodes that prove
an account's absence. A reused transaction whose recorded reads miss something its real
execution would have read produces the same diff, receipt and root, passes every check,
is answered VALID, and leaves a witness the prover cannot replay. Nothing at VALID time
detects it. Shadow mode does not either: `compare_results` compares results, not read
sets, so "0 mismatches" over thousands of captures is no evidence of witness
completeness. The only detector is the background self-check
(`run-witness-selfcheck.sh`), which replays each served witness statelessly and compares
roots; it runs after the witness was served, and its coverage is what it replays.
The original sentence "anything missed is caught by the root check" is true of values and
false of reads.

So the list of observations is the weak point: it is maintained by hand, in evmone's
`Host` and in `capture_holds_general`, and a read that is neither recorded as an
observation nor compared exactly is invisible to every check the node has.

## Known limits

Open at fc679159, found by the review of 2026-10-16; each is a bug rather than a
property of the design, and the commit that fixes one should delete its line.
- **A creator's nonce read by CREATE** is exact only if the final diff shows a changed
  nonce. A CREATE in a frame that reverts derives its address from a nonce the real
  execution no longer has, yet the capture is accepted: results can be identical and the
  witness holds the absent-account read of the wrong address.
- **The per-VM code-analysis cache** fetches code only on a miss, so a later transaction
  of the same worker executing the same code leaves no code read in its capture, and the
  bytecode (an EIP-7702 delegate's, for one) can be missing from the witness.
- **Cost.** `balance_reads` is not deduplicated and `capture_holds_general` scans it, and
  the diff and the reads, once per touched account: a transaction that does many BALANCE
  calls and touches many accounts makes the validation quadratic (measured: about 0.5 to
  1.7 s of serial pass for one gas-bounded transaction, against milliseconds to execute
  it).
- **The shared code cache** (`--shared-code-cache`, off) has two defects of its own; see
  the iteration 25 row of `speed-loop.md`.

## Outcome

Measured in the loop (`speed-loop.md` rows 20-33): 74-84 % of a block's transactions
applied rather than executed, serial execution 35 -> 17-24 ms, and payload to witness
110 ms in the reference window -> 85 ms median at iteration 33 (84-114 ms in the windows
between, depending on block weight and on what was being tried), with 0 fallbacks in
every window measured. The speculative pass is now the critical path (23 ms of the 85,
against 24 for the serial pass), so the next gains are in making it cheaper, not in
reusing more of it.

## What the original design got wrong

- "A wrong reuse is caught by the root check": a wrong value is, a wrong *read set* is
  not, and a caught one must be re-run before it is a verdict (above).
- "The fee payment must be a commutative delta in `ExecutionProcessor`": it became the
  rebase of the beneficiary's fields in `capture_holds` and `rebased_diff`, driven by
  what the code observed, not a special case of the fee transfer.
- "The recorder takes the speculative read sets of applied transactions": it does not;
  the recorded questions are asked again of the real state (see "The witness").
- "Validate per worker chain": per transaction was enough, see "What counts as observed".
- "Three to five days": shadow mode and applying landed the same afternoon the loop
  started (iterations 20-21), the refinements (26, 29) the same evening. The time went
  into measuring which observations conflicted most (`reuse.top` on the VALID line), not
  into the mechanism.
