---
name: debug-state-root-mismatch
description: Find what is wrong when a z6m node rejects or stalls on a block with a state root mismatch. Use it whenever z6m_node, z6m_reconcile or an import reports "state root mismatch", "root mismatch" or "not valid", when a node is stuck at one block retrying forever, when a computed root differs from the header's, or when someone asks why the node stopped or diffs stopped being published, even if they suspect the disk, the store or the hardware.
allowed-tools: Bash, Read, Grep, Edit, Write
---

# Debug a state root mismatch

Goal: go from "the root is wrong" to the one account, slot or trie node that is wrong, then to the line of code, using an archive node as ground truth. Reference for output formats and a worked example: `docs/state_root_mismatch_debugging.md`.

Each step below rules out a whole layer, so run them in order and stop guessing between them. In the case this was built from, the obvious suspects (store damage, stale cache, bad hardware) were all wrong, and the bug only showed itself after the layers around it were cleared. Later, bad hardware did turn out to be real on that host; the ground rules say how to tell the two apart.

## Ground rules

- Start from a software bug in `zilk_core` or in how state is kept on disk. Do not explain a fault with bit flips or flaky hardware without direct evidence: a repeatable wrong root is logic.
- Know what direct evidence looks like, because it has happened once. the bench host's old hardware had a weak RAM cell that cleared **bit 0x08 at byte 2813 of a 4 KiB page**, and the store still carried one such flip (a bytecode) until 2026-11-24. A wrong value that differs from the truth by exactly that one bit, 1 -> 0, is that fault, not logic. `tools/integrity/` checks for it: `flipcheck` finds the single-bit repair of a record, `z6m_codefix scan` checks the whole `code` table, and `trapcheck` tests a machine's RAM. See the reference doc's "When it is the hardware".
- Never open a production `state.mdbx` with a second writer. Read-only tools are fine beside a running node; anything that writes needs the node stopped.
- Stop a node with SIGTERM and wait for `stopped` in its log. Find its pid with `pgrep -x z6m_node`, not `pgrep -f`, which can match your own command line.
- A build beside a running node stays at `-j 6` or less. Build on the machine that holds the store when its glibc is older than yours.

## 1. Pin down the failure

From the node's log: the block number, how many attempts failed, and whether the wrong root is the same each time.

```bash
grep -a "not valid\|root_mismatch" "$LOG" | tail
grep -a "New Root" "$LOG" | sort | uniq -c | sort -rn | head
```

The same wrong root on every attempt, including the re-run with speculation off (`reuse_fallback`), means the failure is deterministic. Check the last good block's root against a public source too: if it matches, the store was right up to the parent.

## 2. Get ground truth

Public full nodes prune history, so pick endpoints that answer for this block. Those that worked are listed in the reference doc; re-probe them, as public access changes.

```bash
DIR=diag-$N; mkdir -p $DIR
# debug_traceBlockByNumber, tracer prestateTracer, diffMode true  -> $DIR/prestate-diff.json
# eth_getBlockByNumber(N, true)                                   -> $DIR/block.json
python3 -I tools/root-mismatch/fetch_truth.py $DIR $N             # proofs-(N-1).jsonl and proofs-N.jsonl
```

`fetch_truth.py` adds what traces leave out: the system contracts, the fee recipient and withdrawal recipients.

## 3. Was the stored pre-state right?

```bash
cmake --build build-host --target z6m_rootdiag -j 4
build-host/zilk_core/node/cli/z6m_rootdiag $DIR/proofs-$((N-1)).jsonl --db "$DB" --extent-dir "$EXTENT"
```

Read-only and safe beside the stuck node. It compares flat rows and every trie node on each proof's path.

- Reports differences: the store is wrong at those rows. Work out which block wrote them; a reorg's undo path and the import are the first places to look.
- Reports nothing: the data the block reads is right, so move on. It cannot see rows off the proof paths, such as the sibling a branch collapse reads.

## 4. Is it a cache?

Stop the node, move `<cache-persist>/shared-nodes-<head>.dat` and, with `--flat-cache-persist`, `<flat-cache-persist>/flat-<head>.dat` aside as evidence, and restart. A failed block's retries do not clear the shared node cache unless a node was found missing or stale, so only a cold start tests it. Failing identically clears every in-memory cache.

## 5. Which account or slot?

On a final mismatch the node writes `<db dir>/root-mismatch/root-mismatch-<N>-<hash>.jsonl`, once per block hash.

```bash
python3 -I tools/root-mismatch/compare_dump.py $DUMP $DIR/proofs-$N.jsonl
```

| What differs | Where the bug is |
|---|---|
| A slot's value, a balance, a nonce or code | Execution, or the state it read |
| Only `storage_root`, with every slot right | The storage trie fold for that account |
| Nothing differs, the root still does | The account trie fold, or an account missing from the dump |

## 6. Which trie node?

```bash
python3 -I tools/root-mismatch/compare_nodes.py $DIR $ADDRESS $DUMP $N
```

Look at the deepest node that differs. A node the truth has and the fold never put means the fold lost it, and its parent will still carry the old child hash. Compare the pre-block shape of that node with the post-block one; that tells you which trie operation failed.

## 7. Prove it before fixing it

Read the fold code with the failing shape in mind, then reproduce the bug against an independent trie builder. Do not trust a reading of the code alone: a plausible explanation can be wrong even when it fits the symptom.

```bash
cmake --build build-host --target zilkworm.tests -j 6
GRIDMPT_FUZZ_SEEDS=4000 build-host/zilkworm.tests \
  "GridMPT<true> matches the canonical root on random tries with a batch of deletes"
```

The fuzz test must fail on the unfixed code; if it does not, extend it until it covers the shape from step 6. Keep the failing seeds as a regression test.

## 8. Verify on the real block

Restart on the fixed binary. This is safe to try: the block commits only if the computed root equals the header's, so a wrong fix fails the way the bug did. Then confirm:

- The block's `New Root` equals the header's and the head moves.
- No new `root_mismatch` or `not valid` lines appear.
- If the node saves diffs, the next boundary file lands during catch-up. A stalled node leaves a gap only if blocks fall out of the retention window before their diff is written, and that cannot be recovered later.

Run the full `zilkworm.tests` before merging, since the trie code is shared with the prover. Check other branches for the same bug and report them rather than changing them unasked.
