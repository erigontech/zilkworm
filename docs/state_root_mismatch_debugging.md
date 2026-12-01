# Debugging a state root mismatch

How to find what is wrong when a z6m node computes a state root that differs from the block header's. The steps as a procedure are in the skill, [`docs/skills/debug-state-root-mismatch/SKILL.md`](skills/debug-state-root-mismatch/SKILL.md). This document is the reference behind it: the tools, what their output means, and the case it was written from.

## The idea

A wrong root says only that something is wrong. An archive node can supply the correct value of every account, slot and trie node before and after the block, so each layer can be checked on its own:

| Layer | Check | Clear if |
|---|---|---|
| Stored pre-state | `z6m_rootdiag` against proofs at N-1 | no differences |
| In-memory caches | restart cold | the block fails the same way |
| Execution | node dump against proofs at N | every slot, balance, nonce and code hash is right |
| Trie fold | fold's nodes against proofs at N | every node matches |

Whatever is left is where the bug is.

## Tools

All in `tools/root-mismatch/` unless noted. See its `README.md` for a short version.

| Tool | Reads | Purpose |
|---|---|---|
| `fetch_truth.py <dir> <N>` | `prestate-diff.json`, `block.json` in `<dir>` | Archive proofs at N-1 and N for everything the block touched, including system contracts (EIP-4788, 2935, 7002, 7251), the fee recipient and withdrawal recipients |
| `z6m_rootdiag` (`zilk_core/node/cli/rootdiag.cpp`) | a proofs file and the store, read-only | Flat rows and every trie row on each proof's path, compared with the proof |
| `compare_dump.py <dump> <proofs-N>` | node dump, proofs at N | Which accounts and slots the node got wrong |
| `compare_nodes.py <dir> <address> <dump> <N>` | proofs at N-1 and N, node dump | That account's fold compared with the post-block trie |

### Ground truth endpoints

Public access changes, so probe before relying on these. Working on 2026-11-08 at about 8 days of depth:

| Call | Endpoint |
|---|---|
| `eth_getProof` at a historical block | `eth-mainnet.public.blastapi.io`, `rpc.mevblocker.io` |
| `debug_traceBlockByNumber` with `prestateTracer`, `diffMode: true` | `eth.drpc.org` |

In `diffMode`, a slot cleared by a transaction appears in `pre` and is absent from `post`, and each entry covers one transaction. Use the proofs at N-1 and N for net block-level values rather than summing the trace.

## Reading `z6m_rootdiag`

Line 1 gives the store's head and root; check it is the block you meant. The last line is a summary, and exit code 0 means no differences. Between them, one JSON line per difference:

| Key | Meaning |
|---|---|
| `account_flat`, `account_presence` | The flat account row disagrees with the proof |
| `slot_flat` | The flat storage row disagrees with the proof |
| `node_diff` | The trie row at this position is a different node |
| `node_absent` | The proof has a node here and the store has no row |
| `stub_flat_disagrees` | The row's fingerprint is right, but the flat row it is rebuilt from is not |
| `owner_id_missing`, `owner_wrong_address` | The `owners` index is wrong for this account |

A `pending_log` line from the extent region is normal when opened read-only beside a node. The checks cover proof paths only: a sibling that a branch collapse reads is off those paths, so a clean result does not clear it.

## The mismatch dump

Written by `z6m_node` when a block reaches a final mismatch, once per block hash, however often it is retried: `<db dir>/root-mismatch/root-mismatch-<number>-<first 4 hash bytes>.jsonl`. The log gets one `{"root_mismatch":...}` line naming the file.

| Line | Fields |
|---|---|
| First | `root_mismatch` (number), `block_hash`, `expected`, `computed`, `prev_root`, `missing_nodes`, `path_checks`, `path_walk_bad`, `path_consumed_drift`, `path_hash_bad`, `hash_fallbacks`, stub counters, `reuse_used`, `flat_served`, `shared_nodes`, counts |
| `{"a":...}` | Address, `hashed`, `pre` and `post` rows (`nonce`, `balance`, `code_hash`, `storage_root`), `null` when the account does not exist |
| `{"s":...}` | Address, slot `k`, `hashed`, `pre`, `post` |
| `{"n":...}` | Owner, `path`, `hash`, `rlp` of each trie node the fold put |

The dump can list accounts the proofs do not, because the execution journal includes accounts that were touched without changing. `compare_dump.py` counts those as "no truth" and does not compare them.

Non-zero `missing_nodes`, `path_hash_bad` or `path_walk_bad` in the first line point to the stored trie rather than the fold. The node also logs its first 32 stub faults of each kind as `{"stub_fault":...}`, with owner, path, read site and payload.

## When it is the hardware

The rule above, start from software, held for block 26,309,079. It does not mean hardware never
fails. In November 2026 the producer host the bench host was shown to have a weak RAM cell. The
procedure is in `tools/integrity/README.md`; the timeline is in `docs/host-exec/ops-log.md`
(2026-11-19..24).
- **What it did:** writes through the page cache sometimes cleared bit 0x08 of byte 2813 of one
  4 KiB page (physical `0xa28d50afd`).
- **How it showed up:** an rsync of the node's data produced 7 files, each with that one flip.
- **What the store carried:** one bytecode (code hash `0x19835dc8…`, byte 1609 `0x67` instead of
  `0x6f`). A fresh `z6m_reconcile` therefore rejected every checkpoint exported from the store,
  with `import: bad snapshot` before `code done`. That flip is also the likely origin of the
  October "bit-3" repairs.

What made it evidence rather than a guess, and how to check a suspect machine:
- **The signature repeats exactly:** one bit, 1 -> 0, always 0x08, always at the same offset
  within a page. A logic bug does not produce that across unrelated files.
- **Find the single-bit repair:** `flipcheck` tries every single-bit change of a record against
  its key (keccak). Exactly one restoring change is a flip, and that change is the repair.
- **Rule out the disks, then the CPUs:**
  - `diskcheck buffered` (through the page cache) flipped bits on two different drives, while
    `diskcheck both` (O_DIRECT) was clean. So not the drives.
  - `copycheck` pinned to each CPU was clean on all 16. So not a core.
- **Catch the cell:** `trapcheck` held 50 GiB of 0xFF and caught one page flipping every ~2 s.
  Run as root, it gave the physical address and soft-offlined the page.
- **Beware clean results:** the kernel's boot-time `memtest=4` and a quick 52 GiB pattern test
  both passed. A cell that decays within seconds needs a test that waits.

If a fresh import refuses a checkpoint, check its chunks with `z6scheck` before suspecting the
importer. If a store is suspect, `z6m_codefix scan` reads the whole `code` table (3 M rows,
about 3 min) safely beside the running node.

## Case study: mainnet block 26,309,079

**Symptom.** the bench host's node stopped advancing at 26,309,078 on 2026-10-31. All 12,220 attempts at the next block computed `0x0f554e3b…` against the header's `0x58338a53…`, with speculation on and off. No diffs were published for 8 days.

**Layers cleared.**

1. `z6m_rootdiag` at N-1: 470 accounts, 1,476 slots and 11,579 trie nodes, no differences. The store was right.
2. Cold restart: same wrong root. Not a cache.
3. Dump against proofs at N: one account differed, `0x6666666666667849c56f2850848ce1c4da65c68b`, in `storage_root` only, and every slot value was right. Execution was right. That contract clears 500 slots in this block.
4. `compare_nodes.py`: 360 of the fold's 362 nodes matched. The other two were the chain up to the root.

**The bad node.** Before the block, path `cf` was a branch with children `5` and `b`. The block deletes the only key under `5`, so `cf` should collapse to an extension onto the branch at `cfb`. The fold never wrote `cf`, and its parent kept the old child hash.

**Cause.** `GridMPT::fold_line` removed a soft-deleted ("phantom") line with an unconditional `grid_.pop_back()`, assuming a phantom is always last. But a branch collapsed to an extension over a child that is a branch stays live on the grid for a later fold. When the walk down the grid met a phantom beneath such a line, it popped the live line instead. It needs both deletions, which create phantoms, and that collapse shape, so it stayed hidden until a block with a large batch of deletes.

**Fix.** `97dbbbf5` pops a phantom only when it is the last line. A fuzz test against `silkworm::trie::HashBuilder` failed 2 of 4,000 random tries on the old code (seeds 63 and 2771, now a regression test) and passes 30,000 on the fix. On the real block the node then computed the header's root.

**Lessons.**

- The first reading of the code blamed a different `pop_back`, and it fit the symptom. `emplace_line` always appends, so it was wrong. Reproducing the bug is what settled it.
- A fold can be wrong while every node it reads is right, so a clean store check is not the end of the investigation.
- The bug had already been fixed on zilkworm `main` (#60) and never reached this line. Check sibling branches early.
