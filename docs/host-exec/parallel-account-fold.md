# The account fold on workers

The flag (Config's default off; the node runs `--parallel-account-fold on`):

| flag | VALID line, `us.parts` (after `wit_assemble`, before `release`) |
|---|---|
| `--parallel-account-fold <on\|off>` | `acct_fold_mode` (0 off for the block, 1 the fold ran on workers, 2 on but it ran on the engine thread, 3 on and the workers' root was not the block's own so the serial fold answered -- a wrong split, never to be seen on a valid block), `acct_fold_parts` (subtries of the root folded by workers, 0 when none) |

`--parallel-account-fold` rides the workers of `--parallel-folds N` (the same pool threads, the same per-block node
cache, one read transaction per worker); with `--parallel-folds 0` it does nothing and says mode 2.

(The witness's first half beside the fold, `--witness-overlap` / `PendingWitness`, was measured here and later
removed as a net harm -- speed-loop.md row 43, simplification plan §1.3 -- and the overlap parts of this doc's
measurements refer to that removed mechanism.)

## 1. The account trie's fold, split over the root's children

`RootChecker::check()` folds every touched storage trie (on the pool with `--parallel-folds`) and then the account
trie from the previous root, on the engine thread alone: ~650 updates, ~4 ms at the median on the live node. With the
flag, `run_account_fold` (dev/parallel_folds.cpp) splits that fold over the 16 children of the root:

1. `check()` builds its `GridMPT` on the previous root, as it always did. That read of the root is the only one the
   calling thread makes; `GridMPT::root_view()` (a pure reader added to mpt.hpp, HOST_EXEC only) says whether the root
   is a branch and which slots it fills.
2. The sorted updates are 16 runs, one per first nibble of the key. Each run is a *part*. Workers claim parts, largest
   first. A worker folds a part with `GridMPT::calc_root_from_updates` over the same root and only that run's
   updates, against a `DirectState` of its own (an empty one, attached to the worker's own backend) -- exactly what
   the storage folds do.
3. The merge, on the engine thread, builds the root from the pre-state's with each part's slot put in it, encodes it with
   the fold's own encoder (`encode_branch`), hashes it, and replays what the parts did, in the order the serial fold
   did it: the rows into the sink, the unlinks, the nodes into the recorder (WitnessSink::adopt_node: the worker's copy
   is handed over, not copied again), the counters.

### Why the result is the serial fold's

* A fold of sorted updates is one pass down the trie. The 16 children of a branch root are the 16 first nibbles of the
  keys; the runs are contiguous and in order. A line of the grid below the root belongs to the run that opened it;
  nothing in a run reads or writes a line of another (the seek between two runs folds the previous run's lines up
  to, not including, its child of the root, which stays until the closing loop; grid positions are only offsets of one
  another). So what a run does -- lines folded, nodes read, rows and unlinks written -- is a function of the run, the
  root's slot for it and the trie below that slot. A part is a `GridMPT` given exactly that.
* Order. Rows below a run's child of the root are written when the walk leaves the run; the child of the root itself is
  folded in the closing loop, last run first, which writes its row and unlinks the ref it replaced; then the root,
  once if no run changed it and twice if one did (`fold_line(0)` and the closing encode; the sink keeps one row).
  `PartSink` holds each part's rows at paths of one nibble (the child) and of none (the part's own root, which is only
  one slot of the real one) apart, and forwards the rest to a fork of the real sink; the merge joins the forks run
  after run, writes the held rows last run first, then the root. So `puts()` and `unlinks()` come out as the serial
  fold's vectors, not merely the same sets (`account_fold_test.cpp` compares them row by row).
* The root. The serial walk changes the root only by setting each run's slot to the ref that run's child folded to
  -- *unless a branch loses children*: then a fold takes a different shape (a branch with one child left becomes an
  extension and merges into its child, an empty one is removed from its parent, the root can become a leaf or an
  extension or the trie empty), and when each of these happens depends on the order of the runs. That is the case
  "deletions that collapse a branch across subtries", and the fold does not try to be right about it: **a block with
  an account deleted (an update that carries the delete mark), or a root that is not a branch of two children or more
  (a leaf, an extension, empty, missing), is folded serially, as before.** With only inserts and changes no branch ever
  has fewer children than it began with, none of those shapes can occur, in a subtrie or across them, and the root is
  the pre-state's with some slots replaced. (Mutation check: with the delete test removed, 145 assertions of the
  differential tests fail.) Accounts created are inserts; created and destroyed in one block leave no update; destroyed
  is a delete.
* Counters that a walk does once and each part did: reading the root and folding it. The merge takes the parts'
  root reads off the read count (the calling thread's own stands) and all but one of their root folds off the path checks.
* A part that is not clean (it failed, a node came by the hash table or from a stale position, a worker could not read
  or threw, a row appeared where the shape above has none) throws every part away; the serial fold then runs against the real
  state and sink, so what it reads, prints and counts is the serial pass's own.
* The block's own root. The merge computes the root first, before it writes anything anywhere, and compares it with the one
  the header names (`RootChecker::check` passes `header.state_root`). If it is not that root -- the block is going to be answered
  INVALID, or the split was wrong about a good block -- the parts are dropped like an unclean one's and the serial fold runs. So
  the verdict on a block is never the split's alone: a good block's root is the serial fold's whatever the split did, a bad
  block is decided by the serial fold inside the check, and the pipeline needs no second run of the block for it (the second
  run that `--parallel-folds` brings for its storage folds is the one rule there, unchanged).

`AccountFoldWhy` (FoldStats::acct_why) says why a fold stayed on the engine thread: too few updates
(`kParallelAccountFoldMinUpdates`, 96), no workers, root not a branch, a deletion, unsorted updates, a part failed, the parts'
root is not the block's own.

## 2. `--acct-fold-deletes <on|off>` (default off)

Rig (50 blk): 6 of 50 blocks had `acct_fold_why` 4 (a deletion) and folded serially, acct 5.1 ms vs 0.86 split.

| rule | why |
|---|---|
| notes off only (`--root-writes-only`) | a collapse's reads would replay out of the serial order |
| each part but the last: `set_part_mark(true, seek)` | the cascade of a run's last delete runs at the seek into the next run, as in the serial walk |
| `PartSink` strict: after the child row and its unlink, only the part's root | a later row would join the fork out of order |
| part's slot non-empty, root still a branch, others' slots unchanged | a root collapse is order-dependent: serial |
| parts' root == header root (`kMismatch`) | unchanged |

A delete below the root's child collapses only inside that run's subtrie (structural rewrites unlink nothing extra,
node_sink.hpp), so rows and unlinks are the serial fold's. VALID: `acct_fold_why`, `acct_fold_dels`.
Tests `[acct-fold-deletes]` (account_fold_test.cpp): dense/sparse/clustered tries, root-child collapse, emptied subtrie
(kPart), notes on (kDeletion), 40 random chains; rows, unlinks, root, counters vs serial.

## 3. Tests

* `account_fold_test.cpp`: in-memory tries of every shape of root, blocks of changes, inserts, read-only proofs and deletes,
  folded both ways from the same nodes; root, rows in order, unlinks, put counts, recorder nodes, counters, source stats
  compared. Directed shapes: dense (every worker count 1-64), a root of two children, inserts into slots the root lacked,
  read-only only, one subtrie, clustered keys (extensions under the root's children), a root that is a leaf / an extension /
  empty, deletions (a whole subtrie, down to one child and none), a block too small, parts that cannot fold (missing, stale,
  hash-fallback reads; a failing fold fails the same way), a block that names another root (one bit off, the last bit off, zero,
  the trie's previous root: nothing of the parts is used, every observable is the serial fold's). 40 random chains. Hidden
  benchmarks (`[.account-fold-bench]`).
* `chain_replay_test.cpp`: the parallel-folds harness on a real HostDb (workers' own read transactions, the per-block node
  cache, the write set, the undo record, the witness) with `account_fold` on: random blocks, destructs, faulty
  backends, no backend, the node's database (no hash table), blocks that name another root (declined as `kMismatch`, all else the
  serial run's); the hidden long fuzz mixes the account fold in. The parallel runs
  read and commit to a database of their own (`two_dbs`), block after block, where the serial runs commit to the first, and at
  the end the two are held to each other row for row: the trie rows at every position any block wrote (hash and RLP), the
  hash-keyed rows and their reference counts, the flat accounts and slots, per block the undo record, header, witness and
  canonical hash, the chain pointers, and the row count of every table -- the committed write set, byte for byte. (Each of nine
  mutations of what is committed to the second database -- a byte of the witness, of the undo record, of the header; a code; an
  account row; a slot; a trie row's RLP; an extra trie row; a dropped unlink -- fails all five chains that use it.)
* `bundle_assembler_test.cpp`: the assembler against the frozen previous assembler, with the same errors for the same
  refusals (a record of the refusals the deleted overlap tests also held it to) and ancestors out of order.
* `flat_cache_test.cpp`: the pipeline end to end: a plain pipeline and one with the account fold give the same
  roots, witnesses and state; the fold on and off; no `--parallel-folds`; a fall-back, an INVALID block and a re-run;
  a block that names another root is INVALID, decided inside the check by the serial fold, with no second run; the VALID
  line's keys, in place, with `us` and `majflt` still the last two.
* The existing suites, in both modes: built from the tree as it is, and from two copies with the node's defaults flipped on
  (account fold on, `--parallel-folds 4`) -- one at the shipped threshold, one with the threshold at 0 so that
  every block with a branch root is split -- every test case passes (233 of 233); under ASan+UBSan and TSan the new and changed
  binaries (account_fold_test, chain_replay_test, the account-fold cases of flat_cache_test, bundle_assembler_test)
  are clean. (Under ASan one existing test, the re-speculation's "blocks whose senders pay each other", fails about one run in
  three, with this change and at the base commit alike: it needs every speculative worker to be done before the serial pass starts.)
* Mutation checks (a test that cannot fail proves nothing), each on a copy of the final tree. Of eleven mutations of the merge and
  the split's conditions (the children of the root written first run first, the root put once or twice, a dropped unlink, the
  forks joined in the wrong order, two counters not corrected, the delete test removed, the recorder given one part's nodes only,
  a part's `modified` ignored, the two-children guard weakened), ten make the in-memory differential tests fail; the eleventh
  weakens a guard no trie can reach (a branch root with fewer than two children). The root comparison removed, inverted, or never
  given the block's root fails the in-memory and the chain tests that use it. Four mutations of the witness helper's rules (the
  generation check, codes taken instead of copied) and two of the pipeline's (the helper's half never used, the account fold's mode
  wrong) fail theirs; nine mutations of what is committed to the second database fail all five chains that use it. And a merge
  made to give a wrong root on every block it splits changes nothing but the assertions that count splits: the root comparison
  catches it, the serial fold answers, and every root, row, witness, state and database comparison still holds (the VALID line
  says `acct_fold_mode` 3).
* Guest: every translation unit of `silkworm_core`, `silkworm_types_zz` and `silkworm_dev` preprocesses to the same text without
  HOST_EXEC as at the base commit (51 of 51; with HOST_EXEC 16 differ, so the comparison sees changes).

## 4. What it buys

All numbers below are from this machine's 8 efficiency cores (taskset 8-15, nice 19: the live node was running, and its
performance cores are not ours to load), 8 workers, -O3, a real HostDb on tmpfs and the node's per-block cache warmed as the
prefetch leaves it, medians of 12-25 runs. Efficiency cores are slower than the engine thread's core, so absolute times are
higher than the node's; the ratios are what carries over. The tries are far shallower than mainnet's (400,000 accounts for the
account fold alone, 60,000-150,000 with storage for the end-to-end block, against ~250 million), so the node-read counts per
update are lower.

**The account fold alone** (`account_fold_test.cpp`, hidden `[.account-fold-bench]`; serial -> 8 workers; run = the workers' wall
time, merge = joining the forks, the root, replaying the nodes into the recorder):

| updates | 64 | 128 | 300 | **650** | 1,500 | 3,000 | 6,000 |
|---|---|---|---|---|---|---|---|
| serial ms | 0.37 | 0.72 | 1.56 | **3.08** | 6.74 | 14.52 | 28.57 |
| 8 workers ms | 0.15 | 0.23 | 0.57 | **0.97** | 1.93 | 4.25 | 8.37 |
| of which run / merge | 0.08 / 0.05 | 0.13 / 0.08 | 0.37 / 0.17 | **0.56 / 0.37** | 1.00 / 0.83 | 1.89 / 2.27 | 3.55 / 4.73 |
| speedup | 2.6x | 3.2x | 2.7x | **3.2x** | 3.5x | 3.4x | 3.4x |

(The final tree, with the comparison against the block's own root in place; medians of 25.) With the pool's threads asleep and the
caches cold (100 ms pause before each fold, serial or not): 650 updates 3.80 -> 1.25 ms (3.0x), 96 updates 0.68 -> 0.31 (2.2x).
Past 650 updates the merge (the serial replay of the workers' ~3-4 notes per update into the
recorder, and the joins) is the larger half: more workers or a finer split would not help; replaying the notes in parallel
would. 16 workers on these 8 cores do no better than 8.

**End to end** (`chain_replay_test.cpp`, hidden `[.account-fold-bench]`): the root check, the write set and undo projection and the
witness stage of a block with ~920 accounts and ~600 slots read, ~3,200 nodes read, over a 150,000-account pre-state;
the parts of `execute()` the flags touch, as the pipeline orders them:

| | root check | write set, undo | witness stage | sum |
|---|---|---|---|---|
| serial folds | 6.31 | 0.25 | 1.67 | 8.26 ms |
| storage folds on 8 workers (what the node runs today) | 5.70 | 0.26 | 1.67 | 7.63 |
| + account fold on 8 workers | **3.14** | 0.27 | 1.68 | **5.15** |

(Final tree, medians of 25. With the pool's threads asleep and the caches cold, a 100 ms pause before each run: 8.56 -> 7.63 -> 5.07
-> 5.02 ms; an earlier run of the same: 4.96 -> 4.88.) So the account fold takes 2.5 ms off the root check and 2.5 ms off the sum.
(A fourth row of the same run, the witness's first half beside the check, is left out: that mechanism -- the removed
`--witness-overlap` -- measured a net harm there and was deleted; speed-loop.md row 43 has its verdict.)

**Expected on the live node**, as a model and not a measurement: the account stage (`root_account`, 4 ms at the median) to ~1.2 ms,
i.e. 2-3 ms off `us.root`; together with the reply and the commit that is 2 to 3 ms
of the ~85 ms from payload to servable witness, 2.5-4 %, a little more at p90 where blocks
have more updates. The rest of what the root and witness stages hold is not this change's: the storage walk and folds (2 ms), the
node store (2 ms) and the envelope (1-1.5 ms), and the closing loop of `check()` (below). `acct_fold_mode` and
`acct_fold_parts` on the VALID line were the A/B: medians of `us.root`, `us.witness` and `us.payload` by bit 3 of
the block number, while the flag still alternated on it (that in-run alternation is removed; the rig's interleaved
runs compare now).

**Not done, found on the way:** the closing loop of `RootChecker::check()` (`account_storage_root` + `rlp_into_cache` for every
changed address, ~0.55 ms for ~550 addresses on these cores) fills a cache of the account's RLP that nothing reads on the host path
(`AccountRow::from_pod` copies fields, not the RLP): dead work of about 0.5 ms a block there, for a separate change.
