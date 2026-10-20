# Research — Node storage: dedup, GC, and key length (what geth did, what base/triedb does, and whether a key8 ref is worth it)

**Date:** 2026-10-19 · **Status:** research/design draft · **Question:** *"geth solves dedup and stale refs how — can we too? what is the point of long keys — a custom key8 ref?"* (the architect's words)

Inputs: three research reports merged here — a source-level read of go-ethereum (master @ 2026-10, plus v1.10.26 archaeology), a clone-and-read of base/triedb (commit 66e5e07, last commit 2026-01-27), and a code-level ground-truth pass over z6m's own store. Every claim below carries a citation. Where the reports disagreed — base/triedb's maturity, the precision of its "4-byte refs", whether an epoch scheme can be a *collector* — §5 says so rather than averaging them away.

## TL;DR

Geth solved dedup by making it free — in hash mode the key *is* keccak(rlp(node)), so identical content is one row by construction — and solved stale references with refcounts held only in memory, dereferenced past a 128-block reorg window; the price was that nothing on disk could ever be proven garbage, so hash-mode full nodes grew without bound until geth abandoned the scheme (1.8 TB at block 15.4M). The punchline is geth's own v1.13 move to path mode: it converged on z6m's shape — nodes keyed by position, one version per position, tombstone deletes at flush, a journal for reorgs, provability kept by hash-in-parent plus a hash check on every read, and no refcounts anywhere. So "can we too" answers itself: we already are what geth retired hash mode to become; the one thing geth gave up, knowingly, is content dedup — because dedup is what made pruning impossible. base/triedb pushes the same direction further (keys dissolve into 4-byte page/cell positions, GC becomes copy-on-write plus an orphan list), but it is pre-production, not integrated into op-geth, and its own tracker documents orphan starvation. The point of long keys, then, is not to shorten them but to stop using content as the key: exact short ids inside one namespace (the 6-byte owner_id already planned as stage 3) and content refs only where collisions are detected and disambiguated (key8 + full-keccak rehash, already built in the dormant `nodes` table). A key8-ref intern table for z6m is §17.9-sound — positions are never dropped, so the §17.12 corruption class is structurally gone, and the new class (an intern row reclaimed while still referenced) is a GC problem, not a keying one — but it creates exactly the GC problem geth and base/triedb both avoided by *not having an intern table*. Its value hinges on one unmeasured number, the global distinct-node count over `nodes_p` (account-trie rows, roughly half, can never share): measure it first, and build only if distinct storage-node content clears ~30% of rows. Recommended path: owner_id on its own schedule; the cheap core of key8-refs (hybrid hash32‖ref8 values into an insert-only, refcount-free intern table; never-GC with the existing export/reimport as the reclaimer) as a weekend prototype behind those thresholds; never re-introduce persisted refcounts (the RMW that measured as 2/3 of hoodi's write volume); treat page-addressing as the endgame only if we ever outgrow MDBX.

---

## 1. How geth solved it — and the punchline

### 1.1 Hash mode: dedup for free, GC that cannot touch disk

**Dedup is inherent, not implemented.** Nodes are keyed by keccak(rlp(node)) (hashdb insert(), triedb/hashdb/database.go L145-171; rawdb.ReadLegacyTrieNode uses the raw 32-byte hash as the key, accessors_trie.go L116-129). Identical content — two accounts with identical storage subtries, the same token deployed twice — collapses to one row shared by every referencing position and every historical version. There is no dedup code because the key is the content.

**Stale references, the exact machinery** (triedb/hashdb/database.go; same logic in v1.10.26 trie/database.go L473-546):

- Reference tracking is memory-only: `cachedNode{node, parents uint32, external map, flushPrev/flushNext}` (L103-109). insert() walks the children of every inserted node and increments each *dirty* child's parents counter (L157-161); references to nodes already on disk are skipped ("If the node does not exist, it's a node pulled from disk, skip", L229).
- Two reference kinds: internal trie edges (implicit, via insert) and external roots (account-trie leaf → storage-trie root), plus a pseudo "meta-root" `db.dirties[common.Hash{}]` whose children are the live state roots (v1.10 L453-471).
- Dereference (L253-319) decrements; at zero the node is removed from the dirty map and the deletion *cascades* — node.forChildren() recursively dereferences all children, so an abandoned reorg subtree frees bottom-up. The documented corner case: a node loaded from disk and re-injected as dirty can have 0 parents, so the decrement is clamped ("don't make maxint parents out of it", L285-291) — the clamp is the scar of a refcount-bug class.
- When deletion is safe — two independent conditions. (a) Reorg window: core/blockchain.go keeps a priority queue `triegc` of (root, −blockNumber); after each commit every root older than `TriesInMemory = 128` blocks (core/state/statedb.go L46) is dereferenced (blockchain.go L1787-1831; identical in v1.10 L1284-1326). Nothing inside the 128-block window may be freed — it is the reorg/witness retention. (b) Memory pressure: Cap(limit) walks the flush-list oldest-first (L323-395); Commit(root) writes the rest children-first (L450-480) and a `cleaner` batch replayer moves each persisted node into the fastcache clean cache (L493-529).

**The decisive fact: on disk nothing is ever deleted.** hashdb contains no Delete call at all. Content addressing makes every old node a valid root for its own historical state, so geth could never know which disk rows were garbage. The v1.13 blog states it flatly: *"Storing state trie nodes by hashes introduces an implicit deduplication… we can never know what is safe and what is unsafe to delete from disk. Deduplication makes it impossible to prune from disk."* Disk garbage was permanent; the only remedies were offline pruning (PR #23427, "Trie pruning v9000") or resync. Preimages were never GC'd either (optional preimageStore flushed as a side effect of Commit/Cap, v1.10 trie/database.go L632-649) — another bloat source and the reason they became opt-in.

**Documented failure modes** (all with sources):

1. Unbounded disk growth — a hash-scheme full sync "exceeded our 1.8TB SSD at block ~15.43M" (v1.13.0 blog). GC falling behind only moves the problem to disk.
2. Crash → lost head state — the dirty cache held the head trie; an unclean shutdown before Commit produced "Head state missing, repairing chain" and rewinds. Commits inserting "hundreds of thousands of trie nodes… took many many minutes" because hash keying randomizes insertion order (blog).
3. Refcount corruption class — the parents-underflow clamp (L285-291) plus strict ordering invariants: Update() requires children inserted before parents and storage tries before the account trie (hashdb Update L536-571), and the flush order had to be fixed for pruning to be correct (PR #25581).
4. Memory-coupled pruning — "The pruner needed as much memory as it could to be effective" (blog); more memory meant more crash/rewind exposure.
5. Pathdb-era analogs of the same class — state-history/freezer corruption after disk faults (issue #32446, 2025); state corruption after unexpected termination during snap sync (issue #30229, 2024).

### 1.2 Path mode: geth converged on z6m's shape

**Keying is the position, never the hash.** Account-trie node key = `"A" + hexPath` (raw nibble path); storage node key = `"O" + accountHash(32) + hexPath` (core/rawdb/schema.go L125-126, L286-294). Note what geth pays there: a full 32-byte accountHash in every storage key — z6m's 6-byte owner_id is strictly leaner. The value is the node blob *unhashed* (nodeToBytes of shortNode/fullNode with small children embedded); the Merkle hash is not stored in the row — parent blobs embed child hashes for hashed children, and readers recompute keccak(blob) on the fly (disklayer.node, L144/164). Provability is preserved by construction; only the row's *address* changed.

**Updates.** Trie commit collects every dirty node into a path-keyed NodeSet — map path → Node{Hash, Blob}, with Origins[path] for the previous value (trienode/node.go L89-135). Deletions are explicit tombstones: `Node.IsDeleted() == (len(Blob)==0)`, NewDeleted()/NewDeletedWithPrev() (node.go L41-52). Two tombstone sources: (a) a leaf/slot removed; (b) subtler — a node that becomes *embedded* into its parent: committer.store() checks the tracer for a previous value at that path and, if the node existed before, emits NewDeletedWithPrev for it (committer.go L141-149) — an old standalone row must be deleted even though the content now lives inside the parent. PR #25320 ("all: rework trie committer") introduced this shape so a block's dirty nodes commit "as a whole".

**Merging and "gc updates".** Per-state NodeSets merge into MergedNodeSet per owner; NodeSet.Merge deduplicates by *path* (not hash!), counting `updates` and `deletes` and keeping the first origin (node.go L157-188). In pathdb, an overwrite in the in-memory buffer replaces the stale value in place and reports it via overwrite.report(gcTrieNodeMeter, …) — metrics literally named `pathdb/gc/node/count` (nodes.go L110-158, metrics.go L65-70). That is the marking geth calls "gc updates": a superseded update never reaches disk at all. Note what this means for §17.12: pathdb never dedups by content *anywhere*, so the bug class z6m hit (hash-based sink dedup dropping the second owner's identical node, leaving positions empty) cannot occur in it.

**Write path.** Database.Update appends a diffLayer{root, id = stateID, block, nodes, states} to the layer tree, capped at maxDiffLayers = 128 (pathdb/database.go L311-335). The disk layer owns a write buffer aggregating consecutive blocks; when it exceeds WriteBufferSize it is frozen and flushed as ONE LSM batch containing: Puts for live nodes, *real batch Deletes* for tombstoned positions (rawdb.DeleteAccountTrieNode/DeleteStorageTrieNode, flush.go L41-67), the flat-state Puts/Deletes, WritePersistentStateID(id) and WriteSnapshotRoot(root) (buffer.go L135-200). Flushing is off the critical path (frozen/live buffer split, async writer). "Overwrite in place" is the semantics, implemented as LSM put-over-shadows plus delete ops; there is no per-row version, epoch, or stateID on node rows — the store holds exactly one version per position.

**Staleness is handled at three other layers:**

1. Layer identity: every layer carries (rootHash, stateID); a disk layer is markStale()d before mutation and returns errSnapshotStale to concurrent readers (disklayer.go L103-111, L119-121); readers located via db.tree.lookup fall back to the disk layer if their layer went stale mid-read (reader.go L102-120).
2. Hash verification on every read: the NodeReader contract is `Node(owner, path, hash)` and reader.Node compares the located blob's hash against the caller's expectation — `"unexpected node: (%x %v), %x!=%x"` otherwise (reader.go L66-93). A position holding a different version than the reference being followed cannot be silently accepted; it fails loudly. This is the direct analog of z6m's `find_node_at(owner, path, expected_hash)`.
3. stateID: a monotonic per-state counter, persisted with each flush (WritePersistentStateID), written as root→id lookups (disklayer.write L461-465), used to align the history freezers, to guarantee "persisted state ID ≥ first history ID" before tail truncation (disklayer.historyTask L334-428), and to prove a historical state canonical (HistoricReader/HistoricalNodeReader check meta.parent == root, reader.go L208-245, L337-374). It is a history-ordering device, not row versioning.

**Deep reorgs.** 128 diff layers give instant shallow reorgs. Deeper: Database.Recover(root) walks the state-freezer backwards — each history row (keyed by state ID; meta carries the parent root) is replayed via diskLayer.revert() as one reverse-diff batch, decrementing the persistent state ID (disklayer.go L554-647). Retention is a count-bounded, tail-truncatable ring (blog: last ~90K reverse diffs). The rawdb scheme comment names the trade: path scheme "will only store one version of state data in the disk, which means that the state pruning operation is native… good data locality property. But this scheme needs to rely on extra state diffs to survive deep reorg" (accessors_trie.go L34-41).

**Dedup policy: none, by design.** Identical content at different paths, or under different owners, is stored twice ("deduplication is gone… stored separately, twice", v1.13 blog). The blog's headline reason for accepting that: dedup is what made pruning impossible, and hash keying bought "no data locality" as a side effect. Why geth adopted path mode: write amplification and random IO of hash-keyed commits, minute-long shutdown flushes, crash rewinds, memory-coupled pruning, and the inability to ever garbage-collect; in exchange, native 100%-effective pruning independent of memory, seconds-long crash recovery, 128-deep instant reorgs, and subtree-adjacent disk layout.

**The bridge question — does path mode give geth z6m's locality and one-row-write while keeping provability? Yes, on all three:**

- *Locality:* by key ordering (prefix-scoped per owner, subtree-adjacent within an owner) plus LSM sequential batches.
- *One-row-write:* a geth pathdb node row is written at most once per flush batch, with **no read-modify-write anywhere** — no refcounts to maintain (z6m measured its refcount RMW at 86,669 write IOPS / 96% device utilisation, §17.8), no hash-keyed mirror table (the 3:1 write win from turning it off, §17.12), no sweeper. Deletion is a batch delete of the position; retention history is a separate, count-bounded freezer (z6m's node undo journal §17.8-17.10 is the same mechanism — geth's just has a cleaner pruning story); garbage is left to LSM compaction rather than refcounted reclamation.
- *Provability, fully kept:* proofs walk the in-memory trie and resolve hashNodes via the same NodeReader with hash check (trie/proof.go L37-80; trie/trie_reader.go L57-72); because nodes are stored unhashed, the blob *is* the RLP that goes into the proof. Snap-sync serving, state iterators, and witness construction all consume the same NodeReader/StateReader interfaces (triedb/database/database.go). Historical witnesses go through HistoricalNodeReader, which verifies keccak(blob) == hash before returning (reader.go L383-419). The witness format staying hash-keyed while storage is position-keyed is exactly geth's split — storage address vs Merkle identity.

### 1.3 What geth never solved

Content dedup is simply surrendered (the accepted cost, and the reason archive mode took longer). A stale position is not "distinguished" per-row at all — it is overwritten or batch-deleted, and any read that strays onto the wrong version dies loudly on the hash check. And the 32-byte owner hash in every storage key is exactly the long-key overhead z6m's 6-byte owner_id eliminates; geth never optimised it. base/triedb — which drops the KV store entirely for a page-addressed file with positional references — is the direction that does.

On the architect's key8 question, geth's evidence cuts both ways. Hash mode keyed content by the *full* 32-byte hash, never truncated — z6m's hash_key8 with rehash-disambiguation is leaner than anything geth ran, at the cost of the cold dup-scan path and the ~12% one-pair-anywhere birthday exposure z6m's own docs quantify (host_db.cpp:485-486). Path mode says the better answer is not "shorter content keys" but "stop keying by content". And where geth *does* use short refs — the accountHash → storage-subtrie link, the meta-root's child set — they are exact row/file identifiers inside one namespace, not truncated content fingerprints across a shared table. That is precisely the distinction §17.3 already drew when it rejected an 8-byte owner fingerprint (~0.3% birthday risk at 330M accounts → silent namespace sharing) in favour of exact 6-byte ids. So: key8 is sound for refs whose namespace is a single store generation or the guest's in-memory MPHF blob; for durable cross-block identity, both geth and z6m's own docs converge on exact ids + content-hash verification in the value.

---

## 2. base/triedb — the borrowable mechanisms

### 2.1 What it is, and how mature

Rust crate "triedb" ("TrieDB (TBD)"), MIT (c) 2025 Base; created 2025-01-21, ~190 PRs, 14 contributors, last push 2026-02-11 — quiet ~8 months as of this date; no tagged releases. Read at commit 66e5e07. **Maturity caveat up front:** it is a single-vendor research database, pre-production. It is *not* used in op-geth — base/op-geth still ships geth's `trie/` + `ethdb/` and has no `triedb/` directory; the "TrieDB"/"TrieDBProvider" in base/base's proof executor is base-proof-mpt's stateless in-memory MPT, a different component; no mainnet/production claim anywhere. (The geth report relayed the README's "expected drop from ~50 to ~4-8 disk operations per state access" at face value; treat it as the vendor's own unverified benchmark — see §5.)

First correction to the README's shape (implementation drift): there is no `buffer/` and no `gc/` directory, and no hashdb/shmdb/pbss backends. The real layout: `src/overlay.rs` (in-memory change overlay), `src/storage/engine/{engine,write,read,page_ops,handlers,pointer_change}.rs` (write/read/CoW/orphan logic), `src/meta/mod.rs` (MetadataManager = the commit/root/orphan layer), `src/page/` (mmap page manager + slotted pages). The "GC" is the orphaned-pages mechanism in page_ops.rs + meta/mod.rs; the "buffer" is the transaction change set + OverlayState.

Architecture in one paragraph: one mmap'd data file of 4 KiB pages (address space reserved up to 2³² pages = 16 TiB; the file grows ≥1024 pages or +12.5% per step) plus a separate 4 KiB `.meta` file — no WAL, no LSM, no B-tree (src/page/manager/mmap.rs). A child reference is a 37-byte `Pointer` = 4-byte `Location` + 1 flag byte + 33 bytes (RLP hash of the child, or inline short RLP for tiny storage leaves) (src/pointer.rs); the `Location` is a u32 where 0-255 = cell index within the same page and ≥256 = cell 0 (root) of page_id − 255 (src/location.rs). The trie path lives in node prefixes (branch/leaf path-prefix nibbles), not in any key. Slotted pages pack many trie layers per page (1-byte cell count + 3-byte cell pointers, cells written backwards from the page end, in-place shrink and defragment — src/page/slotted_page.rs); the account node embeds its storage-trie Pointer, so an account and its storage root sit in one cell. A page split moves the largest subtrie of the root cell to a fresh child page (page_ops.rs split_page), retrying the batch from the split point — bounded at 20 splits per batch before failing (write.rs).

### 2.2 The mechanisms worth taking (ranked)

1. **The gc-update encoding (OrphanPage).** No mark, no sweep, no refcounts: GC is a side effect of copy-on-write at *page* granularity — get_mut_clone returns a page in place only if its header snapshot_id equals the current dirty snapshot; otherwise the page is copied and the old one orphan_page'd (page_ops.rs). Deletions tombstone a cell; branch cleanup merges single-child branches (handlers.rs); deleting a deep subtrie calls delete_subtrie/orphan_subtrie, which walks and orphans every page that becomes fully unreferenced instead of deleting cell by cell. `OrphanPage{page_id, orphaned_at}` entries are appended to an array in `.meta`, append-only between commits (meta/mod.rs doc comment has the full worked example); reuse pops only orphans with `orphaned_at <= min open snapshot` — a page's bytes may be zeroed and rewritten only after every live reader/unwind base is past the version that orphaned it. Reclaimed entries are not erased; they become a "claimed" prefix (`reclaimed_orphans_len`), compacted only when reclaimed ≥ remaining — the claimed-prefix trick is what makes the orphan update crash-safe without its own WAL. This is the piece that would make any future row reuse or content-interning in z6m crash-safe, and it composes with the undo journal: an epoch-stamped row may only be overwritten or reused after the unwind window passes.
2. **The epoch/stateID publish scheme.** Every page carries an 8-byte snapshot id in its header; commit = msync the whole data map, then write the fixed metadata (snapshot id, root hash, root page, page count, orphan counts) into whichever of TWO meta slots is inactive, fxhash it, fsync; recovery picks the higher-snapshot valid slot; pages above the published page count are garbage (meta/mod.rs latest_slot_index). Rollback to a previous version is safe because that version's tree never references pages orphaned at or before it. Reconciliation with the z6m report: this is a crash-consistency mechanism and a pin rule, **not a collector** — see §3.3(b). Documented limit: application-crash safe only — no page checksums, assumes partial writes never corrupt existing bytes, so power loss/kernel panic is not covered. MDBX gives z6m stronger guarantees today.
3. **The batch flush policy.** Transaction.pending_changes accumulates a HashMap<path, Option<TrieValue>> during execution; at commit it is drained, sorted by path, and applied to the persisted trie as ONE batch (write.rs set_values) in a single left-to-right walk, so finished subtrees are never revisited — last-write-wins per path, which dedups repeated hot keys within a block for free. OverlayStateMut::freeze() produces a sorted, zero-copy Arc slice list with O(1) sub-slicing by prefix (overlay.rs). z6m's fold discipline (sorted updates, never revisit a left subtree) is already this shape; the portable delta is the frozen-sorted-change-list entry point and the bounded split-retry.
4. **Location-only child pointers — the direct answer to "what is the point of long keys".** Even 8 bytes is more than needed when the key is an offset into a page/row store. But the position is self-validating only because live pages are *never mutated in place* — triedb CoWs pages instead of overwriting. z6m overwrites in place, which is precisely why `path_hash_bad` exists. The two designs are coupled: either keep hash-adjacent validation (z6m today) or adopt page-CoW + orphan list — and picking one deliberately is the design decision. (Precision note: the geth report compressed this to "4-byte page refs"; the actual reference is the 37-byte Pointer above — the hash rides along for merkleization, so the pure 4-byte framing understates per-ref cost by 33 bytes for hashed children.)
5. **Overlay sub-slice + can_add_by_hash root computation** (overlay_root.rs): a frozen sorted delta partitioned before/with_prefix/after and threaded depth-first through the persisted trie; any child pointer whose subtree is untouched by the overlay is fed to the hash builder by hash only (can_add_by_hash) — the same shape as reth/op-geth's hash-builder `added_by_hash`. Portable to z6m's incremental-witness work as a test oracle: an unchanged subtree costs exactly one hash add.
6. **Diagnostic tooling:** the debug CLI's `consistency-check` flags unreachable pages and orphaned-but-reachable pages — the closest thing to a stale-position auditor, and directly useful as a complement to `z6m_dbstat --walk` if interning ever lands.
7. **contract_account_loc_cache** (context.rs): memoizes where contract account leaves live so storage reads skip the account-trie descent, invalidated when the account path is written — the same shape as z6m's cross-block node cache, i.e. already equivalent. (Note their open issue #161 asking for a *versioned* LRU — relevant to z6m's cache-invalidation bugs.)

### 2.3 What not to borrow

- The two-slot meta with only a 64-bit fxhash and no per-page checksums — they document it does not survive power loss; MDBX gives z6m stronger guarantees today.
- The push-left/pop-right orphan heuristic — open issue #151 documents it starving under churn: 53 GB data + 4 GB meta for 200M accounts vs ~4 GB after the proposed fix. If porting, use the rotation or full-overwrite variant from their own PR #156/#151 discussion.
- Content dedup — none exists. Every node instance is embedded in exactly one cell of exactly one page and owned by exactly one parent; identical subtrees under different paths are physically duplicated. The 33-byte hash carried in each Pointer exists for merkleization shortcuts (skip-by-hash), not addressing. triedb is prior art for making *duplication cheap* (4-byte positions) and for the GC that CoW then requires — it is **not** prior art for content-interning.

**Track record worth knowing** (it bounds how much weight the design can carry): 4 merged GC bug fixes — #52 "Pointers Still Using Orphaned Pages on Delete" (2025-03), #134 "check the snapshot they were *orphaned* at, not created at" (2025-06), #159 "double-orphaning" (2025-07), #156 "Overwrite the orphan list periodically instead of using heuristics" (2025-08) — plus open issues #151 (orphan starvation), #179 (batch writes slower than reth), #113 (recursion stack overflow on long change batches), #135 (intermediate nodes cannot be written standalone), #149 (Miri proposed, not running), #166/#168/#169 (WIP buffer pool / parallel page writes). Test hygiene is genuinely good: proptest round-trip fuzzing of the pointer/location encodings, a crash-recovery test that duplicates the meta file mid-transaction, an MVCC orphan-recycling safety test across 3 reader versions, integration tests against ethereum execution-spec-tests v4.1.0 fixtures (hash-pinned download), criterion benches, and CI on ubuntu+macos.

---

## 3. key8-refs for z6m: the option space, graded

### 3.1 The substrate that already exists

- **`nodes_p` — position-keyed authority.** Deliberately not DUPSORT: "a trie position holds exactly one node, which is the whole point — writes overwrite instead of accumulating" (host_db.cpp:338-341). Key = owner(32) ‖ packed_path ‖ len(1), len last so a subtree is one contiguous range (node_key.hpp:25-41); value = hash(32) ‖ rlp; `find_node_at` compares the stored hash against the reference the fold followed and counts a mismatch as `path_hash_bad` — a stale row is never served (direct_state.hpp:488-576). This is geth's NodeReader contract, already built.
- **`nodes` — content-addressed DUPSORT, now dormant.** key8 = first 8 bytes of keccak, byte-identical to zilkworm::hash_key8 (host_db.cpp:213-217); datum = [refs u32][rlp] (host_db.cpp:75-82); a key8 collision is "~12% likely to exist somewhere in a mainnet-sized store" and is disambiguated by full-keccak rehash across the dups (host_db.cpp:485-486; find_exact_node, 746-758; the singleton fast path skips the rehash entirely, get_node 467-502). This is the *read side* of the key8-ref idea, already built and tested.
- **The refcounts were never "live references".** They count position-writes of that content and are lower bounds by construction — "a refcount is a LOWER bound on the true count — never an upper one (unit 02 I-5)" (host_db.hpp:229-234); the leak is structural: only the top of a replaced subtree is unlinked ("structural rewrites … drop subtrees without visiting their interiors", node_sink.hpp:39-44). The whole link → unlink → gc-candidates → sweep chain is dead code under `--no-hash-nodes` (sweep's only call sites are tests, host_db_test.cpp:368, 394); the frozen rows are deliberately kept as the pre-flag recovery net (17-path-keyed-trie.md:597-607).
- **What making `nodes` authoritative would need** (from the z6m report): position rows shrink to references (a reimport — the root-verified path exists: hoodi-selfheal ~36 min; full 2.85 B-row rebuild ~4 h, design-review-catchup-throughput.md:77-78); the refcount must go (the per-put cursor RMW measured as 2/3 of hoodi's write volume — 9 MB vs 3 MB per block, 17:579-590 — and §17.8's 86,669 write IOPS at 96% device utilisation); the undo journal's node section carries an 8-byte ref instead of hash+rlp (~2.5× smaller; the undo record is ~3.5 MB/block on mainnet, host_db.hpp:37, 220); GC needs an answer (§3.3); and the integrity check either stays (keep hash32 in the position value → value = hash32 ‖ ref8) or becomes a keccak-on-read (~11 k node reads/block ≈ negligible compute, but `verify_head_root` at host_db.cpp:1316-1322 and the find_node_at stale check go from *compare* to *compute*).

### 3.2 The options, graded

A = status quo · B = stage-3 owner_id only · C = owner_id + key8-refs into a content-interned table · D = full page-addressed engine (base/triedb direction; geth pathdb shape is already covered by A).

| criterion | A: status quo | B: + stage-3 owner_id | C: owner_id + key8-refs | D: page-addressed engine |
|---|---|---|---|---|
| **§17.9 soundness** | the §17.12 sink bug fixed and field-confirmed: 0 new bad positions over 274 blocks (17:509-518); §17.10's 60-in-1.14M stale class root-caused and fixed | unchanged | the position-level corruption class is **structurally gone** — nothing is ever dropped, every position keeps a row, and two positions sharing a ref share bytes that are byte-identical *by definition of the ref* (divergence = rewrite that position's ref). New classes, both different: (a) **ref-integrity** — an intern row reclaimed while a position still references it is a missing-node failure (a GC-soundness problem, not a keying one); (b) **key8 collisions in the intern table** — certain at billions of nodes, already handled by dup+keccak (host_db.cpp:746-758) | class gone (no dedup at all) |
| **write bytes** | 3 MB/block hoodi with the hash write off (17:579-590); 143.4 MB/block mainnet post-fixes (17:434-446) | ≈ A; keys shrink 33-65 → 13-37 B on ~1.8 B storage rows (17:45-85) → fewer split pages, less COW ancestor rewriting; ~47 GB raw (more after B-tree overhead — effective row cost measured ~295 B vs ~96 B raw, design-review-catchup-throughput.md:33) | position value shrinks (z6m report's estimate: 84 → 40 B hybrid, or 8 B all-ref); the intern put is NOOVERWRITE-shaped — content-addressed, so a cross-block *or cross-owner* repeat is one put skipped, dedup for free at write time. **But only with a refcount-free datum** — a refcount reinstates the per-put cursor RMW that measured as 2/3 of write volume | the pitch of the engine class: ~8 disk ops per access vs ~50 (README — unverified, §5) |
| **read cost** | 1 B-tree get per node (host_db.cpp:667-679); NodeCache/SharedNodeCache on top (prefetch.hpp:55-490) | nodes: 1 get; accounts: 2 touches via the index (§17.6) — strictly better than a 9-deep descent | 2 gets; the second hop is absorbed at cache-fill time — the caches already key by position and store (hash, rlp), so it happens off the fold's critical path; cold reads pay one extra B-tree descent plus, in the all-ref variant, one keccak (~0.5 µs × ~11 k reads/block ≈ noise) but verify_head_root and the stale check become compute; cold account read 3 touches vs §17.6's 2-touch budget | pointer chase, often same-page (4-byte cell refs); best-case 1 page |
| **crash consistency** | one mdbx txn per block + undo journal; proven in the field — `--unwind-to` restored root f3f31fdd… on real mainnet data (17:412-414) | unchanged | unchanged for positions (same single-txn commit); the intern table adds the ref-integrity exposure *only when a reclaimer runs*; the (b)-style pin rule bounds it | base/triedb is application-crash-safe only — no page checksums, power loss not covered (meta/mod.rs); weaker than MDBX today |
| **migration** | zero | reimport (root-verified path exists) + the stage-3b accounts index; needs unit 09 first (§17.5: a witness-fed store cannot answer absence by descent — the 4 unresolved lookups) | everything B needs, plus a schema-v2 rebuild over 2.85 B rows and a signed-off GC design first | storage-engine rewrite (geth needed one too) |

One asymmetry carries the soundness argument, and it is the same one §17.3 drew: an 8-byte *owner fingerprint* would make two accounts share a namespace **silently** — that is why it was rejected. Content refs are safe precisely because key8 collisions are *detected and disambiguated* (full-keccak rehash across dups), never trusted away.

**Composition with owner_id: orthogonal and mutually reinforcing.** owner_id shrinks the position *key* (32 → 6 B on storage rows; keys 7+ceil(len/2) → 1+6+ceil(len/2)); key8-ref shrinks the position *value* (hash32‖rlp → hash32‖ref8 or ref8). Both shrink the same row, the owner prefix still range-deletes a dead account's trie in one operation (leaving intern rows as GC candidates), and the intern table itself is owner-independent.

### 3.3 The GC strategy comparison — the whole cost of C

Once positions hold refs, the root set is: **live position refs ∪ the undo journal** (a restored position points at an old ref, so every in-window undo chunk pins the nodes it names). The four strategies:

- **(a) Persistent refcounts in the intern datum.** The machinery exists and is crash-consistent *in z6m* — link/unlink/candidates/positions all land in one mdbx txn, atomic, unlike geth. But (i) it is the RMW just removed (2/3 of hoodi's write volume; 86,669 IOPS, §17.8); (ii) it is leak-only by construction (host_db.hpp:229-234, node_sink.hpp:39-44), so counts never reach 0 exactly when space matters most; (iii) the decrement path is dead code today. The geth hash-mode problem is the mirror image: geth kept `parents uint32` only in the in-memory `dirties` map — never persisted — so a crash lost all counts and disk rows accumulated forever; z6m persisted the count and still leaks, for a different reason (incomplete unlinks). **Verdict: reject — it re-opens the exact wound §17.12 closed.**
- **(b) Epoch/undo-retention** — "an interned node is dropped only when the newest undo chunk referencing it has expired." Ground truth from the z6m report: **retention is a sound PIN but cannot be the COLLECTOR.** Proof: a node X last written pre-window can be referenced by a position that has not been rewritten since; the journal only records positions rewritten *in* the window, so "X appears in no in-window delta" does not imply "X unreferenced". Per-undo-chunk ref deltas give per-block changes, but reconstructing a count needs a baseline — either a persisted count (= (a)) or a scan (= (c)). (This reconciles the base/triedb report's proposal that the epoch scheme "replaces undo-journal replay for pure-add workloads": what survives is the epoch stamp + two-slot publish as the crash mechanism, and the retention window as the pin rule — §5.) As the pin half it is affordable: ~2 refs × ~7.6 k puts/block ≈ 600 KB/block ≈ 300 MB over the 512-block window (host_db.hpp:50), range-expiring, matching the chunked undo machinery (host_db.cpp:1182-1228).
- **(c) Periodic mark-sweep over `nodes_p`.** Mark = collect the key8s of referenced content over a full scan; sweep = scan the intern table deleting unmarked rows older than the snapshot block. Cost: 2,786,178,242 rows / ~840 GB on mainnet (17:371; prefetch.hpp:5); raw sequential read 7-15 min on the node's NVMe; with cursor+decode ~20-40 min on hoodi (442.6 M rows / 131 GB, 17:527), hours on mainnet — and a read txn that long pins mdbx's free list under churn (the rp_augment_limit/LIFORECLAIM tuning at host_db.hpp:36-48 exists precisely because of this class of problem). As an offline weekly job — alternating with the export/reimport cycle it would eventually replace — viable. Inline: no. Stage 3b's accounts index (addr_key8 → owner) gives the mark pass its owner list.
- **(d) Never-GC with epoch pinning.** The intern table becomes append-only history; size is bounded by the distinct-new-content rate: ≤ ~7.6 k emissions/block × ~85 B ≈ ≤ 650 KB/block gross, much less net of repeat content — order 50-200 GB/year on mainnet, i.e. geth-hashdb-full-node economics. Cleanup is the export/reimport round trip z6m already treats as a first-class repair (hoodi: 12m34s export + 35m57s import for 296 GB; mainnet offline, hours). **The honest cheap answer: correctness costs zero, disk pays.**

**Cross-check with the consulted designs (the decisive observation).** Geth's answer to "who drops interned nodes" ended up being *stop having an intern table*: pathdb stores nodes at paths with no refcounts and no node GC — reorg via state history, i.e. exactly z6m's current design (design-z6m-as-built.md §6: "in-place path rows made unwind a journal replay instead; the journal is also what diffs are computed from"). base/triedb goes further along the same axis: children are 4-byte cell locations, GC is orphan-list recycling after commit, no dedup, no refcounts. Neither system has a mechanism z6m lacks. The one geth trick z6m should NOT copy is persisted-refcount GC; the one base/triedb trick worth stealing long-term is pointer-addressing over key-addressing.

### 3.4 The unmeasured number

The whole value of C hinges on the *global* distinct-node count. Account-trie leaves can never share (roughly half the rows); storage tries share heavily — §17.9's two-identical-owners repro is the existence proof, and the §17.12 repro quantifies it locally: two identical owners emit 336 puts across 334 positions (17:501-503). Hoodi's swept 1.7 M-row `nodes` table is *not* a measurement — the sweep had pruned it to live nodes plus recent history (17:534-538). A `z6m_dbstat` mode that scans `nodes_p` once (an offline copy, or a single read txn) and counts distinct stored hashes — split account-trie (owner 0) vs storage rows — decides whether the intern table is worth its GC problem.

---

## 4. Recommendation, and the prototype

### 4.1 The ladder

1. **A → B on its own schedule.** The owner_id step is already designed (§17.3: 6-byte BE ids from a monotone counter in Meta, owner 0 = account trie, allocated on first storage write, retired never reused, ~47 GB against ~11 GB for the ids) and was deferred only because stage 2 was about correctness. It needs the stage-3b accounts index, which §17.5 reordered behind unit 09 (a full-state store — a witness-fed store cannot answer absence by descent). Do B on that schedule; it is the size win with no GC problem attached.
2. **C's cheap core, gated on the measurement.** The variant worth prototyping: *hybrid* position values (hash32 ‖ ref8) into an insert-only (NOOVERWRITE-shaped, **refcount-free**) intern table + strategy (d) never-GC + the existing export/reimport as the reclaimer, with (b) as the pin rule (undo chunks pin what unwind may need) and (c) as the optional offline reclaimer. This adds no hot-path cost, removes the §17.12 class structurally, shrinks rows and the undo journal (~2.5×), and defers the GC problem to a job already in the ops repertoire. The all-ref variant (drop the inline hash32) buys ~32 more bytes per row at the price of a keccak per read and compare→compute in verify_head_root/find_node_at — take it only after the hybrid proves out.
3. **The stop line.** If distinct storage-node content is under ~30% of `nodes_p` rows, C's net size win is marginal (the account trie, roughly half the rows, can never share; the intern table adds its own rows and GC complexity against ~295 B/row effective) — B alone is the right stop. The 30% figure is a judgment threshold, to be calibrated by the §3.4 measurement, not a derived constant.
4. **D is not a table change but a rewrite** — its one transferable idea today is children-as-page-local-references, which is where the key8-ref idea naturally lands if the intern table is ever fused into the page layout à la base/triedb. Until then it is the direction marker, not the plan.

### 4.2 Prototype spec (one weekend, no live DB touched)

Modeled on the parked DUPSORT weekend-prototype spec (mdbx-key-grouping.md Appendix B): dbcopy-based twin from a recent snapshot, same machine, cold and warm page cache, adopt-thresholds written down before running.

0. **Gate, before any code:** `z6m_dbstat --distinct` over an offline copy of `nodes_p` — distinct stored hash32 count, split owner-0 (account trie) vs storage rows. If the §4.1 stop line trips, the weekend is over before it starts.
1. **Build the twin** with `zilk_core/node/cli/dbcopy.cpp` as the base: `nodes_p'` (same keys, value = hash32 ‖ ref8) + an intern table reusing the existing `nodes` DUPSORT schema *minus the refcount* (key8 → dup[rlp]; find_exact_node's keccak-per-dup disambiguation unchanged). Constraint to verify in passing: max node RLP ~600 B sits under the ~2026 B dup-value ceiling at 4 K pages (mdbx-key-grouping.md §1.2).
2. **Measure**, cold and warm page cache: (a) size — mdbx_dbi_stat page counts for both stores, net bytes vs the measured distinct count; (b) 1 M random `find_node_at` two-level gets vs today's one-level, plus a warm_path batch (prefetch.hpp:416-477) — the second hop should land at cache-fill time, off the fold's critical path; (c) replay a real apply_diff range's write phase (the sorted-put loop, state_diff.cpp:724-740) through both stores — bytes written per block via `/proc/<pid>/io` (the §17.12 measurement method), counting NOOVERWRITE skips as the dedup-for-free rate; (d) undo journal size with ref8 vs hash32+rlp (expect ~2.5×); (e) a (c)-strategy rehearsal: time a full `nodes_p'` scan collecting referenced key8s; (f) never-GC growth: replay N blocks of real diffs, measure intern bytes/block against the 50-200 GB/yr band.
3. **Soundness tests, before any thresholds:** the §17.12 repro under the new sink (two identical owners, 336 puts across 334 positions — every position must resolve); a ref-integrity fuzz — reclaim an intern row a position still references and assert the failure is loud (the missing-node failure, not silent corruption); the existing key8 dup+keccak collision tests, extended to refs.

### 4.3 Adopt-thresholds

Adopt C only if **all** of:

1. distinct storage-node content ≥ ~30% of `nodes_p` rows (the §3.4/§4.1 gate);
2. diff-range replay within +5% bytes written vs A — the threshold the DUPSORT spec used (mdbx-key-grouping.md Appendix B);
3. warm_path batch read within noise of A;
4. never-GC growth inside the accepted ops band, with the reimport cadence signed off — the reclaimer already exists as the repair path, so this is an ops commitment, not new machinery;
5. the §4.2 soundness tests all green, run as a gate before any reclaim feature ships.

Otherwise stop at B.

---

## 5. Where the reports disagreed

- **base/triedb's maturity.** The geth report relayed the README's "~50 → ~4-8 disk operations per state access" as the direction's strongest endorsement; the triedb report's clone-and-read found a pre-production, single-vendor research DB — not integrated into op-geth, quiet since 2026-02, with open orphan-starvation (#151: 53 GB + 4 GB meta for 200M accounts vs ~4 GB after the proposed fix) and batch-writes-slower-than-reth (#179). Borrow the mechanisms, not the benchmark.
- **"4-byte refs", refined.** The geth report summarized triedb's child references as 4-byte page numbers; at source the reference is a 37-byte Pointer (4-byte Location + 1 flag + 33-byte hash for merkleization). The direction is right; the per-ref cost is 33 bytes higher for hashed children.
- **Can an epoch scheme be a collector?** The triedb report proposed the epoch/stateID scheme as "replacing undo-journal replay for pure-add workloads"; the z6m report's ground truth is that retention alone cannot collect — the journal only records positions rewritten in the window, so it *pins* but never proves *unreferenced*. Reconciled at §3.3(b): epoch stamping + two-slot publish = the crash mechanism and pin rule; collection still needs (a), (c), or (d).
- **"Geth has no GC" — both true in different senses.** The geth report documents that pathdb *does* delete stale positions (real batch tombstone deletes at flush, flush.go L41-67) and meters in-buffer overwrites as `pathdb/gc/node/*`; the z6m report compresses this to "no GC at all, reorg via history". Both are right: deletion of *positions* exists; garbage collection of *content* does not, because there is no content table to collect — which is exactly the question z6m is asking, and the reason neither system hands z6m a ready-made intern-table reclaimer.

---

## Sources

### geth (go-ethereum master @ 2026-10, plus v1.10.26)

Code:
- triedb/hashdb/database.go — cachedNode/parents/external (L103-109), insert (L145-171, L157-161, disk-skip L229), Dereference cascade + underflow clamp (L253-319, L285-291), Cap flush-list (L323-395), Commit + cleaner (L450-480, L493-529), Update ordering invariant (L536-571)
- v1.10.26 trie/database.go — meta-root children refcounts (L453-471), dereference machinery (L473-546), preimageStore flushed on Commit/Cap (L632-649)
- core/blockchain.go — triegc priority queue, TriesInMemory dereference window (L1787-1831; v1.10 L1284-1326); core/state/statedb.go L46 — TriesInMemory = 128
- trie/trienode/node.go — Node{Hash, Blob}, IsDeleted/NewDeletedWithPrev (L41-52), path-keyed NodeSet/MergedNodeSet Merge (L89-135, L157-188)
- trie/committer.go — commit/store, embedded-node deletion via tracer origin (L133-166, L141-149), nodeToBytes unhashed blobs
- core/rawdb/schema.go L125-126, L286-294 — "A"+hexPath and "O"+accountHash+hexPath key encodings; core/rawdb/accessors_trie.go — scheme doc comments (L34-41), Read/Write/Delete{Account,Storage}TrieNode, ReadLegacyTrieNode (L116-129)
- triedb/pathdb/database.go — layer interface, Update/cap maxDiffLayers = 128 (L311-335), Recover/Recoverable, history freezers; triedb/pathdb/difflayer.go + flush.go — diff layers, batch Puts + real batch Deletes (L41-67)
- triedb/pathdb/disklayer.go — lookup chain, markStale/errSnapshotStale (L103-111, L119-121), keccak-on-read (L144/164), stateID writes (L461-465), historyTask persisted-ID invariant (L334-428), revert (L554-647); triedb/pathdb/buffer.go — one-batch flush with WritePersistentStateID + WriteSnapshotRoot (L135-200)
- triedb/pathdb/nodes.go — nodeSet merge, overwrite.report (L110-158); metrics.go L65-70 — pathdb/gc/{node,account,storage} meters
- triedb/pathdb/reader.go — Node(owner, path, hash) check (L66-93), stale fallback (L102-120), HistoricReader canonical check (L208-245, L337-374), HistoricalNodeReader (L383-419); triedb/database/database.go — NodeReader/StateReader interfaces
- trie/proof.go L37-80, trie/trie_reader.go L57-72 — Prove via reader.Node; trie/secure_trie.go L28-30 — preimage interface (master)

PRs and issues: PR #25320 "all: rework trie committer" · PR #25581 "core/state, trie: fix trie flush order for proper pruning" · PR #23427 "Trie pruning v9000" · issue #32446 "triedb/pathdb: fix state history corruption or inconsistent freezer" · issue #30229 "State corruption after unexpected terminations during snap sync"

Release/blog: v1.13.0 release notes (path scheme, --state.scheme=path) · https://blog.ethereum.org/2023/09/12/geth-v1-13-0 — dedup-makes-pruning-impossible, "stored separately, twice", 128 diff layers, ~90K reverse diffs, 1.8 TB at block ~15.43M, "Head state missing, repairing chain"

### base/triedb

- https://github.com/base/triedb — README (storage layout, root page, orphan list; note implementation drift), LICENSE, Cargo.toml, Makefile, .github/workflows/pr.yml; read at commit 66e5e07
- src/location.rs (u32 Location), src/pointer.rs (37-byte Pointer), src/node.rs, src/overlay.rs (OverlayStateMut/OverlayState, zero-copy sub-slices), src/overlay_root.rs (can_add_by_hash), src/context.rs (contract_account_loc_cache), src/transaction.rs + src/transaction/manager.rs (single writer, open-snapshot tracking), src/database.rs (orphan recycling safety test), src/lib.rs
- src/storage/engine/{mod,engine,write,read,page_ops,handlers}.rs — CoW/MVCC description, set_values batch apply + split guard, location cache, allocate_page/get_mut_clone/orphan_page/split_page/delete_subtrie/orphan_subtrie, merge_branch_with_only_child
- src/meta/mod.rs — two-slot metadata, OrphanPage claimed prefix, crash-recovery doc + tests; src/page/manager/mmap.rs, src/page/page.rs, src/page/state.rs, src/page/slotted_page.rs
- benches/crud_benchmarks.rs, tests/ethereum_execution_spec.rs, cli/README.md (statistics, consistency-check)

Issues and PRs: #151 (orphan starvation, open — 53 GB / 200M accounts) · #179 (batch writes slower than reth) · #113 (recursion stack overflow) · #135 (intermediate nodes) · #149 (Miri) · #161 (versioned LRU) · #166, #168, #169 (WIP page-write work) · PRs #52, #134, #159, #156 (merged GC fixes)

Integration checks: https://github.com/base/op-geth (no triedb/ directory; still geth trie/+ethdb/) · https://github.com/base/base/blob/main/crates/proof/executor/README.md (its "TrieDB" is base-proof-mpt's stateless MPT, a different component) · https://github.com/cffls/triedb-go (third-party Go port) · https://api.github.com/repos/base/triedb (repo metadata)

### z6m

Code (all under /home/somnath/Documents/code/z6m):
- zilk_core/node/host_db.cpp — nodes_p/nodes schema (:338-341), node_key8 (:213-217), make_node_datum [refs][rlp] (:75-82), key8-collision comment (:485-486), find_exact_node (:746-758), get_node walk (:467-502), put/get_node_at (:638-679), node_link (:761-783), node_unlink + gc candidates (:785-826), sweep (:934-980), commit_block put/unlink gating + undo journaling (:1009-1171; puts-before-unlinks :1034-1035), chunked undo (:1182-1228), unwind_to (:1236-1314), verify_head_root (:1316-1322)
- zilk_core/node/host_db.hpp — ~3.5 MB undo record (:37, :220), rp_augment_limit/LIFORECLAIM (:36-48), retention{512} (:50), refcount-lower-bound comment (:229-234), sweep signature (:267)
- zilk_core/node/node_key.hpp (:25-41) · host_types.hpp — UndoRecord::NodeUndo (:114-122), BlockWriteSet (:152-160) · collecting_node_sink.hpp — position dedup (:28-63), unlink (:65) · prefetch.hpp — 840 GB note (:5), NodeCache/SharedNodeCache (:55-490), warm_path (:416-477) · state_diff.cpp — apply_diff (:695-742, :736-738) · snapshot_import.cpp (:366) · host_db_test.cpp — only sweep callers (:368, :394)
- zilk_core/core/trie_zz/node_sink.hpp — unlink contract + documented leak (:39-44) · fold_unfold.hpp — put/unlink emission (:315-365) · grid_mpt.cpp (:464-528) · zilk_core/core/state_zz/direct_state.hpp — hash_key8/addr_key8 (:47-57), counters (:416-435), find_node_at (:488-576) · direct_state.cpp — materialize_absent_account_ (:342-366) · host_backend_db.hpp — stage-3a cross-check (:36-43, :105-121, :200-252)

Docs:
- docs/host-exec/impl/17-path-keyed-trie.md — §17.3 owner-id plan (:45-85) · §17.5 staging + unit-09 reordering (:199-296) · §17.6 indirection cost (:296-315) · §17.7 what path keying removes (:316-327) · §17.8 the hash-keyed table is reorg history; 86,669 IOPS (:328-361) · §17.9 the stale-position gap (:364-404) · §17.10 correction, 60 in 1.14M (:405-433) · §17.11 write fixes, 143.4 MB/block (:434-446) · §17.12 the sink-dedup resolution, 3:1 write win, frozen rows (:448-608)
- docs/host-exec/impl/02-node-store-and-gc.md — I-5 lower bound (:75-76), §2.4 the leak stated precisely (:78+), rebuild cadence (:129)
- docs/host-exec/design-z6m-as-built.md — §2 storage tables (:61-116), §4 snapshots/diffs (:145-170), §6 overruled decisions (:183-192)
- docs/host-exec/design-review-catchup-throughput.md — ~295 B/row effective (:33), ~4 h rebuild (:77-78)
- docs/host-exec/research/mdbx-key-grouping.md — §1.2 DUPSORT mechanics + dup-value ceiling, §2 store survey, Appendix B (the weekend-prototype spec this doc builds on), Appendix C (migration risk)

## Measurement (2026-10-19): the distinct-content count — in flight

A read-only scanner over the SATA checkpoint (`/mnt/Nodes_Nuc/z6m-state/checkpoint-20261019/state.mdbx`,
704 GB, mtime-verified untouched; live NVMe never opened) is walking all of `nodes_p`:
rows, account-vs-storage split, and a per-class HyperLogLog over the value's leading
hash32 (= keccak(rlp) — the content identity, so no extra hashing is needed; m=2^18
registers, validated to ≤0.06% error on a synthetic env before launch). Scanner:
`/tmp/node-content-scan/scan` (source `scan_nodes_p.c`, built against the vendored
libmdbx 0.12.9.16), launched `nice -n 19 ionice -c 3` so witness writes win the SATA
drive; progress in `/tmp/node-content-scan/scan.log`, final numbers under
`==== RESULT ====` (~3.5 h at 212k rows/s). Results and the verdict get appended here.

Layout fact settled while verifying (corrects an easy assumption): in `nodes_p` the
storage-trie owner is **`keccak256(address)`, not the padded 20-byte address**
(`state_diff.cpp:560-567`); the account-trie owner is `evmc::bytes32{}` zero. The
20-byte address appears in the separate `storage` table (DUPSORT), not in node keys.

`mdbx_dbi_stat` over the checkpoint (read-only):

| table | entries | pages | size | flags |
|---|---|---|---|---|
| nodes_p | 2,861,369,013 | 120,278,313 | 492.7 GB | flat (NOT DUPSORT) |
| nodes (dormant content-addressed) | 5,594,736 | 420,381 | 1.7 GB | DUPSORT |
| storage | 1,676,178,183 | 25,465,810 | 104.3 GB | DUPSORT |

The dormant `nodes` table holds only 5.6 M nodes — refcount GC drained it until
`--no-hash-nodes` froze it — so it cannot answer the dedup question; the scan is the
only way to get the number.

Early signal (first 150 M rows, all account-trie, storage class not yet started):
distinct/rows ≈ **0.9993** — essentially zero within-class duplication in the account
trie, as the TL;DR predicted (leaf/extension RLP embeds the path fragment). The
decision therefore rests entirely on the storage class, where cross-owner duplication
is the whole question: within one owner, positions are unique by construction
(last-write-wins), so dedup can only come from *different* owners holding byte-identical
nodes at the same path shape — same-compiler contracts with equal early storage tries,
the ubiquitous zero-slot leaf, identical extension nodes above divergent deep paths.

### Result (2026-10-19, 21:05): the key8-ref intern prototype is DEAD — do not build it

Full walk complete (2 h 49 m, 281,191 rows/s avg, `dbi_stat` row count matched the walk
exactly, 0 malformed keys/values):

| class | rows | distinct (HLL) | distinct/rows |
|---|---|---|---|
| account-trie (owner = 0) | 591,168,684 | 588,825,097 | **0.9960** |
| storage-trie (owner = keccak(addr)) | 2,270,200,329 | 2,092,766,145 | **0.9218** |
| union | 2,861,369,013 | 2,681,672,649 | **0.9372** |

Decision rule was "distinct storage content well below ~50 % of rows (esp. near 30 %)
makes the hybrid `hash32‖ref8` intern worth prototyping; ~90 %+ kills it". Measured
**0.9218** in the storage class — a decisive kill. The dedup ceiling is
2,861,369,013 − 2,681,672,649 = **179,696,364 duplicate rows (6.28 %)**. The scanner's
byte sums (exact): sum(value bytes) = 318.3 GB over 2.86 B rows (mean 117 B; the
vlen histogram is tight: 73 % of values in 64-127 B, 23 % in 128-255 B, none over
1 KiB), so the duplicate rows carry ~20 GB of rlp, and the hybrid format *pays back*
8 B/row for the ref (~1.4 GB) plus the intern table's own pages and B-tree — a net
win of well under 2 % of the table, in exchange for the GC problem geth and
base/triedb both refused. Not a close call; nothing to prototype.

Two side products worth keeping:

- **The account class is ~21 % of rows, not "roughly half"** as the TL;DR estimated
  (corrects the earlier parenthetical): 591 M account-trie rows vs 2.27 B storage rows.
- **Key-length reality for stage-3 owner_id is better than planned.** sum(key bytes)
  = 95.7 GB, and the klen histogram is extremely tight: 2.81 B of 2.86 B rows sit at
  key lengths 35-37 B (owner 32 + packed path 2-4 + len 1). Stage 3's 6-byte owner id
  replaces 26 B of every key → ~74 GB of raw key bytes (vs the ~47 GB estimated on
  different assumptions), no GC problem (exact ids from an accounts-index counter,
  positions and the §17.9 argument untouched). When stage 3 is scheduled, this is the
  measured number to size it against.
