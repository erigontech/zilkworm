# Research — Does libmdbx natively group keys by the owner part of our position keys?

**Date:** 2026-10-19 · **Status:** research · **Question:** does libmdbx natively group keys by the owner part of our position keys — and if so, should the node store use it?

Scope: vendored libmdbx 0.12.9.16 (`third_party/mdbx-go/mdbxdist/VERSION.txt`), full C source present (mdbx.h 5605 lines, mdbx.c 35443 lines). Verified against z6m's actual node-store code and access patterns.

## TL;DR

DUPSORT is the feature: multi-values per key, which makes the key a per-owner group. It buys wholesale-owner deletion (`mdbx_del(key, NULL)` retires pages with no rebalance) and native prefix seeks inside one owner (`MDBX_GET_BOTH_RANGE`). It costs a second COW chain — a nested b-tree whose 48-byte header is written back into the outer leaf on every change (mdbx.c:22065) — for exactly the hot contracts that dominate per-block writes, a hard ~2 KB dup-value ceiling, and a flag-incompatible 840 GB migration. The flat range-key design already provides the grouping via key construction (`owner ‖ packed_path ‖ len`, len-last), so DUPSORT buys no locality we do not have. Recommendation: keep the flat node store, adopt stage 3's 6-byte owner-ids for the size win, and park the weekend prototype spec below in case selfdestruct ever shows up hot.

---

## 1. Feature inventory

### 1.1 Named sub-databases (table-per-owner)

- Hard cap: 32,765 DBI handles — MDBX_MAX_DBI = UINT32_C(32765) (mdbx.h:818-820). z6m sets MDBX_opt_max_db = 16 (zilk_core/node/host_db.cpp:273); exceeding maxdbs returns MDBX_DBS_FULL (mdbx.h:4189-4190).
- A named table is a row in the internal unnamed database: "Table names are keys in the internal unnamed database" (mdbx.h:4133-4135). Each row is a 48-byte MDBX_db header (mdbx.c:2819-2830: flags, depth, root, 3 page counts, seq, entries, mod_txnid).
- Per-table cost: one main-table row + one mdbx_dbi_open b-tree seek (handles are env-global once opened, mdbx.h:4117-4128); any non-empty table costs at least one full page (4 KB at z6m's page size) for its root leaf.
- Verdict: table-per-owner does not scale. ~250M owners is 7,600x over the 32,765 hard cap — not a tuning question, the API cannot express it. Even ignoring the cap, ~100M accounts with >=1 storage slot x 4 KB sparse root pages ~ 400 GB of nearly-empty pages, plus ~12 GB of MDBX_db rows in the main table. Dead end.

### 1.2 DUPSORT / DUPFIXED / REVERSEDUP

- Flags (mdbx.h:1582-1601): MDBX_DUPSORT (multi-values per key, stored sorted), MDBX_DUPFIXED (all dup values same size -> LEAF2 pages), MDBX_INTEGERDUP, MDBX_REVERSEDUP. Put-side: MDBX_NODUPDATA, MDBX_ALLDUPS (replace-all/delete-all), MDBX_APPENDDUP (mdbx.h:1636-1666).
- Cursor ops (mdbx.h:1699-1789): MDBX_GET_BOTH / MDBX_GET_BOTH_RANGE (seek into one key's dup list at a given value — the prefix-seek inside one owner), FIRST_DUP/LAST_DUP/NEXT_DUP/PREV_DUP/NEXT_NODUP/PREV_NODUP, dup-aware SET_LOWERBOUND/SET_UPPERBOUND (mdbx.h:1763-1789). GET_MULTIPLE/NEXT_MULTIPLE/PREV_MULTIPLE are DUPFIXED-only (mdbx.h:1716-1719, 1733-1736, 1759-1761) — unavailable for variable-size node rows. There is no standalone mdbx_get_both() function in this version — "both" exists only as cursor ops (grep of mdbx.h: only the two enum entries at 1707/1711). mdbx_get_ex returns the dup count for a key (mdbx.h:4432-4459). mdbx_estimate_range/distance/move exist (mdbx.h:5137-5196).
- Size limits — the hard constraint. valsize_max() (mdbx.c:4506-4514): for a DUPSORT table the dup value cap equals keysize_max(pagesize, 0) ~ half a page; drop_tree's comment states it outright: "DUPSORT sub-DBs have no ovpages/DBs" (mdbx.c:27164). So dup values can never use overflow pages. At z6m's 4096-byte pages (PAGEHDRSZ=24, mdbx.c:2919-2965; NODESIZE=8, mdbx.c:4384): dup-value limit = 2034-8 = 2026 bytes; DUPSORT key limit = min(2026, 2034-8-48) = 1978 bytes (the -48 is the MDBX_db header, mdbx.c:4485-4504). At 16K pages: 8170/8122; 32K: 16362/16312.
- How a key's dup set is stored (mdbx.c:21700-21886): <= me_subpage_limit (= leaf_nodemax - NODESIZE = 2026 B @4K, mdbx.c:17142) -> an inline sub-page (P_SUBP, mdbx.c:21727) embedded in the outer leaf, so reads of small owners cost zero extra page reads. Beyond that -> convert_to_subtree: a real nested b-tree rooted at the key (F_DUPDATA|F_SUBDATA, mdbx.c:21857-21886). Max dups per key: no cap beyond file size (md_entries is uint64, mdbx.c:2828).
- Whole-key delete. mdbx_del(key, data=NULL) deletes all dups for the key (mdbx.h:4639-4642, quick-ref mdbx.h:169). Implementation (mdbx.c:24689-24704): sets MDBX_ALLDUPS -> cursor_del -> for a nested dup tree calls drop_tree() (mdbx.c:22321-22323), which retires the subtree's pages wholesale from the stored page counts — no per-entry iteration, no rebalancing, no rewriting of data pages (mdbx.c:27159-27233). For an inline sub-page it is a single node_del (mdbx.c:22339-22345). This is genuinely O(pages-retired) page-list pushes vs. the flat design's walk-and-rebalance over every row.
- The hidden write cost. For nested dup trees, every insert/delete writes the 48-byte MDBX_db header (with fresh md_mod_txnid) back into the outer leaf node (mdbx.c:22065-22066, 22285-22286). A write inside a big owner's nested tree therefore dirties both COW chains: the nested tree's path AND the outer path to the leaf holding the header. For the hot big contracts that are touched every block, this roughly doubles the per-row COW ancestor cost that dominates z6m's write profile.

### 1.3 What does not exist

- No native key prefix compression. Zero occurrences of any compression feature in the full API surface (mdbx.h — grep "compress" = 0 hits) and none in mdbx.c beyond debug strings. Keys are stored verbatim in every row, front-coded by nothing. LMDB is the same — its public API has no compression hook either.
- No key interning / dictionary encoding. Nothing native to replace a repeated 32-byte leading part with an id.
- MDBX_PAGEPERTURB exists but is a debug option (fill/perturb released pages, mdbx.h:1302-1303) — not a storage feature. MDBX_LIFORECLAIM (mdbx.h:1280-1300) and MDBX_COALESCE (mdbx.h:1265-1276) are GC page-recycling policies (z6m already exposes LIFORECLAIM, zilk_core/node/host_db.cpp:302); they affect which freed pages get reused, not grouping.
- Version note: 0.12.9.16 predates the 0.12.10 fix for an LMDB-inherited MDBX_DUPFIXED corruption with odd-length multi-values (ChangeLog.md head). Irrelevant to node rows (values are variable-length; DUPFIXED is out anyway) but worth knowing for the DUPSORT tables in use.

## 2. How z6m actually stores nodes today (verified in code)

- Live node store = nodes_p, deliberately NOT DUPSORT: "Not DUPSORT: a trie position holds exactly one node, which is the whole point — writes overwrite instead of accumulating (unit 17 §17.7)" (zilk_core/node/host_db.cpp:339-341). Key = owner(32) ‖ packed_path ‖ len(1), len last so a subtree is one contiguous range (zilk_core/node/node_key.hpp:18-25); value = hash(32) ‖ rlp (host_db.cpp:644-651); put_node_at = mdbx_put(UPSERT) (652), del_node_at = mdbx_del by key (662), get_node_at = mdbx_get (673).
- DUPSORT is already in production in the same file, for the adjacent problems: storage (key = 20-byte address, dup = slot(32) ‖ value, "the 20-byte address is stored once per account rather than once per slot", host_db.cpp:333-336) and nodes (content-addressed refcount store, key8 = hash prefix, dup = refs‖rlp, host_db.cpp:761-783), plus gc (348). Note the storage update dance — GET_BOTH_RANGE + prefix compare + cursor_del(MDBX_CURRENT) + re-put, with the comment "DUPSORT items are keyed by their bytes, so an update is a delete plus an insert" (host_db.cpp:594-624). That dance is exactly what a DUPSORT node store would need for last-write-wins: dup identity is the whole value, so a changed node content at the same path does not overwrite — it must be found and replaced.
- Row sizes: 2.85 B rows / 840 GB => ~295 B/row incl. page overhead (docs/host-exec/design-review-catchup-throughput.md:33). Key 33-65 B (stage 2) / 12-39 B (stage 3's 6-byte owner id, docs/host-exec/impl/17-path-keyed-trie.md:43-52). Value = 32 B hash + RLP; worst-case MPT branch ~ 565 B RLP => value <= ~600 B. No row comes near the 1978/2026-byte dup limits at 4 K pages (page_size = 4096, docs/host-exec/impl/01-host-db.md:127) — but a DUPSORT switch would turn "value can overflow" into a new hard ~2 KB invariant.
- Access patterns: reads are point seeks, not range walks — warm_path walks the trie node-by-node via get_node_at per position (zilk_core/node/prefetch.hpp:416-477); the write-side "prefetch" is point reads a window ahead of the writer (prefetch.hpp:479-560, state_diff.cpp:718-725). There are no cursor range scans over nodes_p anywhere (the only MDBX_NEXT walks are over nodes/gc, host_db.cpp:870-903,967).
- Writes: commit_block stable-sorts the block's puts by full key and journals the old value per position before the UPSERT (host_db.cpp:1040-1100); apply_diff does the same over a range (state_diff.cpp:695-742, measured "431 s for 2.69 M sorted positions").
- Selfdestruct: design = "one range delete on the owner_id prefix" (17-path-keyed-trie.md:55-58, node_key.hpp:21-23); in today's C++ del_node_at is only called from unwind (host_db.cpp:1279).
- Unwind: separate chunked undo table (host_db.hpp:224-226), replayed as put/del per position (host_db.cpp:1236-1298) — unaffected by either design. Root assertion = verify_head_root reads the root position (owner=0, path={}, host_db.cpp:1316-1323) — trivially expressible either way (flat get vs FIRST_DUP on the empty owner).
- The architect's own answer to the repeated-32-bytes problem is already planned stage 3: 6-byte owner_id via an accounts-index counter, worth ~47 GB — application-level interning, explicitly deferred (17-path-keyed-trie.md:65-85).

## 3. Fit assessment

| Access pattern | Flat nodes_p (today) | DUPSORT keyed by owner | Table-per-owner |
|---|---|---|---|
| Position read (find_node_at) | 1 seek in one big tree, top levels cached | outer seek + inline sub-page (small owners: no extra I/O) or nested-tree seek (+1-2 pages, big owners) — a wash | seek + per-owner tree; 250M DBIs impossible |
| Warm queue / prefetch | point mdbx_gets, already parallel, no range code to change | same, get_both_range replaces get | n/a |
| Per-block writes (~14 k positions, sorted) | 1 COW chain per position; sorting already amortises ancestors | small owners: rows packed per leaf, comparable or slightly better; big owners: nested tree adds a second COW chain + 48 B header write-back per change (mdbx.c:22065) — the hot-contract path can get worse | n/a |
| Last-write-wins upsert | plain UPSERT, value overwritten in place | seek + prefix-compare + cursor_del(CURRENT)/CURRENT-put (the storage dance, host_db.cpp:594-624) — more code, same I/O | n/a |
| Selfdestruct full-owner delete | range scan + row-by-row delete + rebalance (design-accepted) | mdbx_del(owner, NULL) -> drop_tree: pages retired wholesale, no rebalance, no data-page rewrites — the one clear DUPSORT win | mdbx_drop of a DBI — but impossible at 250M |
| Unwind | undo journal, unaffected | identical | identical |
| Root assertion | direct get | FIRST_DUP — equivalent | per-table get |
| Space (840 GB) | baseline: 32 B owner in every key | owner once per owner -> est. 30-60 GB saved, partly offset by per-owner sub-page headers (24 B) and nested-tree fragmentation; stage 3's owner_id gets ~the same win with no nested-tree overhead | >= 400 GB of sparse 4 KB pages |
| Dup value limit | values may overflow (2 GB) | hard ~2 KB cap @4 K pages (fits today's <= ~600 B rows; a new invariant) | per-table values may overflow |
| Migration | — | full 840 GB rewrite; flags are fixed at creation (MDBX_INCOMPATIBLE on mismatch, mdbx.h:4191-4194); dbcopy warns MDBX_APPENDDUP is problematic on large DUPSORT tables (dbcopy.cpp:208) | impossible |

Honest summary: the flat key already clusters by owner in sort order, so DUPSORT buys no new locality — it buys (a) de-duplicating the owner bytes (a ~5-10% size win, which stage 3 owner-ids deliver more cheaply) and (b) O(pages) wholesale owner deletion. It costs (a) the delete+insert update dance for last-write-wins, (b) a second COW chain plus header write-back for every write inside large owners' nested trees — precisely the hot contracts that dominate per-block write volume, (c) a ~2 KB dup-value ceiling, and (d) an 840 GB flag-incompatible migration.

## Appendix A. Recommendation

Keep the flat range-key nodes_p design. There is no native libmdbx grouping feature that beats it for this store. The contiguity DUPSORT would provide is already provided by key construction (owner ‖ path, len-last), with none of the nested-tree write amplification on the hot path. The one access pattern where DUPSORT is decisively better — whole-owner deletion — is rare (selfdestruct of a large contract) and already handled acceptably by a prefix range delete, which the design doc accepts; if that ever shows up hot, the cheap mitigation is a batched range-delete pass in its own txn, not a re-keying of the store. Adopt nothing new for the node store; proceed with stage 3's 6-byte owner_id for the size win (that is key-interning done where it belongs — libmdbx has nothing native for it, nor any prefix compression).

If DUPSORT is still on the table, it should be entertained only for the selfdestruct path's characteristics, and only if the prototype shows the nested-tree COW cost is a wash on hot contracts.

## Appendix B. Prototype spec (parked — one weekend, no live DB touched)

1. Use zilk_core/node/cli/dbcopy.cpp as the base to build a DUPSORT twin of nodes_p from a recent snapshot: key = owner(32), dup = path‖len‖hash‖rlp (path first, so dup sort order == today's key order and GET_BOTH_RANGE is the prefix seek).
2. Measure, same machine, cold and warm page cache: (a) size and mdbx_dbi_stat page counts/branch-leaf split; (b) 1 M random get_node_at vs get_both_range position reads; (c) replay one real apply_diff range's write phase (the sorted-put loop, state_diff.cpp:724-740) through both stores, bytes written per block via mdbx_env_info GC stats; (d) a warm_path batch; (e) full-owner drop of a 10-100 M-row contract: range-delete loop vs mdbx_del(owner, NULL).
3. Adopt-thresholds: DUPSORT wins only if owner-drop is >=10x cheaper AND the diff-range replay is within +5% bytes written AND the store is not larger. Pay special attention to the biggest hot contract in the range — the nested-tree double-COW (mdbx.c:22065) is the specific risk.

## Appendix C. Migration risk (840 GB live)

Flags are fixed at table creation — mdbx_dbi_open with different flags fails MDBX_INCOMPATIBLE (mdbx.h:4191-4194) — so there is no in-place conversion; it is a full rebuild. The viable paths are (a) the existing snapshot importer (~4 h to rebuild all 2.85 B rows as one sorted bulk write, per design-review-catchup-throughput.md:77-78), or (b) the dual-table + fallback pattern z6m already runs for nodes/nodes_p (direct_state.hpp:410-415), which doubles write cost during backfill and re-introduces the stale-position class of bug §17.9 documented. For a size win of 5-10% and a rare-event delete speedup, that risk is not justified — which is the same judgment the code already records at host_db.cpp:339-340.
