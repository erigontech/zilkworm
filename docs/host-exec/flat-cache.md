# FlatCache (node/flat_cache.hpp)

Flat rows (accounts, storage slots, bytecode) kept across blocks, the flat counterpart of `prefetch::SharedNodeCache`: one
hash lookup under one of 64 shard locks instead of an mdbx descent. Pure cache: a hit equals what mdbx would answer.

## Invariant

Every entry equals the database's row for its key as of the head the cache is tagged with. Only `BlockPipeline` calls the tag operations:

| op | when | effect |
|---|---|---|
| `apply(ws)` | after the block's transaction committed | replays `HostDb::commit_block`'s flat-table changes in its order; updates only rows already held; moves the tag |
| `write_through(ws)` | at VALID, before the commit (`--cache-write-through`) | like `apply`, also inserts; a failed commit leaves a wrong tag and the next `refresh_head()` drops the cache |
| `targeted_unwind(records, ...)` | reorg (`--cache-targeted-unwind`) | named keys revert to the pre-block value, the rest stays, tag moves; present slots of an account unwind_to deletes (no pre-row) that no record vouches for go (sweep; past 2^18 slots: drop) |
| `bind(number, hash)` | with the database head, before a block executes | drops everything unless already tagged with that head |
| `invalidate()` | before any non-block write (unwind, `apply_diff`), and a re-run after a failed check | drops everything, untagged until `bind()` |

- `apply` may skip unheld rows: a block writes only rows it read, so the changed rows are the held ones; a miss goes to mdbx.
- Code is content-addressed: a held body never needs an update.

## Readers and the epoch

- A `Reader` notes the cache epoch BEFORE it opens its read transaction; the cache serves it and takes its fills only while
  that epoch is current (a pre-commit fill must not land after `apply`).
- A tag operation sets the epoch to 0 before touching an entry and publishes a new one when done; every lookup and fill checks it
  under its shard's lock. A reader taken meanwhile is inert for good; one across a commit just stops being served.
- Lookups and fills are safe from any thread; tag operations are serialised by their own lock.

## Eviction (`ShardedTable`)

- Byte budget per table, split across shards. Clock (default) or S3-FIFO (probation queue of a tenth of the shard; a key seen twice is promoted).
- `Charge::of(key, entry)` is an entry's cost; `Observer` hears every insertion and eviction.
- Per-owner cap (`TrackOwner` + `OwnerOf`, default off): no owner holds more than `owner_cap_bytes` of a shard; its oldest go first.
- A targeted unwind kills entries in place (`mark_dead_locked`); the shell stays queued until the hand reaches it.

## SlotRegistry

Exact count of PRESENT slot rows per account (slot-table observer plus FlatCache's present/absent changes, under the slot
shard's lock). A deleted account's slots must go (`del_account` takes them in mdbx); the count limits the scan to accounts
with a present row held. ~60 bytes per such account, outside the budget.
