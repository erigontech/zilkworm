# FlatCache (node/flat_cache.hpp)

Flat rows (accounts, storage slots, bytecode) kept across blocks: the flat counterpart of `prefetch::SharedNodeCache`.
A hit costs one hash lookup under one of 64 shard locks instead of an mdbx B-tree descent, and a page the kernel evicted
is not faulted back in. Pure cache: a hit is the answer mdbx would give, byte for byte.

## Invariant

Every entry equals what the database holds for its key as of the head the cache is tagged with. `BlockPipeline` is the
only caller of the five tag operations:

| op | when | effect |
|---|---|---|
| `apply(ws)` | after the block's transaction committed | replays `HostDb::commit_block`'s flat-table changes in its order (account puts/deletes in vector order, then storage puts; an account delete removes its slots), moves the tag. Updates only rows already held |
| `write_through(ws)` | at VALID, before the commit (`--cache-write-through`) | like `apply` but also inserts (the write set is the block's definitive change to its parent state); a failed commit leaves a wrong tag and the next `refresh_head()` drops the cache |
| `targeted_unwind(records, ...)` | reorg (`--cache-targeted-unwind`) | keys the undo records name go back to the pre-block value, other held rows of a named account are let go, tag moves to the head the unwind leaves; a sweep the records cannot vouch for drops the cache whole |
| `bind(number, hash)` | with the database head, before a block executes | drops everything unless already tagged with that head |
| `invalidate()` | before any non-block database write (unwind, `apply_diff`) and when a block is re-run after a failed check | drops everything, untagged until `bind()` |

- `apply` skipping unheld rows is safe: an unheld row cannot be wrong and a miss is answered by mdbx; a block writes only
  rows it read, so after a commit the changed rows are the held ones.
- Code is content-addressed and immutable: a held body needs no update, and an absent one is never recorded.

## Readers and the epoch

- A `Reader` notes the cache epoch when taken, BEFORE it opens its read transaction. The cache serves it and takes its
  fills only while that epoch is current: a fill from a reader that began before a commit would put a pre-commit value
  back after `apply` moved on.
- Each tag operation sets the epoch to 0 (nothing served or taken) before touching an entry and publishes a new one when
  done. Every lookup and fill checks the epoch under its shard's lock, so an `apply` cannot interleave with a fill of the
  same shard. A reader taken while one runs is inert for good; one running across a commit just stops being served.
- Lookups and fills are safe from any thread at any time; tag operations are serialised by their own lock.

## Eviction (`ShardedTable`)

- A byte budget per table, split across shards. Policy: clock (second chance, default) or S3-FIFO (probation queue of a
  tenth of the shard; a key seen twice is promoted; the main queue demotes a used entry before evicting).
- `Charge::of(key, entry)` is an entry's cost; `Observer` hears every insertion and eviction.
- Per-owner cap (`TrackOwner` + `OwnerOf`, off by default): no owner may hold more than `owner_cap_bytes` of a shard; its
  own oldest entries go first.
- A targeted unwind kills entries in place (`mark_dead_locked`): the shell stays queued until the hand reaches it.

## SlotRegistry

Exact count of PRESENT slot rows per account, kept by the slot table's observer and FlatCache's present/absent changes
under the slot shard's lock. A deleted account's slots must go (mdbx's `del_account` takes them); the count makes a scan
necessary only for an account with a present row held (an account created and destroyed in one transaction costs none).
About 60 bytes per account with a row held, outside the budget.
