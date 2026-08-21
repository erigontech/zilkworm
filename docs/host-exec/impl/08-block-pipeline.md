# 08 — `BlockPipeline`

`zilk_core/node/block_pipeline.{hpp,cpp}` · depends on 01–07 · consumed by 11, 12, 13

The single writer. Owns the `HostDb` write path, the `DirectState`, the recorder, and the head
pointer. Everything else in the node either asks it to execute a block or reads a snapshot
behind its back.

## 8.1 Interface

```cpp
class BlockPipeline {
  public:
    struct Outcome {
        enum class Status { kValid, kInvalid, kSyncing, kInternalError } status;
        evmc::bytes32 latest_valid_hash;
        std::string   validation_error;      // populated for kInvalid
        Error         internal;              // populated for kInternalError
    };

    Outcome execute(Block&& block);                       // the whole job
    std::expected<void, Error> set_head(const evmc::bytes32& head,
                                        const evmc::bytes32& safe,
                                        const evmc::bytes32& finalized);
    HeadInfo head() const noexcept;                       // lock-free snapshot for RPC
};
```

`execute` is called from one thread only. `head()` is called from RPC threads and reads an
atomic snapshot struct, never the DB.

## 8.2 The block algorithm

```
execute(block):
 1  guard   : block.number == head+1 and block.parent_hash == head_hash
              else return kSyncing                                   # §8.5
 2  txn     : w = db.begin_write();  r = w.as_reader()
 3  state   : state.reset_for_block(); state.attach_host(db, r, recorder)
              recorder.reset(); sink.reset()
 4  ancestry: for n in [number-256, number-1]: state.insert_header(db.get_header(r,n))
              (recorder notes each: they become the bundle's ancestors)
 5  execute : rc = Blockchain{state, cfg, genesis_hdr}.insert_block(block, /*check_root=*/false)
              if rc != kOk: return kInvalid(magic_enum::enum_name(rc))
 6  root    : res = RootChecker{state}.set_node_sink(&sink).check(block.header, rev)
              if !res.ok and res.missing_nodes > 0: return kInternalError(kWitnessIncomplete)
              if !res.ok:                           return kInvalid("state root mismatch")
 7  witness : if !recorder.over_budget():
                  ws.witness = assemble_from_recorder(recorder, block_rlp, genesis_rlp, network)
                  if verify_witness: replay and assert root                     # §8.4
 8  writeset: ws = collect_write_set(state, sink, block)                        # §8.3
 9  undo    : ws.undo = project_undo(recorder, ws)                              # §8.6
10  commit  : db.commit_block(w, ws); w.commit(); publish head atomically
11  return kValid
```

Steps 5 and 6 are separated deliberately: `insert_block` is called with `check_state_root=false`
so the root check happens in step 6 where the sink is attached and the result is inspectable.
That mirrors what `StateTransition::run_one_bundle` already does
(`dev/state_transition.cpp:386-410`).

**Step 1 is the Engine API contract, not an optimisation.** A payload whose parent we do not
have is `SYNCING`, which is exactly what a CL expects from an EL that is behind.

**Exception boundary.** The whole body is wrapped in `try/catch(...)`. `Blockchain`,
`evmone` and RLP decoding can throw; a throw here must become `kInternalError` and an aborted
transaction, never a terminated process. This is the one place in the codebase where catching
`...` is right.

## 8.3 Collecting the write set

The journal is the input, so the root check must not clear it: `RootChecker::check` ends with
`clear_change_journal()`, which is right for the guest (a multi-block bundle starts each block
clean) and fatal here. The pipeline sets `retain_journal(true)`. Without it the write set comes
out empty, the block commits nothing, and the failure appears one block later as
*"Pre value mismatch in existing leaf"*.

```
collect_write_set(state, sink, computed_storage_roots, block) -> BlockWriteSet:
    for addr in state.changed_addresses_journal():
        if state.is_deleted(addr):        ws.accounts.push(addr, nullopt); continue
        if clear_empty and state.is_empty_account(addr):
                                          ws.accounts.push(addr, nullopt); continue
        pa = state.read_account(addr)
        ws.accounts.push(addr, AccountRow::from_pod(*pa) with
                               storage_root = computed_storage_roots[addr])
    for (addr, keys) in state.changed_storage_journal():
        for k in keys: ws.storage.push(addr, k, state.read_storage(addr, k))
    for (hash, code) in state.created_code(): ws.code.push(hash, code)
    ws.nodes_put    = sink.take_puts()
    ws.nodes_unlink = sink.take_unlinks()
    ws.header = block.header; ws.number = block.header.number
    ws.block_hash = block.header.hash(); ws.state_root = block.header.state_root
```

Two traps:

- **`storage_root` must come from `RootChecker::computed_storage_roots()`.** Both obvious
  candidates are wrong, which is why this is called out:
  - `Account::storage_root` (the POD field) is never updated by execution.
  - `DirectState::account_storage_root(addr)` (`direct_state.cpp:658`) rebuilds the trie with
    `HashBuilder` over the union of the account's *inline blob slots* and `overflow_slots_`. On
    the host path there are no inline slots and `overflow_slots_` holds only the slots **this
    block touched**, so it returns the root of a trie containing a fraction of the account's
    storage. It also predates §3.7's relaxed invariant and assumes `overflow_slots_` never
    holds a zero, which it now can.

  So `RootChecker` records the root it actually put in each account's leaf and publishes it.
  Writing either wrong value corrupts the *next* block's trie walk — the failure surfaces one
  block after the mistake, which is what makes seam D expensive.
- **Empty-account clearing (EIP-158).** `check_root` already excludes empty accounts from the
  trie via `is_empty_account`; the flat table must agree or flat and trie drift. Use the same
  `clear_empty = rev >= EVMC_SPURIOUS_DRAGON` predicate and the same call.

**I-13** For every address in `ws.accounts`, the row written equals what a fresh read of the
post-block state would return. Unit 15's replay test is what proves it.

## 8.4 `--verify-witness`

```
if verify_witness or (block.number % verify_every == 0):
    st = StateTransition(span(ws.witness))
    res = st.run()
    if st.failed() or res.post_state_root != block.header.state_root:
        return kInternalError(kWitnessIncomplete)     # do NOT tell the CL the block is invalid
```

The distinction matters: a witness that fails to replay is *our* bug, not a bad block. Answering
`INVALID` would make the node lie to the consensus layer about a perfectly good block. Default:
on until the node has followed the tip cleanly for a sustained run; then `verify_every = 64`.

Cost is roughly a second full execution, so it roughly halves throughput while on.

## 8.5 Head movement and reorgs

```
set_head(head_hash, safe, finalized):
    if head_hash == current: update safe/finalized in meta; done
    if known_canonical(head_hash) and number < head:        # unwind
        db.unwind_to(w, number); publish head
    else:
        return kSyncing        # unknown head: wait for the CL to feed payloads
```

A CL-driven reorg arrives as: `newPayload(B')` for a sibling of the current head, followed by
`forkchoiceUpdated(head = B')`. `execute(B')` fails the §8.2 step-1 guard because its parent is
not our head, and answers `SYNCING`; the FCU then unwinds to the common ancestor, and the CL
re-sends the payloads. That is the correct and simplest protocol behaviour, and it means the
pipeline needs no fork tracking of its own.

Depth limit: `unwind_to` refuses beyond `retention` (512). Deeper means restart from a snapshot.

## 8.6 The undo journal

The write set says what changed; the undo journal says what it was. Both come from data already
in hand:

```
project_undo(recorder, ws) -> UndoRecord:
    for (addr, _) in ws.accounts:
        u.accounts.push(addr, recorder.pre_account(addr))    # nullopt if !present
    for (addr, k, _) in ws.storage:
        u.storage.push(addr, k, recorder.pre_storage(addr, k))
    # code is content-addressed and never rewritten: nothing to undo
    # nodes are immutable: nothing to undo
```

**Every key in `ws` must be in the recorder**, because writing a key requires reading it. That
is not quite a tautology — `add_to_balance` on a fresh coinbase reads through
`find_or_create_account`, which probes the DB, so it holds — but it is worth asserting:

**I-14** `∀ k ∈ ws.accounts ∪ ws.storage : recorder.has(k)`. Assert it in debug builds. A
violation means some mutation path bypasses the read path, which would also mean the *witness* is
incomplete — so this assert doubles as a guard on design §5.2.

## 8.7 Crash recovery

On startup: `meta.head` is the last committed block. Under `SAFE_NOSYNC` mdbx guarantees the
last *commit* is intact even if later ones were lost, so the DB is always at a clean block
boundary. The node simply announces that head and answers `SYNCING` until the CL feeds it the
next payload. No replay, no repair.

## 8.8 Tests

- **unit** — the step-1 guard: wrong parent hash, wrong number, both → `kSyncing`.
- **unit** — a thrown exception inside `Blockchain::insert_block` becomes `kInternalError` with
  the transaction rolled back and `meta.head` unchanged.
- **unit** — `collect_write_set` uses `account_storage_root`, pinned by a fixture where the POD
  field is deliberately stale.
- **integration** — execute N fixture blocks in sequence against a real `HostDb`; after each,
  open a fresh reader and assert the flat state equals an independently maintained reference map
  (I-13).
- **integration, reorg** — build a 10-block chain, unwind 5, build a different 5, assert the
  final state root and that `unwind_to` beyond retention is refused.
- **integration, crash** — `kill -9` between steps 9 and 10; reopen; assert head is the previous
  block and re-executing the killed block succeeds.
