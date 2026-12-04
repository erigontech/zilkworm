# State checkpoint, export and diff format (draft, 2026-10-20)

> Implemented 2026-10-21: see `impl/19-state-checkpoint-and-diff.md` for what was
> built, the record layouts as they are, and the departures from this draft (the
> import processes storage ranges before account ranges; the HTTP preimage route
> pages the owners index by id; range proofs are boundary proofs, with completeness
> established by the recomputed root; `GET /diff` is capped at the RPC's range).

What a z6m store can hand to another z6m, to another client, or to a prover,
and what it can take back: a checkpoint of the state at a block, a diff of
the state between two blocks, and the API shape that serves both. Written
after the schema-3 work (impl/18 §18.5), which is where the question became
concrete: a 419 GB store that no older binary can read needs a format that
outlives its own schema.

## 1. What exists, and what each one is good for

| format | what it carries | ordering | verifiable by | used by |
|---|---|---|---|---|
| Erigon `dump_state_full` (`.acct/.stor/.code` + `.meta.json`, impl/09 §9.5) | flat state at block N, code keyed by address | plain key order (`addr`, `addr‖slot`) | root recomputed by the importer's trie rebuild (4–6 h on mainnet) | `z6m_import` today |
| Erigon `dump_state_diff` (`.dacct/.dstor/.dcode`, design-review-catchup §4.1) | keys touched in (N, M] with their values at M | plain key order | root at M after one fold | `apply_diff` (`--catchup-erigon`) |
| `.z6s` (impl/09 §9.1) | sectioned container: `ACCT`, `STOR`, `CODE`, optional `NODE`, `HDRS`; per-section SHA-256; block hash and state root in the header | plain key order | per-section checksum at load; root recomputed, or trusted when `NODE` is present | `z6m_export`, clone and compaction (designed; the exporter writes the flat sections) |
| Ethereum `snap` protocol (geth, reth, Erigon, Nethermind, Besu all serve it) | account and storage *ranges* in keccak order, RLP-encoded, each range with a Merkle boundary proof; bytecodes by hash; trie nodes by path | keccak order | every range proven against the state root it was requested at | every client's state sync |
| EIP-7928 block-level access lists (Amsterdam) | per block: every address, slot, balance, nonce, code touched, with post-values | by address, then slot | committed in the block header (`block_access_list_hash`) | the block itself, from the fork on |
| e2store / era1 / era (Nimbus, Lighthouse, reth) | type-length-value container for historical blocks and beacon states, one file per era, with an index | by block | per-record checksums, headers chain to the known roots | history archives, not state |
| geth `debug_accountRange` / `debug_storageRangeAt` | one page of keccak-ordered state with the next key | keccak order | not proven | debugging |
| reth `debug_executionWitness`, z6m `/witness/<n>` | the nodes, codes and headers one block's execution reads | n/a | replay (impl/16) | provers |

Two of these are standards that every client already speaks: `snap` for state
at a root, and EIP-7928 for per-block diffs. The format below reuses both as
its record encodings, so an importer written against it can also be fed by a
peer over devp2p, and a diff stream can come from blocks themselves once
Amsterdam is live. The `.z6s` container stays as the file wrapper, because it
already carries the self-description and the per-section checksums, and the
Erigon dumps stay as a producer-side transfer format (impl/09 §9.5 says why
they are not `.z6s`).

## 2. The checkpoint

A checkpoint is the state at one block, as a `.z6s` file (or a directory of
them, one per section, for a parallel producer), and nothing else: no history,
no node rows. Three sections of range records in keccak order, one of bytecodes,
one of headers.

```
header      magic "Z6SN" | version 2 | flags | chain_id | block | timestamp
            block_hash[32] | state_root[32] | sections[] | metadata JSON
ACCTR       account ranges: snap AccountRangeMessage bodies (RLP)
                [ [hashed_addr, account_rlp]... ] ‖ proof_nodes[]
STORR       storage ranges: snap StorageRangesMessage bodies (RLP)
                [ hashed_addr, [ [hashed_slot, value_rlp]... ] ] ‖ proof_nodes[]
CODE        code_hash[32] ‖ len:u32 ‖ bytecode, sorted by code_hash
PREIM       hashed_addr[32] ‖ addr[20]  and  hashed_slot[32] ‖ slot[32] (two subsections,
            sorted by hash): what snap never carries and a stub store needs
HDRS        the last 257 headers (BLOCKHASH window + the checkpoint's own)
```

- **Why keccak order and snap's encoding.** The flat tables load in plain key
  order (`MDBX_APPEND`) and the trie builds in keccak order; today the import
  sorts the dump twice (impl/09 §9.2). A keccak-ordered checkpoint lets the
  trie build stream the file once, and the flat load takes the external sort
  instead -- which is the cheaper of the two, since `PREIM` gives the plain
  keys without a keccak per row. More to the point, snap's range bodies are
  *proven*: every `ACCTR` range carries the boundary proof against
  `state_root`, so a truncated, reordered or forged section fails at the range
  it lands in, long before a 4-hour rebuild says "root mismatch". A producer
  that has a trie (any client, or z6m itself through the extent region's
  prefix walks) emits the proof for free; a producer that has only flat state
  (Erigon's dump) emits ranges without proofs and sets a flag, and the
  importer falls back to the root check at the end, as today.
- **Range size.** snap's convention is up to 512 KB of accounts per range;
  with 426 M accounts that is ~45 k ranges, each independently verifiable and
  independently importable. Storage ranges are per contract, split at the
  same size for the giant tries.
- **What it is not.** Not a clone: a clone wants the trie rows too, and those
  are schema-bound (`NODE` in `.z6s` v1 was hash-keyed, schema 3 is path-keyed
  with ids and stubs). A clone of a z6m store is a file copy of
  `state.mdbx` and the region, at a checkpointed region (impl/18 §18.5), and
  stays outside this format on purpose.

- **Chunked directory.** `z6m_export --checkpoint-dir <dir> [--chunk-bytes n]`
  writes the same six sections as a directory of one-section files --
  `accounts-NNNN.z6s`, `storage-NNNN.z6s`, `code-NNNN.z6s`,
  `preimages-addr-NNNN.z6s`, `preimages-slot-NNNN.z6s`, `headers-0000.z6s`,
  `NNNN` from 0000 -- each a complete container with the single file's header
  and its own metadata (`"chunk": {format "z6s-chunks/1", kind, index}`), plus
  `manifest.json`: `format`, `chunk_bytes`, `meta` (the single file's metadata
  object, `bounded` included) and `files`, one entry per file with `kind`,
  `index`, `path`, `bytes`, whole-file `sha256`, `records`, `first_key`/`last_key`
  (the first and last leaf or record key; null when the file holds none) and, for
  storage, `first_owner`/`last_owner`. A file is cut before the record that would
  take it past the budget (default 1.9 GiB, under GitHub's 2 GiB asset cap, with
  4 KiB of slack for the trailer), never on an empty file, so a record is never
  split and a file overshoots by at most one record; an owner's storage ranges may
  straddle two files, which the importer never notices since its owner state lives
  outside the record loop. The cuts are byte budgets rather than nibble prefixes
  because the walker has no end key (a range runs until its byte budget), `PRES`
  and `CODE` do not partition by address prefix at all, and one contract's storage
  can exceed 2 GiB on its own. The manifest is the commit point: it is written
  last (`.tmp`, fsync, rename), a directory that already holds one is refused
  before anything is written, and a failed export removes the files it wrote.
  `z6m_import --checkpoint-dir <dir>` checks the manifest's shape, names and
  sizes first, then every file in one pass (header equal to the first file's,
  exactly its section, chunk metadata, whole-file and section SHA-256 together),
  the preimage files' first/last keys against their records (lookups are routed
  by them), and account files' key order; a lone chunk handed to `--checkpoint`
  is refused.

### Import

`z6m_import --checkpoint <file>`:

1. verify the header (chain, block hash against a trusted source, section checksums);
2. `CODE` and `PREIM` straight in (append order);
3. for each `ACCTR` range: verify the proof against `state_root`, emit the
   leaves to the trie builder (keccak order, no sort), and queue the flat rows
   (address from `PREIM`) for a sorted flat load;
4. `STORR` likewise per contract, with owner ids allocated in keccak order of
   the owner so the storage-trie rows are appended (impl/18 §18.5);
5. flat load from the sorted queue; `meta.head = block`; stamp schema 3.

The builder path exists (`rebuild_trie`, impl/09 §9.4; the region builder in
`z6m_dbcopy --extent-dir`); the new work is the snap decoder and the proof
check, both of which silkworm already has for its own sync.

### Export

`z6m_export --checkpoint` is the inverse: walk the account trie in key order
(the region's `for_each` is that walk for depth ≥ 5, nodes_p for the crown),
emit snap ranges with proofs taken from the rows walked, storage tries by
owner id, codes, preimages from the stubs and the owner index, 257 headers.
One sequential pass; the same shape the extent builder consumed.

Beside a running node the walk is not snapshot-consistent for the account trie: the
rows at depth ≥ 5 live in the extent region, which the node patches in place (a seqlock,
no MVCC), while the crown above comes from the pinned mdbx transaction, so a range stops
where it first reaches the region ("row hash contradicts its parent"; 148,058 of 153,254
ranges in the 2026-10-22/23 export). `z6m_export --accounts-from-flat` takes the account
section from the flat `accounts` table instead -- keccak-sorted through the external
sorter, each leaf's RLP rebuilt from its flat row by the stub reader's own function, cut
into ranges at the same budget, without proofs -- and marks the header `kFlagUnproven`;
the importer then checks each account range only for ascending keys and the recomputed
root against the header's is their proof, while the storage ranges, walked from
`nodes_p`, keep their proofs and are verified as before. The flat table is the only
snapshot-consistent source for the accounts beside a running node with a region.

## 3. The diff

A diff is the state change over a block range (N, M], as a `.z6s` with
sections of EIP-7928 records:

```
header      "Z6SD" | version | chain_id | from_block N | to_block M
            block_hash(M)[32] | state_root(M)[32] | sections[] | metadata
BAL         one block-level access list per block in (N, M], in block order,
            each as the EIP-7928 SSZ encoding; or, collapsed:
BALX        one access list for the whole range: every address and slot
            touched, with its value at M (what dump_state_diff produces)
CODE        new bytecodes, by hash
HDRS        headers N+1..M
```

- **Per block or collapsed.** Per-block lists replay like blocks: an undo
  journal per block, a reorg point per block, 7–14 k positions per block
  folded. The collapsed list is the catch-up form: one fold per range
  (2,048 blocks today, design-review-catchup §3), no undo, root verified at
  M. The same file can hold both; the importer picks.
- **Why EIP-7928's encoding.** It is the per-block diff the chain itself will
  commit to from Amsterdam on, so a diff stream can come straight from blocks
  without any client's debug API, and a diff z6m produces (from its own undo
  journal, which is exactly the touched keys and values) can be checked
  against the header's `block_access_list_hash`. Before the fork, the same
  encoding carries what `dump_state_diff` or z6m's journal produce, minus the
  header commitment.
- **What a block's `BAL` lacks for us.** It names keys and post-values, not
  pre-values; the undo journal needs pre-values. A diff for *unwinding* is
  the reverse diff (values at N), which the same encoding carries with the
  from/to swapped in the header.

### Apply

`apply_diff` already consumes the collapsed form from Erigon's `.dacct/.dstor`
(fold first, flat rows after, root at M; impl/18 §18.1's rule). The new work
is the decoder from `BALX`/`BAL` and, for per-block replay, the journal
entries, which `commit_block` writes today from a write set that a decoded
`BAL` can fill directly.

## 4. The API

The checkpoint API is what a node serves so that another node, a prover or an
operator can take a checkpoint or a diff without a file transfer, on the diff
port beside `/witness/<n>` (impl/16):

```
GET /checkpoint                      → {block, hash, state_root, sections, sizes, produced_at}
GET /checkpoint/accounts?from=<h32>  → one ACCTR range starting at hashed key h32 (snap semantics)
GET /checkpoint/storage?account=<h32>&from=<h32>
GET /checkpoint/code?hash=<h32>
GET /checkpoint/preimages?from=<h32>
GET /diff?from=N&to=M                → BALX for (N, M], or 416 if N is below the undo window
GET /diff/block/<n>                  → that block's stored BAL row (recorded from the activating fork; 416 when none)
GET /witness/<n>                     → unchanged
```

Ranges are served from one read transaction pinned at the checkpoint block
(mdbx MVCC keeps it open for the duration; the region is at a checkpoint and
read under its generations), so a client pulling 45 k ranges over an hour sees
one state. A node that has moved on since the pin was taken keeps serving the
pinned snapshot until the last range is out or a timeout drops it.

This is the `snap` protocol over HTTP with the preimages added, which is
deliberate: a z6m that can serve it can also be a `snap` server on devp2p
later with no change of encoding, and a z6m importer can take ranges from
any client's `snap` as a second source.

## 5. Sizes, from the measured store

| part | records | estimate | basis |
|---|---|---|---|
| ACCTR | 426.4 M accounts, ~45 k ranges | ~33 GB + ~0.3 GB of proofs | ~70 B of account RLP + 32 B key per leaf; 5–6 proof nodes of ≤ 532 B per range |
| STORR | 1,677 M slots | ~95 GB + proofs | 32 B key + ≤ 33 B value RLP per slot |
| CODE | 2.86 M codes | 19 GB | the code table as is |
| PREIM | 426 M + 1,677 M | 22 + 107 GB | 52 and 64 B per preimage |
| HDRS | 257 | < 1 MB | |
| checkpoint total | | ~280 GB | against 224 GB for today's flat export and 419 GB for the store |
| diff, collapsed, 2,048 blocks | 2.69 M positions | ~150 MB | measured positions per range (design-review-catchup §9) × ~55 B |
| diff, per block | 7–14 k positions | ~0.5–1 MB per block | |

`PREIM` is 46 % of the checkpoint. It is what makes the checkpoint usable by
a stub store at all (a stub holds the preimage, not the hash) and by any
client that keys its flat state by address, which is every client. A
checkpoint for a trie-only consumer can omit it (a flag), at 150 GB.

## 6. Open questions

- Proofs on the producer side need the trie; the Erigon-dump producer has only
  flat state. Keep both: proven ranges when the producer has a trie, root check
  at the end when it does not. The importer treats an unproven file as a
  "trusted source", as it does today.
- EIP-7928's SSZ encoding is settled for Amsterdam but the pre-fork tooling
  (which client emits it for old blocks) is not; until then the collapsed
  form from `dump_state_diff` and z6m's own journal are the producers.
- Whether `STORR` ranges should be split by the extent region's 5-nibble
  prefix rather than by snap's byte budget, so that an importer with a region
  can place a range into one extent: the builder likes it, snap does not know
  it. A range boundary is a key either way; the region is a consumer choice.
- Versioning: `.z6s` v2 adds `ACCTR/STORR/PREIM`, keeps `ACCT/STOR` for
  plain-ordered producers, and drops `NODE` (schema-bound). A reader states
  which section kinds it accepts.
