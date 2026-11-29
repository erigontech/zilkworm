# 00 — Cross-unit contracts

Everything that crosses a unit boundary is here. If a type is not in this document, it is
private to its unit.

## 0.1 Value types

```cpp
namespace zilkworm::host {

// A row in the flat accounts table. Deliberately NOT zilkworm::Account: that POD is
// 256 bytes wide with execution scratch fields (deleted, modified, acc_rlp_buf) that
// have no meaning at rest. AccountRow is what is stored; Account is what executes.
struct AccountRow {
    uint64_t      nonce;
    intx::uint256 balance;
    evmc::bytes32 code_hash;     // kEmptyHash for an EOA
    evmc::bytes32 storage_root;  // kEmptyRoot for an EOA

    bool is_eoa() const noexcept;                 // code_hash == kEmptyHash
    Account to_pod(const evmc::address&) const;   // + deleted=false, rlp_into_cache()
    static AccountRow from_pod(const Account&);
};

// Encoded form: a 1-byte presence bitmap then only the present fields, varint-trimmed.
// An EOA with a small balance encodes to 4-10 bytes rather than a fixed 104.
//   bit0 nonce present, bit1 balance present, bit2 code_hash, bit3 storage_root
size_t encode(const AccountRow&, uint8_t* out /*>= 105*/) noexcept;
std::expected<AccountRow, Error> decode_account_row(ByteView) noexcept;

}  // namespace zilkworm::host
```

`to_pod` is where the DB and the executor meet, and it is the single place that stamps
`acc_rlp_buf` with the **pre-block** leaf RLP (unit 03 §3.3 explains why that matters and unit
05 consumes it). It must be the only constructor of an `Account` from a DB row.

## 0.2 `HostDb` — the read/write surface

Unit 01 implements it; units 03, 04, 06, 08, 09 consume it. Reads take a snapshot handle so a
reader thread and the writer never contend.

```cpp
class HostDb {
  public:
    class ReadTxn;      // MVCC snapshot; RAII, aborts on destruction
    class WriteTxn;     // single-writer; commit() or rolls back on destruction

    static std::expected<HostDb, Error> open(const Path&, const Options&);

    ReadTxn  begin_read() const;
    WriteTxn begin_write();                       // blocks until the previous one ends

    // --- reads (available on both txn kinds via a common Reader view) ---
    std::optional<AccountRow>  get_account(Reader&, const evmc::address&) const;
    std::optional<evmc::bytes32> get_storage(Reader&, const evmc::address&, const evmc::bytes32&) const;
    std::optional<ByteView>    get_code(Reader&, const evmc::bytes32& code_hash) const;
    std::optional<ByteView>    get_node(Reader&, const evmc::bytes32& node_hash) const;  // unit 02
    std::optional<BlockHeader> get_header(Reader&, BlockNum) const;
    std::optional<evmc::bytes32> get_canonical(Reader&, BlockNum) const;
    Meta                       get_meta(Reader&) const;

    // --- writes: one call per block, takes the whole write set ---
    std::expected<void, Error> commit_block(WriteTxn&, const BlockWriteSet&);
    std::expected<void, Error> unwind_to(WriteTxn&, BlockNum target);
};
```

`get_node` returns a view into the mmap valid for the txn's lifetime. Nothing copies it; unit
04 hands it straight to `GridMPT::unfold_node_from_rlp`, and unit 06 copies it only when it is
being recorded into a witness.

## 0.3 `BlockWriteSet` — what a block produces

The single hand-off from unit 08 to unit 01. Built once, consumed once, never mutated after
`check_root` returns.

```cpp
struct BlockWriteSet {
    BlockNum      number;
    evmc::bytes32 block_hash, state_root;
    BlockHeader   header;

    std::vector<std::pair<evmc::address, std::optional<AccountRow>>> accounts;  // nullopt = delete
    std::vector<std::tuple<evmc::address, evmc::bytes32, evmc::bytes32>> storage;  // zero = delete
    std::vector<std::pair<evmc::bytes32, Bytes>> code;                          // by code hash

    std::vector<std::pair<evmc::bytes32, ByteView>> nodes_put;     // unit 04 sink
    std::vector<evmc::bytes32>                      nodes_unlink;  // unit 04 sink

    UndoRecord    undo;      // unit 08 §8.6, projection of the recorder
    Bytes         witness;   // assembled MFBD, unit 07
};
```

Storage entries carry the *new* value; a zero value means erase the row. `accounts` carrying
`nullopt` means the account was destructed. Both are applied in the same mdbx transaction as
`nodes_put` — the flat state and the trie can never disagree by a partial write.

## 0.4 `NodeSource` / `NodeSink` — the GridMPT boundary

Unit 04. `GridMPT` currently reaches the node store through
`DirectState::find_node_rlp`; under the flag that call is routed through these two, so the trie
engine has no idea whether it is talking to a witness blob or to mdbx.

```cpp
struct NodeSource {                                   // reads, during unfold
    virtual std::optional<ByteView> get(const evmc::bytes32& hash) const noexcept = 0;
};

struct NodeSink {                                     // writes, during fold
    virtual void put(const evmc::bytes32& hash, ByteView rlp) = 0;
    virtual void unlink(const evmc::bytes32& old_hash) = 0;
};
```

Three implementations, all in unit 04: `BlobNodeSource` (the existing MPHF map, guest path),
`DbNodeSource` (mdbx + recorder tee), `CollectingNodeSink` (accumulates into a `BlockWriteSet`).
A null `NodeSink*` means "not collecting", which is the guest and every read-only root check.

## 0.5 `WitnessRecorder` — the capture surface

Unit 06. Written to by units 03 and 04, read by unit 07. All methods are `noexcept` and
allocation is amortised; this is on the execution hot path.

```cpp
class WitnessRecorder {
  public:
    void note_account(const evmc::address&, const Account& pre) noexcept;
    void note_absent_account(const evmc::address&) noexcept;
    void note_storage(const evmc::address&, const evmc::bytes32& key,
                      const evmc::bytes32& pre_value) noexcept;
    void note_code(const evmc::bytes32& code_hash, ByteView code) noexcept;
    void note_node(const evmc::bytes32& hash, ByteView rlp) noexcept;
    void note_ancestor(const BlockHeader&) noexcept;
    void reset() noexcept;                            // reuses capacity
};
```

**First-write-wins on every `note_*`.** A second observation of the same key during the same
block is the post-write value and must not overwrite the pre-block one. This is the single most
important invariant in the recorder and the reason units 03 and 04 tee to it at the point of the
*DB read* rather than at the point of the state access.

## 0.6 Error type

```cpp
enum class Error {
    kDbIo, kDbCorrupt, kDbFull, kMapFull,
    kNotFound, kBadSnapshot, kRootMismatch, kWitnessIncomplete, kTrieNodeMissing,
    kBadRlp, kBadPayload, kUnauthorized, kUpstream,
};
```

`kRootMismatch` and `kWitnessIncomplete` are the two that unit 08 must distinguish: the first
answers the CL `INVALID`, the second is an internal bug in this project and must be loud.
`kTrieNodeMissing` is the database's own missing-node fault (a hash a parent referenced is not
in the store): the host folds of state_diff.cpp and the root check's `missing_nodes` return it,
and only a trie that really comes from a witness (the guest, the assembler, the dev runners)
stays under `kWitnessIncomplete`.

## 0.7 Layering rule

```
guest-visible  : core/state_zz, core/trie_zz, core/types_zz, dev/root_checker
host-only      : node/*
```

A `core/` or `dev/` header may reference `HostDb`, `WitnessRecorder` and `NodeSink` only as
**forward-declared pointers** guarded by `#ifdef HOST_EXEC`. None of them may `#include`
anything under `node/`. This is what keeps the guest build free of mdbx, and unit 14 checks it
mechanically.
