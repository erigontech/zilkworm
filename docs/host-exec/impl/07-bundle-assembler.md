# 07 — `bundle_assembler`: recorder → MFBD

`zilk_core/core/types_zz/bundle_assembler.{hpp,cpp}` · depends on 06 · consumed by 08, 12, and
the existing `json_witness_to_flat_bundle` CLI

Nothing here is new logic. `json_witness_to_flat_bundle.cpp:250-412` already does the whole
assembly; this unit extracts it so the CLI converter and the node produce bundles through one
code path.

## 7.1 Interface

```cpp
namespace zilkworm {

struct BundleInputs {
    std::vector<DirectState::AccountInfo> accounts;    // present accounts only
    std::vector<std::pair<bytes32, ByteView>> codes;   // code_hash -> bytecode
    std::vector<std::pair<bytes32, ByteView>> nodes;   // node_hash -> RLP
    std::vector<BlockHeader>  ancestors;               // oldest .. parent
    std::span<const ByteView> block_rlps;
    ByteView                  genesis_rlp;
    std::string_view          network;
    std::span<const uint8_t>  block_flags;
};

std::expected<std::vector<uint8_t>, Error> assemble_mfbd(BundleInputs&&);

// Convenience for the node: projects a WitnessRecorder into BundleInputs.
std::expected<std::vector<uint8_t>, Error>
assemble_from_recorder(const WitnessRecorder&, ByteView block_rlp,
                       ByteView genesis_rlp, std::string_view network);
}
```

`assemble_from_recorder` lives in `node/` (it must not drag `WitnessRecorder` into `core/`); it
is a projection plus a call.

## 7.2 The algorithm, unchanged

```
assemble_mfbd(in):
    # 1. code store
    cb = MphfBuilder<32>{kMphfCodeStoreMagic, kMphfMapVersion}
    for (h, code) in dedup_by_hash(in.codes):        # input order, dedup by hash
        cb.add(hash_key8(h), FlatKv::encode(h, code))
    code_blob = move(cb).finalize()                  # empty vector => build failed

    # 2. accounts: code_store_len must be set before build_blob_from_accounts
    for a in in.accounts:
        if a.account.code_hash != kEmptyHash:
            a.account.code_store_len = len(codes[a.account.code_hash])

    # 3. prestate blob (sorts by addr, builds addr MPHF, addr_hashes, block_hashes)
    direct_blob = DirectState::build_blob_from_accounts(
                      move(in.accounts), block_hashes_from(in.ancestors), move(code_blob))

    # 4. node store
    nb = MphfBuilder<32>{kMphfNodeStoreMagic, kMphfMapVersion}
    for (h, rlp) in in.nodes: nb.add(hash_key8(h), FlatKv::encode(h, rlp))
    node_blob = move(nb).finalize()

    # 5. bundle + envelope
    bundle = build_flat_bundle(in.genesis_rlp, in.block_rlps, ancestors_rlp(in.ancestors),
                               direct_blob, node_blob, in.network, in.block_flags)
    return MFBD_envelope(magic, version, n_bundles=1, bundle)
```

`build_blob_from_accounts` (`state_zz/direct_state_builder.cpp:52-57`) sets
`slot.initial = slot.current = value` for each `(key, value)` pair it is handed, which is exactly
the semantics of a pre-state. So the recorder's pre-block slot values go in untransformed.

**I-12** `AccountInfo::storage` carries **pre-block** values, never post. Handing it the
post-state would produce a bundle that fails its own root check on replay, and the failure would
point at GridMPT rather than at here.

## 7.3 Projection from the recorder

```
assemble_from_recorder(rec, block_rlp, genesis_rlp, network):
    inputs = {}
    for (addr, r) in rec.accounts():
        if !r.present: continue                     # unit 06 §6.4
        info = { addr, r.pre, r.slots }             # slots are (key, pre-value) pairs
        inputs.accounts.push(info)
    for (h, code) in rec.codes(): inputs.codes.push(h, code)
    for (h, rlp)  in rec.nodes(): inputs.nodes.push(h, rlp)
    inputs.ancestors = rec.ancestors()              # sorted ascending by number
    inputs.block_rlps = { block_rlp }
    ...
```

Two things the projection must do that the recorder deliberately does not:

- **Drop zero-valued slots** from `info.storage`. A slot read that returned zero is a proof of
  absence; the pre-trie has no leaf for it, so putting it in the blob would make `check_root`
  emit one. Unit 05 §5.3(b) needs the zero *during execution*; the bundle must not carry it.
- **Sort `ancestors` ascending and verify contiguity** — `ancestors.back()` must be the parent
  (number = block − 1, hash = block.parent_hash). The CLI converter already performs exactly this
  check (`json_witness_to_flat_bundle.cpp:188-208`); lift it into the assembler so both producers
  get it.

## 7.4 Determinism

Two producers of the same witness must emit byte-identical bundles, or the parity check in unit
15 becomes untestable. Sources of nondeterminism to close:

| Source | Fix |
|---|---|
| `FlatHashMap` iteration order | sort `codes` by hash and `nodes` by hash before `add` |
| `MphfBuilder` internal order | already deterministic — it uses `std::map` internally (`mphf_builder.hpp:45`) |
| `accounts` order | `build_blob_from_accounts` sorts by address itself |
| slot order within an account | `build_blob_from_accounts` sorts by key itself |

Only the first needs action here, and it is two `std::sort` calls.

## 7.5 Rewiring the CLI converter

`json_witness_to_flat_bundle.cpp` keeps its JSON parsing, its `witness::for_each_leaf` trie walk
and its preimage matching, and ends by populating a `BundleInputs` and calling `assemble_mfbd`.
Net effect: ~160 lines deleted from the CLI, zero behaviour change, and the two producers can no
longer drift.

Land this **before** the node uses it, so the extraction is validated by the existing
`eest-mfbd-build` / `tests` targets rather than by new code.

## 7.6 Failure modes

| Condition | Response |
|---|---|
| either `MphfBuilder::finalize()` returns empty | `kWitnessIncomplete` — CHD exhausted its budget; log the key count |
| `ancestors` not contiguous / back is not the parent | `kBadPayload` |
| an account's `code_hash` is non-empty but absent from `codes` | `kWitnessIncomplete` — unit 03 §3.8 should have caught it earlier |
| `accounts` empty | valid: an empty block touching nothing. Assert the bundle still replays. |

## 7.7 Tests

- **regression** — after §7.5, `make eest-mfbd-build` produces bundles byte-identical to the
  pre-extraction build for the whole corpus. Hash the outputs and compare.
- **unit** — determinism: assemble the same `BundleInputs` with the input vectors shuffled;
  assert byte-identical output (§7.4).
- **unit** — zero-valued slots are dropped from the blob but present accounts with only
  zero-valued reads still appear.
- **round-trip, the key test** — assemble from a recorder, feed the bundle to
  `StateTransition::run()` in-process, assert the post-state root matches the header. This is
  unit 08's `--verify-witness` and it belongs here as a unit test with a fixture too.
