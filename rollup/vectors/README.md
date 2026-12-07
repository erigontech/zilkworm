# Public values v1 vectors

`public_values_v1.json` fixes the byte order, the fold rule and the reject cases of the Gnosis rollup public values. Design record: `docs/rollup/public_inputs.md`.

| Item | Detail |
|---|---|
| Files | `public_values_v1.json` (Chiado, chain 10200) and `public_values_v1_gnosis.json` (chain 100); `constants.chain_id` and `constants.chain_name` name the chain; the chain-wrong rejects use the other chain's id; `both_inputs_other_chain` and `both_inputs_chain_high_slot_nonzero` are rejected by the C++ rule only, the circuit folds them |
| Generator | `gen_public_values_v1.py`, Python 3 stdlib only, deterministic. It is the independent oracle: the C++, Circom and Solidity code must reproduce it, not the other way round |
| Regenerate | `python3 rollup/vectors/gen_public_values_v1.py [--family blake3\|poseidon1]` (writes both files; the family sets the example `rootC`, default blake3) |
| Check | `python3 rollup/vectors/gen_public_values_v1.py --check` (exit 1 if a file on disk differs) |
| Consumers | Circom witness tests (fold circuit), `forge test` (`submitRange`, digest), C++ backend tests (encode, decode, mock verifier) |
| Sections | `constants`, `slot_map`, `block_proofs`, `folds`, `fold_rejects` (layers `circuit`, `cpp`), `decode_rejects` (layers `cpp`, `solidity`) |

Do not edit the JSON by hand. Keys with `example_keys` labelled fake are test values, not real program or recurser keys.

## Reject vectors

| Item | Detail |
|---|---|
| `reason` | The primary rule code the case violates |
| `failed_rules` | The complete set of rule codes the case violates. A consumer asserts the input is rejected, and for documented multi-rule cases (all-zero inputs, `reversed_order`, `a_terminal_hi_limb_out_of_range_2_32`) that the whole set fails |
| Oracle note | The generator skips the order rule for an input whose number slot is out of range, because the comparison is undefined there |
