# Recorded EEZ batch of guest program e7b2144b

Timeless blob batch, L2 blocks 205 to 210, proved on 2026-12-09 on the local devnet by the GPU proving service (`POST /v1/program`), both legs real.

| Item | Value |
|---|---|
| Guest ELF sha256 | `e7b2144bfbe1a06bdd29a8b101e5132ae0f08ad1739bede9031742c9edc5bb19` |
| Airbender guest | `ea808cc9...056d` |
| ZisK program VK | `0xb97e71d121d3e1be08686bf1b639792b957949202d2c1b36f9b0c959b9b5ce66`, rootC `0xedf3a1f8...cb2d` |
| Airbender program key | `0x0b6ee826bec5a4d6d6bf47fbbbb52389f9a4c7943f99bc5e73d46751100b6708` |
| `P` (guest `publicInputsHash`) | `0x6ba4ecc7b58d59c2820d9e6bd8dd5db123622230bc57dafbc21bc3c9e1520556` |

| File | Content |
|---|---|
| `capture-timeless-blob-205-210/input.zin` | ZisK input (27,712 B) |
| `capture-timeless-blob-205-210/input.eez1` | Airbender input, the `EEZ1` envelope (27,704 B) |
| `capture-timeless-blob-205-210/eez_input.out` | `eez_input` output: blob commitment, versioned hash, `P` |
| `capture-timeless-blob-205-210/zisk/result.json` | ZisK proof (6,752 B, `proofBytes`), `publicValues`, `programVk`, `rootC` |
| `capture-timeless-blob-205-210/airbender/result.json` | Airbender proof (64,726 B), `publicValues` (the frame), `publicInput` |
| `capture-timeless-blob-205-210/*/job.json` | Job record: stage times, steps, ELF hash |
| `capture-timeless-blob-205-210/check.json` | Frame equals the EEZ frame of `P`; `verify(proof, P)` true on both deployed proof systems; gas estimates |

The source blocks, witnesses and blob are in `zilk_core/dev/eez/testdata/capture-timeless-blob-205-210/`. The `hardwareId` field was removed from the job and result files; nothing else was changed.

Check offline (done 2026-12-10 with the ELF above and ziskemu 1.4.0): `ziskemu -e <elf> -i input.zin -o out.bin` writes 256 bytes; their 64 32-bit words are the low halves of the 8-byte slots in the ZisK `publicValues`, and words 39 to 46 concatenate to `P`. The Airbender frame equality and the `verify` calls are recorded in `check.json` and were not re-run. Re-proving needs the GPU proving service and `program_job.sh`.
