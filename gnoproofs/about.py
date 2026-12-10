"""Reference text of the About notes on the Proofs and EEZ pages: one place, written from the running configuration."""

ZISK_PROOF_BYTES = 6752        # pilfflonk proof on L1 (docs/rollup/security_sheet.md)
AIRBENDER_PROOF_BYTES = 64726  # GKR + WHIR wrap proof on L1 (same sheet)
AIRBENDER_BATCH = 5            # blocks per Airbender batch proof of a 10-block range
GIP_153 = "https://forum.gnosis.io/t/gip-153-should-gnosis-chain-transition-into-the-ethereum-economic-zone/12397"
DOCS = (("public_values", "docs/rollup/public_inputs.md"), ("two_of_two", "docs/rollup/two_of_two.md"),
        ("security_sheet", "docs/rollup/security_sheet.md"), ("eez_gnosis", "docs/eez/gnosis.md"))


def range_size(loop):
    n = (loop or {}).get("rangeSize")
    return n if isinstance(n, int) and n > 0 else 10


def airbender_shape(n):
    if n == 2 * AIRBENDER_BATCH:
        return "two %d-block proofs" % AIRBENDER_BATCH
    return "batch proofs of up to %d blocks" % AIRBENDER_BATCH


def guest_text():
    return ("The code being proved: Zilkworm re-executing each block from its witness and stating the range's public values. "
            "One source, built as an ELF for ZisK and as a .bin for Airbender.")


def zisk_text(loop):
    return "One proof covers all %d blocks of a range; it is then wrapped as a pairing-based SNARK for Ethereum." % range_size(loop)


def airbender_text(loop):
    s = airbender_shape(range_size(loop))
    return "%s are joined inside a third, then wrapped as a hash-based proof for Ethereum: post-quantum safe." % (s[0].upper() + s[1:])


def proof_systems(cfg, loop):
    """ZisK and Airbender side by side: one row per question, one cell per system."""
    n = range_size(loop)
    keys, pins = cfg.get("settlement_keys") or {}, cfg.get("pins") or {}
    zver = keys.get("zisk_version")
    arev = (pins.get("airbender") or {}).get("rev")
    rows = [["Proves each range as", "one %d-block proof" % n, airbender_shape(n) + ", joined inside a third proof"],
            ["Wrapped for Ethereum as", "a pairing-based SNARK (pilfflonk over BN254)", "a hash-based proof (GKR and WHIR over keccak256)"],
            ["Proof size on Ethereum", "{:,} bytes".format(ZISK_PROOF_BYTES), "{:,} bytes".format(AIRBENDER_PROOF_BYTES)],
            ["Trusted setup", "yes: a universal powers-of-tau file", "none"],
            ["Post-quantum safe", "no", "yes (soundness conjectured, not proven)"]]
    if zver or arev:
        rows.append(["Version", zver or "not pinned", "commit %s with our join patch" % arev[:8] if arev else "not pinned"])
    return {"columns": ["ZisK", "Airbender"], "rows": rows}


def docs(blob):
    """Links the notes point at: the GIP, and our documents at the running commit."""
    out = {"gip_153": GIP_153}
    if blob:
        out.update((k, blob(p)) for k, p in DOCS)
    return out
