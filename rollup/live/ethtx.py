# Copyright 2026 The Zilkworm Authors
# SPDX-License-Identifier: Apache-2.0
"""Settlement ABI helpers without cryptography: fixed selectors (checked against `cast sig` in the tests) and the
submitRange calldata layout. Hashing and signing are foundry's (`cast`)."""

SUBMIT_SIG = "submitRange(bytes,bytes,bool)"
SUBMIT_MULTI_SIG = "submitRange(bytes,bytes[],uint256)"
SELECTORS = {
    "terminalNumber()": "642eab5d", "terminalHash()": "43b1f01f", "terminalStateRoot()": "0b4e2829",
    "chainId()": "9a8a0592", "poster()": "80959721", "verifier()": "2b7ac3f3", "proofSystem()": "020e2489",
    "programVK()": "412623b9", "rootC()": "d118bcb6", "recurserVK()": "a6ebe518",
    SUBMIT_SIG: "b0a95b82", SUBMIT_MULTI_SIG: "3993736a", "threshold()": "42cde4e8", "legCount()": "39462f5f",
    "getRootCVadcopFinal()": "57e0f8ea", "zisk()": "98438279", "wrapVerifier()": "e0de0114", "leg(uint256)": "2677d2f7",
    "InvalidProof()": "09bde339", "BadProofLength()": "c82db074", "BadMockProof()": "aec15111",
    "AnchorMismatch()": "53be431d", "ChainIdMismatch()": "a179f8c9", "NotAscending()": "4781fe9b",
    "NotPoster()": "1dba048e", "BadLength()": "5aed9cff", "BadSchema()": "df9fc833", "NonZeroPadding()": "b6c52eba",
    "NoVerifierCode()": "599fbc41", "ZeroVerifier()": "4a8bdce3", "ZeroPoster()": "4a6c99b8",
    "DuplicateKeys()": "a600c312", "ZeroChainId()": "c84885d4", "ZeroKey()": "fbd849c6",
    "ProgramKeysEqual()": "e1ed2767",
    "BelowThreshold()": "ae274200",
    "ProgramMismatch()": "d44fd426",
    "PublicValuesMismatch()": "4b0ce498",
    "ProofRejected()": "c3b0d8cd",
    "BadPublicValuesLength()": "a63b5e01",
    "WrapVerifierMismatch()": "d00e2cc9",
    "BadVerifierReturn()": "f8ecc8df",
    "ProofCountMismatch()": "8391f249",
    "BadAggregateMask()": "689da7e8",
    "NoAggregateKey()": "f09b42dc",
    "BadLegCount()": "309c3f81",
    "BadThreshold()": "b891a4fb",
    "DuplicateVerifier()": "6b9eed41",
    "DuplicateProofSystem()": "3d3a1147",
}


def selector(sig):
    return bytes.fromhex(SELECTORS[sig])


def hexb(s):
    s = s[2:] if s.startswith(("0x", "0X")) else s
    return bytes.fromhex(s)


def _pad(b):
    return b + b"\x00" * (-len(b) % 32)


def submit_calldata(public_values, proof, is_aggregate):
    pv, pf = _pad(public_values), _pad(proof)
    head = (96).to_bytes(32, "big") + (96 + 32 + len(pv)).to_bytes(32, "big") + int(bool(is_aggregate)).to_bytes(32, "big")
    return (selector(SUBMIT_SIG) + head + len(public_values).to_bytes(32, "big") + pv +
            len(proof).to_bytes(32, "big") + pf)


def submit_multi_calldata(public_values, proofs, aggregate_mask):
    """submitRange(bytes,bytes[],uint256): one proof per leg; empty skips the leg."""
    def blob(b):
        return len(b).to_bytes(32, "big") + _pad(b)
    pv = blob(public_values)
    items = [blob(p) for p in proofs]
    offs, o = [], 32 * len(items)
    for it in items:
        offs.append(o.to_bytes(32, "big"))
        o += len(it)
    arr = len(items).to_bytes(32, "big") + b"".join(offs) + b"".join(items)
    head = (96).to_bytes(32, "big") + (96 + len(pv)).to_bytes(32, "big") + aggregate_mask.to_bytes(32, "big")
    return selector(SUBMIT_MULTI_SIG) + head + pv + arr


def _rlp_int(n):
    return n.to_bytes((n.bit_length() + 7) // 8, "big")


def rlp(x):
    """RLP of nested lists of bytes and non-negative ints."""
    if isinstance(x, list):
        body = b"".join(rlp(i) for i in x)
        return _rlp_head(len(body), 0xC0) + body
    if isinstance(x, int):
        x = _rlp_int(x)
    if len(x) == 1 and x[0] < 0x80:
        return x
    return _rlp_head(len(x), 0x80) + x


def _rlp_head(n, base):
    if n < 56:
        return bytes([base + n])
    ln = _rlp_int(n)
    return bytes([base + 55 + len(ln)]) + ln


def eip1559_fields(chain_id, nonce, prio, max_fee, gas_limit, to, data):
    return [chain_id, nonce, prio, max_fee, gas_limit, hexb(to), 0, data, []]
