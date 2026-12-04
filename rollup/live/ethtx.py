# Copyright 2026 The Zilkworm Authors
# SPDX-License-Identifier: Apache-2.0
"""Settlement ABI helpers without cryptography: fixed selectors (checked against `cast sig` in the tests) and the
submitRange calldata layout. Hashing and signing are foundry's (`cast`)."""

SUBMIT_SIG = "submitRange(bytes,bytes,bool)"
SELECTORS = {
    "terminalNumber()": "642eab5d", "terminalHash()": "43b1f01f", "terminalStateRoot()": "0b4e2829",
    "chainId()": "9a8a0592", "poster()": "80959721", "verifier()": "2b7ac3f3", "proofSystem()": "020e2489",
    "leafProgramVK()": "fe92210e", "leafRootC()": "313ec230", "recurserVK()": "a6ebe518",
    SUBMIT_SIG: "b0a95b82",
    "InvalidProof()": "09bde339", "BadProofLength()": "c82db074", "BadMockProof()": "aec15111",
    "AnchorMismatch()": "53be431d", "ChainIdMismatch()": "a179f8c9", "NotAscending()": "4781fe9b",
    "NotPoster()": "1dba048e", "BadLength()": "5aed9cff", "BadSchema()": "df9fc833", "NonZeroPadding()": "b6c52eba",
    "NoVerifierCode()": "599fbc41", "ZeroVerifier()": "4a8bdce3", "ZeroPoster()": "4a6c99b8",
    "DuplicateKeys()": "a600c312", "ZeroChainId()": "c84885d4", "ZeroKey()": "fbd849c6",
    "LeafKeysEqual()": "91998646",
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
