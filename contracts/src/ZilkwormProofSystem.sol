// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

import {IProofSystem} from "./eez/IProofSystem.sol";
import {IZkProgramVerifier} from "./IZkProgramVerifier.sol";

/// @title EEZ proof system over an IZkProgramVerifier: ZisK (ZiskVerifierAdapter) or Airbender (AirbenderVerifierAdapter)
/// @dev One deployment per leg; a 2 of 2 rollup registers both. The rollup guest program commits, for an EEZ batch, schema SCHEMA in public slot 0, the 32-byte
/// publicInputsHash in slots 39..46 and zero elsewhere (docs/rollup/public_inputs.md).
contract ZilkwormProofSystem is IProofSystem {
    /// @notice Slot 0 of the EEZ statement; a Gnosis range carries 0x474E5631 there.
    uint32 public constant SCHEMA = 0x455A5631;

    IZkProgramVerifier public immutable verifier;
    bytes32 public immutable programVK;
    bytes32 public immutable rootC;

    constructor(IZkProgramVerifier verifier_, bytes32 programVK_, bytes32 rootC_) {
        verifier = verifier_;
        programVK = programVK_;
        rootC = rootC_;
    }

    /// @inheritdoc IProofSystem
    /// @dev A rejecting verifier yields false (EEZ then reverts InvalidProof); a missing verifier still reverts.
    function verify(bytes calldata proof, bytes32 publicInputsHash) external view override returns (bool) {
        try verifier.verify(programVK, rootC, publicValues(publicInputsHash), proof) {
            return true;
        } catch {
            return false;
        }
    }

    /// @notice 512-byte verifier form: u32 slot k at bytes 8k..8k+3, little-endian; schema in slot 0,
    /// hash byte i at offset 312 + 8*(i/4) + i%4, other bytes zero.
    function publicValues(bytes32 publicInputsHash) public pure returns (bytes memory out) {
        out = new bytes(512);
        assembly ("memory-safe") {
            let dst := add(out, 32)
            // SCHEMA little-endian
            mstore(dst, shl(224, 0x31565A45))
            let m := shl(224, 0xFFFFFFFF)
            for { let k := 0 } lt(k, 8) { k := add(k, 1) } {
                mstore(add(dst, add(312, shl(3, k))), and(shl(shl(5, k), publicInputsHash), m))
            }
        }
    }
}
