// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

import {IProofSystem} from "./eez/IProofSystem.sol";
import {IZkProgramVerifier} from "./IZkProgramVerifier.sol";

/// @title EEZ proof system over a ZisK pilfflonk program verifier
/// @dev The guest commits the 32-byte publicInputsHash in public slots 0..7 and zero in slots 8..63.
contract ZilkwormProofSystem is IProofSystem {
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

    /// @notice 512-byte verifier form: hash byte i at offset 8*(i/4) + i%4, other bytes zero.
    function publicValues(bytes32 publicInputsHash) public pure returns (bytes memory out) {
        out = new bytes(512);
        assembly ("memory-safe") {
            let dst := add(out, 32)
            let m := shl(224, 0xFFFFFFFF)
            for { let k := 0 } lt(k, 8) { k := add(k, 1) } {
                mstore(add(dst, shl(3, k)), and(shl(shl(5, k), publicInputsHash), m))
            }
        }
    }
}
