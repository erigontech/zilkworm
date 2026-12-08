// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

import {IZkProgramVerifier} from "./IZkProgramVerifier.sol";

/// @title Adapter from IZkProgramVerifier to an Airbender L1 wrap verifier
/// @dev `programVK` is the expected `auxInput` (recursion chain hash); `rootC` is the wrap verifier's code hash.
contract AirbenderVerifierAdapter is IZkProgramVerifier {
    error NoVerifierCode();
    error BadPublicValuesLength();
    error NonZeroPadding();
    error WrapVerifierMismatch();
    error ProofRejected();
    error BadVerifierReturn();
    error ProgramMismatch();
    error PublicValuesMismatch();

    /// @notice Airbender commit the wrap verifier and the proof encoding come from.
    string public constant AIRBENDER_REV = "7c1e2691e05d7ee6ee71d221a9b9f4494c7e56af";

    /// @notice Deployed wrap verifier this adapter calls.
    address public immutable wrapVerifier;

    constructor(address wrapVerifier_) {
        if (wrapVerifier_.code.length == 0) revert NoVerifierCode();
        wrapVerifier = wrapVerifier_;
    }

    /// @inheritdoc IZkProgramVerifier
    /// @dev `proof` is the wrap verifier's calldata, forwarded unchanged.
    function verify(bytes32 programVK, bytes32 rootC, bytes calldata publicValues, bytes calldata proof)
        external
        view
        override
    {
        if (rootC != wrapVerifier.codehash) revert WrapVerifierMismatch();
        bytes32 digest = statementOf(publicValues);
        (bool ok, bytes memory ret) = wrapVerifier.staticcall(proof);
        if (!ok) revert ProofRejected();
        if (ret.length != 64) revert BadVerifierReturn();
        (bytes32 publicInput, bytes32 auxInput) = abi.decode(ret, (bytes32, bytes32));
        if (auxInput != programVK) revert ProgramMismatch();
        if (publicInput != digest) revert PublicValuesMismatch();
    }

    /// @notice keccak256 of the 256-byte stream inside a 512-byte verifier form (u32 slot k at bytes 8k..8k+3).
    function statementOf(bytes calldata verifierForm) public pure returns (bytes32 digest) {
        if (verifierForm.length != 512) revert BadPublicValuesLength();
        uint256 pad;
        assembly ("memory-safe") {
            let buf := mload(0x40)
            let src := verifierForm.offset
            let padMask := 0x00000000FFFFFFFF00000000FFFFFFFF00000000FFFFFFFF00000000FFFFFFFF
            for { let j := 0 } lt(j, 16) { j := add(j, 1) } {
                let w := calldataload(add(src, shl(5, j)))
                pad := or(pad, and(w, padMask))
                let o := and(w, shl(224, 0xFFFFFFFF))
                o := or(o, shl(32, and(w, shl(160, 0xFFFFFFFF))))
                o := or(o, shl(64, and(w, shl(96, 0xFFFFFFFF))))
                o := or(o, shl(96, and(w, shl(32, 0xFFFFFFFF))))
                mstore(add(buf, shl(4, j)), o)
            }
            digest := keccak256(buf, 256)
        }
        if (pad != 0) revert NonZeroPadding();
    }

    /// @inheritdoc IZkProgramVerifier
    function proofSystem() external pure override returns (bytes32) {
        return "airbender-l1-pessimistic-7c1e269";
    }
}
