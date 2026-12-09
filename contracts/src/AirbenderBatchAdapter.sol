// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

import {IZkProgramVerifier} from "./IZkProgramVerifier.sol";

/// @title Adapter for an Airbender L1 wrap of two aggregated batch proofs of one range
/// @dev `proof` is `mid || wrap calldata`; mid is the 72-byte triple where batch 1 ends and batch 2 starts.
/// The wrap's public input must be keccak256(keccak256(first) || keccak256(second)), both derived
/// from the range's public values and mid. `programVK` is the aggregated recursion chain hash.
contract AirbenderBatchAdapter is IZkProgramVerifier {
    error NoVerifierCode();
    error BadPublicValuesLength();
    error BadProofLength();
    error NonZeroPadding();
    error WrapVerifierMismatch();
    error ProofRejected();
    error BadVerifierReturn();
    error ProgramMismatch();
    error PublicValuesMismatch();

    /// @notice Airbender commit (plus upstream PR #586 aggregation) of the wrap verifier and proofs.
    string public constant AIRBENDER_REV = "7c1e2691e05d7ee6ee71d221a9b9f4494c7e56af+pr586";
    uint256 public constant MID_BYTES = 72;

    /// @notice Deployed wrap verifier this adapter calls.
    address public immutable wrapVerifier;

    constructor(address wrapVerifier_) {
        if (wrapVerifier_.code.length == 0) revert NoVerifierCode();
        wrapVerifier = wrapVerifier_;
    }

    /// @inheritdoc IZkProgramVerifier
    function verify(bytes32 programVK, bytes32 rootC, bytes calldata publicValues, bytes calldata proof)
        external
        view
        override
    {
        if (rootC != wrapVerifier.codehash) revert WrapVerifierMismatch();
        if (proof.length <= MID_BYTES) revert BadProofLength();
        bytes32 digest = statementOf(publicValues, proof[:MID_BYTES]);
        (bool ok, bytes memory ret) = wrapVerifier.staticcall(proof[MID_BYTES:]);
        if (!ok) revert ProofRejected();
        if (ret.length != 64) revert BadVerifierReturn();
        (bytes32 publicInput, bytes32 auxInput) = abi.decode(ret, (bytes32, bytes32));
        if (auxInput != programVK) revert ProgramMismatch();
        if (publicInput != digest) revert PublicValuesMismatch();
    }

    /// @notice What the aggregated proof commits for a range split at `mid`.
    /// @param verifierForm The range's 256-byte stream as 512 bytes (u32 slot k at bytes 8k..8k+3).
    function statementOf(bytes calldata verifierForm, bytes calldata mid) public pure returns (bytes32 digest) {
        if (verifierForm.length != 512) revert BadPublicValuesLength();
        if (mid.length != MID_BYTES) revert BadProofLength();
        uint256 pad;
        assembly ("memory-safe") {
            let first := mload(0x40)
            let second := add(first, 288)
            let src := verifierForm.offset
            let padMask := 0x00000000FFFFFFFF00000000FFFFFFFF00000000FFFFFFFF00000000FFFFFFFF
            for { let j := 0 } lt(j, 16) { j := add(j, 1) } {
                let w := calldataload(add(src, shl(5, j)))
                pad := or(pad, and(w, padMask))
                let o := and(w, shl(224, 0xFFFFFFFF))
                o := or(o, shl(32, and(w, shl(160, 0xFFFFFFFF))))
                o := or(o, shl(64, and(w, shl(96, 0xFFFFFFFF))))
                o := or(o, shl(96, and(w, shl(32, 0xFFFFFFFF))))
                // Each store spills 16 bytes; the gap after `first` absorbs it.
                mstore(add(first, shl(4, j)), o)
                mstore(add(second, shl(4, j)), o)
            }
            // Batch 1 ends at mid (terminal triple); batch 2 starts there (anchor triple).
            calldatacopy(add(first, 84), mid.offset, 72)
            calldatacopy(add(second, 12), mid.offset, 72)
            let out := add(second, 288)
            mstore(out, keccak256(first, 256))
            mstore(add(out, 32), keccak256(second, 256))
            digest := keccak256(out, 64)
        }
        if (pad != 0) revert NonZeroPadding();
    }

    /// @inheritdoc IZkProgramVerifier
    function proofSystem() external pure override returns (bytes32) {
        return "airbender-l1-batches2-7c1e269";
    }
}
