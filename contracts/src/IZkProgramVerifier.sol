// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

/// @title Proof-system-neutral verifier for one zkVM program
interface IZkProgramVerifier {
    /// @notice Reverts unless `proof` attests `publicValues` for `programVK` under `rootC`.
    /// @param programVK Identity of the proven program, pinned by the caller.
    /// @param rootC Recursion root the proof was wrapped under, pinned by the caller.
    /// @param publicValues 512-byte verifier form of the public outputs.
    /// @param proof Opaque proof blob in the backend's own encoding.
    function verify(bytes32 programVK, bytes32 rootC, bytes calldata publicValues, bytes calldata proof)
        external
        view;

    /// @notice Identifier of the proof system and version this verifier checks.
    function proofSystem() external pure returns (bytes32);
}
