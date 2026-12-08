// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

/// @title Registry the Airbender wrap verifier reports to, keeping nothing
/// @notice The wrap verifier's constructor requires a registry and calls `markVerified` on every accepted proof.
/// AirbenderVerifierAdapter reads the verifier's return value instead, so this registry has no state and the
/// verifier stays callable through `staticcall`.
contract AirbenderNullRegistry {
    function markVerified(bytes32, bytes32) external pure {}
}
