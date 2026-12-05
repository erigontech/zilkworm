// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

import {IZkProgramVerifier} from "./IZkProgramVerifier.sol";

/// @title Mock verifier for local development
/// @notice Accepts any statement whose digest the caller computed. Only for anvil and the Rollup0 devnet (L1 7331).
contract MockZiskVerifier is IZkProgramVerifier {
    error NotLocalChain();
    error BadMockProof();

    // zisk-contracts/blake3/ZiskVerifier.sol@v1.4.0-alpha:31-32 (_RFIELD)
    uint256 internal constant R = 21888242871839275222246405745257275088548364400416034343698204186575808495617;
    bytes32 internal constant WORD0 = "GNL3-MOCK-PROOF-V1";

    constructor() {
        if (block.chainid != 31337 && block.chainid != 7331) revert NotLocalChain();
    }

    /// @inheritdoc IZkProgramVerifier
    function verify(bytes32 programVK, bytes32 rootC, bytes calldata publicValues, bytes calldata proof)
        external
        pure
        override
    {
        if (proof.length != 768) revert BadMockProof();
        uint256[24] memory p = abi.decode(proof, (uint256[24]));
        if (p[0] != uint256(WORD0)) revert BadMockProof();
        if (p[1] != uint256(sha256(abi.encodePacked(programVK, publicValues, rootC))) % R) revert BadMockProof();
        uint256 rest;
        for (uint256 i = 2; i < 24; i++) {
            rest |= p[i];
        }
        if (rest != 0) revert BadMockProof();
    }

    /// @inheritdoc IZkProgramVerifier
    function proofSystem() external pure override returns (bytes32) {
        return "mock";
    }
}
