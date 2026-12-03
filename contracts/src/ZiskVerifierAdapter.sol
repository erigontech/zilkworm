// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

import {IZkProgramVerifier} from "./IZkProgramVerifier.sol";

/// @dev Our own declaration of the external ZisK verifier ABI.
interface IZiskSnarkVerifier {
    function verifySnarkProof(
        bytes32 programVK,
        bytes32 rootCVadcopFinal,
        bytes calldata publicValues,
        bytes calldata proofBytes
    ) external view;
}

/// @title Adapter from IZkProgramVerifier to a deployed ZisK PLONK verifier
contract ZiskVerifierAdapter is IZkProgramVerifier {
    error NoVerifierCode();

    /// @notice Deployed ZisK verifier this adapter forwards to.
    IZiskSnarkVerifier public immutable zisk;

    constructor(address ziskVerifier) {
        if (ziskVerifier.code.length == 0) revert NoVerifierCode();
        zisk = IZiskSnarkVerifier(ziskVerifier);
    }

    /// @inheritdoc IZkProgramVerifier
    /// @dev `proof` is `abi.encode(uint256[24])`, forwarded unchanged.
    function verify(bytes32 programVK, bytes32 rootC, bytes calldata publicValues, bytes calldata proof)
        external
        view
        override
    {
        zisk.verifySnarkProof(programVK, rootC, publicValues, proof);
    }

    /// @inheritdoc IZkProgramVerifier
    function proofSystem() external pure override returns (bytes32) {
        return "zisk-plonk-v1.3.2-alpha";
    }
}
