// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

import {IZkProgramVerifier} from "./IZkProgramVerifier.sol";
import {FAMILY_INDEX} from "family/FamilyIndex.sol";

/// @dev Our own declaration of the external ZisK verifier ABI.
interface IZiskSnarkVerifier {
    function verifySnarkProof(
        bytes32 programVK,
        bytes32 rootCVadcopFinal,
        bytes calldata publicValues,
        bytes calldata proofBytes
    ) external view;
}

/// @title Adapter from IZkProgramVerifier to a deployed ZisK 1.4 pilfflonk verifier
/// @dev The family comes from the `family/` remapping, paired with `zisk/` in foundry.toml.
contract ZiskVerifierAdapter is IZkProgramVerifier {
    enum Family {
        Blake3,
        Poseidon1
    }

    error NoVerifierCode();
    error BadProofLength();

    /// @notice Hash family of the deployed verifier, set by the `family/` remapping.
    Family public constant FAMILY = Family(FAMILY_INDEX);
    /// @notice ZisK release the verifier files are pinned at (contracts/deps.lock).
    string public constant ZISK_VERSION = "v1.4.0";

    /// @notice Deployed ZisK verifier this adapter forwards to.
    IZiskSnarkVerifier public immutable zisk;

    constructor(address ziskVerifier) {
        if (ziskVerifier.code.length == 0) revert NoVerifierCode();
        zisk = IZiskSnarkVerifier(ziskVerifier);
    }

    /// @notice Words in `abi.encode(bytes32[N])`, the pilfflonk proof of FAMILY.
    function proofWords() public pure returns (uint256) {
        return FAMILY == Family.Blake3 ? 211 : 69;
    }

    /// @inheritdoc IZkProgramVerifier
    /// @dev `proof` is `abi.encode(bytes32[proofWords()])`, forwarded unchanged.
    function verify(bytes32 programVK, bytes32 rootC, bytes calldata publicValues, bytes calldata proof)
        external
        view
        override
    {
        if (proof.length != 32 * proofWords()) revert BadProofLength();
        zisk.verifySnarkProof(programVK, rootC, publicValues, proof);
    }

    /// @inheritdoc IZkProgramVerifier
    function proofSystem() external pure override returns (bytes32) {
        string memory family = FAMILY == Family.Blake3 ? "blake3" : "poseidon1";
        return bytes32(bytes(string.concat("zisk-pilfflonk-", family, "-", ZISK_VERSION)));
    }
}
