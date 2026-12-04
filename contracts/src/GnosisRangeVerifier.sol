// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

import {IZkProgramVerifier} from "./IZkProgramVerifier.sol";
import {PublicValuesV1} from "./PublicValuesV1.sol";

/// @title Gnosis range verifier
/// @notice Proves Gnosis block execution from a stored anchor, not consensus.
/// @dev Canonical or finalized status is not checked (PRD 7.4).
/// The poster is trusted for liveness and chain choice, not validity.
/// The initial anchor is a trust assumption. No admin, reset or upgrade.
contract GnosisRangeVerifier {
    error ZeroVerifier();
    error ZeroPoster();
    error DuplicateKeys();
    error ZeroChainId();
    error ZeroKey();
    error LeafKeysEqual();
    error NotPoster();
    error ChainIdMismatch();
    error AnchorMismatch();
    error NotAscending();

    event RangeVerified(
        uint64 indexed anchorNumber,
        uint64 indexed terminalNumber,
        bytes32 anchorHash,
        bytes32 terminalHash,
        bytes32 terminalStateRoot,
        bool isAggregate,
        bytes32 proofSystem
    );

    uint64 public immutable chainId;
    bytes32 public immutable leafProgramVK;
    bytes32 public immutable leafRootC;
    bytes32 public immutable recurserVK;
    IZkProgramVerifier public immutable verifier;
    address public immutable poster;
    bytes32 public immutable proofSystem;

    uint64 public terminalNumber;
    bytes32 public terminalHash;
    bytes32 public terminalStateRoot;

    constructor(
        uint64 chainId_,
        bytes32 leafProgramVK_,
        bytes32 leafRootC_,
        bytes32 recurserVK_,
        IZkProgramVerifier verifier_,
        address poster_,
        uint64 anchorNumber,
        bytes32 anchorHash,
        bytes32 anchorStateRoot
    ) {
        if (address(verifier_) == address(0)) revert ZeroVerifier();
        if (chainId_ == 0) revert ZeroChainId();
        if (leafProgramVK_ == 0 || leafRootC_ == 0 || recurserVK_ == 0) revert ZeroKey();
        if (leafProgramVK_ == leafRootC_) revert LeafKeysEqual();
        if (leafProgramVK_ == recurserVK_ || leafRootC_ == recurserVK_) revert DuplicateKeys();
        if (poster_ == address(0)) revert ZeroPoster();
        chainId = chainId_;
        leafProgramVK = leafProgramVK_;
        leafRootC = leafRootC_;
        recurserVK = recurserVK_;
        verifier = verifier_;
        poster = poster_;
        proofSystem = verifier_.proofSystem();
        terminalNumber = anchorNumber;
        terminalHash = anchorHash;
        terminalStateRoot = anchorStateRoot;
    }

    /// @param publicValues 256-byte v1 public-values stream.
    /// @param proof Proof bytes in the verifier's encoding, forwarded unchanged.
    /// @param isAggregate True for a fold proof (recurser keys), false for a leaf proof.
    function submitRange(bytes calldata publicValues, bytes calldata proof, bool isAggregate) external {
        if (msg.sender != poster) revert NotPoster();
        PublicValuesV1.Range memory r = PublicValuesV1.decode(publicValues);
        if (r.chainId != chainId) revert ChainIdMismatch();
        if (
            r.anchorNumber != terminalNumber || r.anchorHash != terminalHash
                || r.anchorStateRoot != terminalStateRoot
        ) revert AnchorMismatch();
        if (r.terminalNumber <= r.anchorNumber) revert NotAscending();

        (bytes32 vk, bytes32 rootC) = isAggregate ? (recurserVK, recurserVK) : (leafProgramVK, leafRootC);
        verifier.verify(vk, rootC, PublicValuesV1.toVerifierForm(publicValues), proof);

        terminalNumber = r.terminalNumber;
        terminalHash = r.terminalHash;
        terminalStateRoot = r.terminalStateRoot;
        emit RangeVerified(
            r.anchorNumber, r.terminalNumber, r.anchorHash, r.terminalHash, r.terminalStateRoot, isAggregate, proofSystem
        );
    }
}
