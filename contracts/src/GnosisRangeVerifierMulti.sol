// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

import {IZkProgramVerifier} from "./IZkProgramVerifier.sol";
import {PublicValuesV1} from "./PublicValuesV1.sol";

/// @title Gnosis range verifier over several proof systems
/// @notice A range is accepted when at least `threshold` legs verify the same public values.
/// @dev The poster is trusted for liveness and chain choice, not validity. No admin or upgrade.
contract GnosisRangeVerifierMulti {
    /// @param verifier IZkProgramVerifier of the leg's proof system.
    /// @param programVK Key of a block proof, pinned for the leg.
    /// @param rootC Root of a block proof, pinned for the leg.
    /// @param recurserVK Key and root of an aggregate proof; zero when the leg has none.
    struct Leg {
        IZkProgramVerifier verifier;
        bytes32 programVK;
        bytes32 rootC;
        bytes32 recurserVK;
    }

    error ZeroVerifier();
    error ZeroPoster();
    error ZeroChainId();
    error ZeroKey();
    error DuplicateKeys();
    error ProgramKeysEqual();
    error BadLegCount();
    error BadThreshold();
    error DuplicateVerifier();
    error DuplicateProofSystem();
    error NotPoster();
    error ChainIdMismatch();
    error AnchorMismatch();
    error NotAscending();
    error ProofCountMismatch();
    error BadAggregateMask();
    error NoAggregateKey();
    error BelowThreshold();

    /// @param verifiedLegs Bit i set when leg i verified a proof of this range.
    /// @param aggregateLegs Bit i set when leg i's proof was an aggregate.
    event RangeVerified(
        uint64 indexed anchorNumber,
        uint64 indexed terminalNumber,
        bytes32 anchorHash,
        bytes32 terminalHash,
        bytes32 terminalStateRoot,
        uint256 verifiedLegs,
        uint256 aggregateLegs
    );

    uint256 public constant MAX_LEGS = 8;

    uint64 public immutable chainId;
    address public immutable poster;
    uint256 public immutable threshold;

    Leg[] private _legs;

    uint64 public terminalNumber;
    bytes32 public terminalHash;
    bytes32 public terminalStateRoot;

    constructor(
        uint64 chainId_,
        Leg[] memory legs_,
        uint256 threshold_,
        address poster_,
        uint64 anchorNumber,
        bytes32 anchorHash,
        bytes32 anchorStateRoot
    ) {
        if (chainId_ == 0) revert ZeroChainId();
        if (poster_ == address(0)) revert ZeroPoster();
        if (legs_.length == 0 || legs_.length > MAX_LEGS) revert BadLegCount();
        if (threshold_ == 0 || threshold_ > legs_.length) revert BadThreshold();
        bytes32[] memory systems = new bytes32[](legs_.length);
        for (uint256 i; i < legs_.length; ++i) {
            Leg memory leg = legs_[i];
            if (address(leg.verifier) == address(0)) revert ZeroVerifier();
            if (leg.programVK == 0 || leg.rootC == 0) revert ZeroKey();
            if (leg.programVK == leg.rootC) revert ProgramKeysEqual();
            if (leg.recurserVK == leg.programVK || leg.recurserVK == leg.rootC) revert DuplicateKeys();
            systems[i] = leg.verifier.proofSystem();
            for (uint256 j; j < i; ++j) {
                if (legs_[j].verifier == leg.verifier) revert DuplicateVerifier();
                if (systems[j] == systems[i]) revert DuplicateProofSystem();
            }
            _legs.push(leg);
        }
        chainId = chainId_;
        poster = poster_;
        threshold = threshold_;
        terminalNumber = anchorNumber;
        terminalHash = anchorHash;
        terminalStateRoot = anchorStateRoot;
    }

    function legCount() external view returns (uint256) {
        return _legs.length;
    }

    function leg(uint256 i) external view returns (Leg memory) {
        return _legs[i];
    }

    /// @param publicValues 256-byte v1 public-values stream, the same for every leg.
    /// @param proofs One entry per leg, in leg order; an empty entry skips that leg.
    /// @param aggregateMask Bit i set when proofs[i] is an aggregate (recurser keys).
    function submitRange(bytes calldata publicValues, bytes[] calldata proofs, uint256 aggregateMask) external {
        if (msg.sender != poster) revert NotPoster();
        PublicValuesV1.Range memory r = PublicValuesV1.decode(publicValues);
        if (r.chainId != chainId) revert ChainIdMismatch();
        if (
            r.anchorNumber != terminalNumber || r.anchorHash != terminalHash
                || r.anchorStateRoot != terminalStateRoot
        ) revert AnchorMismatch();
        if (r.terminalNumber <= r.anchorNumber) revert NotAscending();

        (uint256 verified, uint256 count) = _verifyLegs(publicValues, proofs, aggregateMask);
        if (count < threshold) revert BelowThreshold();

        terminalNumber = r.terminalNumber;
        terminalHash = r.terminalHash;
        terminalStateRoot = r.terminalStateRoot;
        emit RangeVerified(
            r.anchorNumber, r.terminalNumber, r.anchorHash, r.terminalHash, r.terminalStateRoot, verified, aggregateMask
        );
    }

    /// @dev Reverts on any supplied proof that does not verify.
    function _verifyLegs(bytes calldata publicValues, bytes[] calldata proofs, uint256 aggregateMask)
        private
        view
        returns (uint256 verified, uint256 count)
    {
        uint256 n = _legs.length;
        if (proofs.length != n) revert ProofCountMismatch();
        if (aggregateMask >> n != 0) revert BadAggregateMask();
        bytes memory form = PublicValuesV1.toVerifierForm(publicValues);
        for (uint256 i; i < n; ++i) {
            bool aggregate = (aggregateMask >> i) & 1 == 1;
            if (proofs[i].length == 0) {
                if (aggregate) revert BadAggregateMask();
                continue;
            }
            _verifyLeg(_legs[i], aggregate, form, proofs[i]);
            verified |= 1 << i;
            ++count;
        }
    }

    function _verifyLeg(Leg storage l, bool aggregate, bytes memory form, bytes calldata proof) private view {
        if (!aggregate) {
            l.verifier.verify(l.programVK, l.rootC, form, proof);
            return;
        }
        bytes32 key = l.recurserVK;
        if (key == 0) revert NoAggregateKey();
        l.verifier.verify(key, key, form, proof);
    }
}
