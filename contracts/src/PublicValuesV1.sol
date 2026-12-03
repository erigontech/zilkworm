// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

/// @title Decoder for the v1 public-values stream (docs/rollup/public_inputs.md)
library PublicValuesV1 {
    error BadLength();
    error BadSchema();
    error NonZeroPadding();

    uint256 internal constant STREAM_LENGTH = 256;
    uint32 internal constant SCHEMA = 0x474E5631;

    struct Range {
        uint32 schema;
        uint64 chainId;
        uint64 anchorNumber;
        bytes32 anchorHash;
        bytes32 anchorStateRoot;
        uint64 terminalNumber;
        bytes32 terminalHash;
        bytes32 terminalStateRoot;
    }

    /// @dev Chain id and number order are checked by the caller.
    function decode(bytes calldata stream) internal pure returns (Range memory r) {
        if (stream.length != STREAM_LENGTH) revert BadLength();
        r.schema = _le32(bytes4(stream[0:4]));
        if (r.schema != SCHEMA) revert BadSchema();
        uint256 off;
        uint256 pad;
        assembly {
            off := stream.offset
            pad := or(
                or(calldataload(add(off, 156)), calldataload(add(off, 188))),
                or(calldataload(add(off, 220)), shr(224, calldataload(add(off, 252))))
            )
        }
        if (pad != 0) revert NonZeroPadding();
        r.chainId = _le64(bytes8(stream[4:12]));
        r.anchorNumber = _le64(bytes8(stream[12:20]));
        r.anchorHash = bytes32(stream[20:52]);
        r.anchorStateRoot = bytes32(stream[52:84]);
        r.terminalNumber = _le64(bytes8(stream[84:92]));
        r.terminalHash = bytes32(stream[92:124]);
        r.terminalStateRoot = bytes32(stream[124:156]);
    }

    /// @notice Pads each 4-byte slot to 8 bytes.
    function toVerifierForm(bytes calldata stream) internal pure returns (bytes memory out) {
        if (stream.length != STREAM_LENGTH) revert BadLength();
        assembly {
            out := mload(0x40)
            mstore(0x40, add(out, 544))
            mstore(out, 512)
            let src := stream.offset
            let dst := add(out, 32)
            let m := shl(224, 0xFFFFFFFF)
            for { let j := 0 } lt(j, 16) { j := add(j, 1) } {
                let w := calldataload(add(src, shl(4, j)))
                let o := and(w, m)
                o := or(o, shr(64, and(shl(32, w), m)))
                o := or(o, shr(128, and(shl(64, w), m)))
                o := or(o, shr(192, and(shl(96, w), m)))
                mstore(add(dst, shl(5, j)), o)
            }
        }
    }

    function _le32(bytes4 b) private pure returns (uint32 v) {
        v = uint32(b);
        v = ((v & 0x00FF00FF) << 8) | ((v >> 8) & 0x00FF00FF);
        v = (v << 16) | (v >> 16);
    }

    function _le64(bytes8 b) private pure returns (uint64 v) {
        v = uint64(b);
        v = ((v & 0x00FF00FF00FF00FF) << 8) | ((v >> 8) & 0x00FF00FF00FF00FF);
        v = ((v & 0x0000FFFF0000FFFF) << 16) | ((v >> 16) & 0x0000FFFF0000FFFF);
        v = (v << 32) | (v >> 32);
    }
}
