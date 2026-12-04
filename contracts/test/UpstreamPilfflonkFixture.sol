// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

import {Test} from "forge-std/Test.sol";

/// @notice Parses upstream blake3_pilfflonk.bin: "ZISKPLNK" + bincode Proof (Pilfflonk variant).
abstract contract UpstreamPilfflonkFixture is Test {
    string constant BIN = "lib/zisk-contracts/test/blake3_pilfflonk.bin";
    bytes32 constant ROOT_C = 0xedf3a1f810d95764e99c0db7affc52918f3bbc7444f222891d1675897a63cb2d;

    bytes32 programVK;
    bytes32 rootC;
    bytes publicValues;
    bytes proof;

    bytes d;
    uint256 p;

    function _varint() internal returns (uint256 v) {
        uint8 b = uint8(d[p++]);
        if (b < 251) return b;
        uint256 n = b == 251 ? 2 : b == 252 ? 4 : 8;
        for (uint256 i = 0; i < n; i++) {
            v |= uint256(uint8(d[p + i])) << (8 * i);
        }
        p += n;
    }

    function _bytes() internal returns (bytes memory out) {
        uint256 n = _varint();
        out = new bytes(n);
        for (uint256 i = 0; i < n; i++) {
            out[i] = d[p + i];
        }
        p += n;
    }

    function _vecU64() internal returns (uint64[] memory v) {
        v = new uint64[](_varint());
        for (uint256 i = 0; i < v.length; i++) {
            v[i] = uint64(_varint());
        }
    }

    function _be(uint64[] memory v) internal pure returns (bytes32) {
        require(v.length == 4, "limbs");
        return bytes32(abi.encodePacked(v[0], v[1], v[2], v[3]));
    }

    function _loadUpstreamFixture() internal {
        d = vm.readFileBinary(BIN);
        require(bytes8(abi.encodePacked(d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7])) == "ZISKPLNK", "magic");
        p = 8;
        require(_varint() == 2, "not pilfflonk");
        proof = _bytes();
        p += _varint();
        require(_varint() == 256, "u32 publics");
        p += 256;
        uint64[] memory full = _vecU64();
        require(full.length == 68, "publics count");
        uint64[] memory rc = _vecU64();
        uint64[] memory vk = _vecU64();
        _varint();
        p += _varint() == 1 ? 32 : 0;
        require(p == d.length, "trailing bytes");

        programVK = _be(vk);
        rootC = _be(rc);
        bytes memory pv = new bytes(512);
        for (uint256 i = 0; i < 64; i++) {
            uint64 x = full[4 + i];
            for (uint256 j = 0; j < 8; j++) {
                pv[8 * i + j] = bytes1(uint8(x >> (8 * j)));
            }
        }
        publicValues = pv;
    }
}
