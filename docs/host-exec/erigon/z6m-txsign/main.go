// Prints signed EIP-1559 transactions (typed envelope hex) for z6m's txpool test.
package main

import (
	"bytes"
	"encoding/hex"
	"fmt"

	"github.com/erigontech/erigon/common"
	"github.com/erigontech/erigon/common/crypto"
	"github.com/erigontech/erigon/execution/types"
	"github.com/holiman/uint256"
)

func main() {
	key, err := crypto.HexToECDSA("4c0883a69102937d6231471b5dbb6204fe5129617082792f8ca0f9d351e33a62")
	if err != nil {
		panic(err)
	}
	fmt.Printf("sender %s\n", crypto.PubkeyToAddress(key.PublicKey).Hex())
	signer := types.LatestSignerForChainID(uint256.NewInt(1))
	for _, c := range []struct{ nonce, fee uint64 }{{4, 100}, {5, 100}, {6, 100}, {20, 100}, {5, 105}, {5, 120}} {
		tx := &types.DynamicFeeTransaction{
			CommonTx: types.CommonTx{Nonce: c.nonce, GasLimit: 21000, To: &common.Address{}, Value: *uint256.NewInt(1)},
			ChainID:  *uint256.NewInt(1),
			TipCap:   *uint256.NewInt(1),
			FeeCap:   *uint256.NewInt(c.fee),
		}
		signed, err := types.SignTx(tx, *signer, key)
		if err != nil {
			panic(err)
		}
		var buf bytes.Buffer
		if err := signed.MarshalBinary(&buf); err != nil {
			panic(err)
		}
		fmt.Printf("nonce %d fee %d %s\n", c.nonce, c.fee, hex.EncodeToString(buf.Bytes()))
	}
}
