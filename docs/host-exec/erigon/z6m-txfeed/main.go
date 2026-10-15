// z6m-txfeed: feeds pending transactions from an Erigon standalone sentry into
// a z6m node's pool.
//
// It plays the EL side of the sentry protocol: sets the status (genesis, forks,
// head -- the head is read from the consensus client that drives z6m), listens
// for transaction gossip and announcements, requests announced transactions,
// and pushes everything it receives to z6m's JSON-RPC
// (z6m_pendingTransactions). z6m validates against its own state; this
// program only moves bytes. Blob sidecars travel with the transactions so z6m
// can answer engine_getBlobs itself.
package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/erigontech/erigon/common"
	"github.com/erigontech/erigon/execution/chain/spec"
	"github.com/erigontech/erigon/execution/rlp"
	"github.com/erigontech/erigon/node/gointerfaces"
	"github.com/erigontech/erigon/node/gointerfaces/sentryproto"
	"github.com/erigontech/erigon/p2p/forkid"
	"github.com/erigontech/erigon/txnprovider/txpool"
	"github.com/holiman/uint256"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

type submission struct {
	Rlp         string   `json:"rlp"`
	Blobs       []string `json:"blobs,omitempty"`
	Commitments []string `json:"commitments,omitempty"`
	Proofs      []string `json:"proofs,omitempty"`
}

type head struct {
	hash   common.Hash
	number uint64
	time   uint64
}

func beaconHead(cl string) (head, error) {
	resp, err := http.Get(cl + "/eth/v2/beacon/blocks/head")
	if err != nil {
		return head{}, err
	}
	defer resp.Body.Close()
	var doc struct {
		Data struct {
			Message struct {
				Body struct {
					ExecutionPayload struct {
						BlockHash   string `json:"block_hash"`
						BlockNumber string `json:"block_number"`
						Timestamp   string `json:"timestamp"`
					} `json:"execution_payload"`
				} `json:"body"`
			} `json:"message"`
		} `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		return head{}, err
	}
	p := doc.Data.Message.Body.ExecutionPayload
	n, err := strconv.ParseUint(p.BlockNumber, 10, 64)
	if err != nil {
		return head{}, fmt.Errorf("block_number: %w", err)
	}
	t, err := strconv.ParseUint(p.Timestamp, 10, 64)
	if err != nil {
		return head{}, fmt.Errorf("timestamp: %w", err)
	}
	return head{hash: common.HexToHash(p.BlockHash), number: n, time: t}, nil
}

func statusFor(h head) *sentryproto.StatusData {
	sp := chainspec.Mainnet
	heightForks, timeForks := forkid.GatherForks(sp.Config, sp.Genesis.Timestamp)
	ttd := uint256.MustFromDecimal("58750003716598352816469")
	minH := uint64(0)
	if h.number > 1024 {
		minH = h.number - 1024
	}
	return &sentryproto.StatusData{
		NetworkId:          1,
		TotalDifficulty:    gointerfaces.ConvertUint256IntToH256(ttd),
		BestHash:           gointerfaces.ConvertHashToH256(h.hash),
		MaxBlockHeight:     h.number,
		MaxBlockTime:       h.time,
		MinimumBlockHeight: minH,
		ForkData: &sentryproto.Forks{
			Genesis:     gointerfaces.ConvertHashToH256(sp.GenesisHash),
			HeightForks: heightForks,
			TimeForks:   timeForks,
		},
	}
}

type feeder struct {
	z6m     string
	mu      sync.Mutex
	seen    map[[32]byte]struct{}
	pending []submission
	stats   struct{ received, sent, accepted, requested uint64 }
}

func (f *feeder) markSeen(h [32]byte) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.seen[h]; ok {
		return false
	}
	if len(f.seen) > 300000 {
		f.seen = make(map[[32]byte]struct{}, 300000)
	}
	f.seen[h] = struct{}{}
	return true
}

func (f *feeder) addSlots(slots *txpool.TxnSlots) {
	for _, s := range slots.Txns {
		if !f.markSeen(s.IDHash) {
			continue
		}
		var buf bytes.Buffer
		if err := s.Txn.MarshalBinary(&buf); err != nil {
			continue
		}
		sub := submission{Rlp: "0x" + hex.EncodeToString(buf.Bytes())}
		for _, b := range s.BlobBundles {
			sub.Blobs = append(sub.Blobs, "0x"+hex.EncodeToString(b.Blob))
			sub.Commitments = append(sub.Commitments, "0x"+hex.EncodeToString(b.Commitment[:]))
			for _, p := range b.Proofs {
				sub.Proofs = append(sub.Proofs, "0x"+hex.EncodeToString(p[:]))
			}
		}
		f.mu.Lock()
		f.pending = append(f.pending, sub)
		f.stats.received++
		f.mu.Unlock()
	}
}

func (f *feeder) flush() {
	f.mu.Lock()
	batch := f.pending
	f.pending = nil
	f.mu.Unlock()
	if len(batch) == 0 {
		return
	}
	for i := 0; i < len(batch); i += 256 {
		j := i + 256
		if j > len(batch) {
			j = len(batch)
		}
		body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1,
			"method": "z6m_pendingTransactions", "params": []any{batch[i:j]}})
		resp, err := http.Post(f.z6m, "application/json", bytes.NewReader(body))
		if err != nil {
			fmt.Fprintf(os.Stderr, "z6m post: %v\n", err)
			return
		}
		var r struct {
			Result struct {
				Accepted uint64 `json:"accepted"`
			} `json:"result"`
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		_ = json.Unmarshal(b, &r)
		f.mu.Lock()
		f.stats.sent += uint64(j - i)
		f.stats.accepted += r.Result.Accepted
		f.mu.Unlock()
	}
}

func main() {
	sentryAddr := flag.String("sentry", "127.0.0.1:9091", "sentry gRPC address")
	clURL := flag.String("cl", "http://127.0.0.1:5053", "beacon API of the consensus client driving z6m (for the head)")
	z6mURL := flag.String("z6m", "http://127.0.0.1:8571", "z6m JSON-RPC (diff/txpool port)")
	flag.Parse()

	conn, err := grpc.NewClient(*sentryAddr, grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(64<<20)))
	if err != nil {
		fmt.Fprintf(os.Stderr, "sentry dial: %v\n", err)
		os.Exit(1)
	}
	client := sentryproto.NewSentryClient(conn)
	ctx := context.Background()

	setStatus := func() error {
		h, err := beaconHead(*clURL)
		if err != nil {
			return err
		}
		_, err = client.SetStatus(ctx, statusFor(h))
		return err
	}
	for {
		if err := setStatus(); err != nil {
			fmt.Fprintf(os.Stderr, "set status: %v (retrying)\n", err)
			time.Sleep(5 * time.Second)
			continue
		}
		break
	}
	fmt.Println("status set; listening")

	f := &feeder{z6m: *z6mURL, seen: make(map[[32]byte]struct{}, 300000)}
	pctx := txpool.NewTxnParseContext(*uint256.NewInt(1))
	pctx.WithSender(false)
	noCheck := func([]byte) error { return nil }

	go func() {
		t := time.NewTicker(200 * time.Millisecond)
		s := time.NewTicker(30 * time.Second)
		for {
			select {
			case <-t.C:
				f.flush()
			case <-s.C:
				if err := setStatus(); err != nil {
					fmt.Fprintf(os.Stderr, "set status: %v\n", err)
				}
				f.mu.Lock()
				st := f.stats
				f.mu.Unlock()
				fmt.Printf("received=%d requested=%d sent=%d accepted=%d\n", st.received, st.requested, st.sent, st.accepted)
			}
		}
	}()

	var reqID uint64 = 1
	for {
		stream, err := client.Messages(ctx, &sentryproto.MessagesRequest{Ids: []sentryproto.MessageId{
			sentryproto.MessageId_TRANSACTIONS_66,
			sentryproto.MessageId_POOLED_TRANSACTIONS_66,
			sentryproto.MessageId_NEW_POOLED_TRANSACTION_HASHES_66,
			sentryproto.MessageId_NEW_POOLED_TRANSACTION_HASHES_68,
		}})
		if err != nil {
			fmt.Fprintf(os.Stderr, "messages: %v (retrying)\n", err)
			time.Sleep(2 * time.Second)
			continue
		}
		for {
			msg, err := stream.Recv()
			if err != nil {
				fmt.Fprintf(os.Stderr, "stream: %v (reconnecting)\n", err)
				break
			}
			switch msg.Id {
			case sentryproto.MessageId_TRANSACTIONS_66:
				var slots txpool.TxnSlots
				if _, err := txpool.ParseTransactions(msg.Data, 0, pctx, &slots, noCheck); err == nil {
					f.addSlots(&slots)
				}
			case sentryproto.MessageId_POOLED_TRANSACTIONS_66:
				var slots txpool.TxnSlots
				if _, _, err := txpool.ParsePooledTransactions66(msg.Data, 0, pctx, &slots, noCheck); err == nil {
					f.addSlots(&slots)
				}
			case sentryproto.MessageId_NEW_POOLED_TRANSACTION_HASHES_66, sentryproto.MessageId_NEW_POOLED_TRANSACTION_HASHES_68:
				var hashes []common.Hash
				if msg.Id == sentryproto.MessageId_NEW_POOLED_TRANSACTION_HASHES_68 {
					var ann struct {
						Types  []byte
						Sizes  []uint32
						Hashes []common.Hash
					}
					if err := rlp.DecodeBytes(msg.Data, &ann); err != nil {
						continue
					}
					hashes = ann.Hashes
				} else if err := rlp.DecodeBytes(msg.Data, &hashes); err != nil {
					continue
				}
				var want []byte
				n := 0
				for _, h := range hashes {
					f.mu.Lock()
					_, known := f.seen[h]
					f.mu.Unlock()
					if known {
						continue
					}
					want = append(want, h[:]...)
					n++
					if n >= 256 {
						break
					}
				}
				if n == 0 {
					continue
				}
				enc, err := txpool.EncodeGetPooledTransactions66(want, reqID, nil)
				reqID++
				if err != nil {
					continue
				}
				if _, err := client.SendMessageById(ctx, &sentryproto.SendMessageByIdRequest{
					PeerId: msg.PeerId,
					Data:   &sentryproto.OutboundMessageData{Id: sentryproto.MessageId_GET_POOLED_TRANSACTIONS_66, Data: enc},
				}); err == nil {
					f.mu.Lock()
					f.stats.requested += uint64(n)
					f.mu.Unlock()
				}
			}
		}
		_ = strings.TrimSpace
	}
}
