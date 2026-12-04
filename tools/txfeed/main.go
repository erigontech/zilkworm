// Command txfeed (built as z6m-txfeed) feeds pending transactions from an Erigon sentry into a zilkworm-node's pool.
// It plays the EL side of the sentry protocol and only moves bytes; the node validates, package feed buffers and retries.
package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/erigontech/erigon/cmd/txfeed/feed"
	"github.com/erigontech/erigon/common"
	"github.com/erigontech/erigon/execution/chain/networkname"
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

type head struct {
	hash   common.Hash
	number uint64
	time   uint64
}

func beaconHead(hc *http.Client, cl string) (head, error) {
	resp, err := hc.Get(cl + "/eth/v2/beacon/blocks/head")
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

// elHead reads the head from an execution client's JSON-RPC (eth_getBlockByNumber "latest").
func elHead(hc *http.Client, el string) (head, error) {
	req := `{"jsonrpc":"2.0","id":1,"method":"eth_getBlockByNumber","params":["latest",false]}`
	resp, err := hc.Post(el, "application/json", strings.NewReader(req))
	if err != nil {
		return head{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return head{}, fmt.Errorf("eth_getBlockByNumber: HTTP %s", resp.Status)
	}
	var doc struct {
		Result *struct {
			Hash      string `json:"hash"`
			Number    string `json:"number"`
			Timestamp string `json:"timestamp"`
		} `json:"result"`
		Error *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		return head{}, err
	}
	if doc.Error != nil {
		return head{}, fmt.Errorf("eth_getBlockByNumber: %s", doc.Error.Message)
	}
	if doc.Result == nil {
		return head{}, fmt.Errorf("eth_getBlockByNumber: no block")
	}
	if len(doc.Result.Hash) != 66 || !strings.HasPrefix(doc.Result.Hash, "0x") {
		return head{}, fmt.Errorf("hash: %q is not 32 bytes", doc.Result.Hash)
	}
	n, err := strconv.ParseUint(strings.TrimPrefix(doc.Result.Number, "0x"), 16, 64)
	if err != nil {
		return head{}, fmt.Errorf("number: %w", err)
	}
	t, err := strconv.ParseUint(strings.TrimPrefix(doc.Result.Timestamp, "0x"), 16, 64)
	if err != nil {
		return head{}, fmt.Errorf("timestamp: %w", err)
	}
	return head{hash: common.HexToHash(doc.Result.Hash), number: n, time: t}, nil
}

// chainParams holds what the sentry status and the tx parser need from the chain.
type chainParams struct {
	spec      chainspec.Spec
	networkID uint64
	td        *uint256.Int
}

// mainnetMergeTD is mainnet's total difficulty at the merge block.
var mainnetMergeTD = uint256.MustFromDecimal("58750003716598352816469")

// chainFor resolves a chain name (mainnet, gnosis, chiado, ...) or chain id from Erigon's chain specs.
func chainFor(name string) (chainParams, error) {
	if id, err := strconv.ParseUint(name, 10, 64); err == nil {
		n, ok := chainspec.NetworkNameByID[id]
		if !ok {
			return chainParams{}, fmt.Errorf("unknown chain id %d", id)
		}
		name = n
	}
	sp, err := chainspec.ChainSpecByName(name)
	if err != nil {
		return chainParams{}, err
	}
	c := chainParams{spec: sp, networkID: sp.NetworkID, td: sp.Config.TerminalTotalDifficulty}
	if c.networkID == 0 {
		c.networkID = sp.Config.ChainID.Uint64()
	}
	if sp.Name == networkname.Mainnet {
		c.td = mainnetMergeTD
	}
	if c.td == nil {
		c.td = new(uint256.Int)
	}
	return c, nil
}

func statusFor(c chainParams, h head) *sentryproto.StatusData {
	sp := c.spec
	heightForks, timeForks := forkid.GatherForks(sp.Config, sp.Genesis.Timestamp)
	minH := uint64(0)
	if h.number > 1024 {
		minH = h.number - 1024
	}
	return &sentryproto.StatusData{
		NetworkId:          c.networkID,
		TotalDifficulty:    gointerfaces.ConvertUint256IntToH256(c.td),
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

// submissionOf encodes a parsed tx, with its blob sidecar, for the node's RPC.
func submissionOf(s *txpool.TxnSlot) (feed.Submission, bool) {
	var buf bytes.Buffer
	if err := s.Txn.MarshalBinary(&buf); err != nil {
		return feed.Submission{}, false
	}
	sub := feed.Submission{Rlp: "0x" + hex.EncodeToString(buf.Bytes())}
	for _, b := range s.BlobBundles {
		sub.Blobs = append(sub.Blobs, "0x"+hex.EncodeToString(b.Blob))
		sub.Commitments = append(sub.Commitments, "0x"+hex.EncodeToString(b.Commitment[:]))
		for _, p := range b.Proofs {
			sub.Proofs = append(sub.Proofs, "0x"+hex.EncodeToString(p[:]))
		}
	}
	return sub, true
}

// handler turns sentry messages into feeder calls.
type handler struct {
	f    *feed.Feeder
	pctx *txpool.TxnParseContext
}

func (h *handler) add(slots *txpool.TxnSlots) {
	for _, s := range slots.Txns {
		h.f.Add(s.IDHash, func() (feed.Submission, bool) { return submissionOf(s) })
	}
}

func (h *handler) handle(msg *sentryproto.InboundMessage) {
	noCheck := func([]byte) error { return nil }
	switch msg.Id {
	case sentryproto.MessageId_TRANSACTIONS_66:
		var slots txpool.TxnSlots
		if _, err := txpool.ParseTransactions(msg.Data, 0, h.pctx, &slots, noCheck); err == nil {
			h.add(&slots)
		}
	case sentryproto.MessageId_POOLED_TRANSACTIONS_66:
		var slots txpool.TxnSlots
		if _, _, err := txpool.ParsePooledTransactions66(msg.Data, 0, h.pctx, &slots, noCheck); err == nil {
			h.add(&slots)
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
				return
			}
			hashes = ann.Hashes
		} else if err := rlp.DecodeBytes(msg.Data, &hashes); err != nil {
			return
		}
		hs := make([]feed.Hash, len(hashes))
		for i, x := range hashes {
			hs[i] = feed.Hash(x)
		}
		h.f.Announce(string(gointerfaces.ConvertH512ToBytes(msg.PeerId)), hs)
	}
}

type options struct {
	sentry, cl, el, node string
	chain                chainParams
	cfg                  feed.Config
	postTimeout          time.Duration
	statusEvery          time.Duration
	statsEvery           time.Duration
}

// run feeds until ctx ends; it returns only for a setup error or on cancellation.
func run(ctx context.Context, o options) error {
	conn, err := grpc.NewClient(o.sentry, grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(64<<20)))
	if err != nil {
		return fmt.Errorf("sentry dial: %w", err)
	}
	defer conn.Close()
	client := sentryproto.NewSentryClient(conn)
	clHTTP := &http.Client{Timeout: 10 * time.Second}
	if o.el == "" && o.chain.spec.Name != networkname.Mainnet {
		feed.Logf("warning: -chain %s without -el; head comes from the beacon API %s", o.chain.spec.Name, o.cl)
	}

	setStatus := func() error {
		var h head
		var err error
		if o.el != "" {
			h, err = elHead(clHTTP, o.el)
		} else {
			h, err = beaconHead(clHTTP, o.cl)
		}
		if err != nil {
			return err
		}
		cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		_, err = client.SetStatus(cctx, statusFor(o.chain, h))
		return err
	}
	for {
		if err := setStatus(); err != nil {
			feed.Logf("set status: %v (retrying)", err)
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(5 * time.Second):
			}
			continue
		}
		break
	}
	feed.Logf("status set; listening")

	var reqID atomic.Uint64
	requester := func(peer string, hashes []feed.Hash) error {
		want := make([]byte, 0, 32*len(hashes))
		for _, h := range hashes {
			want = append(want, h[:]...)
		}
		enc, err := txpool.EncodeGetPooledTransactions66(want, reqID.Add(1), nil)
		if err != nil {
			return err
		}
		cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		_, err = client.SendMessageById(cctx, &sentryproto.SendMessageByIdRequest{
			PeerId: gointerfaces.ConvertBytesToH512([]byte(peer)),
			Data:   &sentryproto.OutboundMessageData{Id: sentryproto.MessageId_GET_POOLED_TRANSACTIONS_66, Data: enc},
		})
		return err
	}
	f := feed.New(o.cfg, feed.HTTPPoster(&http.Client{Timeout: o.postTimeout}, o.node), requester)

	every := func(d time.Duration, fn func()) {
		go func() {
			t := time.NewTicker(d)
			defer t.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-t.C:
					fn()
				}
			}
		}()
	}
	go f.Run(ctx)        // flusher: posts to the node
	go f.RunSweeper(ctx) // re-requests unanswered hashes
	every(o.statusEvery, func() {
		if err := setStatus(); err != nil {
			feed.Logf("set status: %v", err)
		}
	})
	every(o.statsEvery, f.LogStats)

	pctx := txpool.NewTxnParseContext(*o.chain.spec.Config.ChainID)
	pctx.WithSender(false)
	h := &handler{f: f, pctx: pctx}
	for ctx.Err() == nil {
		stream, err := client.Messages(ctx, &sentryproto.MessagesRequest{Ids: []sentryproto.MessageId{
			sentryproto.MessageId_TRANSACTIONS_66,
			sentryproto.MessageId_POOLED_TRANSACTIONS_66,
			sentryproto.MessageId_NEW_POOLED_TRANSACTION_HASHES_66,
			sentryproto.MessageId_NEW_POOLED_TRANSACTION_HASHES_68,
		}})
		if err != nil {
			feed.Logf("messages: %v (retrying)", err)
			time.Sleep(2 * time.Second)
			continue
		}
		for {
			msg, err := stream.Recv()
			if err != nil {
				if ctx.Err() == nil {
					feed.Logf("stream: %v (reconnecting)", err)
				}
				break
			}
			h.handle(msg)
		}
	}
	f.LogStats()
	return ctx.Err()
}

// parseFlags reads the command line; -z6m is the old name of -node.
func parseFlags(fs *flag.FlagSet, args []string) (options, error) {
	d := feed.DefaultConfig()
	var o options
	var maxBlobMB int
	var chainName string
	fs.StringVar(&chainName, "chain", networkname.Mainnet, "chain: mainnet, gnosis, chiado (or chain id 1, 100, 10200)")
	fs.StringVar(&o.sentry, "sentry", "127.0.0.1:9091", "sentry gRPC address")
	fs.StringVar(&o.cl, "cl", "http://127.0.0.1:5053", "beacon API of the consensus client driving the zilkworm-node (for the head)")
	fs.StringVar(&o.el, "el", "", "execution client JSON-RPC URL; if set, the head comes from it instead of -cl")
	fs.StringVar(&o.node, "node", "", "zilkworm-node JSON-RPC URL (its txpool port); required")
	fs.StringVar(&o.node, "z6m", "", "old name of -node")
	fs.DurationVar(&o.cfg.MaxAge, "max-age", d.MaxAge, "drop a buffered tx not posted within this long")
	fs.IntVar(&o.cfg.MaxTxs, "max-txs", d.MaxTxs, "buffered tx cap")
	fs.IntVar(&maxBlobMB, "max-blob-mb", d.MaxBlobBytes>>20, "buffered blob bytes cap (MiB, hex encoded)")
	fs.DurationVar(&o.postTimeout, "post-timeout", 2*time.Second, "HTTP timeout of one post to the node")
	fs.DurationVar(&o.cfg.InflightTTL, "inflight-ttl", d.InflightTTL, "re-request an unanswered hash from another announcer after this long")
	fs.DurationVar(&o.statusEvery, "status-every", 30*time.Second, "sentry status refresh interval")
	fs.DurationVar(&o.statsEvery, "stats-every", 30*time.Second, "counters log interval")
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), "usage: %s -node URL [flags]\nfeeds pending transactions from a sentry into a zilkworm-node's pool\n", fs.Name())
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return o, err
	}
	if o.node == "" {
		return o, fmt.Errorf("-node (zilkworm-node JSON-RPC URL) is required")
	}
	c, err := chainFor(chainName)
	if err != nil {
		return o, fmt.Errorf("-chain %q: %w", chainName, err)
	}
	o.chain = c
	o.cfg.MaxBlobBytes = maxBlobMB << 20
	return o, nil
}

func main() {
	o, err := parseFlags(flag.CommandLine, os.Args[1:])
	if err != nil {
		if err != flag.ErrHelp {
			fmt.Fprintf(os.Stderr, "txfeed: %v\n", err)
			flag.CommandLine.Usage()
			os.Exit(2)
		}
		os.Exit(0)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, o); err != nil && ctx.Err() == nil {
		fmt.Fprintf(os.Stderr, "txfeed: %v\n", err)
		os.Exit(1)
	}
}
