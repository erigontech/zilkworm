package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/erigontech/erigon/cmd/txfeed/feed"
	"github.com/erigontech/erigon/common"
	"github.com/erigontech/erigon/common/crypto"
	"github.com/erigontech/erigon/execution/chain/spec"
	"github.com/erigontech/erigon/execution/rlp"
	"github.com/erigontech/erigon/execution/types"
	"github.com/erigontech/erigon/node/gointerfaces"
	"github.com/erigontech/erigon/node/gointerfaces/sentryproto"
	"github.com/erigontech/erigon/p2p/forkid"
	"github.com/erigontech/erigon/txnprovider/txpool"
	"github.com/holiman/uint256"
	"google.golang.org/grpc"
)

// mockSentry doubles the sentry gRPC API: the test pushes messages; requests are recorded, answered only for peers in answer.
type mockSentry struct {
	sentryproto.UnimplementedSentryServer
	msgs chan *sentryproto.InboundMessage

	mu       sync.Mutex
	statuses int
	last     *sentryproto.StatusData
	requests []string // "peer:count" per request, in arrival order
	answer   map[string]bool
	known    map[[32]byte][]byte // tx hash -> encoded tx
}

func (m *mockSentry) SetStatus(_ context.Context, st *sentryproto.StatusData) (*sentryproto.SetStatusReply, error) {
	m.mu.Lock()
	m.statuses++
	m.last = st
	m.mu.Unlock()
	return &sentryproto.SetStatusReply{}, nil
}

func (m *mockSentry) Messages(_ *sentryproto.MessagesRequest, srv grpc.ServerStreamingServer[sentryproto.InboundMessage]) error {
	for {
		select {
		case msg := <-m.msgs:
			if err := srv.Send(msg); err != nil {
				return err
			}
		case <-srv.Context().Done():
			return nil
		}
	}
}

func (m *mockSentry) SendMessageById(_ context.Context, req *sentryproto.SendMessageByIdRequest) (*sentryproto.SentPeers, error) {
	if req.Data.Id != sentryproto.MessageId_GET_POOLED_TRANSACTIONS_66 {
		return nil, fmt.Errorf("unexpected message %v", req.Data.Id)
	}
	reqID, hashes, _, err := txpool.ParseGetPooledTransactions66(req.Data.Data, 0, nil)
	if err != nil {
		return nil, err
	}
	peer := string(gointerfaces.ConvertH512ToBytes(req.PeerId))
	m.mu.Lock()
	n := len(hashes) / 32
	m.requests = append(m.requests, fmt.Sprintf("%02x:%d", peer[0], n))
	var txs [][]byte
	if m.answer[peer] {
		for i := 0; i < n; i++ {
			var h [32]byte
			copy(h[:], hashes[i*32:])
			if b, ok := m.known[h]; ok {
				txs = append(txs, b)
			}
		}
	}
	m.mu.Unlock()
	if len(txs) > 0 {
		m.msgs <- &sentryproto.InboundMessage{Id: sentryproto.MessageId_POOLED_TRANSACTIONS_66, PeerId: req.PeerId,
			Data: txpool.EncodePooledTransactions66(txs, reqID, nil)}
	}
	return &sentryproto.SentPeers{}, nil
}

func (m *mockSentry) reqs() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]string(nil), m.requests...)
}

// mockNode records the rlp of every posted tx and fails posts while down is set.
type mockNode struct {
	mu   sync.Mutex
	down bool
	got  []string
}

func (n *mockNode) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.down {
		http.Error(w, "down", http.StatusServiceUnavailable)
		return
	}
	b, _ := io.ReadAll(r.Body)
	var req struct {
		Method string `json:"method"`
		Params [][]struct {
			Rlp string `json:"rlp"`
		} `json:"params"`
	}
	if json.Unmarshal(b, &req) != nil || req.Method != "z6m_pendingTransactions" || len(req.Params) != 1 {
		http.Error(w, "bad", http.StatusBadRequest)
		return
	}
	for _, it := range req.Params[0] {
		n.got = append(n.got, it.Rlp)
	}
	fmt.Fprintf(w, `{"jsonrpc":"2.0","id":1,"result":{"accepted":%d,"pending":0}}`, len(req.Params[0]))
}

func (n *mockNode) snapshot() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return append([]string(nil), n.got...)
}

func (n *mockNode) setDown(d bool) { n.mu.Lock(); n.down = d; n.mu.Unlock() }

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		if cond() {
			return
		}
	}
	t.Fatalf("timed out waiting for %s", what)
}

func peerID(b byte) *sentryproto.InboundMessage {
	id := make([]byte, 64)
	for i := range id {
		id[i] = b
	}
	return &sentryproto.InboundMessage{PeerId: gointerfaces.ConvertBytesToH512(id)}
}

// The whole program against doubles of the sentry, the consensus client and the node.
func TestRunAgainstDoubles(t *testing.T) {
	key, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	signer := types.LatestSignerForChainID(uint256.NewInt(1))
	to := common.Address{0x42}
	var encoded [][]byte
	var hashes []common.Hash
	for nonce := uint64(0); nonce < 6; nonce++ {
		tx, err := types.SignTx(&types.DynamicFeeTransaction{
			CommonTx: types.CommonTx{Nonce: nonce, GasLimit: 21000, To: &to},
			ChainID:  *uint256.NewInt(1), TipCap: *uint256.NewInt(1_000_000), FeeCap: *uint256.NewInt(1_000_000),
		}, *signer, key)
		if err != nil {
			t.Fatal(err)
		}
		var buf bytes.Buffer
		if err := tx.MarshalBinary(&buf); err != nil {
			t.Fatal(err)
		}
		encoded = append(encoded, buf.Bytes())
		hashes = append(hashes, tx.Hash())
	}
	// the rlp the node must receive for tx i
	want := func(i int) string { return fmt.Sprintf("0x%x", encoded[i]) }

	ms := &mockSentry{msgs: make(chan *sentryproto.InboundMessage, 64), answer: map[string]bool{}, known: map[[32]byte][]byte{}}
	ms.answer[string(gointerfaces.ConvertH512ToBytes(peerID(0x22).PeerId))] = true // p1 and p3 never answer
	for i, h := range hashes {
		ms.known[h] = encoded[i]
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	gs := grpc.NewServer()
	sentryproto.RegisterSentryServer(gs, ms)
	go gs.Serve(ln)
	defer gs.Stop()

	cl := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `{"data":{"message":{"body":{"execution_payload":{"block_hash":"0x%064x","block_number":"100","timestamp":"1700000000"}}}}}`, 7)
	}))
	defer cl.Close()
	node := &mockNode{}
	ns := httptest.NewServer(node)
	defer ns.Close()

	cfg := feed.DefaultConfig()
	cfg.FlushEvery, cfg.BackoffMin, cfg.BackoffMax, cfg.InflightTTL = 10*time.Millisecond, 20*time.Millisecond, 100*time.Millisecond, 300*time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- run(ctx, options{sentry: ln.Addr().String(), cl: cl.URL, node: ns.URL, chain: mustChain(t, "mainnet"), cfg: cfg,
			postTimeout: time.Second, statusEvery: 50 * time.Millisecond, statsEvery: time.Hour})
	}()

	// gossip: two txs, then the same two again (a repeat is not posted twice)
	gossip := func(idx ...int) {
		var txs [][]byte
		for _, i := range idx {
			txs = append(txs, encoded[i])
		}
		m := peerID(0x11)
		m.Id, m.Data = sentryproto.MessageId_TRANSACTIONS_66, txpool.EncodeTransactions(txs, nil)
		ms.msgs <- m
	}
	gossip(0, 1)
	waitFor(t, "first two txs", func() bool { return len(node.snapshot()) == 2 })
	gossip(0, 1)

	// announcement of tx 2 by p1 (never answers) then p2 (answers): the retry after the TTL goes to p2
	announce := func(from *sentryproto.InboundMessage, hs ...common.Hash) {
		data, err := rlp.EncodeToBytes(hs)
		if err != nil {
			t.Fatal(err)
		}
		from.Id, from.Data = sentryproto.MessageId_NEW_POOLED_TRANSACTION_HASHES_66, data
		ms.msgs <- from
	}
	announce(peerID(0x11), hashes[2])
	announce(peerID(0x22), hashes[2])
	waitFor(t, "tx 2 via the second announcer", func() bool { return len(node.snapshot()) == 3 })
	if got := ms.reqs(); fmt.Sprint(got) != "[11:1 22:1]" {
		t.Fatalf("requests %v", got)
	}

	// 600 unknown hashes in one announcement are requested in chunks, none cut
	var many []common.Hash
	for i := 0; i < 600; i++ {
		many = append(many, common.Hash{0xee, byte(i >> 8), byte(i)})
	}
	announce(peerID(0x33), many...)
	waitFor(t, "chunked requests", func() bool { return len(ms.reqs()) == 5 })
	if got := ms.reqs()[2:]; fmt.Sprint(got) != "[33:256 33:256 33:88]" {
		t.Fatalf("chunks %v", got)
	}

	// the node refuses posts: txs 3 and 4 are held and delivered once, in order, when it is back
	node.setDown(true)
	gossip(3)
	gossip(4)
	time.Sleep(300 * time.Millisecond)
	if n := len(node.snapshot()); n != 3 {
		t.Fatalf("%d txs delivered while the node was down", n)
	}
	node.setDown(false)
	waitFor(t, "txs held through the outage", func() bool { return len(node.snapshot()) == 5 })
	waitFor(t, "status refreshes", func() bool { ms.mu.Lock(); defer ms.mu.Unlock(); return ms.statuses >= 3 })

	time.Sleep(200 * time.Millisecond)
	got := node.snapshot()
	order := []int{0, 1, 2, 3, 4}
	if len(got) != 5 {
		t.Fatalf("delivered %d: %v", len(got), got)
	}
	for k, i := range order {
		if got[k] != want(i) {
			t.Fatalf("delivery %d is not tx %d", k, i)
		}
	}
	cancel()
	select {
	case err := <-done:
		if err != context.Canceled {
			t.Fatalf("run returned %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("run did not stop")
	}
}

func TestFlagsKeepOldDeployCommand(t *testing.T) {
	parse := func(args ...string) (options, error) {
		fs := flag.NewFlagSet("txfeed", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		return parseFlags(fs, args)
	}
	o, err := parse("-sentry", "127.0.0.1:9091", "-cl", "http://127.0.0.1:5053", "-z6m", "http://127.0.0.1:1")
	if err != nil || o.node != "http://127.0.0.1:1" || o.sentry != "127.0.0.1:9091" || o.cl != "http://127.0.0.1:5053" {
		t.Fatalf("old command line: %+v %v", o, err)
	}
	if o.cfg.MaxAge != 90*time.Second || o.cfg.MaxTxs != 20000 || o.cfg.MaxBlobBytes != 64<<20 || o.postTimeout != 2*time.Second || o.cfg.InflightTTL != 5*time.Second {
		t.Fatalf("defaults: %+v", o)
	}
	if o, err = parse("-node", "http://127.0.0.1:2"); err != nil || o.node != "http://127.0.0.1:2" {
		t.Fatalf("-node: %+v %v", o, err)
	}
	if _, err = parse("-sentry", "x"); err == nil {
		t.Fatal("a missing -node must be an error")
	}
	if o.chain.spec.Name != "mainnet" || o.chain.networkID != 1 || o.el != "" {
		t.Fatalf("default chain: %+v", o)
	}
	for _, arg := range []string{"gnosis", "100"} {
		if o, err = parse("-node", "http://127.0.0.1:2", "-chain", arg, "-el", "http://127.0.0.1:3"); err != nil || o.chain.spec.Name != "gnosis" || o.el != "http://127.0.0.1:3" {
			t.Fatalf("-chain %s: %+v %v", arg, o, err)
		}
	}
	for _, arg := range []string{"nochain", "424242"} {
		if _, err = parse("-node", "http://127.0.0.1:2", "-chain", arg); err == nil {
			t.Fatalf("-chain %s must be an error", arg)
		}
	}
}

func mustChain(t *testing.T, name string) chainParams {
	t.Helper()
	c, err := chainFor(name)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// Fork ids are Erigon's own vectors (p2p/forkid/forkid_test.go TestCreation, v3.7.1).
func TestChainStatus(t *testing.T) {
	type at struct {
		number, time uint64
		hash         uint32
		next         uint64
	}
	cases := []struct {
		names     []string
		spec      chainspec.Spec
		genesis   string
		networkID uint64
		chainID   uint64
		td        string
		forks     []at
	}{
		{[]string{"mainnet", "1"}, chainspec.Mainnet, "0xd4e56740f876aef8c010b86a40d5f56745a118d0906a34e69aec8c0db1cb8fa3", 1, 1, "58750003716598352816469", []at{
			{22431084, 1746612311, 0xc376cf8b, 1764798551},
			{30000000, 1900000000, 0x07c9462e, 0},
		}},
		{[]string{"gnosis", "100"}, chainspec.Gnosis, "0x4f1dd23188aab3a76b463e4af801b52b1248ef073c648cbdc4c9333d3da79756", 100, 100, "8626000000000000000000058750000000000000000000", []at{
			{39827053, 1746021825, 0x2f095d4a, 1766419900},
			{45735295, 1776168380, 0xcfca387c, 0},
		}},
		{[]string{"chiado", "10200"}, chainspec.Chiado, "0xada44fd8d2ecab8b08f256af07ad3e777f17fb434f8f8e678b312f576212ba9a", 10200, 10200, "231707791542740786049188744689299064356246512", []at{
			{14642217, 1741254220, 0x8ba51786, 1773653580},
			{20286509, 1773653580, 0x71c457cd, 0},
		}},
	}
	for _, tc := range cases {
		for _, name := range tc.names {
			c := mustChain(t, name)
			if c.spec.Name != tc.spec.Name || c.networkID != tc.networkID || c.spec.Config.ChainID.Uint64() != tc.chainID || c.td.Dec() != tc.td {
				t.Fatalf("%s: name %s network %d chain id %v td %s", name, c.spec.Name, c.networkID, c.spec.Config.ChainID, c.td.Dec())
			}
			for _, f := range tc.forks {
				st := statusFor(c, head{hash: common.Hash{1}, number: f.number, time: f.time})
				genesis := common.Hash(gointerfaces.ConvertH256ToHash(st.ForkData.Genesis))
				if st.NetworkId != tc.networkID || genesis != common.HexToHash(tc.genesis) || genesis != tc.spec.GenesisHash || st.MaxBlockHeight != f.number || st.MaxBlockTime != f.time {
					t.Fatalf("%s: status %+v", name, st)
				}
				if gointerfaces.ConvertH256ToUint256Int(st.TotalDifficulty).Dec() != tc.td {
					t.Fatalf("%s: status td", name)
				}
				id := forkid.NewIDFromForks(st.ForkData.HeightForks, st.ForkData.TimeForks, genesis, f.number, f.time)
				if id.Hash != forkid.ChecksumToBytes(f.hash) || id.Next != f.next {
					t.Fatalf("%s at %d/%d: fork id %x next %d, want %08x next %d", name, f.number, f.time, id.Hash, id.Next, f.hash, f.next)
				}
			}
		}
	}
}

// elHead fails cleanly on a down EL, HTTP errors, RPC errors and bad replies.
func TestELHeadErrors(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := "http://" + ln.Addr().String()
	ln.Close()
	reply := func(code int, body string) string {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(code)
			io.WriteString(w, body)
		}))
		t.Cleanup(s.Close)
		return s.URL
	}
	hc := &http.Client{Timeout: time.Second}
	cases := map[string]string{
		"down":       closed,
		"http 503":   reply(http.StatusServiceUnavailable, `{"jsonrpc":"2.0","id":1,"result":null}`),
		"rpc error":  reply(http.StatusOK, `{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"boom"}}`),
		"null":       reply(http.StatusOK, `{"jsonrpc":"2.0","id":1,"result":null}`),
		"short hash": reply(http.StatusOK, `{"jsonrpc":"2.0","id":1,"result":{"hash":"0x01","number":"0x1","timestamp":"0x1"}}`),
		"bad number": reply(http.StatusOK, fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"result":{"hash":"0x%064x","number":"zz","timestamp":"0x1"}}`, 1)),
	}
	for name, url := range cases {
		if h, err := elHead(hc, url); err == nil {
			t.Fatalf("%s: no error, head %+v", name, h)
		}
	}
	ok := reply(http.StatusOK, fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"result":{"hash":"0x%064x","number":"0x10","timestamp":"0x20"}}`, 5))
	if h, err := elHead(hc, ok); err != nil || h.number != 16 || h.time != 32 || h.hash != (common.Hash{31: 5}) {
		t.Fatalf("good reply: %+v %v", h, err)
	}
}

// Chiado: head from an EL, status for chain 10200, a tx signed for 10200 reaches the node.
func TestRunChiadoFromEL(t *testing.T) {
	key, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	to := common.Address{0x42}
	tx, err := types.SignTx(&types.DynamicFeeTransaction{
		CommonTx: types.CommonTx{Nonce: 0, GasLimit: 21000, To: &to},
		ChainID:  *uint256.NewInt(10200), TipCap: *uint256.NewInt(1_000_000), FeeCap: *uint256.NewInt(1_000_000),
	}, *types.LatestSignerForChainID(uint256.NewInt(10200)), key)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := tx.MarshalBinary(&buf); err != nil {
		t.Fatal(err)
	}

	ms := &mockSentry{msgs: make(chan *sentryproto.InboundMessage, 8), answer: map[string]bool{}, known: map[[32]byte][]byte{}}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	gs := grpc.NewServer()
	sentryproto.RegisterSentryServer(gs, ms)
	go gs.Serve(ln)
	defer gs.Stop()
	el := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if !bytes.Contains(b, []byte(`"eth_getBlockByNumber"`)) {
			http.Error(w, "bad", http.StatusBadRequest)
			return
		}
		fmt.Fprintf(w, `{"jsonrpc":"2.0","id":1,"result":{"hash":"0x%064x","number":"0x172b77b","timestamp":"0x6930e4a0"}}`, 9)
	}))
	defer el.Close()
	node := &mockNode{}
	ns := httptest.NewServer(node)
	defer ns.Close()

	cfg := feed.DefaultConfig()
	cfg.FlushEvery = 10 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go run(ctx, options{sentry: ln.Addr().String(), el: el.URL, cl: "http://127.0.0.1:1", node: ns.URL, chain: mustChain(t, "chiado"),
		cfg: cfg, postTimeout: time.Second, statusEvery: time.Hour, statsEvery: time.Hour})

	waitFor(t, "status", func() bool { ms.mu.Lock(); defer ms.mu.Unlock(); return ms.last != nil })
	ms.mu.Lock()
	st := ms.last
	ms.mu.Unlock()
	if st.NetworkId != 10200 || common.Hash(gointerfaces.ConvertH256ToHash(st.ForkData.Genesis)) != chainspec.Chiado.GenesisHash ||
		st.MaxBlockHeight != 0x172b77b || st.MaxBlockTime != 0x6930e4a0 || common.Hash(gointerfaces.ConvertH256ToHash(st.BestHash)) != (common.Hash{31: 9}) {
		t.Fatalf("status %+v", st)
	}
	m := peerID(0x11)
	m.Id, m.Data = sentryproto.MessageId_TRANSACTIONS_66, txpool.EncodeTransactions([][]byte{buf.Bytes()}, nil)
	ms.msgs <- m
	waitFor(t, "chiado tx", func() bool { return len(node.snapshot()) == 1 })
	if got := node.snapshot()[0]; got != fmt.Sprintf("0x%x", buf.Bytes()) {
		t.Fatalf("posted %s", got)
	}
}
