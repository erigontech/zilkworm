package feed

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

// mockNode stands in for the node's pending-transactions RPC on a loopback port of its own.
// Outage modes: "refuse" closes the listener, "503" answers an error, "hang" never answers.
type mockNode struct {
	mu   sync.Mutex
	addr string
	ln   net.Listener
	srv  *http.Server
	mode string // "" = up
	got  []uint64
	post int
}

func newMockNode(t *testing.T) *mockNode {
	m := &mockNode{}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	m.addr = ln.Addr().String()
	m.serve(ln)
	t.Cleanup(m.stop)
	return m
}

func (m *mockNode) serve(ln net.Listener) {
	m.srv = &http.Server{Handler: http.HandlerFunc(m.handle)}
	m.ln = ln
	go m.srv.Serve(ln)
}

func (m *mockNode) stop() {
	m.mu.Lock()
	srv := m.srv
	m.srv = nil
	m.mu.Unlock()
	if srv != nil { // let requests in progress finish: a refused post is never half processed
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if srv.Shutdown(ctx) != nil {
			srv.Close()
		}
	}
}

func (m *mockNode) handle(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	mode := m.mode
	m.mu.Unlock()
	switch mode {
	case "503":
		http.Error(w, "down", http.StatusServiceUnavailable)
		return
	case "hang":
		<-r.Context().Done()
		return
	}
	b, _ := io.ReadAll(r.Body)
	var req struct {
		Method string `json:"method"`
		Params [][]struct {
			Rlp string `json:"rlp"`
		} `json:"params"`
	}
	if err := json.Unmarshal(b, &req); err != nil || req.Method != rpcMethod || len(req.Params) != 1 {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	m.mu.Lock()
	m.post++
	for _, it := range req.Params[0] {
		raw, err := hex.DecodeString(strings.TrimPrefix(it.Rlp, "0x"))
		if err != nil || len(raw) != 8 {
			continue
		}
		m.got = append(m.got, binary.BigEndian.Uint64(raw))
	}
	m.mu.Unlock()
	fmt.Fprintf(w, `{"jsonrpc":"2.0","id":1,"result":{"accepted":%d,"pending":0}}`, len(req.Params[0]))
}

// setMode starts or ends an outage.
func (m *mockNode) setMode(t *testing.T, mode string) {
	m.mu.Lock()
	wasRefusing := m.srv == nil
	m.mode = mode
	m.mu.Unlock()
	switch {
	case mode == "refuse" && !wasRefusing:
		m.stop()
	case mode != "refuse" && wasRefusing:
		var ln net.Listener
		var err error
		for i := 0; i < 50; i++ { // the port may linger briefly
			if ln, err = net.Listen("tcp", m.addr); err == nil {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		if err != nil {
			t.Fatal(err)
		}
		m.mu.Lock()
		m.serve(ln)
		m.mu.Unlock()
	}
}

func (m *mockNode) delivered() []uint64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]uint64(nil), m.got...)
}

// runOutage feeds rate txs/s for total with the node down for outage from downAt; txs that arrived in it must come once, in order.
func runOutage(t *testing.T, mode string, rate int, downAt, outage, total time.Duration, cfg Config, timeout time.Duration) {
	m := newMockNode(t)
	var logMu sync.Mutex
	var lines []string
	cfg.Logf = func(format string, a ...any) {
		logMu.Lock()
		lines = append(lines, fmt.Sprintf(format, a...))
		logMu.Unlock()
	}
	f := New(cfg, HTTPPoster(&http.Client{Timeout: timeout}, "http://"+m.addr), nil)
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { defer wg.Done(); f.Run(ctx) }()

	// arrival[i] is when tx i was added
	var arrival []time.Time
	start := time.Now()
	tick := 10 * time.Millisecond
	perTick := float64(rate) * tick.Seconds()
	owed, seq := 0.0, uint64(0)
	down, up := false, false
	for now := range time.Tick(tick) {
		el := now.Sub(start)
		if el >= total {
			break
		}
		if !down && el >= downAt {
			m.setMode(t, mode)
			down = true
		}
		if down && !up && el >= downAt+outage {
			m.setMode(t, "")
			up = true
		}
		for owed += perTick; owed >= 1; owed-- {
			n := seq
			seq++
			arrival = append(arrival, time.Now())
			f.Add(hash(n), func() (Submission, bool) {
				var b [8]byte
				binary.BigEndian.PutUint64(b[:], n)
				return Submission{Rlp: "0x" + hex.EncodeToString(b[:])}, true
			})
		}
	}
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) && f.Stats().Buffered > 0 {
		time.Sleep(50 * time.Millisecond)
	}
	cancel()
	wg.Wait()

	got := m.delivered()
	count := map[uint64]int{}
	for i, n := range got {
		count[n]++
		if i > 0 && n <= got[i-1] {
			t.Fatalf("out of order or repeated: %d after %d (position %d)", n, got[i-1], i)
		}
	}
	for n, c := range count {
		if c != 1 {
			t.Fatalf("tx %d delivered %d times", n, c)
		}
	}
	outEnd := start.Add(downAt + outage)
	young, delivered := 0, 0
	for i, at := range arrival {
		if outEnd.Sub(at) < outage && outEnd.Sub(at) >= 0 { // arrived within the outage, younger than its length at its end
			young++
			if count[uint64(i)] == 1 {
				delivered++
			}
		}
	}
	s := f.Stats()
	t.Logf("%s outage %v: %d txs in, %d young at the end of the outage, %d delivered (%.2f%%), buffered_max=%d dropped=%d post_err=%d",
		mode, outage, len(arrival), young, delivered, 100*float64(delivered)/float64(young), s.BufferedMax, s.Dropped, s.PostErr)
	if young == 0 || float64(delivered) < 0.99*float64(young) {
		t.Fatalf("delivered %d of %d txs younger than the outage length", delivered, young)
	}
	if s.Dropped != 0 || s.Outages != 1 || s.Received != uint64(len(arrival)) {
		t.Fatalf("stats %+v", s)
	}
	logMu.Lock()
	defer logMu.Unlock()
	if len(lines) != 1 || !strings.HasPrefix(lines[0], "outage start=") {
		t.Fatalf("want exactly one outage line, got %q", lines)
	}
	t.Log(lines[0])
}

func scaledCfg() Config {
	c := DefaultConfig()
	c.MaxAge = 9 * time.Second
	return c
}

// A tenth of the real timeline: 6 s outage against a 9 s age cap, all three failure modes.
func TestOutageScaled(t *testing.T) {
	for _, mode := range []string{"refuse", "503", "hang"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			timeout := 2 * time.Second
			if mode == "hang" {
				timeout = 300 * time.Millisecond
			}
			runOutage(t, mode, 200, time.Second, 6*time.Second, 9*time.Second, scaledCfg(), timeout)
		})
	}
}

// The real timeline: posts refused for 60 s against the 90 s age cap, 200 txs/s (12k in the outage, under the 20k cap).
func TestOutage60s(t *testing.T) {
	if testing.Short() {
		t.Skip("takes about 80 s")
	}
	t.Parallel()
	runOutage(t, "refuse", 200, 5*time.Second, 60*time.Second, 75*time.Second, DefaultConfig(), 2*time.Second)
}
