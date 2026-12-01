package feed

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"sync"
	"time"
)

// Poster delivers a batch to the node and returns how many txs it accepted; an error means none were taken.
type Poster func(ctx context.Context, batch []Submission) (accepted int, err error)

// Requester asks a peer for the txs behind announced hashes.
type Requester func(peer string, hashes []Hash) error

// Config holds the tunables; DefaultConfig has the production values.
type Config struct {
	MaxAge       time.Duration // a buffered tx older than this is dropped
	MaxTxs       int           // buffered tx cap
	MaxBlobBytes int           // buffered blob, commitment and proof bytes cap
	Batch        int           // txs per post
	BatchBytes   int           // soft byte cap per post
	FlushEvery   time.Duration // flush tick
	BackoffMin   time.Duration // wait after the first failed post
	BackoffMax   time.Duration // backoff ceiling
	InflightTTL  time.Duration // a request unanswered for this long goes to another announcer
	MaxInflight  int           // requested hashes tracked at once
	Chunk        int           // hashes per request message
	SeenGen      int           // hashes per seen generation
	Now          func() time.Time
	Logf         func(format string, args ...any)
}

// DefaultConfig returns the production settings.
func DefaultConfig() Config {
	return Config{
		MaxAge: 90 * time.Second, MaxTxs: 20000, MaxBlobBytes: 64 << 20,
		Batch: 256, BatchBytes: 4 << 20, FlushEvery: 200 * time.Millisecond,
		BackoffMin: 200 * time.Millisecond, BackoffMax: 2 * time.Second,
		InflightTTL: 5 * time.Second, MaxInflight: 50000, Chunk: 256, SeenGen: 150000,
	}
}

// Stats are cumulative counters plus current sizes.
type Stats struct {
	Requested, Retried, Expired, ReqErr  uint64 // hashes asked for, re-asked of another announcer, given up on, failed sends
	Received, Dup                        uint64 // unique txs buffered, repeats skipped
	Posted, Accepted                     uint64 // txs in successful posts, txs the node took
	Dropped                              uint64 // received but never posted: DroppedAge + DroppedFull + DroppedBlob
	DroppedAge, DroppedFull, DroppedBlob uint64
	PostErr, Outages                     uint64
	Buffered, BufferedMax                int
	Inflight, SeenLen                    int
	OutageSince                          time.Time // zero unless posts are failing now
}

type inflight struct {
	peer     string
	deadline time.Time
	alts     []string // announcers not asked yet
	asked    []string
}

const maxAnnouncers = 16

func (in *inflight) addAlt(p string) {
	if p == in.peer || len(in.alts)+len(in.asked) >= maxAnnouncers {
		return
	}
	for _, x := range in.alts {
		if x == p {
			return
		}
	}
	for _, x := range in.asked {
		if x == p {
			return
		}
	}
	in.alts = append(in.alts, p)
}

type outage struct {
	active         bool
	start          time.Time
	attempts       int
	err            string
	recv0, dropped uint64
}

// Feeder buffers received txs, posts them in order with retry, and tracks requested hashes.
type Feeder struct {
	cfg  Config
	post Poster
	req  Requester

	mu      sync.Mutex
	seen    *Seen
	ring    *Ring
	inf     map[Hash]*inflight
	st      Stats
	out     outage
	backoff time.Duration
	nextTry time.Time
}

// New returns a feeder; req may be nil if Announce is never used.
func New(cfg Config, post Poster, req Requester) *Feeder {
	d := DefaultConfig()
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Logf == nil {
		cfg.Logf = Logf
	}
	// zero fields fall back to the defaults
	if cfg.MaxAge <= 0 {
		cfg.MaxAge = d.MaxAge
	}
	if cfg.MaxTxs <= 0 {
		cfg.MaxTxs = d.MaxTxs
	}
	if cfg.MaxBlobBytes <= 0 {
		cfg.MaxBlobBytes = d.MaxBlobBytes
	}
	if cfg.Batch <= 0 {
		cfg.Batch = d.Batch
	}
	if cfg.BatchBytes <= 0 {
		cfg.BatchBytes = d.BatchBytes
	}
	if cfg.FlushEvery <= 0 {
		cfg.FlushEvery = d.FlushEvery
	}
	if cfg.BackoffMin <= 0 {
		cfg.BackoffMin = d.BackoffMin
	}
	if cfg.BackoffMax < cfg.BackoffMin {
		cfg.BackoffMax = cfg.BackoffMin
	}
	if cfg.InflightTTL <= 0 {
		cfg.InflightTTL = d.InflightTTL
	}
	if cfg.MaxInflight <= 0 {
		cfg.MaxInflight = d.MaxInflight
	}
	if cfg.Chunk <= 0 {
		cfg.Chunk = d.Chunk
	}
	if cfg.SeenGen <= 0 {
		cfg.SeenGen = d.SeenGen
	}
	return &Feeder{cfg: cfg, post: post, req: req, seen: NewSeen(cfg.SeenGen),
		ring: NewRing(cfg.MaxAge, cfg.MaxTxs, cfg.MaxBlobBytes), inf: make(map[Hash]*inflight), backoff: cfg.BackoffMin}
}

// Stamp formats t for log lines.
func Stamp(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000Z") }

// Logf writes a timestamped line to stdout.
func Logf(format string, args ...any) {
	fmt.Fprintf(os.Stdout, Stamp(time.Now())+" "+format+"\n", args...)
}

func (f *Feeder) known(h Hash) bool { return f.seen.Has(h) || f.ring.Has(h) }

func (f *Feeder) drop(d Drops) {
	f.st.DroppedAge += uint64(d.Age)
	f.st.DroppedFull += uint64(d.Full)
	f.st.DroppedBlob += uint64(d.Blob)
	f.st.Dropped += uint64(d.total())
}

// Add buffers a tx unless its hash is buffered or posted (build runs only for a new hash); a dropped tx can be added again.
func (f *Feeder) Add(h Hash, build func() (Submission, bool)) bool {
	f.mu.Lock()
	if f.known(h) {
		f.st.Dup++
		f.mu.Unlock()
		return false
	}
	f.mu.Unlock()
	sub, ok := build()
	if !ok {
		return false
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.known(h) {
		f.st.Dup++
		return false
	}
	delete(f.inf, h)
	f.st.Received++
	added, d := f.ring.Push(h, sub, f.cfg.Now())
	f.drop(d)
	if n := f.ring.Len(); n > f.st.BufferedMax {
		f.st.BufferedMax = n
	}
	return added
}

// Announce requests the announced txs that are not known yet, in chunks, and remembers who else announced them.
func (f *Feeder) Announce(peer string, hashes []Hash) {
	now := f.cfg.Now()
	var want []Hash
	f.mu.Lock()
	for _, h := range hashes {
		if f.known(h) {
			continue
		}
		if in := f.inf[h]; in != nil {
			in.addAlt(peer)
			continue
		}
		if len(f.inf) >= f.cfg.MaxInflight {
			continue
		}
		f.inf[h] = &inflight{peer: peer, deadline: now.Add(f.cfg.InflightTTL)}
		want = append(want, h)
	}
	f.mu.Unlock()
	f.request(peer, want)
}

func (f *Feeder) request(peer string, hashes []Hash) {
	for i := 0; i < len(hashes); i += f.cfg.Chunk {
		j := min(i+f.cfg.Chunk, len(hashes))
		err := f.req(peer, hashes[i:j])
		f.mu.Lock()
		if err != nil {
			f.st.ReqErr++
		} else {
			f.st.Requested += uint64(j - i)
		}
		f.mu.Unlock()
	}
}

// Sweep re-requests hashes unanswered past the TTL from another announcer, and forgets those with none left.
func (f *Feeder) Sweep() {
	now := f.cfg.Now()
	by := map[string][]Hash{}
	f.mu.Lock()
	for h, in := range f.inf {
		if now.Before(in.deadline) {
			continue
		}
		if len(in.alts) == 0 {
			delete(f.inf, h)
			f.st.Expired++
			continue
		}
		in.asked = append(in.asked, in.peer)
		in.peer, in.alts = in.alts[0], in.alts[1:]
		in.deadline = now.Add(f.cfg.InflightTTL)
		by[in.peer] = append(by[in.peer], h)
		f.st.Retried++
	}
	f.mu.Unlock()
	peers := make([]string, 0, len(by))
	for p := range by {
		peers = append(peers, p)
	}
	sort.Strings(peers)
	for _, p := range peers {
		hs := by[p]
		sort.Slice(hs, func(i, j int) bool { return bytes.Compare(hs[i][:], hs[j][:]) < 0 })
		f.request(p, hs)
	}
}

// Flush expires old txs, then posts batches in order until the buffer is empty, a post fails (backoff) or ctx ends.
func (f *Feeder) Flush(ctx context.Context) {
	f.mu.Lock()
	f.drop(Drops{Age: f.ring.Expire(f.cfg.Now())})
	f.mu.Unlock()
	for ctx.Err() == nil {
		f.mu.Lock()
		if f.cfg.Now().Before(f.nextTry) {
			f.mu.Unlock()
			return
		}
		batch := f.ring.Take(f.cfg.Batch, f.cfg.BatchBytes)
		f.mu.Unlock()
		if len(batch) == 0 {
			return
		}
		subs := make([]Submission, len(batch))
		for i, e := range batch {
			subs[i] = e.sub
		}
		acc, err := f.post(ctx, subs)
		if err != nil {
			f.failed(batch, err)
			return
		}
		f.done(batch, acc)
	}
}

func (f *Feeder) failed(batch []*entry, err error) {
	now := f.cfg.Now()
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ring.Release(batch, false)
	f.st.PostErr++
	if !f.out.active {
		f.out = outage{active: true, start: now, recv0: f.st.Received, dropped: f.st.Dropped}
		f.st.Outages++
	}
	f.out.attempts++
	f.out.err = err.Error()
	f.nextTry = now.Add(f.backoff)
	f.backoff = min(2*f.backoff, f.cfg.BackoffMax)
}

func (f *Feeder) done(batch []*entry, accepted int) {
	now := f.cfg.Now()
	f.mu.Lock()
	held := f.ring.Len() // the backlog this post starts to clear
	for _, e := range batch {
		f.seen.Add(e.hash)
	}
	f.ring.Release(batch, true)
	f.st.Posted += uint64(len(batch))
	f.st.Accepted += uint64(accepted)
	f.backoff, f.nextTry = f.cfg.BackoffMin, time.Time{}
	var line string
	if f.out.active {
		o := f.out
		f.out = outage{}
		line = fmt.Sprintf("outage start=%s end=%s dur=%s attempts=%d arrived=%d buffered=%d dropped=%d err=%q",
			Stamp(o.start), Stamp(now), now.Sub(o.start).Round(time.Millisecond), o.attempts,
			f.st.Received-o.recv0, held, f.st.Dropped-o.dropped, o.err)
	}
	f.mu.Unlock()
	if line != "" {
		f.cfg.Logf("%s", line)
	}
}

// Run flushes every FlushEvery until ctx ends.
func (f *Feeder) Run(ctx context.Context) {
	t := time.NewTicker(f.cfg.FlushEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			f.Flush(ctx)
		}
	}
}

// RunSweeper sweeps the in-flight requests twice a second until ctx ends.
func (f *Feeder) RunSweeper(ctx context.Context) {
	t := time.NewTicker(500 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			f.Sweep()
		}
	}
}

// Stats returns a snapshot.
func (f *Feeder) Stats() Stats {
	f.mu.Lock()
	defer f.mu.Unlock()
	s := f.st
	s.Buffered, s.Inflight, s.SeenLen = f.ring.Len(), len(f.inf), f.seen.Len()
	if f.out.active {
		s.OutageSince = f.out.start
	}
	return s
}

// LogStats writes the counters as one log line.
func (f *Feeder) LogStats() {
	s := f.Stats()
	o := ""
	if !s.OutageSince.IsZero() {
		o = " outage_since=" + Stamp(s.OutageSince)
	}
	f.cfg.Logf("received=%d requested=%d posted=%d accepted=%d dropped=%d (age=%d full=%d blob=%d) buffered=%d buffered_max=%d dup=%d retried=%d expired=%d req_err=%d post_err=%d outages=%d inflight=%d seen=%d%s",
		s.Received, s.Requested, s.Posted, s.Accepted, s.Dropped, s.DroppedAge, s.DroppedFull, s.DroppedBlob,
		s.Buffered, s.BufferedMax, s.Dup, s.Retried, s.Expired, s.ReqErr, s.PostErr, s.Outages, s.Inflight, s.SeenLen, o)
}

// rpcMethod is the node's pending-transactions RPC (its wire name, kept as is).
const rpcMethod = "z6m_pendingTransactions"

// HTTPPoster posts batches as JSON-RPC to url; the client's Timeout bounds each post.
func HTTPPoster(client *http.Client, url string) Poster {
	return func(ctx context.Context, batch []Submission) (int, error) {
		body, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": rpcMethod, "params": []any{batch}})
		if err != nil {
			return 0, err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
		if err != nil {
			return 0, err
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			return 0, err
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		if err != nil {
			return 0, err
		}
		if resp.StatusCode/100 != 2 {
			return 0, fmt.Errorf("http %d", resp.StatusCode)
		}
		var r struct {
			Result struct {
				Accepted int `json:"accepted"`
			} `json:"result"`
			Error *struct {
				Code    int    `json:"code"`
				Message string `json:"message"`
			} `json:"error"`
		}
		if err := json.Unmarshal(b, &r); err != nil {
			return 0, fmt.Errorf("bad reply: %w", err)
		}
		if r.Error != nil {
			return 0, fmt.Errorf("rpc error %d: %s", r.Error.Code, r.Error.Message)
		}
		return r.Result.Accepted, nil
	}
}
