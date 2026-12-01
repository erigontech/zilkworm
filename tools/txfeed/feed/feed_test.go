package feed

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func newClock() *clock { return &clock{t: time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)} }
func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}
func (c *clock) Advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func hash(n uint64) Hash {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], n)
	return sha256.Sum256(b[:])
}

func sub(n uint64) Submission { return Submission{Rlp: fmt.Sprintf("0x%016x", n)} }

func add(f *Feeder, n uint64) bool {
	return f.Add(hash(n), func() (Submission, bool) { return sub(n), true })
}

func blobSub(n uint64, blobLen int) Submission {
	return Submission{Rlp: fmt.Sprintf("0x%016x", n), Blobs: []string{strings.Repeat("a", blobLen)}}
}

// recorder is a Poster that fails while down is set and records what it was given.
type recorder struct {
	mu    sync.Mutex
	down  bool
	calls int
	got   []string
}

func (r *recorder) post(_ context.Context, b []Submission) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls++
	if r.down {
		return 0, errors.New("connection refused")
	}
	for _, s := range b {
		r.got = append(r.got, s.Rlp)
	}
	return len(b), nil
}

func (r *recorder) setDown(d bool) { r.mu.Lock(); r.down = d; r.mu.Unlock() }
func (r *recorder) count() (calls, got int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.calls, len(r.got)
}

func testFeeder(c *clock, cfg Config, p Poster, rq Requester) (*Feeder, *[]string) {
	var mu sync.Mutex
	var lines []string
	cfg.Now = c.Now
	cfg.Logf = func(format string, a ...any) {
		mu.Lock()
		lines = append(lines, fmt.Sprintf(format, a...))
		mu.Unlock()
	}
	return New(cfg, p, rq), &lines
}

func TestSeenGenerations(t *testing.T) {
	s := NewSeen(3)
	for n := uint64(0); n < 3; n++ {
		s.Add(hash(n))
	}
	s.Add(hash(3)) // rotates: {0,1,2} become the old generation
	for n := uint64(0); n <= 3; n++ {
		if !s.Has(hash(n)) {
			t.Fatalf("hash %d lost after one rotation", n)
		}
	}
	s.Add(hash(4))
	s.Add(hash(5)) // current {3,4,5}
	if !s.Has(hash(0)) {
		t.Fatal("old generation dropped before the next rotation")
	}
	s.Add(hash(6)) // second rotation drops {0,1,2}
	for n := uint64(0); n < 3; n++ {
		if s.Has(hash(n)) {
			t.Fatalf("hash %d should be gone after two rotations", n)
		}
	}
	for n := uint64(3); n <= 6; n++ {
		if !s.Has(hash(n)) {
			t.Fatalf("hash %d lost", n)
		}
	}
	if s.Len() > 6 {
		t.Fatalf("len %d exceeds two generations", s.Len())
	}
}

func TestSeenKeepsAtLeastOneGeneration(t *testing.T) {
	s := NewSeen(100)
	for n := uint64(0); n < 10000; n++ {
		s.Add(hash(n))
		if n >= 100 && !s.Has(hash(n-99)) {
			t.Fatalf("hash %d forgotten after fewer than gen inserts (at %d)", n-99, n)
		}
		if s.Len() > 200 {
			t.Fatalf("len %d > 2*gen", s.Len())
		}
	}
}

func TestRingCountCapDropsOldest(t *testing.T) {
	c := newClock()
	f, _ := testFeeder(c, Config{MaxTxs: 5}, (&recorder{}).post, nil)
	for n := uint64(0); n < 8; n++ {
		add(f, n)
	}
	s := f.Stats()
	if s.Buffered != 5 || s.DroppedFull != 3 || s.Dropped != 3 || s.BufferedMax != 5 {
		t.Fatalf("stats %+v", s)
	}
	if f.ring.Has(hash(2)) || !f.ring.Has(hash(3)) || !f.ring.Has(hash(7)) {
		t.Fatal("the oldest three should be gone, the newest five kept")
	}
}

func TestRingAgeExpiry(t *testing.T) {
	c := newClock()
	rec := &recorder{down: true}
	f, _ := testFeeder(c, Config{MaxAge: 90 * time.Second}, rec.post, nil)
	add(f, 1)
	c.Advance(60 * time.Second)
	add(f, 2)
	c.Advance(30 * time.Second) // tx 1 is exactly 90 s old: kept
	f.Flush(context.Background())
	if s := f.Stats(); s.Buffered != 2 || s.DroppedAge != 0 {
		t.Fatalf("at 90 s: %+v", s)
	}
	c.Advance(time.Second) // tx 1 is 91 s old
	f.Flush(context.Background())
	if s := f.Stats(); s.Buffered != 1 || s.DroppedAge != 1 || f.ring.Has(hash(1)) {
		t.Fatalf("at 91 s: %+v", s)
	}
}

func TestRingBlobCap(t *testing.T) {
	r := NewRing(time.Minute, 100, 1000)
	now := time.Now()
	push := func(n uint64, blob int) (bool, Drops) {
		if blob == 0 {
			return r.Push(hash(n), sub(n), now)
		}
		return r.Push(hash(n), blobSub(n, blob), now)
	}
	push(1, 400)
	push(2, 0) // a plain tx between the blob txs
	push(3, 400)
	if added, d := push(4, 400); !added || d.Blob != 1 {
		t.Fatalf("fourth blob tx: added=%v drops=%+v", added, d)
	}
	if r.Has(hash(1)) || !r.Has(hash(2)) || !r.Has(hash(3)) || !r.Has(hash(4)) {
		t.Fatal("the oldest blob carrier goes first and plain txs stay")
	}
	if added, d := push(5, 1001); added || d.Blob != 1 {
		t.Fatalf("a tx over the whole cap is dropped alone: added=%v drops=%+v", added, d)
	}
	if r.blob != 800 {
		t.Fatalf("blob bytes %d", r.blob)
	}
}

func TestRingBusyEntriesSurvive(t *testing.T) {
	r := NewRing(10*time.Second, 2, 1<<20)
	t0 := time.Now()
	r.Push(hash(1), sub(1), t0)
	r.Push(hash(2), sub(2), t0)
	batch := r.Take(1, 1<<20)
	if len(batch) != 1 || batch[0].hash != hash(1) {
		t.Fatal("take should return the oldest")
	}
	if n := r.Expire(t0.Add(time.Minute)); n != 1 || !r.Has(hash(1)) {
		t.Fatalf("expire dropped %d; the busy tx must stay", n)
	}
	if added, d := r.Push(hash(3), sub(3), t0.Add(time.Minute)); !added || d.Full != 0 {
		t.Fatalf("push: %v %+v", added, d)
	}
	r.Push(hash(4), sub(4), t0.Add(time.Minute)) // over the cap: evicts 3, not busy 1
	if !r.Has(hash(1)) || r.Has(hash(3)) || !r.Has(hash(4)) {
		t.Fatal("busy tx evicted or wrong victim")
	}
	r.Release(batch, true)
	if r.Has(hash(1)) {
		t.Fatal("release with remove")
	}
}

func TestRingTakeBatchLimits(t *testing.T) {
	r := NewRing(time.Minute, 100, 1<<20)
	now := time.Now()
	for n := uint64(0); n < 10; n++ {
		r.Push(hash(n), sub(n), now)
	}
	b := r.Take(4, 1<<20)
	if len(b) != 4 || b[0].hash != hash(0) || b[3].hash != hash(3) {
		t.Fatal("count limit and order")
	}
	r.Release(b, false)
	b = r.Take(100, 18*3) // each entry is 18 bytes
	if len(b) != 3 {
		t.Fatalf("byte limit gave %d", len(b))
	}
	r.Release(b, false)
	if b = r.Take(100, 1); len(b) != 1 {
		t.Fatalf("a single tx over the limit still goes alone, got %d", len(b))
	}
}

func TestRetryWithBackoffKeepsHashesRetryable(t *testing.T) {
	c := newClock()
	rec := &recorder{down: true}
	f, lines := testFeeder(c, Config{BackoffMin: 200 * time.Millisecond, BackoffMax: time.Second}, rec.post, nil)
	for n := uint64(0); n < 3; n++ {
		add(f, n)
	}
	ctx := context.Background()
	f.Flush(ctx)
	if calls, _ := rec.count(); calls != 1 {
		t.Fatalf("first attempt: %d calls", calls)
	}
	if add(f, 0) {
		t.Fatal("a buffered hash is a duplicate")
	}
	// the wait after failure k is 200, 400, 800, 1000, 1000 ms
	for i, wait := range []time.Duration{200, 400, 800, 1000, 1000} {
		wait *= time.Millisecond
		c.Advance(wait - time.Millisecond)
		f.Flush(ctx)
		if calls, _ := rec.count(); calls != i+1 {
			t.Fatalf("retry %d came early: %d calls", i, calls)
		}
		c.Advance(time.Millisecond)
		f.Flush(ctx)
		if calls, _ := rec.count(); calls != i+2 {
			t.Fatalf("retry %d missing: %d calls", i, calls)
		}
	}
	if f.seen.Has(hash(0)) {
		t.Fatal("hashes must not be seen before a post succeeds")
	}
	if len(*lines) != 0 {
		t.Fatalf("no log line before the outage ends: %v", *lines)
	}
	rec.setDown(false)
	c.Advance(time.Second)
	f.Flush(ctx)
	if _, got := rec.count(); got != 3 {
		t.Fatalf("delivered %d of 3", got)
	}
	if !f.seen.Has(hash(0)) || add(f, 0) {
		t.Fatal("hashes are seen once posted")
	}
	s := f.Stats()
	if s.Posted != 3 || s.PostErr != 6 || s.Outages != 1 || s.Buffered != 0 || !s.OutageSince.IsZero() {
		t.Fatalf("stats %+v", s)
	}
	if len(*lines) != 1 {
		t.Fatalf("want one outage line, got %v", *lines)
	}
	l := (*lines)[0]
	for _, w := range []string{"outage start=2026-12-01T10:00:00.000Z", "end=2026-12-01T10:00:04.400Z", "dur=4.4s", "attempts=6", "arrived=0", "buffered=3", "dropped=0", `err="connection refused"`} {
		if !strings.Contains(l, w) {
			t.Fatalf("outage line %q lacks %q", l, w)
		}
	}
}

func TestDroppedHashesStayRetryable(t *testing.T) {
	c := newClock()
	rec := &recorder{down: true}
	f, _ := testFeeder(c, Config{MaxAge: 10 * time.Second}, rec.post, nil)
	add(f, 1)
	c.Advance(11 * time.Second)
	f.Flush(context.Background())
	if f.Stats().DroppedAge != 1 {
		t.Fatal("tx 1 should have expired")
	}
	if !add(f, 1) {
		t.Fatal("an expired, never-posted hash must be addable again")
	}
}

func TestOutageLineCountsArrivalsAndDrops(t *testing.T) {
	c := newClock()
	rec := &recorder{down: true}
	f, lines := testFeeder(c, Config{MaxTxs: 4}, rec.post, nil)
	ctx := context.Background()
	add(f, 0)
	f.Flush(ctx) // outage starts; 1 tx buffered before it
	for n := uint64(1); n <= 6; n++ {
		add(f, n) // 6 arrivals, cap 4: 3 dropped
	}
	c.Advance(3 * time.Second)
	rec.setDown(false)
	f.Flush(ctx)
	if len(*lines) != 1 {
		t.Fatalf("lines %v", *lines)
	}
	for _, w := range []string{"attempts=1", "arrived=6", "buffered=4", "dropped=3", "dur=3s"} {
		if !strings.Contains((*lines)[0], w) {
			t.Fatalf("%q lacks %q", (*lines)[0], w)
		}
	}
	s := f.Stats()
	if s.Received != 7 || s.Posted != 4 || s.Dropped != 3 || s.Buffered != 0 || s.Received != s.Posted+s.Dropped+uint64(s.Buffered) {
		t.Fatalf("counter invariant: %+v", s)
	}
}

func TestOrderAndBatches(t *testing.T) {
	c := newClock()
	rec := &recorder{}
	f, _ := testFeeder(c, Config{Batch: 7}, rec.post, nil)
	for n := uint64(0); n < 50; n++ {
		add(f, n)
	}
	f.Flush(context.Background())
	if calls, got := rec.count(); calls != 8 || got != 50 {
		t.Fatalf("calls %d got %d", calls, got)
	}
	for i, r := range rec.got {
		if r != sub(uint64(i)).Rlp {
			t.Fatalf("out of order at %d: %s", i, r)
		}
	}
}

func TestInflightExpiryRetriesAnotherAnnouncer(t *testing.T) {
	c := newClock()
	var mu sync.Mutex
	var reqs []string
	rq := func(peer string, hs []Hash) error {
		mu.Lock()
		defer mu.Unlock()
		reqs = append(reqs, fmt.Sprintf("%s:%d", peer, len(hs)))
		return nil
	}
	f, _ := testFeeder(c, Config{}, (&recorder{}).post, rq)
	f.Announce("p1", []Hash{hash(1), hash(2)})
	f.Announce("p2", []Hash{hash(1), hash(2), hash(3)}) // 1 and 2 are in flight: p2 becomes an alternate
	f.Announce("p1", []Hash{hash(1)})                   // the peer already asked is not an alternate
	if fmt.Sprint(reqs) != "[p1:2 p2:1]" {
		t.Fatalf("requests %v", reqs)
	}
	c.Advance(4900 * time.Millisecond)
	f.Sweep()
	if len(reqs) != 2 {
		t.Fatal("retry before the 5 s expiry")
	}
	// tx 2 arrives meanwhile
	add(f, 2)
	c.Advance(200 * time.Millisecond)
	f.Sweep()
	if fmt.Sprint(reqs) != "[p1:2 p2:1 p2:1]" { // 1 goes to p2; 3 has no alternate; 2 arrived
		t.Fatalf("requests after expiry %v", reqs)
	}
	s := f.Stats()
	if s.Retried != 1 || s.Expired != 1 || s.Requested != 4 || s.Inflight != 1 {
		t.Fatalf("stats %+v", s)
	}
	// the retry expires too; no alternate is left, so the hash is forgotten and can be requested again
	c.Advance(5 * time.Second)
	f.Sweep()
	if f.Stats().Inflight != 0 || f.Stats().Expired != 2 {
		t.Fatalf("stats %+v", f.Stats())
	}
	f.Announce("p3", []Hash{hash(1)})
	if reqs[len(reqs)-1] != "p3:1" {
		t.Fatalf("requests %v", reqs)
	}
}

func TestAnnounceSkipsKnownAndChunks(t *testing.T) {
	c := newClock()
	var sizes []int
	rq := func(_ string, hs []Hash) error { sizes = append(sizes, len(hs)); return nil }
	f, _ := testFeeder(c, Config{}, (&recorder{}).post, rq)
	add(f, 0) // buffered: skipped
	hs := make([]Hash, 600)
	for i := range hs {
		hs[i] = hash(uint64(i))
	}
	f.Announce("p", hs)
	if fmt.Sprint(sizes) != "[256 256 87]" {
		t.Fatalf("chunks %v", sizes)
	}
	f.Announce("p", hs) // all known or in flight: no request
	if len(sizes) != 3 {
		t.Fatalf("re-announce requested again: %v", sizes)
	}
	if s := f.Stats(); s.Requested != 599 {
		t.Fatalf("requested %d", s.Requested)
	}
}

func TestInflightCapAndRequestError(t *testing.T) {
	c := newClock()
	fail := true
	rq := func(string, []Hash) error {
		if fail {
			return errors.New("send")
		}
		return nil
	}
	f, _ := testFeeder(c, Config{MaxInflight: 2}, (&recorder{}).post, rq)
	f.Announce("p1", []Hash{hash(1), hash(2), hash(3)})
	s := f.Stats()
	if s.Inflight != 2 || s.ReqErr != 1 || s.Requested != 0 {
		t.Fatalf("stats %+v", s)
	}
	f.Announce("p2", []Hash{hash(1)}) // alternate for a failed send
	fail = false
	c.Advance(6 * time.Second)
	f.Sweep()
	if s := f.Stats(); s.Retried != 1 || s.Requested != 1 || s.Expired != 1 {
		t.Fatalf("stats %+v", s)
	}
}

func TestHTTPPosterTimeoutAndErrors(t *testing.T) {
	var mode string
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch mode {
		case "hang":
			select {
			case <-release:
			case <-r.Context().Done():
			}
		case "503":
			http.Error(w, "down", 503)
		case "rpcerr":
			fmt.Fprint(w, `{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"no txpool"}}`)
		default:
			fmt.Fprint(w, `{"jsonrpc":"2.0","id":1,"result":{"accepted":2,"pending":9}}`)
		}
	}))
	defer srv.Close()
	defer close(release)
	p := HTTPPoster(&http.Client{Timeout: 150 * time.Millisecond}, srv.URL)
	ctx := context.Background()
	batch := []Submission{sub(1), sub(2)}
	mode = ""
	if n, err := p(ctx, batch); err != nil || n != 2 {
		t.Fatalf("ok: %d %v", n, err)
	}
	for _, m := range []string{"503", "rpcerr"} {
		mode = m
		if _, err := p(ctx, batch); err == nil {
			t.Fatalf("%s: want an error", m)
		}
	}
	mode = "hang"
	t0 := time.Now()
	if _, err := p(ctx, batch); err == nil || time.Since(t0) > 2*time.Second {
		t.Fatalf("hang: err=%v after %v", err, time.Since(t0))
	}
}

func TestStatsLineHasTimestampedFields(t *testing.T) {
	c := newClock()
	f, lines := testFeeder(c, Config{}, (&recorder{}).post, nil)
	add(f, 1)
	f.LogStats()
	l := (*lines)[0]
	for _, w := range []string{"received=1", "requested=0", "posted=0", "dropped=0", "buffered=1", "buffered_max=1"} {
		if !strings.Contains(l, w) {
			t.Fatalf("%q lacks %q", l, w)
		}
	}
	if !strings.HasPrefix(Stamp(c.Now())+" ", "2026-12-01T10:00:00.000Z ") {
		t.Fatal("stamp format")
	}
}
