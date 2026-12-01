package feed

import (
	"container/list"
	"time"
)

// Submission is one transaction in the node's pending-transactions RPC; blobs travel with it.
type Submission struct {
	Rlp         string   `json:"rlp"`
	Blobs       []string `json:"blobs,omitempty"`
	Commitments []string `json:"commitments,omitempty"`
	Proofs      []string `json:"proofs,omitempty"`
}

func blobBytes(s Submission) int {
	n := 0
	for _, l := range [][]string{s.Blobs, s.Commitments, s.Proofs} {
		for _, x := range l {
			n += len(x)
		}
	}
	return n
}

type entry struct {
	hash Hash
	sub  Submission
	size int // encoded bytes
	blob int // blob, commitment and proof bytes
	at   time.Time
	busy bool // in a batch being posted: never evicted
	el   *list.Element
}

// Drops counts txs a ring operation threw away, by reason.
type Drops struct{ Age, Full, Blob int }

func (d Drops) total() int { return d.Age + d.Full + d.Blob }

// Ring is a FIFO of txs bounded by age, count and blob bytes. Not safe for concurrent use.
type Ring struct {
	maxAge  time.Duration
	maxTxs  int
	maxBlob int
	blob    int
	l       *list.List // front is the oldest
	idx     map[Hash]*entry
}

// NewRing returns a ring that holds at most maxTxs txs, maxBlob blob bytes, each for at most maxAge.
func NewRing(maxAge time.Duration, maxTxs, maxBlob int) *Ring {
	return &Ring{maxAge: maxAge, maxTxs: maxTxs, maxBlob: maxBlob, l: list.New(), idx: make(map[Hash]*entry)}
}

// Len is the number of buffered txs.
func (r *Ring) Len() int { return r.l.Len() }

// Has reports whether h is buffered.
func (r *Ring) Has(h Hash) bool { _, ok := r.idx[h]; return ok }

func (r *Ring) remove(e *entry) {
	r.l.Remove(e.el)
	delete(r.idx, e.hash)
	r.blob -= e.blob
}

// evict removes the oldest idle entry that match accepts; false if there is none.
func (r *Ring) evict(match func(*entry) bool) bool {
	for el := r.l.Front(); el != nil; el = el.Next() {
		if e := el.Value.(*entry); !e.busy && match(e) {
			r.remove(e)
			return true
		}
	}
	return false
}

// Expire drops idle entries older than the max age; entries are in arrival order.
func (r *Ring) Expire(now time.Time) int {
	n := 0
	for el := r.l.Front(); el != nil; {
		e := el.Value.(*entry)
		el = el.Next()
		if e.busy {
			continue
		}
		if now.Sub(e.at) <= r.maxAge {
			break
		}
		r.remove(e)
		n++
	}
	return n
}

// Push appends a tx after dropping expired txs, the oldest blob carriers over the blob cap, the oldest txs over the count cap.
func (r *Ring) Push(h Hash, sub Submission, now time.Time) (added bool, d Drops) {
	b := blobBytes(sub)
	d.Age = r.Expire(now)
	if b > r.maxBlob {
		d.Blob++
		return false, d
	}
	for r.blob+b > r.maxBlob {
		if !r.evict(func(e *entry) bool { return e.blob > 0 }) {
			d.Blob++
			return false, d
		}
		d.Blob++
	}
	for r.l.Len() >= r.maxTxs {
		if !r.evict(func(*entry) bool { return true }) {
			d.Full++
			return false, d
		}
		d.Full++
	}
	e := &entry{hash: h, sub: sub, size: len(sub.Rlp) + b, blob: b, at: now}
	e.el = r.l.PushBack(e)
	r.idx[h] = e
	r.blob += b
	return true, d
}

// Take marks the oldest idle entries busy, at most n and about maxBytes of them, and returns them in order.
func (r *Ring) Take(n, maxBytes int) []*entry {
	var out []*entry
	bytes := 0
	for el := r.l.Front(); el != nil && len(out) < n; el = el.Next() {
		e := el.Value.(*entry)
		if e.busy {
			continue
		}
		if len(out) > 0 && bytes+e.size > maxBytes {
			break
		}
		e.busy = true
		bytes += e.size
		out = append(out, e)
	}
	return out
}

// Release makes a taken batch idle again; with remove it also deletes the batch.
func (r *Ring) Release(batch []*entry, remove bool) {
	for _, e := range batch {
		e.busy = false
		if remove {
			r.remove(e)
		}
	}
}
