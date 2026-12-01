// Package feed buffers, dedupes and posts pending transactions to a zilkworm-node.
package feed

// Hash is a transaction hash.
type Hash = [32]byte

// Seen is a two-generation set: a hash is kept for between gen and 2*gen later insertions.
type Seen struct {
	gen      int
	cur, old map[Hash]struct{}
}

// NewSeen returns a set that rotates generations every gen insertions.
func NewSeen(gen int) *Seen {
	if gen < 1 {
		gen = 1
	}
	return &Seen{gen: gen, cur: make(map[Hash]struct{})}
}

// Has reports whether h is in either generation.
func (s *Seen) Has(h Hash) bool {
	if _, ok := s.cur[h]; ok {
		return true
	}
	_, ok := s.old[h]
	return ok
}

// Add inserts h; a full current generation becomes the old one and the old one is dropped.
func (s *Seen) Add(h Hash) {
	if _, ok := s.cur[h]; ok {
		return
	}
	if len(s.cur) >= s.gen {
		s.old, s.cur = s.cur, make(map[Hash]struct{})
	}
	s.cur[h] = struct{}{}
}

// Len is the number of stored hashes (a hash in both generations counts twice).
func (s *Seen) Len() int { return len(s.cur) + len(s.old) }
