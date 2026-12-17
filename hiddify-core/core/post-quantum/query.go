package hybrid

import (
	"cmp"
	"container/heap"
	"context"
	"math/bits"
	"slices"
	"sort"
)

type Query struct {
	Version   string   `json:"version"`
	Sources   []string `json:"sources,omitempty"`
	Transport string   `json:"transport,omitempty"`
	Group     string   `json:"group,omitempty"`
	FromMS    int64    `json:"from_ms,omitempty"`
	UntilMS   int64    `json:"until_ms,omitempty"`
	Limit     int      `json:"limit"`
	Cursor    string   `json:"cursor,omitempty"`
}

func (q *Query) validate(sources []authorizedSource) error {
	if q.Version != Version || q.Limit < 1 || q.Limit > maxPage || len(q.Sources) > maxSources ||
		q.Group != "" && !slices.Contains(groups, q.Group) || q.Transport != "" && !slices.Contains(transports, q.Transport) ||
		q.FromMS < 0 || q.UntilMS < 0 || q.UntilMS != 0 && q.UntilMS <= q.FromMS || len(q.Cursor) > 256 {
		return ErrInvalid
	}
	slices.Sort(q.Sources)
	for i, name := range q.Sources {
		if i > 0 && q.Sources[i-1] == name || !slices.ContainsFunc(sources, func(s authorizedSource) bool { return s.Name == name }) {
			return ErrInvalid
		}
	}
	return nil
}

type Evidence struct {
	Source     string `json:"source"`
	Kind       string `json:"kind"`
	Transport  string `json:"transport"`
	Group      string `json:"group"`
	ObservedMS int64  `json:"observed_ms"`
	Rank       int32  `json:"rank"`
}

type Hit struct {
	Subject  int32      `json:"subject"`
	Score    float64    `json:"score"`
	Evidence []Evidence `json:"evidence"`
}

type Page struct {
	Hits       []Hit  `json:"hits"`
	NextCursor string `json:"next_cursor,omitempty"`
	Degraded   bool   `json:"degraded_fallback_used"`
	Spilled    bool   `json:"spilled"`
}

type scan struct {
	authorizedSource
	first, last int // half-open interval of source rows
	offset      int
	count       uint32
	nextWord    int
	current     uint64
}

func (p *scan) words() int { return (p.last+63)/64 - p.first/64 }

// Restrict the scan to the time interval before allocating its rank index.
func plan(sources []authorizedSource, q Query, degraded bool) ([]scan, int) {
	var scans []scan
	words := 0
	for _, s := range sources {
		if degraded && s.RequiresPool || len(q.Sources) > 0 && !slices.Contains(q.Sources, s.Name) {
			continue
		}
		first := 0
		if q.UntilMS != 0 {
			first = sort.Search(len(s.rows), func(i int) bool { return s.rows[i].at < q.UntilMS })
		}
		last := sort.Search(len(s.rows), func(i int) bool { return s.rows[i].at < q.FromMS })
		if first >= last {
			continue
		}
		p := scan{authorizedSource: s, first: first, last: last, offset: words}
		scans = append(scans, p)
		words += p.words()
	}
	return scans, words
}

// Intersect grants and predicates before assigning any ranks. Forbidden
// rows cannot affect the rank, score or position of an authorized result.
func (p *scan) filter(ctx context.Context, w *workspace, q Query) error {
	group, transport := slices.Index(groups, q.Group), slices.Index(transports, q.Transport)
	for j := range p.words() {
		if j%512 == 0 && ctx.Err() != nil {
			return ctx.Err()
		}
		i := p.first/64 + j
		mask := p.allowed[i]
		if group >= 0 {
			if b := p.byGroup[group]; b != nil {
				mask &= b[i]
			} else {
				mask = 0
			}
		}
		if transport >= 0 {
			if b := p.byTransport[transport]; b != nil {
				mask &= b[i]
			} else {
				mask = 0
			}
		}
		if j == 0 {
			mask &= ^uint64(0) << (p.first % 64)
		}
		if i == p.last/64 {
			mask &= (uint64(1) << (p.last % 64)) - 1
		}
		if err := w.append(rankWord{mask, p.count}); err != nil {
			return err
		}
		p.count += uint32(bits.OnesCount64(mask))
	}
	return nil
}

// Position the next read at the first unskipped authorized rank. Empty
// bitmap words have repeated prefix counts, including at spill boundaries.
func (p *scan) skip(w *workspace, n uint32) error {
	if n == 0 || n >= p.count {
		return nil
	}
	lo, hi := 0, p.words()
	for lo < hi {
		i := (lo + hi) / 2
		word, err := w.get(p.offset + i)
		if err != nil {
			return err
		}
		if word.before+uint32(bits.OnesCount64(word.mask)) <= n {
			lo = i + 1
			continue
		}
		if word.before > n {
			hi = i
			continue
		}
		p.nextWord = i + 1
		p.current = word.mask
		for j := word.before; j < n; j++ {
			p.current &= p.current - 1
		}
		return nil
	}
	return errUnavailable
}

func (p *scan) next(w *workspace) (int32, error) {
	for p.current == 0 {
		word, err := w.get(p.offset + p.nextWord)
		if err != nil {
			return 0, err
		}
		p.current = word.mask
		p.nextWord++
	}
	pos := (p.first/64+p.nextWord-1)*64 + bits.TrailingZeros64(p.current)
	p.current &= p.current - 1
	return p.rows[pos].id, nil
}

func (p *scan) lookup(w *workspace, id int32) (uint32, error) {
	pos := int(p.ordinal(id)) - 1
	if pos < p.first || pos >= p.last {
		return 0, nil
	}
	word, err := w.get(p.offset + pos/64 - p.first/64)
	if err != nil {
		return 0, err
	}
	return word.rank(pos % 64), nil
}

type key struct {
	Score   float64
	Subject int32
}

func (k key) better(other key) bool {
	return k.Score > other.Score || k.Score == other.Score && k.Subject < other.Subject
}

type top []key

func (h top) Len() int           { return len(h) }
func (h top) Less(i, j int) bool { return h[j].better(h[i]) }
func (h top) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *top) Push(v any)        { *h = append(*h, v.(key)) }
func (h *top) Pop() any          { old := *h; *h = old[:len(old)-1]; return old[len(old)-1] }

func weight(rank uint32) float64 { return 1 / float64(60+rank) }

// Exact reciprocal rank fusion. Process the least costly lists first,
// resolving every candidate against all lists on its first appearance.
// An unseen subject can score at most the sum of the next possible
// weights. Stop only below the heap cutoff, preserving ties across pages.
func fuse(ctx context.Context, w *workspace, scans []scan, after key, limit int) (top, error) {
	slices.SortStableFunc(scans, func(a, b scan) int { return cmp.Compare(a.count, b.count) })
	best := make(top, 0, limit+1)
	// Every positive contribution is a lower bound on the final score.
	// Skip only ranks strictly above the cursor, preserving score ties.
	var skip uint32
	if after.Subject != 0 && len(scans) > 0 {
		skip = uint32(sort.Search(int(scans[len(scans)-1].count), func(i int) bool { return weight(uint32(i+1)) <= after.Score }))
		for i := range scans {
			if err := scans[i].skip(w, skip); err != nil {
				return nil, err
			}
		}
	}
	for rank := skip + 1; ; rank++ {
		if rank%128 == 1 && ctx.Err() != nil {
			return nil, ctx.Err()
		}
		var bound float64
		for i := range scans {
			if scans[i].count < rank {
				continue
			}
			if scans[i].count > rank {
				bound += weight(rank + 1)
			}
			id, err := scans[i].next(w)
			if err != nil {
				return nil, err
			}
			k := key{Subject: id}
			for j := range scans {
				r := rank
				if i != j {
					r, err = scans[j].lookup(w, id)
					if err != nil {
						return nil, err
					}
				}
				if r == 0 {
					continue
				}
				if r < rank || r == rank && j < i {
					k.Score = 0
					break
				}
				k.Score += weight(r)
			}
			if k.Score == 0 || after.Subject != 0 && !after.better(k) {
				continue
			}
			if len(best) < cap(best) {
				heap.Push(&best, k)
			} else if k.better(best[0]) {
				best[0] = k
				heap.Fix(&best, 0)
			}
		}
		if bound == 0 || len(best) > limit && best[0].Score > bound {
			break
		}
	}
	slices.SortFunc(best, func(a, b key) int {
		if a.better(b) {
			return -1
		}
		if b.better(a) {
			return 1
		}
		return 0
	})
	return best, nil
}

func search(ctx context.Context, sources []authorizedSource, q Query, after key, degraded bool, dir string, budget int) (Page, key, error) {
	scans, words := plan(sources, q, degraded)
	w, err := newWorkspace(dir, budget, words)
	if err != nil {
		return Page{}, key{}, err
	}
	defer w.close()
	for i := range scans {
		if err := scans[i].filter(ctx, w, q); err != nil {
			return Page{}, key{}, err
		}
	}
	if err := w.finish(); err != nil {
		return Page{}, key{}, err
	}
	best, err := fuse(ctx, w, scans, after, q.Limit)
	if err != nil {
		return Page{}, key{}, err
	}
	var next key
	if len(best) > q.Limit {
		best = best[:q.Limit]
		next = best[q.Limit-1]
	}
	page := Page{Hits: make([]Hit, 0, len(best)), Degraded: degraded, Spilled: w.file != nil}
	for _, k := range best {
		hit := Hit{Subject: k.Subject, Score: k.Score}
		for i := range scans {
			s := &scans[i]
			rank, err := s.lookup(w, k.Subject)
			if err != nil {
				return Page{}, key{}, err
			}
			if rank == 0 {
				continue
			}
			r := s.rows[s.ordinal(k.Subject)-1]
			hit.Evidence = append(hit.Evidence, Evidence{s.Name, s.Kind, transports[r.transport], groups[r.group], r.at, int32(rank)})
		}
		page.Hits = append(page.Hits, hit)
	}
	return page, next, nil
}
