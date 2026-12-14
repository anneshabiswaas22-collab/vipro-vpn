// Package hybrid federates redacted key-exchange metadata. It never
// handles session secrets or receives a network destination to probe.
package hybrid

import (
	"crypto/tls"
	"errors"
	"math/bits"
	"slices"
)

const (
	Version    = "internal.core.v1"
	Path       = "/api/v2/vipro_vpn/post-quantum-hybrid-key-exchange"
	EventName  = "com.aether.r28.post_quantum_hybrid_key_exchange.v1"
	maxRows    = 10_000_000
	maxSources = 8
	maxPage    = 100
)

var (
	groups         = []string{"unspecified", "X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "X25519", "P256", "P384", "P521", "MLKEM1024"}
	transports     = []string{"tcp", "quic"}
	ErrInvalid     = errors.New("invalid exchange metadata or query")
	errConflict    = errors.New("conflicting request or snapshot")
	errMissing     = errors.New("query not found")
	errBusy        = errors.New("query capacity reached")
	errUnavailable = errors.New("exchange index unavailable")
)

type Observation struct {
	Subject    int32  `json:"subject"`
	ObservedMS int64  `json:"observed_ms"`
	Group      string `json:"group"`
	Transport  string `json:"transport"`
}

func (o Observation) Validate() error {
	if o.Subject < 1 || o.Subject > maxRows || o.ObservedMS <= 0 || !slices.Contains(groups, o.Group) || !slices.Contains(transports, o.Transport) {
		return ErrInvalid
	}
	return nil
}

func GroupName(curve tls.CurveID) string {
	switch curve {
	case tls.CurveP256:
		return "P256"
	case tls.CurveP384:
		return "P384"
	case tls.CurveP521:
		return "P521"
	case tls.X25519, tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024, tls.MLKEM1024:
		return curve.String()
	default:
		return "unspecified"
	}
}

// Negotiated projects a completed and certificate-verified TLS 1.3 client
// connection. Never treat a client's advertised preferences as evidence.
func Negotiated(state tls.ConnectionState, id int32, at int64, transport string) (Observation, error) {
	o := Observation{id, at, GroupName(state.CurveID), transport}
	if !state.HandshakeComplete || state.Version != tls.VersionTLS13 || len(state.VerifiedChains) == 0 || o.Group == "unspecified" || o.Validate() != nil {
		return Observation{}, ErrInvalid
	}
	return o, nil
}

type sourceSpec struct {
	Name         string `json:"name"`
	Kind         string `json:"kind"`
	RequiresPool bool   `json:"requires_pool"`
}

type row struct {
	at               int64
	id               int32
	group, transport uint8
}

type bitmap []uint64

func (b bitmap) set(i int)      { b[i/64] |= uint64(1) << (i % 64) }
func (b bitmap) has(i int) bool { return b[i/64]&(uint64(1)<<(i%64)) != 0 }

// Rows are in source rank order (newest first, then smaller subject ID).
// Ordinals are 1-based so zero always means absent.
type source struct {
	sourceSpec
	rows                 []row
	position             []uint32
	sparse               map[int32]uint32
	byGroup, byTransport []bitmap
}

func (s *source) ordinal(id int32) uint32 {
	if int(id) < len(s.position) {
		return s.position[id]
	}
	return s.sparse[id]
}

func (s *source) add(o Observation) error {
	n := len(s.rows)
	if n >= maxRows || o.Validate() != nil || s.Kind == "negotiated" && o.Group == "unspecified" {
		return ErrInvalid
	}
	if n > 0 {
		prev := s.rows[n-1]
		if o.ObservedMS > prev.at || o.ObservedMS == prev.at && o.Subject <= prev.id {
			return ErrInvalid
		}
	}
	s.rows = append(s.rows, row{o.ObservedMS, o.Subject, uint8(slices.Index(groups, o.Group)), uint8(slices.Index(transports, o.Transport))})
	return nil
}

func (s *source) build() error {
	var largest int32
	for _, r := range s.rows {
		largest = max(largest, r.id)
	}
	// Small snapshots can contain subjects from the end of the ID space.
	// Avoid reserving a full 40 MB array for each such source.
	if int(largest) > 4*len(s.rows) {
		s.sparse = make(map[int32]uint32, len(s.rows))
	} else {
		s.position = make([]uint32, largest+1)
	}
	s.byGroup = make([]bitmap, len(groups))
	s.byTransport = make([]bitmap, len(transports))
	words := (len(s.rows) + 63) / 64
	for i, r := range s.rows {
		if s.ordinal(r.id) != 0 {
			return ErrInvalid
		}
		if s.sparse != nil {
			s.sparse[r.id] = uint32(i + 1)
		} else {
			s.position[r.id] = uint32(i + 1)
		}
		if s.byGroup[r.group] == nil {
			s.byGroup[r.group] = make(bitmap, words)
		}
		if s.byTransport[r.transport] == nil {
			s.byTransport[r.transport] = make(bitmap, words)
		}
		s.byGroup[r.group].set(i)
		s.byTransport[r.transport].set(i)
	}
	return nil
}

type interval struct {
	First int32 `json:"first"`
	Last  int32 `json:"last"`
}

type authorizedSource struct {
	*source
	allowed bitmap
}

// Materialize the operator's R22 subject grant snapshot in each source's
// native order. Absent grants deny every row. No grant comes from a query.
func authorize(sources []*source, ranges []interval) ([]authorizedSource, error) {
	var last int32
	for _, r := range ranges {
		if r.First <= last || r.Last < r.First || r.Last > maxRows {
			return nil, ErrInvalid
		}
		last = r.Last
	}
	ids := make(bitmap, (last+64)/64)
	for _, r := range ranges {
		for i := r.First; i <= r.Last; i++ {
			ids.set(int(i))
		}
	}
	out := make([]authorizedSource, 0, len(sources))
	for _, s := range sources {
		b := make(bitmap, (len(s.rows)+63)/64)
		for i, r := range s.rows {
			if r.id <= last && ids.has(int(r.id)) {
				b.set(i)
			}
		}
		out = append(out, authorizedSource{s, b})
	}
	return out, nil
}

// Prefix counts let the fusion stage look up a subject's filtered rank
// without building a hash table of every matching subject.
type rankWord struct {
	mask   uint64
	before uint32
}

func (w rankWord) rank(bit int) uint32 {
	b := uint64(1) << bit
	if w.mask&b == 0 {
		return 0
	}
	return w.before + uint32(bits.OnesCount64(w.mask&(b-1))) + 1
}
