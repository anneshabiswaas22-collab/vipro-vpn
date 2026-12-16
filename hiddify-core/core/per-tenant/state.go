package meter

import (
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"math"
)

// Sample is a cumulative reading for one dedicated core instance. Session
// increases on a counter reset. A new session never resets tenant totals.
type Sample struct {
	Version    string `json:"version"`
	Session    uint64 `json:"session"`
	ObservedAt int64  `json:"observed_at_ms"`
	Upload     uint64 `json:"upload_total"`
	Download   uint64 `json:"download_total"`
	Abuse      uint64 `json:"abuse_total"`
	Pool       string `json:"pool_state"`
}

func (u Sample) Validate() error {
	if u.Version != Version || u.Session == 0 || u.ObservedAt <= 0 {
		return errInvalid
	}
	switch u.Pool {
	case "READY", "DEGRADED", "OFFLINE":
		return nil
	default:
		return errInvalid
	}
}

func parseSample(raw []byte) (Sample, error) {
	var u Sample
	var fields map[string]any
	if jsonv2.Unmarshal(raw, &u, jsonv2.RejectUnknownMembers(true)) != nil ||
		jsonv2.Unmarshal(raw, &fields) != nil || len(fields) != 7 {
		return u, errInvalid
	}
	// Missing or null counters must never silently become zero.
	for _, v := range fields {
		if v == nil {
			return u, errInvalid
		}
	}
	return u, u.Validate()
}

type Totals struct {
	Upload   uint64 `json:"upload_bytes"`
	Download uint64 `json:"download_bytes"`
	Abuse    uint64 `json:"abuse_events"`
}

type Decision struct {
	Revision   uint64 `json:"policy_revision"`
	Totals     Totals `json:"totals"`
	ObservedAt int64  `json:"observed_at_ms"`
	Pool       string `json:"pool_state"`
	Allowed    bool   `json:"allowed"`
	Reason     string `json:"reason"`
	Degraded   bool   `json:"degraded_fallback_used"`
}

type state struct {
	policy *plan
	last   Sample
	totals Totals
}

func (s state) decide(now int64, requested uint64) Decision {
	d := Decision{Totals: s.totals, Pool: s.last.Pool, ObservedAt: s.last.ObservedAt}
	p := s.policy
	if p != nil {
		d.Revision = p.revision
	}
	switch {
	case p == nil:
		d.Reason = "NO_POLICY"
	case now < p.from || now >= p.expires:
		d.Reason = "POLICY_INACTIVE"
	case s.last.ObservedAt < p.from || now < s.last.ObservedAt || now-s.last.ObservedAt > p.maxAge:
		d.Reason = "STALE_SAMPLE"
		d.Degraded = true
	case s.last.Pool != "READY":
		d.Reason = "POOL_UNAVAILABLE"
		d.Degraded = true
	case !p.allows(s.totals, requested):
		d.Reason = "LIMIT_REACHED"
	default:
		d.Allowed = true
		d.Reason = "ALLOWED"
	}
	return d
}

// A denied observation is still usage. Account for the bytes and incidents
// before deciding whether further traffic may be admitted.
func (s *state) observe(u Sample, now int64) error {
	prev := s.last
	if u.ObservedAt > now {
		return errInvalid
	}
	if u.Session < prev.Session || u.ObservedAt <= prev.ObservedAt {
		return errConflict
	}
	if u.Session > prev.Session {
		prev = Sample{}
	}
	if u.Upload < prev.Upload || u.Download < prev.Download || u.Abuse < prev.Abuse {
		return errConflict
	}
	up, down, abuse := u.Upload-prev.Upload, u.Download-prev.Download, u.Abuse-prev.Abuse
	remaining := math.MaxUint64 - s.totals.Upload - s.totals.Download
	if up > remaining || down > remaining-up || abuse > math.MaxUint64-s.totals.Abuse {
		return errInvalid
	}
	s.totals.Upload += up
	s.totals.Download += down
	s.totals.Abuse += abuse
	s.last = u
	return nil
}

type mutation struct {
	Policy  *signedPolicy `json:"policy,omitempty"`
	Reading *Sample       `json:"reading,omitempty"`
}

func (l *ledger) advance(s state, m mutation, at int64) (state, error) {
	switch {
	case m.Policy != nil && m.Reading == nil:
		p, err := m.Policy.verify(l.tenant, l.public, at)
		if err != nil {
			return s, err
		}
		if s.policy != nil && p.revision <= s.policy.revision {
			return s, errConflict
		}
		s.policy = p
	case m.Policy == nil && m.Reading != nil:
		if err := m.Reading.Validate(); err != nil {
			return s, err
		}
		if err := s.observe(*m.Reading, at); err != nil {
			return s, err
		}
	default:
		return s, errInvalid
	}
	return s, nil
}

func encode(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	} // only internal, closed wire types
	return b
}
