// Package shield schedules tenant-local DNS policy changes and publishes
// durable, signed CloudEvents without including DNS questions or lists.
package shield

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"io"
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"
)

const (
	Version   = "internal.core.v1"
	Path      = "/api/v2/vipro_vpn/dns-over-https-ad-tracker-shield"
	EventType = "com.aether.r28.dns_over_https_ad_tracker_shield.v1"
	entity    = "vipro_vpn_core_f07_state_f07"
	maxBody   = 256 << 10
)

var (
	ErrInvalid   = errors.New("invalid DNS shield input")
	errMissing   = errors.New("job not found")
	errConflict  = errors.New("request conflicts with existing job")
	errIntegrity = errors.New("DNS shield state integrity failure")
	identifier   = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,47}$`)
	hexID        = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

func encode(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err) // only fixed, JSON-safe wire types
	}
	return b
}

func decode(data []byte, v any) error {
	// A null schedule or exception must never silently become a zero value.
	dec := jsontext.NewDecoder(bytes.NewReader(data))
	for {
		tok, err := dec.ReadToken()
		if err == io.EOF {
			break
		}
		if err != nil || tok.Kind() == 'n' || dec.StackDepth() > 8 {
			return ErrInvalid
		}
	}
	if jsonv2.Unmarshal(data, v, jsonv2.RejectUnknownMembers(true)) != nil {
		return ErrInvalid
	}
	return nil
}

func digest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func mac(secret []byte, data []byte) []byte {
	m := hmac.New(sha256.New, secret)
	m.Write(data)
	return m.Sum(nil)
}

type Request struct {
	Version  string   `json:"version"`
	AtMS     int64    `json:"at_ms,omitempty"`
	Mode     string   `json:"mode"`
	Ads      []string `json:"ads,omitempty"`
	Trackers []string `json:"trackers,omitempty"`
	Allow    []string `json:"allow,omitempty"`
	Target   string   `json:"target,omitempty"`
}

func (r *Request) normalize() error {
	if r.Version != Version || r.AtMS < 0 || r.AtMS > 253402300799999 || r.Target != "" && !identifier.MatchString(r.Target) {
		return ErrInvalid
	}
	n := len(r.Ads) + len(r.Trackers)
	if n+len(r.Allow) > 4096 || !(r.Mode == "protect" && n > 0 || r.Mode == "pause" && n+len(r.Allow) == 0) {
		return ErrInvalid
	}
	seen := make(map[string]bool)
	for _, list := range [][]string{r.Ads, r.Trackers, r.Allow} {
		for i, name := range list {
			ascii, err := idna.Lookup.ToASCII(name)
			host := strings.TrimSuffix(strings.ToLower(ascii), ".")
			_, ipErr := netip.ParseAddr(host)
			_, domainErr := publicsuffix.EffectiveTLDPlusOne(host)
			if err != nil || ipErr == nil || domainErr != nil || len(host) > 253 || seen[host] {
				return ErrInvalid
			}
			for _, label := range strings.Split(host, ".") {
				if len(label) == 0 || len(label) > 63 {
					return ErrInvalid
				}
			}
			seen[host] = true
			list[i] = host
		}
		slices.Sort(list)
	}
	return nil
}

// The most specific matching suffix wins at a label boundary. Policy maps
// are immutable once published to concurrent resolver requests.
type policy struct {
	ID       string
	Suffixes map[string]bool
}

func compile(id string, r Request) *policy {
	p := &policy{id, make(map[string]bool)}
	for _, list := range [][]string{r.Ads, r.Trackers} {
		for _, host := range list {
			p.Suffixes[host] = true
		}
	}
	for _, host := range r.Allow {
		p.Suffixes[host] = false
	}
	return p
}

func (p *policy) blocks(name string) bool {
	for host := strings.TrimSuffix(strings.ToLower(name), "."); host != ""; {
		if blocked, ok := p.Suffixes[host]; ok {
			return blocked
		}
		_, host, _ = strings.Cut(host, ".")
	}
	return false
}

type Transition struct {
	Sequence int    `json:"sequence"`
	AtMS     int64  `json:"at_ms"`
	Status   string `json:"status"`
	Attempt  int    `json:"attempt"`
	RetryMS  int64  `json:"retry_ms,omitempty"`
	Degraded bool   `json:"degraded_fallback_used"`
	Previous string `json:"previous,omitempty"`
	Checksum string `json:"audit_checksum,omitempty"`
}

type Receipt struct {
	ID      string       `json:"id"`
	Version string       `json:"version"`
	DueMS   int64        `json:"due_ms"`
	Digest  string       `json:"payload_sha256"`
	Events  []Transition `json:"events"`
}

type job struct {
	Receipt
	Request    Request
	Order      uint64
	TargetHash string
}

func (j *job) last() Transition { return j.Events[len(j.Events)-1] }

func (j *job) advance(status string, now int64, degraded bool, attempt int, retry int64) {
	e := Transition{Sequence: len(j.Events) + 1, AtMS: now, Status: status, Degraded: degraded, Attempt: attempt, RetryMS: retry}
	if len(j.Events) > 0 {
		e.Previous = j.last().Checksum
	}
	e.Checksum = digest(encode([]any{Version, j.ID, j.DueMS, j.Digest, e}))
	j.Events = append(j.Events, e)
}

func (j *job) done() bool {
	switch j.last().Status {
	case "scheduled", "retrying":
		return false
	case "applied":
		return j.Request.Target == ""
	default:
		return true
	}
}
