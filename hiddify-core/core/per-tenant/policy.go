// Package meter verifies signed policies and meters cumulative core counters
// without receiving profiles, destinations or traffic contents.
package meter

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"regexp"
)

const (
	Version   = "internal.core.v1"
	Path      = "/api/v2/vipro_vpn/per-tenant-bandwidth-abuse-metering"
	EventName = "com.aether.r28.per_tenant_bandwidth_abuse_metering.v1"
	maxBody   = 16384
	maxRules  = 64
)

var (
	identifier   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,47}$`)
	errInvalid   = errors.New("invalid meter input")
	errSignature = errors.New("untrusted policy")
	errConflict  = errors.New("reused key, old policy or regressing counters")
	errStore     = errors.New("meter unavailable")
)

type Policy struct {
	Version   string `json:"version"`
	Tenant    string `json:"tenant"`
	Revision  uint64 `json:"revision"`
	ValidFrom int64  `json:"valid_from_ms"`
	Expires   int64  `json:"expires_ms"`
	MaxAge    int64  `json:"max_sample_age_ms"`
	Root      string `json:"root"`
	Rules     []Rule `json:"rules"`
}

type Rule struct {
	ID     string   `json:"id"`
	Op     string   `json:"op"`
	Limit  uint64   `json:"limit,omitempty"`
	Inputs []string `json:"inputs,omitempty"`
}

// The exact signed bytes are retained for independent verification on restart.
type signedPolicy struct {
	Body      []byte `json:"body"`
	SHA256    string `json:"sha256"`
	Signature string `json:"signature"`
}

func hash(raw []byte) string {
	h := sha256.Sum256(raw)
	return hex.EncodeToString(h[:])
}

// SignatureMessage binds the digest to this service and contract. Only
// the operator holds the private key.
func SignatureMessage(raw []byte) []byte {
	return []byte(Version + "/TenantMeter/Policy\n" + hash(raw))
}

func (envelope signedPolicy) verify(tenant string, key ed25519.PublicKey, now int64) (*plan, error) {
	sig, err := hex.DecodeString(envelope.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize || envelope.SHA256 != hash(envelope.Body) ||
		!ed25519.Verify(key, SignatureMessage(envelope.Body), sig) {
		return nil, errSignature
	}
	var p Policy
	if json.Unmarshal(envelope.Body, &p, json.RejectUnknownMembers(true)) != nil || p.Version != Version || p.Tenant != tenant ||
		p.Revision == 0 || p.ValidFrom <= 0 || p.ValidFrom > now || now >= p.Expires || p.MaxAge < 1 || p.MaxAge > 300000 {
		return nil, errInvalid
	}
	return compile(p)
}

type node struct {
	op     string
	limit  uint64
	inputs []int
}

type plan struct {
	revision              uint64
	from, expires, maxAge int64
	nodes                 []node
}

// Compile a bounded DAG in topological order. Every path that can grant
// access must enforce BOTH a byte cap and an abuse cap. For conjunctions
// the guarantees accumulate. For alternatives only shared guarantees hold.
func compile(p Policy) (*plan, error) {
	if len(p.Rules) < 3 || len(p.Rules) > maxRules {
		return nil, errInvalid
	}
	rules := make(map[string]Rule, len(p.Rules))
	for _, r := range p.Rules {
		if !identifier.MatchString(r.ID) || rules[r.ID].ID != "" {
			return nil, errInvalid
		}
		rules[r.ID] = r
	}
	const (
		quota = 1
		abuse = 2
		both  = quota | abuse
	)
	out := &plan{revision: p.Revision, from: p.ValidFrom, expires: p.Expires, maxAge: p.MaxAge}
	index := make(map[string]int)
	var masks [maxRules]int
	var visit func(string) (int, error)
	visit = func(id string) (int, error) {
		if i, ok := index[id]; ok {
			if i < 0 {
				return 0, errInvalid
			}
			return i, nil
		}
		index[id] = -1
		r := rules[id]
		n := node{op: r.Op, limit: r.Limit}
		mask := 0
		switch r.Op {
		case "bytes_below", "abuse_below":
			if r.Limit == 0 || len(r.Inputs) != 0 {
				return 0, errInvalid
			}
			mask = quota
			if r.Op == "abuse_below" {
				mask = abuse
			}
		case "all", "any":
			if r.Limit != 0 || len(r.Inputs) < 2 || len(r.Inputs) > maxRules {
				return 0, errInvalid
			}
			if r.Op == "any" {
				mask = both
			}
			var seen [maxRules]bool
			for _, ref := range r.Inputs {
				child, err := visit(ref)
				if err != nil || seen[child] {
					return 0, errInvalid
				}
				seen[child] = true
				n.inputs = append(n.inputs, child)
				if r.Op == "any" {
					mask &= masks[child]
				} else {
					mask |= masks[child]
				}
			}
		default:
			return 0, errInvalid
		}
		i := len(out.nodes)
		masks[i] = mask
		index[id] = i
		out.nodes = append(out.nodes, n)
		return i, nil
	}
	root, err := visit(p.Root)
	if err != nil || len(out.nodes) != len(p.Rules) || masks[root] != both {
		return nil, errInvalid
	}
	return out, nil
}

// Check is read-only. A requested amount can exactly fill the remaining
// allowance. Once exhausted even a zero-byte status check returns false.
func (p *plan) allows(t Totals, requested uint64) bool {
	var results [maxRules]bool
	used := t.Upload + t.Download // checked on ingestion
	for i, n := range p.nodes {
		switch n.op {
		case "bytes_below":
			results[i] = used < n.limit && requested <= n.limit-used
		case "abuse_below":
			results[i] = t.Abuse < n.limit
		case "all", "any":
			results[i] = n.op == "all"
			for _, child := range n.inputs {
				if results[child] != results[i] {
					results[i] = results[child]
					break
				}
			}
		}
	}
	return results[len(p.nodes)-1]
}
