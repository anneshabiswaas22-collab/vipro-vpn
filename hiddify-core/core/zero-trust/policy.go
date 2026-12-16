// Package zerotrust compiles tenant-authorized split-tunnel policies. Unmatched
// destinations are always blocked. Compilation never changes live routes.
package zerotrust

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"io"
	"net/netip"
	"slices"

	"go4.org/netipx"
)

const (
	Version         = "internal.core.v1"
	MaxRequestBytes = 64 << 10
	MaxRules        = 256
)

var ErrInvalid = errors.New("invalid split-tunnel policy")

type Request struct {
	Version string `json:"version"`
	Rules   []Rule `json:"rules"`
}

type Rule struct {
	CIDR   string `json:"cidr"`
	Action string `json:"action"`
}

type Plan struct {
	Rules  []Rule `json:"rules"`
	Digest string `json:"digest"`
}

// Limit allocations during decoding even when a request contains tiny objects.
var boundedRules = json.WithUnmarshalers(json.UnmarshalFromFunc(func(d *jsontext.Decoder, rules *[]Rule) error {
	if tok, err := d.ReadToken(); err != nil || tok.Kind() != '[' {
		return ErrInvalid
	}
	for d.PeekKind() != ']' {
		var rule Rule
		if len(*rules) == MaxRules || json.UnmarshalDecode(d, &rule) != nil {
			return ErrInvalid
		}
		*rules = append(*rules, rule)
	}
	_, err := d.ReadToken()
	return err
}))

// DecodeRequest accepts one exact, versioned object. JSON v2 rejects duplicate
// keys, invalid UTF-8 and case aliases. Never echo untrusted payloads on error.
func DecodeRequest(r io.Reader) (Request, error) {
	req, err := decodeObject(r)
	if err != nil {
		return Request{}, err
	}
	if _, err := validate(req); err != nil {
		return Request{}, err
	}
	return req, nil
}

// The HTTP trigger passes this object directly to Compile, which performs
// the same semantic checks before admission without parsing CIDRs twice.
func decodeObject(r io.Reader) (Request, error) {
	data, err := io.ReadAll(io.LimitReader(r, MaxRequestBytes+1))
	var req Request
	if err != nil || len(data) > MaxRequestBytes ||
		json.Unmarshal(data, &req, json.RejectUnknownMembers(true), boundedRules) != nil {
		return Request{}, ErrInvalid
	}
	return req, nil
}

type networkRule struct {
	Rule
	prefix netip.Prefix
}

func validate(req Request) ([]networkRule, error) {
	if req.Version != Version || len(req.Rules) == 0 || len(req.Rules) > MaxRules {
		return nil, ErrInvalid
	}
	rules := make([]networkRule, len(req.Rules))
	seen := make(map[netip.Prefix]bool, len(req.Rules))
	var direct netipx.IPSetBuilder
	for i, rule := range req.Rules {
		prefix, err := netip.ParsePrefix(rule.CIDR)
		if err != nil || prefix.Addr().Is4In6() || prefix.Masked().String() != rule.CIDR || seen[prefix] {
			return nil, ErrInvalid
		}
		seen[prefix] = true
		switch rule.Action {
		case "direct":
			direct.AddPrefix(prefix)
		case "tunnel", "block":
		default:
			return nil, ErrInvalid
		}
		rules[i] = networkRule{rule, prefix}
	}
	// Reject direct defaults, including split defaults and IPv6 prefixes
	// that would admit the entire IPv4-mapped space before normalization.
	set, err := direct.IPSet()
	if err != nil || set.ContainsPrefix(netip.PrefixFrom(netip.IPv4Unspecified(), 0)) ||
		set.ContainsPrefix(netip.PrefixFrom(netip.IPv6Unspecified(), 0)) ||
		set.ContainsPrefix(netip.MustParsePrefix("::ffff:0:0/96")) {
		return nil, ErrInvalid
	}
	return rules, nil
}

// Compile orders more specific networks before broader ones for sing-box's
// first-match routing. Address order breaks ties independently of input order.
func Compile(req Request) (Plan, error) {
	rules, err := validate(req)
	if err != nil {
		return Plan{}, err
	}
	slices.SortFunc(rules, func(a, b networkRule) int {
		if a.prefix.Bits() != b.prefix.Bits() {
			return b.prefix.Bits() - a.prefix.Bits()
		}
		return a.prefix.Addr().Compare(b.prefix.Addr())
	})
	ordered := make([]Rule, len(rules))
	for i, rule := range rules {
		ordered[i] = rule.Rule
	}
	payload, err := json.Marshal(Request{Version: Version, Rules: ordered})
	if err != nil {
		return Plan{}, ErrInvalid
	}
	sum := sha256.Sum256(payload)
	return Plan{Rules: ordered, Digest: hex.EncodeToString(sum[:])}, nil
}

// The digest checks consistency. Accept plans only from trusted sources
// and recheck both the digest and rule order before use.
func (p Plan) verified() (Plan, error) {
	canonical, err := Compile(Request{Version: Version, Rules: p.Rules})
	if err != nil || canonical.Digest != p.Digest || !slices.Equal(canonical.Rules, p.Rules) {
		return Plan{}, ErrInvalid
	}
	return canonical, nil
}

// Decide previews a routing decision for a single resolved address.
func (p Plan) Decide(ip netip.Addr) string {
	if !ip.IsValid() || ip.Zone() != "" {
		return "block"
	}
	verified, err := p.verified()
	if err != nil {
		return "block"
	}
	ip = ip.Unmap()
	for _, rule := range verified.Rules {
		if netip.MustParsePrefix(rule.CIDR).Contains(ip) {
			return rule.Action
		}
	}
	return "block"
}

// Fallback preserves approved direct exceptions but never sends tunnel traffic
// directly. An invalid input yields an unusable plan that denies every address.
func (p Plan) Fallback() Plan {
	verified, err := p.verified()
	if err != nil {
		return Plan{}
	}
	for i, rule := range verified.Rules {
		if rule.Action == "tunnel" {
			verified.Rules[i].Action = "block"
		}
	}
	fallback, err := Compile(Request{Version: Version, Rules: verified.Rules})
	if err != nil {
		return Plan{}
	}
	return fallback
}
