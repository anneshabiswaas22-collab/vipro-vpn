package zerotrust

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func overlappingPolicy() Request {
	return Request{Version: Version, Rules: []Rule{
		{"192.0.2.0/24", "tunnel"},
		{"192.0.2.128/25", "direct"},
		{"192.0.2.129/32", "block"},
		{"2001:db8::/32", "direct"},
		{"2001:db8:1::/48", "tunnel"},
		{"198.51.100.0/24", "block"},
	}}
}

func TestPolicyOrderAndFallback(t *testing.T) {
	req := overlappingPolicy()
	plan, err := Compile(req)
	require.NoError(t, err)
	require.Equal(t, "35ced8273921acf228c2cc009b734ec76c77c4c95e94dcbed7acc4657d1a2f04", plan.Digest)
	slices.Reverse(req.Rules)
	reordered, err := Compile(req)
	require.NoError(t, err)
	require.Equal(t, plan, reordered)

	fallback := plan.Fallback()
	require.NotEqual(t, plan.Digest, fallback.Digest)
	require.Equal(t, fallback, fallback.Fallback())
	require.Equal(t, reordered, plan)
	for _, tc := range []struct{ ip, online, offline string }{
		{"192.0.2.1", "tunnel", "block"},
		{"192.0.2.128", "direct", "direct"},
		{"::ffff:192.0.2.129", "block", "block"},
		{"::ffff:192.0.2.130", "direct", "direct"},
		{"2001:db8:1::1", "tunnel", "block"},
		{"2001:db8:2::1", "direct", "direct"},
		{"2001:db8::1%scope", "block", "block"},
		{"198.51.100.1", "block", "block"},
		{"203.0.113.1", "block", "block"},
		{"::1", "block", "block"},
	} {
		ip := netip.MustParseAddr(tc.ip)
		require.Equal(t, tc.online, plan.Decide(ip), tc.ip)
		require.Equal(t, tc.offline, fallback.Decide(ip), tc.ip)
	}
	require.Equal(t, "block", plan.Decide(netip.Addr{}))
}

func TestPolicyBadNetworks(t *testing.T) {
	for _, rules := range [][]Rule{
		nil,
		{{"not-a-prefix", "direct"}},
		{{"192.0.2.1/24", "direct"}},
		{{"2001:DB8::/32", "direct"}},
		{{"::ffff:192.0.2.0/120", "direct"}},
		{{"192.0.2.0/24", "bypass"}},
		{{"192.0.2.0/24", "tunnel"}, {"192.0.2.0/24", "block"}},
		{{"0.0.0.0/0", "direct"}},
		{{"::/0", "direct"}},
		{{"::/80", "direct"}},
		{{"0.0.0.0/1", "direct"}, {"128.0.0.0/1", "direct"}},
		{{"::/1", "direct"}, {"8000::/1", "direct"}},
	} {
		_, err := Compile(Request{Version: Version, Rules: rules})
		require.ErrorIs(t, err, ErrInvalid, "%v", rules)
	}
	plan, err := Compile(Request{Version: Version, Rules: []Rule{{"0.0.0.0/0", "tunnel"}, {"::/0", "tunnel"}}})
	require.NoError(t, err)
	require.Equal(t, "block", plan.Fallback().Decide(netip.MustParseAddr("192.0.2.1")))
}

const policyJSON = `{"version":"internal.core.v1","rules":[{"cidr":"192.0.2.0/24","action":"tunnel"}]}`

func TestPolicySchema(t *testing.T) {
	padded := policyJSON + strings.Repeat(" ", MaxRequestBytes-len(policyJSON))
	_, err := DecodeRequest(strings.NewReader(padded))
	require.NoError(t, err)
	for _, body := range []string{
		padded + " ", policyJSON + "{}", policyJSON[:len(policyJSON)-1], `{}`, `{"rules":null}`,
		strings.Replace(policyJSON, "internal.core.v1", "internal.core.v2", 1),
		strings.Replace(policyJSON, `"rules"`, `"tenant":"other","rules"`, 1),
		strings.Replace(policyJSON, `"rules"`, `"rules":[],"rules"`, 1),
		strings.Replace(policyJSON, `"action"`, `"Action"`, 1),
		strings.Replace(policyJSON, `"action"`, `"extra":1,"action"`, 1),
		strings.Replace(policyJSON, `"action"`, `"\u0061ction":"block","action"`, 1),
		strings.Replace(policyJSON, `"tunnel"`, "null", 1),
	} {
		_, err := DecodeRequest(strings.NewReader(body))
		require.ErrorIs(t, err, ErrInvalid)
	}
	req := Request{Version: Version}
	for i := range MaxRules {
		req.Rules = append(req.Rules, Rule{fmt.Sprintf("192.0.2.%d/32", i), "tunnel"})
	}
	data, err := json.Marshal(req)
	require.NoError(t, err)
	got, err := DecodeRequest(bytes.NewReader(data))
	require.NoError(t, err)
	require.Equal(t, req, got)

	req.Rules = append(req.Rules, Rule{"203.0.113.0/24", "block"})
	data, err = json.Marshal(req)
	require.NoError(t, err)
	_, err = DecodeRequest(bytes.NewReader(data))
	require.ErrorIs(t, err, ErrInvalid)
	_, err = Compile(req)
	require.ErrorIs(t, err, ErrInvalid)
}

func FuzzPolicyReplay(f *testing.F) {
	f.Add(policyJSON)
	f.Add(`{"rules":[]}`)
	f.Fuzz(func(t *testing.T, body string) {
		req, err := DecodeRequest(strings.NewReader(body))
		if err != nil {
			return
		}
		require.True(t, json.Valid([]byte(body)))
		plan, err := Compile(req)
		require.NoError(t, err)
		slices.Reverse(req.Rules)
		replay, err := Compile(req)
		require.NoError(t, err)
		require.Equal(t, plan, replay)
		offline := plan.Fallback()
		require.Len(t, offline.Rules, len(plan.Rules))
		for i, rule := range offline.Rules {
			require.Equal(t, plan.Rules[i].CIDR, rule.CIDR)
			if rule.Action != "block" {
				require.Equal(t, "direct", rule.Action)
				require.Equal(t, "direct", plan.Rules[i].Action)
			}
		}
	})
}
