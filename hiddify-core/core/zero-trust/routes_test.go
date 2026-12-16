package zerotrust

import (
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/route/rule"
	singjson "github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/stretchr/testify/require"
)

func TestNativePolicyMatchesPreview(t *testing.T) {
	plan, err := Compile(overlappingPolicy())
	require.NoError(t, err)
	for _, current := range []Plan{plan, plan.Fallback()} {
		opts, err := current.RouteRules("vpn", "lan")
		require.NoError(t, err)
		require.Len(t, opts, len(current.Rules)+1)
		data, err := singjson.Marshal(opts)
		require.NoError(t, err)
		var decoded []option.Rule
		require.NoError(t, singjson.UnmarshalContext(t.Context(), data, &decoded))

		var native []adapter.Rule
		for _, opt := range decoded {
			r, err := rule.NewRule(t.Context(), log.NewNOPFactory().Logger(), opt, true)
			require.NoError(t, err)
			native = append(native, r)
		}
		for _, dst := range []string{"192.0.2.1", "192.0.2.128", "192.0.2.129", "2001:db8:1::1", "2001:db8:2::1", "203.0.113.1", "::1", "unresolved.example"} {
			addr := M.ParseSocksaddrHostPort(dst, 443)
			action := current.Decide(addr.Addr)
			found := false
			for _, r := range native {
				if !r.Match(&adapter.InboundContext{Destination: addr}) {
					continue
				}
				found = true
				if action == "block" {
					require.Equal(t, C.RuleActionTypeReject, r.Action().Type(), dst)
				} else {
					require.Equal(t, C.RuleActionTypeRoute, r.Action().Type(), dst)
					require.Equal(t, map[string]string{"direct": "lan", "tunnel": "vpn"}[action], r.Action().(*rule.RuleActionRoute).Outbound, dst)
				}
				break
			}
			require.True(t, found, dst)
		}
	}
}

func TestPolicyIntegrityAndTags(t *testing.T) {
	plan, err := Compile(overlappingPolicy())
	require.NoError(t, err)
	for _, tag := range []string{"", "vpn", "../profile", "bad\ntag", strings.Repeat("x", 65)} {
		_, err := plan.RouteRules("vpn", tag)
		require.ErrorIs(t, err, ErrInvalid)
	}
	for _, damage := range []func(*Plan){
		func(p *Plan) { p.Digest = "" },
		func(p *Plan) { p.Rules[0].Action = "direct" },
		func(p *Plan) { p.Rules[0].CIDR = "invalid" },
		func(p *Plan) { slices.Reverse(p.Rules) },
	} {
		bad := Plan{Rules: slices.Clone(plan.Rules), Digest: plan.Digest}
		damage(&bad)
		for _, candidate := range []Plan{bad, bad.Fallback()} {
			require.Equal(t, "block", candidate.Decide(netip.MustParseAddr("192.0.2.128")))
			rules, err := candidate.RouteRules("vpn", "lan")
			require.ErrorIs(t, err, ErrInvalid)
			require.Empty(t, rules)
		}
	}
}
