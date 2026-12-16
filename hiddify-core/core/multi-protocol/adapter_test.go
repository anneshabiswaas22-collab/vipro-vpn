package mesh

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/sagernet/sing-box/option"
	"github.com/stretchr/testify/require"
)

const vlessProfile = `{"type":"vless","server":"relay.example","server_port":443,"uuid":"d7bb5498-e379-4c0d-8a21-be03f4e5680c"}`

func wireGuardProfile() string {
	key := func(seed byte) string {
		return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{seed}, 32))
	}
	return fmt.Sprintf(`{"type":"wireguard","address":["192.0.2.1/32"],"private_key":%q,
		"peers":[{"address":"192.0.2.2","port":51820,"public_key":%q,"allowed_ips":["0.0.0.0/0"]}]}`,
		key(1), key(2))
}

func profileChain(t *testing.T, protocol string) Plan {
	t.Helper()
	plan, err := Compile(Request{Version: Version, Nodes: []Node{
		{ID: "exit", Protocol: protocol, Profile: "second", DependsOn: []string{"entry"}},
		{ID: "entry", Protocol: "vless", Profile: "first"},
	}})
	require.NoError(t, err)
	return plan
}

func TestBuildConfigVLESS(t *testing.T) {
	plan := profileChain(t, "vless")
	var lookups []string
	config, err := BuildConfig(t.Context(), "alpha", plan, func(tenant, profile string) (json.RawMessage, error) {
		require.Equal(t, "alpha", tenant)
		lookups = append(lookups, profile)
		return json.RawMessage(vlessProfile), nil
	})
	require.NoError(t, err)
	require.Equal(t, []string{"first", "second"}, lookups)
	require.Len(t, config.Outbounds, 2)
	require.Equal(t, "exit", config.Route.Final)
	require.Equal(t, "exit", config.Outbounds[1].Tag)
	require.Empty(t, config.Outbounds[0].Options.(*option.VLESSOutboundOptions).Detour)
	require.Equal(t, "entry", config.Outbounds[1].Options.(*option.VLESSOutboundOptions).Detour)
}

func TestExecutorRejectsInvalidProfiles(t *testing.T) {
	for _, tc := range []struct{ name, protocol, raw string }{
		{"wrong kind", "vless", wireGuardProfile()},
		{"unknown field", "vless", `{"unexpected":true,` + vlessProfile[1:]},
		{"profile tag", "vless", `{"tag":"custom",` + vlessProfile[1:]},
		{"detour override", "vless", `{"detour":"exit",` + vlessProfile[1:]},
		{"invalid uuid", "vless", strings.Replace(vlessProfile, "d7bb5498", "sensitive", 1)},
		{"malformed host", "vless", strings.Replace(vlessProfile, "relay.example", "bad address", 1)},
		{"file access", "vless", `{"tls":{"client_key_path":"sensitive"},` + vlessProfile[1:]},
		// The fork can replace this bad node with a placeholder alongside a valid one.
		{"engine error", "vless", `{"packet_encoding":"sensitive",` + vlessProfile[1:]},
		{"oversized", "vless", strings.Repeat(" ", MaxRequestBytes) + vlessProfile},
		{"system interface", "wireguard", `{"system":true,` + wireGuardProfile()[1:]},
		{"listener", "wireguard", `{"listen_port":51820,` + wireGuardProfile()[1:]},
		{"short key", "wireguard", strings.Replace(wireGuardProfile(), "AQEB", "", 1)},
		{"missing peer port", "wireguard", strings.Replace(wireGuardProfile(), "51820", "0", 1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			execute := NewExecutor(func(_, profile string) (json.RawMessage, error) {
				if profile == "first" {
					return json.RawMessage(vlessProfile), nil
				}
				return json.RawMessage(tc.raw), nil
			})
			require.ErrorIs(t, execute(t.Context(), "alpha", profileChain(t, tc.protocol)), ErrInvalid)
		})
	}
}

func TestExecutorFailureBoundary(t *testing.T) {
	plan := profileChain(t, "vless")
	calls := 0
	resolve := func(tenant, profile string) (json.RawMessage, error) {
		calls++
		if tenant == "alpha" {
			return nil, fmt.Errorf("sensitive: %w", ErrUnavailable)
		}
		return nil, errors.New("sensitive")
	}
	run := NewExecutor(resolve)
	require.Equal(t, ErrUnavailable, run(t.Context(), "alpha", plan))
	require.Equal(t, ErrInvalid, run(t.Context(), "other", plan))
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	require.ErrorIs(t, run(ctx, "alpha", plan), context.Canceled)
	require.ErrorIs(t, NewExecutor(nil)(t.Context(), "alpha", plan), ErrInvalid)
	plan.Nodes[0].Profile = "mutated"
	require.ErrorIs(t, run(t.Context(), "alpha", plan), ErrInvalid)
	require.Equal(t, 2, calls)
}
