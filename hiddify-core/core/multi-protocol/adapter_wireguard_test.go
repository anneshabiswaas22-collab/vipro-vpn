//go:build with_wireguard

package mesh

import (
	"encoding/json"
	"testing"

	"github.com/sagernet/sing-box/option"
	"github.com/stretchr/testify/require"
)

func TestBuildConfigWireGuardDetour(t *testing.T) {
	config, err := BuildConfig(t.Context(), "alpha", profileChain(t, "wireguard"), func(_, profile string) (json.RawMessage, error) {
		if profile == "first" {
			return json.RawMessage(vlessProfile), nil
		}
		return json.RawMessage(wireGuardProfile()), nil
	})
	require.NoError(t, err)
	require.Len(t, config.Outbounds, 1)
	require.Len(t, config.Endpoints, 1)
	require.Equal(t, "exit", config.Route.Final)
	require.Equal(t, "exit", config.Endpoints[0].Tag)
	require.Equal(t, "entry", config.Endpoints[0].Options.(*option.WireGuardEndpointOptions).Detour)
}
