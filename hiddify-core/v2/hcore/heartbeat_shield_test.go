package hcore

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestShieldHeartbeatReadiness(t *testing.T) {
	original := currentCoreState()
	stateMu.Lock()
	defer stateMu.Unlock()
	defer setCoreState(original)
	for _, state := range []CoreStates{CoreStates_STARTED, CoreStates_NO_AVAILABLE_PROXIES, CoreStates_STOPPED} {
		setCoreState(state)
		r := heartbeatNow(time.Now(), 0)
		require.Equal(t, state.String(), r.CoreState)
		_, err := time.Parse(time.RFC3339, r.SeenAt)
		require.NoError(t, err)
	}
}
