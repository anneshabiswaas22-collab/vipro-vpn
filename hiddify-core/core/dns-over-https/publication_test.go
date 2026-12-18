package shield

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// Hold the publication barrier as the writer does after its transaction.
// Polling, resubmission and delivery must all honor the same barrier.
func TestAllAppliedReadersWaitForPublication(t *testing.T) {
	dir, account, _ := setup(t)
	account.Targets = []Target{{"audit", "https://127.0.0.1:1/notify", randomKey()}}
	saveAccounts(t, dir, account)
	ten := open(t, dir).tenants[0]
	req := protect()
	req.Target = "audit"
	original, fresh, err := ten.submit("once", req)
	require.NoError(t, err)
	require.True(t, fresh)
	_, err = ten.apply(t.Context())
	require.NoError(t, err)
	type observation struct {
		path  string
		entry *job
		err   error
		fresh bool
	}
	started := make(chan struct{}, 3)
	done := make(chan observation, 3)
	ten.mu.Lock()
	go func() {
		started <- struct{}{}
		entry, _, err := ten.watch(original.ID)
		done <- observation{"subscription", entry, err, false}
	}()
	go func() {
		started <- struct{}{}
		entry, fresh, err := ten.submit("once", req)
		done <- observation{"retry", entry, err, fresh}
	}()
	go func() {
		started <- struct{}{}
		entry, _, err := ten.first(ten.targets["audit"].queue)
		done <- observation{"webhook", entry, err, false}
	}()
	for range 3 {
		<-started
	}
	select {
	case early := <-done:
		ten.mu.Unlock()
		t.Fatalf("%s ignored the policy publication barrier", early.path)
	case <-time.After(40 * time.Millisecond):
		ten.mu.Unlock()
	}
	for range 3 {
		select {
		case obs := <-done:
			require.NoError(t, obs.err, obs.path)
			require.NotNil(t, obs.entry, obs.path)
			require.False(t, obs.fresh, obs.path)
			require.Equal(t, "applied", obs.entry.last().Status, obs.path)
			require.Equal(t, original.ID, obs.entry.ID, obs.path)
			require.Equal(t, obs.entry.ID, ten.active.Load().ID, obs.path)
			require.True(t, ten.active.Load().blocks("ads.example."), obs.path)
		case <-time.After(2 * time.Second):
			t.Fatal("consumer did not resume after publication")
		}
	}
}
