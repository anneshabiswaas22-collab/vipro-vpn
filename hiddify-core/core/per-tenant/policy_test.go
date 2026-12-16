package meter

import (
	"crypto/ed25519"
	"encoding/hex"
	"math"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

const epoch int64 = 1800000000000

func policy() Policy {
	return Policy{Version: Version, Tenant: "red", Revision: 1, ValidFrom: epoch - 1000, Expires: epoch + 60000, MaxAge: 5000, Root: "admit",
		Rules: []Rule{
			{ID: "admit", Op: "all", Inputs: []string{"traffic", "abuse"}},
			{ID: "traffic", Op: "bytes_below", Limit: 1000},
			{ID: "abuse", Op: "abuse_below", Limit: 3},
		},
	}
}

func sign(key ed25519.PrivateKey, p Policy) signedPolicy {
	raw := encode(p)
	return signedPolicy{raw, hash(raw), hex.EncodeToString(ed25519.Sign(key, SignatureMessage(raw)))}
}

func TestSignatureTimeAndDAG(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	signed := sign(key, policy())
	compiled, err := signed.verify("red", pub, epoch)
	require.NoError(t, err)
	for _, tc := range []struct {
		usage     Totals
		requested uint64
		allowed   bool
	}{
		{Totals{400, 500, 2}, 100, true},
		{Totals{400, 500, 2}, 101, false},
		{Totals{400, 600, 0}, 0, false},
		{Totals{0, 0, 3}, 0, false},
		{Totals{1, 0, 0}, math.MaxUint64, false},
	} {
		require.Equal(t, tc.allowed, compiled.allows(tc.usage, tc.requested))
	}
	_, err = signed.verify("blue", pub, epoch)
	require.ErrorIs(t, err, errInvalid)
	_, err = signed.verify("red", pub, epoch+60000)
	require.ErrorIs(t, err, errInvalid)
	for _, change := range []func(*signedPolicy){
		func(s *signedPolicy) { s.SHA256 = strings.Repeat("0", 64) },
		func(s *signedPolicy) { s.Signature = "not-hex" },
		func(s *signedPolicy) { s.Body = append(s.Body, ' '); s.SHA256 = hash(s.Body) },
	} {
		bad := sign(key, policy())
		change(&bad)
		_, err = bad.verify("red", pub, epoch)
		require.ErrorIs(t, err, errSignature)
	}
	for _, bad := range []func(*Policy){
		func(p *Policy) { p.Version = "other" },
		func(p *Policy) { p.Revision = 0 },
		func(p *Policy) { p.ValidFrom = epoch + 1 },
		func(p *Policy) { p.MaxAge = 0 },
		func(p *Policy) { p.Rules = nil },
		func(p *Policy) { p.Rules[1].Limit = 0 },
		func(p *Policy) { p.Rules[0].Op = "any" }, // one branch would bypass each limit
		func(p *Policy) { p.Rules[0].Inputs = []string{"traffic", "traffic"} },
		func(p *Policy) { p.Rules[0].Inputs = []string{"traffic", "admit"} },
		func(p *Policy) { p.Rules[0].Inputs = []string{"traffic", "missing"} },
		func(p *Policy) { p.Rules[0].Inputs = nil },
		func(p *Policy) { p.Rules[2].ID = "traffic" },
		func(p *Policy) { p.Rules[2].Op = "unknown" },
		func(p *Policy) { p.Rules = append(p.Rules, Rule{ID: "unused", Op: "bytes_below", Limit: 1}) },
	} {
		p := policy()
		bad(&p)
		_, err := sign(key, p).verify("red", pub, epoch)
		require.ErrorIs(t, err, errInvalid)
	}
	// The two alternatives share a quota node and both constrain incidents.
	p := policy()
	p.Rules = append(p.Rules, Rule{ID: "strict", Op: "abuse_below", Limit: 1},
		Rule{ID: "other", Op: "all", Inputs: []string{"traffic", "strict"}},
		Rule{ID: "either", Op: "any", Inputs: []string{"other", "admit"}})
	p.Root = "either"
	compiled, err = compile(p)
	require.NoError(t, err)
	require.True(t, compiled.allows(Totals{Abuse: 2}, 1))
	require.False(t, compiled.allows(Totals{Abuse: 3}, 1))
}

func sample() Sample { return Sample{Version, 1, epoch, 100, 200, 1, "READY"} }

func TestCumulativeCountersAndFailClosedBoundaries(t *testing.T) {
	var s state
	require.Equal(t, "NO_POLICY", s.decide(epoch, 1).Reason)
	plan, err := compile(policy())
	require.NoError(t, err)
	s.policy = plan
	require.Equal(t, "STALE_SAMPLE", s.decide(epoch, 0).Reason)
	require.NoError(t, s.observe(sample(), epoch))
	require.True(t, s.decide(epoch, 700).Allowed)
	require.False(t, s.decide(epoch, 701).Allowed)
	require.Equal(t, "STALE_SAMPLE", s.decide(epoch+5001, 0).Reason)
	require.Equal(t, "POLICY_INACTIVE", s.decide(epoch+60000, 0).Reason)
	for _, bad := range []Sample{
		sample(), {Version, 1, epoch + 1, 99, 201, 1, "READY"},
		{Version, 1, epoch + 1, 101, 201, 0, "READY"},
		{Version, 2, epoch + 1, math.MaxUint64, 0, 0, "READY"},
		{Version, 2, epoch + 1, 1, math.MaxUint64, 0, "READY"},
		{Version, 2, epoch + 1, 0, 0, math.MaxUint64, "READY"},
		{Version, 2, epoch + 9, 1, 1, 1, "READY"},
	} {
		before := s
		require.Error(t, s.observe(bad, epoch+2))
		require.Equal(t, before, s)
	}
	require.NoError(t, s.observe(Sample{Version, 1, epoch + 1, 120, 230, 1, "DEGRADED"}, epoch+1))
	require.Equal(t, Totals{120, 230, 1}, s.totals)
	d := s.decide(epoch+1, 1)
	require.False(t, d.Allowed)
	require.True(t, d.Degraded)
	require.Equal(t, "POOL_UNAVAILABLE", d.Reason)
	require.NoError(t, s.observe(Sample{Version, 2, epoch + 2, 5, 10, 2, "READY"}, epoch+2))
	require.Equal(t, Totals{125, 240, 3}, s.totals)
	require.Equal(t, "LIMIT_REACHED", s.decide(epoch+2, 0).Reason)
	require.ErrorIs(t, s.observe(Sample{Version, 1, epoch + 3, 300, 300, 5, "READY"}, epoch+3), errConflict)
}

func reportP99(b *testing.B, samples []time.Duration) {
	b.Helper()
	b.StopTimer()
	slices.Sort(samples)
	b.ReportMetric(float64(samples[(len(samples)*99-1)/100])/float64(time.Millisecond), "ms/p99")
}

func BenchmarkColdPolicy(b *testing.B) {
	public, key, err := ed25519.GenerateKey(nil)
	require.NoError(b, err)
	envelope := sign(key, policy())
	timings := make([]time.Duration, b.N)
	b.ResetTimer()
	for i := range b.N {
		begin := time.Now()
		p, err := envelope.verify("red", public, epoch)
		if err != nil || !p.allows(Totals{}, 10) {
			b.Fatal("policy was not accepted")
		}
		timings[i] = time.Since(begin)
	}
	reportP99(b, timings)
}
