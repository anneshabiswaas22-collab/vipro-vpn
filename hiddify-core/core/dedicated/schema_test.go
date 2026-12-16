package dedicated

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func report(state string) Report {
	return Report{Version, "DE", state, []string{"AVAILABLE", "PARTIAL", "FAILED", "UNKNOWN", "BLOCKED"}}
}

func TestReportContract(t *testing.T) {
	require.Equal(t, "/api/v2/vipro_vpn/dedicated-regional-osint-exit-pools", Path)
	require.Equal(t, "com.aether.r28.dedicated_regional_osint_exit_pools.v1", EventName)
	require.Equal(t, "internal.core.v1", Version)
	r := report("READY")
	require.NoError(t, r.Validate())
	a, source := summarize(r)
	require.Equal(t, "AVAILABLE\nPARTIAL\nFAILED\nUNKNOWN\nBLOCKED", source)
	require.Equal(t, 30, a.Score)
	require.Equal(t, 4444, a.ConfidenceBP)
	require.Equal(t, Counts{1, 1, 1, 1, 1}, a.Counts)
	require.Equal(t, Span{18, 24, "FAILED"}, a.Evidence)
	require.Equal(t, "FAILED", source[a.Evidence.Start:a.Evidence.End])
	require.Equal(t, digest([]byte(source)), a.SourceSHA256)
	require.Equal(t, "local_only", analyze(t.Context(), r, nil).FallbackReason)
	for _, invalid := range []Report{
		{"v0", "DE", "READY", r.Observations}, {Version, "de", "READY", r.Observations},
		{Version, "US", "BAD", r.Observations}, {Version, "US", "READY", nil},
		{Version, "US", "READY", []string{"CHECKING"}}, {Version, "US", "READY", make([]string, maxChecks+1)},
	} {
		require.ErrorIs(t, invalid.Validate(), ErrInvalid)
	}
	for _, tc := range []struct {
		r      Report
		reason string
	}{
		{report("DEGRADED"), "pool_degraded"}, {report("OFFLINE"), "pool_degraded"},
		{Report{Version, "IN", "READY", []string{"UNKNOWN"}}, "insufficient_evidence"},
		{Report{Version, "ZZ", "READY", []string{"AVAILABLE"}}, "insufficient_evidence"},
		{Report{Version, "IN", "READY", []string{"FAILED", "UNKNOWN"}}, "no_responses"},
	} {
		// An uninitialized bridge would panic if a degraded input used it.
		got := analyze(t.Context(), tc.r, &bridge{})
		require.Equal(t, tc.reason, got.FallbackReason)
		require.Equal(t, got, analyze(t.Context(), tc.r, nil))
	}
}

func TestPredictionMustBeGrounded(t *testing.T) {
	a, source := summarize(report("READY"))
	body := fmt.Sprintf(`{"source_sha256":%q,"confidence_bp":7500,"evidence":{"start":33,"end":40,"status":"BLOCKED"}}`, a.SourceSHA256)
	for _, bad := range []string{
		strings.Replace(body, a.SourceSHA256, strings.Repeat("a", 64), 1),
		strings.Replace(body, "7500", "10001", 1),
		strings.Replace(body, "7500", "null", 1),
		strings.Replace(body, `"start":33`, `"start":-4`, 1),
		strings.Replace(body, `"end":40`, `"end":999`, 1),
		strings.Replace(body, `"start":33`, `"start":null`, 1),
		strings.Replace(body, `"start":33`, `"start":32`, 1),
		strings.Replace(body, `"end":40`, `"end":39`, 1),
		strings.Replace(body, "BLOCKED", "FAILED", 1),
		strings.Replace(body, `"start":33,"end":40,"status":"BLOCKED"`, `"start":0,"end":9,"status":"AVAILABLE"`, 1),
	} {
		var p prediction
		require.NoError(t, json.Unmarshal([]byte(bad), &p))
		require.False(t, p.apply(&a, source), bad)
	}
	var p prediction
	require.NoError(t, json.Unmarshal([]byte(body), &p))
	require.True(t, p.apply(&a, source))
	require.Equal(t, 3333, a.ConfidenceBP)
	require.Equal(t, 30, a.Score)
	require.Equal(t, "BLOCKED", a.Evidence.Status)
}

func FuzzEvidence(f *testing.F) {
	f.Add(18, 24, "FAILED")
	f.Add(-1, 90, "UNKNOWN")
	f.Add(0, 9, "AVAILABLE")
	f.Fuzz(func(t *testing.T, start, end int, status string) {
		a, source := summarize(report("READY"))
		confidence := 5000
		p := prediction{SourceSHA256: a.SourceSHA256, ConfidenceBP: &confidence}
		p.Evidence.Start, p.Evidence.End, p.Evidence.Status = &start, &end, status
		if p.apply(&a, source) {
			require.Equal(t, status, source[start:end])
			require.Contains(t, checks, status)
			require.LessOrEqual(t, a.ConfidenceBP, 4444)
		}
	})
}

func BenchmarkDegradedFallback(b *testing.B) {
	r := report("DEGRADED")
	r.Observations = make([]string, maxChecks)
	for i := range r.Observations {
		r.Observations[i] = checks[i%len(checks)]
	}
	for b.Loop() {
		if analyze(context.Background(), r, nil).FallbackReason != "pool_degraded" {
			b.Fatal("expected degraded fallback")
		}
	}
}
