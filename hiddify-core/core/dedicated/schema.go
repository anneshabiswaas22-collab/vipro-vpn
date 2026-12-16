// Package dedicated summarizes completed, redacted service health reports.
// It accepts no addresses, destinations, provider names or free-form text.
package dedicated

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"strings"
)

const (
	Version   = "internal.core.v1"
	Path      = "/api/v2/vipro_vpn/dedicated-regional-osint-exit-pools"
	EventName = "com.aether.r28.dedicated_regional_osint_exit_pools.v1"
	maxChecks = 64
)

var (
	regions    = regexp.MustCompile(`^[A-Z]{2}$`)
	checks     = []string{"AVAILABLE", "PARTIAL", "BLOCKED", "FAILED", "UNKNOWN"}
	states     = []string{"READY", "DEGRADED", "OFFLINE"}
	ErrInvalid = errors.New("invalid health report")
)

// Report contains the only fields retained from the core. The ordered list
// preserves evidence positions but removes service names and response data.
type Report struct {
	Version      string   `json:"version"`
	Region       string   `json:"region"`
	PoolState    string   `json:"pool_state"`
	Observations []string `json:"observations"`
}

func (r Report) Validate() error {
	if r.Version != Version || !regions.MatchString(r.Region) || !slices.Contains(states, r.PoolState) ||
		len(r.Observations) == 0 || len(r.Observations) > maxChecks {
		return ErrInvalid
	}
	for _, status := range r.Observations {
		if !slices.Contains(checks, status) {
			return ErrInvalid
		}
	}
	return nil
}

type Counts struct {
	Available int `json:"available"`
	Partial   int `json:"partial"`
	Blocked   int `json:"blocked"`
	Failed    int `json:"failed"`
	Unknown   int `json:"unknown"`
}

// Span indexes the canonical source, the observations joined by one LF.
type Span struct {
	Start  int    `json:"start"`
	End    int    `json:"end"`
	Status string `json:"status"`
}

type Analysis struct {
	Region         string `json:"region"`
	PoolState      string `json:"pool_state"`
	Counts         Counts `json:"counts"`
	Score          int    `json:"score"`
	ConfidenceBP   int    `json:"confidence_bp"`
	SourceSHA256   string `json:"source_sha256"`
	Evidence       Span   `json:"evidence"`
	Method         string `json:"method"`
	FallbackReason string `json:"fallback_reason,omitempty"`
}

func digest(data []byte) string {
	h := sha256.Sum256(data)
	return hex.EncodeToString(h[:])
}

func encode(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	} // only closed, nonrecursive wire types
	return b
}

// A model may highlight a different supported observation. It cannot
// change the measured counts, availability score or coverage ceiling.
func summarize(r Report) (Analysis, string) {
	source := strings.Join(r.Observations, "\n")
	a := Analysis{Region: r.Region, PoolState: r.PoolState, SourceSHA256: digest([]byte(source)), Method: "local"}
	pos, worst := 0, -1
	for _, status := range r.Observations {
		rank := 0
		switch status {
		case "AVAILABLE":
			a.Counts.Available++
		case "PARTIAL":
			a.Counts.Partial++
			rank = 2
		case "BLOCKED":
			a.Counts.Blocked++
			rank = 3
		case "FAILED":
			a.Counts.Failed++
			rank = 4
		case "UNKNOWN":
			a.Counts.Unknown++
			rank = 1
		}
		if rank > worst {
			a.Evidence = Span{pos, pos + len(status), status}
			worst = rank
		}
		pos += len(status) + 1
	}
	n := len(r.Observations)
	known := n - a.Counts.Unknown
	a.Score = (100*a.Counts.Available + 50*a.Counts.Partial) / n
	// Four observations of prior uncertainty temper small samples.
	a.ConfidenceBP = 10000 * known / (n + 4)
	switch {
	case r.PoolState != "READY":
		a.FallbackReason = "pool_degraded"
	case known == 0 || r.Region == "ZZ":
		a.FallbackReason = "insufficient_evidence"
	case known == a.Counts.Failed:
		a.FallbackReason = "no_responses"
	}
	return a, source
}

// JSON Schema draft 2020-12. Reuse the validator's enums and limits.
func object(fields map[string]any) map[string]any {
	required := make([]string, 0, len(fields))
	for k := range fields {
		required = append(required, k)
	}
	slices.Sort(required)
	return map[string]any{"type": "object", "properties": fields, "required": required, "additionalProperties": false}
}

func integer(max int) map[string]any {
	return map[string]any{"type": "integer", "minimum": 0, "maximum": max}
}

func predictionFields() map[string]any {
	return map[string]any{
		"source_sha256": map[string]any{"type": "string", "pattern": "^[a-f0-9]{64}$"},
		"confidence_bp": integer(10000),
		"evidence": object(map[string]any{
			"start": integer(10 * maxChecks), "end": integer(10 * maxChecks),
			"status": map[string]any{"enum": checks},
		}),
	}
}

func modelSchema() map[string]any {
	return object(predictionFields())
}

func analysisSchema() map[string]any {
	fields := predictionFields()
	fields["region"] = map[string]any{"type": "string", "pattern": regions.String()}
	fields["pool_state"] = map[string]any{"enum": states}
	fields["score"] = integer(100)
	fields["counts"] = object(map[string]any{
		"available": integer(maxChecks), "partial": integer(maxChecks),
		"blocked": integer(maxChecks), "failed": integer(maxChecks), "unknown": integer(maxChecks),
	})
	fields["method"] = map[string]any{"enum": []string{"r38", "local"}}
	schema := object(fields)
	// Local analysis always explains why it did not use the model.
	fields["fallback_reason"] = map[string]any{"enum": []string{
		"pool_degraded", "insufficient_evidence", "no_responses", "local_only",
		"interrupted", "provider_unavailable", "unverified_output",
	}}
	schema["if"] = map[string]any{"properties": map[string]any{"method": map[string]any{"const": "local"}}}
	schema["then"] = map[string]any{"required": []string{"fallback_reason"}}
	schema["else"] = map[string]any{"properties": map[string]any{"fallback_reason": false}}
	return schema
}

func reportSchema() map[string]any {
	schema := object(map[string]any{
		"version":      map[string]any{"const": Version},
		"region":       map[string]any{"type": "string", "pattern": regions.String()},
		"pool_state":   map[string]any{"enum": states},
		"observations": map[string]any{"type": "array", "minItems": 1, "maxItems": maxChecks, "items": map[string]any{"enum": checks}},
	})
	schema["$schema"] = "https://json-schema.org/draft/2020-12/schema"
	schema["$defs"] = map[string]any{"structured_output": modelSchema(), "analysis": analysisSchema()}
	return schema
}
