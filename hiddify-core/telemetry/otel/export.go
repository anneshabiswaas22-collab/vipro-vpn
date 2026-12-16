package otel

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"time"

	"github.com/hiddify/hiddify-core/auth/rebac/contract"
	bolt "go.etcd.io/bbolt"
	collector "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	common "go.opentelemetry.io/proto/otlp/common/v1"
	resource "go.opentelemetry.io/proto/otlp/resource/v1"
	trace "go.opentelemetry.io/proto/otlp/trace/v1"
	"google.golang.org/protobuf/proto"
)

const batchSize = 64

func label(key, value string) *common.KeyValue {
	return &common.KeyValue{Key: key, Value: &common.AnyValue{Value: &common.AnyValue_StringValue{StringValue: value}}}
}

func metric(key string, value int64) *common.KeyValue {
	return &common.KeyValue{Key: key, Value: &common.AnyValue{Value: &common.AnyValue_IntValue{IntValue: value}}}
}

func flag(key string, value bool) *common.KeyValue {
	return &common.KeyValue{Key: key, Value: &common.AnyValue{Value: &common.AnyValue_BoolValue{BoolValue: value}}}
}

// One project per enrollment. Do not add identity, network, device, model
// or profile attributes, or install process-wide resource detectors.
func (o observation) span() *trace.Span {
	s := &trace.Span{
		Name: Event, TraceId: o.ID[:], SpanId: o.ID[:8], Flags: 1, Kind: trace.Span_SPAN_KIND_INTERNAL,
		StartTimeUnixNano: uint64(o.End - o.DurationUS*1000), EndTimeUnixNano: uint64(o.End),
		Attributes: []*common.KeyValue{label("vipro.operation", o.Operation), label("vipro.outcome", o.Outcome), flag("vipro.slow", o.Slow)},
	}
	if o.Operation == "core.traffic" {
		s.Attributes = append(s.Attributes, metric("vipro.bytes", o.Bytes))
	}
	if o.Operation == "ai.import_tip" {
		s.Attributes = append(s.Attributes, metric("vipro.tokens", o.Tokens), metric("vipro.estimated_cost_microusd", o.Cost), flag("vipro.cost_anomaly", o.CostAnomaly))
	}
	if o.Outcome == "error" {
		s.Status = &trace.Status{Code: trace.Status_STATUS_CODE_ERROR}
	}
	return s
}

func (h *Hook) batch() ([][]byte, []byte, error) {
	var keys [][]byte
	scope := &trace.ScopeSpans{Scope: &common.InstrumentationScope{Name: Version}}
	err := h.db.View(func(tx *bolt.Tx) error {
		q := tx.Bucket(outbox)
		if q == nil || q.Sequence() == 0 {
			return nil
		}
		if err := h.checkDestination(tx, q); err != nil {
			return err
		}
		cursor := q.Cursor()
		for k, v := cursor.First(); k != nil && len(keys) < batchSize; k, v = cursor.Next() {
			var o observation
			if err := json.Unmarshal(v, &o); err != nil {
				return err
			}
			keys = append(keys, bytes.Clone(k))
			scope.Spans = append(scope.Spans, o.span())
		}
		return nil
	})
	if err != nil || len(keys) == 0 {
		return nil, nil, err
	}
	body, err := proto.Marshal(&collector.ExportTraceServiceRequest{ResourceSpans: []*trace.ResourceSpans{{
		Resource:   &resource.Resource{Attributes: []*common.KeyValue{label("service.name", "vipro-vpn")}},
		ScopeSpans: []*trace.ScopeSpans{scope},
	}}})
	return keys, body, err
}

func (h *Hook) healthy(ctx context.Context) bool {
	u, _ := url.Parse(h.config.Endpoint)
	u.Path = h.config.HealthPath
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	resp, err := h.client.Do(req)
	if err != nil {
		return false
	}
	resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}

func (h *Hook) post(ctx context.Context, body []byte) (accepted, retry bool) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, h.config.Endpoint, bytes.NewReader(body))
	if err != nil {
		return false, false
	}
	id := sha256.Sum256(body)
	req.Header.Set("Idempotency-Key", hex.EncodeToString(id[:]))
	req.Header.Set("Authorization", "Bearer "+h.config.Token)
	req.Header.Set("Content-Type", "application/x-protobuf")
	resp, err := h.client.Do(req)
	if err != nil {
		return false, false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false, resp.StatusCode == 429 || resp.StatusCode >= 500 && resp.StatusCode < 600
	}
	// A partial response has no per-span identifiers. Retain the whole batch
	// with its original trace IDs so the receiver can deduplicate on replay.
	const max = 64 << 10
	data, err := io.ReadAll(io.LimitReader(resp.Body, max+1))
	var result collector.ExportTraceServiceResponse
	return err == nil && len(data) <= max && proto.Unmarshal(data, &result) == nil && result.GetPartialSuccess().GetRejectedSpans() == 0, false
}

// No journal transaction is held across a network call. A higher priority
// observation may have displaced a routine span while it was in flight.
func (h *Hook) flush(parent context.Context) bool {
	ctx, cancel := context.WithTimeout(parent, contract.Timeout)
	defer cancel()
	if !h.circuit.Ready(ctx, h.now(), h.healthy) {
		return false
	}
	keys, body, err := h.batch()
	if err != nil {
		h.offline.Store(true)
		return false
	}
	if len(keys) == 0 {
		return false
	}
	for attempt := 0; ; attempt++ {
		accepted, retry := h.post(ctx, body)
		if accepted {
			break
		}
		if !retry || attempt == 3 || h.wait(ctx, attempt) != nil {
			h.circuit.Failed(h.now())
			h.offline.Store(true)
			return false
		}
	}
	err = h.db.Update(func(tx *bolt.Tx) error {
		q := tx.Bucket(outbox)
		depth := q.Sequence()
		for _, key := range keys {
			if q.Get(key) != nil {
				if err := q.Delete(key); err != nil {
					return err
				}
				depth--
			}
		}
		return q.SetSequence(depth)
	})
	h.offline.Store(err != nil)
	return err == nil && len(keys) == batchSize
}

// Start owns the single exporter for this enrollment. Drain pending work on
// startup and leave unacknowledged spans on disk across shutdowns.
func (h *Hook) Start(parent context.Context) func() {
	if h.config.LocalOnly {
		return func() {}
	}
	ctx, cancel := context.WithCancel(parent)
	done := make(chan struct{})
	go func() {
		defer close(done)
		tick := time.NewTicker(2 * time.Second)
		defer tick.Stop()
		for {
			for ctx.Err() == nil && h.flush(ctx) {
			}
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			}
		}
	}()
	return func() { cancel(); <-done }
}
