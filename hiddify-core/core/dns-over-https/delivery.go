package shield

import (
	"bytes"
	"context"
	"crypto/hmac"
	"encoding/hex"
	"io"
	"math/rand/v2"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	bolt "go.etcd.io/bbolt"
)

type CloudEvent struct {
	SpecVersion string  `json:"specversion"`
	Type        string  `json:"type"`
	Source      string  `json:"source"`
	ID          string  `json:"id"`
	Time        string  `json:"time"`
	ContentType string  `json:"datacontenttype"`
	Data        Applied `json:"data"`
}

type Applied struct {
	Version  string `json:"version"`
	Mode     string `json:"mode"`
	Digest   string `json:"payload_sha256"`
	Checksum string `json:"audit_checksum"`
	Degraded bool   `json:"degraded_fallback_used"`
}

// Retries always serialize the original application event, never the
// changing delivery history or any user-provided domain names.
func (t *tenant) event(j *job) []byte {
	e := j.Events[1]
	return encode(CloudEvent{"1.0", EventType, "urn:vipro:dns-shield:" + t.config.Tenant, j.ID,
		time.UnixMilli(e.AtMS).UTC().Format(time.RFC3339Nano), "application/json",
		Applied{Version, j.Request.Mode, j.Digest, e.Checksum, e.Degraded}})
}

// Receive is the transactional half of the webhook protocol. Acknowledge
// with 2xx only after it returns nil. The callback must keep its effects
// inside tx (or add an idempotent outbox entry there).
func Receive(db *bolt.DB, key, body []byte, signature string, apply func(*bolt.Tx, CloudEvent) error) error {
	var event CloudEvent
	if db == nil || apply == nil || len(key) != 32 || len(body) > 8192 || !hmac.Equal([]byte(signature), []byte("sha256="+hex.EncodeToString(mac(key, body)))) ||
		decode(body, &event) != nil || event.Type != EventType || event.SpecVersion != "1.0" || event.Data.Version != Version ||
		!hexID.MatchString(event.ID) || !strings.HasPrefix(event.Source, "urn:vipro:dns-shield:") ||
		!identifier.MatchString(strings.TrimPrefix(event.Source, "urn:vipro:dns-shield:")) ||
		!hexID.MatchString(event.Data.Checksum) || !hexID.MatchString(event.Data.Digest) ||
		event.ContentType != "application/json" || event.Data.Mode != "protect" && event.Data.Mode != "pause" {
		return ErrInvalid
	}
	if _, err := time.Parse(time.RFC3339Nano, event.Time); err != nil {
		return ErrInvalid
	}
	return db.Update(func(tx *bolt.Tx) error {
		inbox, err := tx.CreateBucketIfNotExists([]byte(entity + "/inbox"))
		if err != nil {
			return err
		}
		k := []byte(event.Source + "/" + event.ID)
		hash := []byte(digest(body))
		if old := inbox.Get(k); old != nil {
			if !bytes.Equal(old, hash) {
				return errConflict
			}
			return nil
		}
		if err := apply(tx, event); err != nil {
			return err
		}
		return inbox.Put(k, hash)
	})
}

type delivery struct {
	signal
	owner       *tenant
	target      Target
	queue       []byte
	fingerprint string
	secret      []byte
}

type breaker struct {
	Failures []int64
	ProbeMS  int64
}

func (b *breaker) record(now int64) {
	for len(b.Failures) > 0 && b.Failures[0] <= now-30_000 {
		b.Failures = b.Failures[1:]
	}
	b.Failures = append(b.Failures, now)
	if len(b.Failures) >= 5 {
		b.ProbeMS = now + 15_000
	}
}

func (d *delivery) breakerKey() []byte { return []byte("breaker/" + d.fingerprint) }

func (d *delivery) gate(ctx context.Context) (breaker, error) {
	var b breaker
	t := d.owner
	err := t.db.View(func(tx *bolt.Tx) error { return t.get(tx, meta, d.breakerKey(), &b) })
	if err != nil && err != errMissing {
		return b, err
	}
	if b.ProbeMS == 0 || b.ProbeMS > time.Now().UnixMilli() {
		return b, nil
	}
	endpoint, _ := url.Parse(d.target.URL)
	endpoint.Path, endpoint.RawPath = "/healthz", ""
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
	ok, _, _ := d.send(req)
	if ok {
		b = breaker{}
	} else {
		b.ProbeMS = time.Now().Add(15 * time.Second).UnixMilli()
	}
	return b, t.db.Update(func(tx *bolt.Tx) error { return t.put(tx, meta, d.breakerKey(), b) })
}

func (d *delivery) send(req *http.Request) (ok, retry bool, after time.Duration) {
	resp, err := d.owner.client.Do(req)
	if err != nil {
		return false, true, 0
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	code := resp.StatusCode
	value := resp.Header.Get("Retry-After")
	if sec, err := strconv.ParseUint(value, 10, 32); err == nil {
		after = time.Duration(sec) * time.Second
	} else if date, err := http.ParseTime(value); err == nil {
		after = time.Until(date)
	}
	return code >= 200 && code < 300, code == 429 || code >= 500, min(after, time.Hour)
}

func (d *delivery) step(ctx context.Context) (int64, error) {
	t := d.owner
	j, at, err := t.first(d.queue)
	if err != nil || j == nil {
		return at, err
	}
	if j.done() || len(j.Events) < 2 || j.Events[1].Status != "applied" || j.Request.Target != d.target.Name {
		return 0, errIntegrity
	}
	if t.degraded() {
		// The policy has already taken effect locally. Never consume
		// retries or contact a target outside the configured VPN pool.
		return time.Now().Add(time.Second).UnixMilli(), nil
	}
	b, err := d.gate(ctx)
	if err != nil || b.ProbeMS != 0 {
		return b.ProbeMS, err
	}
	attempt := j.last().Attempt
	status := "failed"
	var next int64
	if j.TargetHash == d.fingerprint {
		body := t.event(j)
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, d.target.URL, bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/cloudevents+json")
		req.Header.Set("Idempotency-Key", j.ID)
		req.Header.Set("X-Vipro-Signature", "sha256="+hex.EncodeToString(mac(d.secret, body)))
		ok, retry, after := d.send(req)
		if ctx.Err() != nil {
			return 0, nil
		}
		attempt++
		now := time.Now()
		switch {
		case ok:
			status = "delivered"
			b = breaker{}
		case retry:
			b.record(now.UnixMilli())
			if attempt <= 3 {
				status = "retrying"
				base := 100 * time.Millisecond << (attempt - 1)
				delay := base + rand.N(base)
				next = max(now.Add(max(delay, after)).UnixMilli(), b.ProbeMS)
			}
		}
	}
	j.advance(status, time.Now().UnixMilli(), j.last().Degraded, attempt, next)
	err = t.db.Update(func(tx *bolt.Tx) error {
		if err := tx.Bucket(d.queue).Delete(queueKey(at, j.Order)); err != nil {
			return err
		}
		if next != 0 {
			if err := t.put(tx, d.queue, queueKey(next, j.Order), j.ID); err != nil {
				return err
			}
		}
		if err := t.put(tx, meta, d.breakerKey(), b); err != nil {
			return err
		}
		return t.put(tx, jobs, []byte(j.ID), j)
	})
	t.notify()
	return time.Now().UnixMilli(), err
}
