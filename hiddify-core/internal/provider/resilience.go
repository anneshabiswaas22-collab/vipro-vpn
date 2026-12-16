// Package provider shares the enrollment service's outbound request safeguards.
package provider

import (
	"context"
	"math/rand/v2"
	"sync"
	"time"
)

// Circuit belongs to one upstream and one enrollment. Requests arriving
// during the single health probe do not block on the network.
type Circuit struct {
	mu       sync.Mutex
	failures []time.Time
	probeAt  time.Time
	probing  bool
}

func (c *Circuit) Failed(now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.probeAt.IsZero() {
		return
	}
	for len(c.failures) > 0 && now.Sub(c.failures[0]) >= 30*time.Second {
		c.failures = c.failures[1:]
	}
	c.failures = append(c.failures, now)
	if len(c.failures) >= 5 {
		c.probeAt = now.Add(15 * time.Second)
	}
}

func (c *Circuit) Ready(ctx context.Context, now time.Time, healthy func(context.Context) bool) bool {
	c.mu.Lock()
	if c.probeAt.IsZero() {
		c.mu.Unlock()
		return true
	}
	if c.probing || now.Before(c.probeAt) {
		c.mu.Unlock()
		return false
	}
	c.probing = true
	c.probeAt = now.Add(15 * time.Second)
	c.mu.Unlock()
	ok := healthy(ctx)
	c.mu.Lock()
	c.probing = false
	if ok {
		c.failures = nil
		c.probeAt = time.Time{}
	}
	c.mu.Unlock()
	return ok
}

func Jitter(ctx context.Context, attempt int) error {
	delay := 50 * time.Millisecond << attempt
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(delay + rand.N(delay)):
		return nil
	}
}
