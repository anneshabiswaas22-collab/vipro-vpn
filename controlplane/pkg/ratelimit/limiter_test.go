package ratelimit

import (
	"testing"
	"time"
)

func TestPerTenantTokenBucketIsolation(t *testing.T) {
	lim := NewLimiter(1, 2)
	now := time.Now()
	lim.now = func() time.Time { return now }

	if ok, _ := lim.Allow("tenant-a"); !ok {
		t.Fatal("expected 1st request allowed")
	}
	if ok, _ := lim.Allow("tenant-a"); !ok {
		t.Fatal("expected 2nd burst request allowed")
	}
	if ok, retryAfter := lim.Allow("tenant-a"); ok || retryAfter <= 0 {
		t.Fatalf("expected 3rd request rate-limited with retryAfter>0, got ok=%v retry=%v", ok, retryAfter)
	}
	// tenant-b must be unaffected
	if ok, _ := lim.Allow("tenant-b"); !ok {
		t.Fatal("expected tenant-b allowed independently")
	}
	// After 1 second refill, tenant-a gets 1 token back
	now = now.Add(time.Second)
	if ok, _ := lim.Allow("tenant-a"); !ok {
		t.Fatal("expected tenant-a allowed after refill")
	}
}
