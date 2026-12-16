package rebac

import (
	"context"
	"math"
	"net/http"
	"time"

	v1 "github.com/authzed/authzed-go/proto/authzed/api/v1"
	"github.com/hiddify/hiddify-core/auth/rebac/contract"
	"github.com/hiddify/hiddify-core/internal/provider"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// All state belongs to one fixed organization and subject and is accessed
// under the enrollment gate. Only transient provider failures can use cache.
type limiter struct {
	tokens, rate float64
	last         time.Time
	circuit      provider.Circuit
}

func (l *limiter) take(now time.Time) bool {
	const burst = 20
	if l.last.IsZero() {
		l.tokens = burst
		l.rate = 10
	}
	l.tokens = math.Min(burst, l.tokens+now.Sub(l.last).Seconds()*l.rate)
	l.last = now
	if l.tokens < 1 {
		return false
	}
	l.tokens--
	return true
}

func (l *limiter) failed(now time.Time) {
	l.rate = math.Max(1, l.rate/2)
	l.circuit.Failed(now)
}

func (a *adapter) remote(ctx context.Context, q request, d *decision) int {
	read := q.Action == contract.Read
	if a.limits.circuit.Ready(ctx, a.now(), a.healthy) {
		resp, err := a.check(ctx, q)
		if err == nil {
			a.limits.rate = math.Min(10, a.limits.rate+1)
			if resp.GetPermissionship() != v1.CheckPermissionResponse_PERMISSIONSHIP_HAS_PERMISSION || resp.GetCheckedAt().GetToken() == "" {
				a.readUntil = time.Time{}
				return http.StatusForbidden
			}
			d.ZedToken = resp.GetCheckedAt().GetToken()
			if read {
				a.readUntil = a.now().Add(60 * time.Second)
				a.readToken = d.ZedToken
			}
			return http.StatusOK
		}
		if !transient(err) && status.Code(err) != codes.DeadlineExceeded {
			a.readUntil = time.Time{}
			return http.StatusForbidden
		}
		a.limits.failed(a.now())
	}
	if read && q.ZedToken == "" && a.now().Before(a.readUntil) {
		d.Degraded = true
		d.ZedToken = a.readToken
		return http.StatusOK
	}
	d.Code = "OWN19_PROVIDER_UNAVAILABLE"
	d.Retryable = true
	return http.StatusServiceUnavailable
}

func transient(err error) bool {
	switch status.Code(err) {
	case codes.ResourceExhausted, codes.Unavailable, codes.Internal:
		return true
	}
	return false
}

func (a *adapter) check(ctx context.Context, q request) (*v1.CheckPermissionResponse, error) {
	consistency := &v1.Consistency{Requirement: &v1.Consistency_FullyConsistent{FullyConsistent: true}}
	permission := "manage"
	if q.Action == contract.Read {
		permission = "product_member"
		if q.ZedToken != "" {
			consistency.Requirement = &v1.Consistency_AtLeastAsFresh{AtLeastAsFresh: &v1.ZedToken{Token: q.ZedToken}}
		}
	}
	req := &v1.CheckPermissionRequest{
		Resource:   &v1.ObjectReference{ObjectType: "organization", ObjectId: a.config.Tenant},
		Subject:    &v1.SubjectReference{Object: &v1.ObjectReference{ObjectType: "user", ObjectId: a.config.R22.UserID}},
		Permission: permission, Consistency: consistency,
	}
	if err := req.Validate(); err != nil {
		return nil, status.Error(codes.InvalidArgument, "invalid Authzed check")
	}
	// Reserve time for a bounded response and an eligible offline read.
	deadline, _ := ctx.Deadline()
	ctx, cancel := context.WithDeadline(ctx, deadline.Add(-250*time.Millisecond))
	defer cancel()
	for attempt := 0; ; attempt++ {
		resp, err := a.client.CheckPermission(ctx, req)
		if attempt >= 3 || !transient(err) || a.backoff(ctx, attempt) != nil {
			return resp, err
		}
	}
}
