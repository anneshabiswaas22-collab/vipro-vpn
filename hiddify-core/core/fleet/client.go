package fleet

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"time"

	"github.com/hiddify/hiddify-core/core/fleet/policy"
)

// Client speaks only to a numeric loopback listener. It never sends a bearer
// token through a proxy or follows redirects.
type Client struct {
	base, token string
	http        *http.Client
}

func Loopback(address string) bool {
	addr, err := netip.ParseAddrPort(address)
	return err == nil && addr.Addr().IsLoopback() && addr.Addr().Zone() == ""
}

func NewClient(address, token string) (*Client, error) {
	if !Loopback(address) || len(token) < 32 || len(token) > 128 {
		return nil, errors.New("invalid local address or token")
	}
	return &Client{"http://" + address + Path, token, &http.Client{
		Timeout:       5 * time.Second,
		Transport:     &http.Transport{DialContext: (&net.Dialer{Timeout: 1500 * time.Millisecond}).DialContext, IdleConnTimeout: 15 * time.Second},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

func (c *Client) call(ctx context.Context, path, key string, body []byte) ([]byte, error) {
	method := http.MethodGet
	if body != nil {
		method = http.MethodPost
	}
	r, err := http.NewRequestWithContext(ctx, method, c.base+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	r.Header.Set("Authorization", "Bearer "+c.token)
	if body != nil {
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Idempotency-Key", key)
	}
	res, err := c.http.Do(r)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != 200 && res.StatusCode != 202 {
		return nil, fmt.Errorf("fleet HTTP %d (request %s)", res.StatusCode, res.Header.Get("X-Correlation-ID"))
	}
	return io.ReadAll(io.LimitReader(res.Body, 16<<10))
}

func (c *Client) Submit(ctx context.Context, key string, r policy.Request) (Job, error) {
	if !r.Valid() || !keyPattern.MatchString(key) {
		return Job{}, errors.New("invalid rollout")
	}
	body, _ := json.Marshal(r)
	return c.job(ctx, "", key, body)
}

func (c *Client) Job(ctx context.Context, id string) (Job, error) {
	if !jobID.MatchString(id) {
		return Job{}, errNotFound
	}
	return c.job(ctx, "/"+id, "", nil)
}

func (c *Client) job(ctx context.Context, path, key string, body []byte) (Job, error) {
	data, err := c.call(ctx, path, key, body)
	if err != nil {
		return Job{}, err
	}
	var j Job
	err = json.Unmarshal(data, &j)
	return j, err
}

// Fetch returns only a signed document matching the independent MDM pin.
func (c *Client) Fetch(ctx context.Context, enrollment string) ([]byte, error) {
	body, err := c.call(ctx, "/policy", "", nil)
	if err != nil {
		return nil, err
	}
	if _, err := policy.Verify(body, enrollment); err != nil {
		return nil, err
	}
	return body, nil
}
