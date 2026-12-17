package shield

import (
	"bytes"
	"context"
	"encoding/base64"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/miekg/dns"
)

// RFC 8484 requests are authorized with a pinned TLS client leaf. The
// queue's bearer credential can never be used to send DNS queries.
func (s *Service) doh(w http.ResponseWriter, r *http.Request) {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		reject(w, 401, "CLIENT_CERT_REQUIRED")
		return
	}
	cert := r.TLS.PeerCertificates[0]
	t := s.certs[digest(cert.Raw)]
	now := time.Now()
	if t == nil || now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) || now.UnixMilli() >= t.config.ExpiresMS {
		reject(w, 403, "FORBIDDEN")
		return
	}
	var data []byte
	var err error
	switch r.Method {
	case http.MethodPost:
		typ, _, _ := mime.ParseMediaType(single(r.Header, "Content-Type"))
		if typ != "application/dns-message" || r.URL.RawQuery != "" {
			reject(w, 415, "EXPECTED_DNS_MESSAGE")
			return
		}
		data, err = io.ReadAll(io.LimitReader(r.Body, 65536))
	case http.MethodGet:
		args, parseErr := url.ParseQuery(r.URL.RawQuery)
		if parseErr != nil || len(args) != 1 || len(args["dns"]) != 1 {
			reject(w, 400, "INVALID_DNS_MESSAGE")
			return
		}
		data, err = base64.RawURLEncoding.Strict().DecodeString(args.Get("dns"))
	default:
		w.Header().Set("Allow", "GET, POST")
		reject(w, 405, "METHOD_NOT_ALLOWED")
		return
	}
	var q dns.Msg
	if err != nil || len(data) > 65535 || q.Unpack(data) != nil || q.Response || q.Opcode != dns.OpcodeQuery ||
		q.Truncated || len(q.Question) != 1 || len(q.Answer)+len(q.Ns) > 0 || q.Question[0].Qclass != dns.ClassINET ||
		q.Question[0].Qtype == dns.TypeAXFR || q.Question[0].Qtype == dns.TypeIXFR || strings.Contains(q.Question[0].Name, `\`) ||
		len(q.Extra) > 1 || len(q.Extra) == 1 && q.IsEdns0() == nil {
		reject(w, 400, "INVALID_DNS_MESSAGE")
		return
	}
	p := t.active.Load()
	reply := new(dns.Msg)
	switch {
	case p != nil && p.blocks(q.Question[0].Name):
		reply.SetRcode(&q, dns.RcodeRefused)
	case p == nil || t.degraded():
		reply.SetRcode(&q, dns.RcodeServerFailure)
	default:
		answer := t.exchange(r, &q)
		// Do not return an answer that raced a policy change or outage.
		current := t.active.Load()
		switch {
		case current != nil && current.blocks(q.Question[0].Name):
			reply.SetRcode(&q, dns.RcodeRefused)
		case answer == nil || current != p || t.degraded():
			reply.SetRcode(&q, dns.RcodeServerFailure)
		case p.blockedAnswer(answer):
			reply.SetRcode(&q, dns.RcodeRefused)
		default:
			reply = answer
		}
	}
	reply.Compress = true
	raw, err := reply.Pack()
	if err != nil || len(raw) > 65535 {
		reject(w, 502, "INVALID_DNS_REPLY")
		return
	}
	w.Header().Set("Content-Type", "application/dns-message")
	_, _ = w.Write(raw)
}

func (p *policy) blockedAnswer(reply *dns.Msg) bool {
	for _, rr := range reply.Answer {
		if p.blocks(rr.Header().Name) {
			return true
		}
		var target string
		switch v := rr.(type) {
		case *dns.CNAME:
			target = v.Target
		case *dns.DNAME:
			target = v.Target
		case *dns.SVCB:
			target = v.Target
		case *dns.HTTPS:
			target = v.Target
		}
		if p.blocks(target) {
			return true
		}
	}
	return false
}

func (t *tenant) exchange(r *http.Request, q *dns.Msg) *dns.Msg {
	// Rebuild a single question. Omit cookies, client subnet, padding,
	// incoming HTTP headers and the caller's message ID.
	out := &dns.Msg{MsgHdr: dns.MsgHdr{RecursionDesired: q.RecursionDesired, CheckingDisabled: q.CheckingDisabled}, Question: q.Question}
	if opt := q.IsEdns0(); opt != nil {
		out.SetEdns0(1232, opt.Do())
	}
	body, err := out.Pack()
	if err != nil {
		return nil
	}
	ctx := r.Context()
	if t.config.PoolHeartbeat != "" {
		// Keep the usual resolver deadline when healthy, but cancel connections
		// and body reads promptly when the pool disappears mid-request.
		var cancel context.CancelFunc
		ctx, cancel = context.WithCancel(ctx)
		defer cancel()
		go func() {
			tick := time.NewTicker(75 * time.Millisecond)
			defer tick.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-tick.C:
					if t.degraded() {
						cancel()
						return
					}
				}
			}
		}()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, t.config.Resolver, bytes.NewReader(body))
	if err != nil {
		return nil
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	resp, err := t.client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	typ, _, _ := mime.ParseMediaType(single(resp.Header, "Content-Type"))
	if resp.StatusCode != 200 || typ != "application/dns-message" {
		return nil
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 65536))
	var msg dns.Msg
	if err != nil || len(raw) > 65535 || msg.Unpack(raw) != nil || !msg.Response || msg.Id != 0 ||
		msg.Opcode != dns.OpcodeQuery || msg.Truncated || len(msg.Question) != 1 {
		return nil
	}
	a, b := msg.Question[0], q.Question[0]
	if !strings.EqualFold(a.Name, b.Name) || a.Qclass != b.Qclass || a.Qtype != b.Qtype {
		return nil
	}
	msg.Id = q.Id
	return &msg
}
