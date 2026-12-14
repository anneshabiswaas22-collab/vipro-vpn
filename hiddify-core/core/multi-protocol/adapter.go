package mesh

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/netip"

	"github.com/google/uuid"
	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	singjson "github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"
)

// ResolveProfile reads a single private sing-box outbound or endpoint from the
// authenticated tenant's local catalog. It must not perform network requests.
type ResolveProfile func(tenant, profile string) (json.RawMessage, error)

// NewExecutor validates a plan without starting a tunnel or persisting secrets.
func NewExecutor(resolve ResolveProfile) Executor {
	return func(ctx context.Context, tenant string, plan Plan) error {
		_, err := BuildConfig(ctx, tenant, plan, resolve)
		return err
	}
}

// BuildConfig compiles a plan into an in-memory config containing credentials.
// Never log the result or include it in job state. Only the caller can activate it.
func BuildConfig(ctx context.Context, tenant string, plan Plan, resolve ResolveProfile) (*option.Options, error) {
	if !validToken(tenant) || resolve == nil {
		return nil, ErrInvalid
	}
	canonical, err := Compile(Request{Version: Version, Nodes: plan.Nodes})
	if err != nil || canonical.Digest != plan.Digest {
		return nil, ErrInvalid
	}

	// Each invocation needs a fresh service registry even when the caller is
	// already running a sing-box instance.
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	ctx = include.Context(service.ContextWithRegistry(ctx, service.NewRegistry()))
	config := &option.Options{
		Log: &option.LogOptions{Disabled: true},
		// A parent-first plan ends in a leaf. Explicitly select it so that
		// endpoint-only plans cannot silently default to direct routing.
		Route: &option.RouteOptions{Final: canonical.Nodes[len(canonical.Nodes)-1].ID},
	}
	for _, node := range canonical.Nodes {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		raw, err := resolve(tenant, node.Profile)
		if errors.Is(err, ErrUnavailable) {
			return nil, ErrUnavailable
		}
		// Neither resolver errors nor engine diagnostics are safe to expose.
		if err != nil || len(raw) > MaxRequestBytes || !addProfile(ctx, config, node, raw) {
			return nil, ErrInvalid
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	instance, err := box.New(box.Options{Context: ctx, Options: *config})
	if err != nil {
		return nil, ErrInvalid
	}
	defer instance.Close()
	// This fork can replace an invalid node with an inert placeholder when
	// another node is valid. Require every requested protocol to initialize.
	for _, node := range canonical.Nodes {
		out, found := instance.Outbound().Outbound(node.ID)
		if !found || out.Type() != node.Protocol {
			return nil, ErrInvalid
		}
	}
	return config, nil
}

func addProfile(ctx context.Context, config *option.Options, node Node, raw json.RawMessage) bool {
	var detour string
	if len(node.DependsOn) == 1 {
		detour = node.DependsOn[0]
	}
	switch node.Protocol {
	case "vless":
		var p struct {
			Type string `json:"type"`
			option.VLESSOutboundOptions
		}
		if singjson.UnmarshalContextDisallowUnknownFields(ctx, raw, &p) != nil ||
			p.Type != node.Protocol || p.Detour != "" || !validHost(p.Server) || p.ServerPort == 0 ||
			uuid.Validate(p.UUID) != nil {
			return false
		}
		// A validation request must never load arbitrary local files.
		if tls := p.TLS; tls != nil && (tls.CertificatePath != "" || tls.ClientCertificatePath != "" ||
			tls.ClientKeyPath != "" || (tls.ECH != nil && tls.ECH.ConfigPath != "")) {
			return false
		}
		p.Detour = detour
		config.Outbounds = append(config.Outbounds, option.Outbound{
			Tag: node.ID, Type: p.Type, Options: &p.VLESSOutboundOptions,
		})
	case "wireguard":
		var p struct {
			Type string `json:"type"`
			option.WireGuardEndpointOptions
		}
		if singjson.UnmarshalContextDisallowUnknownFields(ctx, raw, &p) != nil ||
			p.Type != node.Protocol || p.Detour != "" || p.System || p.ListenPort != 0 ||
			len(p.Address) == 0 || len(p.Peers) == 0 || !validKey(p.PrivateKey) {
			return false
		}
		for _, peer := range p.Peers {
			if !validHost(peer.Address) || peer.Port == 0 || !validKey(peer.PublicKey) ||
				(peer.PreSharedKey != "" && !validKey(peer.PreSharedKey)) {
				return false
			}
		}
		p.Detour = detour
		config.Endpoints = append(config.Endpoints, option.Endpoint{
			Tag: node.ID, Type: p.Type, Options: &p.WireGuardEndpointOptions,
		})
	default:
		return false
	}
	return true
}

func validHost(host string) bool {
	_, err := netip.ParseAddr(host)
	return err == nil || metadata.IsDomainName(host)
}

func validKey(key string) bool {
	b, err := base64.StdEncoding.DecodeString(key)
	return err == nil && len(b) == 32 && [32]byte(b) != [32]byte{}
}
