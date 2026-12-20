package f12mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	vcrypto "github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/crypto"
	"github.com/anneshabiswaas22-collab/vipro-vpn/controlplane/pkg/resilienthttp"
)

const (
	CloudEventType = "com.aether.r28.typed_mcp_server_tool_schema_contract.v1"
	ProviderCode   = "OWN20_PROVIDER_UNAVAILABLE"
)

var (
	ErrUnknownTool       = errors.New("f12: unknown MCP tool")
	ErrSchemaValidation  = errors.New("f12: parameter failed strict JSON schema validation")
	ErrInvalidCapability = errors.New("f12: invalid or mismatched R22 capability token")
	ErrInvalidTransition = errors.New("f12: invalid approval state transition")
)

// ToolSchema defines strict parameter validation rules for an MCP tool.
type ToolSchema struct {
	Name             string
	Version          string
	RequiredStrings  []string
	AllowedKeys      map[string]string // key -> "string" | "bool" | "number"
	RequiresApproval bool
}

// DefaultToolCatalog returns the strict built-in vipro-vpn MCP tool schema catalog.
func DefaultToolCatalog() map[string]ToolSchema {
	return map[string]ToolSchema{
		"vpn.policy.inspect": {
			Name:             "vpn.policy.inspect",
			Version:          "1.0.0",
			RequiredStrings:  []string{"profile_id"},
			AllowedKeys:      map[string]string{"profile_id": "string", "include_routes": "bool"},
			RequiresApproval: false,
		},
		"vpn.tunnel.rotate_keys": {
			Name:             "vpn.tunnel.rotate_keys",
			Version:          "1.0.0",
			RequiredStrings:  []string{"node_id", "reason"},
			AllowedKeys:      map[string]string{"node_id": "string", "reason": "string", "grace_seconds": "number"},
			RequiresApproval: true,
		},
		"vpn.killswitch.enforce": {
			Name:             "vpn.killswitch.enforce",
			Version:          "1.0.0",
			RequiredStrings:  []string{"device_group"},
			AllowedKeys:      map[string]string{"device_group": "string", "strict": "bool"},
			RequiresApproval: true,
		},
	}
}

// Service implements R28-F12 domain logic.
type Service struct {
	repo            *Repository
	capabilityKey   []byte
	catalog         map[string]ToolSchema
	upstreamClient  *resilienthttp.Client
	upstreamBaseURL string
}

// NewService creates a new F12 Service with purpose-derived capability HMAC key.
func NewService(repo *Repository, masterSecret []byte, upstreamClient *resilienthttp.Client, upstreamBaseURL string) (*Service, error) {
	capKey, err := vcrypto.DerivePurposeKey(masterSecret, "r28-f12-mcp-capability")
	if err != nil {
		return nil, err
	}
	if upstreamClient == nil {
		upstreamClient = resilienthttp.NewClient(resilienthttp.Config{ProviderCode: ProviderCode})
	}
	return &Service{
		repo:            repo,
		capabilityKey:   capKey,
		catalog:         DefaultToolCatalog(),
		upstreamClient:  upstreamClient,
		upstreamBaseURL: strings.TrimRight(upstreamBaseURL, "/"),
	}, nil
}

// IssueCapabilityToken mints a real HMAC-SHA256 R22 capability token bound to tenant+tool.
func (s *Service) IssueCapabilityToken(tenantID, toolName string) (string, error) {
	return vcrypto.SignHMACSHA256(s.capabilityKey, []byte(tenantID+"|"+toolName))
}

// ValidateParams enforces strict JSON-schema parameter validation (no unknown keys, exact types).
func (s *Service) ValidateParams(toolName string, params map[string]any) (ToolSchema, error) {
	schema, ok := s.catalog[toolName]
	if !ok {
		return ToolSchema{}, ErrUnknownTool
	}
	if params == nil {
		params = map[string]any{}
	}
	for k, v := range params {
		expectedType, allowed := schema.AllowedKeys[k]
		if !allowed {
			return ToolSchema{}, fmt.Errorf("%w: unexpected key %q", ErrSchemaValidation, k)
		}
		switch expectedType {
		case "string":
			str, ok := v.(string)
			if !ok || strings.TrimSpace(str) == "" {
				return ToolSchema{}, fmt.Errorf("%w: %q must be a non-empty string", ErrSchemaValidation, k)
			}
		case "bool":
			if _, ok := v.(bool); !ok {
				return ToolSchema{}, fmt.Errorf("%w: %q must be boolean", ErrSchemaValidation, k)
			}
		case "number":
			switch v.(type) {
			case float64, int, int64:
			default:
				return ToolSchema{}, fmt.Errorf("%w: %q must be numeric", ErrSchemaValidation, k)
			}
		}
	}
	for _, reqKey := range schema.RequiredStrings {
		val, exists := params[reqKey]
		if !exists {
			return ToolSchema{}, fmt.Errorf("%w: missing required key %q", ErrSchemaValidation, reqKey)
		}
		str, ok := val.(string)
		if !ok || strings.TrimSpace(str) == "" {
			return ToolSchema{}, fmt.Errorf("%w: %q must be non-empty string", ErrSchemaValidation, reqKey)
		}
	}
	return schema, nil
}

// InvokeRequest is the validated input for invoking an MCP tool.
type InvokeRequest struct {
	InvocationID    string         `json:"invocation_id"`
	ToolName        string         `json:"tool_name"`
	CapabilityToken string         `json:"capability_token"`
	Params          map[string]any `json:"params"`
}

// Invoke validates schema + R22 capability token, probes upstream with [SES-2] fallback, and persists.
func (s *Service) Invoke(ctx context.Context, tenantID, actorID string, req InvokeRequest) (Invocation, error) {
	schema, err := s.ValidateParams(req.ToolName, req.Params)
	if err != nil {
		return Invocation{}, err
	}
	if !vcrypto.VerifyHMACSHA256(s.capabilityKey, []byte(tenantID+"|"+req.ToolName), req.CapabilityToken) {
		return Invocation{}, ErrInvalidCapability
	}

	degraded := false
	if s.upstreamBaseURL != "" {
		httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, s.upstreamBaseURL+"/health", nil)
		if err == nil {
			resp, err := s.upstreamClient.Do(ctx, tenantID, httpReq)
			if err != nil {
				// [SES-2] deterministic degraded fallback when OWN-20 MCP gateway is unavailable
				degraded = true
			} else {
				_ = resp.Body.Close()
			}
		}
	}

	invID := strings.TrimSpace(req.InvocationID)
	if invID == "" {
		raw, _ := json.Marshal(req.Params)
		invID = "mcp-" + vcrypto.SHA256Hex(append([]byte(tenantID+req.ToolName+time.Now().UTC().String()), raw...))[:16]
	}

	initialState := StateExecuted
	if schema.RequiresApproval {
		initialState = StatePendingApproval
	}

	ceID := "ce-" + vcrypto.SHA256Hex([]byte(CloudEventType + tenantID + invID))[:16]
	inv := Invocation{
		InvocationID:     invID,
		TenantID:         tenantID,
		ActorID:          actorID,
		ToolName:         req.ToolName,
		SchemaVersion:    schema.Version,
		Params:           req.Params,
		CapabilityDigest: vcrypto.SHA256Hex([]byte(req.CapabilityToken)),
		ApprovalState:    initialState,
		CloudEventID:     ceID,
		Degraded:         degraded,
		Version:          1,
	}
	return s.repo.Create(inv)
}

// DecideApproval transitions a pending_approval invocation to approved or rejected with optimistic locking.
func (s *Service) DecideApproval(tenantID, invocationID, approver string, expectedVersion int64, approve bool) (Invocation, error) {
	cur, err := s.repo.Get(tenantID, invocationID)
	if err != nil {
		return Invocation{}, err
	}
	if cur.ApprovalState != StatePendingApproval {
		return Invocation{}, ErrInvalidTransition
	}
	target := StateRejected
	if approve {
		target = StateApproved
	}
	return s.repo.TransitionState(tenantID, invocationID, expectedVersion, target, approver)
}
