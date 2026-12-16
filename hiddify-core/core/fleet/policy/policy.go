// Package policy is the internal.core.v1 contract shared by the fleet controller
// and the privileged VPN service. The latter never loads a plugin or a DB.
package policy

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	Version       = "internal.core.v1"
	EventType     = "com.aether.r28.fleet_mdm_config_kill_switch.v1"
	FileName      = "fleet-policy.json"
	EnrollmentEnv = "VIPRO_FLEET_ID"
	MaxSize       = 4096
)

var id = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$`)

func ValidID(s string) bool { return id.MatchString(s) }

// Request cannot turn off the firewall, supply a profile, or choose a tenant.
type Request struct {
	Version    string `json:"version"`
	DeviceID   string `json:"device_id"`
	Revision   uint64 `json:"revision"`
	Mode       string `json:"mode"`
	KillSwitch bool   `json:"kill_switch"`
	AllowLAN   bool   `json:"allow_lan"`
}

func (r Request) Valid() bool {
	return r.Version == Version && ValidID(r.DeviceID) && r.Revision > 0 &&
		(r.Mode == "vpn" || r.Mode == "router") && r.KillSwitch
}

type Policy struct {
	Request
	TenantID string `json:"tenant_id"`
	Degraded bool   `json:"degraded_fallback_used"`
}

type Document struct {
	Policy
	Signature []byte `json:"signature"`
}

func (p Policy) message() []byte {
	data, _ := json.Marshal(p)
	return append([]byte(EventType+"\x00"), data...)
}

func (p Policy) Sign(key ed25519.PrivateKey) Document {
	return Document{Policy: p, Signature: ed25519.Sign(key, p.message())}
}

// Verify pins tenant, device, exact rollout revision and verification key to the
// service administrator's enrollment, independent of the delivered document.
func Verify(data []byte, enrollment string) (*Policy, error) {
	var doc Document
	parts := strings.Split(enrollment, "/")
	if len(data) > MaxSize || len(parts) != 4 || Decode(data, &doc) != nil ||
		!doc.Valid() || !ValidID(doc.TenantID) || doc.Degraded && doc.AllowLAN ||
		parts[0] != doc.TenantID || parts[1] != doc.DeviceID || parts[2] != strconv.FormatUint(doc.Revision, 10) {
		return nil, errors.New("invalid fleet policy or enrollment")
	}
	key, err := hex.DecodeString(parts[3])
	if err != nil || len(key) != ed25519.PublicKeySize || !ed25519.Verify(key, doc.message(), doc.Signature) {
		return nil, errors.New("invalid fleet policy signature")
	}
	return &doc.Policy, nil
}

// Decode rejects ambiguous inputs that encoding/json otherwise accepts, such
// as a second spelling of a field, duplicate keys, null and trailing values.
// All v1 field names use lower case ASCII. Callers bound the input size.
func Decode(data []byte, dst any) error {
	if !utf8.Valid(data) || !json.Valid(data) {
		return errors.New("invalid JSON")
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	if err := checkValue(d, 0); err != nil {
		return err
	}
	d = json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	return d.Decode(dst)
}

func checkValue(d *json.Decoder, depth int) error {
	t, err := d.Token()
	if err != nil || t == nil || depth > 8 {
		return errors.New("invalid field")
	}
	if t != json.Delim('{') && t != json.Delim('[') {
		return nil
	}
	seen := make(map[string]bool)
	for d.More() {
		if t == json.Delim('{') {
			token, _ := d.Token() // json.Valid already checked object syntax.
			k := token.(string)
			if seen[k] || strings.IndexFunc(k, func(r rune) bool {
				return (r < 'a' || r > 'z') && r != '_' && (r < '0' || r > '9')
			}) >= 0 {
				return fmt.Errorf("unexpected or duplicate field %q", k)
			}
			seen[k] = true
		}
		if err := checkValue(d, depth+1); err != nil {
			return err
		}
	}
	_, err = d.Token()
	return err
}
