// Package fleet publishes signed MDM policies for the VPN admin service.
package fleet

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"time"

	"github.com/hiddify/hiddify-core/core/fleet/policy"
)

const Path = "/api/v2/vipro_vpn/fleet-mdm-config-kill-switch"

// Tenant credentials come exclusively from local operator configuration.
// No request selects its tenant or supplies executable code.
type Config struct {
	Tenants []Tenant `json:"tenants"`
}

type Tenant struct {
	ID          string   `json:"id"`
	AdminSHA256 string   `json:"admin_sha256"`
	SigningSeed []byte   `json:"signing_seed"`
	Heartbeat   string   `json:"heartbeat,omitempty"`
	Hook        []byte   `json:"hook_wasm,omitempty"`
	Devices     []Device `json:"devices"`
}

type Device struct {
	ID          string `json:"id"`
	TokenSHA256 string `json:"token_sha256"`
	Router      bool   `json:"router"`
	AllowLAN    bool   `json:"allow_lan"`
}

type account struct {
	id, heartbeat string
	key           ed25519.PrivateKey
	hook          []byte
	devices       map[string]Device
}

type principal struct {
	tenant *account
	device string // empty only for the tenant's administrator
}

func digest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func (s *Service) configure(cfg Config) error {
	if len(cfg.Tenants) == 0 {
		return errors.New("no tenants configured")
	}
	signers := map[string]bool{}
	for _, t := range cfg.Tenants {
		if !policy.ValidID(t.ID) || s.accounts[t.ID] != nil || len(t.SigningSeed) != ed25519.SeedSize ||
			signers[string(t.SigningSeed)] || len(t.Devices) == 0 {
			return errors.New("invalid tenant, signing key or empty fleet")
		}
		signers[string(t.SigningSeed)] = true
		if t.Hook != nil && (s.hook == nil || !validModule(t.Hook)) {
			return errors.New("invalid fleet_v1 hook or missing sandbox")
		}
		a := &account{t.ID, t.Heartbeat, ed25519.NewKeyFromSeed(t.SigningSeed), append([]byte(nil), t.Hook...), make(map[string]Device)}
		s.accounts[t.ID] = a
		if err := s.grant(t.AdminSHA256, principal{tenant: a}); err != nil {
			return err
		}
		for _, d := range t.Devices {
			if !policy.ValidID(d.ID) || a.devices[d.ID].ID != "" {
				return errors.New("invalid or duplicate fleet device")
			}
			if err := s.grant(d.TokenSHA256, principal{a, d.ID}); err != nil {
				return err
			}
			a.devices[d.ID] = d
		}
	}
	return nil
}

func (s *Service) grant(hash string, p principal) error {
	key, err := hex.DecodeString(hash)
	if err != nil || len(key) != sha256.Size || hash != hex.EncodeToString(key) || s.credentials[hash].tenant != nil {
		return errors.New("invalid or duplicate token digest")
	}
	s.credentials[hash] = p
	return nil
}

func (a *account) permits(r policy.Request) bool {
	d, ok := a.devices[r.DeviceID]
	return ok && (r.Mode != "router" || d.Router) && (!r.AllowLAN || d.AllowLAN)
}

// The core writes seen_at every 10s while running. Missing, future, stale
// and malformed samples never grant an exception. No active network probes.
func (a *account) healthy() bool {
	info, err := os.Stat(a.heartbeat)
	if err != nil || !info.Mode().IsRegular() || info.Size() > policy.MaxSize {
		return false
	}
	file, err := os.Open(a.heartbeat)
	if err != nil {
		return false
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, policy.MaxSize+1))
	var beat map[string]json.RawMessage
	var seen time.Time
	if err != nil || len(data) > policy.MaxSize || policy.Decode(data, &beat) != nil || json.Unmarshal(beat["seen_at"], &seen) != nil {
		return false
	}
	age := time.Since(seen)
	return age >= 0 && age <= 30*time.Second
}

// Fail-safe policies can tighten a grant, never add one.
func (a *account) document(r policy.Request, allowLAN bool) policy.Document {
	offline := !a.healthy()
	r.AllowLAN = r.AllowLAN && allowLAN && !offline
	return (policy.Policy{Request: r, TenantID: a.id, Degraded: offline}).Sign(a.key)
}
