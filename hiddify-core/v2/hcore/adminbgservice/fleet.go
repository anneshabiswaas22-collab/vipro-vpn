package adminbgservice

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/hiddify/hiddify-core/core/fleet/policy"
	"github.com/hiddify/hiddify-core/v2/hcore/adminbg"
)

// Enrollment is a service setting. The app's profile, RPCs and resources
// cannot opt out of it. Consume one immutable policy per service lifetime.
func (s *hiddifyAdminBG) initFirewall(secret string) error {
	enrollment, managed := os.LookupEnv(policy.EnrollmentEnv)
	if !managed {
		s.killSwitch.restore()
		return nil
	}
	// A previous user stop may have left a pending release. Block first,
	// even if enrollment, credentials or the installed document are broken.
	if err := s.killSwitch.require(false, true); err != nil {
		return err
	}
	if len(secret) < adminbg.MinSecretLength {
		return errors.New("fleet requires authenticated tunnel control")
	}
	file, err := os.Open(filepath.Join(controlDataDir(), policy.FileName))
	if err != nil {
		return err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, policy.MaxSize+1))
	if err != nil {
		return err
	}
	p, err := policy.Verify(data, enrollment)
	if err != nil {
		return err
	}
	if p.Mode == "router" && runtime.GOOS != "linux" {
		return errors.New("managed router mode requires Linux")
	}
	s.managed = p
	return nil
}

// Managed starts require positive confirmation from the native firewall.
// The normal app's best-effort behavior is unchanged.
func (g *killSwitchGuard) require(allowLAN, boot bool) error {
	g.access.Lock()
	defer g.access.Unlock()
	g.cancelPendingLocked()
	options := killSwitchOptions(allowLAN)
	// A saved rule may describe an interrupted firewall update. Reassert it
	// on boot before trusting the persistent state.
	if !boot && g.inPlaceLocked(options) {
		return nil
	}
	g.engageLocked(options)
	if failure := g.failure.Load().(string); failure != "" {
		return fmt.Errorf("fleet firewall: %s", failure)
	}
	if !g.inPlaceLocked(options) {
		return errors.New("fleet firewall not active")
	}
	return nil
}

func (s *hiddifyAdminBG) guardStart(options *adminbg.Options) error {
	p := s.managed
	if p == nil {
		s.killSwitch.apply(options.SettingsJSON)
		return nil
	}
	if options.ProxyOnly {
		return errors.New("fleet requires a VPN tunnel")
	}
	var settings map[string]json.RawMessage
	if err := json.Unmarshal([]byte(options.SettingsJSON), &settings); err != nil || settings == nil {
		return errors.New("invalid VPN settings")
	}
	forced := map[string]bool{
		"kill-switch": true, "kill-switch-firewall": true, "kill-switch-allow-lan": p.AllowLAN,
		"enable-tun": true, "strict-route": true, "router-mode": p.Mode == "router",
		"auto-redirect": true, "enable-full-config": false, "bypass-lan": false,
	}
	// encoding/json also matches case-insensitively when decoding a struct.
	for k := range settings {
		for name := range forced {
			if strings.EqualFold(k, name) {
				delete(settings, k)
			}
		}
	}
	for name, flag := range forced {
		settings[name], _ = json.Marshal(flag)
	}
	data, err := json.Marshal(settings)
	if err != nil {
		return err
	}
	options.SettingsJSON = string(data)
	return s.killSwitch.require(p.AllowLAN, false)
}
