package adminbgservice

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/hiddify/hiddify-core/core/fleet/policy"
	"github.com/hiddify/hiddify-core/v2/config"
	"github.com/hiddify/hiddify-core/v2/hcommon"
	"github.com/hiddify/hiddify-core/v2/hcore/adminbg"
	"github.com/sagernet/sing-box/experimental/libbox"
	"github.com/sagernet/sing-box/option"
)

func managedService(t *testing.T) (*hiddifyAdminBG, *fakeFirewall) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("HIDDIFY_ADMIN_BG_DATA", t.TempDir())
	t.Setenv(policy.EnrollmentEnv, fmt.Sprintf("org/desk/4/%x", pub))
	p := policy.Policy{TenantID: "org", Request: policy.Request{Version: policy.Version, DeviceID: "desk", Mode: "vpn", Revision: 4, KillSwitch: true}}
	data, _ := json.Marshal(p.Sign(key))
	if err := os.WriteFile(filepath.Join(controlDataDir(), policy.FileName), data, 0600); err != nil {
		t.Fatal(err)
	}
	guard, fw := newTestGuard(time.Hour)
	return &hiddifyAdminBG{killSwitch: guard}, fw
}

func TestManagedServiceKeepsFirewall(t *testing.T) {
	s, fw := managedService(t)
	if err := s.initFirewall(strings.Repeat("x", adminbg.MinSecretLength)); err != nil {
		t.Fatal(err)
	}
	if active, n, _ := fw.counts(); !active || n != 1 {
		t.Fatal("missing boot guard")
	}
	options := &adminbg.Options{SettingsJSON: `{"KILL-SWITCH":false,"kill-switch-firewall":false,"Kill-Switch-Allow-LAN":true,"enable-tun":false,"strict-route":false,"router-mode":true,"enable-full-config":true,"bypass-lan":true,"mtu":1380}`}
	if err := s.guardStart(options); err != nil {
		t.Fatal(err)
	}
	opts := config.DefaultHiddifyOptions()
	if err := json.Unmarshal([]byte(options.SettingsJSON), opts); err != nil {
		t.Fatal(err)
	}
	if !opts.KillSwitch || !opts.KillSwitchFirewall || opts.KillSwitchAllowLAN || opts.RouterMode || !opts.EnableTun || !opts.StrictRoute ||
		opts.BypassLAN || opts.EnableFullConfig || opts.MTU != 1380 {
		t.Fatal(options.SettingsJSON)
	}
	built, err := config.BuildConfig(libbox.BaseContext(nil), opts, &config.ReadOptions{Content: `{"outbounds":[{"type":"socks","tag":"test","server":"127.0.0.1","server_port":1080}]}`})
	if err != nil {
		t.Fatal(err)
	}
	if err := libbox.CheckConfigOptions(built); err != nil {
		t.Fatal(err)
	}
	tun, ok := built.Inbounds[0].Options.(*option.TunInboundOptions)
	if !ok || !tun.StrictRoute || !tun.AutoRoute || (runtime.GOOS == "linux" && tun.InterfaceName != config.KillSwitchTunName) {
		t.Fatalf("unexpected managed TUN %+v", tun)
	}
	if _, err := s.Start(t.Context(), &AdminBgStartRequest{}); err == nil {
		t.Fatal("bridge bypass")
	}
	if err := s.guardStart(&adminbg.Options{ProxyOnly: true, SettingsJSON: "{}"}); err == nil {
		t.Fatal("proxy-only bypass")
	}
	if err := s.guardStart(&adminbg.Options{SettingsJSON: "null"}); err == nil {
		t.Fatal("null settings")
	}
	s.fullCore = true
	if _, err := s.Stop(t.Context(), &hcommon.Empty{}); err != nil {
		t.Fatal(err)
	}
	if state, _ := fw.Saved(); state.ReleasePending {
		t.Fatal("stop scheduled release")
	}
	response, err := s.ReleaseKillSwitch(t.Context(), &hcommon.Empty{})
	if err != nil || response.GetMessage() == "OK" || !response.GetKillSwitchFirewall() {
		t.Fatalf("unexpected release: %v %v", response, err)
	}
	if active, _, releases := fw.counts(); !active || releases > 0 {
		t.Fatal("managed guard released")
	}
}

func TestManagedServiceRejectsFailedProtection(t *testing.T) {
	s, fw := managedService(t)
	secret := strings.Repeat("x", adminbg.MinSecretLength)
	if err := s.initFirewall(""); err == nil {
		t.Fatal("allowed unauthenticated control")
	}
	fw.failNext = errors.New("no firewall")
	fw.in = false
	if err := s.initFirewall(secret); err == nil {
		t.Fatal("accepted failed engage")
	}
	if err := s.initFirewall(secret); err != nil {
		t.Fatal(err)
	}
	fw.in = false
	fw.failNext = errors.New("firewall lost")
	if err := s.guardStart(&adminbg.Options{SettingsJSON: "{}"}); err == nil {
		t.Fatal("accepted lost firewall")
	}
	s.managed.Mode = "router"
	s.managed.AllowLAN = true
	options := &adminbg.Options{SettingsJSON: `{"router-mode":false}`}
	if err := s.guardStart(options); err != nil || !strings.Contains(options.SettingsJSON, `"router-mode":true`) {
		t.Fatal("router policy", err)
	}
	if state, _ := fw.Saved(); !state.Options.AllowLAN {
		t.Fatal("authorized local exception missing")
	}
	t.Setenv(policy.EnrollmentEnv, "")
	if err := s.initFirewall(secret); err == nil {
		t.Fatal("empty enrollment accepted")
	}
	if state, _ := fw.Saved(); !state.Engaged || state.Options.AllowLAN {
		t.Fatal("bad enrollment left local exception")
	}
	if err := os.Remove(filepath.Join(controlDataDir(), policy.FileName)); err != nil {
		t.Fatal(err)
	}
	if err := s.initFirewall(secret); err == nil {
		t.Fatal("missing policy accepted")
	}
}

func TestUnmanagedServiceKeepsLocalControl(t *testing.T) {
	t.Setenv(policy.EnrollmentEnv, "")
	os.Unsetenv(policy.EnrollmentEnv)
	guard, fw := newTestGuard(time.Hour)
	s := &hiddifyAdminBG{killSwitch: guard}
	if err := s.initFirewall(""); err != nil {
		t.Fatal(err)
	}
	for _, settings := range []string{killSwitchOn, killSwitchOff} {
		o := &adminbg.Options{SettingsJSON: settings}
		if err := s.guardStart(o); err != nil || o.SettingsJSON != settings {
			t.Fatal(err)
		}
	}
	if active, _, n := fw.counts(); active || n != 1 {
		t.Fatal("local settings lost")
	}
}
