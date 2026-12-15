package policy

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestSignedEnrollment(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p := Policy{TenantID: "org", Request: Request{Version: Version, DeviceID: "desk", Mode: "vpn", Revision: 2, KillSwitch: true}}
	raw, _ := json.Marshal(p.Sign(key))
	pin := fmt.Sprintf("org/desk/2/%x", pub)
	got, err := Verify(raw, pin)
	if err != nil || *got != p {
		t.Fatalf("verification: %+v %v", got, err)
	}
	for _, wrong := range []string{"", "org/desk/2/bad", strings.Replace(pin, "org/", "other/", 1), strings.Replace(pin, "desk", "other", 1), strings.Replace(pin, "/2/", "/3/", 1)} {
		if _, err := Verify(raw, wrong); err == nil {
			t.Errorf("accepted %q", wrong)
		}
	}
	if _, err := Verify([]byte(strings.Replace(string(raw), "vpn", "router", 1)), pin); err == nil {
		t.Fatal("mode tampering accepted")
	}
	p.Degraded, p.AllowLAN = true, true
	bad, _ := json.Marshal(p.Sign(key))
	if _, err := Verify(bad, pin); err == nil {
		t.Fatal("degraded exception accepted")
	}
}

func TestStrictDecode(t *testing.T) {
	for _, input := range []string{
		"", "{}{}", string([]byte{0xff}), "null", `{"revision":1,"revision":2}`, `{"Revision":3}`,
		`{"revi\u0073ion":1,"revision":2}`, `{"mode":null}`, `{"other":false}`, `{"revision":[]}`,
		`{"name":[[[[[[[[[[]]]]]]]]]]}`,
	} {
		if err := Decode([]byte(input), &Request{}); err == nil {
			t.Errorf("accepted %q", input)
		}
	}
}

func FuzzPolicy(f *testing.F) {
	f.Add([]byte(`{"version":"internal.core.v1","device_id":"unit","kill_switch":true,"mode":"router","revision":1}`))
	f.Add([]byte(`{"mode":"vpn","mode":"router"}`))
	f.Add([]byte("null"))
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > MaxSize {
			return
		}
		var r Request
		if Decode(b, &r) == nil && r.Valid() {
			if !r.KillSwitch || strings.ContainsAny(r.DeviceID, "/\\") {
				t.Fatal("unsafe policy")
			}
			raw, _ := json.Marshal(r)
			var again Request
			if Decode(raw, &again) != nil || r != again {
				t.Fatal("unstable round trip")
			}
		}
	})
}
