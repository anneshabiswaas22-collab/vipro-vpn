package main

import (
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func tenantEntry(token, profile string) string {
	return fmt.Sprintf(`{"token_sha256":"%x","profiles":{"shared":%s}}`, sha256.Sum256([]byte(token)), profile)
}

func configDir(t *testing.T, data string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "tenants.json"), []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestTenantCredentials(t *testing.T) {
	a, b := strings.Repeat("a", 64), strings.Repeat("b", 64)
	c, err := loadCredentials(configDir(t, fmt.Sprintf(`{"one":%s,"two":%s}`,
		tenantEntry(a, `{"type":"vless"}`), tenantEntry(b, `{"type":"wireguard"}`))))
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/", nil)
	req.Header.Set("X-Tenant", "two")
	for _, header := range []string{"", "Basic " + a, "Bearer " + strings.Repeat("d", 64), "Bearer " + a + " "} {
		req.Header.Set("Authorization", header)
		if _, ok := c.authenticate(req); ok {
			t.Error("invalid credentials accepted")
		}
	}
	req.Header.Set("Authorization", "Bearer "+a)
	req.Header.Add("Authorization", "Bearer "+b)
	if _, ok := c.authenticate(req); ok {
		t.Error("ambiguous authorization accepted")
	}
	for token, id := range map[string]string{a: "one", b: "two"} {
		req.Header.Set("Authorization", "Bearer "+token)
		if got, ok := c.authenticate(req); !ok || got != id {
			t.Error("tenant identity did not come from bearer token")
		}
	}
	raw, err := c.resolve("one", "shared")
	if err != nil || string(raw) != `{"type":"vless"}` {
		t.Fatal("wrong tenant profile")
	}
	raw[0] = '!'
	if fresh, _ := c.resolve("one", "shared"); string(fresh) != `{"type":"vless"}` {
		t.Fatal("mutation reached trusted catalog")
	}
	if content, err := c.resolve("unknown", "shared"); err == nil || content != nil {
		t.Fatal("unknown tenant read from another catalog")
	}
	if content, err := c.resolve("one", "../two/shared"); err == nil || content != nil {
		t.Fatal("unexpected profile access")
	}
}

func TestRejectUnsafeCatalog(t *testing.T) {
	entry := tenantEntry(strings.Repeat("a", 64), `{}`)
	good := fmt.Sprintf(`{"one":%s}`, entry)
	for _, data := range []string{
		"{}", good + "{}",
		fmt.Sprintf(`{"one":%s,"two":%s}`, entry, entry),
		fmt.Sprintf(`{"one":%s,"one":%s}`, entry, entry),
		strings.Replace(good, "token_sha256", "secret-token", 1),
		strings.Replace(good, "shared", "../other", 1),
		strings.Replace(good, "{}", "null", 1),
		strings.Repeat(" ", configLimit) + good,
	} {
		if _, err := loadCredentials(configDir(t, data)); err == nil || strings.Contains(err.Error(), "secret-token") {
			t.Error("unsafe configuration accepted or sensitive details leaked")
		}
	}
	dir := configDir(t, good)
	path := filepath.Join(dir, "tenants.json")
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadCredentials(dir); err == nil {
		t.Error("public file accepted")
	}
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	if _, err := loadCredentials(dir); err == nil {
		t.Error("public directory accepted")
	}
	other := configDir(t, good)
	link := filepath.Join(other, "tenants.json")
	if err := os.Rename(link, filepath.Join(other, "old.json")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := loadCredentials(other); err == nil {
		t.Error("symlinked catalog accepted")
	}
}
