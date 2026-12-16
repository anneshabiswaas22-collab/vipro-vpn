package dedicated

import (
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
)

var (
	tenantID  = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}$`)
	hexID     = regexp.MustCompile(`^[a-f0-9]{64}$`)
	errConfig = errors.New("invalid regional health access catalog")
)

type account struct {
	Tenant string `json:"tenant"`
	Writer string `json:"writer_sha256"`
	Reader string `json:"reader_sha256,omitempty"`
	Socket string `json:"webhook_socket,omitempty"`
	Secret string `json:"webhook_key,omitempty"`
}

type principal struct {
	tenant string
	write  bool
}

type catalog struct {
	grants map[string]principal
	hooks  map[string]callback
}

func private(path string, dir bool) bool {
	info, err := os.Lstat(path)
	return err == nil && info.Mode().Perm()&0077 == 0 &&
		(dir && info.IsDir() || !dir && info.Mode().IsRegular())
}

func readCatalog(dir string) (catalog, error) {
	var c catalog
	path := filepath.Join(dir, "access.json")
	if !private(dir, true) || !private(path, false) {
		return c, errors.New("require private directory (0700) and regular access.json (0600)")
	}
	f, err := os.Open(path)
	if err != nil {
		return c, err
	}
	defer f.Close()
	const limit = 256 << 10
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	var accounts []account
	if err != nil || len(data) > limit || json.Unmarshal(data, &accounts, json.RejectUnknownMembers(true)) != nil ||
		len(accounts) == 0 || len(accounts) > 256 {
		return c, errConfig
	}
	c.grants = make(map[string]principal)
	c.hooks = make(map[string]callback)
	seen := make(map[string]bool)
	secrets := make(map[string]bool)
	for _, a := range accounts {
		if !tenantID.MatchString(a.Tenant) || seen[a.Tenant] {
			return c, errConfig
		}
		seen[a.Tenant] = true
		for i, token := range []string{a.Writer, a.Reader} {
			if i == 1 && token == "" {
				continue
			}
			if _, exists := c.grants[token]; exists || !hexID.MatchString(token) {
				return c, errConfig
			}
			c.grants[token] = principal{a.Tenant, i == 0}
		}
		if a.Socket == "" && a.Secret == "" {
			continue
		}
		if !hexID.MatchString(a.Secret) || secrets[a.Secret] {
			return c, errConfig
		}
		secrets[a.Secret] = true
		endpoint, err := newBridge(a.Socket)
		if err != nil {
			return c, errConfig
		}
		key, _ := hex.DecodeString(a.Secret)
		c.hooks[a.Tenant] = callback{endpoint, key}
	}
	return c, nil
}
