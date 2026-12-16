package automated

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
)

var credential = regexp.MustCompile(`^[0-9a-f]{64}$`)

type grant struct {
	Tenant    string `json:"tenant"`
	Source    string `json:"source,omitempty"`
	TokenHash string `json:"token_sha256"`
}

type Catalog struct {
	grants  map[string]grant
	tenants map[string]bool
}

// LoadCatalog reads a private, operator-managed file once. Callers must
// restart the command to change permissions, including live subscriptions.
func LoadCatalog(dir string) (*Catalog, error) {
	dir = filepath.Clean(dir)
	if info, err := os.Lstat(dir); err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return nil, errors.New("a private state directory (0700) is required")
	}
	path := filepath.Join(dir, "access.json")
	if info, err := os.Lstat(path); err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return nil, errors.New("access.json must be a private regular file (0600)")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	const limit = 256 << 10
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	var grants []grant
	bad := errors.New("invalid connection sync access catalog")
	if err != nil || len(data) > limit || json.Unmarshal(data, &grants, json.RejectUnknownMembers(true)) != nil || len(grants) == 0 || len(grants) > 512 {
		return nil, bad
	}
	c := &Catalog{grants: make(map[string]grant), tenants: make(map[string]bool)}
	for _, g := range grants {
		if !identifier.MatchString(g.Tenant) || !credential.MatchString(g.TokenHash) ||
			g.Source == localCore || (g.Source != "" && !identifier.MatchString(g.Source)) {
			return nil, bad
		}
		if _, exists := c.grants[g.TokenHash]; exists {
			return nil, bad
		}
		c.grants[g.TokenHash] = g
		c.tenants[g.Tenant] = true
	}
	return c, nil
}

func (c *Catalog) HasTenant(tenant string) bool { return c.tenants[tenant] }

func (c *Catalog) Authenticate(token string) (string, string, bool) {
	if !credential.MatchString(token) {
		return "", "", false
	}
	sum := sha256.Sum256([]byte(token))
	g, ok := c.grants[hex.EncodeToString(sum[:])]
	return g.Tenant, g.Source, ok
}
