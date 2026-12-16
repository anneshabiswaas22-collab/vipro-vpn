package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"time"
)

const (
	maxAccessBytes = 1 << 20
	readyTTL       = time.Minute
)

var (
	tenantID = regexp.MustCompile("^[a-z0-9][a-z0-9_-]{0,63}$")
	tokenHex = regexp.MustCompile("^[a-f0-9]{64}$")
)

type grant struct {
	tenant string
	writer bool
}

type access struct {
	dir      string
	byDigest map[string]grant
}

// Read a trusted local catalog once. Error messages must never include its contents.
func loadAccess(dir string) (*access, error) {
	if info, err := os.Lstat(dir); err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return nil, errors.New("a private -dir directory (0700) is required")
	}
	path := filepath.Join(dir, "access.json")
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return nil, errors.New("access.json must be a private regular file (0600)")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxAccessBytes+1))
	if err != nil || len(data) > maxAccessBytes {
		return nil, errors.New("cannot read access.json within the 1 MiB limit")
	}
	var tenants map[string]map[string]string
	if json.Unmarshal(data, &tenants) != nil || len(tenants) == 0 {
		return nil, errors.New("invalid or empty access.json")
	}
	a := &access{dir: dir, byDigest: make(map[string]grant)}
	for id, roles := range tenants {
		if !tenantID.MatchString(id) || len(roles) == 0 {
			return nil, errors.New("invalid tenant or empty roles")
		}
		for role, digest := range roles {
			if (role != "reader_sha256" && role != "writer_sha256") || !tokenHex.MatchString(digest) {
				return nil, errors.New("invalid role or token digest")
			}
			if _, exists := a.byDigest[digest]; exists {
				return nil, errors.New("each role requires a unique credential")
			}
			a.byDigest[digest] = grant{tenant: id, writer: role == "writer_sha256"}
		}
	}
	return a, nil
}

func (a *access) authenticate(token string) (string, bool, bool) {
	if !tokenHex.MatchString(token) {
		return "", false, false
	}
	sum := sha256.Sum256([]byte(token))
	g, ok := a.byDigest[hex.EncodeToString(sum[:])]
	return g.tenant, g.writer, ok
}

// Only an operator's local heartbeat can authorize a tunnel. A missed update
// expires automatically without contacting a network or following a symlink.
func (a *access) available(ctx context.Context, tenant string) bool {
	if ctx.Err() != nil || !tenantID.MatchString(tenant) {
		return false
	}
	info, err := os.Lstat(filepath.Join(a.dir, tenant+".ready"))
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() != 0 {
		return false
	}
	age := time.Since(info.ModTime())
	return age >= 0 && age < readyTTL
}
