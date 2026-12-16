package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

const configLimit = 4 << 20

var (
	localID = regexp.MustCompile("^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$")
	hexKey  = regexp.MustCompile("^[a-f0-9]{64}$")
)

type tenant struct {
	TokenSHA256 string                     `json:"token_sha256"`
	Profiles    map[string]json.RawMessage `json:"profiles"`
}

type credentials struct {
	tenants  map[string]tenant
	byDigest map[string]string
}

// Load the entire trusted catalog once. Request data never selects a filesystem path.
func loadCredentials(dir string) (*credentials, error) {
	dir = filepath.Clean(dir)
	if info, err := os.Lstat(dir); err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return nil, errors.New("a private -dir directory (0700) is required")
	}
	path := filepath.Join(dir, "tenants.json")
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return nil, errors.New("tenants.json must be a private regular file (0600)")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, configLimit+1))
	if err != nil || len(data) > configLimit {
		return nil, errors.New("cannot read tenants.json within the 4 MiB limit")
	}
	c := &credentials{byDigest: make(map[string]string)}
	// Reject duplicate names and unknown fields. Never echo profile data in errors.
	if jsonv2.Unmarshal(data, &c.tenants, jsonv2.RejectUnknownMembers(true)) != nil || len(c.tenants) == 0 {
		return nil, errors.New("invalid or empty tenants.json")
	}
	for id, t := range c.tenants {
		if !localID.MatchString(id) || !hexKey.MatchString(t.TokenSHA256) || len(t.Profiles) == 0 {
			return nil, errors.New("invalid tenant, token digest or empty profile list")
		}
		digest := t.TokenSHA256
		if _, exists := c.byDigest[digest]; exists {
			return nil, errors.New("duplicate token digest in tenants.json")
		}
		c.byDigest[digest] = id
		for name, profile := range t.Profiles {
			if !localID.MatchString(name) || len(profile) == 0 || profile[0] != '{' {
				return nil, errors.New("invalid profile in tenants.json")
			}
		}
	}
	return c, nil
}

func (c *credentials) authenticate(r *http.Request) (string, bool) {
	auth := r.Header.Values("Authorization")
	if len(auth) != 1 {
		return "", false
	}
	scheme, token, ok := strings.Cut(auth[0], " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || !hexKey.MatchString(token) {
		return "", false
	}
	digest := sha256.Sum256([]byte(token))
	id, found := c.byDigest[hex.EncodeToString(digest[:])]
	return id, found
}

func (c *credentials) resolve(id, name string) (json.RawMessage, error) {
	raw, ok := c.tenants[id].Profiles[name]
	if !ok {
		return nil, errors.New("unknown local profile")
	}
	return bytes.Clone(raw), nil
}
