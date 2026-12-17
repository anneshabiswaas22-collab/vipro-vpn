package hybrid

import (
	"bufio"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

var identifier = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,47}$`)
var hexID = regexp.MustCompile(`^[a-f0-9]{64}$`)

type grant struct {
	TokenHash string     `json:"token_sha256"`
	ExpiresMS int64      `json:"expires_ms"`
	Subjects  []interval `json:"subjects"`
}

type account struct {
	Tenant  string       `json:"tenant"`
	Key     string       `json:"cursor_key"`
	Sources []sourceSpec `json:"sources"`
	Readers []grant      `json:"readers"`
}

type reader struct {
	scope   string
	secret  []byte
	expires int64
	pool    string
	sources []authorizedSource
}

func encode(v any) []byte {
	raw, err := json.Marshal(v)
	if err != nil {
		panic(err)
	} // only bounded internal wire types
	return raw
}

func hash(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func (r *reader) mac(domain string, data []byte) []byte {
	h := hmac.New(sha256.New, r.secret)
	h.Write([]byte(domain + "\n" + r.scope + "\n"))
	h.Write(data)
	return h.Sum(nil)
}

func private(path string, dir bool) bool {
	info, err := os.Lstat(path)
	return err == nil && info.Mode().Perm()&0077 == 0 && (dir && info.IsDir() || !dir && info.Mode().IsRegular())
}

func readPrivate(path string, limit int64) ([]byte, error) {
	if !private(path, false) {
		return nil, ErrInvalid
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, errUnavailable
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(data)) > limit {
		return nil, ErrInvalid
	}
	return data, nil
}

// A missing, stale or malformed health signal excludes every pool-dependent
// source. Refresh the local heartbeat from the core's STARTED lifecycle state.
func (r *reader) degraded(selected []string) bool {
	// A pool change must not invalidate a local-only cursor.
	if r.pool == "" || len(selected) > 0 && !slices.ContainsFunc(r.sources, func(s authorizedSource) bool {
		return s.RequiresPool && slices.Contains(selected, s.Name)
	}) {
		return false
	}
	info, err := os.Lstat(r.pool)
	if err != nil {
		return true
	}
	age := time.Since(info.ModTime())
	if age < 0 || age > 30*time.Second {
		return true
	}
	data, err := readPrivate(r.pool, 32)
	return err != nil || strings.TrimSpace(string(data)) != "STARTED"
}

func loadSource(path string, spec sourceSpec, remaining int) (*source, string, error) {
	if !private(path, false) {
		return nil, "", ErrInvalid
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, "", errUnavailable
	}
	defer f.Close()
	h := sha256.New()
	scanner := bufio.NewScanner(io.TeeReader(f, h))
	scanner.Buffer(make([]byte, 1024), 1024)
	s := &source{sourceSpec: spec}
	for scanner.Scan() {
		var o Observation
		if len(s.rows) >= remaining || jsonv2.Unmarshal(scanner.Bytes(), &o, jsonv2.RejectUnknownMembers(true)) != nil || s.add(o) != nil {
			return nil, "", ErrInvalid
		}
	}
	if scanner.Err() != nil || s.build() != nil {
		return nil, "", ErrInvalid
	}
	return s, hex.EncodeToString(h.Sum(nil)), nil
}

func loadCatalog(dir string) (map[string]*reader, error) {
	raw, err := readPrivate(filepath.Join(dir, "access.json"), 256<<10)
	if err != nil {
		return nil, err
	}
	var accounts []account
	if jsonv2.Unmarshal(raw, &accounts, jsonv2.RejectUnknownMembers(true)) != nil || len(accounts) == 0 || len(accounts) > 32 {
		return nil, ErrInvalid
	}
	readers := make(map[string]*reader)
	tenants := make(map[string]bool)
	remaining := maxRows
	for _, a := range accounts {
		folder := filepath.Join(dir, a.Tenant)
		if !identifier.MatchString(a.Tenant) || tenants[a.Tenant] || !private(folder, true) || !hexID.MatchString(a.Key) ||
			len(a.Sources) < 1 || len(a.Sources) > maxSources || len(a.Readers) < 1 || len(a.Readers) > 32 {
			return nil, ErrInvalid
		}
		tenants[a.Tenant] = true
		key, _ := hex.DecodeString(a.Key)
		var pool string
		var sources []*source
		var digests []string
		names := make(map[string]bool)
		for _, spec := range a.Sources {
			if !identifier.MatchString(spec.Name) || names[spec.Name] || spec.Kind != "configured" && spec.Kind != "negotiated" {
				return nil, ErrInvalid
			}
			names[spec.Name] = true
			if spec.RequiresPool {
				pool = filepath.Join(folder, "pool.state")
			}
			s, digest, err := loadSource(filepath.Join(folder, spec.Name+".ndjson"), spec, remaining)
			if err != nil {
				return nil, err
			}
			remaining -= len(s.rows)
			sources = append(sources, s)
			digests = append(digests, digest)
		}
		for _, g := range a.Readers {
			if !hexID.MatchString(g.TokenHash) || readers[g.TokenHash] != nil || g.ExpiresMS <= 0 {
				return nil, ErrInvalid
			}
			allowed, err := authorize(sources, g.Subjects)
			if err != nil {
				return nil, err
			}
			// A changed grant or source snapshot invalidates old cursors and
			// receipts, even if the same bearer token is still in use.
			scope := hash(encode([]any{Version, a.Tenant, a.Sources, digests, g, hash(key)}))
			readers[g.TokenHash] = &reader{scope, key, g.ExpiresMS, pool, allowed}
		}
	}
	return readers, nil
}

func (s *Service) authenticate(values []string) *reader {
	if len(values) != 1 {
		return nil
	}
	scheme, token, ok := strings.Cut(values[0], " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || !hexID.MatchString(token) {
		return nil
	}
	r := s.readers[hash([]byte(token))]
	if r == nil || time.Now().UnixMilli() >= r.expires {
		return nil
	}
	return r
}
