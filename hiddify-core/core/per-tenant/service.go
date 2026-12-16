package meter

import (
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/syndtr/goleveldb/leveldb"
	"github.com/syndtr/goleveldb/leveldb/opt"
)

var hexID = regexp.MustCompile(`^[0-9a-f]{64}$`)
var errConfig = errors.New("invalid private tenant meter configuration")

type account struct {
	Tenant   string `json:"tenant"`
	Public   string `json:"policy_public_key"`
	Secret   string `json:"audit_key"`
	Admin    string `json:"admin_sha256"`
	Reporter string `json:"reporter_sha256"`
	Reader   string `json:"reader_sha256,omitempty"`
}

type principal struct {
	ledger *ledger
	role   string
}

type Service struct {
	db        *leveldb.DB
	ledgers   []*ledger
	grants    map[string]principal
	done      chan struct{}
	closeOnce sync.Once
}

func private(path string, dir bool) bool {
	info, err := os.Lstat(path)
	return err == nil && info.Mode().Perm()&0077 == 0 && (dir && info.IsDir() || !dir && info.Mode().IsRegular())
}

func loadAccounts(dir string) ([]account, error) {
	path := filepath.Join(dir, "access.json")
	if !private(dir, true) || !private(path, false) {
		return nil, errConfig
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	const limit = 256 << 10
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	var accounts []account
	if err != nil || len(data) > limit || json.Unmarshal(data, &accounts, json.RejectUnknownMembers(true)) != nil ||
		len(accounts) == 0 || len(accounts) > 256 {
		return nil, errConfig
	}
	return accounts, nil
}

// Open loads local roles and verifies the journal before the listener can
// accept requests. All trusted keys come from the private operator catalog.
func Open(dir string) (*Service, error) {
	if dir == "" {
		return nil, errConfig
	}
	dir = filepath.Clean(dir)
	accounts, err := loadAccounts(dir)
	if err != nil {
		return nil, err
	}
	s := &Service{grants: make(map[string]principal), done: make(chan struct{})}
	tenants, secrets := make(map[string]bool), make(map[string]bool)
	for _, a := range accounts {
		if !identifier.MatchString(a.Tenant) || tenants[a.Tenant] || !hexID.MatchString(a.Public) || !hexID.MatchString(a.Secret) ||
			secrets[a.Secret] || a.Public == a.Secret {
			return nil, errConfig
		}
		tenants[a.Tenant], secrets[a.Secret] = true, true
		public, _ := hex.DecodeString(a.Public)
		secret, _ := hex.DecodeString(a.Secret)
		l := &ledger{tenant: a.Tenant, public: public, secret: secret, changed: make(chan struct{}), now: time.Now}
		s.ledgers = append(s.ledgers, l)
		for role, token := range map[string]string{"admin": a.Admin, "reporter": a.Reporter, "reader": a.Reader} {
			if role == "reader" && token == "" {
				continue
			}
			if !hexID.MatchString(token) || s.grants[token].ledger != nil {
				return nil, errConfig
			}
			s.grants[token] = principal{l, role}
		}
	}
	path := filepath.Join(dir, "meter")
	if err := os.MkdirAll(path, 0700); err != nil {
		return nil, err
	}
	if !private(path, true) {
		return nil, errConfig
	}
	s.db, err = leveldb.OpenFile(path, &opt.Options{Strict: opt.StrictAll})
	if err != nil {
		return nil, errStore
	}
	for _, l := range s.ledgers {
		l.db = s.db
		if _, err := l.verify(); err != nil {
			s.db.Close()
			return nil, err
		}
	}
	return s, nil
}

func (s *Service) Close() error {
	var err error
	s.closeOnce.Do(func() {
		close(s.done)
		for _, l := range s.ledgers {
			l.mu.Lock()
			l.failed = true
			l.mu.Unlock()
		}
		err = s.db.Close()
	})
	return err
}

func (s *Service) authenticate(headers []string) (principal, bool) {
	if len(headers) != 1 {
		return principal{}, false
	}
	scheme, token, ok := strings.Cut(headers[0], " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || !hexID.MatchString(token) {
		return principal{}, false
	}
	p, ok := s.grants[hash([]byte(token))]
	return p, ok
}
