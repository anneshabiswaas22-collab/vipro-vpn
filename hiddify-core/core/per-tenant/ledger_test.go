package meter

import (
	"crypto/ed25519"
	"encoding/hex"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func token(role string) string  { return hash([]byte("test-" + role)) }
func bearer(role string) string { return "Bearer " + token(role) }

func setup(t testing.TB) (string, ed25519.PrivateKey) {
	t.Helper()
	public, key, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	dir := t.TempDir()
	require.NoError(t, os.Chmod(dir, 0700))
	var accounts []account
	for _, name := range []string{"red", "blue"} {
		accounts = append(accounts, account{
			Tenant: name, Public: hex.EncodeToString(public), Secret: token(name + "-audit"),
			Admin: hash([]byte(token(name + "-admin"))), Reporter: hash([]byte(token(name + "-reporter"))), Reader: hash([]byte(token(name + "-reader"))),
		})
	}
	require.NoError(t, os.WriteFile(filepath.Join(dir, "access.json"), encode(accounts), 0600))
	return dir, key
}

func openTest(t testing.TB, dir string) *Service {
	t.Helper()
	s, err := Open(dir)
	require.NoError(t, err)
	for _, l := range s.ledgers {
		l.now = func() time.Time { return time.UnixMilli(epoch + 100) }
	}
	t.Cleanup(func() { require.NoError(t, s.Close()) })
	return s
}

func install(t testing.TB, l *ledger, key ed25519.PrivateKey) Event {
	t.Helper()
	signed := sign(key, policy())
	event, fresh, err := l.apply("policy", mutation{Policy: &signed})
	require.NoError(t, err)
	require.True(t, fresh)
	return event
}

func TestConcurrentReplaysRestartAndPolicyRotation(t *testing.T) {
	dir, key := setup(t)
	s := openTest(t, dir)
	red := s.ledgers[0]
	first := install(t, red, key)
	u := sample()
	var events [32]Event
	var inserted atomic.Int32
	var wg sync.WaitGroup
	for i := range events {
		wg.Go(func() {
			e, fresh, err := red.apply("one", mutation{Reading: &u})
			if err != nil {
				t.Error(err)
				return
			}
			events[i] = e
			if fresh {
				inserted.Add(1)
			}
		})
	}
	wg.Wait()
	require.EqualValues(t, 1, inserted.Load())
	for _, e := range events {
		require.Equal(t, events[0], e)
		require.Equal(t, first.Checksum, e.Previous)
		require.Equal(t, Totals{100, 200, 1}, e.Decision.Totals)
		require.Equal(t, uint64(2), e.Sequence)
	}
	other, _, err := s.ledgers[1].apply("one", mutation{Reading: &u})
	require.NoError(t, err)
	require.NotEqual(t, other.ID, events[0].ID)
	require.False(t, other.Decision.Allowed)
	require.NoError(t, s.Close())
	s = openTest(t, dir)
	red = s.ledgers[0]
	replay, fresh, err := red.apply("one", mutation{Reading: &u})
	require.NoError(t, err)
	require.False(t, fresh)
	require.Equal(t, events[0], replay)
	u.Upload++
	_, _, err = red.apply("one", mutation{Reading: &u})
	require.ErrorIs(t, err, errConflict)
	p := policy()
	p.Revision = 2
	p.Rules[1].Limit = 300
	second := sign(key, p)
	update, _, err := red.apply("two", mutation{Policy: &second})
	require.NoError(t, err)
	require.Equal(t, "LIMIT_REACHED", update.Decision.Reason)
	require.Equal(t, events[0].Decision.Totals, update.Decision.Totals)
	old := sign(key, policy())
	_, _, err = red.apply("rollback", mutation{Policy: &old})
	require.ErrorIs(t, err, errConflict)
	result, err := red.verify()
	require.NoError(t, err)
	require.Equal(t, head{3, update.Checksum}, result)
}

func TestAuditTamperingLatchesDeny(t *testing.T) {
	for _, mode := range []string{"edit", "drop", "swap", "head", "payload", "signature", "truncate", "remove-index", "wrong-index", "extra-index"} {
		t.Run(mode, func(t *testing.T) {
			dir, key := setup(t)
			s := openTest(t, dir)
			l := s.ledgers[0]
			install(t, l, key)
			u := sample()
			last, _, err := l.apply("one", mutation{Reading: &u})
			require.NoError(t, err)
			raw, err := s.db.Get(l.key(1), nil)
			require.NoError(t, err)
			x, err := l.decode(raw, 1)
			require.NoError(t, err)
			switch mode {
			case "edit":
				x.Event.Decision.Allowed = true
				err = s.db.Put(l.key(1), encode(x), nil)
			case "drop":
				err = s.db.Delete(l.key(2), nil)
			case "swap":
				err = s.db.Put(l.key(2), raw, nil)
			case "head":
				err = s.db.Delete(l.headKey(), nil)
			case "truncate":
				require.NoError(t, s.db.Delete(l.key(2), nil))
				require.NoError(t, s.db.Delete(l.receiptKey(last.ID), nil))
				err = s.db.Put(l.headKey(), []byte(x.Event.Checksum), nil)
			case "remove-index":
				err = s.db.Delete(l.receiptKey(last.ID), nil)
			case "wrong-index":
				err = s.db.Put(l.receiptKey(last.ID), []byte{0, 0, 0, 0, 0, 0, 0, 1}, nil)
			case "extra-index":
				err = s.db.Put(l.receiptKey(token("extra")), []byte{0, 0, 0, 0, 0, 0, 0, 1}, nil)
			case "payload":
				x.Change.Policy.Body[0] ^= 1
				err = s.db.Put(l.key(1), encode(x), nil)
			case "signature":
				// Even an otherwise correctly sealed row must pass the offline
				// operator's policy signature check during replay.
				x.Change.Policy.Signature = strings.Repeat("0", 128)
				x.Event.PayloadSHA256 = hash(encode(x.Change))
				x.Event.Checksum = l.seal(x.Event)
				err = s.db.Put(l.key(1), encode(x), nil)
			}
			require.NoError(t, err)
			_, err = l.verify()
			require.ErrorIs(t, err, errStore)
			d, _, err := l.check(1)
			require.ErrorIs(t, err, errStore)
			require.False(t, d.Allowed)
			_, _, err = l.apply("next", mutation{Reading: &u})
			require.ErrorIs(t, err, errStore)
			_, _, err = s.ledgers[1].check(1)
			require.NoError(t, err)
			require.NoError(t, s.Close())
			_, err = Open(dir)
			require.ErrorIs(t, err, errStore)
		})
	}
}

func TestInvalidCatalog(t *testing.T) {
	_, err := Open("")
	require.ErrorIs(t, err, errConfig)
	dir, _ := setup(t)
	path := filepath.Join(dir, "access.json")
	s := openTest(t, dir)
	_, err = Open(dir)
	require.ErrorIs(t, err, errStore)
	require.NoError(t, s.Close())
	require.NoError(t, os.Chmod(path, 0644))
	_, err = Open(dir)
	require.ErrorIs(t, err, errConfig)
	require.NoError(t, os.Chmod(path, 0600))
	a := account{"red", token("key"), token("audit"), token("one"), token("two"), ""}
	for _, bad := range [][]account{
		nil, {a, a}, {a, {Tenant: "blue", Public: a.Public, Secret: token("secret"), Admin: a.Admin, Reporter: token("three")}},
		{{Tenant: "../bad"}}, {{Tenant: "red", Public: a.Public, Secret: a.Public}},
	} {
		require.NoError(t, os.WriteFile(path, encode(bad), 0600))
		_, err = Open(dir)
		require.ErrorIs(t, err, errConfig)
	}
	require.NoError(t, os.Rename(path, path+".other"))
	require.NoError(t, os.Symlink(path+".other", path))
	_, err = Open(dir)
	require.ErrorIs(t, err, errConfig)
}

func FuzzCounterMath(f *testing.F) {
	f.Add(uint64(5), uint64(6), uint64(7))
	f.Add(uint64(math.MaxUint64), uint64(0), uint64(0))
	f.Fuzz(func(t *testing.T, up, down, abuse uint64) {
		s := state{totals: Totals{100, 200, 1}}
		u := Sample{Version, 2, epoch, up, down, abuse, "READY"}
		err := s.observe(u, epoch)
		if err != nil {
			require.Equal(t, Totals{100, 200, 1}, s.totals)
			return
		}
		require.GreaterOrEqual(t, s.totals.Upload, uint64(100))
		require.GreaterOrEqual(t, s.totals.Download, uint64(200))
		require.GreaterOrEqual(t, s.totals.Abuse, uint64(1))
		require.LessOrEqual(t, s.totals.Upload, uint64(math.MaxUint64)-s.totals.Download)
	})
}
