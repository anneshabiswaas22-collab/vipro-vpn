package meter

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/syndtr/goleveldb/leveldb"
	"github.com/syndtr/goleveldb/leveldb/opt"
	"github.com/syndtr/goleveldb/leveldb/util"
)

type Event struct {
	Version       string   `json:"version"`
	Event         string   `json:"event"`
	ID            string   `json:"id"`
	Sequence      uint64   `json:"sequence"`
	At            int64    `json:"recorded_at_ms"`
	Status        string   `json:"status"`
	Decision      Decision `json:"decision"`
	PayloadSHA256 string   `json:"payload_sha256"`
	Previous      string   `json:"previous"`
	Checksum      string   `json:"audit_checksum,omitempty"`
}

type entry struct {
	Event  Event    `json:"event"`
	Change mutation `json:"change"`
}

type head struct {
	Sequence uint64 `json:"sequence"`
	Checksum string `json:"audit_checksum"`
}

type ledger struct {
	tenant string
	public ed25519.PublicKey
	secret []byte
	db     *leveldb.DB
	now    func() time.Time

	mu      sync.RWMutex
	current state
	head    head
	failed  bool
	changed chan struct{}
	// Authenticated, order-independent digests of 12-bit receipt prefixes.
	// Rebuilt from the verified journal; no change to the disk format.
	buckets [4096][sha256.Size]byte
}

func (l *ledger) prefix() string              { return "journal/" + l.tenant + "/" }
func (l *ledger) key(seq uint64) []byte       { return fmt.Appendf(nil, "%s%020d", l.prefix(), seq) }
func (l *ledger) headKey() []byte             { return []byte("head/" + l.tenant) }
func (l *ledger) receiptKey(id string) []byte { return []byte("receipt/" + l.tenant + "/" + id) }

// Keep the unbounded idempotency index on disk. A receipt must point to
// exactly one event in the same tenant's authenticated history.
func (l *ledger) lookup(id string) (uint64, error) {
	raw, err := l.db.Get(l.receiptKey(id), nil)
	if errors.Is(err, leveldb.ErrNotFound) {
		return 0, nil
	}
	if err != nil || len(raw) != 8 || binary.BigEndian.Uint64(raw) == 0 {
		return 0, errStore
	}
	return binary.BigEndian.Uint64(raw), nil
}

// A missing key is not proof of a fresh request. Check just its prefix
// against the independently maintained journal digest. Use a keyed tag
// so a corrupt store cannot construct cancelling substitutions.
func (l *ledger) fold(sum *[sha256.Size]byte, id string, seq uint64) {
	mac := hmac.New(sha256.New, l.secret)
	mac.Write([]byte("receipt\n" + l.tenant + "\n" + id))
	mac.Write(binary.BigEndian.AppendUint64(nil, seq))
	for i, b := range mac.Sum(nil) {
		sum[i] ^= b
	}
}

func bucket(id string) int {
	var raw [2]byte
	hex.Decode(raw[:], []byte(id[:4])) // validated SHA-256 hex IDs
	return int(binary.BigEndian.Uint16(raw[:]) >> 4)
}

func (l *ledger) intact(id string) bool {
	prefix := l.receiptKey("")
	it := l.db.NewIterator(util.BytesPrefix(l.receiptKey(id[:3])), nil)
	defer it.Release()
	var sum [sha256.Size]byte
	for it.Next() {
		other := string(it.Key()[len(prefix):])
		if !hexID.MatchString(other) || len(it.Value()) != 8 {
			return false
		}
		l.fold(&sum, other, binary.BigEndian.Uint64(it.Value()))
	}
	return it.Error() == nil && hmac.Equal(sum[:], l.buckets[bucket(id)][:])
}

func (l *ledger) seal(e Event) string {
	e.Checksum = ""
	return l.tag("event", e)
}

// A separate domain for the head prevents someone truncating the journal
// and using the last remaining public event checksum as a valid head.
func (l *ledger) tag(domain string, data any) string {
	mac := hmac.New(sha256.New, l.secret)
	mac.Write([]byte(domain + "\n" + l.tenant + "\n"))
	mac.Write(encode(data))
	return hex.EncodeToString(mac.Sum(nil))
}

func (l *ledger) decode(raw []byte, seq uint64) (entry, error) {
	var x entry
	if json.Unmarshal(raw, &x) != nil {
		return x, errStore
	}
	e := x.Event
	if !hexID.MatchString(e.ID) || e.Sequence != seq || e.Event != EventName || e.Version != Version || e.PayloadSHA256 != hash(encode(x.Change)) ||
		!hmac.Equal([]byte(l.seal(e)), []byte(e.Checksum)) {
		return x, errStore
	}
	return x, nil
}

// Replay validates the complete journal before warming the check cache.
// Policy signatures are evaluated at their installation time. Each check
// separately enforces the current time window and sample freshness.
func (l *ledger) verify() (head, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.failed {
		return head{}, errStore
	}
	l.failed = true
	clear(l.buckets[:])
	it := l.db.NewIterator(util.BytesPrefix([]byte(l.prefix())), nil)
	defer it.Release()
	var cursor head
	var s state
	for it.Next() {
		seq := cursor.Sequence + 1
		x, err := l.decode(it.Value(), seq)
		e := x.Event
		if err != nil || string(it.Key()) != string(l.key(seq)) || e.Previous != cursor.Checksum {
			return head{}, errStore
		}
		if index, err := l.lookup(e.ID); err != nil || index != seq {
			return head{}, errStore
		}
		l.fold(&l.buckets[bucket(e.ID)], e.ID, seq)
		s, err = l.advance(s, x.Change, e.At)
		if err != nil || s.decide(e.At, 0) != e.Decision {
			return head{}, errStore
		}
		cursor = head{seq, e.Checksum}
	}
	if it.Error() != nil {
		return head{}, errStore
	}
	index := l.db.NewIterator(util.BytesPrefix(l.receiptKey("")), nil)
	defer index.Release()
	var count uint64
	for index.Next() {
		count++
	}
	if index.Error() != nil || count != cursor.Sequence {
		return head{}, errStore
	}
	raw, err := l.db.Get(l.headKey(), nil)
	if cursor.Sequence == 0 {
		if !errors.Is(err, leveldb.ErrNotFound) || l.head.Sequence != 0 {
			return head{}, errStore
		}
	} else if err != nil || !hmac.Equal(raw, []byte(l.tag("head", cursor))) || l.head.Sequence > cursor.Sequence {
		return head{}, errStore
	}
	l.current, l.head = s, cursor
	l.failed = false
	return cursor, nil
}

func (l *ledger) read(seq uint64) (Event, error) {
	raw, err := l.db.Get(l.key(seq), nil)
	if err != nil {
		return Event{}, errStore
	}
	x, err := l.decode(raw, seq)
	if err != nil || seq > l.head.Sequence {
		return Event{}, errStore
	}
	return x.Event, nil
}

// Called with mu held. A broken index must not permit a replay as a new
// charge or serve another receipt.
func (l *ledger) receipt(id string) (Event, error) {
	if l.failed {
		return Event{}, errStore
	}
	seq, err := l.lookup(id)
	if err != nil {
		l.failed = true
		return Event{}, errStore
	}
	if seq == 0 {
		if !l.intact(id) {
			l.failed = true
			return Event{}, errStore
		}
		return Event{}, nil
	}
	e, err := l.read(seq)
	if err != nil || e.ID != id {
		l.failed = true
		return Event{}, errStore
	}
	return e, nil
}

func (l *ledger) apply(key string, m mutation) (Event, bool, error) {
	id := hash(encode([2]string{l.tenant, key}))
	payload := hash(encode(m))
	l.mu.Lock()
	defer l.mu.Unlock()
	if e, err := l.receipt(id); err != nil {
		return Event{}, false, err
	} else if e.Sequence != 0 {
		if e.PayloadSHA256 != payload {
			return Event{}, false, errConflict
		}
		return e, false, nil
	}
	at := l.now().UnixMilli()
	next, err := l.advance(l.current, m, at)
	if err != nil {
		return Event{}, false, err
	}
	status := "usage_recorded"
	if m.Policy != nil {
		status = "policy_installed"
	}
	e := Event{Version: Version, Event: EventName, ID: id, Sequence: l.head.Sequence + 1, At: at, Status: status,
		Decision: next.decide(at, 0), PayloadSHA256: payload, Previous: l.head.Checksum}
	e.Checksum = l.seal(e)
	cursor := head{e.Sequence, e.Checksum}
	var batch leveldb.Batch
	batch.Put(l.key(e.Sequence), encode(entry{e, m}))
	batch.Put(l.receiptKey(id), binary.BigEndian.AppendUint64(nil, e.Sequence))
	batch.Put(l.headKey(), []byte(l.tag("head", cursor)))
	if l.db.Write(&batch, &opt.WriteOptions{Sync: true}) != nil {
		l.failed = true
		return Event{}, false, errStore
	}
	// Only durable changes become visible to Check and stream consumers.
	l.fold(&l.buckets[bucket(id)], id, e.Sequence)
	l.current, l.head = next, cursor
	close(l.changed)
	l.changed = make(chan struct{})
	return e, true, nil
}

func (l *ledger) check(requested uint64) (Decision, head, error) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	if l.failed {
		return Decision{}, head{}, errStore
	}
	return l.current.decide(l.now().UnixMilli(), requested), l.head, nil
}

// Atomically subscribe or replay a single event. A slow reader consumes
// only a cursor and never holds a lock while writing to the network.
func (l *ledger) next(after uint64) (Event, <-chan struct{}, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.failed {
		return Event{}, nil, errStore
	}
	if after > l.head.Sequence {
		return Event{}, nil, errConflict
	}
	if after == l.head.Sequence {
		return Event{}, l.changed, nil
	}
	e, err := l.read(after + 1)
	if err != nil {
		l.failed = true
	}
	return e, nil, err
}
