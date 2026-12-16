package dedicated

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"

	"github.com/syndtr/goleveldb/leveldb"
	"github.com/syndtr/goleveldb/leveldb/opt"
)

var errStore = errors.New("report store unavailable")

type Event struct {
	Version          string    `json:"version"`
	Event            string    `json:"event"`
	ID               string    `json:"id"`
	Sequence         int       `json:"sequence"`
	Status           string    `json:"status"`
	InputSHA256      string    `json:"input_sha256"`
	Previous         string    `json:"previous"`
	DegradedFallback bool      `json:"degraded_fallback_used"`
	Result           *Analysis `json:"result,omitempty"`
	AuditChecksum    string    `json:"audit_checksum,omitempty"`
}

type record struct {
	Input   Report  `json:"input"`
	Events  []Event `json:"events"`
	Webhook string  `json:"webhook"`
}

var stages = [...]string{"queued", "analyzing", "completed"}

func (r *record) appendEvent(id string, result *Analysis) {
	i := len(r.Events)
	e := Event{Version: Version, Event: EventName, ID: id, Sequence: i + 1, Status: stages[i],
		InputSHA256: digest(encode(r.Input)), Result: result, DegradedFallback: result != nil && result.FallbackReason != ""}
	if i > 0 {
		e.Previous = r.Events[i-1].AuditChecksum
	}
	e.AuditChecksum = digest(encode(e))
	r.Events = append(r.Events, e)
}

func (r record) valid(id string) bool {
	if len(r.Events) == 0 || len(r.Events) > len(stages) || r.Input.Validate() != nil {
		return false
	}
	expected := record{Input: r.Input}
	for i, e := range r.Events {
		if (e.Result != nil) != (i == len(stages)-1) {
			return false
		}
		expected.appendEvent(id, e.Result)
		if expected.Events[i] != e {
			return false
		}
	}
	return true
}

func (r record) last() Event { return r.Events[len(r.Events)-1] }

type jobKey struct{ tenant, id string }

func (k jobKey) name() string { return k.tenant + "/" + k.id }

// Bind the checksum to the tenant-qualified database key. This detects
// corruption and misplaced records, not an administrator replacing the DB.
func seal(k jobKey, data []byte) []byte {
	h := sha256.New()
	h.Write([]byte(k.name()))
	h.Write(data)
	return h.Sum(nil)
}

func (s *Service) get(k jobKey) (record, error) {
	var r record
	raw, err := s.db.Get([]byte("report/"+k.name()), nil)
	if err == leveldb.ErrNotFound {
		return r, errMissing
	}
	if err != nil || len(raw) <= sha256.Size {
		return r, errStore
	}
	body := raw[sha256.Size:]
	if !bytes.Equal(seal(k, body), raw[:sha256.Size]) || json.Unmarshal(body, &r) != nil || !r.valid(k.id) {
		return record{}, errStore
	}
	return r, nil
}

// Commit progress and the recovery index together. A terminal callback is
// eligible only after its signed payload's data is durably recorded.
func (s *Service) save(k jobKey, r record) error {
	var batch leveldb.Batch
	body := encode(r)
	batch.Put([]byte("report/"+k.name()), append(seal(k, body), body...))
	pending := []byte("pending/" + k.name())
	if len(r.Events) < len(stages) || r.Webhook == "pending" {
		batch.Put(pending, nil)
	} else {
		batch.Delete(pending)
	}
	if err := s.db.Write(&batch, &opt.WriteOptions{Sync: true}); err != nil {
		return errStore
	}
	return nil
}
