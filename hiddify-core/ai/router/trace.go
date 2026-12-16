package router

import (
	"encoding/binary"
	"encoding/json"
	"time"

	bolt "go.etcd.io/bbolt"
)

const traceLimit = 1000

var bucket = []byte("vipro_vpn_ai_routing_traces_f10")

// Trace intentionally has no field for input, response, host or identity.
type Trace struct {
	Meter      bool      `json:"-"`
	Tokens     int64     `json:"-"`
	Time       time.Time `json:"time"`
	ID         string    `json:"correlation_id"`
	Code       string    `json:"code"`
	Route      string    `json:"route,omitempty"`
	DurationUS int64     `json:"duration_us"`
}

// TraceSink shares the enrollment's tenant-bound journal. Drop under pressure
// instead of blocking a decision. Stop drains the queue before the DB closes.
func TraceSink(db *bolt.DB, observers ...func(Trace)) (record func(Trace), stop func()) {
	persist := func(item Trace) {
		save(db, item)
		for _, observe := range observers {
			observe(item)
		}
	}
	queue := make(chan Trace, traceLimit)
	// A noisy stream of unmetered requests must never displace a reserved
	// observation. Each admitted inference holds its slot until persistence.
	metered := make(chan Trace, traceLimit)
	done := make(chan struct{})
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		for {
			select {
			case item := <-metered:
				persist(item)
			case item := <-queue:
				persist(item)
			case <-done:
				for len(metered) > 0 {
					persist(<-metered)
				}
				for len(queue) > 0 {
					persist(<-queue)
				}
				return
			}
		}
	}()
	return func(t Trace) {
		dst := queue
		if t.Meter {
			dst = metered
		}
		select {
		case dst <- t:
		default:
		}
	}, func() { close(done); <-stopped }
}

func save(db *bolt.DB, item Trace) {
	data, err := json.Marshal(struct {
		Type string `json:"type"`
		Trace
	}{Event, item})
	if err != nil {
		return
	}
	_ = db.Update(func(tx *bolt.Tx) error {
		traces, err := tx.CreateBucketIfNotExists(bucket)
		if err != nil {
			return err
		}
		key, err := traces.NextSequence()
		if err != nil {
			return err
		}
		if key > traceLimit {
			if err := traces.Delete(binary.BigEndian.AppendUint64(nil, key-traceLimit)); err != nil {
				return err
			}
		}
		return traces.Put(binary.BigEndian.AppendUint64(nil, key), data)
	})
}
