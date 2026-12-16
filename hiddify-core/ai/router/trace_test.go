package router

import (
	"encoding/json"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	bolt "go.etcd.io/bbolt"
)

func TestTraceQueueRedactedAndBounded(t *testing.T) {
	db, err := bolt.Open(filepath.Join(t.TempDir(), "test.db"), 0600, nil)
	require.NoError(t, err)
	defer db.Close()
	for i := range traceLimit {
		save(db, Trace{ID: strconv.Itoa(i), Time: time.Now(), Code: "OK", Route: "local"})
	}
	record, stop := TraceSink(db)
	a := fixture(nil)
	a.primary = nil
	a.record = record
	d := check(t, a, validRequest, 200)
	stop()
	require.NoError(t, db.View(func(tx *bolt.Tx) error {
		entries := tx.Bucket(bucket)
		require.Equal(t, traceLimit, entries.Stats().KeyN)
		_, v := entries.Cursor().Last()
		var row map[string]any
		require.NoError(t, json.Unmarshal(v, &row))
		require.Equal(t, d.ID, row["correlation_id"])
		require.Equal(t, Event, row["type"])
		require.Len(t, row, 6)
		for _, private := range []string{"acme", "transport", "name", "enrollment-token", "keep_private"} {
			require.NotContains(t, string(v), private)
		}
		return nil
	}))
}

func TestFullQueueDoesNotBlockRouting(t *testing.T) {
	db, err := bolt.Open(filepath.Join(t.TempDir(), "test.db"), 0600, nil)
	require.NoError(t, err)
	defer db.Close()
	record, stop := TraceSink(db)
	defer stop()
	// Hold the database writer so the trace consumer cannot drain the queue.
	tx, err := db.Begin(true)
	require.NoError(t, err)
	defer tx.Rollback()
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 2 * traceLimit {
			record(Trace{Code: "OK"})
		}
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("routing blocked on telemetry")
	}
}

func TestMeteredTraceSurvivesRoutineQueuePressure(t *testing.T) {
	db, err := bolt.Open(filepath.Join(t.TempDir(), "test.db"), 0600, nil)
	require.NoError(t, err)
	defer db.Close()
	var metered []string
	record, stop := TraceSink(db, func(t Trace) {
		if t.Meter {
			metered = append(metered, t.ID)
		}
	})
	tx, err := db.Begin(true)
	require.NoError(t, err)
	for range 2 * traceLimit {
		record(Trace{Code: "OK"})
	}
	record(Trace{Code: "OK", Meter: true, ID: "reserved"})
	require.NoError(t, tx.Rollback())
	stop()
	require.Equal(t, []string{"reserved"}, metered)
}
