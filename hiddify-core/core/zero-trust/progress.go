package zerotrust

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
)

// progressEvent is immutable after publication. A slow network client can hold
// a reference to a frame without retaining a worker or blocking other readers.
type progressEvent struct {
	job      Job
	sse, rpc frame
}

type frame struct {
	once sync.Once
	data []byte
	err  error
}

func (t *transport) watch(ctx context.Context, tenant, id string) (<-chan *progressEvent, error) {
	return subscribe(ctx, t.service, tenant, id, func(event *progressEvent) *progressEvent { return event })
}

func (e *progressEvent) sseFrame() ([]byte, error) {
	e.sse.once.Do(func() {
		data, err := json.Marshal(e.job)
		if err != nil {
			e.sse.err = err
			return
		}
		e.sse.data = fmt.Appendf(nil, "id: %d\nevent: %s\ndata: %s\n\n", e.job.Sequence, EventName, data)
	})
	return e.sse.data, e.sse.err
}

func (e *progressEvent) grpcFrame() ([]byte, error) {
	e.rpc.once.Do(func() {
		e.rpc.data, e.rpc.err = json.Marshal(struct {
			Event string `json:"event"`
			Job   Job    `json:"job"`
		}{EventName, e.job})
	})
	return e.rpc.data, e.rpc.err
}
