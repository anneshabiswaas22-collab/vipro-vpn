package hybrid

import (
	"context"
	jsonv2 "encoding/json/v2"
	"errors"
	"net/http"
	"strconv"

	"github.com/apache/arrow-go/v18/arrow"
	"github.com/apache/arrow-go/v18/arrow/array"
	"github.com/apache/arrow-go/v18/arrow/flight"
	"github.com/apache/arrow-go/v18/arrow/ipc"
	"github.com/apache/arrow-go/v18/arrow/memory"
	"github.com/graph-gophers/graphql-go"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

// Both views refer to an already authorized job. A job ID alone never
// confers access, and neither path can submit unbounded additional work.
const graphSchema = `
 type Query { result(id: String!): Result! }
 type Result { id: String!, status: String!, checksum: String!, page: Page }
 type Page { nextCursor: String!, degraded: Boolean!, hits: [Hit!]! }
 type Hit { subject: Int!, score: Float!, evidence: [Evidence!]! }
 type Evidence { source: String!, kind: String!, transport: String!, group: String!, observedAt: String!, rank: Int! }
`

type resolver struct{}
type graphContext struct{}
type viewer struct {
	service *Service
	reader  *reader
}
type graphResult struct {
	ID       string
	Status   string
	Checksum string
	Page     *Page
}

func (e Evidence) ObservedAt() string { return strconv.FormatInt(e.ObservedMS, 10) }

func (*resolver) Result(ctx context.Context, args struct{ ID string }) (*graphResult, error) {
	v := ctx.Value(graphContext{}).(viewer)
	j, _, err := v.service.watch(v.reader, args.ID)
	if err != nil {
		return nil, err
	}
	return &graphResult{j.ID, j.last().Status, j.last().Checksum, j.Page}, nil
}

var schema = graphql.MustParseSchema(graphSchema, &resolver{}, graphql.UseFieldResolvers(), graphql.MaxDepth(5),
	graphql.MaxSelections(48), graphql.MaxQueryLength(4096), graphql.MaxParallelism(2), graphql.DisableIntrospection())

func (s *Service) graph(w http.ResponseWriter, req *http.Request, r *reader, body []byte) {
	var doc struct {
		Query     string         `json:"query"`
		Variables map[string]any `json:"variables"`
		Operation string         `json:"operationName"`
	}
	if jsonv2.Unmarshal(body, &doc, jsonv2.RejectUnknownMembers(true)) != nil || doc.Query == "" {
		failure(w, ErrInvalid)
		return
	}
	ctx := context.WithValue(req.Context(), graphContext{}, viewer{s, r})
	respond(w, 200, schema.Exec(ctx, doc.Query, doc.Operation, doc.Variables))
}

type flightView struct {
	flight.BaseFlightServer
	service *Service
}

var columns = arrow.NewSchema([]arrow.Field{
	{Name: "subject", Type: arrow.PrimitiveTypes.Int32},
	{Name: "score", Type: arrow.PrimitiveTypes.Float64},
	{Name: "source", Type: arrow.BinaryTypes.String},
	{Name: "kind", Type: arrow.BinaryTypes.String},
	{Name: "transport", Type: arrow.BinaryTypes.String},
	{Name: "group", Type: arrow.BinaryTypes.String},
	{Name: "observed_ms", Type: arrow.PrimitiveTypes.Int64},
	{Name: "rank", Type: arrow.PrimitiveTypes.Int32},
}, nil)

func (v *flightView) DoGet(ticket *flight.Ticket, stream flight.FlightService_DoGetServer) error {
	s := v.service
	r := s.authenticate(metadata.ValueFromIncomingContext(stream.Context(), "authorization"))
	if r == nil {
		return status.Error(codes.Unauthenticated, "UNAUTHORIZED")
	}
	j, _, err := s.watch(r, string(ticket.Ticket))
	if errors.Is(err, errMissing) {
		return status.Error(codes.NotFound, "NOT_FOUND")
	}
	if err != nil {
		return status.Error(codes.Unavailable, "OWN28_PROVIDER_UNAVAILABLE")
	}
	if j.Page == nil {
		return status.Error(codes.FailedPrecondition, "PAGE_UNAVAILABLE")
	}
	b := array.NewRecordBuilder(memory.DefaultAllocator, columns)
	defer b.Release()
	for _, h := range j.Page.Hits {
		for _, e := range h.Evidence {
			b.Field(0).(*array.Int32Builder).Append(h.Subject)
			b.Field(1).(*array.Float64Builder).Append(h.Score)
			b.Field(2).(*array.StringBuilder).Append(e.Source)
			b.Field(3).(*array.StringBuilder).Append(e.Kind)
			b.Field(4).(*array.StringBuilder).Append(e.Transport)
			b.Field(5).(*array.StringBuilder).Append(e.Group)
			b.Field(6).(*array.Int64Builder).Append(e.ObservedMS)
			b.Field(7).(*array.Int32Builder).Append(e.Rank)
		}
	}
	batch := b.NewRecordBatch()
	defer batch.Release()
	writer := flight.NewRecordWriter(stream, ipc.WithSchema(columns))
	defer writer.Close()
	meta := encode(map[string]any{"id": j.ID, "audit_checksum": j.last().Checksum, "next_cursor": j.Page.NextCursor, "degraded_fallback_used": j.Page.Degraded})
	return writer.WriteWithAppMetadata(batch, meta)
}
