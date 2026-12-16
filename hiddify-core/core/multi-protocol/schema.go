// Package mesh compiles tenant-local profile references into validated detour plans.
package mesh

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"io"
	"regexp"
	"slices"
)

const (
	Version         = "internal.core.v1"
	MaxNodes        = 128
	MaxRequestBytes = 64 << 10
)

type Request struct {
	Version string `json:"version"`
	Nodes   []Node `json:"nodes"`
}

// Node references a profile by local ID. It never contains profile credentials.
type Node struct {
	ID        string   `json:"id"`
	Protocol  string   `json:"protocol"`
	Profile   string   `json:"profile"`
	DependsOn []string `json:"depends_on,omitempty"`
}

type Plan struct {
	Nodes  []Node `json:"nodes"`
	Digest string `json:"digest"`
}

var meshID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)

// Enforce both array limits during decoding, before a long array of empty
// objects can allocate far more memory than the input size. Null is not a list.
func boundedList[T any](limit int) *json.Unmarshalers {
	return json.UnmarshalFromFunc(func(d *jsontext.Decoder, list *[]T) error {
		if tok, err := d.ReadToken(); err != nil || tok.Kind() != '[' {
			return ErrInvalid
		}
		for d.PeekKind() != ']' {
			var item T
			if len(*list) == limit || json.UnmarshalDecode(d, &item) != nil {
				return ErrInvalid
			}
			*list = append(*list, item)
		}
		_, err := d.ReadToken()
		return err
	})
}

var meshLists = json.WithUnmarshalers(json.JoinUnmarshalers(boundedList[Node](MaxNodes), boundedList[string](1)))

// DecodeRequest requires one versioned object with exact, unique field names.
func DecodeRequest(r io.Reader) (Request, error) {
	data, err := io.ReadAll(io.LimitReader(r, MaxRequestBytes+1))
	if err != nil || len(data) > MaxRequestBytes {
		return Request{}, fmt.Errorf("%w: unreadable or oversized mesh request", ErrInvalid)
	}
	var req Request
	if err := json.Unmarshal(data, &req, json.RejectUnknownMembers(true), meshLists); err != nil {
		return Request{}, fmt.Errorf("%w: invalid mesh JSON", ErrInvalid)
	}
	if _, err := orderedNodes(req); err != nil {
		return Request{}, err
	}
	return req, nil
}

// Compile returns a parent-first plan independent of the order of input nodes.
// Its digest covers the version and canonical nodes, including profile references.
func Compile(req Request) (Plan, error) {
	nodes, err := orderedNodes(req)
	if err != nil {
		return Plan{}, err
	}
	data, err := json.Marshal(Request{Version: Version, Nodes: nodes})
	if err != nil {
		return Plan{}, err
	}
	sum := sha256.Sum256(data)
	return Plan{Nodes: nodes, Digest: hex.EncodeToString(sum[:])}, nil
}

func orderedNodes(req Request) ([]Node, error) {
	if req.Version != Version || len(req.Nodes) == 0 || len(req.Nodes) > MaxNodes {
		return nil, fmt.Errorf("%w: unsupported version or node count", ErrInvalid)
	}
	byID := make(map[string]Node, len(req.Nodes))
	ids := make([]string, 0, len(req.Nodes))
	for _, n := range req.Nodes {
		if !meshID.MatchString(n.ID) || !meshID.MatchString(n.Profile) ||
			(n.Protocol != "vless" && n.Protocol != "wireguard") || len(n.DependsOn) > 1 {
			return nil, fmt.Errorf("%w: invalid mesh node", ErrInvalid)
		}
		if _, exists := byID[n.ID]; exists {
			return nil, fmt.Errorf("%w: duplicate node ID", ErrInvalid)
		}
		ids = append(ids, n.ID)
		byID[n.ID] = n
	}
	// Walk sorted IDs, following at most one parent per node. Both depth and
	// total visits are bounded by MaxNodes, even for a single long chain.
	slices.Sort(ids)
	ordered := make([]Node, 0, len(ids))
	visited := make(map[string]bool, len(ids))
	var visit func(string) error
	visit = func(id string) error {
		if done, seen := visited[id]; seen {
			if !done {
				return fmt.Errorf("%w: cyclic detour", ErrInvalid)
			}
			return nil
		}
		n, ok := byID[id]
		if !ok {
			return fmt.Errorf("%w: unknown detour", ErrInvalid)
		}
		visited[id] = false
		if len(n.DependsOn) == 1 {
			if err := visit(n.DependsOn[0]); err != nil {
				return err
			}
			n.DependsOn = slices.Clone(n.DependsOn)
		} else {
			n.DependsOn = nil
		}
		ordered = append(ordered, n)
		visited[id] = true
		return nil
	}
	for _, id := range ids {
		if err := visit(id); err != nil {
			return nil, err
		}
	}
	return ordered, nil
}
