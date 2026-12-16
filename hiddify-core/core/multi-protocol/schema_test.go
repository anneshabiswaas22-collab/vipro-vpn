package mesh

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
)

const meshSchemaExample = `{"version":"internal.core.v1","nodes":[
	{"id":"b","protocol":"vless","profile":"second","depends_on":["root"]},
	{"id":"a","protocol":"vless","profile":"first","depends_on":["root"]},
	{"id":"root","protocol":"wireguard","profile":"entry","depends_on":[]}
]}`

func TestMeshCanonicalPlan(t *testing.T) {
	req, err := DecodeRequest(strings.NewReader(meshSchemaExample))
	if err != nil {
		t.Fatal(err)
	}
	plan, err := Compile(req)
	if err != nil {
		t.Fatal(err)
	}
	if plan.Digest != "695eecd41f7c6763377553e24267181575b571d3cfc1b7621f3e7b0b729f26d9" {
		t.Fatalf("unexpected canonical plan %+v", plan)
	}
	slices.Reverse(req.Nodes)
	req.Nodes[0].DependsOn = nil
	again, err := Compile(req)
	if err != nil || !reflect.DeepEqual(plan, again) {
		t.Fatalf("order changed the plan %+v %v", again, err)
	}
	req.Nodes[2].DependsOn[0] = "a"
	changed, err := Compile(req)
	if err != nil || changed.Digest == plan.Digest || !reflect.DeepEqual(plan, again) ||
		plan.Nodes[2].DependsOn[0] != "root" {
		t.Fatalf("plan aliasing or unchanged graph digest %+v %v", changed, err)
	}
}

func TestMeshRequestBounds(t *testing.T) {
	padded := meshSchemaExample + strings.Repeat(" ", MaxRequestBytes-len(meshSchemaExample))
	if _, err := DecodeRequest(strings.NewReader(padded)); err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeRequest(strings.NewReader(padded + " ")); !errors.Is(err, ErrInvalid) {
		t.Fatalf("oversized body returned %v", err)
	}
	req := Request{Version: Version}
	for i := range MaxNodes {
		node := Node{ID: fmt.Sprintf("n%03d", i), Protocol: "wireguard", Profile: "local"}
		if i+1 < MaxNodes {
			node.DependsOn = []string{fmt.Sprintf("n%03d", i+1)}
		}
		req.Nodes = append(req.Nodes, node)
	}
	plan, err := Compile(req)
	if err != nil || len(plan.Nodes) != MaxNodes || plan.Nodes[0].ID != req.Nodes[MaxNodes-1].ID {
		t.Fatalf("long chain failed %v", err)
	}
	req.Nodes = append(req.Nodes, Node{ID: "extra", Protocol: "vless", Profile: "extra"})
	if _, err := Compile(req); !errors.Is(err, ErrInvalid) {
		t.Fatalf("oversized graph returned %v", err)
	}
	body, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeRequest(bytes.NewReader(body)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("oversized graph JSON returned %v", err)
	}
}

func TestMeshInvalidRequests(t *testing.T) {
	replace := func(from, to string) string {
		return strings.Replace(meshSchemaExample, from, to, 1)
	}
	for name, payload := range map[string]string{
		"missing version":  replace(`"version":"internal.core.v1",`, ""),
		"wrong version":    replace("internal.core.v1", "internal.core.v2"),
		"empty nodes":      `{"version":"internal.core.v1","nodes":[]}`,
		"non array":        replace(`"nodes":[`, `"nodes":null,`),
		"trailing data":    meshSchemaExample + `{}`,
		"truncated":        meshSchemaExample[:len(meshSchemaExample)-1],
		"unknown field":    replace(`"nodes":`, `"tenant":"other","nodes":`),
		"nested unknown":   replace(`"id":"b"`, `"id":"b","config":{}`),
		"case mismatch":    replace(`"profile"`, `"Profile"`),
		"duplicate field":  replace(`"nodes":`, `"nodes":[],"nodes":`),
		"nested duplicate": replace(`"id":"b"`, `"id":"c","\u0069d":"b"`),
		"duplicate node":   replace(`"id":"a"`, `"id":"b"`),
		"empty id":         replace(`"id":"a"`, `"id":""`),
		"long id":          replace(`"a"`, `"`+strings.Repeat("a", 65)+`"`),
		"bad type":         replace(`"second"`, "true"),
		"invalid protocol": replace("vless", "other"),
		"invalid profile":  replace("entry", "../other"),
		"null profile":     replace(`"entry"`, "null"),
		"null detour":      replace(`["root"]`, "null"),
		"too many parents": replace(`["root"]`, `["root","a"]`),
		"missing parent":   replace(`["root"]`, `["missing"]`),
		"self cycle":       replace(`["root"]`, `["b"]`),
		"cycle":            replace("[]", `["a"]`),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := DecodeRequest(strings.NewReader(payload)); !errors.Is(err, ErrInvalid) {
				t.Fatalf("expected invalid request, got %v", err)
			}
		})
	}
}

func FuzzMeshRequest(f *testing.F) {
	f.Add(meshSchemaExample)
	f.Add(`{"version":"internal.core.v1","nodes":[{"id":"a","protocol":"vless","profile":"p"}]}`)
	f.Add(`{"nodes":[null]}`)
	f.Fuzz(func(t *testing.T, input string) {
		req, err := DecodeRequest(strings.NewReader(input))
		if err != nil {
			return
		}
		if len(input) > MaxRequestBytes || !json.Valid([]byte(input)) {
			t.Fatal("oversized or malformed JSON accepted")
		}
		plan, err := Compile(req)
		if err != nil || len(plan.Nodes) != len(req.Nodes) {
			t.Fatalf("bad compiled graph %v", err)
		}
		seen := make(map[string]bool)
		for _, n := range plan.Nodes {
			if seen[n.ID] || (len(n.DependsOn) > 0 && !seen[n.DependsOn[0]]) {
				t.Fatal("invalid topological order")
			}
			seen[n.ID] = true
		}
		slices.Reverse(req.Nodes)
		reversed, err := Compile(req)
		if err != nil || !reflect.DeepEqual(plan, reversed) {
			t.Fatal("reordering changed the plan")
		}
	})
}
