package fleet

import (
	"bytes"
	"context"
	"os"
	"testing"
	"time"
)

func TestMain(m *testing.M) {
	if len(os.Args) == 2 && os.Args[1] == "hook-v1" {
		if RunWorker(os.Stdin, os.Stdout) != nil {
			os.Exit(42)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func module(t testing.TB, expr ...byte) []byte {
	t.Helper()
	m, err := HookModule(expr)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestIsolation(t *testing.T) {
	for _, tc := range []struct {
		expr   []byte
		result byte
	}{
		{[]byte{0x41, 1}, 1},
		{[]byte{0x41, 2}, 2},
		{[]byte{0x20, 0, 0x45}, 0},                   // validate passes, publish denies
		{[]byte{0x20, 1, 0x20, 2, 0x71}, 1},          // router and LAN
		{[]byte{0x41, 2, 0x41, 1, 0x20, 2, 0x1b}, 2}, // tighten once
	} {
		m := module(t, tc.expr...)
		var result bytes.Buffer
		if err := RunWorker(bytes.NewReader(append([]byte{1, 1}, m...)), &result); err != nil || !bytes.Equal(result.Bytes(), []byte{tc.result}) {
			t.Fatalf("%x: vote %v, %v", tc.expr, result.Bytes(), err)
		}
	}
	// A loop, call, memory allocation, malformed operand and over-budget
	// code are all rejected before entering the Wasm engine.
	for _, expr := range [][]byte{nil, {0x03, 0x40, 0x0c, 0, 0x0b}, {0x10, 0}, {0x40, 0}, {0x20, 3}, {0x41}, {0x45}, {0x41, 1, 0x41, 2}, bytes.Repeat([]byte{0x45}, maxCode+1)} {
		if _, err := HookModule(expr); err == nil {
			t.Fatalf("accepted %x", expr)
		}
	}
	m := module(t, 0x41, 1)
	for _, b := range [][]byte{nil, {1, 2}, append([]byte{0, 0}, m[:len(m)-1]...), append([]byte{0, 0}, module(t, 0x41, 2, 0x41, 1, 0x72)...)} {
		if err := RunWorker(bytes.NewReader(b), &bytes.Buffer{}); err == nil {
			t.Fatalf("accepted invalid worker request %x", b)
		}
	}
}

func TestChildFailureContained(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	hook := ProcessHook(exe)
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	if _, err := hook(ctx, []byte("broken"), false, false); err == nil {
		t.Fatal("broken child accepted")
	}
	if v, err := hook(ctx, module(t, 0x41, 1), true, true); err != nil || v != 1 {
		t.Fatalf("parent recovery: %d %v", v, err)
	}
	cancel()
	if _, err := hook(ctx, module(t, 0x41, 1), true, false); err == nil {
		t.Fatal("cancelled child returned success")
	}
}

func BenchmarkColdIsolate(b *testing.B) {
	mod := module(b, 0x41, 2, 0x41, 1, 0x20, 2, 0x1b)
	exe, err := os.Executable()
	if err != nil {
		b.Fatal(err)
	}
	hook := ProcessHook(exe)
	b.ResetTimer()
	for b.Loop() {
		if v, err := hook(context.Background(), mod, false, true); err != nil || v != 2 {
			b.Fatalf("worker %d: %v", v, err)
		}
	}
}
