package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func credential() (string, string) {
	var bytes [32]byte
	rand.Read(bytes[:])
	token := hex.EncodeToString(bytes[:])
	return token, fmt.Sprintf("%x", sha256.Sum256([]byte(token)))
}

func privateDir(t *testing.T, catalog string) string {
	t.Helper()
	dir := t.TempDir()
	require.NoError(t, os.Chmod(dir, 0700))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "access.json"), []byte(catalog), 0600))
	return dir
}

func TestAccessFile(t *testing.T) {
	token, digest := credential()
	valid := fmt.Sprintf(`{"red":{"reader_sha256":%q}}`, digest)
	dir := privateDir(t, valid)
	a, err := loadAccess(dir)
	require.NoError(t, err)
	id, writer, ok := a.authenticate(token)
	require.True(t, ok)
	require.Equal(t, "red", id)
	require.False(t, writer)
	for _, bad := range []string{digest, token + " ", "short"} {
		_, _, ok = a.authenticate(bad)
		require.False(t, ok)
	}

	for _, data := range []string{
		"{}", valid + valid, strings.Repeat(" ", maxAccessBytes) + valid,
		fmt.Sprintf(`{"red":{"reader_sha256":%q,"reader_sha256":%q}}`, digest, digest),
		fmt.Sprintf(`{"red":{"reader_sha256":%q},"blue":{"writer_sha256":%q}}`, digest, digest),
		strings.Replace(valid, "red", "../other", 1),
		strings.Replace(valid, "red", "RED", 1),
		strings.Replace(valid, "reader_sha256", token, 1),
		strings.Replace(valid, digest, "bad", 1),
	} {
		_, err = loadAccess(privateDir(t, data))
		require.Error(t, err)
		require.NotContains(t, err.Error(), token)
	}
	path := filepath.Join(dir, "access.json")
	require.NoError(t, os.Chmod(path, 0644))
	_, err = loadAccess(dir)
	require.Error(t, err)
	require.NoError(t, os.Chmod(path, 0600))
	require.NoError(t, os.Chmod(dir, 0755))
	_, err = loadAccess(dir)
	require.Error(t, err)
}

func TestHeartbeat(t *testing.T) {
	a := access{dir: t.TempDir()}
	path := filepath.Join(a.dir, "red.ready")
	ctx := t.Context()
	require.False(t, a.available(ctx, "red"))
	require.NoError(t, os.WriteFile(path, nil, 0600))
	require.True(t, a.available(ctx, "red"))
	require.False(t, a.available(ctx, "./red"))
	require.False(t, a.available(ctx, "blue"))
	stopped, cancel := context.WithCancel(ctx)
	cancel()
	require.False(t, a.available(stopped, "red"))
	require.NoError(t, os.Symlink(path, filepath.Join(a.dir, "blue.ready")))
	require.False(t, a.available(ctx, "blue"))
	for _, delta := range []time.Duration{-readyTTL, time.Hour} {
		at := time.Now().Add(delta)
		require.NoError(t, os.Chtimes(path, at, at))
		require.False(t, a.available(ctx, "red"))
	}
	require.NoError(t, os.WriteFile(path, []byte("down"), 0600))
	require.False(t, a.available(ctx, "red"))
	require.NoError(t, os.WriteFile(path, nil, 0600))
	require.NoError(t, os.Chmod(path, 0644))
	require.False(t, a.available(ctx, "red"))
}
