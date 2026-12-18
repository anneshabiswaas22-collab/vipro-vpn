package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestPrivateFilesCannotEscapeEnrollment(t *testing.T) {
	parent := t.TempDir()
	other := filepath.Join(parent, "other")
	local := filepath.Join(parent, "enrollment")
	require.NoError(t, initDir(other, "other", "desktop"))
	require.NoError(t, initDir(local, "local", "desktop"))
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for _, name := range []string{"config.json", "device.token"} {
		path := filepath.Join(local, name)
		require.NoError(t, os.Remove(path))
		require.NoError(t, os.Symlink(filepath.Join(other, name), path))
		var err error
		if name == "config.json" {
			err = serve(ctx, local, "127.0.0.1:17908")
		} else {
			err = run(ctx, []string{"fetch", "-dir", local})
		}
		var pathErr *os.PathError
		if !errors.As(err, &pathErr) {
			t.Errorf("%s must be rejected at the filesystem boundary, got %v", name, err)
		}
	}
	_, err := os.Stat(filepath.Join(local, "state.db"))
	require.ErrorIs(t, err, os.ErrNotExist)
}

func TestInstallConfinesReplacementAndCleansUp(t *testing.T) {
	parent := t.TempDir()
	dir := filepath.Join(parent, "operator")
	require.NoError(t, os.Mkdir(dir, 0700))
	original := filepath.Join(parent, "outside")
	require.NoError(t, os.WriteFile(original, []byte("before"), 0600))
	destination := filepath.Join(dir, "policy")
	require.NoError(t, os.Symlink(original, destination))
	require.NoError(t, install(destination, []byte("after")))
	stored, err := os.ReadFile(original)
	require.NoError(t, err)
	require.Equal(t, "before", string(stored))
	installed, err := os.ReadFile(destination)
	require.NoError(t, err)
	require.Equal(t, "after", string(installed))
	require.Error(t, install(dir+string(filepath.Separator), nil))
	require.Error(t, install(dir, nil))
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.Len(t, entries, 1)
	require.Equal(t, "policy", entries[0].Name())
	require.Error(t, initDir(filepath.Join(parent, "missing", "dir"), "local", "device"))
}

func TestPrivateFilesMissingRootsAndRelativeOutput(t *testing.T) {
	t.Chdir(t.TempDir())
	for _, action := range []string{"fetch", "serve"} {
		require.ErrorIs(t, run(t.Context(), []string{action, "-dir", "missing"}), os.ErrNotExist)
	}
	require.ErrorIs(t, install("missing/policy", []byte("rejected")), os.ErrNotExist)
	require.NoError(t, install("policy", []byte("revision one")))
	require.NoError(t, install("policy", []byte("revision two")))
	data, err := os.ReadFile("policy")
	require.NoError(t, err)
	require.Equal(t, "revision two", string(data))
	info, err := os.Stat("policy")
	require.NoError(t, err)
	require.Zero(t, info.Mode().Perm()&0077)
	require.NoError(t, os.Mkdir("occupied", 0700))
	require.Error(t, install("occupied", []byte("cannot replace directory")))
	files, err := os.ReadDir(".")
	require.NoError(t, err)
	require.Len(t, files, 2)
	require.True(t, files[0].IsDir())
	require.Equal(t, "occupied", files[0].Name())
	require.Equal(t, "policy", files[1].Name())
}
