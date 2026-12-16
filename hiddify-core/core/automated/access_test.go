package automated

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestCatalog(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.Chmod(dir, 0700))
	path := filepath.Join(dir, "access.json")
	token := strings.Repeat("b", 64)
	hash := sha256.Sum256([]byte(token))
	writer := grant{Tenant: "red", Source: "receiver", TokenHash: hex.EncodeToString(hash[:])}
	reader := grant{Tenant: "blue", TokenHash: strings.Repeat("a", 64)}
	save := func(grants ...grant) {
		data, err := json.Marshal(grants)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(path, data, 0600))
	}
	_, err := LoadCatalog(dir)
	require.Error(t, err)
	for _, bad := range [][]grant{
		nil, {writer, writer}, {{"../tenant", "", reader.TokenHash}},
		{{"tenant", localCore, reader.TokenHash}}, {{"tenant", "", "not-a-digest"}},
	} {
		save(bad...)
		_, err := LoadCatalog(dir)
		require.Error(t, err)
	}
	save(writer, reader)
	catalog, err := LoadCatalog(dir)
	require.NoError(t, err)
	require.True(t, catalog.HasTenant("blue"))
	require.False(t, catalog.HasTenant("other"))
	tenant, source, ok := catalog.Authenticate(token)
	require.True(t, ok)
	require.Equal(t, "red", tenant)
	require.Equal(t, writer.Source, source)
	for _, invalid := range []string{"", strings.ToUpper(token), writer.TokenHash, reader.TokenHash} {
		_, _, ok := catalog.Authenticate(invalid)
		require.False(t, ok)
	}
	require.NoError(t, os.Chmod(path, 0644))
	_, err = LoadCatalog(dir)
	require.Error(t, err)
	require.NoError(t, os.Chmod(path, 0600))
	require.NoError(t, os.Rename(path, path+".other"))
	require.NoError(t, os.Symlink(path+".other", path))
	_, err = LoadCatalog(dir)
	require.Error(t, err)
	require.NoError(t, os.Chmod(dir, 0755))
	_, err = LoadCatalog(dir)
	require.Error(t, err)
}
