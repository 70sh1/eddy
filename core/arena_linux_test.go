//go:build linux

package core

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestCgroupMemoryLimit(t *testing.T) {
	t.Run("cgroup v2 root limit", func(t *testing.T) {
		root := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(root, "memory.max"), []byte("268435456\n"), 0o600))
		require.Equal(t, uint64(256<<20), cgroupMemoryLimit(filepath.Join(root, "missing"), root))
	})

	t.Run("cgroup v2 nested tighter limit", func(t *testing.T) {
		root := t.TempDir()
		nested := filepath.Join(root, "kubepods", "pod1")
		require.NoError(t, os.MkdirAll(nested, 0o700))
		require.NoError(t, os.WriteFile(filepath.Join(root, "memory.max"), []byte("max\n"), 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(root, "kubepods", "memory.max"), []byte("536870912\n"), 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(nested, "memory.max"), []byte("134217728\n"), 0o600))

		procFile := filepath.Join(t.TempDir(), "cgroup")
		require.NoError(t, os.WriteFile(procFile, []byte("0::/kubepods/pod1\n"), 0o600))
		require.Equal(t, uint64(128<<20), cgroupMemoryLimit(procFile, root))
	})

	t.Run("cgroup v1 limit ignores unlimited sentinel", func(t *testing.T) {
		root := t.TempDir()
		memDir := filepath.Join(root, "memory", "docker", "abc")
		require.NoError(t, os.MkdirAll(memDir, 0o700))
		require.NoError(t, os.WriteFile(filepath.Join(root, "memory", "memory.limit_in_bytes"), []byte("9223372036854771712\n"), 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(memDir, "memory.limit_in_bytes"), []byte("67108864\n"), 0o600))

		procFile := filepath.Join(t.TempDir(), "cgroup")
		require.NoError(t, os.WriteFile(procFile, []byte("4:memory:/docker/abc\n"), 0o600))
		require.Equal(t, uint64(64<<20), cgroupMemoryLimit(procFile, root))
	})

	t.Run("unlimited returns zero", func(t *testing.T) {
		root := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(root, "memory.max"), []byte("max\n"), 0o600))
		require.Equal(t, uint64(0), cgroupMemoryLimit(filepath.Join(root, "missing"), root))
	})
}
