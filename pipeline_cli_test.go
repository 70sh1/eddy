package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestHeadlessCLIPipelineRoundTrip(t *testing.T) {
	executable, err := os.Executable()
	require.NoError(t, err)
	run := func(args ...string) {
		t.Helper()
		commandArgs := []string{"-test.run=^TestHeadlessCLIHelper$", "--", "-n", "--unsafe-password", "password"}
		cmd := exec.Command(executable, append(commandArgs, args...)...)
		cmd.Env = append(os.Environ(), "EDDY_TEST_HEADLESS_HELPER=1", "GOMAXPROCS=2")
		output, err := cmd.CombinedOutput()
		require.NoError(t, err, string(output))
		require.Contains(t, string(output), "Done in")
	}
	dir := t.TempDir()
	input := filepath.Join(dir, "large.bin")
	// Larger than the core's cutoff; two CPUs and one file admit the pipeline.
	plaintext := bytes.Repeat([]byte{0xa5, 0x5a, 0x37}, 11<<20)
	require.NoError(t, os.WriteFile(input, plaintext, 0o600))
	run("encrypt", input)
	require.NoError(t, os.Remove(input))
	run("decrypt", input+".eddy")
	actual, err := os.ReadFile(input)
	require.NoError(t, err)
	require.Equal(t, plaintext, actual)
	temporary, err := filepath.Glob(filepath.Join(dir, "*.tmp"))
	require.NoError(t, err)
	require.Empty(t, temporary)
}
