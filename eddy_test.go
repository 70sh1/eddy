package main

import (
	"bytes"
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/70sh1/eddy/core"
	"github.com/stretchr/testify/require"
)

func TestHeadlessCLIHelper(t *testing.T) {
	if os.Getenv("EDDY_TEST_HEADLESS_HELPER") != "1" {
		return
	}
	os.Args = append([]string{"eddy"}, os.Args[3:]...)
	main()
}

func TestHeadlessCLI(t *testing.T) {
	executable, err := os.Executable()
	require.NoError(t, err)
	run := func(password string, args []string, failure string) {
		t.Helper()
		commandArgs := []string{"-test.run=^TestHeadlessCLIHelper$", "--", "-n", "--unsafe-password", password}
		cmd := exec.Command(executable, append(commandArgs, args...)...)
		cmd.Env = append(os.Environ(), "EDDY_TEST_HEADLESS_HELPER=1")
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		err := cmd.Run()
		if failure == "" {
			require.NoError(t, err, stderr.String())
			require.Contains(t, stdout.String(), "Done in")
			require.Empty(t, stderr.String())
		} else {
			var exitError *exec.ExitError
			require.ErrorAs(t, err, &exitError)
			require.Equal(t, 1, exitError.ExitCode())
			require.Contains(t, stderr.String(), failure)
			require.NotContains(t, stdout.String(), "Done in")
		}
		require.NotContains(t, stderr.String(), "\x1b")
		require.NotContains(t, stderr.String(), "\r")
	}

	dir := t.TempDir()
	input := filepath.Join(dir, "secret.txt")
	plaintext := []byte("headless encryption and decryption")
	require.NoError(t, os.WriteFile(input, plaintext, 0o600))
	run("password", []string{"e", input}, "")
	run("password", []string{"e", input}, "output already exists")
	run("password", []string{"-w", "e", input}, "")
	run("password", []string{"e", filepath.Join(dir, "missing")}, "file not found")

	outputDir := filepath.Join(dir, "decrypted")
	require.NoError(t, os.Mkdir(outputDir, 0o700))
	run("wrong-password", []string{"-o", outputDir, "d", input + ".eddy"}, "incorrect password")
	require.NoFileExists(t, filepath.Join(outputDir, "secret.txt"))
	run("password", []string{"-o", outputDir, "d", input + ".eddy"}, "")
	run("password", []string{"-w", "-o", outputDir, "d", input + ".eddy"}, "")
	actual, err := os.ReadFile(filepath.Join(outputDir, "secret.txt"))
	require.NoError(t, err)
	require.Equal(t, plaintext, actual)
	actual, err = os.ReadFile(input)
	require.NoError(t, err)
	require.Equal(t, plaintext, actual)
}

func TestGenerateCLI(t *testing.T) {
	executable, err := os.Executable()
	require.NoError(t, err)
	run := func(t *testing.T, args ...string) (string, string, error) {
		t.Helper()
		commandArgs := []string{"-test.run=^TestHeadlessCLIHelper$", "--", "-n"}
		cmd := exec.Command(executable, append(commandArgs, args...)...)
		cmd.Env = append(os.Environ(), "EDDY_TEST_HEADLESS_HELPER=1")
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		err := cmd.Run()
		return stdout.String(), stderr.String(), err
	}

	t.Run("requested length", func(t *testing.T) {
		stdout, stderr, err := run(t, "generate", "6")
		require.NoError(t, err, stderr)
		require.Len(t, strings.Split(strings.TrimSpace(stdout), "-"), 6)
		require.Empty(t, stderr)
	})

	for _, tc := range []struct {
		name    string
		arg     string
		failure string
	}{
		{"non-number", "six", "must be a number"},
		{"insecure length", "5", "length less than 6 is not secure"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stdout, stderr, err := run(t, "generate", tc.arg)
			var exitError *exec.ExitError
			require.ErrorAs(t, err, &exitError)
			require.Equal(t, 1, exitError.ExitCode())
			require.Empty(t, stdout)
			require.Contains(t, stderr, tc.failure)
			require.NotContains(t, stderr, "\x1b")
		})
	}
}

func TestOutputPaths(t *testing.T) {
	for _, mode := range []core.Mode{core.Encryption, core.Decryption} {
		t.Run(map[core.Mode]string{core.Encryption: "encrypt", core.Decryption: "decrypt"}[mode], func(t *testing.T) {
			dir := t.TempDir()
			paths := []string{filepath.Join(dir, "one"), filepath.Join(dir, "two.eddy")}
			outputs, err := outputPaths(paths, "", mode)
			require.NoError(t, err)
			if mode == core.Encryption {
				require.Equal(t, []string{paths[0] + ".eddy", paths[1] + ".eddy"}, outputs)
			} else {
				require.Equal(t, []string{paths[0], filepath.Join(dir, "two")}, outputs)
			}
		})
	}
}

func TestCLIRejectsDuplicateOutputsBeforeProcessing(t *testing.T) {
	executable, err := os.Executable()
	require.NoError(t, err)
	for _, mode := range []string{"e", "d"} {
		for _, overwrite := range []bool{false, true} {
			t.Run(mode+map[bool]string{false: "", true: "/overwrite"}[overwrite], func(t *testing.T) {
				dir := t.TempDir()
				left := filepath.Join(dir, "left")
				right := filepath.Join(dir, "right")
				out := filepath.Join(dir, "out")
				for _, path := range []string{left, right, out} {
					require.NoError(t, os.Mkdir(path, 0o700))
				}
				first := filepath.Join(left, "report")
				second := filepath.Join(right, "report")
				if mode == "d" {
					// Distinct input basenames map to the same decrypted name.
					first += ".eddy"
				}
				for _, path := range []string{first, second} {
					require.NoError(t, os.WriteFile(path, []byte("unchanged input"), 0o600))
				}
				args := []string{"-test.run=^TestHeadlessCLIHelper$", "--", "-n", "-o", out}
				if overwrite {
					args = append(args, "-w")
				}
				// No password supplied: a duplicate must fail before the prompt.
				cmd := exec.Command(executable, append(args, mode, first, second)...)
				cmd.Env = append(os.Environ(), "EDDY_TEST_HEADLESS_HELPER=1")
				result, err := cmd.CombinedOutput()
				var exitError *exec.ExitError
				require.ErrorAs(t, err, &exitError)
				require.Equal(t, 1, exitError.ExitCode())
				require.Contains(t, string(result), "duplicate output destinations")
				entries, err := os.ReadDir(out)
				require.NoError(t, err)
				require.Empty(t, entries)
				for _, path := range []string{first, second} {
					actual, err := os.ReadFile(path)
					require.NoError(t, err)
					require.Equal(t, "unchanged input", string(actual))
				}
			})
		}
	}
}

func TestMaxMemoryCLI(t *testing.T) {
	executable, err := os.Executable()
	require.NoError(t, err)

	dir := t.TempDir()
	input := filepath.Join(dir, "secret.txt")
	plaintext := []byte("memory bounded encryption and decryption")
	require.NoError(t, os.WriteFile(input, plaintext, 0o600))

	run := func(extra []string, args ...string) (string, string, error) {
		t.Helper()
		commandArgs := append([]string{"-test.run=^TestHeadlessCLIHelper$", "--", "-n"}, extra...)
		cmd := exec.Command(executable, append(commandArgs, args...)...)
		cmd.Env = append(os.Environ(), "EDDY_TEST_HEADLESS_HELPER=1")
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		err := cmd.Run()
		return stdout.String(), stderr.String(), err
	}

	// Encrypt with -m 16M (stride 4) and decrypt with default memory, then vice versa.
	stdout, stderr, err := run([]string{"--unsafe-password", "password", "-m", "16M"}, "e", input)
	require.NoError(t, err, stderr)
	require.Contains(t, stdout, "Done in")

	outDir := filepath.Join(dir, "out")
	require.NoError(t, os.Mkdir(outDir, 0o700))
	stdout, stderr, err = run([]string{"--unsafe-password", "password", "-o", outDir}, "d", input+".eddy")
	require.NoError(t, err, stderr)
	require.Contains(t, stdout, "Done in")
	actual, err := os.ReadFile(filepath.Join(outDir, "secret.txt"))
	require.NoError(t, err)
	require.Equal(t, plaintext, actual)

	stdout, stderr, err = run([]string{"--unsafe-password", "password", "-w", "--max-memory", "32MiB", "-o", outDir}, "d", input+".eddy")
	require.NoError(t, err, stderr)
	require.Contains(t, stdout, "Done in")

	// Invalid --max-memory values must fail before prompting for a password.
	for _, tc := range []struct {
		flag string
		want string
	}{
		{"8M", "at least 16MiB"},
		{"0", "invalid --max-memory value"},
		{"-16M", "invalid --max-memory value"},
		{"bogus", "invalid --max-memory value"},
	} {
		t.Run("invalid_"+tc.flag, func(t *testing.T) {
			stdout, stderr, err := run([]string{"-m", tc.flag}, "e", input)
			var exitErr *exec.ExitError
			require.ErrorAs(t, err, &exitErr)
			require.Equal(t, 1, exitErr.ExitCode())
			require.Empty(t, stdout)
			require.Contains(t, stderr, tc.want)
		})
	}
}

func TestCLIRejectsInvalidDecryptionFilenamesAndSameFile(t *testing.T) {
	executable, err := os.Executable()
	require.NoError(t, err)

	run := func(extra []string, args ...string) (string, string, error) {
		t.Helper()
		commandArgs := append([]string{"-test.run=^TestHeadlessCLIHelper$", "--", "-n"}, extra...)
		cmd := exec.Command(executable, append(commandArgs, args...)...)
		cmd.Env = append(os.Environ(), "EDDY_TEST_HEADLESS_HELPER=1")
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		err := cmd.Run()
		return stdout.String(), stderr.String(), err
	}

	dir := t.TempDir()
	outDir := filepath.Join(dir, "out")
	subDir := filepath.Join(dir, "secrets")
	require.NoError(t, os.Mkdir(outDir, 0o700))
	require.NoError(t, os.Mkdir(subDir, 0o700))

	for _, name := range []string{".eddy", "..eddy", "...eddy"} {
		inPath := filepath.Join(subDir, name)
		require.NoError(t, os.WriteFile(inPath, []byte("payload"), 0o600))

		for _, flags := range [][]string{
			{"-o", outDir},
			{"-w", "-o", outDir},
			{},
			{"-w"},
		} {
			// No password provided: must fail before prompting.
			_, stderr, err := run(flags, "d", inPath)
			var exitErr *exec.ExitError
			require.ErrorAs(t, err, &exitErr)
			require.Equal(t, 1, exitErr.ExitCode())
			require.Contains(t, stderr, "invalid output filename")
		}
	}
	entries, err := os.ReadDir(outDir)
	require.NoError(t, err)
	require.Empty(t, entries)

	// Renamed encrypted file decrypted without -o must fail with same-file error
	// before prompting, both with and without -w.
	renamed := filepath.Join(dir, "renamed-backup")
	require.NoError(t, os.WriteFile(renamed, []byte("encrypted-data"), 0o600))
	for _, flags := range [][]string{{}, {"-w"}} {
		_, stderr, err := run(flags, "d", renamed)
		var exitErr *exec.ExitError
		require.ErrorAs(t, err, &exitErr)
		require.Equal(t, 1, exitErr.ExitCode())
		require.Contains(t, stderr, "input and output refer to the same file")
		require.NotContains(t, stderr, "use -w to overwrite")
	}

	// When all outputs already exist without -w, fail before prompting and
	// format each line cleanly without redundant "file already exists".
	f1 := filepath.Join(dir, "randomfile.img")
	f2 := filepath.Join(dir, "randomfile2.img")
	for _, p := range []string{f1, f2, f1 + ".eddy", f2 + ".eddy"} {
		require.NoError(t, os.WriteFile(p, []byte("data"), 0o600))
	}
	stdout, stderr, err := run(nil, "e", f1, f2)
	var exitErr *exec.ExitError
	require.ErrorAs(t, err, &exitErr)
	require.Equal(t, 1, exitErr.ExitCode())
	require.Empty(t, stdout)
	lines := strings.Split(strings.TrimSpace(stderr), "\n")
	require.Len(t, lines, 2)
	require.Equal(t, "ERROR: "+f1+": output already exists (use -w to overwrite)", lines[0])
	require.Equal(t, "ERROR: "+f2+": output already exists (use -w to overwrite)", lines[1])
}

func TestCLIPasswordAndFlagLoopholes(t *testing.T) {
	executable, err := os.Executable()
	require.NoError(t, err)

	dir := t.TempDir()
	input := filepath.Join(dir, "secret.txt")
	require.NoError(t, os.WriteFile(input, []byte("top secret"), 0o600))

	run := func(extra []string, args ...string) (string, string, error) {
		t.Helper()
		commandArgs := append([]string{"-test.run=^TestHeadlessCLIHelper$", "--", "-n"}, extra...)
		cmd := exec.Command(executable, append(commandArgs, args...)...)
		cmd.Env = append(os.Environ(), "EDDY_TEST_HEADLESS_HELPER=1")
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		err := cmd.Run()
		return stdout.String(), stderr.String(), err
	}

	cases := []struct {
		name  string
		flags []string
		args  []string
		want  string
	}{
		{"empty unsafe-password encrypt", []string{"--unsafe-password", ""}, []string{"e", input}, "--unsafe-password must not be empty"},
		{"empty unsafe-password encrypt with -g", []string{"--unsafe-password", "", "-g", "6"}, []string{"e", input}, "--unsafe-password must not be empty"},
		{"empty unsafe-password decrypt", []string{"--unsafe-password", ""}, []string{"d", input + ".eddy"}, "--unsafe-password must not be empty"},
		{"zero passgenlen", []string{"-g", "0"}, []string{"e", input}, "length less than 6 is not secure"},
		{"negative passgenlen", []string{"-g", "-3"}, []string{"e", input}, "length less than 6 is not secure"},
		{"short passgenlen with unsafe-password", []string{"-g", "3", "--unsafe-password", "pw"}, []string{"e", input}, "length less than 6 is not secure"},
		{"conflicting passgenlen and unsafe-password", []string{"-g", "6", "--unsafe-password", "pw"}, []string{"e", input}, "cannot use --passgenlen together with --unsafe-password"},
		{"empty path in multi-arg batch", []string{"--unsafe-password", "pw"}, []string{"e", "", input}, "empty path is not allowed"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stdout, stderr, err := run(tc.flags, tc.args...)
			var exitErr *exec.ExitError
			require.ErrorAs(t, err, &exitErr)
			require.Equal(t, 1, exitErr.ExitCode())
			require.Empty(t, stdout)
			require.Contains(t, stderr, tc.want)
			require.NoFileExists(t, input+".eddy")
		})
	}
}

func TestProcessBatchRecoversWorkerPanic(t *testing.T) {
	dir := t.TempDir()
	first := filepath.Join(dir, "first.txt")
	second := filepath.Join(dir, "second.txt")
	require.NoError(t, os.WriteFile(first, []byte("one"), 0o600))
	require.NoError(t, os.WriteFile(second, []byte("two"), 0o600))

	err := processBatch(
		context.Background(),
		[]string{first, second},
		[]string{first + ".eddy", second + ".eddy"},
		false, true, 0, "🔒",
		func(p core.FileProcessor, src *os.File, out string, w io.Writer) error {
			if out == first+".eddy" {
				panic("simulated worker panic")
			}
			return p.EncryptFile(src, out, "password", false, w)
		},
	)
	require.ErrorContains(t, err, "simulated worker panic")
	require.NoFileExists(t, first+".eddy")
	require.FileExists(t, second+".eddy")
}

func TestCLISignalCleansUpTempFiles(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX signal delivery test")
	}
	executable, err := os.Executable()
	require.NoError(t, err)

	dir := t.TempDir()
	plain := filepath.Join(dir, "big.bin")
	// Large enough that decryption streams to a temp file we can interrupt.
	f, err := os.Create(plain)
	require.NoError(t, err)
	require.NoError(t, f.Truncate(128<<20))
	require.NoError(t, f.Close())

	enc := plain + ".eddy"
	src, err := os.Open(plain)
	require.NoError(t, err)
	require.NoError(t, core.EncryptFile(src, enc, "password", false, io.Discard))
	require.NoError(t, src.Close())

	for _, sig := range []os.Signal{os.Interrupt, syscall.SIGTERM} {
		t.Run(sig.String(), func(t *testing.T) {
			outDir := t.TempDir()
			cmd := exec.Command(executable, "-test.run=^TestHeadlessCLIHelper$", "--", "-n", "--unsafe-password", "password", "-o", outDir, "d", enc)
			cmd.Env = append(os.Environ(), "EDDY_TEST_HEADLESS_HELPER=1", "GOMAXPROCS=1")
			require.NoError(t, cmd.Start())

			// Poll briefly until a temp file appears (or the command exits early).
			deadline := time.Now().Add(5 * time.Second)
			sent := false
			for time.Now().Before(deadline) {
				tmps, _ := filepath.Glob(filepath.Join(outDir, "*.tmp"))
				if len(tmps) > 0 {
					require.NoError(t, cmd.Process.Signal(sig))
					sent = true
					break
				}
				time.Sleep(5 * time.Millisecond)
			}
			if !sent {
				// Fast machine finished before we observed a temp file; still ensure clean state.
				_ = cmd.Process.Signal(sig)
			}
			err := cmd.Wait()
			if sent {
				var exitErr *exec.ExitError
				require.ErrorAs(t, err, &exitErr)
				wantCode := 130
				if sig == syscall.SIGTERM {
					wantCode = 143
				}
				require.Equal(t, wantCode, exitErr.ExitCode())
			}

			tmps, err := filepath.Glob(filepath.Join(outDir, "*.tmp"))
			require.NoError(t, err)
			require.Empty(t, tmps, "interrupted process must clean up temp files")
		})
	}
}

func TestCLIGlobsPreflightAndOutputStreams(t *testing.T) {
	executable, err := os.Executable()
	require.NoError(t, err)

	run := func(extra []string, args ...string) (string, string, error) {
		t.Helper()
		commandArgs := append([]string{"-test.run=^TestHeadlessCLIHelper$", "--", "-n"}, extra...)
		cmd := exec.Command(executable, append(commandArgs, args...)...)
		cmd.Env = append(os.Environ(), "EDDY_TEST_HEADLESS_HELPER=1")
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		err := cmd.Run()
		return stdout.String(), stderr.String(), err
	}

	t.Run("glob encrypt and decrypt without shell expansion", func(t *testing.T) {
		dir := t.TempDir()
		outDir := filepath.Join(dir, "out")
		require.NoError(t, os.Mkdir(outDir, 0o700))
		require.NoError(t, os.WriteFile(filepath.Join(dir, "backup1.txt"), []byte("one"), 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(dir, "backup2.txt"), []byte("two"), 0o600))

		stdout, stderr, err := run([]string{"--unsafe-password", "pw"}, "e", filepath.Join(dir, "backup*.txt"))
		require.NoError(t, err, stderr)
		require.Contains(t, stdout, "Done in")
		require.FileExists(t, filepath.Join(dir, "backup1.txt.eddy"))
		require.FileExists(t, filepath.Join(dir, "backup2.txt.eddy"))

		stdout, stderr, err = run([]string{"--unsafe-password", "pw", "-o", outDir}, "d", filepath.Join(dir, "backup*.eddy"))
		require.NoError(t, err, stderr)
		require.Contains(t, stdout, "Done in")
		got1, err := os.ReadFile(filepath.Join(outDir, "backup1.txt"))
		require.NoError(t, err)
		require.Equal(t, []byte("one"), got1)
		got2, err := os.ReadFile(filepath.Join(outDir, "backup2.txt"))
		require.NoError(t, err)
		require.Equal(t, []byte("two"), got2)
	})

	t.Run("missing and directory inputs fail before password prompt", func(t *testing.T) {
		dir := t.TempDir()
		sub := filepath.Join(dir, "folder")
		require.NoError(t, os.Mkdir(sub, 0o700))

		// No password supplied: must fail in preflight before prompting.
		stdout, stderr, err := run(nil, "e", filepath.Join(dir, "missing.txt"))
		var exitErr *exec.ExitError
		require.ErrorAs(t, err, &exitErr)
		require.Equal(t, 1, exitErr.ExitCode())
		require.Empty(t, stdout)
		require.Contains(t, stderr, "file not found")

		stdout, stderr, err = run(nil, "e", sub)
		require.ErrorAs(t, err, &exitErr)
		require.Equal(t, 1, exitErr.ExitCode())
		require.Empty(t, stdout)
		require.Contains(t, stderr, "processing directories is not supported")
	})

	t.Run("valid sibling succeeds when another path has nonexistent parent", func(t *testing.T) {
		dir := t.TempDir()
		valid := filepath.Join(dir, "good.txt")
		require.NoError(t, os.WriteFile(valid, []byte("ok"), 0o600))
		missing := filepath.Join(dir, "no-such-dir", "bad.txt")

		_, stderr, err := run([]string{"--unsafe-password", "pw"}, "e", valid, missing)
		var exitErr *exec.ExitError
		require.ErrorAs(t, err, &exitErr)
		require.Equal(t, 1, exitErr.ExitCode())
		require.Contains(t, stderr, "file not found")
		require.FileExists(t, valid+".eddy")
	})

	t.Run("no-emoji passphrase generation has no carriage return", func(t *testing.T) {
		dir := t.TempDir()
		in := filepath.Join(dir, "secret.txt")
		require.NoError(t, os.WriteFile(in, []byte("secret"), 0o600))

		stdout, stderr, err := run([]string{"-g", "6"}, "e", in)
		require.NoError(t, err, stderr)
		require.Contains(t, stdout, "NOTE: using this passphrase:")
		require.NotContains(t, stdout, "\r")
	})

	t.Run("usage error prints to stderr not stdout", func(t *testing.T) {
		stdout, stderr, err := run([]string{"--not-a-real-flag"}, "e")
		var exitErr *exec.ExitError
		require.ErrorAs(t, err, &exitErr)
		require.Equal(t, 1, exitErr.ExitCode())
		require.Empty(t, stdout)
		require.Contains(t, stderr, "Incorrect Usage:")
	})
}
