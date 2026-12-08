package core

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestFileProcessorSelection(t *testing.T) {
	source, err := os.CreateTemp(t.TempDir(), "input")
	require.NoError(t, err)
	defer source.Close()
	require.NoError(t, source.Truncate(pipelineMinSize+headerLen))
	for _, tc := range []struct {
		procs, files int
		offset       int64
		want         bool
	}{
		{1, 1, 0, false}, {2, 1, 0, true}, {4, 2, 0, true}, {4, 3, 0, false},
		{10, 8, 0, false}, {2, 0, 0, true}, {2, -1, 0, true},
		{2, 1, headerLen, true}, {2, 1, headerLen + 1, false},
	} {
		t.Run(fmt.Sprint(tc), func(t *testing.T) {
			previous := runtime.GOMAXPROCS(tc.procs)
			defer runtime.GOMAXPROCS(previous)
			_, err := source.Seek(tc.offset, io.SeekStart)
			require.NoError(t, err)
			require.Equal(t, tc.want, NewFileProcessor(tc.files).usePipeline(source))
			offset, err := source.Seek(0, io.SeekCurrent)
			require.NoError(t, err)
			require.Equal(t, tc.offset, offset, "selection must not move input")
		})
	}
	require.NoError(t, source.Close())
	require.False(t, FileProcessor{}.usePipeline(source))
	reader, writer, err := os.Pipe()
	require.NoError(t, err)
	defer reader.Close()
	defer writer.Close()
	require.False(t, FileProcessor{}.usePipeline(reader))
}

// Exercise the actual file paths on both sides of the selection threshold.
// Every serial/pipeline writer-reader combination must remain interoperable.
func TestFileProcessorCompatibility(t *testing.T) {
	previous := runtime.GOMAXPROCS(2)
	defer runtime.GOMAXPROCS(previous)
	const cutoff = 2 * pipelineChunk
	piped := FileProcessor{minSize: cutoff}
	serial := FileProcessor{concurrentFiles: 2, minSize: cutoff}
	for _, size := range []int{cutoff - 1, cutoff, cutoff + 1} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			dir := t.TempDir()
			input := filepath.Join(dir, "input")
			plaintext := patternData(size)
			require.NoError(t, os.WriteFile(input, plaintext, 0o600))
			for _, pipedWriter := range []bool{false, true} {
				source, err := os.Open(input)
				require.NoError(t, err)
				encrypted := input + ".eddy"
				var chunks []int
				progress := writerFunc(func(b []byte) (int, error) { chunks = append(chunks, len(b)); return len(b), nil })
				if pipedWriter {
					err = piped.EncryptFile(source, encrypted, password, true, progress)
				} else {
					err = serial.EncryptFile(source, encrypted, password, true, progress)
				}
				require.NoError(t, err)
				require.NoError(t, source.Close())
				wantChunk := min(size, bufSize)
				if pipedWriter && size >= cutoff {
					wantChunk = pipelineChunk
				}
				require.Equal(t, wantChunk, chunks[0])
				info, err := os.Stat(encrypted)
				require.NoError(t, err)
				require.EqualValues(t, size+headerLen, info.Size())
				for _, pipedReader := range []bool{false, true} {
					for _, force := range []bool{false, true} {
						source, err = os.Open(encrypted)
						require.NoError(t, err)
						output := filepath.Join(dir, "output")
						chunks = nil
						if pipedReader {
							err = piped.DecryptFile(source, output, password, force, true, progress)
						} else {
							err = serial.DecryptFile(source, output, password, force, true, progress)
						}
						require.NoError(t, err)
						require.NoError(t, source.Close())
						wantChunk = min(size, bufSize)
						if pipedReader && !force && size >= cutoff {
							wantChunk = pipelineChunk
						}
						require.Equal(t, wantChunk, chunks[0])
						actual, err := os.ReadFile(output)
						require.NoError(t, err)
						require.Equal(t, plaintext, actual)
					}
				}
			}
		})
	}
}

func TestPipelineFileFailuresPreserveOutput(t *testing.T) {
	previous := runtime.GOMAXPROCS(2)
	defer runtime.GOMAXPROCS(previous)
	// Strictly larger than the bounded read-ahead (pipelineBuffers * pipelineChunk).
	const cutoff = (pipelineBuffers + 1) * pipelineChunk
	const payloadSize = cutoff + 17
	piped := FileProcessor{minSize: cutoff}
	dir := t.TempDir()
	input := filepath.Join(dir, "input")
	plaintext := patternData(payloadSize)
	require.NoError(t, os.WriteFile(input, plaintext, 0o600))
	source, err := os.Open(input)
	require.NoError(t, err)
	encrypted := input + ".eddy"
	require.NoError(t, piped.EncryptFile(source, encrypted, password, false, io.Discard))
	require.NoError(t, source.Close())
	original, err := os.ReadFile(encrypted)
	require.NoError(t, err)
	failure := errors.New("progress failed")
	for _, decrypt := range []bool{false, true} {
		for _, mode := range []string{"progress error", "short progress", "closed input", "progress panic", "late output"} {
			t.Run(fmt.Sprintf("decrypt=%t/%s", decrypt, mode), func(t *testing.T) {
				name := input
				if decrypt {
					name = encrypted
				}
				source, err := os.Open(name)
				require.NoError(t, err)
				defer source.Close()
				outDir := t.TempDir()
				output := filepath.Join(outDir, "output")
				prior := []byte("previous output")
				if mode != "late output" {
					require.NoError(t, os.WriteFile(output, prior, 0o600))
				}
				firstChunk := 0
				created := false
				progress := writerFunc(func(b []byte) (int, error) {
					if firstChunk == 0 {
						firstChunk = len(b)
					}
					switch mode {
					case "progress error":
						return 0, failure
					case "short progress":
						return len(b) - 1, nil
					case "closed input":
						_ = source.Close()
					case "progress panic":
						panic(failure)
					case "late output":
						if !created {
							if err := os.WriteFile(output, prior, 0o600); err != nil {
								return 0, err
							}
							created = true
						}
					}
					return len(b), nil
				})
				var panicValue any
				func() {
					defer func() { panicValue = recover() }()
					if decrypt {
						err = piped.DecryptFile(source, output, password, false, mode != "late output", progress)
					} else {
						err = piped.EncryptFile(source, output, password, mode != "late output", progress)
					}
				}()
				require.Equal(t, pipelineChunk, firstChunk, "expected pipelined path")
				switch mode {
				case "progress error":
					require.ErrorIs(t, err, failure)
				case "short progress":
					require.ErrorIs(t, err, io.ErrShortWrite)
				case "closed input":
					require.ErrorIs(t, err, os.ErrClosed)
				case "progress panic":
					require.Same(t, failure, panicValue)
				case "late output":
					require.ErrorIs(t, err, os.ErrExist)
				}
				actual, err := os.ReadFile(output)
				require.NoError(t, err)
				require.Equal(t, prior, actual)
				entries, err := os.ReadDir(outDir)
				require.NoError(t, err)
				require.Len(t, entries, 1, "temporary output must be removed after joining")
			})
		}
	}
	for _, mode := range []string{"wrong password", "tag", "ciphertext", "truncated", "appended", "unread mutation", "consumed mutation"} {
		t.Run(mode, func(t *testing.T) {
			ciphertext := bytes.Clone(original)
			key := password
			switch mode {
			case "wrong password":
				key = "wrong password"
			case "tag":
				ciphertext[28] ^= 1
			case "ciphertext":
				ciphertext[headerLen] ^= 1
			case "truncated":
				ciphertext = ciphertext[:len(ciphertext)-1]
			case "appended":
				ciphertext = append(ciphertext, 0)
			}
			work := t.TempDir()
			path := filepath.Join(work, "encrypted")
			require.NoError(t, os.WriteFile(path, ciphertext, 0o600))
			source, err := os.OpenFile(path, os.O_RDWR, 0)
			require.NoError(t, err)
			defer source.Close()
			output := filepath.Join(work, "output")
			prior := []byte("previous output")
			require.NoError(t, os.WriteFile(output, prior, 0o600))
			firstChunk := 0
			changed := false
			progress := writerFunc(func(b []byte) (int, error) {
				if firstChunk == 0 {
					firstChunk = len(b)
				}
				if !changed && (mode == "unread mutation" || mode == "consumed mutation") {
					// The last byte lies beyond the bounded read-ahead; the first byte
					// has already been hashed and must never be read a second time.
					offset := headerLen
					if mode == "unread mutation" {
						offset = len(ciphertext) - 1
					}
					if _, err := source.WriteAt([]byte{ciphertext[offset] ^ 1}, int64(offset)); err != nil {
						return 0, err
					}
					changed = true
				}
				return len(b), nil
			})
			err = piped.DecryptFile(source, output, key, false, true, progress)
			require.Equal(t, pipelineChunk, firstChunk, "expected pipelined path")
			if mode == "unread mutation" || mode == "consumed mutation" {
				require.True(t, changed)
			}
			if mode == "consumed mutation" {
				require.NoError(t, err)
			} else {
				require.ErrorContains(t, err, "incorrect password or corrupt/forged data")
			}
			actual, err := os.ReadFile(output)
			require.NoError(t, err)
			if mode == "consumed mutation" {
				require.Equal(t, plaintext, actual)
			} else {
				require.Equal(t, prior, actual)
			}
			temporary, err := filepath.Glob(filepath.Join(work, "*.tmp"))
			require.NoError(t, err)
			require.Empty(t, temporary)
		})
	}
}
