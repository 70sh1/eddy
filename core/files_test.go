package core

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestFileProcessorSelection(t *testing.T) {
	for _, tc := range []struct {
		procs, files int
		isRegular    bool
		remaining    int64
		want         bool
	}{
		{1, 1, true, pipelineMinSize, false},
		{2, 1, true, pipelineMinSize, true},
		{4, 2, true, pipelineMinSize, true},
		{4, 3, true, pipelineMinSize, false},
		{10, 8, true, pipelineMinSize, false},
		{2, 0, true, pipelineMinSize, true},
		{2, -1, true, pipelineMinSize, true},
		{2, 1, true, pipelineMinSize - 1, false},
		{2, 1, false, pipelineMinSize, false},
	} {
		t.Run(fmt.Sprint(tc), func(t *testing.T) {
			previous := runtime.GOMAXPROCS(tc.procs)
			defer runtime.GOMAXPROCS(previous)
			usePipe, _, _ := NewFileProcessor(tc.files).pipelinePlan(tc.isRegular, tc.remaining, true)
			require.Equal(t, tc.want, usePipe)
		})
	}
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

func TestSmallFileFastPathAndPreKDFFailFast(t *testing.T) {
	sizes := []int{0, 1, 24, 256 << 10, smallFileMax, smallFileMax + 1}
	for _, sz := range sizes {
		t.Run(fmt.Sprintf("size=%d", sz), func(t *testing.T) {
			dir := t.TempDir()
			in := filepath.Join(dir, "in.bin")
			plain := patternData(sz)
			require.NoError(t, os.WriteFile(in, plain, 0o600))

			src, err := os.Open(in)
			require.NoError(t, err)
			encPath := in + ".eddy"
			require.NoError(t, EncryptFile(src, encPath, password, false, io.Discard))
			require.NoError(t, src.Close())

			// Wrong password on small file must fail in RAM without touching output or leaving temp files.
			decDir := t.TempDir()
			outPath := filepath.Join(decDir, "out.bin")
			encSrc, err := os.Open(encPath)
			require.NoError(t, err)
			err = DecryptFile(encSrc, outPath, "wrong-password", false, false, io.Discard)
			require.ErrorContains(t, err, "incorrect password")
			require.NoError(t, encSrc.Close())
			entries, err := os.ReadDir(decDir)
			require.NoError(t, err)
			require.Empty(t, entries)

			// Correct password decrypts identically.
			encSrc, err = os.Open(encPath)
			require.NoError(t, err)
			require.NoError(t, DecryptFile(encSrc, outPath, password, false, false, io.Discard))
			require.NoError(t, encSrc.Close())
			actual, err := os.ReadFile(outPath)
			require.NoError(t, err)
			require.Equal(t, plain, actual)
		})
	}

	// Truncated header (< headerLen) must fail pre-KDF.
	dir := t.TempDir()
	short := filepath.Join(dir, "short.eddy")
	require.NoError(t, os.WriteFile(short, make([]byte, headerLen-1), 0o600))
	f, err := os.Open(short)
	require.NoError(t, err)
	defer f.Close()
	err = DecryptFile(f, filepath.Join(dir, "out"), password, false, false, io.Discard)
	require.ErrorContains(t, err, "failed to read MAC tag")
}

func TestSmallFileGrowthSpillFallback(t *testing.T) {
	dir := t.TempDir()
	fullPlain := patternData(smallFileMax + 4096)

	// Encrypt spill: file starts <= smallFileMax at Stat(), then grows past smallFileMax
	// after KDF and before the small-file read.
	encInput := filepath.Join(dir, "growing.bin")
	require.NoError(t, os.WriteFile(encInput, fullPlain[:128], 0o600))
	encSrc, err := os.Open(encInput)
	require.NoError(t, err)
	defer encSrc.Close()

	var encHookRan bool
	var encProgressBytes int
	encProc := FileProcessor{
		onBeforeRead: func() {
			encHookRan = true
			f, err := os.OpenFile(encInput, os.O_WRONLY|os.O_TRUNC, 0o600)
			require.NoError(t, err)
			_, err = f.Write(fullPlain)
			require.NoError(t, err)
			require.NoError(t, f.Close())
		},
	}
	encPath := encInput + ".eddy"
	encProg := writerFunc(func(b []byte) (int, error) {
		encProgressBytes += len(b)
		return len(b), nil
	})
	require.NoError(t, encProc.EncryptFile(encSrc, encPath, password, false, encProg))
	require.True(t, encHookRan)
	require.Equal(t, len(fullPlain), encProgressBytes)

	fullCiphertext, err := os.ReadFile(encPath)
	require.NoError(t, err)
	require.Equal(t, headerLen+len(fullPlain), len(fullCiphertext))

	// Decrypt spill: ciphertext file starts with header + 128 bytes at Stat(), then
	// grows to the full valid ciphertext before the small-file read.
	decInput := filepath.Join(dir, "growing.eddy")
	require.NoError(t, os.WriteFile(decInput, fullCiphertext[:headerLen+128], 0o600))
	decSrc, err := os.Open(decInput)
	require.NoError(t, err)
	defer decSrc.Close()

	var decHookRan bool
	var decProgressBytes int
	decProc := FileProcessor{
		onBeforeRead: func() {
			decHookRan = true
			f, err := os.OpenFile(decInput, os.O_WRONLY|os.O_APPEND, 0o600)
			require.NoError(t, err)
			_, err = f.Write(fullCiphertext[headerLen+128:])
			require.NoError(t, err)
			require.NoError(t, f.Close())
		},
	}
	decPath := filepath.Join(dir, "dec.bin")
	decProg := writerFunc(func(b []byte) (int, error) {
		decProgressBytes += len(b)
		return len(b), nil
	})
	require.NoError(t, decProc.DecryptFile(decSrc, decPath, password, false, false, decProg))
	require.True(t, decHookRan)
	require.Equal(t, len(fullPlain), decProgressBytes)

	got, err := os.ReadFile(decPath)
	require.NoError(t, err)
	require.Equal(t, fullPlain, got)
}

func TestBatchMixedWorkloadAndUniqueSalts(t *testing.T) {
	dir := t.TempDir()
	sizes := []int{256, 4096, 128 << 10, LargeFileThreshold + 4096}
	inputs := make([]string, len(sizes))
	plains := make([][]byte, len(sizes))
	for i, sz := range sizes {
		p := filepath.Join(dir, fmt.Sprintf("f%d.bin", i))
		data := patternData(sz)
		require.NoError(t, os.WriteFile(p, data, 0o600))
		inputs[i] = p
		plains[i] = data
	}

	batch := NewBatch(len(inputs), 1, WithMaxMemory(64<<20))
	defer batch.Close()
	proc := batch.Processor()

	salts := make(map[string]struct{}, len(inputs))
	for i, p := range inputs {
		src, err := os.Open(p)
		require.NoError(t, err)
		out := p + ".eddy"
		require.NoError(t, proc.EncryptFile(src, out, password, false, io.Discard))
		require.NoError(t, src.Close())
		batch.FileDone(sizes[i] >= LargeFileThreshold)

		hdr := make([]byte, headerLen)
		ef, err := os.Open(out)
		require.NoError(t, err)
		_, err = io.ReadFull(ef, hdr)
		require.NoError(t, err)
		require.NoError(t, ef.Close())
		saltKey := string(hdr[12:28])
		require.NotContains(t, salts, saltKey, "every file in a batch must have a unique random scrypt salt")
		salts[saltKey] = struct{}{}
	}

	decBatch := NewBatch(len(inputs), 1, WithMaxMemory(64<<20))
	defer decBatch.Close()
	decProc := decBatch.Processor()
	for i, p := range inputs {
		src, err := os.Open(p + ".eddy")
		require.NoError(t, err)
		decOut := filepath.Join(dir, fmt.Sprintf("dec%d.bin", i))
		require.NoError(t, decProc.DecryptFile(src, decOut, password, false, false, io.Discard))
		require.NoError(t, src.Close())
		decBatch.FileDone(sizes[i] >= LargeFileThreshold)

		got, err := os.ReadFile(decOut)
		require.NoError(t, err)
		require.Equal(t, plains[i], got)
	}
}

func TestMidFilePipelinePromotion(t *testing.T) {
	prev := runtime.GOMAXPROCS(2)
	defer runtime.GOMAXPROCS(prev)

	const cutoff = 2 * pipelineChunk
	const payloadSize = 5*pipelineChunk + 13

	dir := t.TempDir()
	inPath := filepath.Join(dir, "big.bin")
	plain := patternData(payloadSize)
	require.NoError(t, os.WriteFile(inPath, plain, 0o600))

	encPath := inPath + ".eddy"
	runOp := func(mode string) {
		t.Run(mode, func(t *testing.T) {
			// Two large files under GOMAXPROCS=2 starts serial (2 > 2/2).
			batch := NewBatch(1, 2, WithMaxMemory(64<<20))
			defer batch.Close()

			var promoted atomic.Bool
			var released atomic.Bool
			proc := batch.Processor()
			proc.minSize = cutoff
			proc.onPromote = func() { promoted.Store(true) }

			progress := writerFunc(func(b []byte) (int, error) {
				// Simulate the sibling large file finishing after chunk 0.
				if released.CompareAndSwap(false, true) {
					batch.FileDone(true)
				}
				return len(b), nil
			})

			switch mode {
			case "encrypt":
				src, err := os.Open(inPath)
				require.NoError(t, err)
				defer src.Close()
				require.NoError(t, proc.EncryptFile(src, encPath, password, true, progress))
			case "decrypt":
				src, err := os.Open(encPath)
				require.NoError(t, err)
				defer src.Close()
				outPath := filepath.Join(dir, "dec.bin")
				require.NoError(t, proc.DecryptFile(src, outPath, password, false, true, progress))
				got, err := os.ReadFile(outPath)
				require.NoError(t, err)
				require.Equal(t, plain, got)
			case "force_decrypt":
				src, err := os.Open(encPath)
				require.NoError(t, err)
				defer src.Close()
				outPath := filepath.Join(dir, "dec_force.bin")
				require.NoError(t, proc.DecryptFile(src, outPath, password, true, true, progress))
				got, err := os.ReadFile(outPath)
				require.NoError(t, err)
				require.Equal(t, plain, got)
			}
			require.True(t, released.Load())
			require.True(t, promoted.Load(), "expected mid-file pipeline promotion once sibling large file finished")
			batch.FileDone(true)
		})
	}

	runOp("encrypt")
	runOp("decrypt")
	runOp("force_decrypt")

	// When remaining bytes drop below cutoff, stay serial without promoting.
	t.Run("below_cutoff_no_promote", func(t *testing.T) {
		smallBig := filepath.Join(dir, "border.bin")
		borderPlain := patternData(cutoff + 100)
		require.NoError(t, os.WriteFile(smallBig, borderPlain, 0o600))
		batch := NewBatch(1, 2, WithMaxMemory(64<<20))
		defer batch.Close()
		var promoted atomic.Bool
		var writes int
		proc := batch.Processor()
		proc.minSize = cutoff
		proc.onPromote = func() { promoted.Store(true) }
		progress := writerFunc(func(b []byte) (int, error) {
			writes++
			if writes == 2 {
				batch.FileDone(true)
			}
			return len(b), nil
		})
		src, err := os.Open(smallBig)
		require.NoError(t, err)
		defer src.Close()
		out := smallBig + ".eddy"
		require.NoError(t, proc.EncryptFile(src, out, password, true, progress))
		require.False(t, promoted.Load())
		batch.FileDone(true)

		decSrc, err := os.Open(out)
		require.NoError(t, err)
		defer decSrc.Close()
		decOut := filepath.Join(dir, "border_dec.bin")
		require.NoError(t, DecryptFile(decSrc, decOut, password, false, true, io.Discard))
		got, err := os.ReadFile(decOut)
		require.NoError(t, err)
		require.Equal(t, borderPlain, got)
	})
}

func TestBatchContextCancellationCleansTempFiles(t *testing.T) {
	dir := t.TempDir()
	inPath := filepath.Join(dir, "large.bin")
	plain := patternData(4 * bufSize)
	require.NoError(t, os.WriteFile(inPath, plain, 0o600))

	encPath := inPath + ".eddy"
	src, err := os.Open(inPath)
	require.NoError(t, err)
	require.NoError(t, EncryptFile(src, encPath, password, false, io.Discard))
	require.NoError(t, src.Close())

	for _, mode := range []string{"encrypt", "decrypt"} {
		t.Run(mode, func(t *testing.T) {
			outDir := t.TempDir()
			outPath := filepath.Join(outDir, "out.bin")
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			batch := NewBatch(1, 1, WithContext(ctx), WithMaxMemory(64<<20))
			defer batch.Close()
			proc := batch.Processor()
			proc.minSize = 2 * bufSize

			prog := writerFunc(func(b []byte) (int, error) {
				cancel()
				return len(b), nil
			})

			if mode == "encrypt" {
				s, err := os.Open(inPath)
				require.NoError(t, err)
				defer s.Close()
				err = proc.EncryptFile(s, outPath, password, false, prog)
				require.ErrorIs(t, err, context.Canceled)
			} else {
				s, err := os.Open(encPath)
				require.NoError(t, err)
				defer s.Close()
				err = proc.DecryptFile(s, outPath, password, false, false, prog)
				require.ErrorIs(t, err, context.Canceled)
			}

			entries, err := os.ReadDir(outDir)
			require.NoError(t, err)
			require.Empty(t, entries, "canceled operation must not leave output or temp files")
		})
	}
}
