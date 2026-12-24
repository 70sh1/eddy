package core

import (
	"bytes"
	"crypto/cipher"
	"errors"
	"fmt"
	"hash"
	"io"
	"math"
	"math/rand/v2"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"

	"golang.org/x/crypto/blake2b"
	"golang.org/x/crypto/chacha20"
)

func mustPipe(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func fixedPipeKeyNonce() ([]byte, []byte) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 11)
	}
	nonce := make([]byte, 12)
	for i := range nonce {
		nonce[i] = byte(i + 39)
	}
	return key, nonce
}

func fixedPipeState() (cipher.Stream, hash.Hash) {
	key, nonce := fixedPipeKeyNonce()
	c, err := chacha20.NewUnauthenticatedCipher(key, nonce)
	if err != nil {
		panic(err)
	}
	macKey := make([]byte, 64)
	c.XORKeyStream(macKey, macKey)
	h, err := blake2b.New512(macKey)
	if err != nil {
		panic(err)
	}
	return c, h
}

func patternData(n int) []byte {
	p := make([]byte, n)
	for i := range p {
		p[i] = byte(i*37 + i/67 + i/4093)
	}
	return p
}

func canonicalPipeCiphertext(plain []byte) ([]byte, []byte) {
	c, h := fixedPipeState()
	out := bytes.Clone(plain)
	c.XORKeyStream(out, out)
	if _, err := h.Write(out); err != nil {
		panic(err)
	}
	return out, h.Sum(nil)
}

// Fragmented reads deliberately ignore cryptographic and chunk boundaries.
type fragmentedPipeReader struct {
	data        []byte
	step, index int
	emptyEvery  int
	reads       int
	finalErr    error
	seen        map[*byte]bool
}

func (r *fragmentedPipeReader) Read(p []byte) (int, error) {
	r.reads++
	if r.seen != nil && cap(p) > 0 {
		// Record the last byte of the backing array so successive sub-slices
		// from readFullChunk map to the same rented buffer.
		full := p[:cap(p)]
		r.seen[&full[len(full)-1]] = true
	}
	if r.emptyEvery > 0 && r.reads%r.emptyEvery == 0 {
		return 0, nil
	}
	if len(r.data) == 0 {
		return 0, io.EOF
	}
	n := min(len(p), len(r.data), 1+(r.index*17+r.step)%max(1, r.step))
	r.index++
	copy(p, r.data[:n])
	r.data = r.data[n:]
	if len(r.data) == 0 && r.finalErr != nil {
		return n, r.finalErr
	}
	return n, nil
}

type pipeReadFn func([]byte) (int, error)

func (f pipeReadFn) Read(p []byte) (int, error) { return f(p) }

type pipeHashWriteFn struct {
	hash.Hash
	write writerFunc
}

func (h *pipeHashWriteFn) Write(p []byte) (int, error) { return h.write(p) }

func checkParallelPipeData(t testing.TB, data []byte, fragment int, emptyEvery int, finalErr error, chunkSize, stripes int) {
	t.Helper()
	key, nonce := fixedPipeKeyNonce()
	expected, tag := canonicalPipeCiphertext(data)
	for _, decrypt := range []bool{false, true} {
		_, h := fixedPipeState()
		input := data
		want := expected
		if decrypt {
			input = expected
			want = data
		}
		var out bytes.Buffer
		reader := &fragmentedPipeReader{
			data:       bytes.Clone(input),
			step:       fragment,
			emptyEvery: emptyEvery,
			finalErr:   finalErr,
			seen:       make(map[*byte]bool),
		}
		mustPipe(t, copyParallelPipeline(parallelPipeConfig{
			dst:          &out,
			src:          reader,
			key:          key,
			nonce:        nonce,
			startCounter: 1,
			mac:          h,
			decrypt:      decrypt,
			chunkSize:    chunkSize,
			stripes:      stripes,
		}))
		if !bytes.Equal(out.Bytes(), want) {
			t.Fatalf("decrypt=%t stripes=%d size=%d chunk=%d output mismatch", decrypt, stripes, len(data), chunkSize)
		}
		if !bytes.Equal(h.Sum(nil), tag) {
			t.Fatalf("decrypt=%t stripes=%d ciphertext MAC mismatch", decrypt, stripes)
		}
		if len(reader.seen) > pipelineBuffers {
			t.Fatalf("allocated %d buffers, bound %d", len(reader.seen), pipelineBuffers)
		}
	}
}

func TestPipelineChunkAndStreamBoundaries(t *testing.T) {
	sizes := []int{
		0, 1, 63, 64, 65, 127, 128, 129, 255, 256, 257, 4095, 4096, 4097,
		mediumChunk - 1, mediumChunk, mediumChunk + 1,
		pipelineChunk - 1, pipelineChunk, pipelineChunk + 1,
		2*pipelineChunk - 1, 2 * pipelineChunk, 2*pipelineChunk + 1,
	}
	for _, n := range sizes {
		t.Run(fmt.Sprintf("size=%d", n), func(t *testing.T) {
			data := patternData(n)
			checkParallelPipeData(t, data, 65537, 11, io.EOF, pipelineChunk, 1)
			checkParallelPipeData(t, data, 65537, 11, io.EOF, mediumChunk, 4)
		})
	}
}

func TestPipelineSeededSchedules(t *testing.T) {
	rng := rand.New(rand.NewPCG(0x12345678, 0x87654321))
	for i := 0; i < 60; i++ {
		n := rng.IntN(32769)
		data := make([]byte, n)
		for j := range data {
			data[j] = byte(rng.Uint64())
		}
		stripes := 1
		if i%2 == 1 {
			stripes = 4
		}
		checkParallelPipeData(t, data, 1+rng.IntN(513), 3+rng.IntN(11), io.EOF, 4096, stripes)
	}
}

func TestPipelineErrorsAndJoin(t *testing.T) {
	key, nonce := fixedPipeKeyNonce()
	for _, decrypt := range []bool{false, true} {
		t.Run(fmt.Sprintf("decrypt=%t", decrypt), func(t *testing.T) {
			failure := errors.New("injected failure")
			secondFailure := errors.New("consumer failure")
			cases := []string{
				"reader_before_data", "reader_with_data", "reader_and_writer_error",
				"writer_error", "writer_short", "mac_error", "mac_short",
				"no_progress", "negative_read", "oversized_read",
			}
			for _, name := range cases {
				t.Run(name, func(t *testing.T) {
					synctest.Test(t, func(t *testing.T) {
						_, h := fixedPipeState()
						data := patternData(4096)
						var input io.Reader = bytes.NewReader(data)
						var dest io.Writer = io.Discard
						want := failure
						switch name {
						case "reader_before_data":
							input = pipeReadFn(func(p []byte) (int, error) { return 0, failure })
						case "reader_with_data":
							input = &fragmentedPipeReader{data: data, step: 57, finalErr: failure}
						case "reader_and_writer_error":
							input = pipeReadFn(func(p []byte) (int, error) { return copy(p, data[:256]), failure })
							dest = writerFunc(func(p []byte) (int, error) { return 0, secondFailure })
						case "writer_error":
							dest = writerFunc(func(p []byte) (int, error) { return len(p) / 2, failure })
						case "writer_short":
							want = io.ErrShortWrite
							dest = writerFunc(func(p []byte) (int, error) { return len(p) - 1, nil })
						case "mac_error":
							h = &pipeHashWriteFn{Hash: h, write: func(p []byte) (int, error) { return 0, failure }}
						case "mac_short":
							want = io.ErrShortWrite
							h = &pipeHashWriteFn{Hash: h, write: func(p []byte) (int, error) { return len(p) - 1, nil }}
						case "negative_read":
							input = pipeReadFn(func(p []byte) (int, error) { return -1, nil })
							want = nil
						case "oversized_read":
							input = pipeReadFn(func(p []byte) (int, error) { return len(p) + 1, nil })
							want = nil
						case "no_progress":
							want = io.ErrNoProgress
							input = pipeReadFn(func(p []byte) (int, error) { return 0, nil })
						}
						err := copyParallelPipeline(parallelPipeConfig{
							dst:          dest,
							src:          input,
							key:          key,
							nonce:        nonce,
							startCounter: 1,
							mac:          h,
							decrypt:      decrypt,
							chunkSize:    1024,
							stripes:      2,
						})
						if want == nil && (err == nil || err.Error() != "invalid read count") {
							t.Fatalf("invalid reader: %v", err)
						}
						if want != nil && !errors.Is(err, want) {
							t.Fatalf("got %v, want %v", err, want)
						}
						if name == "reader_and_writer_error" && !errors.Is(err, secondFailure) {
							t.Fatalf("missing joined consumer error: %v", err)
						}
						// synctest cannot finish this bubble if a stage is left blocked.
						synctest.Wait()
					})
				})
			}
		})
	}
}

func TestSerialWithPromotionErrors(t *testing.T) {
	key, nonce := fixedPipeKeyNonce()
	failure := errors.New("injected failure")
	for _, decrypt := range []bool{false, true} {
		for _, tc := range []struct {
			name string
			src  io.Reader
			want error
			msg  string
		}{
			{"no_progress", pipeReadFn(func([]byte) (int, error) { return 0, nil }), io.ErrNoProgress, ""},
			{"negative_read", pipeReadFn(func([]byte) (int, error) { return -1, nil }), nil, "invalid read count"},
			{"oversized_read", pipeReadFn(func(p []byte) (int, error) { return len(p) + 1, nil }), nil, "invalid read count"},
			{"read_error", pipeReadFn(func([]byte) (int, error) { return 0, failure }), failure, ""},
		} {
			t.Run(fmt.Sprintf("decrypt=%t/%s", decrypt, tc.name), func(t *testing.T) {
				c, h := fixedPipeState()
				err := copySerialWithPromotion(serialPromoteConfig{
					dst:     io.Discard,
					src:     tc.src,
					stream:  c,
					key:     key,
					nonce:   nonce,
					mac:     h,
					decrypt: decrypt,
				})
				if tc.want != nil {
					if !errors.Is(err, tc.want) {
						t.Fatalf("got %v, want %v", err, tc.want)
					}
				} else if err == nil || err.Error() != tc.msg {
					t.Fatalf("got %v, want %q", err, tc.msg)
				}
			})
		}
	}
}

func TestPipelineFullQueueBackpressureAndCancellation(t *testing.T) {
	key, nonce := fixedPipeKeyNonce()
	for _, decrypt := range []bool{false, true} {
		t.Run(fmt.Sprintf("decrypt=%t", decrypt), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				const chunk = 4096
				data := patternData(6 * chunk)
				var readBytes, writes, active atomic.Int64
				input := pipeReadFn(func(p []byte) (int, error) {
					if len(data) == 0 {
						return 0, io.EOF
					}
					n := copy(p, data)
					data = data[n:]
					readBytes.Add(int64(n))
					return n, nil
				})
				release := make(chan struct{})
				failure := errors.New("writer failed with producer waiting")
				dest := writerFunc(func(p []byte) (int, error) {
					active.Add(1)
					defer active.Add(-1)
					writes.Add(1)
					<-release
					return 0, failure
				})
				_, h := fixedPipeState()
				done := make(chan error, 1)
				go func() {
					done <- copyParallelPipeline(parallelPipeConfig{
						dst:          dest,
						src:          input,
						key:          key,
						nonce:        nonce,
						startCounter: 1,
						mac:          h,
						decrypt:      decrypt,
						chunkSize:    chunk,
						stripes:      1,
					})
				}()
				synctest.Wait()
				if got := readBytes.Load(); got != chunk*pipelineBuffers {
					t.Fatalf("read-ahead=%d, want bound reached %d", got, chunk*pipelineBuffers)
				}
				if writes.Load() != 1 || active.Load() != 1 {
					t.Fatal("writer did not block on first write")
				}
				close(release)
				synctest.Wait()
				select {
				case err := <-done:
					if !errors.Is(err, failure) {
						t.Fatal(err)
					}
				default:
					t.Fatal("channel cancellation failed")
				}
				if active.Load() != 0 {
					t.Fatal("returned while writer still active")
				}
				if writes.Load() != 1 {
					t.Fatal("wrote queued chunks after failure")
				}
			})
		})
	}
}

func TestPipelineJoinsBeforeReturningReadError(t *testing.T) {
	key, nonce := fixedPipeKeyNonce()
	synctest.Test(t, func(t *testing.T) {
		failure := errors.New("read error after bytes")
		released := make(chan struct{})
		done := make(chan error, 1)
		input := pipeReadFn(func(p []byte) (int, error) { n := copy(p, patternData(256)); return n, failure })
		dest := writerFunc(func(p []byte) (int, error) { <-released; return len(p), nil })
		_, h := fixedPipeState()
		go func() {
			done <- copyParallelPipeline(parallelPipeConfig{
				dst:          dest,
				src:          input,
				key:          key,
				nonce:        nonce,
				startCounter: 1,
				mac:          h,
				decrypt:      false,
				chunkSize:    1024,
				stripes:      1,
			})
		}()
		synctest.Wait()
		select {
		case <-done:
			t.Fatal("returned before pending write completed")
		default:
		}
		close(released)
		synctest.Wait()
		if err := <-done; !errors.Is(err, failure) {
			t.Fatal(err)
		}
	})
}

func TestPipelineInFlightReadCannotBeInterrupted(t *testing.T) {
	key, nonce := fixedPipeKeyNonce()
	synctest.Test(t, func(t *testing.T) {
		releaseRead := make(chan struct{})
		allowFailure := make(chan struct{})
		done := make(chan error, 1)
		calls := 0
		failure := errors.New("write failed during next read")
		input := pipeReadFn(func(p []byte) (int, error) {
			calls++
			if calls == 1 {
				for i := range p {
					p[i] = 1
				}
				return len(p), nil
			}
			<-releaseRead
			return 0, io.EOF
		})
		dest := writerFunc(func(p []byte) (int, error) { <-allowFailure; return 0, failure })
		_, h := fixedPipeState()
		go func() {
			done <- copyParallelPipeline(parallelPipeConfig{
				dst:          dest,
				src:          input,
				key:          key,
				nonce:        nonce,
				startCounter: 1,
				mac:          h,
				decrypt:      false,
				chunkSize:    1024,
				stripes:      1,
			})
		}()
		synctest.Wait()
		close(allowFailure)
		synctest.Wait()
		select {
		case <-done:
			t.Fatal("unexpectedly interrupted arbitrary Read")
		default:
		}
		close(releaseRead)
		synctest.Wait()
		if err := <-done; !errors.Is(err, failure) {
			t.Fatal(err)
		}
	})
}

func TestParallelPipelineRecycledBuffersStayBoundedToChunkSize(t *testing.T) {
	key, nonce := fixedPipeKeyNonce()
	const chunk = 1024 // Strictly smaller than mediumChunk (256 KiB).
	data := patternData(chunk * (pipelineBuffers + 4))
	wantCT, wantTag := canonicalPipeCiphertext(data)
	_, h := fixedPipeState()
	var out bytes.Buffer
	var maxReadLen int
	src := pipeReadFn(func(p []byte) (int, error) {
		if len(p) > maxReadLen {
			maxReadLen = len(p)
		}
		if len(data) == 0 {
			return 0, io.EOF
		}
		n := copy(p, data)
		data = data[n:]
		return n, nil
	})
	mustPipe(t, copyParallelPipeline(parallelPipeConfig{
		dst:          &out,
		src:          src,
		key:          key,
		nonce:        nonce,
		startCounter: 1,
		mac:          h,
		decrypt:      false,
		chunkSize:    chunk,
		stripes:      1,
	}))
	if maxReadLen != chunk {
		t.Fatalf("recycled buffer expanded past chunkSize: maxReadLen=%d, want %d", maxReadLen, chunk)
	}
	if !bytes.Equal(out.Bytes(), wantCT) || !bytes.Equal(h.Sum(nil), wantTag) {
		t.Fatal("ciphertext or MAC mismatch")
	}
	// Verify every buffer fetched from mediumBufPool is completely zeroed.
	bp := getBuf(mediumChunk)
	defer putBuf(bp)
	for i, b := range *bp {
		if b != 0 {
			t.Fatalf("pooled buffer byte %d not zeroed: %x", i, b)
		}
	}
}

func FuzzPipelineCompatibility(f *testing.F) {
	for _, n := range []int{0, 1, 63, 64, 65, 255, 256, 257, 4097} {
		f.Add(patternData(n), byte(n))
	}
	f.Fuzz(func(t *testing.T, data []byte, choice byte) {
		if len(data) > 65536 {
			t.Skip()
		}
		stripes := 1
		if choice&1 != 0 {
			stripes = 4
		}
		checkParallelPipeData(t, data, 17+int(choice), 7, io.EOF, 4096, stripes)
	})
}

// Compile-time assertion: the pipeline uses the installed cipher implementation.
var _ cipher.Stream = (*chacha20.Cipher)(nil)

func TestPipelineCounterBoundaryAndPanicJoin(t *testing.T) {
	key, nonce := fixedPipeKeyNonce()
	for _, stripes := range []int{1, 2} {
		for _, decrypt := range []bool{false, true} {
			for _, n := range []int{0, 1, 63, 64, 65} {
				t.Run(fmt.Sprintf("stripes=%d/decrypt=%t/size=%d", stripes, decrypt, n), func(t *testing.T) {
					synctest.Test(t, func(t *testing.T) {
						_, h := fixedPipeState()
						data := patternData(n)
						var out bytes.Buffer
						var panicked any
						func() {
							defer func() { panicked = recover() }()
							mustPipe(t, copyParallelPipeline(parallelPipeConfig{
								dst:          &out,
								src:          bytes.NewReader(data),
								key:          key,
								nonce:        nonce,
								startCounter: math.MaxUint32,
								mac:          h,
								decrypt:      decrypt,
								chunkSize:    1024,
								stripes:      stripes,
							}))
						}()
						synctest.Wait()
						if n == 65 {
							if panicked == nil || !strings.Contains(fmt.Sprint(panicked), "counter overflow") {
								t.Fatalf("caller did not receive overflow panic: %v", panicked)
							}
							return
						}
						if panicked != nil {
							t.Fatalf("valid last-block input panicked: %v", panicked)
						}
						reference, mac := fixedPipeState()
						reference.(*chacha20.Cipher).SetCounter(math.MaxUint32)
						want := bytes.Clone(data)
						if decrypt {
							_, err := mac.Write(data)
							mustPipe(t, err)
						}
						reference.XORKeyStream(want, want)
						if !decrypt {
							_, err := mac.Write(want)
							mustPipe(t, err)
						}
						if !bytes.Equal(out.Bytes(), want) || !bytes.Equal(h.Sum(nil), mac.Sum(nil)) {
							t.Fatal("last-counter output or MAC mismatch")
						}
					})
				})
			}
		}
	}
}

func TestParallelPipelineBoundariesAndModes(t *testing.T) {
	key, nonce := fixedPipeKeyNonce()
	pool := newCryptPool(4)
	defer pool.Close()

	sizes := []int{0, 1, 63, 64, 65, 64<<10 + 17, 256 << 10, 512<<10 + 13}
	for _, n := range sizes {
		t.Run(fmt.Sprintf("size=%d", n), func(t *testing.T) {
			plain := patternData(n)
			wantCT, wantTag := canonicalPipeCiphertext(plain)

			for _, p := range []*cryptPool{nil, pool} {
				_, macEnc := fixedPipeState()
				var ctOut bytes.Buffer
				mustPipe(t, copyParallelPipeline(parallelPipeConfig{
					dst:          &ctOut,
					src:          &fragmentedPipeReader{data: bytes.Clone(plain), step: 16384, emptyEvery: 5},
					key:          key,
					nonce:        nonce,
					startCounter: 1,
					mac:          macEnc,
					decrypt:      false,
					chunkSize:    256 << 10,
					stripes:      4,
					pool:         p,
				}))
				if !bytes.Equal(ctOut.Bytes(), wantCT) || !bytes.Equal(macEnc.Sum(nil), wantTag) {
					t.Fatalf("encrypt mismatch size=%d", n)
				}

				// Authenticated decrypt
				_, macDec := fixedPipeState()
				var decOut bytes.Buffer
				mustPipe(t, copyParallelPipeline(parallelPipeConfig{
					dst:          &decOut,
					src:          &fragmentedPipeReader{data: bytes.Clone(wantCT), step: 16384, emptyEvery: 5},
					key:          key,
					nonce:        nonce,
					startCounter: 1,
					mac:          macDec,
					decrypt:      true,
					chunkSize:    256 << 10,
					stripes:      4,
					pool:         p,
				}))
				if !bytes.Equal(decOut.Bytes(), plain) || !bytes.Equal(macDec.Sum(nil), wantTag) {
					t.Fatalf("decrypt mismatch size=%d", n)
				}

				// Forced decrypt (mac == nil)
				var forceOut bytes.Buffer
				mustPipe(t, copyParallelPipeline(parallelPipeConfig{
					dst:          &forceOut,
					src:          &fragmentedPipeReader{data: bytes.Clone(wantCT), step: 16384, emptyEvery: 5},
					key:          key,
					nonce:        nonce,
					startCounter: 1,
					mac:          nil,
					decrypt:      true,
					chunkSize:    256 << 10,
					stripes:      4,
					pool:         p,
				}))
				if !bytes.Equal(forceOut.Bytes(), plain) {
					t.Fatalf("force decrypt mismatch size=%d", n)
				}
			}
		})
	}
}

func TestParallelPipelineErrorsPanicAndGoexitJoin(t *testing.T) {
	key, nonce := fixedPipeKeyNonce()
	for _, decrypt := range []bool{false, true} {
		t.Run(fmt.Sprintf("decrypt=%t", decrypt), func(t *testing.T) {
			failure := errors.New("injected failure")

			t.Run("writer_panic", func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					_, h := fixedPipeState()
					var got any
					func() {
						defer func() { got = recover() }()
						_ = copyParallelPipeline(parallelPipeConfig{
							dst:          writerFunc(func(p []byte) (int, error) { panic(failure) }),
							src:          bytes.NewReader(patternData(4096)),
							key:          key,
							nonce:        nonce,
							startCounter: 1,
							mac:          h,
							decrypt:      decrypt,
							chunkSize:    1024,
							stripes:      2,
						})
					}()
					synctest.Wait()
					if got != failure {
						t.Fatalf("panic identity lost: %v", got)
					}
				})
			})

			for _, stage := range []string{"reader", "writer"} {
				t.Run("goexit_"+stage, func(t *testing.T) {
					synctest.Test(t, func(t *testing.T) {
						ended := make(chan struct{})
						returned := make(chan struct{}, 1)
						var src io.Reader = bytes.NewReader(patternData(4096))
						var dst io.Writer = io.Discard
						if stage == "reader" {
							src = pipeReadFn(func(p []byte) (int, error) { runtime.Goexit(); return 0, nil })
						} else {
							dst = writerFunc(func(p []byte) (int, error) { runtime.Goexit(); return 0, nil })
						}
						_, h := fixedPipeState()
						go func() {
							defer close(ended)
							_ = copyParallelPipeline(parallelPipeConfig{
								dst:          dst,
								src:          src,
								key:          key,
								nonce:        nonce,
								startCounter: 1,
								mac:          h,
								decrypt:      decrypt,
								chunkSize:    1024,
								stripes:      2,
							})
							returned <- struct{}{}
						}()
						synctest.Wait()
						select {
						case <-ended:
						default:
							t.Fatal("Goexit stranded a stage")
						}
						select {
						case <-returned:
							t.Fatal("Goexit became an ordinary return")
						default:
						}
					})
				})
			}
		})
	}
}
