package core

import (
	"context"
	"crypto/pbkdf2"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"math"
	"math/bits"
	"runtime"
	"runtime/debug"
	"sync/atomic"
	"unsafe"
)

const (
	// MinKDFMemory is the minimum scrypt scratch memory budget (16 MiB at stride 4).
	MinKDFMemory = 16 << 20

	scryptN          = 65536
	scryptR          = 8
	scryptBlockWords = 32 * scryptR // 256 uint32s (1024 bytes)
	scryptKeyLen     = 32
	scryptFullBytes  = scryptN * scryptBlockWords * 4 // 64 MiB
)

type offHeapBuf struct {
	raw    []byte
	words  []uint32
	mapped bool
}

func wrapOffHeap(raw []byte, mapped bool) *offHeapBuf {
	if len(raw) < 4 {
		return &offHeapBuf{raw: raw, mapped: mapped}
	}
	words := unsafe.Slice((*uint32)(unsafe.Pointer(&raw[0])), len(raw)/4)
	return &offHeapBuf{
		raw:    raw,
		words:  words,
		mapped: mapped,
	}
}

func allocHeapFallback(size int) *offHeapBuf {
	return wrapOffHeap(make([]byte, size), false)
}

func salsaXOR(tmp *[16]uint32, in, out []uint32) {
	_ = in[15]
	_ = out[15]
	w0 := tmp[0] ^ in[0]
	w1 := tmp[1] ^ in[1]
	w2 := tmp[2] ^ in[2]
	w3 := tmp[3] ^ in[3]
	w4 := tmp[4] ^ in[4]
	w5 := tmp[5] ^ in[5]
	w6 := tmp[6] ^ in[6]
	w7 := tmp[7] ^ in[7]
	w8 := tmp[8] ^ in[8]
	w9 := tmp[9] ^ in[9]
	w10 := tmp[10] ^ in[10]
	w11 := tmp[11] ^ in[11]
	w12 := tmp[12] ^ in[12]
	w13 := tmp[13] ^ in[13]
	w14 := tmp[14] ^ in[14]
	w15 := tmp[15] ^ in[15]

	x0, x1, x2, x3, x4, x5, x6, x7, x8 := w0, w1, w2, w3, w4, w5, w6, w7, w8
	x9, x10, x11, x12, x13, x14, x15 := w9, w10, w11, w12, w13, w14, w15

	for i := 0; i < 8; i += 2 {
		x4 ^= bits.RotateLeft32(x0+x12, 7)
		x8 ^= bits.RotateLeft32(x4+x0, 9)
		x12 ^= bits.RotateLeft32(x8+x4, 13)
		x0 ^= bits.RotateLeft32(x12+x8, 18)

		x9 ^= bits.RotateLeft32(x5+x1, 7)
		x13 ^= bits.RotateLeft32(x9+x5, 9)
		x1 ^= bits.RotateLeft32(x13+x9, 13)
		x5 ^= bits.RotateLeft32(x1+x13, 18)

		x14 ^= bits.RotateLeft32(x10+x6, 7)
		x2 ^= bits.RotateLeft32(x14+x10, 9)
		x6 ^= bits.RotateLeft32(x2+x14, 13)
		x10 ^= bits.RotateLeft32(x6+x2, 18)

		x3 ^= bits.RotateLeft32(x15+x11, 7)
		x7 ^= bits.RotateLeft32(x3+x15, 9)
		x11 ^= bits.RotateLeft32(x7+x3, 13)
		x15 ^= bits.RotateLeft32(x11+x7, 18)

		x1 ^= bits.RotateLeft32(x0+x3, 7)
		x2 ^= bits.RotateLeft32(x1+x0, 9)
		x3 ^= bits.RotateLeft32(x2+x1, 13)
		x0 ^= bits.RotateLeft32(x3+x2, 18)

		x6 ^= bits.RotateLeft32(x5+x4, 7)
		x7 ^= bits.RotateLeft32(x6+x5, 9)
		x4 ^= bits.RotateLeft32(x7+x6, 13)
		x5 ^= bits.RotateLeft32(x4+x7, 18)

		x11 ^= bits.RotateLeft32(x10+x9, 7)
		x8 ^= bits.RotateLeft32(x11+x10, 9)
		x9 ^= bits.RotateLeft32(x8+x11, 13)
		x10 ^= bits.RotateLeft32(x9+x8, 18)

		x12 ^= bits.RotateLeft32(x15+x14, 7)
		x13 ^= bits.RotateLeft32(x12+x15, 9)
		x14 ^= bits.RotateLeft32(x13+x12, 13)
		x15 ^= bits.RotateLeft32(x14+x13, 18)
	}

	x0 += w0
	x1 += w1
	x2 += w2
	x3 += w3
	x4 += w4
	x5 += w5
	x6 += w6
	x7 += w7
	x8 += w8
	x9 += w9
	x10 += w10
	x11 += w11
	x12 += w12
	x13 += w13
	x14 += w14
	x15 += w15

	out[0], tmp[0] = x0, x0
	out[1], tmp[1] = x1, x1
	out[2], tmp[2] = x2, x2
	out[3], tmp[3] = x3, x3
	out[4], tmp[4] = x4, x4
	out[5], tmp[5] = x5, x5
	out[6], tmp[6] = x6, x6
	out[7], tmp[7] = x7, x7
	out[8], tmp[8] = x8, x8
	out[9], tmp[9] = x9, x9
	out[10], tmp[10] = x10, x10
	out[11], tmp[11] = x11, x11
	out[12], tmp[12] = x12, x12
	out[13], tmp[13] = x13, x13
	out[14], tmp[14] = x14, x14
	out[15], tmp[15] = x15, x15
}

func blockMix(tmp *[16]uint32, in, out []uint32) {
	_ = in[scryptBlockWords-1]
	_ = out[scryptBlockWords-1]
	copy(tmp[:], in[15*16:16*16])
	for i := 0; i < 16; i += 2 {
		salsaXOR(tmp, in[i*16:i*16+16], out[i*8:i*8+16])
		salsaXOR(tmp, in[i*16+16:i*16+32], out[i*8+128:i*8+144])
	}
}

func xorBlock(dst, src []uint32) {
	_ = dst[scryptBlockWords-1]
	_ = src[scryptBlockWords-1]
	db := unsafe.Slice((*byte)(unsafe.Pointer(&dst[0])), scryptBlockWords*4)
	sb := unsafe.Slice((*byte)(unsafe.Pointer(&src[0])), scryptBlockWords*4)
	subtle.XORBytes(db, db, sb)
}

// scryptKeyWithScratch derives the eddy scrypt key using caller-supplied scratch
// memory v and optional sparse-checkpoint stride (1, 2, or 4).
func scryptKeyWithScratch(password string, salt []byte, v []uint32, stride int) ([]byte, error) {
	if len(salt) != 16 {
		return nil, errors.New("wrong scrypt salt length")
	}
	if stride != 1 && stride != 2 && stride != 4 {
		return nil, errors.New("invalid scrypt stride")
	}
	neededWords := (scryptN / stride) * scryptBlockWords
	if len(v) < neededWords {
		return nil, errors.New("scrypt scratch buffer too small")
	}

	b, err := pbkdf2.Key(sha256.New, password, salt, 1, 128*scryptR)
	if err != nil {
		return nil, err
	}
	defer clear(b)

	var xy [3 * scryptBlockWords]uint32
	defer clear(xy[:])
	var tmp [16]uint32
	defer clear(tmp[:])

	x := xy[:scryptBlockWords]
	y := xy[scryptBlockWords : 2*scryptBlockWords]
	t := xy[2*scryptBlockWords : 3*scryptBlockWords]

	for i := range scryptBlockWords {
		x[i] = binary.LittleEndian.Uint32(b[i*4:])
	}

	const integerIdx = (2*scryptR - 1) * 16 // 240
	if stride == 1 {
		// Write Phase 1 iterations directly into v to avoid copying 64 MiB.
		copy(v[:scryptBlockWords], x)
		for i := range scryptN - 1 {
			in := v[i*scryptBlockWords : (i+1)*scryptBlockWords]
			out := v[(i+1)*scryptBlockWords : (i+2)*scryptBlockWords]
			blockMix(&tmp, in, out)
		}
		blockMix(&tmp, v[(scryptN-1)*scryptBlockWords:scryptN*scryptBlockWords], x)

		for i := 0; i < scryptN; i += 2 {
			j := int(x[integerIdx] & (scryptN - 1))
			xorBlock(x, v[j*scryptBlockWords:(j+1)*scryptBlockWords])
			blockMix(&tmp, x, y)

			j = int(y[integerIdx] & (scryptN - 1))
			xorBlock(y, v[j*scryptBlockWords:(j+1)*scryptBlockWords])
			blockMix(&tmp, y, x)
		}
	} else {
		// Store every stride-th block and recompute up to stride-1 steps on lookup.
		for i := range scryptN {
			if i%stride == 0 {
				copy(v[(i/stride)*scryptBlockWords:], x)
			}
			blockMix(&tmp, x, y)
			x, y = y, x
		}
		for range scryptN {
			j := int(x[integerIdx] & (scryptN - 1))
			base := j / stride
			rem := j % stride
			src := v[base*scryptBlockWords : (base+1)*scryptBlockWords]
			if rem != 0 {
				cur, nxt := t, y
				for range rem {
					blockMix(&tmp, src, cur)
					src = cur
					cur, nxt = nxt, cur
				}
			}
			xorBlock(x, src)
			blockMix(&tmp, x, y)
			x, y = y, x
		}
	}

	for i := range scryptBlockWords {
		binary.LittleEndian.PutUint32(b[i*4:], x[i])
	}
	return pbkdf2.Key(sha256.New, password, b, 1, scryptKeyLen)
}

func resolveMemoryBudget(maxMemory int64) int64 {
	budget := int64(1 << 30)
	if sysMem := systemMemoryBytes(); sysMem > 0 {
		if quarter := sysMem / 4; quarter < uint64(budget) {
			budget = int64(quarter)
		}
	}
	if goLimit := debug.SetMemoryLimit(-1); goLimit > 0 && goLimit < math.MaxInt64 {
		if half := goLimit / 2; half < budget {
			budget = half
		}
	}
	if maxMemory > 0 {
		budget = maxMemory
	}
	return max(budget, int64(16<<20))
}

func resolveKDFPlan(fileCount int, maxMemory int64, forcedStride int) (slots int, stride int) {
	files := max(1, fileCount)
	procs := max(1, runtime.GOMAXPROCS(0))
	budget := resolveMemoryBudget(maxMemory)

	if forcedStride == 1 || forcedStride == 2 || forcedStride == 4 {
		stride = forcedStride
		arenaBytes := int64(scryptFullBytes) / int64(stride)
		slots = max(1, min(files, procs, int(budget/arenaBytes)))
		return slots, stride
	}

	if files == 1 {
		switch {
		case budget >= 64<<20:
			return 1, 1
		case budget >= 32<<20:
			return 1, 2
		default:
			return 1, 4
		}
	}

	switch {
	case budget >= 128<<20:
		stride = 1
	case budget >= 64<<20:
		stride = 2
	case budget >= 32<<20:
		if procs >= 2 {
			stride = 4
		} else {
			stride = 2
		}
	default:
		stride = 4
	}
	arenaBytes := int64(scryptFullBytes) / int64(stride)
	slots = max(1, min(files, procs, int(budget/arenaBytes)))
	return slots, stride
}

// kdfPool bounds peak scrypt memory across a batch while reusing off-heap
// scratchpads and releasing them as soon as all key derivations complete.
type kdfPool struct {
	sem        chan struct{}
	idle       chan *offHeapBuf
	stride     int
	arenaBytes int
	pending    atomic.Int64
	closed     atomic.Bool
}

func newKDFPool(slots, stride int, pendingFiles int64) *kdfPool {
	slots = max(1, slots)
	if stride != 1 && stride != 2 && stride != 4 {
		stride = 1
	}
	p := &kdfPool{
		sem:        make(chan struct{}, slots),
		idle:       make(chan *offHeapBuf, slots),
		stride:     stride,
		arenaBytes: scryptFullBytes / stride,
	}
	p.pending.Store(pendingFiles)
	return p
}

func (p *kdfPool) derive(password string, salt []byte) ([]byte, error) {
	return p.deriveCtx(context.Background(), password, salt)
}

func (p *kdfPool) deriveCtx(ctx context.Context, password string, salt []byte) ([]byte, error) {
	if len(salt) != 16 {
		return nil, errors.New("wrong scrypt salt length")
	}
	if ctx != nil && ctx.Err() != nil {
		p.pending.Add(-1)
		p.drainIdle()
		return nil, ctx.Err()
	}

	if ctx != nil {
		select {
		case p.sem <- struct{}{}:
		case <-ctx.Done():
			p.pending.Add(-1)
			p.drainIdle()
			return nil, ctx.Err()
		}
	} else {
		p.sem <- struct{}{}
	}
	defer func() { <-p.sem }()

	if p.closed.Load() {
		p.pending.Add(-1)
		p.drainIdle()
		return nil, errors.New("kdf pool closed")
	}
	if ctx != nil && ctx.Err() != nil {
		p.pending.Add(-1)
		p.drainIdle()
		return nil, ctx.Err()
	}

	var buf *offHeapBuf
	select {
	case buf = <-p.idle:
	default:
		buf = allocOffHeap(p.arenaBytes)
	}
	returned := false
	defer func() {
		if !returned && buf != nil {
			buf.release()
		}
	}()

	key, err := scryptKeyWithScratch(password, salt, buf.words, p.stride)
	rem := p.pending.Add(-1)
	if rem <= 0 || p.closed.Load() || (ctx != nil && ctx.Err() != nil) {
		returned = true
		buf.release()
		p.drainIdle()
		if err == nil && ctx != nil && ctx.Err() != nil {
			clear(key)
			return nil, ctx.Err()
		}
		return key, err
	}

	returned = true
	select {
	case p.idle <- buf:
		if p.pending.Load() <= 0 || p.closed.Load() {
			p.drainIdle()
		}
	default:
		buf.release()
	}
	return key, err
}

func (p *kdfPool) skipOne() {
	if p == nil {
		return
	}
	if p.pending.Add(-1) <= 0 {
		p.drainIdle()
	}
}

func (p *kdfPool) Close() {
	if p == nil {
		return
	}
	p.closed.Store(true)
	p.drainIdle()
}

func (p *kdfPool) drainIdle() {
	for {
		select {
		case buf := <-p.idle:
			buf.release()
		default:
			return
		}
	}
}
