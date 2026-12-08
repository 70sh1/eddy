package core

import "sync"

const (
	smallFileMax = 1 << 20
	mediumChunk  = 256 << 10
	largeChunk   = 1 << 20
)

var (
	smallBufPool  = sync.Pool{New: func() any { b := make([]byte, headerLen+smallFileMax+1); return &b }}
	mediumBufPool = sync.Pool{New: func() any { b := make([]byte, mediumChunk); return &b }}
	largeBufPool  = sync.Pool{New: func() any { b := make([]byte, largeChunk); return &b }}
)

func poolForSize(size int) *sync.Pool {
	switch {
	case size <= mediumChunk:
		return &mediumBufPool
	case size <= largeChunk:
		return &largeBufPool
	default:
		return &smallBufPool
	}
}

func getBuf(size int) *[]byte {
	p := poolForSize(size)
	bp := p.Get().(*[]byte)
	if cap(*bp) < size {
		b := make([]byte, size)
		bp = &b
	} else {
		*bp = (*bp)[:size]
	}
	return bp
}

func putBuf(bp *[]byte) {
	if bp == nil {
		return
	}
	clear(*bp)
	switch cap(*bp) {
	case mediumChunk:
		*bp = (*bp)[:mediumChunk]
		mediumBufPool.Put(bp)
	case largeChunk:
		*bp = (*bp)[:largeChunk]
		largeBufPool.Put(bp)
	case headerLen + smallFileMax + 1:
		*bp = (*bp)[:cap(*bp)]
		smallBufPool.Put(bp)
	}
}
