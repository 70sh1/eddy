//go:build !linux && !darwin && !windows

package core

func allocOffHeap(size int) *offHeapBuf {
	if size <= 0 {
		return &offHeapBuf{}
	}
	return allocHeapFallback(size)
}

func (b *offHeapBuf) release() {
	if b == nil || len(b.raw) == 0 {
		return
	}
	clear(b.raw)
	b.raw = nil
	b.words = nil
	b.mapped = false
}

func systemMemoryBytes() uint64 {
	return 0
}
