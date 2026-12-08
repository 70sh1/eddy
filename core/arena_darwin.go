//go:build darwin

package core

import "golang.org/x/sys/unix"

func allocOffHeap(size int) *offHeapBuf {
	if size <= 0 {
		return &offHeapBuf{}
	}
	raw, err := unix.Mmap(-1, 0, size, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANON)
	if err != nil {
		return allocHeapFallback(size)
	}
	return wrapOffHeap(raw, true)
}

func (b *offHeapBuf) release() {
	if b == nil || len(b.raw) == 0 {
		return
	}
	raw := b.raw
	mapped := b.mapped
	b.raw = nil
	b.words = nil
	b.mapped = false
	if mapped {
		_ = unix.Munmap(raw)
		return
	}
	clear(raw)
}

func systemMemoryBytes() uint64 {
	mem, err := unix.SysctlUint64("hw.memsize")
	if err != nil {
		return 0
	}
	return mem
}
