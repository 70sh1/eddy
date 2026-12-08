//go:build linux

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
	// Best-effort transparent huge page hint to reduce TLB misses across 64 MiB scrypt lookups.
	_ = unix.Madvise(raw, unix.MADV_HUGEPAGE)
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
	var info unix.Sysinfo_t
	if err := unix.Sysinfo(&info); err != nil {
		return 0
	}
	return uint64(info.Totalram) * uint64(info.Unit)
}
