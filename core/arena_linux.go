//go:build linux

package core

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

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
	clear(raw)
	if mapped {
		_ = unix.Munmap(raw)
	}
}

func systemMemoryBytes() uint64 {
	var total uint64
	var info unix.Sysinfo_t
	if err := unix.Sysinfo(&info); err == nil {
		total = uint64(info.Totalram) * uint64(info.Unit)
	}
	if limit := cgroupMemoryLimit("/proc/self/cgroup", "/sys/fs/cgroup"); limit > 0 {
		if total == 0 || limit < total {
			return limit
		}
	}
	return total
}

func cgroupMemoryLimit(procCgroupPath, cgroupRoot string) uint64 {
	var best uint64
	consider := func(v uint64) {
		if v > 0 && (best == 0 || v < best) {
			best = v
		}
	}

	consider(readCgroupMemoryFile(filepath.Join(cgroupRoot, "memory.max")))
	consider(readCgroupMemoryFile(filepath.Join(cgroupRoot, "memory", "memory.limit_in_bytes")))

	data, err := os.ReadFile(procCgroupPath)
	if err != nil {
		return best
	}
	for _, line := range strings.Split(string(data), "\n") {
		parts := strings.SplitN(strings.TrimSpace(line), ":", 3)
		if len(parts) != 3 {
			continue
		}
		controllers, rel := parts[1], strings.TrimPrefix(parts[2], "/")
		if controllers == "" {
			// cgroup v2 unified hierarchy.
			walkCgroupLimit(cgroupRoot, rel, "memory.max", consider)
			continue
		}
		for _, c := range strings.Split(controllers, ",") {
			if c == "memory" {
				walkCgroupLimit(filepath.Join(cgroupRoot, "memory"), rel, "memory.limit_in_bytes", consider)
				break
			}
		}
	}
	return best
}

func walkCgroupLimit(base, rel, filename string, consider func(uint64)) {
	cur := filepath.Clean(filepath.Join(base, rel))
	root := filepath.Clean(base)
	for {
		consider(readCgroupMemoryFile(filepath.Join(cur, filename)))
		if cur == root {
			break
		}
		parent := filepath.Dir(cur)
		if parent == cur || !strings.HasPrefix(parent, root) {
			break
		}
		cur = parent
	}
}

func readCgroupMemoryFile(path string) uint64 {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	s := strings.TrimSpace(string(data))
	if s == "" || s == "max" {
		return 0
	}
	v, err := strconv.ParseUint(s, 10, 64)
	if err != nil || v == 0 || v >= 1<<62 {
		return 0
	}
	return v
}
