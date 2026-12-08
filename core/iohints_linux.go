//go:build linux

package core

import (
	"os"

	"golang.org/x/sys/unix"
)

func adviseSequentialRead(f *os.File, size int64) {
	if f == nil {
		return
	}
	_ = unix.Fadvise(int(f.Fd()), 0, 0, unix.FADV_SEQUENTIAL)
	if size >= 1<<20 {
		_ = unix.Fadvise(int(f.Fd()), 0, min(size, int64(4<<20)), unix.FADV_WILLNEED)
	}
}

func preallocateFile(f *os.File, size int64) {
	if f == nil || size < 4<<20 {
		return
	}
	_ = unix.Fallocate(int(f.Fd()), unix.FALLOC_FL_KEEP_SIZE, 0, size)
}

func evictReadCache(f *os.File, offset, length int64) {
	if f == nil || length <= 0 {
		return
	}
	_ = unix.Fadvise(int(f.Fd()), offset, length, unix.FADV_DONTNEED)
}
