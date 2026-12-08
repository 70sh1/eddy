//go:build darwin

package core

import (
	"os"
	"unsafe"

	"golang.org/x/sys/unix"
)

func adviseSequentialRead(f *os.File, size int64) {
	if f == nil {
		return
	}
	_, _ = unix.FcntlInt(f.Fd(), unix.F_RDAHEAD, 1)
	if size >= 1<<20 {
		ra := unix.Radvisory_t{
			Offset: 0,
			Count:  int32(min(size, int64(4<<20))),
		}
		_, _, _ = unix.Syscall(unix.SYS_FCNTL, f.Fd(), unix.F_RDADVISE, uintptr(unsafe.Pointer(&ra)))
	}
}

func preallocateFile(_ *os.File, _ int64) {}

func evictReadCache(_ *os.File, _, _ int64) {}
