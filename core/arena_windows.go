//go:build windows

package core

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

var procGlobalMemoryStatusEx = windows.NewLazySystemDLL("kernel32.dll").NewProc("GlobalMemoryStatusEx")

type memoryStatusEx struct {
	dwLength                uint32
	dwMemoryLoad            uint32
	ullTotalPhys            uint64
	ullAvailPhys            uint64
	ullTotalPageFile        uint64
	ullAvailPageFile        uint64
	ullTotalVirtual         uint64
	ullAvailVirtual         uint64
	ullAvailExtendedVirtual uint64
}

func allocOffHeap(size int) *offHeapBuf {
	if size <= 0 {
		return &offHeapBuf{}
	}
	addr, err := windows.VirtualAlloc(0, uintptr(size), windows.MEM_COMMIT|windows.MEM_RESERVE, windows.PAGE_READWRITE)
	if err != nil || addr == 0 {
		return allocHeapFallback(size)
	}
	// addr points to OS-committed non-Go memory valid for size bytes until VirtualFree.
	raw := unsafe.Slice((*byte)(unsafe.Add(nil, addr)), size)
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
		addr := uintptr(unsafe.Pointer(&raw[0]))
		_ = windows.VirtualFree(addr, 0, windows.MEM_RELEASE)
		return
	}
	clear(raw)
}

func systemMemoryBytes() uint64 {
	var status memoryStatusEx
	status.dwLength = uint32(unsafe.Sizeof(status))
	r1, _, _ := procGlobalMemoryStatusEx.Call(uintptr(unsafe.Pointer(&status)))
	if r1 == 0 {
		return 0
	}
	return status.ullTotalPhys
}
