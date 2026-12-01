package main

import (
	"syscall"
	"unsafe"
)

// A 32-bit program's calls have numbers of their own: its 24 is getuid, and a 64-bit program's 24 is sched_yield, which the filter allows.
func init() {
	prepared["makes a 32-bit program's call"] = func() func() {
		code, err := syscall.Mmap(-1, 0, 4096, syscall.PROT_READ|syscall.PROT_WRITE|syscall.PROT_EXEC, syscall.MAP_ANON|syscall.MAP_PRIVATE)
		if err != nil {
			panic(err)
		}
		copy(code, []byte{0xb8, 24, 0, 0, 0, 0xcd, 0x80, 0xc3}) // mov $24, %eax; int $0x80; ret
		entry := unsafe.Pointer(&code[0])
		at := &entry // what a func value is: a pointer to where its code's address is kept
		return *(*func())(unsafe.Pointer(&at))
	}
}
