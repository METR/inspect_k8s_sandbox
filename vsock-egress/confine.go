package main

import (
	"fmt"
	"os"
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Where a seccomp filter finds a call's number, its architecture and its arguments, the low half of each argument first.
const (
	seccompNr   = 0
	seccompArch = 4
	seccompArgs = 16
)

// serving is the system calls a worker makes once it listens, whatever their arguments.
var serving = []uintptr{
	unix.SYS_READ, unix.SYS_WRITE, unix.SYS_CLOSE, unix.SYS_FSTAT, unix.SYS_NEWFSTATAT,
	unix.SYS_ACCEPT4, unix.SYS_CONNECT, unix.SYS_SHUTDOWN, unix.SYS_GETSOCKOPT, unix.SYS_GETSOCKNAME, unix.SYS_GETPEERNAME,
	unix.SYS_EPOLL_CTL, unix.SYS_EPOLL_PWAIT, unix.SYS_FUTEX, unix.SYS_NANOSLEEP, unix.SYS_CLOCK_GETTIME, unix.SYS_SCHED_YIELD,
	unix.SYS_MADVISE, unix.SYS_MUNMAP, unix.SYS_RT_SIGACTION, unix.SYS_RT_SIGPROCMASK, unix.SYS_RT_SIGRETURN, unix.SYS_SIGALTSTACK,
	unix.SYS_GETPID, unix.SYS_GETTID, unix.SYS_UNAME, unix.SYS_EXIT, unix.SYS_EXIT_GROUP, unix.SYS_RESTART_SYSCALL,
}

// confine leaves this process, on every thread and for good, only the system calls a worker makes once it listens: any other ends it with SIGSYS.
func confine() error {
	var p []unix.SockFilter
	stmt := func(code uint16, k uint32) { p = append(p, unix.SockFilter{Code: code, K: k}) }
	// jump skips as many instructions as then if the value loaded is k (for BPF_JSET, has a bit of k), and else as many as otherwise.
	jump := func(test uint16, k uint32, then, otherwise uint8) {
		p = append(p, unix.SockFilter{Code: unix.BPF_JMP | test | unix.BPF_K, K: k, Jt: then, Jf: otherwise})
	}
	arg := func(i uint32) { stmt(unix.BPF_LD|unix.BPF_W|unix.BPF_ABS, seccompArgs+8*i) }
	allow := func() { stmt(unix.BPF_RET|unix.BPF_K, unix.SECCOMP_RET_ALLOW) }
	end := func() { stmt(unix.BPF_RET|unix.BPF_K, unix.SECCOMP_RET_KILL_PROCESS) }
	// call adds the rule for one system call: instructions that end by allowing it or by ending the process.
	call := func(nr uintptr, rule func()) {
		stmt(unix.BPF_LD|unix.BPF_W|unix.BPF_ABS, seccompNr)
		at := len(p)
		jump(unix.BPF_JEQ, uint32(nr), 0, 0)
		rule()
		p[at].Jf = uint8(len(p) - at - 1)
	}

	stmt(unix.BPF_LD|unix.BPF_W|unix.BPF_ABS, seccompArch)
	jump(unix.BPF_JEQ, map[string]uint32{"amd64": unix.AUDIT_ARCH_X86_64, "arm64": unix.AUDIT_ARCH_AARCH64}[runtime.GOARCH], 1, 0)
	end() // a call made as another architecture's has other numbers
	for _, nr := range serving {
		call(nr, allow)
	}
	call(unix.SYS_SOCKET, func() { // a stream to Firecracker or to the proxy and a datagram to the resolver: no other family or type, and no protocol named
		arg(2)
		jump(unix.BPF_JEQ, 0, 1, 0)
		end()
		for _, kind := range [][2]uint32{{unix.AF_UNIX, unix.SOCK_STREAM}, {unix.AF_INET, unix.SOCK_STREAM}, {unix.AF_INET, unix.SOCK_DGRAM}} {
			arg(0)
			jump(unix.BPF_JEQ, kind[0], 0, 4)
			arg(1)
			stmt(unix.BPF_ALU|unix.BPF_AND|unix.BPF_K, ^uint32(unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC))
			jump(unix.BPF_JEQ, kind[1], 0, 1)
			allow()
		}
		end()
	})
	call(unix.SYS_SETSOCKOPT, func() { // what Go and the worker set on a connection, of all that a socket's options reach in the kernel
		for _, option := range [][2]uint32{
			{unix.SOL_SOCKET, unix.SO_RCVBUF}, {unix.SOL_SOCKET, unix.SO_SNDBUF}, {unix.SOL_SOCKET, unix.SO_LINGER}, {unix.SOL_SOCKET, unix.SO_KEEPALIVE}, {unix.SOL_SOCKET, unix.SO_BROADCAST},
			{unix.IPPROTO_TCP, unix.TCP_NODELAY}, {unix.IPPROTO_TCP, unix.TCP_QUICKACK}, {unix.IPPROTO_TCP, unix.TCP_KEEPIDLE}, {unix.IPPROTO_TCP, unix.TCP_KEEPINTVL}, {unix.IPPROTO_TCP, unix.TCP_KEEPCNT},
		} {
			arg(1)
			jump(unix.BPF_JEQ, option[0], 0, 3)
			arg(2)
			jump(unix.BPF_JEQ, option[1], 0, 1)
			allow()
		}
		end()
	})
	call(unix.SYS_CLONE, func() { // a thread, never a process
		arg(0)
		jump(unix.BPF_JSET, unix.CLONE_THREAD, 0, 1)
		allow()
		end()
	})
	call(unix.SYS_MMAP, func() { // memory to hold data, never to run
		arg(2)
		jump(unix.BPF_JSET, unix.PROT_EXEC, 0, 1)
		end()
		allow()
	})
	call(unix.SYS_OPENAT, func() { // to read: the resolver's files
		arg(2)
		jump(unix.BPF_JSET, unix.O_WRONLY|unix.O_RDWR|unix.O_CREAT|unix.O_TRUNC, 0, 1)
		end()
		allow()
	})
	call(unix.SYS_FCNTL, func() { // a descriptor's own flags: with another command the kernel signals a process for it
		arg(1)
		jump(unix.BPF_JEQ, unix.F_GETFL, 1, 0)
		jump(unix.BPF_JEQ, unix.F_SETFL, 0, 1)
		allow()
		end()
	})
	call(unix.SYS_PRCTL, func() { // the Go runtime names the memory it maps
		arg(0)
		jump(unix.BPF_JEQ, unix.PR_SET_VMA, 0, 1)
		allow()
		end()
	})
	for _, nr := range []uintptr{unix.SYS_TGKILL, unix.SYS_KILL} { // the Go runtime signals its own threads, and its own process to pass a crash's traces on
		call(nr, func() {
			arg(0)
			jump(unix.BPF_JEQ, uint32(os.Getpid()), 0, 1)
			allow()
			end()
		})
	}
	end()

	// A filter's kill dumps core, and a node may hand a core to a program that runs as root.
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		return fmt.Errorf("no core dump: %w", err)
	}
	// Go counts the CPUs it may use again each second, with calls of its own, until it is told a count.
	runtime.GOMAXPROCS(runtime.GOMAXPROCS(0))
	// A GODEBUG passed on from the launcher can have Go dial over Multipath TCP, a protocol the filter ends the worker for: every dial stays plain, the resolver's too.
	os.Setenv("GODEBUG", os.Getenv("GODEBUG")+",multipathtcp=0")
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	// An unprivileged process may install a filter only with no_new_privs; TSYNC gives both to every other thread.
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("no_new_privs: %w", err)
	}
	prog := unix.SockFprog{Len: uint16(len(p)), Filter: &p[0]}
	thread, _, errno := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER, unix.SECCOMP_FILTER_FLAG_TSYNC, uintptr(unsafe.Pointer(&prog)))
	if errno != 0 {
		return fmt.Errorf("seccomp: %w", errno)
	}
	if thread != 0 { // with TSYNC, a thread that could not take the filter is the result, and no error
		return fmt.Errorf("seccomp: thread %d could not take the filter, so no thread has it", thread)
	}
	return nil
}
