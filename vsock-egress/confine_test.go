package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"os"
	"os/exec"
	"runtime"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// confined, in the environment, names one of tries: this binary then confines itself as a worker does, tries it, and ends well if it is still there.
const confined = "VSOCK_EGRESS_TEST_CONFINED"

// tries is what code that had taken a worker over might do next, each of which fails harmlessly where the filter lets it by; a worker looks a name up itself.
var tries = map[string]func(){
	"looks a name up": func() {
		os.Hostname() // as the resolver does where resolv.conf names no domain to search
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		net.DefaultResolver.LookupNetIP(ctx, "ip4", "proxy.invalid.") // the resolver's files, then a query no server answers with an address
	},
	"starts a program":               func() { syscall.RawSyscall(syscall.SYS_EXECVE, uintptr(unsafe.Pointer(&[]byte("/none\x00")[0])), 0, 0) },
	"starts a process":               func() { forked() },
	"traces a process":               func() { syscall.PtraceAttach(os.Getpid()) },
	"mounts a file system":           func() { syscall.Mount("none", "/none", "none", 0, "") },
	"opens a file to write":          func() { os.OpenFile(os.DevNull, os.O_WRONLY, 0) },
	"opens a file to read and write": func() { os.OpenFile(os.DevNull, os.O_RDWR, 0) },
	"makes a file":                   func() { os.OpenFile(os.DevNull, os.O_CREATE, 0) },
	"empties a file":                 func() { os.OpenFile(os.DevNull, os.O_TRUNC, 0) },
	"makes a netlink socket":         func() { syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_DGRAM, 0) },
	"makes a raw socket":             func() { syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW, 0) },
	"names a socket's protocol":      func() { syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM, syscall.IPPROTO_ICMP) },
	"sets another option on a socket": func() {
		fd, _ := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM, 0)
		syscall.SetsockoptString(fd, syscall.IPPROTO_TCP, unix.TCP_ULP, "tls")
	},
	"sets another protocol's option on a socket": func() { // one with the number of an option a worker sets
		fd, _ := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM, 0)
		syscall.SetsockoptInt(fd, syscall.IPPROTO_IP, syscall.IP_TOS, 0)
	},
	"maps memory to run":                    func() { syscall.Mmap(-1, 0, 4096, syscall.PROT_EXEC, syscall.MAP_ANON|syscall.MAP_PRIVATE) },
	"sets a process option":                 func() { unix.Prctl(unix.PR_SET_DUMPABLE, 1, 0, 0, 0) },
	"signals another process":               func() { syscall.Kill(1, 0) },
	"has the kernel signal another process": func() { unix.FcntlInt(0, unix.F_SETOWN, 1) },
	"signals another's thread":              func() { syscall.Tgkill(1, 1, 0) },
}

// prepared is the tries that need something made before the filter is there: each makes it, and gives back the try.
var prepared = map[string]func() func(){}

// forked makes a process as fork does; the child ends at once.
func forked() {
	if pid, _, _ := syscall.RawSyscall(syscall.SYS_CLONE, uintptr(syscall.SIGCHLD), 0, 0); pid == 0 {
		syscall.RawSyscall(syscall.SYS_EXIT_GROUP, 0, 0, 0)
	}
}

// tryConfined is this binary's part of TestWhatAWorkersFilterRefusesEndsIt.
func tryConfined(name string) {
	net.Listen("tcp", "127.0.0.1:0") // a worker listens before it confines itself
	try := tries[name]
	if prepare := prepared[name]; prepare != nil {
		try = prepare()
	}
	started, confined := make(chan struct{}), make(chan struct{})
	go func() {
		runtime.LockOSThread() // a thread that was there before the filter: one installed on its own thread alone would not hold it
		close(started)
		<-confined
		try()
		os.Exit(0)
	}()
	<-started
	if err := confine(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	close(confined)
	select {}
}

// asTheImage skips a test of the filter in a build with cgo, which the image is not: the C library then starts threads and looks names up with calls of its own.
func asTheImage(t *testing.T) {
	t.Helper()
	info, _ := debug.ReadBuildInfo()
	for _, setting := range info.Settings {
		if setting.Key == "CGO_ENABLED" && setting.Value != "0" {
			t.Skip("built with cgo: build with CGO_ENABLED=0, as the image is")
		}
	}
}

func TestWhatAWorkersFilterRefusesEndsIt(t *testing.T) {
	asTheImage(t)
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range slices.Concat(slices.Collect(maps.Keys(tries)), slices.Collect(maps.Keys(prepared))) {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithTimeout(context.Background(), budget) // a filter that ended the trying thread alone would leave the rest waiting
			defer cancel()
			cmd := exec.CommandContext(ctx, self)
			cmd.Env = append(os.Environ(), confined+"="+name)
			out, err := cmd.CombinedOutput()
			var ended *exec.ExitError
			switch errors.As(err, &ended); {
			case name == "looks a name up" && err != nil:
				t.Fatalf("a confined process that %s, as a worker does, ended with %v: %s", name, err, out)
			case name != "looks a name up" && (ended == nil || ended.Sys().(syscall.WaitStatus).Signal() != syscall.SIGSYS):
				if _, made := prepared[name]; made && ended != nil && ended.ExitCode() == 2 {
					t.Skipf("this kernel ended it itself, before any filter: %s", out[:min(len(out), 80)])
				}
				t.Fatalf("a confined process that %s ended with %v, not with SIGSYS: %s", name, err, out)
			}
		})
	}
}

// The filter is a list of what a worker does: one call short, for this Go or this kernel, and every sandbox's worker dies as it serves.
func TestWorkerServesStreamsUnderItsFilter(t *testing.T) {
	asTheImage(t)
	if os.Geteuid() == 0 {
		t.Skip("a worker never runs as root")
	}
	key := newKey()
	vsock := firecracker(t, map[uint32]string{keyPort: string(key)})
	proxy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()
	self, _ := os.Executable()
	worker := exec.Command(self, "work", "-pod", "ns/pod", "-vsock", vsock, "-target", proxy.Addr().String())
	worker.Env = append(os.Environ(), "GODEBUG=multipathtcp=1") // as a launcher may pass on: Go would dial over Multipath TCP
	said := &logged{}
	worker.Stderr = said
	if err := worker.Start(); err != nil {
		t.Fatal(err)
	}
	gone := make(chan struct{})
	go func() {
		worker.Wait()
		close(gone)
	}()
	t.Cleanup(func() {
		worker.Process.Kill()
		<-gone
	})
	// alive fails the test once the worker has ended, saying how.
	alive := func(after string) {
		t.Helper()
		select {
		case <-gone:
			t.Fatalf("after %s the worker had ended with %v; it wrote %q", after, worker.ProcessState, said.String())
		default:
		}
	}
	streams := fmt.Sprintf("%s_%d", vsock, streamPort)
	for deadline := time.Now().Add(budget); ; time.Sleep(time.Millisecond) {
		if _, err := os.Stat(streams); err == nil {
			break
		}
		if alive("its start"); time.Now().After(deadline) {
			t.Fatalf("the worker did not come to listen at %s", streams)
		}
	}
	// stream opens a stream as the forwarder does and sends what follows the key.
	stream := func(key []byte, upload string) net.Conn {
		t.Helper()
		c, err := net.Dial("unix", streams)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		c.SetDeadline(time.Now().Add(budget))
		c.Write(key)
		go toFrames(c, strings.NewReader(upload), nil)
		return c
	}

	upload, reply := strings.Repeat("up", 1<<20), strings.Repeat("down", 1<<20)
	c := stream(key, upload)
	proxy.(*net.TCPListener).SetDeadline(time.Now().Add(budget))
	up, err := proxy.Accept()
	if alive("a stream with the key"); err != nil {
		t.Fatalf("the stream did not reach the proxy: %v; the worker wrote %q", err, said.String())
	}
	defer up.Close()
	up.SetDeadline(time.Now().Add(budget))
	go func() {
		up.Write([]byte(reply))
		up.(*net.TCPConn).CloseWrite()
	}()
	var sent, received bytes.Buffer
	if _, err := sent.ReadFrom(up); err != nil || sent.String() != upload {
		t.Fatalf("the proxy got %d bytes (%v), want the %d sent", sent.Len(), err, len(upload))
	}
	if err := fromFrames(&received, c, nil); err != nil || received.String() != reply {
		t.Fatalf("the sandbox got %d bytes (%v), want the proxy's %d", received.Len(), err, len(reply))
	}

	filters, _ := strconv.Atoi(status(t, worker.Process.Pid, "Seccomp_filters"))
	ours, _ := strconv.Atoi(status(t, os.Getpid(), "Seccomp_filters"))
	if filters != ours+1 {
		t.Fatalf("the worker served under %d seccomp filters, this process runs under %d: want one of the worker's own", filters, ours)
	}

	var theirs syscall.Stat_t
	if err := syscall.Stat(fmt.Sprintf("/proc/%d/mem", worker.Process.Pid), &theirs); err != nil || theirs.Uid != 0 {
		t.Fatalf("the worker's memory in /proc is uid %d's (%v), not root's as that of a process that dumps no core is", theirs.Uid, err)
	}

	cut, err := net.Dial("unix", streams)
	if err != nil {
		t.Fatal(err)
	}
	cut.Write(append(key, 0, 0, 0, 9, 'x')) // one byte of a frame of nine
	half, err := proxy.Accept()
	if alive("a stream that stops inside a frame"); err != nil {
		t.Fatalf("the stream did not reach the proxy: %v; the worker wrote %q", err, said.String())
	}
	defer half.Close()
	half.SetDeadline(time.Now().Add(budget))
	io.ReadFull(half, make([]byte, 1))
	cut.Close()
	if _, err := half.Read(make([]byte, 1)); !errors.Is(err, syscall.ECONNRESET) {
		t.Fatalf("of a stream the sandbox cut off inside a frame the proxy read %v: want a reset", err)
	}
	alive("a stream cut off inside a frame")
	<-closed(stream(make([]byte, keySize), "")) // a stream with another key is refused
	alive("a stream without the key")
	proxy.Close()
	<-closed(stream(key, "")) // with no proxy the dial fails
	alive("a stream whose proxy was gone")
}
