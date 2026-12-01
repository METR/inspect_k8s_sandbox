package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/sys/unix"
)

const vmUID = 4242 // a VM's uid in the tests that run as root

// fakeNode lays out a node's directories as AWS's runtime and libcni do.
func fakeNode(t *testing.T) *launcher {
	t.Helper()
	dir, err := os.MkdirTemp("", "node")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	os.Chmod(dir, 0o755) // a VM's uid must reach its own directory
	l := newLauncher()
	l.node = node{vms: dir + "/vms", cni: dir + "/cni", netns: "/proc/self/ns"}
	for _, d := range []string{l.vms, l.cni} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return l
}

// addSandbox writes the record libcni keeps for a pod's interface and makes the VM's directory, owned by uid.
func addSandbox(t *testing.T, l *launcher, id, ifName string, annotations map[string]string, uid int) (recordFile string) {
	t.Helper()
	r := map[string]any{
		"kind": "cniCacheV1", "containerId": id, "ifName": ifName, "netns": "/var/run/netns/net",
		"cniArgs":        [][2]string{{"K8S_POD_NAMESPACE", "ns"}, {"K8S_POD_NAME", "pod-" + id[:4]}},
		"capabilityArgs": map[string]any{"io.kubernetes.cri.pod-annotations": annotations},
	}
	b, _ := json.Marshal(r)
	recordFile = filepath.Join(l.cni, "aws-cni-"+id+"-"+ifName)
	if err := os.WriteFile(recordFile, b, 0o600); err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(l.vms, id[:12], "root")
	os.Mkdir(filepath.Dir(root), 0o755) // root's and open to all, as the runtime has it
	if err := os.Mkdir(root, 0o700); err != nil && !os.IsExist(err) {
		t.Fatal(err)
	}
	if os.Geteuid() == 0 {
		if err := os.Chown(root, uid, uid); err != nil {
			t.Fatal(err)
		}
	}
	return recordFile
}

func id(c string) string { return strings.Repeat(c, 64) }

// The annotations as the chart writes them: read from the program, a test would follow its mistake.
const (
	chartSiblings = "inspect-k8s-sandbox/egress-siblings"
	chartPorts    = "inspect-k8s-sandbox/ingress-ports"
	chartListen   = "inspect-k8s-sandbox/ingress-listen"
)

func TestOnlySandboxesWhoseAnnotationsAWorkerCanCarryAreWanted(t *testing.T) {
	proxied := map[string]string{proxyAnnotation: "proxy.ns.svc.cluster.local.:3128"}
	siblings := func(named string) map[string]string {
		return map[string]string{chartSiblings: named}
	}
	for name, tc := range map[string]struct {
		ifName      string
		annotations map[string]string
		uid         int // of the VM's directory, where the test can choose it: as root
		wanted      bool
	}{
		"a Service of its namespace":      {"eth0", proxied, vmUID, true},
		"an address":                      {"eth0", map[string]string{proxyAnnotation: "10.0.0.9:3128"}, vmUID, false},
		"a Service of another namespace":  {"eth0", map[string]string{proxyAnnotation: "proxy.other.svc.cluster.local:3128"}, vmUID, false},
		"no proxy":                        {"eth0", map[string]string{"other": "annotation"}, vmUID, false},
		"more than a name and a port":     {"eth0", map[string]string{proxyAnnotation: "proxy.ns.svc.cluster.local:3128 -rate=1"}, vmUID, false},
		"a port of 0":                     {"eth0", map[string]string{proxyAnnotation: "proxy.ns.svc.cluster.local:0"}, vmUID, false},
		"the last port":                   {"eth0", map[string]string{proxyAnnotation: "proxy.ns.svc.cluster.local:65535"}, vmUID, true},
		"a port past the last":            {"eth0", map[string]string{proxyAnnotation: "proxy.ns.svc.cluster.local:65536"}, vmUID, false},
		"the loopback interface's record": {"lo", proxied, vmUID, false},
		"a VM directory that is root's":   {"eth0", proxied, 0, false},
		"a VM with the reaper's uid":      {"eth0", proxied, reaperUID, false},
		"siblings and no proxy":           {"eth0", siblings("198.18.0.1=default.ns.svc.cluster.local.,198.18.0.2=game.ns.svc.cluster.local."), vmUID, true},
		"a sibling of another namespace":  {"eth0", siblings("198.18.0.1=default.ns.svc.cluster.local.,198.18.0.2=game.other.svc.cluster.local."), vmUID, false},
		"a sibling that is an address":    {"eth0", siblings("198.18.0.2=10.0.0.9"), vmUID, false},
		"a sibling at another address":    {"eth0", siblings("127.0.0.1=game.ns.svc.cluster.local."), vmUID, false},
		"a sibling at no address":         {"eth0", siblings("198.18.0.256=game.ns.svc.cluster.local."), vmUID, false},
		"more than a sibling":             {"eth0", siblings("198.18.0.2=game.ns.svc.cluster.local. -rate=1"), vmUID, false},
		"every port and no sibling":       {"eth0", map[string]string{chartPorts: "*"}, vmUID, true},
		"ports and no sibling":            {"eth0", map[string]string{chartPorts: "8000,8765"}, vmUID, true},
		"a served port past the last":     {"eth0", map[string]string{chartPorts: "8000,65536"}, vmUID, false},
		"a listened port and no proxy":    {"eth0", map[string]string{chartListen: "1024"}, vmUID, true},
		"the last port, listened":         {"eth0", map[string]string{chartListen: "65535"}, vmUID, true},
		"a listened port below 1024":      {"eth0", map[string]string{chartListen: "1023"}, vmUID, false},
		"a listened port past the last":   {"eth0", map[string]string{chartListen: "65536"}, vmUID, false},
		"the worker's own port, listened": {"eth0", map[string]string{chartListen: "3134"}, vmUID, false},
		"the forwarder's port, listened":  {"eth0", map[string]string{chartListen: "3128"}, vmUID, false},
		// The worker takes one port: given a list it would end, and the pod's proxy and siblings with it.
		"a list of ports to listen on": {"eth0", map[string]string{chartListen: "2222,2223"}, vmUID, false},
	} {
		t.Run(name, func(t *testing.T) {
			if tc.uid != vmUID && os.Geteuid() != 0 {
				t.Skip("only root can give a directory to another uid")
			}
			l := fakeNode(t)
			addSandbox(t, l, id("a"), tc.ifName, tc.annotations, tc.uid)
			wanted, err := l.wanted()
			if err != nil {
				t.Fatal(err)
			}
			sb, ok := wanted[id("a")]
			if ok != tc.wanted || len(wanted) > 1 {
				t.Fatalf("wanted %v, want the sandbox: %v", wanted, tc.wanted)
			}
			want := sandbox{pod: "ns/pod-aaaa", root: filepath.Join(l.vms, id("a")[:12], "root"), netns: "/proc/self/ns/net",
				target: tc.annotations[proxyAnnotation], siblings: tc.annotations[chartSiblings], ports: tc.annotations[chartPorts], listen: tc.annotations[chartListen], uid: sb.uid, gid: sb.gid}
			if ok && (sb != want || os.Geteuid() == 0 && sb.uid != vmUID) {
				t.Fatalf("got %+v, want %+v", sb, want)
			}
		})
	}
}

func TestSandboxWhoseUidAnotherVMHasGetsNoWorker(t *testing.T) {
	l := fakeNode(t)
	addSandbox(t, l, id("a"), "eth0", map[string]string{proxyAnnotation: "proxy.ns.svc.cluster.local:3128"}, vmUID)
	addSandbox(t, l, id("b"), "eth0", nil, vmUID) // names no proxy, and runs as the same uid
	wanted, err := l.wanted()
	if err != nil {
		t.Fatal(err)
	}
	if len(wanted) != 0 {
		t.Fatalf("wanted %v: a worker as that uid could open the other VM's socket", wanted)
	}
}

func TestVMDirectoryThatNeverComesIsAFaultAndOneThatFollowsItsRecordIsNot(t *testing.T) {
	for name, tc := range map[string]struct{ comes, unseen, unnamed bool }{"never": {}, "never, where the launcher sees no namespace": {unseen: true}, "never, where it sees none and a record names none": {unseen: true, unnamed: true}, "after its record": {comes: true}, "after its record, where the launcher sees no namespace": {comes: true, unseen: true}} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				out := capture(t)
				l := fakeNode(t)
				if tc.unseen {
					l.netns = l.cni // a directory that is there and holds no pod's namespace: a mount of the wrong place
				}
				if tc.unnamed { // as libcni wrote its records before 1.2.0
					if err := os.WriteFile(filepath.Join(l.cni, "aws-cni-"+id("b")+"-eth0"), []byte(`{"containerId":"`+id("b")+`","ifName":"eth0"}`), 0o600); err != nil {
						t.Fatal(err)
					}
				}
				proxied := map[string]string{proxyAnnotation: "proxy.ns.svc.cluster.local:3128"}
				addSandbox(t, l, id("a"), "eth0", proxied, vmUID)
				vm := filepath.Join(l.vms, id("a")[:12])
				os.RemoveAll(vm)
				var said []int
				for pass, wait := range []time.Duration{0, 59 * time.Second, time.Second, 59 * time.Second, 2 * time.Second} { // on the minute, then past it
					time.Sleep(wait)
					if tc.comes && pass == 2 {
						addSandbox(t, l, id("a"), "eth0", proxied, vmUID)
					}
					wanted, err := l.wanted()
					if _, ok := wanted[id("a")]; err != nil || ok != (tc.comes && pass == 2) {
						t.Fatalf("pass %d: wanted %v, error %v: want a worker only once its directory has come", pass, wanted, err)
					}
					os.RemoveAll(vm) // a sandbox that is deleted loses its directory before its record, which can stay
					said = append(said, strings.Count(out.String(), "ns/pod-aaaa: no_worker: no VM directory at "+vm))
				}
				want := []int{0, 0, 1, 1, 2}
				if tc.comes {
					want = []int{0, 0, 0, 0, 0}
				}
				if !slices.Equal(said, want) {
					t.Fatalf("lines after each pass %v, want %v, in %q: a fault once it has lasted a minute and each minute after, and never for a deleted sandbox", said, want, out.String())
				}
			})
		})
	}
}

func TestRecordThatOutlivedItsSandboxRaisesNoFault(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		out := capture(t)
		l := fakeNode(t)
		addSandbox(t, l, id("a"), "eth0", map[string]string{proxyAnnotation: "proxy.ns.svc.cluster.local:3128"}, vmUID)
		os.RemoveAll(filepath.Join(l.vms, id("a")[:12])) // deleted under the launcher before this one: its record can stay
		for range 3 {
			if _, err := l.wanted(); err != nil {
				t.Fatal(err)
			}
			l.netns = l.vms // its network namespace goes after this launcher's first pass: that directory holds none of the record's name
			time.Sleep(time.Minute)
		}
		if out.String() != "" {
			t.Fatalf("the log is %q: want nothing of a sandbox that has gone and left its record", out.String())
		}
	})
}

func TestAnyPodsNetworkNamespaceShowsTheLauncherThatItSeesThem(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		out := capture(t)
		l := fakeNode(t)
		l.netns = l.vms // it holds the namespace of a pod that names no proxy, as the launcher's own does, and none for the record below
		if err := os.WriteFile(filepath.Join(l.netns, "own"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(l.cni, "aws-cni-"+id("b")+"-eth0"), []byte(`{"containerId":"`+id("b")+`","ifName":"eth0","netns":"/var/run/netns/own"}`), 0o600); err != nil {
			t.Fatal(err)
		}
		addSandbox(t, l, id("a"), "eth0", map[string]string{proxyAnnotation: "proxy.ns.svc.cluster.local:3128"}, vmUID)
		if err := os.RemoveAll(filepath.Join(l.vms, id("a")[:12])); err != nil { // it outlived its sandbox, as across a reboot
			t.Fatal(err)
		}

		for range 2 {
			if _, err := l.wanted(); err != nil {
				t.Fatal(err)
			}
			time.Sleep(time.Minute)
		}

		if out.String() != "" {
			t.Fatalf("the log is %q: want nothing of a record that outlived its sandbox on a node whose namespaces the launcher sees", out.String())
		}
	})
}

func TestWorkerThatEndsAfterEachStartIsAFaultOnceItLasts(t *testing.T) {
	alone(t)
	netns := podNetns(t)
	synctest.Test(t, func(t *testing.T) {
		out := capture(t)
		l := fakeNode(t)
		l.reap, l.netns = budget, filepath.Join(l.vms, "none")
		l.retry = time.Millisecond // the pass that ends a worker starts no other: the test's clock stands still while a process runs
		addSandbox(t, l, id("a"), "eth0", map[string]string{proxyAnnotation: "proxy.ns.svc.cluster.local:9"}, vmUID+5)
		t.Cleanup(func() {
			for _, w := range l.workers {
				w.end(budget)
			}
		})
		pass := func() {
			if err := l.pass(); err != nil {
				t.Fatal(err)
			}
		}
		pass() // no worker yet: its first start fails, where no network namespace is bound for its pod
		time.Sleep(62 * time.Second)
		l.netns = netns // bound now: the minute before a first worker is no part of that worker's
		var said []int
		for _, wait := range []time.Duration{0, 59 * time.Second, time.Second, 59 * time.Second, 2 * time.Second} { // on the minute, then past it
			time.Sleep(wait)
			pass() // starts a worker
			started := l.tried[id("a")]
			// As one that has run for just under a minute, which the test's clock cannot show.
			l.tried[id("a")] = started.Add(-59 * time.Second)
			pass() // finds it running
			l.tried[id("a")] = started
			w := l.workers[id("a")]
			if w == nil || w.exited() {
				t.Fatal("no worker runs for a sandbox that names a proxy")
			}
			if err := syscall.Kill(w.cmd.Process.Pid, syscall.SIGKILL); err != nil { // as the kernel does, and it writes nothing
				t.Fatal(err)
			}
			<-w.done
			pass() // finds it ended
			said = append(said, strings.Count(out.String(), "ns/pod-aaaa: no_worker: its worker ended"))
			other := addSandbox(t, l, id("b"), "eth0", nil, vmUID+5)
			pass() // another VM of its uid for a pass: the sandbox leaves and returns, and its next worker is no first one
			os.Remove(other)
		}
		if !slices.Equal(said, []int{0, 0, 1, 1, 2}) {
			t.Fatalf("lines after each pass %v, in %q: want none for a minute, then one each minute", said, out.String())
		}
	})
}

// A worker the kernel ends, for memory or for a call its filter refuses, writes nothing itself.
func TestLauncherSaysHowAWorkerEndedThatItDidNotEnd(t *testing.T) {
	alone(t)
	for how, said := range map[string]string{"the kernel, as for memory": "signal: killed", "its own filter": "signal: bad system call"} {
		t.Run(how, func(t *testing.T) {
			out := capture(t)
			l := fakeNode(t)
			l.reap, l.retry, l.netns = budget, 0, podNetns(t)
			record := addSandbox(t, l, id("a"), "eth0", map[string]string{proxyAnnotation: "proxy.ns.svc.cluster.local:9"}, vmUID+6)
			t.Cleanup(func() {
				for _, w := range l.workers {
					w.end(budget)
				}
			})
			pass := func() {
				t.Helper()
				if err := l.pass(); err != nil {
					t.Fatal(err)
				}
			}
			if said == "signal: bad system call" {
				t.Setenv(confined, "starts a program") // this binary as that worker confines itself, then tries it
			}
			pass()
			os.Unsetenv(confined)
			w := l.workers[id("a")]
			if w == nil {
				t.Fatal("no worker for a sandbox that names a proxy")
			}
			if said == "signal: killed" {
				if err := syscall.Kill(w.cmd.Process.Pid, syscall.SIGKILL); err != nil {
					t.Fatal(err)
				}
			}
			ended(t, w)
			t.Setenv(brokenReaper, "fails") // the launcher goes on holding the worker, and finds it ended on each pass
			pass()
			pass()
			t.Setenv(brokenReaper, "")
			pass() // starts the next
			if got := out.String(); strings.Count(got, "ns/pod-aaaa: worker_ended: "+said) != 1 {
				t.Fatalf("of a worker ended by %s the launcher wrote %q: want %q, once", how, got, said)
			}
			os.Remove(record)               // the sandbox is deleted, and the launcher ends its worker
			t.Setenv(brokenReaper, "fails") // on its second pass: the first reaper ends having done nothing
			pass()
			next := l.workers[id("a")]
			syscall.Kill(next.cmd.Process.Pid, syscall.SIGKILL) // as a reaper slow to end would have, by the next pass
			ended(t, next)
			t.Setenv(brokenReaper, "")
			pass()
			if got := out.String(); len(l.workers) != 0 || strings.Count(got, "worker_ended") != 1 {
				t.Fatalf("%d workers left, and the launcher wrote %q: a worker it had begun to end is not one that ended by itself", len(l.workers), got)
			}
			record = addSandbox(t, l, id("a"), "eth0", map[string]string{proxyAnnotation: "proxy.ns.svc.cluster.local:9"}, vmUID+6)
			pass()
			os.Remove(record)
			l.reap = 0
			pass() // out of time, it starts no reaper for the worker of a sandbox that has gone
			last := l.workers[id("a")]
			if last == nil || last.exited() {
				t.Fatal("a pass out of time ended a worker")
			}
			syscall.Kill(last.cmd.Process.Pid, syscall.SIGKILL)
			ended(t, last)
			pass() // out of time again, it finds the worker ended
			pass()
			if got := out.String(); strings.Count(got, "worker_ended") != 2 {
				t.Fatalf("of a worker that ended when no pass had had time to start its reaper, the launcher wrote %q: want that it ended, once", got)
			}
		})
	}
}

func TestWorkerThatCannotBeEndedIsAFaultOnceItLasts(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		out := capture(t)
		l := fakeNode(t)
		l.reap = 0 // as when the reapers before this worker's used all of each pass's time
		l.workers[id("a")] = &child{uid: vmUID, done: make(chan struct{})}
		var said []int
		for _, wait := range []time.Duration{0, 59 * time.Second, time.Second, 59 * time.Second, 2 * time.Second} { // on the minute, then past it
			time.Sleep(wait)
			if err := l.pass(); err != nil {
				t.Fatal(err)
			}
			said = append(said, strings.Count(out.String(), "uid 4242: worker_not_ended: "))
		}
		if !slices.Equal(said, []int{0, 0, 1, 1, 2}) {
			t.Fatalf("lines after each pass %v, in %q: want none for a minute, then one each minute", said, out.String())
		}
	})
}

func TestSandboxThatGoesBeforeItHadAWorkerIsNoFault(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("only root can make a VM directory root's")
	}
	synctest.Test(t, func(t *testing.T) {
		out := capture(t)
		l := fakeNode(t)
		addSandbox(t, l, id("a"), "eth0", map[string]string{proxyAnnotation: "proxy.ns.svc.cluster.local:3128"}, 0) // root's, as a VM's directory is at first
		// Its start is given up: the directory goes, the record stays.
		for range 2 {
			if _, err := l.wanted(); err != nil {
				t.Fatal(err)
			}
			os.RemoveAll(filepath.Join(l.vms, id("a")[:12]))
			time.Sleep(time.Minute)
		}
		if out.String() != "" {
			t.Fatalf("the log is %q: want nothing of a sandbox that is gone", out.String())
		}
	})
}

func TestFaultAfterAWorkerRanGetsAMinuteOfItsOwn(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		out := capture(t)
		l := fakeNode(t)
		l.netns = filepath.Join(l.vms, "none") // where no pod's network namespace is bound
		addSandbox(t, l, id("a"), "eth0", map[string]string{proxyAnnotation: "proxy.ns.svc.cluster.local:3128"}, vmUID)
		pass := func() {
			if err := l.pass(); err != nil {
				t.Fatal(err)
			}
			time.Sleep(31 * time.Second)
		}
		pass() // no worker can start
		l.workers[id("a")], l.tried[id("a")] = &child{done: make(chan struct{})}, time.Now()
		for range 3 { // one runs, for longer than a minute
			pass()
		}
		delete(l.workers, id("a"))
		pass() // and is gone: none can start again
		if out.String() != "" {
			t.Fatalf("the log is %q: want nothing 31 s after a worker that ran for a minute was lost", out.String())
		}
	})
}

func TestWorkerThatCannotStartIsAFaultOnceItLasts(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		out := capture(t)
		l := fakeNode(t)
		l.netns = l.vms // where the pod's network namespace is a file and bound to none, as a mount without the node's propagation shows it
		if err := os.WriteFile(filepath.Join(l.netns, "net"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
		proxied := map[string]string{proxyAnnotation: "proxy.ns.svc.cluster.local:3128"}
		addSandbox(t, l, id("a"), "eth0", proxied, vmUID)
		os.RemoveAll(filepath.Join(l.vms, id("a")[:12])) // its VM's directory follows its record
		var said []int
		for i := range 25 { // a pass every retry, for two minutes
			if i == 6 { // after 30 s: the minute it has had no worker goes on through its first start
				addSandbox(t, l, id("a"), "eth0", proxied, vmUID)
			}
			if err := l.pass(); err != nil {
				t.Fatal(err)
			}
			said = append(said, strings.Count(out.String(), "ns/pod-aaaa: no_worker: "))
			time.Sleep(l.retry)
		}
		if said[11] != 0 || said[12] != 1 || said[23] != 1 || said[24] != 2 {
			t.Fatalf("lines after each pass %v, in %q: want none for a minute, then one each minute", said, out.String())
		}
	})
}

// A worker started where its pod's namespace could not be entered would run in the launcher's, past the pod's network policy.
func TestNothingRunsWhereTheNamespaceCannotBeEntered(t *testing.T) {
	file := filepath.Join(t.TempDir(), "net") // a file that is no namespace
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	ran := false
	if err := inNetns(file, func() error { ran = true; return nil }); err == nil || ran {
		t.Fatalf("error %v, ran %v: want an error and nothing run", err, ran)
	}
}

// A profile made again from the node's default would bring these back: io_uring, and the calls by which a worker could slow its own reaper.
func TestProfilesRefuseWhatWasCutFromTheNodesDefault(t *testing.T) {
	everywhere := []string{"io_uring_setup", "io_uring_enter", "io_uring_register"}
	launchers := []string{"sched_setattr", "sched_setscheduler", "sched_setparam", "sched_setaffinity", "setpriority", "ioprio_set"}
	files, _ := filepath.Glob("profiles/*/*.json")
	if len(files) != 4 {
		t.Fatalf("found %d profiles, want two for each of two architectures: %v", len(files), files)
	}
	for _, file := range files {
		var profile struct {
			DefaultAction string `json:"defaultAction"`
			Syscalls      []struct {
				Names  []string          `json:"names"`
				Action string            `json:"action"`
				Args   []json.RawMessage `json:"args"`
			} `json:"syscalls"`
		}
		b, err := os.ReadFile(file)
		if err != nil || json.Unmarshal(b, &profile) != nil || len(profile.Syscalls) == 0 {
			t.Fatalf("%s is no seccomp profile: %v", file, err)
		}
		if profile.DefaultAction != "SCMP_ACT_ERRNO" {
			t.Errorf("%s answers a call it does not name with %q", file, profile.DefaultAction)
		}
		refused := everywhere
		if strings.HasSuffix(file, "-launcher.json") {
			refused = append(refused, launchers...)
		}
		for _, rule := range profile.Syscalls {
			for _, name := range rule.Names {
				if rule.Action == "SCMP_ACT_ALLOW" && slices.Contains(refused, name) {
					t.Errorf("%s allows %s", file, name)
				}
				// The forwarder's rules test the command, to refuse the Nitro Secure Module's: gate.sh asks a node what they refuse.
				if name == "ioctl" && len(rule.Args) == 0 && !strings.HasSuffix(file, "-launcher.json") {
					t.Errorf("%s allows every ioctl", file)
				}
			}
		}
	}
}

func TestLaunchNeedsAPIDNamespaceOfItsOwn(t *testing.T) {
	if os.Getpid() == 1 {
		t.Skip("this binary is the first process of a PID namespace")
	}
	err := launch([]string{"-cni", filepath.Join(t.TempDir(), "none")})
	if err == nil || !strings.Contains(err.Error(), "PID namespace") {
		t.Fatalf("got %v: among the node's processes, ending a worker would end its VM", err)
	}
}

func TestLauncherAnswersAliveOnlyOnceAPassHasEnded(t *testing.T) {
	l := fakeNode(t)
	addr := fmt.Sprintf("@%s-%d", t.Name(), os.Getpid())
	record := filepath.Join(l.cni, "held")
	var ended chan error
	release := func() {}
	t.Cleanup(func() {
		release()
		os.RemoveAll(l.cni) // its next pass fails, and it ends
		if ended == nil {
			return
		}
		select {
		case <-ended:
		case <-time.After(budget):
			t.Error("the launcher did not end")
		}
	})
	for _, pass := range []string{"its first pass", "a later pass"} {
		// A record that is a pipe: the launcher's pass stops at reading it until the pipe's other end closes.
		if err := syscall.Mkfifo(record, 0o600); err != nil {
			t.Fatal(err)
		}
		var end *os.File
		var err error
		if pass == "its first pass" {
			end, err = os.OpenFile(record, os.O_RDWR, 0) // held before the launcher starts
			ended = make(chan error, 1)
			go func() { ended <- l.run(addr) }()
		} else {
			for deadline := time.Now().Add(budget); ; time.Sleep(time.Millisecond) {
				end, err = os.OpenFile(record, os.O_WRONLY|syscall.O_NONBLOCK, 0) // refused until the launcher reads it
				if !errors.Is(err, syscall.ENXIO) || time.Now().After(deadline) {
					break
				}
			}
		}
		if err != nil {
			t.Fatal(err)
		}
		release = func() {
			os.Remove(record) // the pass after must not meet it
			end.Close()
			release = func() {}
		}
		err = ask(addr, 100*time.Millisecond)
		for deadline := time.Now().Add(budget); errors.Is(err, syscall.ECONNREFUSED) && time.Now().Before(deadline); time.Sleep(time.Millisecond) {
			err = ask(addr, 100*time.Millisecond) // it does not listen yet
		}
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("a launcher held in %s answered its probe with %v: its node would open to sandboxes it does not serve", pass, err)
		}
		release()
		if err := ask(addr, budget); err != nil {
			t.Fatalf("a launcher past %s did not answer its probe: %v", pass, err)
		}
	}
}

// podNetns makes a network namespace for the test's pod, and returns the directory that holds its file "net".
func podNetns(t *testing.T) string {
	t.Helper()
	made, done := make(chan string), make(chan struct{})
	t.Cleanup(func() { close(done) })
	go func() {
		runtime.LockOSThread() // never unlocked: the namespace lasts as long as this thread, which ends with the test
		if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
			made <- ""
			return
		}
		made <- fmt.Sprintf("/proc/self/task/%d/ns", unix.Gettid())
		<-done
	}()
	dir := <-made
	if dir == "" {
		t.Skip("cannot make a network namespace here: needs CAP_SYS_ADMIN")
	}
	return dir
}

// status reads a field of a process's /proc status, as "Uid:\t4242\t4242\t4242\t4242".
func status(t *testing.T, pid int, field string) string {
	t.Helper()
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		t.Fatal(err)
	}
	for line := range strings.SplitSeq(string(b), "\n") {
		if strings.HasPrefix(line, field+":") {
			return strings.Join(strings.Fields(line)[1:], " ")
		}
	}
	return ""
}

// listening waits until the sandbox's worker has made its socket in the VM's directory.
func listening(t *testing.T, l *launcher, id string) {
	t.Helper()
	socket := filepath.Join(l.vms, id[:12], "root", fmt.Sprintf("vm.vsock_%d", streamPort))
	for deadline := time.Now().Add(budget); ; time.Sleep(time.Millisecond) {
		if _, err := os.Stat(socket); err == nil {
			return
		}
		if time.Now().After(deadline) || l.workers[id].exited() {
			t.Fatalf("the worker did not come to listen at %s", socket)
		}
	}
}

func ended(t *testing.T, w *child) {
	t.Helper()
	select {
	case <-w.done:
	case <-time.After(budget):
		t.Fatalf("worker %d is still running", w.cmd.Process.Pid)
	}
}

// alone skips a test that ends workers unless root runs it, and then refuses unless this binary is the first process of a PID namespace: a reaper signals every process of its uid there.
func alone(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	if os.Getpid() != 1 {
		t.Fatal("as root, run this test binary under unshare -pf --mount-proc: its reapers would kill the machine's processes of the tests' uids")
	}
	self, _ := os.Executable()
	for d := filepath.Dir(self); d != "/"; d = filepath.Dir(d) {
		if st, err := os.Stat(d); err != nil || st.Mode().Perm()&0o005 != 0o005 {
			t.Fatalf("no other uid can run this test binary from %s: go test -c -o DIR/x.test with DIR open to all", d)
		}
	}
}

func TestWorkerRunsAsItsVMsUidAndEndsWithItsSandbox(t *testing.T) {
	alone(t)
	l := fakeNode(t)
	l.reap = budget
	l.netns = podNetns(t)
	record := addSandbox(t, l, id("a"), "eth0", map[string]string{proxyAnnotation: "proxy.ns.svc.cluster.local:9"}, vmUID)
	addSandbox(t, l, id("b"), "eth0", map[string]string{chartSiblings: "198.18.0.2=game.ns.svc.cluster.local.", chartPorts: "8000", chartListen: "2222"}, vmUID+1)
	t.Cleanup(func() {
		for _, w := range l.workers {
			w.end(budget)
		}
	})
	if err := l.pass(); err != nil {
		t.Fatal(err)
	}
	first, other := l.workers[id("a")], l.workers[id("b")]
	if first == nil || other == nil {
		t.Fatal("no worker for a sandbox that names a proxy, or for one that names siblings")
	}
	listening(t, l, id("a"))
	listening(t, l, id("b"))
	// A worker carries its pod only to what the launcher hands it from the pod's annotations.
	named := "\x00-siblings\x00198.18.0.2=game.ns.svc.cluster.local.\x00-ports\x008000\x00-listen\x002222\x00"
	if argv, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", other.cmd.Process.Pid)); !strings.Contains(string(argv), named) {
		t.Fatalf("the worker was started as %q (%v): want its pod's siblings, ports and listened port", argv, err)
	}
	pid := first.cmd.Process.Pid
	uids, caps := fmt.Sprintf("%d %[1]d %[1]d %[1]d", vmUID), "0000000000000000"
	if got := status(t, pid, "Uid"); got != uids {
		t.Fatalf("the worker's uids are %q, want %q", got, uids)
	}
	for _, set := range []string{"CapPrm", "CapEff", "CapAmb"} {
		if got := status(t, pid, set); got != caps {
			t.Fatalf("the worker's %s is %s, want none", set, got)
		}
	}
	if got := status(t, pid, "Groups"); got != "" {
		t.Fatalf("the worker kept groups %q", got)
	}
	pod, _ := os.Readlink(l.netns + "/net")
	if got, err := os.Readlink(fmt.Sprintf("/proc/%d/ns/net", pid)); got != pod {
		t.Fatalf("the worker is in network namespace %q (%v), not the pod's %s", got, err, pod)
	}
	threads, _ := filepath.Glob("/proc/self/task/*/ns/net")
	for _, thread := range threads {
		if got, _ := os.Readlink(thread); got == pod && thread != l.netns+"/net" {
			t.Fatalf("%s stayed in the pod's network namespace", thread)
		}
	}

	syscall.Kill(pid, syscall.SIGKILL)
	ended(t, first)
	l.retry = time.Hour
	if err := l.pass(); err != nil {
		t.Fatal(err)
	}
	if again := l.workers[id("a")]; again != nil {
		t.Fatal("a worker that died just after it started was started again at once")
	}
	l.retry = 0
	if err := l.pass(); err != nil {
		t.Fatal(err)
	}
	second := l.workers[id("a")]
	if second == nil {
		t.Fatal("a worker that died was not replaced")
	}
	listening(t, l, id("a"))

	os.Remove(record) // the sandbox is deleted
	if err := l.pass(); err != nil {
		t.Fatal(err)
	}
	ended(t, second)
	// Through two ends of its neighbour's workers, the other sandbox kept its own.
	if l.workers[id("b")] != other || len(l.workers) != 1 || other.exited() {
		t.Fatalf("the launcher holds %d workers, and the other sandbox's has ended: %v", len(l.workers), other.exited())
	}
}

// A worker the guest has taken over can signal every process of its own uid, the VM's.
func TestWorkerThatSignalsItsOwnUidStillEndsWithItsSandbox(t *testing.T) {
	alone(t)
	for name, signal := range map[string]syscall.Signal{"kills": syscall.SIGKILL, "stops": syscall.SIGSTOP} {
		t.Run(name, func(t *testing.T) {
			const uid = vmUID + 2 // no other test's processes run as it
			l := fakeNode(t)
			l.reap = budget
			record := addSandbox(t, l, id("a"), "eth0", map[string]string{proxyAnnotation: "proxy.ns.svc.cluster.local:9"}, uid)
			t.Setenv(hostileWorker, strconv.Itoa(int(signal)))
			t.Cleanup(func() { // whatever a failed run left as that uid
				stats, _ := filepath.Glob("/proc/[0-9]*/status")
				for _, file := range stats {
					if b, _ := os.ReadFile(file); strings.Contains(string(b), fmt.Sprintf("\nUid:\t%d\t", uid)) {
						pid, _ := strconv.Atoi(filepath.Base(filepath.Dir(file)))
						syscall.Kill(pid, syscall.SIGKILL)
					}
				}
			})
			if err := l.pass(); err != nil {
				t.Fatal(err)
			}
			w := l.workers[id("a")]
			if w == nil {
				t.Fatal("no worker for a sandbox that names a proxy")
			}
			signalling := filepath.Join(l.vms, id("a")[:12], "root", "signalling")
			for deadline := time.Now().Add(budget); ; time.Sleep(time.Millisecond) {
				if _, err := os.Stat(signalling); err == nil {
					break
				}
				if time.Now().After(deadline) || w.exited() {
					t.Fatal("the worker did not come to signal its uid")
				}
			}

			os.Remove(record) // the sandbox is deleted
			passed := make(chan error, 1)
			go func() { passed <- l.pass() }()
			select {
			case err := <-passed:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(budget):
				t.Fatal("the launcher's pass did not return: no sandbox on the node gets or loses a worker now")
			}
			ended(t, w)
			if len(l.workers) != 0 { // a reaper the worker reached may still have ended it, and then been stopped or killed itself
				t.Fatal("the worker's reaper did not end cleanly: the launcher still holds the worker")
			}
		})
	}
}

func TestNoReaperStartsOnceAPassIsOutOfTime(t *testing.T) {
	alone(t)
	l := fakeNode(t)
	record := addSandbox(t, l, id("a"), "eth0", map[string]string{proxyAnnotation: "proxy.ns.svc.cluster.local:9"}, vmUID+4)
	if err := l.pass(); err != nil {
		t.Fatal(err)
	}
	w := l.workers[id("a")]
	if w == nil {
		t.Fatal("no worker for a sandbox that names a proxy")
	}
	listening(t, l, id("a"))

	os.Remove(record) // the sandbox is deleted
	l.reap = 0        // as when the reapers before this worker's used all of the pass's time
	if err := l.pass(); err != nil {
		t.Fatal(err)
	}
	if w.reaper != nil || l.workers[id("a")] != w {
		t.Fatal("a reaper started past the pass's deadline: reapers that run together end each other")
	}
	l.reap = budget
	if err := l.pass(); err != nil {
		t.Fatal(err)
	}
	ended(t, w)
}

// A reaper can fail, and a process of its uid outside this namespace can stop it: the launcher goes on, resumes or replaces the reaper, and gives the uid to no other sandbox meanwhile.
func TestWorkerWhoseReaperDidNotEndItIsEndedOnALaterPass(t *testing.T) {
	alone(t)
	for _, how := range []string{"stops", "fails"} {
		t.Run("a reaper that "+how, func(t *testing.T) {
			const uid = vmUID + 3 // no other test's processes run as it
			proxied := map[string]string{proxyAnnotation: "proxy.ns.svc.cluster.local:9"}
			l := fakeNode(t)
			l.reap, l.retry = time.Millisecond, 0
			record := addSandbox(t, l, id("a"), "eth0", proxied, uid)
			if err := l.pass(); err != nil {
				t.Fatal(err)
			}
			w := l.workers[id("a")]
			if w == nil {
				t.Fatal("no worker for a sandbox that names a proxy")
			}
			listening(t, l, id("a"))

			os.Remove(record) // the sandbox is deleted
			t.Setenv(brokenReaper, how)
			passed := make(chan error, 1)
			go func() { passed <- l.pass() }()
			if err := within(t, passed, "return from the launcher's pass: no sandbox on the node gets or loses a worker now"); err != nil {
				t.Fatal(err)
			}
			if l.workers[id("a")] != w || w.exited() {
				t.Fatal("the launcher let go of a worker that nothing had ended")
			}

			addSandbox(t, l, id("b"), "eth0", proxied, uid) // the VM's uid goes to a new sandbox while the old worker runs
			if err := l.pass(); err != nil {
				t.Fatal(err)
			}
			if l.workers[id("a")] != nil && l.workers[id("b")] != nil {
				t.Fatal("a new sandbox got a worker as a uid whose last worker has not been ended")
			}
			t.Setenv(brokenReaper, "")
			for deadline := time.Now().Add(budget); l.workers[id("a")] != nil || l.workers[id("b")] == nil; time.Sleep(time.Millisecond) {
				if err := l.pass(); err != nil {
					t.Fatal(err)
				}
				if time.Now().After(deadline) {
					t.Fatalf("no later pass ended the old worker and started the new sandbox's: the launcher holds %d", len(l.workers))
				}
			}
			ended(t, w)
			next := l.workers[id("b")]
			t.Cleanup(func() { next.end(budget) })
			if next.exited() {
				t.Fatal("the old worker's reaper ended the new sandbox's worker")
			}
		})
	}
}
