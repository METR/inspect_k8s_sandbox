# vsock-egress

An HTTP proxy port, a way to its sibling services, and a port others reach it on, for a pod in an AWS Nitro Sandbox
that has no network device.

A pod annotated `inspect-k8s-sandbox/egress-proxy: "<service>.<namespace>.svc.cluster.local:<port>"`, in a release whose
`egressForwarderImage` value is an image built from this directory, gets a proxy at `127.0.0.1:3128` that reaches only
that Service of its own namespace. Its forwarder has requests and limits of 500m of CPU and 256Mi of memory.

The pod's network policy admits that port on the release's own pods alone, so the Service's pods must carry the
release's `app.kubernetes.io/name` and `app.kubernetes.io/instance` labels and listen on that port. Pods that
`additionalResources` adds with those labels come under the release's default-deny policies for ingress and egress, and
under none of its grants: they need a policy that admits the pod on that port, and one that opens what they must reach.
For any other Service, add a policy that lets the pod reach it. The worker resets a connection once the proxy has left a
write of its upload uncompleted, or its end unacknowledged, for five minutes, and the forwarder does the same for the
sandbox's client and its reply.

In a release whose `egressForwarderImage` is set, the pods with no network device also reach each other over TCP, where
they share a network and have a DNS record. Each reads its siblings' names from its `/etc/hosts`, which a DNS lookup
reads only with capture (below). An init container runs `vsock-egress redirect` once, as root with
`NET_ADMIN`: it makes `198.18.0.0/15` the VM's own, where each sibling has an address in `198.18.0.0/16`, and a datagram
or a ping to one fails where it is sent (`EPERM`). A connection that another pod's worker makes to port 3134 of the pod
arrives at `198.19.0.1`, the VM's own address: from `198.19.0.2` if it comes from the last address the name of one of
the pod's siblings led to, even once the name leads nowhere, as for a pod that is not ready, and otherwise from
`198.19.0.3`, as from a pod of the release with no DNS record, or a sibling whose name has not yet led to its current
address. A server takes either if it listens on every address or on that one, and not on `127.0.0.1` alone, where the
service's own names lead. Every such VM has those three addresses, so one a program reads
from its own machine leads a sibling that is handed it back to itself: hand siblings names. No server there can listen
on every address at port 3128, which the forwarder holds on `127.0.0.1`. A connection to a port with no server, or to an
address of `198.18.0.0/16` that is no sibling's, is accepted and then reset: a readiness check has to exchange data. The
five-minute bounds above hold for a sibling's connection too. A program that uses the pod's HTTP proxy needs its
siblings' names in `no_proxy`. A pod's connections to its siblings count among its forwarder's 64, and those made
to it, 64 at most, among its worker's 128: each holds its place until both of its ends have closed it.
Where the client is first to close, its siblings together get about 28,000 short connections a minute to each of its
ports, since each is delivered from the one address, and any one of them about that many to all its ports, since each
comes to the one port of its worker. A pod's worker reaches a sibling's at port 3134 of its pod: the release's ingress
policies decide which pods reach that port, and a policy of yours that names another port of the pod sees none of what
its siblings send it. Admit `NET_ADMIN` for that init container alone, as the chart renders it and from the image you
built, on a pod with no network device, and refuse exec into it.

A pod with no network device that carries the annotation `inspect-k8s-sandbox/ingress-listen` is reached from outside
its release too: its worker takes a connection on the port the annotation names (1024 to 65535 other than 3128 and 3134)
and hands it to the same port in the sandbox, at `198.19.0.1` from `198.19.0.2` as a sibling's, under the same five-minute bounds: its
server must listen on every address or on that one. Such a pod runs the forwarder, which holds `127.0.0.1:3128` there
too, and the redirect, with or without siblings. The chart adds no network policy for that port: the release's ingress
policies apply to it as to the pod's other ports, and yours says who else reaches it. A connection made before the
sandbox's server listens is accepted and then reset, so a kubelet `tcpSocket` probe on that port passes whatever the
server does, and one that is open ends with the pod's worker: a restart of the launcher's container, as on a rollout,
resets it.

With the chart's `egressCapture` set, a pod with no network device that names an egress proxy runs the init container
with `vsock-egress capture`: admit that command as you admit `redirect`. It ends with a lookup of its own, and the pod
does not start unless the forwarder answers it. Every IPv4 TCP connection the sandbox then makes, but those to itself
and to its siblings, goes to the forwarder, which asks the pod's proxy for it with `CONNECT`, by name or by the address
the program wrote; an IPv6 address is not reached, and an address the guest holds on another device, as AWS's metadata
address, goes to the proxy like any other. The proxy alone refuses a destination: the forwarder asks it for whatever the
sandbox names, a private, loopback, link-local or metadata address among them. The forwarder answers the sandbox's DNS
lookups itself, those sent to `127.0.0.1:53`, the pod's one resolver (`dnsPolicy: None`), where a server of the
sandbox's own hears nothing, and those sent over UDP to a resolver outside the sandbox that is no sibling (over TCP such
a lookup is a connection like any other, and reaches that resolver; a datagram to a sibling's address fails, a lookup
too). A name of ASCII letters, digits, `-`, `_` and dots that the pod's `/etc/hosts` lists at a loopback address or one
of `198.18.0.0/16` gets the file's address, read at each lookup (while it can't be read, or is over 1 MiB, a lookup
fails). The chart lists the pod's own names there at `127.0.0.1`, a sibling's at its address, and those of a service
the pod can't reach at its own address, which the node refuses here. Any other such name with a dot gets an address of
`198.19.128.0/17` that stands for it, whether or not a host has that name (a program that refuses private addresses
refuses every host), and any other name, a question for an IPv6 address or any other record gets none. Past 32,766 names
the one looked up or connected to longest ago loses its address to the next, no sooner than ten seconds after: a program
that still holds the address then reaches the newer name's host. A forwarder that restarts forgets every name, and
resets a connection to an address it gave before. A connection is accepted before the proxy answers for it, and reset if
the proxy refuses it, cannot reach its host or says nothing for ten seconds: a port scan sees every port open. A
datagram to port 53 of `127.0.0.1` or of a host outside the sandbox is taken for a lookup whatever it carries: one that
is no DNS question gets no answer. What else is not TCP fails where it is sent (`EPERM`), unless it goes to the sandbox
itself. The forwarder holds port 3128 for TCP and for UDP in every pod it runs in, and carries 64 connections at once:
the next waits up to ten seconds for a place, and is then reset.

Each node needs these three. `vsock-egress install <the kubelet's seccomp directory>` writes the first two:

- `profiles/<architecture>/vsock-egress.json`, in the kubelet's seccomp directory as `profiles/vsock-egress.json`:
  containerd 2.3.7's default profile for a container with no capability, plus `socket(AF_VSOCK)` and less the one
  `ioctl` that `/dev/nsm`, the Nitro Secure Module, takes, for the pod's forwarder. Any pod that names it can open the
  vsock, so admit it for that container alone. `install` writes it first as `profiles/.vsock-egress.json`: admit
  that name for no container.
- `profiles/<architecture>/vsock-egress-launcher.json`, beside it: that default, less the six calls that set a
  process's scheduling or priority, plus `setns` into a network namespace, for the launcher.
- `vsock-egress launch` as process 1 of a container of its own, as root with the capabilities `SYS_ADMIN`, `SETUID` and
  `SETGID` and no other, under the launcher's profile, with the node's `/var/lib/nitro-sandbox/firecracker` and
  `/run/netns` mounted with `HostToContainer` propagation and `/var/lib/cni/results` read-only. Keep its pod off the
  host network, or a sandbox deleted before the launcher started can raise `no_worker`. Its `resolv.conf` must name
  servers at IPv4 addresses: once it listens a worker makes no IPv6 socket, and the kernel ends one that tries
  (`worker_ended`, below). Give the container a readiness
  probe that runs `vsock-egress alive`, with a timeout over the five seconds it waits: the launcher answers it after
  each pass over the node's sandboxes, so one that has not ended its first pass, or makes no more, is not ready.
  Every sandbox's worker runs in
  that container's cgroup. Measured there: an idle worker holds 4 MiB, a sandbox that stops reading 64 downloads 86 MiB,
  and one whose guest does its worst 308 MiB. A worker that takes connections for its pod also holds up to 512 it has
  not accepted at each port it takes them on (3134, and one the pod listens on), each with up to half a mebibyte it was
  sent: about 256 MiB a port at worst, which no pod is charged for. Give the container a CPU request, a memory limit for
  as many sandboxes as the node can hold, and a memory request that its idle workers and one sandbox's worst fit in.
  Past the limit the kernel kills every process in the container unless the kubelet's `singleProcessOOMKill` is on. With
  it on the kernel ends one process; were that the launcher, every worker would end with it. Each worker sets its
  `oom_score_adj` to 1000 so that it is a worker instead: the one with the most resident memory, whichever sandbox
  filled the socket buffers, so one sandbox can cost another its worker. That holds only while a thousandth of the limit
  for each point of the launcher's own `oom_score_adj` below 1000 comes to more than the launcher's resident memory over
  that worker's; the kubelet sets the launcher's `oom_score_adj` from the memory request and the node's memory.

A command run in the forwarder's container runs under the profile that admits the vsock, and need not be
`/vsock-egress`: on runc, `/proc/self/exe` there is runc itself. `forward`, `ready` and `canary` take no vsock port or
address from their caller. To bound what runs there, refuse exec into this container, admitting at most
`/vsock-egress canary`, which `gate.sh` runs.

A pod's forwarder passes its startup probe once its worker listens, so where no launcher runs the pod does not start. A
new pod's forwarder can be a newer build than the worker it meets, and a pod can carry an annotation that an older
launcher does not read, which then starts it a worker that serves less, or none: builds must interoperate on the wire,
or the launchers be replaced before the forwarders and before any pod carries such an annotation.

A forwarder writes `vsock connect 2:3129: <why>` each time its connection to the node fails (`2:3132` on the way to
a sibling), and `forward_failed: <why>` when it ends with an error. Each line the launcher's container writes about a
failure, its workers' among them, has one word to alarm on:

- `<pod>: no_worker: <why>`: for a minute the sandbox has had no worker, or none that ran a minute, so no egress or
  egress that keeps breaking. Again each minute while that lasts.
- `uid <n>: worker_not_ended: <why>`: the launcher has failed for a minute to end a worker's processes, and no
  sandbox of that uid gets a worker meanwhile. Again each minute while that lasts.
- `<pod>: worker_ended: <how>`: a worker ended that the launcher had not ended, with `exit status <n>` or
  `signal: <name>`; the launcher starts the next. `signal: killed` is what the kernel leaves when it ends one for
  memory. `signal: bad system call` is a worker the kernel ended for a system call outside the list it allows itself
  once it listens: either code that is not the worker's ran in it, or the list lacks a call that this build or this
  node needs. The node's kernel or audit log names the call (`type=1326 ... syscall=<number>`).
- `launch_failed: <why>` and `<pod>: work_failed: <why>`: the launcher or a worker ended with an error.
- `<pod>: proxy_unreached: <why>`, then `<pod>: proxy_unreached: <n> streams since the last report` each minute.
- `<pod>: streams_refused: a stream with no key, to no proxy or sibling of the pod's or no port it serves, or past the 128 open, of which those made to the pod may hold 64`
  and `<pod>: key_unfetched: <why>`, then their counts each minute: what a sandbox, or what connects to it, can cause.
  Until a fetch of the key succeeds its streams are refused.
- `<pod>: sibling_unreached: <why>` and `<pod>: guest_unreached: <why>`, then their counts each minute: the worker
  could not reach a sibling's worker, or its own VM's forwarder for a connection made to the pod. A sandbox, or what
  connects to it, can cause both: a sibling that is not up yet is one.

`gate.sh` proves the path to the proxy with real traffic on a node set aside for it. It runs `vsock-egress check` there,
which names the assumption about AWS's runtime that broke. The `canary` that `check` meets in the sandbox ends by
itself after 90 seconds: start `check` within them.
