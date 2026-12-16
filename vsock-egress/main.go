// vsock-egress carries a sandbox's connections out of an AWS Nitro Sandbox with no network card, over the VM's vsock: to the proxy its pod names, and to its sibling services, and in to the port its pod listens on. Linux only.
package main

import (
	"fmt"
	"log"
	"os"
	"time"
)

const (
	streamPort    = 3129 // the sandbox dials this vsock port on the node, once for each proxy connection
	keyPort       = 3130 // the sandbox serves its key on this vsock port, to the node alone
	canaryPort    = 3131 // check and canary meet on this vsock port, both ways
	siblingPort   = 3132 // the sandbox dials this vsock port on the node, once for each connection to a sibling service
	inboundPort   = 3133 // the sandbox serves this vsock port to the node, once for each connection made to its pod
	otherPort     = 3135 // and this one in its place for a connection the node can't show one of the pod's siblings made
	forwarderPort = 3128 // the forwarder's port in the sandbox: its programs' HTTP proxy, where redirect and capture send their connections and, over UDP, their lookups
	relayPort     = 3134 // a worker serves this TCP port in its pod's network namespace to the workers of the pod's siblings
	hostCID       = 2
	keySize       = 32
	maxStreams    = 64  // a sandbox's streams at once: the forwarder holds the next back until one ends
	maxWaiting    = 448 // connections the forwarder holds back at once: the next is reset

	dialWait      = 5 * time.Second
	handshakeWait = 10 * time.Second
)

func main() {
	log.SetFlags(0)
	commands := map[string]func([]string) error{
		"forward": forward, "ready": ready, "canary": canary, "redirect": redirect, "capture": redirectAll, // in the sandbox
		"launch": launch, "alive": alive, "check": check, "install": install, // on the node
		"work": work, "probe": probe, "reap": reap, // started by launch and check
	}
	if len(os.Args) < 2 || commands[os.Args[1]] == nil {
		fmt.Fprintln(os.Stderr, "usage: vsock-egress forward|redirect|capture|canary (in the sandbox), launch|check|install (on the node)")
		os.Exit(2)
	}
	if err := commands[os.Args[1]](os.Args[2:]); err != nil {
		log.Fatalf("%s_failed: %v", os.Args[1], err) // one word no pod's name can hold, as each line an alarm reads has
	}
}
