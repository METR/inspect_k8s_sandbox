package main

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// answered is the forwarder's reply to a question of kind for name: its code and its records.
func answered(t *testing.T, n *names, name string, kind dnsmessage.Type) (dnsmessage.RCode, []dnsmessage.Resource) {
	t.Helper()
	question := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: 7, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name), Type: kind, Class: dnsmessage.ClassINET}},
	}
	packed, err := question.Pack()
	if err != nil {
		t.Fatal(err)
	}
	var reply dnsmessage.Message
	if err := reply.Unpack(n.answer(packed)); err != nil || reply.ID != 7 || !reply.Response {
		t.Fatalf("the answer about %s is %+v, %v: want a reply to the question", name, reply.Header, err)
	}
	return reply.RCode, reply.Answers
}

func TestLookupGetsANamesOwnAddressAndNoneOfIPv6(t *testing.T) {
	n := newNames("")
	n.hosts = os.DevNull
	_, first := answered(t, n, "example.com.", dnsmessage.TypeA)
	_, again := answered(t, n, "EXAMPLE.com.", dnsmessage.TypeA)
	_, other := answered(t, n, "example.org.", dnsmessage.TypeA)
	if len(first) != 1 || len(again) != 1 || len(other) != 1 {
		t.Fatalf("answers of %d, %d and %d records: want one address each", len(first), len(again), len(other))
	}
	if kept := time.Duration(first[0].Header.TTL) * time.Second; kept > nameTTL {
		t.Fatalf("the answer may be kept %v: want %v at most", kept, nameTTL)
	}
	a, b, c := first[0].Body.(*dnsmessage.AResource).A, again[0].Body.(*dnsmessage.AResource).A, other[0].Body.(*dnsmessage.AResource).A
	if a != b || a == c || n.named(netip.AddrFrom4(a)) != "example.com" {
		t.Fatalf("example.com at %v and %v, example.org at %v: want one address a name, that says which", a, b, c)
	}
	for name, kind := range map[string]dnsmessage.Type{
		// A client that got an IPv6 address here would connect to it, and no rule sends that anywhere.
		"example.com.": dnsmessage.TypeAAAA,
		// A sibling's short name, asked of DNS and not of /etc/hosts: the proxy refuses a name with no dot.
		"game.": dnsmessage.TypeA,
		// It would end the line the forwarder asks the proxy for it in.
		"a\r\nb.example.": dnsmessage.TypeA,
		// It would be two words of that line.
		"a b.example.": dnsmessage.TypeA,
		// Lowered as text, its Kelvin sign is a k: kernel.example, another name.
		"\u212aernel.example.": dnsmessage.TypeA,
	} {
		if code, records := answered(t, n, name, kind); code != dnsmessage.RCodeSuccess || len(records) != 0 {
			t.Fatalf("a question of type %v for %q got code %v and %v: want no record", kind, name, code, records)
		}
	}
}

func TestLookupOfANameInTheHostsFileGetsItsAddressThere(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "hosts")
	written := "127.0.0.1\tlocalhost\n::1\tlocalhost ip6-localhost\n10.0.0.9\tagent-0.example\n\n# Entries added by HostAliases.\n" +
		"127.0.0.1\tdefault\tagent-env-1-default\n198.18.0.3\tgame\tagent-env-1-game\tpastebin.com\n198.18.0.4\tpastebin.com # the first line wins\n"
	if err := os.WriteFile(file, []byte(written), 0o600); err != nil {
		t.Fatal(err)
	}
	n := newNames("")
	n.hosts = file
	for name, want := range map[string]string{"pastebin.com.": "198.18.0.3", "PASTEBIN.com.": "198.18.0.3", "game.": "198.18.0.3", "default.": "127.0.0.1"} {
		if _, records := answered(t, n, name, dnsmessage.TypeA); len(records) != 1 || netip.AddrFrom4(records[0].Body.(*dnsmessage.AResource).A).String() != want {
			t.Fatalf("a lookup of %s got %v: want %s, its address in the file", name, records, want)
		}
	}
	// Unlisted, or listed at an address that is neither the pod's nor a sibling's: the proxy's to reach.
	for _, name := range []string{"late.example.", "agent-0.example."} {
		if _, records := answered(t, n, name, dnsmessage.TypeA); len(records) != 1 || !nameRange.Contains(netip.AddrFrom4(records[0].Body.(*dnsmessage.AResource).A)) {
			t.Fatalf("a lookup of %s got %v: want an address of %v", name, records, nameRange)
		}
	}
	if err := os.WriteFile(file, []byte(written+"198.18.0.3\tLate.Example\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, records := answered(t, n, "late.example.", dnsmessage.TypeA); len(records) != 1 || netip.AddrFrom4(records[0].Body.(*dnsmessage.AResource).A).String() != "198.18.0.3" {
		t.Fatalf("once appended, a lookup of late.example got %v: want 198.18.0.3", records)
	}
	if err := os.WriteFile(file, []byte(strings.Repeat("#", hostsLimit)+"\n198.18.0.3\tlate.example\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, records := answered(t, n, "late.example.", dnsmessage.TypeA); code != dnsmessage.RCodeServerFailure || len(records) != 0 {
		t.Fatalf("with the name past the hosts file's limit a lookup got code %v and %v: want a failure, and no address", code, records)
	}
	n.hosts = filepath.Join(dir, "missing")
	if code, records := answered(t, n, "pastebin.com.", dnsmessage.TypeA); code != dnsmessage.RCodeServerFailure || len(records) != 0 {
		t.Fatalf("with no hosts file a lookup got code %v and %v: want a failure, and no address", code, records)
	}
}

func TestLookupConnectionAnswersEachQuestionSentOnIt(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	n := newNames("")
	n.hosts = os.DevNull
	go n.converse(server)
	client.SetDeadline(time.Now().Add(budget))
	// glibc sends its questions for a name's IPv4 and IPv6 addresses on one connection.
	for _, kind := range []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA} {
		question := dnsmessage.Message{Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName("example.com."), Type: kind, Class: dnsmessage.ClassINET}}}
		packed, err := question.Pack()
		if err != nil {
			t.Fatal(err)
		}
		client.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(packed))), packed...))
		size := make([]byte, 2)
		if _, err := io.ReadFull(client, size); err != nil {
			t.Fatalf("the question of type %v got no answer on the connection: %v", kind, err)
		}
		var reply dnsmessage.Message
		answer := make([]byte, binary.BigEndian.Uint16(size))
		if _, err := io.ReadFull(client, answer); err != nil || reply.Unpack(answer) != nil || !reply.Response || reply.RCode != dnsmessage.RCodeSuccess || len(reply.Questions) != 1 || reply.Questions[0].Type != kind {
			t.Fatalf("the question of type %v was answered %+v, %v: want a reply to it with no error", kind, reply, err)
		}
	}
}

func TestAddressGoesToAnotherNameOnlyOnceItsOwnWasNotUsedForAWhile(t *testing.T) {
	n, now := newNames(""), time.Now()
	n.hosts = os.DevNull
	n.now = func() time.Time { now = now.Add(time.Microsecond); return now } // each use after the one before
	first, _ := n.address("first.example")
	second, _ := n.address("second.example")
	third, _ := n.address("third.example")
	for i := 3; i < 32766; i++ { // every other address of the range, as the README counts them
		if _, room := n.address(fmt.Sprintf("%d.example", i)); !room {
			t.Fatalf("the table has no address for name %d: want 32,766 of them", i+1)
		}
	}
	// A client may still hold the answer that named each address.
	if code, records := answered(t, n, "late.example.", dnsmessage.TypeA); code != dnsmessage.RCodeServerFailure || len(records) != 0 {
		t.Fatalf("with every address just given, one more name got code %v and %v: want a failure, and no address", code, records)
	}
	now = now.Add(2*nameTTL - time.Second)
	if late, room := n.address("late.example"); room {
		t.Fatalf("a second short of two lives of an answer after every address was given, late.example is at %v: want none before two", late)
	}
	now = now.Add(time.Minute)
	n.address("first.example") // looked up again, and the second connected to: a program still uses each
	n.named(second)
	if late, room := n.address("late.example"); !room || late != third || n.named(first) != "first.example" || n.named(second) != "second.example" {
		t.Fatalf("late.example is at %v (%v), %v stands for %q and %v for %q: want the address of the name used longest ago, %v", late, room, first, n.named(first), second, n.named(second), third)
	}
	// A connection to the address it has now must not be asked for under the name that took its old one.
	if moved, _ := n.address("third.example"); n.named(moved) != "third.example" || moved == third {
		t.Fatalf("third.example is at %v, which stands for %q", moved, n.named(moved))
	}
}

func TestNameGetsNoAddressWhoseCountCannotBeKept(t *testing.T) {
	gone := filepath.Join(t.TempDir(), "gone")
	n := newNames(filepath.Join(gone, "names"))
	n.hosts = os.DevNull
	// Given out all the same, a forwarder started again would give the address to another name.
	if code, records := answered(t, n, "example.com.", dnsmessage.TypeA); code != dnsmessage.RCodeServerFailure || len(records) != 0 {
		t.Fatalf("with nowhere to keep the count of addresses given, a name got code %v and %v: want a failure, and no address", code, records)
	}
	if err := os.Mkdir(gone, 0o700); err != nil {
		t.Fatal(err)
	}
	// The address it was refused is the next one still: passed over, it would be room in a table whose count had come round to an address in use.
	if addr, room := n.address("example.com"); !room || addr != nameRange.Addr().Next() {
		t.Fatalf("once the count can be kept the name is at %v (%v): want %v, the first address", addr, room, nameRange.Addr().Next())
	}
}

func TestForwarderStartedAgainGivesNoAddressAnEarlierOneGaveAnotherName(t *testing.T) {
	kept := filepath.Join(t.TempDir(), "names")
	earlier, _ := newNames(kept).address("earlier.example")
	// A client that kept the earlier answer past its life would else reach the later name's host.
	again := newNames(kept)
	if later, room := again.address("later.example"); !room || later == earlier || again.named(earlier) != "" {
		t.Fatalf("after a restart later.example is at %v and %v stands for %q: want %v to stand for no name", later, earlier, again.named(earlier), earlier)
	}
	// One started once every address was given has none that is not an earlier answer's, until those have expired.
	if err := os.WriteFile(kept, binary.BigEndian.AppendUint32(nil, 32766), 0o600); err != nil {
		t.Fatal(err)
	}
	last := newNames(kept)
	last.now = func() time.Time { return last.since.Add(nameTTL) }
	if addr, room := last.address("last.example"); room {
		t.Fatalf("a forwarder started after every address was given gave %v within an answer's life: want none while an earlier answer may be in use", addr)
	}
	last.now = func() time.Time { return last.since.Add(2 * nameTTL) }
	if _, room := last.address("last.example"); !room {
		t.Fatal("it has no address still, once the earlier answers have expired")
	}
}
