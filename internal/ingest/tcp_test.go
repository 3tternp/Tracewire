package ingest

import (
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestFraming(t *testing.T) {
	collect := func(in string) []string {
		var got []string
		ReadFrames(strings.NewReader(in), func(l string) { got = append(got, l) })
		return got
	}
	nl := collect("<34>Mar  1 10:00:00 a sshd: one\r\n\n<34>Mar  1 10:00:01 a sshd: two\nlast without newline")
	if len(nl) != 3 || nl[1] != "<34>Mar  1 10:00:01 a sshd: two" || nl[2] != "last without newline" {
		t.Fatalf("newline framing: %q", nl)
	}
	m1, m2 := "<34>Mar  1 10:00:00 a x: has\nnewline inside", "<13>second"
	oc := collect(strconv.Itoa(len(m1)) + " " + m1 + strconv.Itoa(len(m2)) + " " + m2)
	if len(oc) != 2 || oc[0] != m1 || oc[1] != m2 {
		t.Fatalf("octet counting: %q", oc)
	}
	// a line that merely starts with a number is not a frame length
	if got := collect("404 not found at /x\n"); len(got) != 1 || got[0] != "404 not found at /x" {
		t.Fatalf("number-leading line: %q", got)
	}
}

func TestServeTCPAndUDP(t *testing.T) {
	var mu sync.Mutex
	var got []string
	h := func(l string) { mu.Lock(); got = append(got, l); mu.Unlock() }
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go ServeTCP(ln, h)
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	go ServeUDP(pc, h)
	c, _ := net.Dial("tcp", ln.Addr().String())
	c.Write([]byte("tcp one\ntcp two\n"))
	c.Close()
	u, _ := net.Dial("udp", pc.LocalAddr().String())
	u.Write([]byte("udp one"))
	u.Close()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(got)
		mu.Unlock()
		if n == 3 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("got %q", got)
}
