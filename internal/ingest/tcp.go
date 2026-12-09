package ingest

import (
	"bufio"
	"io"
	"net"
	"strconv"
	"strings"
)

const maxLine = 256 << 10

// ServeTCP accepts syslog-style connections and calls handle for every line.
// Framing is detected per connection: newline-delimited lines, or RFC 6587
// octet-counting ("123 <34>Mar 1 ..."), which rsyslog and syslog-ng can send.
func ServeTCP(ln net.Listener, handle func(line string)) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			ReadFrames(c, handle)
		}()
	}
}

// ReadFrames reads syslog frames from r until it ends.
func ReadFrames(r io.Reader, handle func(line string)) {
	br := bufio.NewReaderSize(r, 64<<10)
	for {
		head, err := br.Peek(1)
		if err != nil {
			return
		}
		if head[0] >= '1' && head[0] <= '9' {
			// octet counting if the line starts with "<digits><space>" and then "<" (a PRI) or a header
			peek, _ := br.Peek(9)
			// RFC 6587 frames carry a syslog message, which starts with a "<PRI>"
			if i := strings.IndexByte(string(peek), ' '); i > 0 && i < 8 && len(peek) > i+1 && peek[i+1] == '<' {
				if n, err := strconv.Atoi(string(peek[:i])); err == nil && n > 0 && n <= maxLine {
					br.Discard(i + 1)
					buf := make([]byte, n)
					if _, err := io.ReadFull(br, buf); err != nil {
						if len(buf) > 0 {
							handle(string(buf))
						}
						return
					}
					handle(string(buf))
					continue
				}
			}
		}
		line, err := br.ReadString('\n')
		if len(line) > maxLine {
			line = line[:maxLine]
		}
		if l := strings.TrimRight(line, "\r\n"); l != "" {
			handle(l)
		}
		if err != nil {
			return
		}
	}
}

// ServeUDP reads datagrams (one message each) until the connection closes.
func ServeUDP(pc net.PacketConn, handle func(line string)) {
	buf := make([]byte, 65535)
	for {
		n, _, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		for _, l := range strings.Split(strings.TrimRight(string(buf[:n]), "\r\n"), "\n") { // some senders batch lines
			if l = strings.TrimRight(l, "\r"); l != "" {
				handle(l)
			}
		}
	}
}
