package main

import (
	"crypto/tls"
	"encoding/binary"
	"net"
	"slices"
	"sync"
	"time"
)

const eventLimit = 256

type record struct {
	Time      time.Time `json:"time"`
	Direction string    `json:"direction"`
	Type      string    `json:"type"`
	Version   string    `json:"legacy_version"`
	Length    int       `json:"length"`
	Offset    int       `json:"stream_offset"`
	Complete  bool      `json:"complete"`
}

// TCP reads can split one TLS record or coalesce several. Retain just header metadata.
type stream struct {
	header                           [5]byte
	used, remaining, position, index int
}

type recordConn struct {
	net.Conn
	mu     sync.Mutex
	tx, rx stream
	events []record
}

func (c *recordConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.observe(&c.rx, "Received", b[:n])
	return n, err
}

func (c *recordConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	c.observe(&c.tx, "Sent", b[:n])
	return n, err
}

func (c *recordConn) snapshot() []record {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.events)
}

func (c *recordConn) observe(s *stream, direction string, b []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for len(b) > 0 {
		if s.remaining == 0 {
			if len(c.events) >= eventLimit {
				return
			}
			n := copy(s.header[s.used:], b)
			s.used += n
			b = b[n:]
			if s.used < 5 {
				return
			}
			s.used = 0
			typ := map[byte]string{20: "Change cipher spec", 21: "Alert", 22: "Handshake", 23: "Encrypted data", 24: "Heartbeat"}[s.header[0]]
			if typ == "" {
				typ = "Unknown content type"
			}
			version := tls.VersionName(binary.BigEndian.Uint16(s.header[1:3]))
			s.remaining = int(binary.BigEndian.Uint16(s.header[3:]))
			s.index = len(c.events)
			c.events = append(c.events, record{time.Now().UTC(), direction, typ, version, 5 + s.remaining, s.position, s.remaining == 0})
			s.position += 5 + s.remaining
		}
		event := &c.events[s.index]
		if len(b) > 0 && s.remaining > 0 && event.Length == 5+s.remaining && event.Offset == 0 && event.Type == "Handshake" {
			if direction == "Sent" && b[0] == 1 {
				event.Type = "ClientHello"
			}
			if direction == "Received" && b[0] == 2 {
				event.Type = "ServerHello"
			}
		}
		n := min(s.remaining, len(b))
		s.remaining -= n
		event.Complete = s.remaining == 0
		b = b[n:]
	}
}
