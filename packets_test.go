package main

import (
	"bytes"
	"encoding/json"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
)

func TestRecordBoundaries(t *testing.T) {
	var c recordConn
	c.observe(&c.tx, "Sent", []byte{22, 3})
	c.observe(&c.rx, "Received", []byte{22, 3, 3, 0, 1, 2})
	c.observe(&c.tx, "Sent", []byte{1, 0, 2})
	c.observe(&c.tx, "Sent", []byte{1, 0, 23, 3, 3, 0, 3, 42})
	s := c.snapshot()
	if len(s) != 3 || s[0].Type != "ServerHello" || s[1].Type != "ClientHello" || s[1].Length != 7 || !s[1].Complete || s[2].Offset != 7 || s[2].Complete {
		t.Fatalf("bad record headers: %+v", s)
	}
	c.observe(&c.tx, "Sent", []byte{1, 2})
	if s[2].Complete || !c.snapshot()[2].Complete {
		t.Fatal("snapshot was mutated or missing completion")
	}
	c.observe(&c.tx, "Sent", bytes.Repeat([]byte{23, 3, 3, 0, 0}, eventLimit))
	if len(c.snapshot()) != eventLimit {
		t.Fatal("record bound ignored")
	}
}

func TestCapture(t *testing.T) {
	for _, ip := range []string{"192.0.2.24", "2001:db8::24"} {
		peer := netip.AddrPortFrom(netip.MustParseAddr(ip), 443)
		var b bytes.Buffer
		w := pcapgo.NewWriter(&b)
		if err := w.WriteFileHeader(160, layers.LinkTypeEthernet); err != nil {
			t.Fatal(err)
		}
		write := func(received bool, port uint16) {
			t.Helper()
			eth := &layers.Ethernet{SrcMAC: net.HardwareAddr{0, 1, 2, 3, 4, 5}, DstMAC: net.HardwareAddr{6, 7, 8, 9, 10, 11}}
			tcp := &layers.TCP{SrcPort: layers.TCPPort(port), DstPort: 443, Seq: 123, Ack: 456, Window: 65535, SYN: !received, ACK: received}
			dst := net.ParseIP(ip)
			src := net.ParseIP("192.0.2.1")
			if peer.Addr().Is6() {
				src = net.ParseIP("2001:db8::1")
			}
			if received {
				src, dst = dst, src
				tcp.SrcPort, tcp.DstPort = tcp.DstPort, tcp.SrcPort
			}
			var network gopacket.SerializableLayer
			if peer.Addr().Is6() {
				eth.EthernetType = layers.EthernetTypeIPv6
				network = &layers.IPv6{Version: 6, SrcIP: src, DstIP: dst, HopLimit: 64, NextHeader: layers.IPProtocolTCP}
			} else {
				eth.EthernetType = layers.EthernetTypeIPv4
				network = &layers.IPv4{Version: 4, SrcIP: src, DstIP: dst, TTL: 64, Protocol: layers.IPProtocolTCP}
			}
			frame := gopacket.NewSerializeBuffer()
			if err := gopacket.SerializeLayers(frame, gopacket.SerializeOptions{FixLengths: true}, eth, network, tcp, gopacket.Payload(bytes.Repeat([]byte("secret"), 40))); err != nil {
				t.Fatal(err)
			}
			if err := w.WritePacket(gopacket.CaptureInfo{Timestamp: time.Unix(123, 0), Length: len(frame.Bytes()), CaptureLength: 160}, frame.Bytes()[:160]); err != nil {
				t.Fatal(err)
			}
		}
		write(false, 50000)
		write(true, 50001)
		write(true, 50000)
		got, err := decodePackets(&b, peer, 50000)
		if err != nil || len(got) != 2 || got[0].Direction != "Sent" || got[0].Flags != "SYN" || got[1].Source != peer.String() || got[1].Direction != "Received" || got[1].Flags != "ACK" || got[1].TTL != 64 || got[1].Payload != 240 || got[1].Seq != 123 || got[1].Ack != 456 {
			t.Fatalf("capture filter/headers: %+v %v", got, err)
		}
		data, _ := json.Marshal(got)
		if bytes.Contains(data, []byte("secret")) {
			t.Fatal("payload retained")
		}
	}
	if _, err := decodePackets(bytes.NewReader(nil), netip.AddrPort{}, 0); err == nil {
		t.Fatal("bad pcap accepted")
	}
}
