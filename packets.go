package main

import (
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
)

type packet struct {
	Time        time.Time `json:"time"`
	Direction   string    `json:"direction"`
	Source      string    `json:"source"`
	Destination string    `json:"destination"`
	Flags       string    `json:"tcp_flags"`
	Length      int       `json:"frame_bytes"`
	Payload     int       `json:"tcp_payload_bytes"`
	Seq         uint32    `json:"sequence"`
	Ack         uint32    `json:"acknowledgment"`
	Window      uint16    `json:"window"`
	TTL         uint8     `json:"ttl_or_hop_limit"`
}

func decodePackets(r io.Reader, peer netip.AddrPort, localPort uint16) ([]packet, error) {
	reader, err := pcapgo.NewReader(r)
	if err != nil {
		return nil, err
	}
	if reader.Snaplen() > 512 {
		return nil, errors.New("unexpected capture length")
	}
	var packets []packet
	for len(packets) < eventLimit {
		data, meta, err := reader.ZeroCopyReadPacketData()
		if err == io.EOF {
			break
		}
		if err != nil {
			return packets, err
		}
		p := gopacket.NewPacket(data, reader.LinkType(), gopacket.DecodeOptions{Lazy: true, NoCopy: true})
		tcp, ok := p.TransportLayer().(*layers.TCP)
		if !ok {
			continue
		}
		var src, dst net.IP
		var ttl uint8
		var size int
		switch ip := p.NetworkLayer().(type) {
		case *layers.IPv4:
			src, dst, ttl = ip.SrcIP, ip.DstIP, ip.TTL
			size = int(ip.Length) - int(ip.IHL)*4
		case *layers.IPv6:
			src, dst, ttl = ip.SrcIP, ip.DstIP, ip.HopLimit
			size = int(ip.Length)
			afterIP := false
			for _, layer := range p.Layers() {
				if layer == tcp {
					break
				}
				if layer == ip {
					afterIP = true
					continue
				}
				if afterIP {
					size -= len(layer.LayerContents())
				}
			}
		default:
			continue
		}
		from, _ := netip.AddrFromSlice(src)
		to, _ := netip.AddrFromSlice(dst)
		a := netip.AddrPortFrom(from.Unmap(), uint16(tcp.SrcPort))
		b := netip.AddrPortFrom(to.Unmap(), uint16(tcp.DstPort))
		direction := "Sent"
		switch {
		case a == peer && b.Port() == localPort:
			direction = "Received"
		case b == peer && a.Port() == localPort:
		default:
			continue
		}
		var bits []string
		for i, set := range []bool{tcp.SYN, tcp.ACK, tcp.PSH, tcp.FIN, tcp.RST, tcp.URG, tcp.ECE, tcp.CWR, tcp.NS} {
			if set {
				bits = append(bits, []string{"SYN", "ACK", "PSH", "FIN", "RST", "URG", "ECE", "CWR", "NS"}[i])
			}
		}
		payload := size - int(tcp.DataOffset)*4
		if payload < 0 {
			continue
		}
		packets = append(packets, packet{meta.Timestamp.UTC(), direction, a.String(), b.String(), strings.Join(bits, " "), meta.Length, payload, tcp.Seq, tcp.Ack, tcp.Window, ttl})
	}
	if len(packets) == 0 {
		return nil, errors.New("no matching TCP frames, check the interface or link type")
	}
	return packets, nil
}
