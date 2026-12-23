//go:build linux || darwin

package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Reserve the socket's ephemeral port before connect so the filter also covers SYN.
func reservePort(socket syscall.RawConn, v6 bool) (uint16, error) {
	var addr syscall.Sockaddr = &syscall.SockaddrInet4{}
	if v6 {
		addr = &syscall.SockaddrInet6{}
	}
	var bindErr error
	err := socket.Control(func(fd uintptr) {
		bindErr = syscall.Bind(int(fd), addr)
		if bindErr == nil {
			addr, bindErr = syscall.Getsockname(int(fd))
		}
	})
	if err != nil || bindErr != nil {
		return 0, errors.Join(err, bindErr)
	}
	switch a := addr.(type) {
	case *syscall.SockaddrInet4:
		return uint16(a.Port), nil
	case *syscall.SockaddrInet6:
		return uint16(a.Port), nil
	}
	return 0, errors.New("unsupported socket family")
}

func startCapture(ctx context.Context, iface, address string, socket syscall.RawConn) (func(*hop), error) {
	if _, err := net.InterfaceByName(iface); err != nil {
		return nil, err
	}
	peer, err := netip.ParseAddrPort(address)
	if err != nil || peer.Addr().Zone() != "" {
		return nil, errors.New("need a numeric TCP peer")
	}
	bin := "/usr/sbin/tcpdump"
	if _, err := os.Stat(bin); err != nil {
		bin = "/usr/bin/tcpdump"
	}
	if _, err := os.Stat(bin); err != nil {
		return nil, errors.New("system tcpdump not found")
	}
	port, err := reservePort(socket, peer.Addr().Is6())
	if err != nil {
		return nil, err
	}
	match := fmt.Sprintf("tcp and ((dst host %[1]s and dst port %[2]d and src port %[3]d) or (src host %[1]s and src port %[2]d and dst port %[3]d))", peer.Addr(), peer.Port(), port)
	cmd := exec.CommandContext(ctx, bin, "-i", iface, "-p", "-nn", "--immediate-mode", "-U", "-c", strconv.Itoa(eventLimit), "-s", "160", "-w", "-", match)
	cmd.Env = []string{"LC_ALL=C", "PATH=/usr/sbin:/usr/bin:/bin"}
	cmd.WaitDelay = time.Second
	var data bytes.Buffer
	cmd.Stdout = &data
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return nil, err
	}
	if err = cmd.Start(); err != nil {
		return nil, err
	}
	scanner := bufio.NewScanner(stderr)
	var message string
	for scanner.Scan() {
		line := scanner.Text()
		if strings.Contains(line, "listening on ") {
			return func(h *hop) {
				_ = cmd.Process.Signal(os.Interrupt)
				var dropped bool
				for scanner.Scan() {
					if strings.Contains(scanner.Text(), "packets dropped by kernel") && !strings.HasPrefix(scanner.Text(), "0 ") {
						dropped = true
					}
				}
				waitErr := cmd.Wait()
				if h == nil {
					return
				}
				frames, err := decodePackets(&data, peer, port)
				h.Packets = frames
				switch {
				case err != nil:
					h.flag(warn, "capture", err.Error(), 0)
				case dropped || waitErr != nil || len(frames) == eventLimit:
					h.flag(warn, "capture_partial", "Capture may be incomplete. The kernel dropped frames, the helper stopped or the 256-frame limit was reached.", 0)
				}
			}, nil
		}
		if message == "" {
			message = line
		}
	}
	_ = cmd.Wait()
	if message == "" {
		message = "tcpdump did not start"
	}
	return nil, errors.New(message)
}
