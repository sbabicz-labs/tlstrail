package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/net/idna"
)

func target(input string) (*url.URL, error) {
	if len(input) > 8192 || strings.TrimSpace(input) != input || strings.Contains(input, `\`) {
		return nil, errors.New("invalid HTTPS target")
	}
	if addr, err := netip.ParseAddr(input); err == nil && addr.Is6() {
		input = "[" + input + "]"
	}
	if !strings.Contains(input, "://") {
		input = "https://" + input
	}
	u, err := url.Parse(input)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || strings.HasSuffix(u.Host, ":") || strings.Contains(u.Host, "%") {
		return nil, errors.New("expected an HTTPS URL or hostname without credentials")
	}
	host := strings.TrimSuffix(u.Hostname(), ".")
	if addr, err := netip.ParseAddr(host); err == nil {
		host = addr.String()
	} else {
		host, err = idna.Lookup.ToASCII(host)
		if err != nil || len(host) > 253 || host == "" || strings.Contains(host, "..") || strings.HasPrefix(host, ".") {
			return nil, errors.New("invalid DNS name")
		}
	}
	port := u.Port()
	if port != "" {
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 {
			return nil, errors.New("invalid port")
		}
		port = strconv.Itoa(int(n))
	}
	u.Host = host
	if port != "" && port != "443" {
		u.Host = net.JoinHostPort(host, port)
	} else if strings.Contains(host, ":") {
		u.Host = "[" + host + "]"
	}
	u.Fragment, u.RawFragment = "", ""
	if u.Path == "" {
		u.Path = "/"
	}
	return u, nil
}

type options struct {
	timeout   time.Duration
	redirects int
	proof     bool
	roots     *x509.CertPool
	capture   string
}

func (p *policy) trace(ctx context.Context, u *url.URL, chain []*x509.Certificate, o options) report {
	r := report{Version: version, Time: time.Now().UTC(), Mode: "HTTPS", Snapshot: snapshotDate, LogVersion: p.logVersion, LogTime: p.logTime, Proofs: o.proof}
	if len(chain) > 0 {
		r.Mode = "PEM"
		h := hop{Host: u.Host, Status: pass}
		p.inspect(&h, u.Hostname(), tls.ConnectionState{PeerCertificates: chain}, r.Time, o.roots)
		for i := range h.Certificates {
			if h.Certificates[i].Source == "Server" {
				h.Certificates[i].Source = "PEM"
			}
		}
		h.record("Verify", h.Status, "Saved certificate chain", r.Time)
		r.add(h)
		return r
	}
	seen := map[string]bool{}
	origin := u.Host
	var firstPeer string
	for {
		h := hop{Host: u.Host, Status: pass}
		seen[u.String()] = true
		hopCtx, cancel := context.WithTimeout(ctx, o.timeout)
		allowedPeer := ""
		if u.Host == origin {
			allowedPeer = firstPeer
		}
		h.Interface = o.capture
		next := p.exchange(hopCtx, u, &h, o.roots, len(r.Hops) > 0, allowedPeer)
		cancel()
		if len(r.Hops) == 0 {
			firstPeer = h.Remote
		}
		if next != nil {
			h.Redirect = next.Host
			switch {
			case seen[next.String()]:
				h.flag(warn, "redirect_loop", "Stopped at a repeated URL.", 0)
				next = nil
			case len(r.Hops) >= o.redirects:
				h.flag(warn, "redirect_limit", "Reached the HTTPS redirect limit.", 0)
				next = nil
			case next.Port() != "" && next.Host != origin:
				h.flag(warn, "redirect_port", "Stopped before a new, non-standard HTTPS port.", 0)
				next = nil
			}
		}
		r.add(h)
		if next == nil {
			break
		}
		u = next
	}
	if o.proof {
		proofCtx, cancel := context.WithTimeout(ctx, o.timeout)
		defer cancel()
		var limited sync.Map
		for i := range r.Hops {
			h := &r.Hops[i]
			h.CT.prove(proofCtx, &limited)
			for _, s := range h.CT.SCTs {
				if s.Inclusion == "unconfirmed" {
					h.flag(warn, "ct_inclusion", "Could not confirm log inclusion. See the proof details.", 1)
					if r.Status == pass {
						r.Status = warn
					}
					break
				}
			}
		}
	}
	return r
}

// Check the numeric destination just before connect, including after a DNS change.
func redirectPeer(address, allowed string) error {
	if address == allowed && allowed != "" {
		return nil
	}
	peer, err := netip.ParseAddrPort(address)
	ip := peer.Addr().Unmap()
	if err != nil || !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() ||
		netip.MustParsePrefix("100.64.0.0/10").Contains(ip) || netip.MustParsePrefix("0.0.0.0/8").Contains(ip) {
		return errors.New("redirect to a non-public address blocked")
	}
	return nil
}

type capture struct {
	stop func(*hop)
	err  error
}

func connect(ctx context.Context, u *url.URL, h *hop, redirect bool, allowed string, tap *capture) (net.Conn, error) {
	port := u.Port()
	if port == "" {
		port = "443"
	}
	dialer := net.Dialer{}
	if h.Interface != "" {
		dialer.FallbackDelay = -1
	}
	if redirect || h.Interface != "" {
		dialer.ControlContext = func(_ context.Context, _, address string, socket syscall.RawConn) error {
			if redirect {
				if err := redirectPeer(address, allowed); err != nil {
					return err
				}
			}
			if h.Interface != "" {
				if tap.stop != nil {
					tap.stop(nil)
				}
				tap.stop, tap.err = startCapture(ctx, h.Interface, address, socket)
			}
			return nil
		}
	}
	start := time.Now()
	var dnsError error
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		DNSDone: func(info httptrace.DNSDoneInfo) {
			dnsError = info.Err
			if dnsError != nil {
				h.record("DNS", fail, dnsError.Error(), start)
				return
			}
			for _, a := range info.Addrs {
				h.Addresses = append(h.Addresses, a.String())
			}
			h.record("DNS", pass, fmt.Sprintf("%d addresses", len(h.Addresses)), start)
			start = time.Now()
		},
	})
	if ip, err := netip.ParseAddr(u.Hostname()); err == nil {
		h.Addresses = []string{ip.String()}
		h.record("DNS", pass, "IP literal", start)
		start = time.Now()
	}
	raw, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(u.Hostname(), port))
	if err != nil {
		if dnsError == nil {
			h.record("TCP", fail, err.Error(), start)
		}
		return nil, err
	}
	h.Remote = raw.RemoteAddr().String()
	h.record("TCP", pass, h.Remote, start)
	return raw, nil
}

func (p *policy) exchange(ctx context.Context, u *url.URL, h *hop, roots *x509.CertPool, redirect bool, allowed string) *url.URL {
	var tap capture
	raw, err := connect(ctx, u, h, redirect, allowed, &tap)
	if tap.stop != nil {
		defer tap.stop(h)
	}
	if tap.err != nil {
		// A capture warning affects the report, independently of certificate verification.
		defer h.flag(warn, "capture", tap.err.Error(), 0)
	}
	if err != nil {
		h.flag(fail, "connection", err.Error(), 0)
		return nil
	}
	stream := &recordConn{Conn: raw}
	defer func() { raw.Close(); h.Records = stream.snapshot() }()
	if deadline, ok := ctx.Deadline(); ok {
		_ = raw.SetDeadline(deadline)
	}
	start := time.Now()
	conn := tls.Client(stream, &tls.Config{
		ServerName: u.Hostname(), MinVersion: tls.VersionTLS12,
		RootCAs: roots, NextProtos: []string{"h2", "http/1.1"},
	})
	handshakeErr := conn.HandshakeContext(ctx)
	cs := conn.ConnectionState()
	if cs.Version != 0 {
		h.TLS = tls.VersionName(cs.Version)
	}
	if cs.CipherSuite != 0 {
		h.Cipher = tls.CipherSuiteName(cs.CipherSuite)
	}
	if cs.CurveID != 0 {
		h.Group = cs.CurveID.String()
	}
	h.SNI, h.ALPN, h.Retry = cs.ServerName, cs.NegotiatedProtocol, cs.HelloRetryRequest
	if handshakeErr != nil {
		h.record("TLS", fail, "Handshake rejected", start)
		h.flag(fail, "handshake", handshakeErr.Error(), 0)
		var rejection *tls.CertificateVerificationError
		if errors.As(handshakeErr, &rejection) {
			cs.PeerCertificates = rejection.UnverifiedCertificates
		}
	} else {
		h.record("TLS", pass, h.TLS, start)
	}
	if len(cs.PeerCertificates) > 0 {
		start = time.Now()
		p.inspect(h, u.Hostname(), cs, start.UTC(), roots)
		h.record("Verify", h.Status, fmt.Sprintf("%d checks", len(h.Checks)), start)
	}
	if handshakeErr != nil || h.Status == fail {
		return nil
	}
	start = time.Now()
	resp, err := request(ctx, conn, u)
	if err != nil {
		h.record("HTTP", fail, "HEAD failed", start)
		h.flag(fail, "http", "No HTTP response to HEAD: "+err.Error(), 0)
		return nil
	}
	defer resp.Body.Close()
	h.HTTPStatus, h.HTTP = resp.StatusCode, resp.Proto
	h.record("HTTP", pass, fmt.Sprintf("%s · %d", resp.Proto, resp.StatusCode), start)
	switch resp.StatusCode {
	case 301, 302, 303, 307, 308:
		loc, err := resp.Location()
		if err == nil && loc.Scheme == "https" {
			next, e := target(loc.String())
			if e == nil {
				return next
			}
		}
		h.flag(warn, "redirect_refused", "Missing, malformed, credential-bearing or non-HTTPS redirect. No further request sent.", 0)
	}
	return nil
}

func request(ctx context.Context, conn *tls.Conn, u *url.URL) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, u.String(), nil)
	if err != nil {
		return nil, errors.New("invalid request URL")
	}
	req.Header.Set("User-Agent", "tlstrail/"+version)
	// Reuse exactly the verified connection. A fresh dial could reach another backend.
	tr := &http.Transport{ForceAttemptHTTP2: true, DisableKeepAlives: true, MaxResponseHeaderBytes: 64 << 10,
		DialTLSContext: func(context.Context, string, string) (net.Conn, error) { return conn, nil },
	}
	return tr.RoundTrip(req)
}
