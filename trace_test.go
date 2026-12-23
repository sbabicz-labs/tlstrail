package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestTarget(t *testing.T) {
	valid := map[string]string{
		"Example.COM": "https://example.com/",
		"https://bücher.example:443/path?key=123#frag": "https://xn--bcher-kva.example/path?key=123",
		"[::1]:9443":             "https://[::1]:9443/",
		"2001:db8::1":            "https://[2001:db8::1]/",
		"127.0.0.1":              "https://127.0.0.1/",
		"example.com.:8443/test": "https://example.com:8443/test",
	}
	for s, want := range valid {
		u, err := target(s)
		if err != nil || u.String() != want {
			t.Errorf("%q got %v, %v", s, u, err)
		}
	}
	for _, s := range []string{"", "http://example.com", "ssh://example.com", "https://user:secret@example.com", "a:0", "host:", "host:65536", "https:///", " https://a", "[fe80::1%25en0]", "a..b", "bad host", "bad\nhost", "a\\b"} {
		if _, err := target(s); err == nil {
			t.Errorf("accepted %q", s)
		}
	}
	for _, s := range []string{"127.0.0.1:443", "[::1]:443", "[::ffff:127.0.0.1]:443", "[fd12::2]:443", "10.0.0.1:443", "192.168.0.2:443", "100.64.0.10:443", "169.254.169.254:443", "0.0.0.1:443"} {
		if redirectPeer(s, "") == nil {
			t.Errorf("followed %s", s)
		}
	}
	if redirectPeer("1.1.1.1:443", "") != nil || redirectPeer("[::1]:443", "[::1]:443") != nil {
		t.Fatal("allowed peer blocked")
	}
}

func hasFinding(h hop, code string) bool {
	for _, f := range h.Findings {
		if f.Code == code {
			return true
		}
	}
	return false
}

func TestTrace(t *testing.T) {
	p, _ := example(t)
	var calls atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method != "HEAD" || r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "" || r.Referer() != "" {
			t.Error("unexpected request")
		}
		switch r.URL.Path {
		case "/start":
			w.Header().Set("Set-Cookie", "token=private")
			http.Redirect(w, r, "/done?hidden=second-secret", 302)
		case "/loop":
			http.Redirect(w, r, "/loop", 307)
		case "/http":
			http.Redirect(w, r, "http://127.0.0.1/fail", 301)
		case "/private":
			http.Redirect(w, r, "https://127.0.0.1:9443/", 302)
		case "/user":
			http.Redirect(w, r, "https://someone:password@example.com/", 302)
		default:
			w.WriteHeader(204)
		}
	}))
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	o := options{timeout: 3 * time.Second, roots: roots, redirects: 3}
	trace := func(path string) report {
		u, err := target(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		return p.trace(t.Context(), u, nil, o)
	}
	r := trace("/start?api=first-secret")
	if len(r.Hops) != 2 || r.Hops[0].HTTPStatus != 302 || r.Hops[1].HTTPStatus != 204 || r.Hops[1].ALPN != "h2" || calls.Load() != 2 {
		t.Fatalf("redirect failed: %+v", r.Hops[0].Findings)
	}
	raw, _ := json.Marshal(r)
	if bytes.Contains(raw, []byte("secret")) || bytes.Contains(raw, []byte("/done")) {
		t.Fatal("leaked request data")
	}
	if r.Status != warn || !hasFinding(r.Hops[0], "trust_difference") || len(r.Hops[0].Steps) != 5 {
		t.Fatal("private trust difference or timeline missing")
	}
	rendered, err := r.writeHTML(filepath.Join(t.TempDir(), "trace.html"))
	if err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(rendered)
	if !bytes.Contains(data, []byte("Hop 2 of 2")) || bytes.Contains(data, []byte("secret")) {
		t.Fatal("incorrect redirect report")
	}
	for path, code := range map[string]string{"/loop": "redirect_loop", "/http": "redirect_refused", "/user": "redirect_refused", "/private": "redirect_port"} {
		got := trace(path)
		if len(got.Hops) != 1 || !hasFinding(got.Hops[0], code) {
			t.Errorf("%s: %+v", path, got.Hops[0].Findings)
		}
	}
	o.redirects = 0
	if !hasFinding(trace("/start").Hops[0], "redirect_limit") {
		t.Fatal("ignored redirect limit")
	}
	o.capture = "invalid/interface"
	fallback := trace("/done").Hops[0]
	if fallback.HTTPStatus != 204 || !hasFinding(fallback, "capture") || len(fallback.Packets) != 0 || len(fallback.Records) < 2 || fallback.Records[0].Type != "ClientHello" {
		t.Fatal("failed capture should retain genuine TLS events")
	}
	o.capture = ""
	o.roots = x509.NewCertPool()
	before := calls.Load()
	rejected := trace("/start")
	if rejected.Status != fail || rejected.Hops[0].HTTPAttempted() || len(rejected.Hops[0].Certificates) == 0 || !hasFinding(rejected.Hops[0], "local_trust") || before != calls.Load() {
		t.Fatal("untrusted HTTPS request was sent or rejected chain lost")
	}
}

func TestHTTPAfterVerification(t *testing.T) {
	p, _ := example(t)
	for _, protocol := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
		for _, h2 := range []bool{false, true} {
			for _, badStaple := range []bool{false, true} {
				var calls atomic.Int32
				srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					calls.Add(1)
					w.WriteHeader(http.StatusMethodNotAllowed)
				}))
				srv.Config.ErrorLog = log.New(io.Discard, "", 0)
				srv.EnableHTTP2 = h2
				srv.TLS = &tls.Config{MaxVersion: protocol, MinVersion: protocol}
				srv.StartTLS()
				if badStaple {
					srv.TLS.Certificates[0].OCSPStaple = []byte("invalid")
				}
				roots := x509.NewCertPool()
				roots.AddCert(srv.Certificate())
				u, _ := target(srv.URL)
				h := p.trace(t.Context(), u, nil, options{timeout: 3 * time.Second, roots: roots}).Hops[0]
				srv.Close()
				if h.TLS != tls.VersionName(protocol) || len(h.Records) < 2 || h.Records[1].Type != "ServerHello" {
					t.Fatal("missing handshake evidence", h.TLS)
				}
				if badStaple {
					if calls.Load() != 0 || h.HTTPAttempted() || !hasFinding(h, "ocsp") || h.Status != fail {
						t.Fatal("invalid staple did not stop HTTP", h.TLS, h2)
					}
				} else if calls.Load() != 1 || !h.HTTPAttempted() || h.HTTPStatus != 405 || (h.HTTP == "HTTP/2.0") != h2 {
					t.Fatal("wrong HTTP result", h.TLS, h.HTTP, h.HTTPStatus)
				}
			}
		}
	}
}

func TestCLI(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "trace.html")
	var out, stderr bytes.Buffer
	runCLI := func(args ...string) int {
		out.Reset()
		stderr.Reset()
		return run(t.Context(), args, &out, &stderr)
	}
	if code := runCLI("-chain", "testdata/example.pem", "-json", "-html", path, "unrelated.invalid"); code != 1 {
		t.Fatal(code, stderr.String())
	}
	var r report
	if err := json.Unmarshal(out.Bytes(), &r); err != nil || r.Mode != "PEM" || !hasFinding(r.Hops[0], "hostname") {
		t.Fatal("expected mismatch report", err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm()&0077 != 0 {
		t.Fatal("expected private output", err)
	}
	original, _ := os.ReadFile(path)
	if code := runCLI("-chain", "testdata/example.pem", "-html", path, "example.com"); code != 2 {
		t.Fatal("overwrote report")
	}
	again, _ := os.ReadFile(path)
	if !bytes.Equal(original, again) {
		t.Fatal("changed an existing file")
	}
	for _, args := range [][]string{nil, {"-timeout", "0", "example.com"}, {"-redirects", "12", "example.com"}, {"http://user:password@example.com"}, {"-chain", path, "example.com"}, {"-proof", "-chain", "testdata/example.pem", "example.com"}} {
		if runCLI(args...) != 2 || strings.Contains(stderr.String(), "password") {
			t.Errorf("bad invocation: %q", args)
		}
	}
	if runCLI("-version") != 0 || !strings.Contains(out.String(), version) || runCLI("-help") != 0 {
		t.Fatal("version or help failed")
	}
}

func TestDisplayEscaping(t *testing.T) {
	v := "</script><img src=x onerror=alert(1)>"
	h := hop{Host: "example.com", Status: fail, Certificates: []certificate{{ID: 1, Name: v, Role: "Leaf", Subject: v, Extensions: []extension{{Name: v, Values: []string{v}}}}}, Wire: []int{1}}
	h.flag(fail, "bad", v, 1)
	r := report{Hops: []hop{h}}
	file, err := r.writeHTML(filepath.Join(t.TempDir(), "report.html"))
	if err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(file)
	if bytes.Contains(data, []byte(v)) || !bytes.Contains(data, []byte("&lt;img")) || bytes.Count(data, []byte("<script>")) != 1 || !bytes.Contains(data, []byte("default-src 'none'")) {
		t.Fatal("unsafe HTML")
	}
	if strings.ContainsAny(printable("\033[1m\n\u202E"), "\033\n\u202E") {
		t.Fatal("terminal escape")
	}
}

func TestCanceled(t *testing.T) {
	p, _ := example(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	u, _ := target("127.0.0.1")
	r := p.trace(ctx, u, nil, options{timeout: time.Second})
	if r.Status != fail || !hasFinding(r.Hops[0], "connection") {
		t.Fatal("ignored cancellation")
	}
}
