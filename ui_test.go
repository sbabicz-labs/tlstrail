package main

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
)

func TestDashboard(t *testing.T) {
	p, _ := example(t)
	dir := t.TempDir()
	d, err := newDashboard(p, options{timeout: 3 * time.Second}, "127.0.0.1:50001", dir)
	if err != nil {
		t.Fatal(err)
	}
	origin := "http://" + d.host
	request := func(method, path, source, body string, status int) string {
		t.Helper()
		r := httptest.NewRequest(method, origin+path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Origin", source)
		w := httptest.NewRecorder()
		http.NewCrossOriginProtection().Handler(d).ServeHTTP(w, r)
		if w.Code != status || w.Header().Get("Cache-Control") != "no-store" && w.Code != 403 {
			t.Fatalf("got %d, want %d, headers %v", w.Code, status, w.Header())
		}
		return w.Body.String()
	}
	request("GET", "/", "", "", 404)
	request("GET", d.path+"?action=remove-demo", "", "", 200)
	for _, source := range []string{"", "null", "https://elsewhere.example"} {
		request("POST", d.path, source, "action=remove-demo", 403)
	}
	request("POST", d.path, origin, "action=trace&target=example.com&capture=invalid%2Finterface", 400)
	if !d.last.Demo || len(d.last.Hops) != 1 || len(d.last.Hops[0].Packets) == 0 || len(d.last.Hops[0].Records) == 0 {
		t.Fatal("missing recorded packet demo")
	}
	request("POST", d.path, origin, "action=remove-demo", 303)
	page := request("GET", d.path, "", "", 200)
	if strings.Contains(page, "example.com") || d.state.DemoEnabled || len(d.last.Hops) > 0 {
		t.Fatal("demo remained after removal")
	}
	request("GET", d.path+"?download=json", "", "", 404)
	if b, err := os.ReadFile(d.marker); err != nil || len(b) > 0 {
		t.Fatal("expected an empty preference marker", err)
	}
	d, err = newDashboard(p, d.opts, d.host, dir)
	if err != nil || d.state.DemoEnabled || len(d.last.Hops) > 0 {
		t.Fatal("demo returned on restart", err)
	}

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
	defer srv.Close()
	d.opts.roots = x509.NewCertPool()
	d.opts.roots.AddCert(srv.Certificate())
	request("POST", d.path, origin, "action=trace&target="+url.QueryEscape(srv.URL+"/private-path?secret=42"), 303)
	request("POST", d.path, origin, "action=remove-demo", 303)
	for _, format := range []string{"html", "json"} {
		body := request("GET", d.path+"?download="+format, "", "", 200)
		if strings.Contains(body, d.path) || strings.Contains(body, "private-path") || strings.Contains(body, "secret=42") || strings.Contains(body, "Remove demo data") || !strings.Contains(body, "127.0.0.1") {
			t.Errorf("unsafe or empty %s export", format)
		}
		if format == "json" {
			var r report
			if err := json.Unmarshal([]byte(body), &r); err != nil || r.Demo || len(r.Hops) != 1 || r.Hops[0].HTTPStatus != 204 {
				t.Fatal("live trace lost", err)
			}
		}
	}
}

func TestDashboardHost(t *testing.T) {
	d := dashboard{host: "127.0.0.1:50001", path: "/private/"}
	w := httptest.NewRecorder()
	d.ServeHTTP(w, httptest.NewRequest("GET", "http://other.example/private/", bytes.NewReader(nil)))
	if w.Code != 404 {
		t.Fatal("incorrect host accepted")
	}
}
