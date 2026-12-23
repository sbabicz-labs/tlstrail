package main

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type transportFunc func(*http.Request) (*http.Response, error)

func (f transportFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestUpdate(t *testing.T) {
	calls := 0
	status := 200
	body := `{"tag_name":"v999.0.0","html_url":"https://untrusted.example/"}`
	old := publicClient.Transport
	t.Cleanup(func() { publicClient.Transport = old })
	publicClient.Transport = transportFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.URL.String() != releaseAPI || r.Method != "GET" || r.Body != nil || r.Header.Get("Authorization") != "" || r.Header.Get("Referer") != "" || r.Header.Get("Cookie") != "" {
			t.Fatal("unexpected release request")
		}
		return &http.Response{StatusCode: status, Header: http.Header{"Location": {"https://untrusted.example/"}}, Body: io.NopCloser(strings.NewReader(body))}, nil
	})
	var out, stderr bytes.Buffer
	if run(t.Context(), []string{"-check-update"}, &out, &stderr) != 0 || !strings.Contains(out.String(), "https://github.com/sbabicz-labs/tlstrail/releases/tag/v999.0.0") || strings.Contains(out.String(), "untrusted") {
		t.Fatal("incorrect release link", out.String(), stderr.String())
	}
	p, _ := example(t)
	dir := t.TempDir()
	host := "127.0.0.1:55555"
	open := func() *dashboard {
		d, err := newDashboard(p, options{}, host, dir)
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	d := open()
	if d.state.AutoCheck || calls != 1 {
		t.Fatal("unexpected startup check")
	}
	action := func(a string) {
		req := httptest.NewRequest("POST", "http://"+host+d.path, strings.NewReader("action="+a))
		req.Header.Set("Origin", "http://"+host)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		d.ServeHTTP(w, req)
		if w.Code != 303 {
			t.Fatal(w.Code)
		}
	}
	action("check-update")
	if d.state.Update.URL == "" || d.state.AutoCheck {
		t.Fatal("incorrect manual update check")
	}
	action("enable-updates")
	if !open().state.AutoCheck || calls != 3 {
		t.Fatal("update setting lost")
	}
	action("disable-updates")
	if open().state.AutoCheck {
		t.Fatal("startup checks still enabled")
	}
	body = `{"tag_name":"v` + version + `"}`
	if u := checkUpdate(t.Context()); u.Failed || u.URL != "" {
		t.Fatal("same version announced")
	}
	for _, body = range []string{`{"tag_name":"v999"}`, `{"tag_name":"v999.1.0","draft":true}`, `{"tag_name":"v999.1.0","prerelease":true}`, `{"tag_name":"v999.1.1-rc.1"}`, `{"tag_name":"../main"}`, `{"tag_name":"v999.0.0"}` + strings.Repeat(" ", 256<<10)} {
		if u := checkUpdate(t.Context()); !u.Failed || u.URL != "" {
			t.Fatal("invalid update accepted")
		}
	}
	for _, status = range []int{302, 403, 404, 429, 500} {
		before := calls
		if u := checkUpdate(t.Context()); !u.Failed || calls != before+1 {
			t.Fatal("followed redirect or failed open", status)
		}
	}
}
