package main

import (
	"context"
	"crypto/rand"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sync"
	"time"
)

//go:embed data/demo.json
var demoData []byte

type uiState struct {
	Interfaces  []string
	Capture     string
	Proof       bool
	DemoEnabled bool
	AutoCheck   bool
	Update      updateInfo
	Message     string
}

type dashboard struct {
	mu                       sync.Mutex
	host, path, marker, auto string
	policy                   *policy
	opts                     options
	state                    uiState
	last                     report
}

func newDashboard(p *policy, o options, host, dir string) (*dashboard, error) {
	d := &dashboard{host: host, path: "/" + rand.Text() + "/", marker: filepath.Join(dir, "tlstrail", "no-demo"), policy: p, opts: o,
		auto: filepath.Join(dir, "tlstrail", "check-updates"), state: uiState{Capture: o.capture, Proof: o.proof}}
	if _, err := os.Stat(d.auto); err == nil {
		d.state.AutoCheck = true
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if runtime.GOOS == "linux" || runtime.GOOS == "darwin" {
		ifaces, err := net.Interfaces()
		if err != nil {
			return nil, err
		}
		for _, iface := range ifaces {
			if iface.Flags&net.FlagUp != 0 {
				d.state.Interfaces = append(d.state.Interfaces, iface.Name)
			}
		}
	}
	if _, err := os.Stat(d.marker); errors.Is(err, os.ErrNotExist) {
		if err := json.Unmarshal(demoData, &d.last); err != nil {
			return nil, err
		}
		d.state.DemoEnabled, d.last.Demo = true, true
	} else if err != nil {
		return nil, err
	}
	return d, nil
}

func setMarker(path string, enable bool) error {
	if !enable {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	if f != nil {
		return f.Close()
	}
	return nil
}

func (d *dashboard) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "same-origin")
	w.Header().Set("Content-Security-Policy", "frame-ancestors 'none'")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
	if r.Host != d.host || r.URL.Path != d.path {
		http.NotFound(w, r)
		return
	}
	if !d.mu.TryLock() {
		http.Error(w, "Another trace is running. Try again when it finishes.", http.StatusConflict)
		return
	}
	defer d.mu.Unlock()
	switch r.Method {
	case "POST":
		if r.Header.Get("Origin") != "http://"+d.host {
			http.Error(w, "Invalid origin", 403)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 32<<10)
		if err := r.ParseForm(); err != nil {
			http.Error(w, "Invalid form", 400)
			return
		}
		d.state.Message = ""
		switch r.PostForm.Get("action") {
		case "remove-demo":
			if err := setMarker(d.marker, true); err != nil {
				d.state.Message = "Cannot save the demo preference. Check the user configuration directory."
				break
			}
			if d.last.Demo {
				d.last = report{}
			}
			d.state.DemoEnabled = false
		case "check-update":
			d.state.Update = checkUpdate(r.Context())
		case "enable-updates", "disable-updates":
			enable := r.PostForm.Get("action") == "enable-updates"
			if err := setMarker(d.auto, enable); err != nil {
				d.state.Message = "Cannot save the update preference. Check the user configuration directory."
				break
			}
			d.state.AutoCheck = enable
			if enable {
				d.state.Update = checkUpdate(r.Context())
			} else {
				d.state.Update = updateInfo{Text: "Startup update checks are off."}
			}
		case "trace":
			u, err := target(r.PostForm.Get("target"))
			if err != nil {
				d.state.Message = err.Error()
				break
			}
			iface := r.PostForm.Get("capture")
			if iface != "" && !slices.Contains(d.state.Interfaces, iface) {
				http.Error(w, "Invalid network interface", 400)
				return
			}
			d.opts.capture, d.opts.proof = iface, r.PostForm.Get("proof") == "on"
			d.state.Capture, d.state.Proof = d.opts.capture, d.opts.proof
			d.last = d.policy.trace(r.Context(), u, nil, d.opts)
		default:
			http.Error(w, "Invalid action", 400)
			return
		}
		http.Redirect(w, r, d.path, http.StatusSeeOther)
	case "GET":
		view := d.last
		format := r.URL.Query().Get("download")
		if format != "" {
			if len(view.Hops) == 0 || (format != "html" && format != "json") {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Disposition", `attachment; filename="tlstrail.`+format+`"`)
			if format == "json" {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(view)
				return
			}
		} else {
			view.UI = &d.state
			view.Version, view.Snapshot, view.LogVersion = version, snapshotDate, d.policy.logVersion
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if err := reportTemplate.Execute(w, view); err != nil {
			http.Error(w, "Report rendering failed", 500)
		}
	default:
		http.Error(w, "Use GET or POST", 405)
	}
}

func serve(ctx context.Context, p *policy, o options, out io.Writer) error {
	dir, err := os.UserConfigDir()
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer ln.Close()
	d, err := newDashboard(p, o, ln.Addr().String(), dir)
	if err != nil {
		return err
	}
	if d.state.AutoCheck {
		d.state.Update = checkUpdate(ctx)
	}
	srv := &http.Server{Handler: http.NewCrossOriginProtection().Handler(d), ReadTimeout: 10 * time.Second, IdleTimeout: time.Minute, MaxHeaderBytes: 16 << 10}
	stop := context.AfterFunc(ctx, func() { _ = srv.Close() })
	defer stop()
	fmt.Fprintf(out, "Open http://%s%s\nKeep this session link private. Press Ctrl+C to stop.\n", d.host, d.path)
	if err := srv.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
