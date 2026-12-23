package main

import (
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"fmt"
	"html/template"
	"slices"
	"strings"
	"time"
)

//go:embed report.css
var css string

//go:embed report.js
var script string

var helpers = template.FuncMap{
	// Only bundled code is trusted. All trace data goes through html/template escaping.
	"css":     func() template.CSS { return template.CSS(css) },
	"script":  func() template.JS { return template.JS(script) },
	"digest":  func() string { sum := sha256.Sum256([]byte(script)); return base64.StdEncoding.EncodeToString(sum[:]) },
	"elapsed": hop.seconds,
	"cert":    hop.certificate,
	"names":   hop.pathNames,
	"inc":     func(n int) int { return n + 1 },
	"date":    func(d time.Time) string { return d.UTC().Format("02 Jan 2006") },
	"instant": func(d time.Time) string { return d.UTC().Format("02 Jan 2006 · 15:04:05 UTC") },
	"ms": func(v float64) string {
		if v >= 1000 {
			return fmt.Sprintf("%.2f s", v/1000)
		}
		return fmt.Sprintf("%.1f ms", v)
	},
	"label": func(s string) string {
		return map[string]string{pass: "Passed", warn: "Review", fail: "Failed", unknown: "Unknown"}[s]
	},
	"code": func(s string) string { return strings.ReplaceAll(s, "_", " ") },
	"in":   slices.Contains[[]int, int],
	"ratio": func(c certificate, now time.Time) int {
		total := c.NotAfter.Sub(c.NotBefore)
		if total <= 0 {
			return 0
		}
		return max(0, min(100, int(100*float64(now.Sub(c.NotBefore))/float64(total))))
	},
	"proofs": func(r transparency) int {
		n := 0
		for _, s := range r.SCTs {
			if s.Inclusion == "verified" {
				n++
			}
		}
		return n
	},
}

func (h hop) HTTPAttempted() bool {
	return len(h.Steps) > 0 && h.Steps[len(h.Steps)-1].Name == "HTTP"
}

func (h hop) Routes() []pathCheck {
	var routes []pathCheck
	for _, p := range h.Paths {
		if len(p.IDs) > 0 {
			routes = append(routes, p)
		}
	}
	routes = append(routes, pathCheck{check{"Presented order", "", "Order supplied by the peer or PEM file."}, h.Wire})
	var ids []int
	for _, c := range h.Certificates {
		ids = append(ids, c.ID)
	}
	return append(routes, pathCheck{check{"All certificates", "", "Inventory, including alternate and historical issuers."}, ids})
}

func (h hop) Issue(id int) string {
	level := ""
	for _, f := range h.Findings {
		if f.Cert == id && level != fail {
			level = f.Status
		}
	}
	return level
}
