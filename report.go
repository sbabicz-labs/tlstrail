package main

import (
	"fmt"
	"strings"
	"time"
)

const (
	pass    = "pass"
	warn    = "warn"
	fail    = "fail"
	unknown = "unknown"
)

type report struct {
	UI         *uiState  `json:"-"`
	Demo       bool      `json:"demo,omitempty"`
	Version    string    `json:"version"`
	Time       time.Time `json:"time"`
	Mode       string    `json:"mode"`
	Snapshot   string    `json:"policy_snapshot"`
	LogVersion string    `json:"ct_list_version"`
	LogTime    time.Time `json:"ct_list_time"`
	Proofs     bool      `json:"proofs_requested"`
	Status     string    `json:"status"`
	Hops       []hop     `json:"hops"`
}

type hop struct {
	Host         string        `json:"host"`
	Status       string        `json:"status"`
	Addresses    []string      `json:"addresses,omitempty"`
	Remote       string        `json:"remote,omitempty"`
	Interface    string        `json:"capture_interface,omitempty"`
	Packets      []packet      `json:"packets,omitempty"`
	Records      []record      `json:"tls_records,omitempty"`
	SNI          string        `json:"sni,omitempty"`
	TLS          string        `json:"tls,omitempty"`
	Cipher       string        `json:"cipher,omitempty"`
	Group        string        `json:"key_exchange,omitempty"`
	ALPN         string        `json:"alpn,omitempty"`
	Retry        bool          `json:"hello_retry_request,omitempty"`
	HTTP         string        `json:"http,omitempty"`
	HTTPStatus   int           `json:"http_status,omitempty"`
	Redirect     string        `json:"redirect_host,omitempty"`
	Steps        []step        `json:"steps"`
	Certificates []certificate `json:"certificates,omitempty"`
	Wire         []int         `json:"presented_order,omitempty"`
	Paths        []pathCheck   `json:"paths,omitempty"`
	Checks       []check       `json:"checks,omitempty"`
	Findings     []finding     `json:"findings,omitempty"`
	CT           transparency  `json:"transparency"`
}

type step struct {
	Name   string  `json:"name"`
	Status string  `json:"status"`
	Detail string  `json:"detail"`
	Millis float64 `json:"ms"`
}

type check struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Detail string `json:"detail"`
}

type pathCheck struct {
	check
	IDs []int `json:"certificate_ids,omitempty"`
}

type finding struct {
	Status string `json:"status"`
	Code   string `json:"code"`
	Detail string `json:"detail"`
	Cert   int    `json:"certificate_id,omitempty"`
}

func (h *hop) flag(level, code, detail string, cert int) {
	h.Findings = append(h.Findings, finding{level, code, detail, cert})
	if h.Status != fail {
		h.Status = level
	}
}

func (h *hop) record(name, status, detail string, start time.Time) {
	h.Steps = append(h.Steps, step{name, status, detail, float64(time.Since(start).Microseconds()) / 1000})
}

func (r *report) add(h hop) {
	r.Hops = append(r.Hops, h)
	if h.Status == fail || r.Status == "" || r.Status == pass {
		r.Status = h.Status
	}
}

func (h hop) certificate(id int) certificate { return h.Certificates[id-1] }

func (h hop) pathNames(ids []int) string {
	names := make([]string, len(ids))
	for i, id := range ids {
		names[i] = h.certificate(id).Name
	}
	return strings.Join(names, " → ")
}

func (h hop) seconds() string {
	var total float64
	for _, s := range h.Steps {
		total += s.Millis
	}
	if total >= 1000 {
		return fmt.Sprintf("%.2f s", total/1000)
	}
	return fmt.Sprintf("%.0f ms", total)
}
