package main

import (
	"crypto/tls"
	"crypto/x509"
	"testing"
	"time"
)

func TestEMudhra(t *testing.T) {
	p, _ := example(t)
	certs, err := readChain("testdata/emudhra.pem")
	if err != nil {
		t.Fatal(err)
	}
	if len(certs) != 16 {
		t.Fatal("incomplete incident set")
	}
	keys := map[string]int{}
	matches := 0
	for _, c := range certs {
		item := describe(c, 2, "PEM", p.logTime)
		h := hop{Status: pass}
		h.review(c, item, root{}, p.logTime)
		if h.Status != fail || !hasFinding(h, "emudhra_key") {
			t.Errorf("missed %s", c.Subject)
		}
		keys[item.SPKI]++
		if p.blocked(c) {
			matches++
		}
	}
	if len(keys) != 8 || matches != 12 {
		t.Fatalf("%d distinct keys and %d OneCRL matches", len(keys), matches)
	}
	for _, n := range keys {
		if n != 2 {
			t.Fatal("missing direct or cross-signed certificate")
		}
	}
	g3 := p.roots[emsignG3]
	c, err := x509.ParseCertificate(g3.DER)
	if err != nil {
		t.Fatal(err)
	}
	var h hop
	h.review(c, describe(c, 2, "Server", p.logTime), g3, p.logTime)
	if !hasFinding(h, "root_removed") || hasFinding(h, "emudhra_key") {
		t.Error("root removal confused with intermediate key compromise")
	}
}

func TestCutoffs(t *testing.T) {
	p, _ := example(t)
	r := p.roots[emsignG1]
	end := time.Unix(r.SCTNotAfter, 0)
	after := end.Add(time.Second)
	for _, tc := range []struct {
		store       string
		issued, sct time.Time
		want        string
	}{
		{chromeStore, after, end, pass}, {chromeStore, end, after, fail}, {chromeStore, end, time.Time{}, unknown},
		{chromeStore, end, end.Add(time.Millisecond), fail},
		{mozillaStore, end, after, unknown}, {mozillaStore, after, end, fail}, {localStore, after, after, pass},
	} {
		if got, _ := r.evaluate(tc.store, tc.issued, transparency{Earliest: tc.sct}); got != tc.want {
			t.Errorf("%s got %s, want %s", tc.store, got, tc.want)
		}
	}
	ct := transparency{Required: 2, SCTs: []timestamp{
		{Source: "TLS", Time: end, Eligible: true, Operator: "A"},
		{Source: "TLS", Time: after, Eligible: true, Operator: "B"},
	}}
	ct.count()
	if got, _ := r.evaluate(mozillaStore, end, ct); got != fail {
		t.Error("post-cutoff SCT counted")
	}
	ct.SCTs[1].Time = end
	if got, _ := r.evaluate(mozillaStore, end, ct); got != pass {
		t.Error("on-time SCT excluded")
	}
}

func TestPaths(t *testing.T) {
	p, chain := example(t)
	s := tls.ConnectionState{PeerCertificates: chain[:3], HandshakeComplete: true}
	h := hop{Status: pass}
	p.inspect(&h, "example.com", s, p.logTime, p.mozilla)
	if h.Status != pass || len(h.Wire) != 3 || len(h.Certificates) != 4 || len(h.Paths) != 3 {
		t.Fatalf("bad path construction: %+v %+v", h.Paths, h.Findings)
	}
	for _, path := range h.Paths {
		if path.Status != pass || len(path.IDs) != 4 {
			t.Fatalf("unexpected path: %+v", path)
		}
	}
	if h.Certificates[3].Source == "Server" || h.Certificates[3].Role != "Root" {
		t.Error("trust anchor labeled as presented")
	}
	if !h.CT.MeetsPolicy {
		t.Error("two valid embedded SCTs should count")
	}
	if h.Checks[len(h.Checks)-1].Status != unknown {
		t.Error("missing staple treated as positive evidence")
	}
	p.removed = append(p.removed, chain[2])
	p.roots[sum(chain[2].Raw)] = root{RemovedChrome: true}
	h = hop{Status: pass}
	s.PeerCertificates = chain[:2]
	p.inspect(&h, "example.com", s, p.logTime, p.mozilla)
	if h.Status != fail || !hasFinding(h, "root_removed") || h.Certificates[2].Source != "Historical" {
		t.Fatal("did not identify an omitted former signer")
	}
	// A name alone never makes an unrelated certificate a possible historical issuer.
	wrong := *chain[2]
	wrong.PublicKey = chain[0].PublicKey
	p.removed = []*x509.Certificate{&wrong}
	h = hop{Status: pass}
	p.inspect(&h, "example.com", s, p.logTime, p.mozilla)
	if hasFinding(h, "root_removed") {
		t.Fatal("false positive by issuer name")
	}
}
