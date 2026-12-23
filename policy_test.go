package main

import (
	"crypto/x509"
	"testing"
	"time"
)

func TestPolicy(t *testing.T) {
	p, err := loadPolicy()
	if err != nil {
		t.Fatal(err)
	}
	if len(p.roots) != 150 || len(p.logs) != 88 || len(p.blockedKey) != 9 || len(p.blockedSerial) != 394 {
		t.Fatalf("unexpected store counts: %d %d %d %d", len(p.roots), len(p.logs), len(p.blockedKey), len(p.blockedSerial))
	}
	g3 := p.roots[emsignG3]
	if !g3.RemovedChrome || !g3.RemovedMozilla || g3.Chrome || g3.Mozilla {
		t.Fatal("G3 must only be historical")
	}
	c, err := x509.ParseCertificate(g3.DER)
	if err != nil {
		t.Fatal(err)
	}
	for _, pool := range []*x509.CertPool{p.chrome, p.mozilla} {
		if _, err := c.Verify(x509.VerifyOptions{Roots: pool, CurrentTime: p.logTime}); err == nil {
			t.Fatal("historical root trusted")
		}
	}
	g1 := p.roots[emsignG1]
	end := time.Date(2026, 11, 16, 23, 59, 59, 0, time.UTC).Unix()
	if !g1.Chrome || !g1.Mozilla || g1.SCTNotAfter != end || g1.DistrustAfter != end {
		t.Fatal("G1 cutoff lost")
	}
}
