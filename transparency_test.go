package main

import (
	"bytes"
	"context"
	"crypto/x509"
	"os"
	"testing"
	"time"
)

func example(t *testing.T) (*policy, []*x509.Certificate) {
	t.Helper()
	p, err := loadPolicy()
	if err != nil {
		t.Fatal(err)
	}
	chain, err := readChain("testdata/example.pem")
	if err != nil {
		t.Fatal(err)
	}
	return p, chain
}

func TestSCTSignatures(t *testing.T) {
	p, chain := example(t)
	leaf := chain[0]
	r := p.transparency(leaf, chain[1], nil, p.logTime)
	if r.Verified != 2 || !r.MeetsPolicy || r.Operators != 2 {
		t.Fatalf("SCTs: %+v", r)
	}
	if r = p.transparency(leaf, nil, nil, p.logTime); r.Verified != 0 || r.MeetsPolicy {
		t.Fatal("missing issuer accepted")
	}
	if r = p.transparency(leaf, chain[2], nil, p.logTime); r.Verified != 0 || r.MeetsPolicy {
		t.Fatal("wrong issuer accepted")
	}
	tampered := bytes.Clone(leaf.Raw)
	for _, e := range leaf.Extensions {
		if e.Id.String() == oidSCT {
			tampered[bytes.Index(tampered, e.Value)+len(e.Value)-1] ^= 1
		}
	}
	bad, err := x509.ParseCertificate(tampered)
	if err != nil {
		t.Fatal(err)
	}
	if r = p.transparency(bad, chain[1], nil, p.logTime); r.MeetsPolicy || r.Verified != 1 {
		t.Fatalf("altered signature: %+v", r)
	}
}

func TestLiveProof(t *testing.T) {
	if os.Getenv("TLSTRAIL_LIVE") != "1" {
		t.Skip("requires public CT logs")
	}
	p, chain := example(t)
	r := p.transparency(chain[0], chain[1], nil, p.logTime)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	r.prove(ctx)
	for _, s := range r.SCTs {
		t.Log(s.Log, s.State, s.Inclusion, s.ProofDetail)
		if s.Inclusion != "verified" {
			t.Fail()
		}
	}
}

func TestLeafIndex(t *testing.T) {
	if i, err := leafIndex([]byte{0, 0, 5, 1, 0, 0, 0, 1}); err != nil || i != 1<<32+1 {
		t.Fatal(i, err)
	}
	for _, raw := range [][]byte{nil, {0, 0, 4, 0, 0, 0, 1}, {0, 0, 5, 0}, {0, 0, 5, 0, 0, 0, 0, 1, 0, 0, 5, 0, 0, 0, 0, 2}} {
		if _, err := leafIndex(raw); err == nil {
			t.Fatal("invalid leaf index accepted")
		}
	}
}
