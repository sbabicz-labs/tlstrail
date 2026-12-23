package main

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"io"
	"net/http"
	"os"
	"sync"
	"testing"
	"time"

	"golang.org/x/mod/sumdb/tlog"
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
	r.prove(ctx, new(sync.Map))
	for _, s := range r.SCTs {
		t.Log(s.Log, s.State, s.Inclusion, s.ProofDetail)
		if s.Inclusion != "verified" {
			t.Fail()
		}
	}
}

func TestLogThrottling(t *testing.T) {
	old := publicClient.Transport
	t.Cleanup(func() { publicClient.Transport = old })
	status, calls := 429, 0
	publicClient.Transport = transportFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		code := status
		if calls > 1 {
			code = 200
		}
		return &http.Response{StatusCode: code, Body: io.NopCloser(bytes.NewReader(make([]byte, 256*tlog.HashSize)))}, nil
	})
	tr := tiles{t.Context(), "https://log.example/"}
	partial := tlog.Tile{H: 8, L: 0, N: 1, W: 3}
	if _, err := tr.ReadTiles([]tlog.Tile{partial, partial}); !errors.Is(err, errLogRate) || calls != 1 {
		t.Fatal("retried a rate-limited tile", calls, err)
	}
	status, calls = 404, 0
	got, err := tr.ReadTiles([]tlog.Tile{partial})
	if err != nil || calls != 2 || len(got[0]) != 3*tlog.HashSize {
		t.Fatal("partial tile fallback", calls, err)
	}

	status, calls = 429, 0
	var limited sync.Map
	for range 2 {
		r := transparency{SCTs: []timestamp{{Eligible: true, LogID: "one", spec: logSpec{monitor: tr.prefix}}}}
		r.prove(t.Context(), &limited)
		if calls != 1 || r.SCTs[0].Inclusion != "unconfirmed" {
			t.Fatal("rate limit ignored between hops")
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
