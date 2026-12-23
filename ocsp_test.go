package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"testing"
	"time"

	"golang.org/x/crypto/ocsp"
)

func TestStaple(t *testing.T) {
	now := time.Now().UTC()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), BasicConstraintsValid: true, IsCA: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(120)}
	raw := func(c *x509.Certificate, status int, serial *big.Int, next time.Time) []byte {
		response, err := ocsp.CreateResponse(c, issuer, ocsp.Response{
			SerialNumber: serial, Status: status, ThisUpdate: now.Add(-time.Hour), NextUpdate: next, RevokedAt: now.Add(-time.Minute),
		}, key)
		if err != nil {
			t.Fatal(err)
		}
		return response
	}
	check := func(want string, data []byte) {
		t.Helper()
		result := staple(leaf, issuer, data, true, now)
		if result.Status != want {
			t.Fatalf("wanted %s, got %+v", want, result)
		}
	}
	next := now.Add(time.Hour)
	good := raw(issuer, ocsp.Good, leaf.SerialNumber, next)
	check(pass, good)
	check(unknown, nil)
	check(fail, raw(issuer, ocsp.Revoked, leaf.SerialNumber, next))
	check(warn, raw(issuer, ocsp.Unknown, leaf.SerialNumber, next))
	check(fail, raw(issuer, ocsp.Good, leaf.SerialNumber, now.Add(-time.Minute)))
	check(fail, raw(issuer, ocsp.Good, big.NewInt(62), next))
	other := *issuer
	other.RawSubject = append([]byte{0}, other.RawSubject...)
	check(fail, raw(&other, ocsp.Good, leaf.SerialNumber, next))
	good[len(good)-1] ^= 1
	check(fail, good)
	value, _ := asn1.Marshal([]int{5})
	leaf.Extensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 24}, Value: value}}
	check(fail, nil)
	if staple(leaf, issuer, nil, false, now).Status != unknown {
		t.Fatal("missing handshake is inconclusive")
	}
}
