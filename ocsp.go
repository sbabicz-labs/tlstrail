package main

import (
	"bytes"
	"crypto/sha1"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"slices"
	"time"

	"golang.org/x/crypto/ocsp"
)

func staple(leaf, issuer *x509.Certificate, raw []byte, handshake bool, now time.Time) check {
	answer := func(status, detail string) check { return check{"OCSP staple", status, detail} }
	required := mustStaple(leaf)
	if len(raw) == 0 {
		if !handshake {
			return answer(unknown, "No completed handshake to inspect for a staple.")
		}
		if required {
			return answer(fail, "The leaf requires OCSP Must-Staple. No staple was sent.")
		}
		return answer(unknown, "No staple sent. Leaf revocation status is unknown.")
	}
	if issuer == nil {
		return answer(fail, "The staple cannot be validated without the issuer.")
	}
	resp, err := ocsp.ParseResponseForCert(raw, leaf, issuer)
	if err != nil || !matchesCertID(resp, leaf, issuer) {
		return answer(fail, "The OCSP signature or certificate identity is invalid.")
	}
	signer := issuer
	if c := resp.Certificate; c != nil && !c.Equal(issuer) {
		if !bytes.Equal(c.RawIssuer, issuer.RawSubject) || c.CheckSignatureFrom(issuer) != nil ||
			!slices.Contains(c.ExtKeyUsage, x509.ExtKeyUsageOCSPSigning) || len(c.UnhandledCriticalExtensions) != 0 ||
			(c.KeyUsage != 0 && c.KeyUsage&x509.KeyUsageDigitalSignature == 0) ||
			now.Before(c.NotBefore) || now.After(c.NotAfter) || resp.ProducedAt.Before(c.NotBefore) || resp.ProducedAt.After(c.NotAfter) {
			return answer(fail, "Unauthorized or expired delegated OCSP signer.")
		}
		signer = c
	}
	if !matchesResponder(resp, signer) {
		return answer(fail, "Responder identity does not match the OCSP signer.")
	}
	if resp.Status == ocsp.Revoked {
		return answer(fail, "Revoked at "+resp.RevokedAt.UTC().Format(time.RFC3339))
	}
	if resp.Status != ocsp.Good || resp.NextUpdate.IsZero() {
		if required {
			return answer(fail, "Must-Staple requires a current, good OCSP response.")
		}
		return answer(warn, "OCSP status unknown or no nextUpdate supplied.")
	}
	if resp.ThisUpdate.IsZero() || resp.ProducedAt.IsZero() || resp.ThisUpdate.After(now) ||
		resp.ProducedAt.After(now.Add(5*time.Minute)) || resp.ProducedAt.Before(resp.ThisUpdate.Add(-5*time.Minute)) ||
		!now.Before(resp.NextUpdate) || !resp.ProducedAt.Before(resp.NextUpdate) {
		return answer(fail, "OCSP response is stale or has inconsistent update times.")
	}
	return answer(pass, "Signed good response · next update "+resp.NextUpdate.UTC().Format(time.RFC3339))
}

// ParseResponseForCert selects a serial. Also bind that response to this exact issuer.
func matchesCertID(resp *ocsp.Response, leaf, issuer *x509.Certificate) bool {
	var data struct {
		Version    int `asn1:"optional,explicit,tag:0"`
		Responder  asn1.RawValue
		ProducedAt time.Time `asn1:"generalized"`
		Responses  []struct {
			ID struct {
				Hash              pkix.AlgorithmIdentifier
				NameHash, KeyHash []byte
				Serial            *big.Int
			}
		}
		Extensions []pkix.Extension `asn1:"optional,explicit,tag:1"`
	}
	rest, err := asn1.Unmarshal(resp.TBSResponseData, &data)
	if err != nil || len(rest) != 0 || data.Version != 0 {
		return false
	}
	for _, ext := range data.Extensions {
		if ext.Critical {
			return false
		}
	}
	encoded, err := ocsp.CreateRequest(leaf, issuer, &ocsp.RequestOptions{Hash: resp.IssuerHash})
	if err != nil {
		return false
	}
	want, err := ocsp.ParseRequest(encoded)
	if err != nil {
		return false
	}
	for _, r := range data.Responses {
		if r.ID.Serial.Cmp(leaf.SerialNumber) == 0 {
			return bytes.Equal(r.ID.NameHash, want.IssuerNameHash) && bytes.Equal(r.ID.KeyHash, want.IssuerKeyHash)
		}
	}
	return false
}

func matchesResponder(resp *ocsp.Response, signer *x509.Certificate) bool {
	if len(resp.RawResponderName) > 0 {
		return bytes.Equal(resp.RawResponderName, signer.RawSubject)
	}
	var info struct {
		Algorithm pkix.AlgorithmIdentifier
		Key       asn1.BitString
	}
	if _, err := asn1.Unmarshal(signer.RawSubjectPublicKeyInfo, &info); err != nil {
		return false
	}
	// RFC 6960 specifies SHA-1 for the responder key identifier.
	id := sha1.Sum(info.Key.RightAlign())
	return bytes.Equal(id[:], resp.ResponderKeyHash)
}
