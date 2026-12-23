package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"slices"
	"strings"
	"time"
)

const (
	oidSCT        = "1.3.6.1.4.1.11129.2.4.2"
	oidPoison     = "1.3.6.1.4.1.11129.2.4.3"
	oidTLSFeature = "1.3.6.1.5.5.7.1.24"
)

type certificate struct {
	ID          int         `json:"id"`
	Name        string      `json:"name"`
	Role        string      `json:"role"`
	Source      string      `json:"source"`
	Subject     string      `json:"subject"`
	Issuer      string      `json:"issuer"`
	SignedBy    []int       `json:"signed_by,omitempty"`
	Version     int         `json:"version"`
	Serial      string      `json:"serial"`
	NotBefore   time.Time   `json:"not_before"`
	NotAfter    time.Time   `json:"not_after"`
	Days        int         `json:"days_left"`
	Key         string      `json:"public_key"`
	Algorithm   string      `json:"signature"`
	Fingerprint string      `json:"sha256"`
	SPKI        string      `json:"spki_sha256"`
	Extensions  []extension `json:"extensions"`
	PEM         string      `json:"pem"`
}

type extension struct {
	OID      string   `json:"oid"`
	Name     string   `json:"name"`
	Critical bool     `json:"critical"`
	Values   []string `json:"values,omitempty"`
	Hex      string   `json:"der_hex"`
}

func sum(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }

func nameOf(c *x509.Certificate) string {
	if c.Subject.CommonName != "" {
		return c.Subject.CommonName
	}
	if len(c.DNSNames) > 0 {
		return c.DNSNames[0]
	}
	if len(c.IPAddresses) > 0 {
		return c.IPAddresses[0].String()
	}
	if c.Subject.String() != "" {
		return c.Subject.String()
	}
	return "Unnamed certificate"
}

func signedBy(c, issuer *x509.Certificate) bool {
	return bytes.Equal(c.RawIssuer, issuer.RawSubject) && c.CheckSignatureFrom(issuer) == nil
}

func describe(c *x509.Certificate, id int, source string, now time.Time) certificate {
	item := certificate{
		ID: id, Name: nameOf(c), Role: "Intermediate", Source: source, Subject: c.Subject.String(), Issuer: c.Issuer.String(),
		Version: c.Version, Serial: strings.ToUpper(c.SerialNumber.Text(16)), NotBefore: c.NotBefore, NotAfter: c.NotAfter,
		Days: int(c.NotAfter.Sub(now) / (24 * time.Hour)), Key: c.PublicKeyAlgorithm.String(), Algorithm: c.SignatureAlgorithm.String(),
		Fingerprint: sum(c.Raw), SPKI: sum(c.RawSubjectPublicKeyInfo),
		PEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})),
	}
	switch {
	case id == 1:
		item.Role = "Leaf"
	case !c.IsCA:
		item.Role = "Extra"
	case signedBy(c, c):
		item.Role = "Root"
	}
	switch k := c.PublicKey.(type) {
	case *rsa.PublicKey:
		item.Key = fmt.Sprintf("RSA %d", k.N.BitLen())
	case *ecdsa.PublicKey:
		item.Key = "ECDSA " + k.Curve.Params().Name
	}
	for _, e := range c.Extensions {
		x := extension{OID: e.Id.String(), Critical: e.Critical, Hex: hex.EncodeToString(e.Value)}
		x.Name, x.Values = decodeExtension(c, x.OID, e.Value)
		item.Extensions = append(item.Extensions, x)
	}
	return item
}

func decodeExtension(c *x509.Certificate, oid string, raw []byte) (string, []string) {
	var values []string
	add := func(label string, items []string) {
		for _, s := range items {
			values = append(values, label+s)
		}
	}
	switch oid {
	case "2.5.29.14":
		return "Subject key identifier", []string{hex.EncodeToString(c.SubjectKeyId)}
	case "2.5.29.35":
		return "Authority key identifier", []string{hex.EncodeToString(c.AuthorityKeyId)}
	case "2.5.29.15":
		for bit := x509.KeyUsageDigitalSignature; bit <= x509.KeyUsageDecipherOnly; bit <<= 1 {
			if c.KeyUsage&bit != 0 {
				values = append(values, bit.String())
			}
		}
		return "Key usage", values
	case "2.5.29.37":
		for _, u := range c.ExtKeyUsage {
			values = append(values, u.String())
		}
		for _, u := range c.UnknownExtKeyUsage {
			values = append(values, u.String())
		}
		return "Extended key usage", values
	case "2.5.29.17":
		add("DNS · ", c.DNSNames)
		add("Email · ", c.EmailAddresses)
		for _, ip := range c.IPAddresses {
			values = append(values, "IP · "+ip.String())
		}
		for _, u := range c.URIs {
			values = append(values, "URI · "+u.String())
		}
		return "Subject alternative names", values
	case "2.5.29.18":
		return "Issuer alternative names", nil
	case "2.5.29.19":
		values = append(values, fmt.Sprintf("CA = %t", c.IsCA))
		if c.MaxPathLen >= 0 {
			values = append(values, fmt.Sprintf("Path length ≤ %d", c.MaxPathLen))
		}
		return "Basic constraints", values
	case "2.5.29.30":
		add("Permit DNS · ", c.PermittedDNSDomains)
		add("Exclude DNS · ", c.ExcludedDNSDomains)
		add("Permit email · ", c.PermittedEmailAddresses)
		add("Exclude email · ", c.ExcludedEmailAddresses)
		add("Permit URI · ", c.PermittedURIDomains)
		add("Exclude URI · ", c.ExcludedURIDomains)
		for _, n := range c.PermittedIPRanges {
			values = append(values, "Permit IP · "+n.String())
		}
		for _, n := range c.ExcludedIPRanges {
			values = append(values, "Exclude IP · "+n.String())
		}
		return "Name constraints", values
	case "2.5.29.31":
		return "CRL distribution points", c.CRLDistributionPoints
	case "2.5.29.32":
		for _, p := range c.Policies {
			values = append(values, p.String())
		}
		return "Certificate policies", values
	case "2.5.29.33":
		return "Policy mappings", nil
	case "2.5.29.36":
		return "Policy constraints", nil
	case "2.5.29.54":
		return "Inhibit any policy", []string{fmt.Sprint(c.InhibitAnyPolicy)}
	case "1.3.6.1.5.5.7.1.1":
		add("Issuer · ", c.IssuingCertificateURL)
		add("OCSP · ", c.OCSPServer)
		return "Authority information access", values
	case "1.3.6.1.4.1.44363.44":
		return "Delegated credentials", []string{"TLS credential delegation permitted (RFC 9345)"}
	case oidSCT:
		return "Signed certificate timestamps", []string{"See Certificate Transparency for signature results."}
	case oidPoison:
		return "CT precertificate poison", []string{"A precertificate cannot authenticate a TLS server."}
	case oidTLSFeature:
		nums, ok := tlsFeatures(raw)
		if !ok {
			return "TLS feature", []string{"Malformed feature list"}
		}
		for _, n := range nums {
			if n == 5 {
				values = append(values, "5 · OCSP Must-Staple")
			} else {
				values = append(values, fmt.Sprint(n))
			}
		}
		return "TLS feature", values
	}
	return "Unrecognized extension", nil
}

func tlsFeatures(raw []byte) ([]int, bool) {
	var ids []int
	rest, err := asn1.Unmarshal(raw, &ids)
	return ids, err == nil && len(rest) == 0 && len(ids) > 0
}

func mustStaple(c *x509.Certificate) bool {
	for _, e := range c.Extensions {
		if e.Id.String() == oidTLSFeature {
			ids, ok := tlsFeatures(e.Value)
			return ok && slices.Contains(ids, 5)
		}
	}
	return false
}
