package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"slices"
	"strings"
	"time"
)

const (
	localStore   = "Local trust"
	chromeStore  = "Chrome roots"
	mozillaStore = "Mozilla roots"
)

// inspect runs after Go's handshake check, or independently on a rejected or saved chain.
// Historical roots are evidence only. They never enter a verification pool.
func (p *policy) inspect(h *hop, host string, cs tls.ConnectionState, now time.Time, local *x509.CertPool) {
	wire := cs.PeerCertificates
	if len(wire) == 0 || len(wire) > 32 {
		h.flag(fail, "chain_size", "Expected 1–32 peer certificates.", 0)
		return
	}
	leaf := wire[0]
	var certs []*x509.Certificate
	byHash := map[string]int{}
	add := func(c *x509.Certificate, source string) int {
		fp := sum(c.Raw)
		if id := byHash[fp]; id != 0 {
			return id
		}
		certs = append(certs, c)
		id := len(certs)
		byHash[fp] = id
		h.Certificates = append(h.Certificates, describe(c, id, source, now))
		return id
	}
	intermediates := x509.NewCertPool()
	for i, c := range wire {
		id := add(c, "Server")
		if slices.Contains(h.Wire, id) {
			h.flag(warn, "duplicate", "Certificate repeated in the supplied chain.", id)
		}
		h.Wire = append(h.Wire, id)
		if i > 0 {
			intermediates.AddCert(c)
		}
	}
	if err := leaf.VerifyHostname(host); err != nil {
		h.flag(fail, "hostname", err.Error(), 1)
		h.Checks = append(h.Checks, check{"Hostname", fail, err.Error()})
	} else {
		h.Checks = append(h.Checks, check{"Hostname", pass, "Subject alternative name matches " + host})
	}
	valid := pass
	if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
		valid = fail
	}
	h.Checks = append(h.Checks, check{"Leaf validity", valid, leaf.NotBefore.UTC().Format(time.DateOnly) + " to " + leaf.NotAfter.UTC().Format(time.DateOnly) + " UTC"})

	var issuer *x509.Certificate
	for _, c := range wire[1:] {
		if signedBy(leaf, c) {
			issuer = c
			break
		}
	}
	type storeResult struct {
		name   string
		chains [][]*x509.Certificate
		err    error
	}
	var results []storeResult
	for _, store := range []struct {
		name string
		pool *x509.CertPool
	}{{localStore, local}, {chromeStore, p.chrome}, {mozillaStore, p.mozilla}} {
		result := storeResult{name: store.name}
		if store.name == localStore && len(cs.VerifiedChains) > 0 {
			result.chains = cs.VerifiedChains
		} else {
			result.chains, result.err = leaf.Verify(x509.VerifyOptions{
				Intermediates: intermediates, Roots: store.pool, CurrentTime: now,
				KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			})
		}
		results = append(results, result)
		for _, chain := range result.chains {
			if len(chain) > 1 && issuer == nil {
				issuer = chain[1]
			}
			for _, c := range chain {
				add(c, store.name)
			}
		}
	}
	for _, old := range p.removed {
		if byHash[sum(old.Raw)] != 0 {
			continue
		}
		for _, c := range wire {
			if signedBy(c, old) {
				add(old, "Historical")
				if issuer == nil && c == leaf {
					issuer = old
				}
				break
			}
		}
	}
	h.CT = p.transparency(leaf, issuer, cs.SignedCertificateTimestamps, now)
	for _, result := range results {
		if result.err != nil {
			h.Paths = append(h.Paths, pathCheck{check: check{result.name, fail, result.err.Error()}})
			if result.name == localStore {
				h.flag(fail, "local_trust", result.err.Error(), 1)
			}
			continue
		}
		anyPass := false
		for _, chain := range result.chains {
			var ids []int
			for _, c := range chain {
				ids = append(ids, byHash[sum(c.Raw)])
			}
			rootID := ids[len(ids)-1]
			rootCert := h.certificate(rootID)
			r := p.roots[rootCert.Fingerprint]
			status, detail := r.evaluate(result.name, leaf.NotBefore, h.CT)
			for _, c := range chain {
				if emudhraKeys[sum(c.RawSubjectPublicKeyInfo)] || result.name == mozillaStore && p.blocked(c) {
					status, detail = fail, "Blocked certificate or public key"
				}
			}
			if status == pass {
				anyPass = true
			}
			h.Paths = append(h.Paths, pathCheck{check{result.name, status, detail}, ids})
		}
		if !anyPass {
			h.flag(warn, "anchor_policy", result.name+" · No path met the snapshot constraints. See trust paths.", 0)
		}
	}
	if results[0].err == nil && (results[1].err != nil || results[2].err != nil) {
		h.flag(warn, "trust_difference", "Local validation succeeded. At least one public root snapshot could not build a server-authentication path.", 0)
	}

	for i, c := range certs {
		item := &h.Certificates[i]
		for j, other := range certs {
			if j != i && signedBy(c, other) {
				item.SignedBy = append(item.SignedBy, j+1)
			}
		}
		if p.blocked(c) {
			h.flag(fail, "onecrl", "Certificate matches an enabled Mozilla OneCRL entry.", item.ID)
		}
		h.review(c, *item, p.roots[item.Fingerprint], now)
	}
	for _, rule := range []struct{ code, name, detail string }{
		{"onecrl", "Mozilla OneCRL", fmt.Sprintf("across %d certificates", len(certs))},
		{"emudhra_key", "eMudhra incident", fmt.Sprintf("against %d compromised intermediate keys", len(emudhraKeys))},
		{"root_removed", "Removed roots", fmt.Sprintf("against %d former Chrome or Mozilla TLS roots since the 2025 baseline", len(p.removed))},
	} {
		level, hits := pass, 0
		for _, f := range h.Findings {
			if f.Code == rule.code {
				level, hits = f.Status, hits+1
			}
		}
		h.Checks = append(h.Checks, check{rule.name, level, fmt.Sprintf("Matches: %d %s", hits, rule.detail)})
	}
	h.checkCT(cs.HandshakeComplete)
	ocsp := staple(leaf, issuer, cs.OCSPResponse, cs.HandshakeComplete, now)
	h.Checks = append(h.Checks, ocsp)
	if ocsp.Status == fail || ocsp.Status == warn {
		h.flag(ocsp.Status, "ocsp", ocsp.Detail, 1)
	}
	if now.Sub(p.logTime) > 70*24*time.Hour || now.Before(p.logTime.Add(-24*time.Hour)) {
		h.flag(warn, "snapshot_age", "The policy snapshot is over 70 days old or newer than the local clock. Check for an updated release.", 0)
	}
}

func (r root) evaluate(store string, issued time.Time, ct transparency) (string, string) {
	if store == chromeStore && r.SCTNotAfter != 0 {
		date := time.Unix(r.SCTNotAfter, 0).UTC().Format(time.RFC3339)
		if ct.Earliest.IsZero() {
			return unknown, "No eligible SCT to compare with " + date
		}
		if ct.Earliest.After(time.Unix(r.SCTNotAfter, 0)) {
			return fail, "Earliest eligible SCT is after " + date
		}
		return pass, "Earliest eligible SCT meets the " + date + " cutoff"
	}
	if store == mozillaStore && r.DistrustAfter != 0 {
		date := time.Unix(r.DistrustAfter, 0).UTC().Format(time.RFC3339)
		if issued.Unix() > r.DistrustAfter {
			return fail, "Leaf notBefore is after " + date
		}
		if !ct.MeetsPolicy {
			return unknown, "Insufficient SCT evidence for the " + date + " cutoff"
		}
		before := transparency{Required: ct.Required}
		for _, s := range ct.SCTs {
			if s.Time.Unix() <= r.DistrustAfter {
				before.SCTs = append(before.SCTs, s)
			}
		}
		before.count()
		if !before.MeetsPolicy {
			return fail, "Too few qualifying SCTs on or before " + date
		}
		return pass, "Leaf notBefore and SCTs meet the " + date + " cutoff"
	}
	return pass, "Server authentication path verified"
}

func (h *hop) checkCT(handshake bool) {
	status := pass
	detail := fmt.Sprintf("%d of %d signatures verified · %d eligible operators", h.CT.Verified, len(h.CT.SCTs), h.CT.Operators)
	if !h.CT.MeetsPolicy {
		status = warn
		detail += fmt.Sprintf(". Need %d embedded logs or 2 TLS logs, across at least 2 operators.", h.CT.Required)
		if !handshake {
			detail += " TLS-delivered evidence unavailable."
		}
		h.flag(warn, "ct_policy", detail, 1)
	} else if h.CT.Verified < len(h.CT.SCTs) {
		status = warn
		h.flag(warn, "ct_signature", "At least one additional SCT could not be verified.", 1)
	}
	h.Checks = append(h.Checks, check{"CT signatures", status, detail})
}

func (h *hop) review(c *x509.Certificate, item certificate, r root, now time.Time) {
	flag := func(level, code, detail string) { h.flag(level, code, detail, item.ID) }
	if emudhraKeys[item.SPKI] {
		flag(fail, "emudhra_key", "Compromised eMudhra intermediate public key. This also detects a cross-signed copy.")
	}
	if r.RemovedChrome || r.RemovedMozilla {
		var stores []string
		if r.RemovedChrome {
			stores = append(stores, "Chrome")
		}
		if r.RemovedMozilla {
			stores = append(stores, "Mozilla")
		}
		detail := "Present in the 2025 baseline and absent from current " + strings.Join(stores, " and ") + " TLS roots."
		if item.Source == "Historical" {
			detail += " This historical key verifies a supplied certificate. An alternate issuer may use the same key."
		}
		if item.Fingerprint == emsignG3 {
			detail += " eMudhra G3 was removed after the October 2026 intermediate compromise."
		}
		flag(warn, "root_removed", detail)
	}
	if item.Fingerprint == emsignG1 {
		flag(warn, "emudhra_g1", "eMudhra G1 has a 16 Nov 2026 issuance cutoff. Microsoft also announced its removal from default trust.")
	}
	if item.Source == "Historical" {
		return
	}
	if now.Before(c.NotBefore) {
		flag(warn, "not_yet_valid", "Validity has not started. Check the clock and issuance dates.")
	}
	if now.After(c.NotAfter) {
		flag(warn, "expired", "Certificate has expired.")
	} else if c.NotAfter.Sub(now) < 14*24*time.Hour {
		flag(warn, "expiry_soon", "Fewer than 14 days remain before expiry.")
	}
	if item.ID == 1 {
		if c.IsCA {
			flag(warn, "ca_leaf", "The server is using a CA certificate as its leaf.")
		}
		if bytes.Equal(c.RawIssuer, c.RawSubject) && c.CheckSignature(c.SignatureAlgorithm, c.RawTBSCertificate, c.Signature) == nil {
			flag(warn, "self_signed", "The leaf signs itself. Verify the configured trust anchor.")
		}
	}
	for _, oid := range c.UnhandledCriticalExtensions {
		flag(warn, "critical_extension", "Unhandled critical extension "+oid.String())
	}
	for _, e := range c.Extensions {
		if e.Id.String() == oidPoison {
			flag(fail, "precertificate", "A CT poison extension marks this as a precertificate.")
		}
		if e.Id.String() == oidTLSFeature {
			if _, ok := tlsFeatures(e.Value); !ok {
				flag(warn, "tls_feature", "Malformed TLS feature list.")
			}
		}
	}
	if k, ok := c.PublicKey.(*rsa.PublicKey); ok && k.N.BitLen() < 2048 {
		flag(warn, "short_rsa", "RSA key below 2048 bits.")
	}
	if k, ok := c.PublicKey.(*ecdsa.PublicKey); ok && k.Curve.Params().BitSize < 256 {
		flag(warn, "short_ec", "Elliptic curve below 256 bits.")
	}
	if item.Role != "Root" && (strings.Contains(item.Algorithm, "SHA1") || strings.Contains(item.Algorithm, "MD5")) {
		flag(warn, "legacy_signature", "Legacy signature algorithm "+item.Algorithm)
	}
}
