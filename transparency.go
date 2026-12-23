package main

import (
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	ct "github.com/google/certificate-transparency-go"
	"github.com/google/certificate-transparency-go/loglist3"
	cttls "github.com/google/certificate-transparency-go/tls"
	ctx509 "github.com/google/certificate-transparency-go/x509"
)

type transparency struct {
	SCTs        []timestamp `json:"scts"`
	Verified    int         `json:"verified_signatures"`
	Operators   int         `json:"operators"`
	Required    int         `json:"required_embedded_logs"`
	MeetsPolicy bool        `json:"meets_count_and_diversity"`
	Earliest    time.Time   `json:"earliest_valid,omitzero"`
}

type timestamp struct {
	Source      string    `json:"source"`
	LogID       string    `json:"log_id"`
	Log         string    `json:"log"`
	Operator    string    `json:"operator"`
	State       string    `json:"log_state"`
	Time        time.Time `json:"timestamp,omitzero"`
	Verified    bool      `json:"signature_verified"`
	Eligible    bool      `json:"eligible"`
	Problem     string    `json:"problem,omitempty"`
	Inclusion   string    `json:"inclusion"`
	ProofDetail string    `json:"proof_detail,omitempty"`
	spec        logSpec
	hash        [32]byte
	index       int64
}

func (p *policy) transparency(leaf, issuer *x509.Certificate, tlsSCTs [][]byte, now time.Time) transparency {
	result := transparency{Required: 2}
	if leaf.NotAfter.Sub(leaf.NotBefore) > 180*24*time.Hour {
		result.Required = 3
	}
	for _, ext := range leaf.Extensions {
		if ext.Id.String() != oidSCT {
			continue
		}
		var list ctx509.SignedCertificateTimestampList
		var raw []byte
		tail, e := asn1.Unmarshal(ext.Value, &raw)
		unused, parseErr := cttls.Unmarshal(raw, &list)
		if e != nil || len(tail) != 0 || parseErr != nil || len(unused) != 0 {
			result.SCTs = append(result.SCTs, timestamp{Source: "Embedded", Problem: "Malformed SCT list", Inclusion: "unavailable"})
			continue
		}
		chain := make([]*ctx509.Certificate, 0, 2)
		for _, c := range []*x509.Certificate{leaf, issuer} {
			if c == nil {
				break
			}
			parsed, err := ctx509.ParseCertificate(c.Raw)
			if ctx509.IsFatal(err) || parsed == nil {
				break
			}
			chain = append(chain, parsed)
		}
		for _, v := range list.SCTList {
			result.SCTs = append(result.SCTs, p.timestamp(leaf, chain, v.Val, now))
		}
	}
	for _, raw := range tlsSCTs {
		result.SCTs = append(result.SCTs, p.timestamp(leaf, nil, raw, now))
	}
	result.count()
	return result
}

func (p *policy) timestamp(leaf *x509.Certificate, chain []*ctx509.Certificate, raw []byte, now time.Time) timestamp {
	t := timestamp{Source: "TLS", Inclusion: "unavailable"}
	if chain != nil {
		t.Source = "Embedded"
	}
	var sct ct.SignedCertificateTimestamp
	if rest, err := cttls.Unmarshal(raw, &sct); err != nil || len(rest) > 0 || sct.SCTVersion != ct.V1 {
		t.Problem = "Malformed or unsupported SCT"
		return t
	}
	t.LogID = hex.EncodeToString(sct.LogID.KeyID[:])
	if sct.Timestamp > 253402300799999 {
		t.Problem = "Invalid timestamp"
		return t
	}
	t.Time = time.UnixMilli(int64(sct.Timestamp)).UTC()
	log, ok := p.logs[sct.LogID.KeyID]
	if !ok {
		t.Problem = "Unknown log in this snapshot"
		return t
	}
	t.Log, t.Operator, t.spec = log.name, log.operator, log
	status := log.state.LogStatus()
	t.State = strings.TrimSuffix(status.String(), "LogStatus")
	var end time.Time
	for _, op := range log.previous {
		if t.Time.Before(op.EndTime) && (end.IsZero() || op.EndTime.Before(end)) {
			t.Operator, end = op.Name, op.EndTime
		}
	}
	var entry *ct.MerkleTreeLeaf
	if chain != nil {
		if len(chain) != 2 {
			t.Problem = "Precertificate issuer unavailable"
			return t
		}
		var err error
		entry, err = ct.MerkleTreeLeafForEmbeddedSCT(chain, sct.Timestamp)
		if err != nil {
			t.Problem = "Cannot reconstruct precertificate"
			return t
		}
	} else {
		entry = ct.CreateX509MerkleTreeLeaf(ct.ASN1Cert{Data: leaf.Raw}, sct.Timestamp)
	}
	entry.TimestampedEntry.Extensions = sct.Extensions
	if err := log.verifier.VerifySCTSignature(sct, ct.LogEntry{Leaf: *entry}); err != nil {
		t.Problem = "Invalid log signature"
		return t
	}
	t.Verified = true
	if log.monitor != "" {
		index, err := leafIndex(sct.Extensions)
		if err != nil {
			t.Problem = "Invalid static CT leaf index"
			return t
		}
		t.index = index
	}
	if t.Time.After(now) || t.Time.After(leaf.NotAfter) {
		t.Problem = "Timestamp is in the future or after expiry"
		return t
	}
	if v := log.interval; v != nil && (leaf.NotAfter.Before(v.StartInclusive) || !leaf.NotAfter.Before(v.EndExclusive)) {
		t.Problem = "Certificate expiry outside log interval"
		return t
	}
	switch status {
	case loglist3.QualifiedLogStatus, loglist3.UsableLogStatus, loglist3.ReadOnlyLogStatus:
	case loglist3.RetiredLogStatus:
		if t.Source == "TLS" || !t.Time.Before(log.state.Retired.Timestamp) {
			t.Problem = "Retired log does not qualify"
			return t
		}
	default:
		t.Problem = "Ineligible log state"
		return t
	}
	hash, err := ct.LeafHashForLeaf(entry)
	if err != nil {
		t.Problem = fmt.Sprintf("Leaf hash: %v", err)
		return t
	}
	t.Eligible, t.hash, t.Inclusion = true, hash, "not requested"
	return t
}

func (r *transparency) count() {
	operators := map[string]bool{}
	embeddedLogs := map[string]bool{}
	embeddedOps := map[string]bool{}
	tlsOps := map[string]bool{}
	current := false
	for _, t := range r.SCTs {
		if t.Verified {
			r.Verified++
		}
		if !t.Eligible {
			continue
		}
		if r.Earliest.IsZero() || t.Time.Before(r.Earliest) {
			r.Earliest = t.Time
		}
		operators[t.Operator] = true
		if t.Source == "Embedded" {
			embeddedLogs[t.LogID], embeddedOps[t.Operator] = true, true
			if t.spec.state.Retired == nil {
				current = true
			}
		} else {
			tlsOps[t.Operator] = true
		}
	}
	r.Operators = len(operators)
	r.MeetsPolicy = len(tlsOps) >= 2 || (current && len(embeddedLogs) >= r.Required && len(embeddedOps) >= 2)
}
