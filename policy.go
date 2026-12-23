package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	_ "embed"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"slices"
	"time"

	ct "github.com/google/certificate-transparency-go"
	"github.com/google/certificate-transparency-go/loglist3"
)

//go:embed data/roots.json
var rootData []byte

//go:embed data/onecrl.jsonl
var blockData []byte

//go:embed data/logs.json
var logData []byte

//go:embed data/logs.pem
var logKey []byte

//go:embed data/logs.sig
var logSignature []byte

const snapshotDate = "2026-12-23"

type root struct {
	DER                           []byte
	Chrome, Mozilla               bool
	RemovedChrome, RemovedMozilla bool
	SCTNotAfter, DistrustAfter    int64
}

type policy struct {
	roots                     map[string]root
	chrome, mozilla           *x509.CertPool
	removed                   []*x509.Certificate
	blockedSerial, blockedKey map[string]bool
	logs                      map[[32]byte]logSpec
	logVersion                string
	logTime                   time.Time
}

type logSpec struct {
	name, operator, url, monitor string
	state                        *loglist3.LogStates
	interval                     *loglist3.TemporalInterval
	previous                     []*loglist3.PreviousOperator
	verifier                     *ct.SignatureVerifier
}

func loadPolicy() (*policy, error) {
	p := &policy{chrome: x509.NewCertPool(), mozilla: x509.NewCertPool(), blockedSerial: map[string]bool{}, blockedKey: map[string]bool{}, logs: map[[32]byte]logSpec{}}
	if err := json.Unmarshal(rootData, &p.roots); err != nil {
		return nil, err
	}
	var ids []string
	for id := range p.roots {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	for _, id := range ids {
		r := p.roots[id]
		c, err := x509.ParseCertificate(r.DER)
		if err != nil || sum(r.DER) != id || !c.IsCA {
			return nil, fmt.Errorf("invalid root %s (%v)", id, err)
		}
		if r.Chrome {
			p.chrome.AddCert(c)
		}
		if r.Mozilla {
			p.mozilla.AddCert(c)
		}
		if r.RemovedChrome || r.RemovedMozilla {
			p.removed = append(p.removed, c)
		}
	}
	dec := json.NewDecoder(bytes.NewReader(blockData))
	for dec.More() {
		var entry struct{ IssuerName, SerialNumber, Subject, PubKeyHash []byte }
		if err := dec.Decode(&entry); err != nil {
			return nil, err
		}
		switch {
		case len(entry.IssuerName) > 0 && len(entry.SerialNumber) > 0:
			p.blockedSerial[serialKey(entry.IssuerName, entry.SerialNumber)] = true
		case len(entry.Subject) > 0 && len(entry.PubKeyHash) == sha256.Size:
			p.blockedKey[string(entry.Subject)+string(entry.PubKeyHash)] = true
		default:
			return nil, errors.New("invalid OneCRL record")
		}
	}
	block, _ := pem.Decode(logKey)
	if block == nil || sum(block.Bytes) != "f1d8b68e50210d8e73d9a3e97f571773c52d7f28c0b1a71beee81d8562e6fd85" {
		return nil, errors.New("unexpected CT list signing key")
	}
	key, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	list, err := loglist3.NewFromSignedJSON(logData, logSignature, key)
	if err != nil {
		return nil, fmt.Errorf("CT log list signature: %w", err)
	}
	p.logVersion, p.logTime = list.Version, list.LogListTimestamp
	for _, op := range list.Operators {
		for _, l := range op.Logs {
			if err := p.addLog(l.LogID, l.Key, logSpec{l.Description, op.Name, l.URL, "", l.State, l.TemporalInterval, l.PreviousOperators, nil}); err != nil {
				return nil, err
			}
		}
		for _, l := range op.TiledLogs {
			if err := p.addLog(l.LogID, l.Key, logSpec{l.Description, op.Name, l.SubmissionURL, l.MonitoringURL, l.State, l.TemporalInterval, l.PreviousOperators, nil}); err != nil {
				return nil, err
			}
		}
	}
	return p, nil
}

func (p *policy) addLog(id, der []byte, l logSpec) error {
	hash := sha256.Sum256(der)
	if !bytes.Equal(hash[:], id) || l.state == nil {
		return errors.New("invalid CT log identity")
	}
	key, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return err
	}
	l.verifier, err = ct.NewSignatureVerifier(key)
	if err != nil {
		return err
	}
	p.logs[hash] = l
	return nil
}

func serialKey(issuer, serial []byte) string {
	return sum(issuer) + string(bytes.TrimLeft(serial, "\x00"))
}

func (p *policy) blocked(c *x509.Certificate) bool {
	key := sha256.Sum256(c.RawSubjectPublicKeyInfo)
	return p.blockedSerial[serialKey(c.RawIssuer, c.SerialNumber.Bytes())] || p.blockedKey[string(c.RawSubject)+string(key[:])]
}

// The Go 1.27.5 crypto/x509 distrust list identifies all eight keys, including cross-signs.
var emudhraKeys = map[string]bool{
	"ebed6475c2c2d80fcb199f3fe8dd6e6b3ce60b77eb15d4e42c3dec0c6f5b5105": true,
	"49dd353dc2b919a3770645117d0e60c16115e7d1bc259eefe734b00ea434fe5f": true,
	"e0254c7fcdc265e2f0f8a428dabb75ab4ae039b4872d62f5ee57f0877d5a8a41": true,
	"5c0660a2b164910d8ff589c18e14552e9e0ec237dcefe2cb736d41a4811f81a0": true,
	"43bffa19d6ef651451f6841e019931e96f6f2eaeff28ab4b6f1ce4576de2717b": true,
	"63ecefee431d49523bc1136c4e72d0206a477086caf606cd5cf025686c109cf8": true,
	"ec4ffa1ad0ac88081314b7aaffef6a91f97cd57291bb5ba686c5415f5eb4f6b6": true,
	"92c063d67e8f14db71d288e11266ffdaf69cbf115f7bab14f3bc2f68d25e0e30": true,
}

const (
	emsignG3 = "86a1ecba089c4a8d3bbe2734c612ba341d813e043cf9e8a862cd5c57a36bbe6b"
	emsignG1 = "40f6af0346a99aa1cd1d555a4e9cce62c7f9634603ee406615833dc8c8d00367"
)
