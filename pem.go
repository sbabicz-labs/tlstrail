package main

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"os"
)

func readChain(file string) ([]*x509.Certificate, error) {
	f, err := os.Open(file)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, (2<<20)+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > 2<<20 {
		return nil, errors.New("PEM chain exceeds 2 MiB")
	}
	var chain []*x509.Certificate
	for raw = bytes.TrimSpace(raw); len(raw) > 0; raw = bytes.TrimSpace(raw) {
		block, rest := pem.Decode(raw)
		if block == nil || block.Type != "CERTIFICATE" || !bytes.HasPrefix(raw, []byte("-----BEGIN CERTIFICATE-----")) || bytes.Count(raw[:len(raw)-len(rest)], []byte("-----BEGIN ")) != 1 {
			return nil, errors.New("expected only PEM certificates, leaf first")
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, err
		}
		chain = append(chain, c)
		if len(chain) > 32 {
			return nil, errors.New("more than 32 certificates")
		}
		raw = rest
	}
	if len(chain) == 0 {
		return nil, errors.New("empty certificate chain")
	}
	return chain, nil
}
