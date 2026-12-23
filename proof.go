package main

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"

	ct "github.com/google/certificate-transparency-go"
	"github.com/transparency-dev/formats/log"
	"github.com/transparency-dev/formats/note"
	"golang.org/x/crypto/cryptobyte"
	"golang.org/x/mod/sumdb/tlog"
)

// Only use the signed log list and the fixed release API. Never follow redirects.
var publicClient = &http.Client{
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

var (
	errLogRate    = errors.New("log rate limited this client (HTTP 429). Try again later")
	errLogMissing = errors.New("log returned HTTP 404")
)

func fetchProof(ctx context.Context, endpoint string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", endpoint, nil)
	if err != nil || req.URL.Scheme != "https" {
		return nil, errors.New("invalid log endpoint")
	}
	req.Header.Set("User-Agent", "tlstrail/"+version+" (+https://github.com/sbabicz-labs/tlstrail)")
	resp, err := publicClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("log unavailable: %w", err)
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusTooManyRequests:
		return nil, errLogRate
	case http.StatusNotFound:
		return nil, errLogMissing
	default:
		return nil, fmt.Errorf("log returned HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 65537))
	if len(data) > 65536 {
		return nil, errors.New("log response too large")
	}
	return data, err
}

func (r *transparency) prove(ctx context.Context, limited *sync.Map) {
	var wg sync.WaitGroup
	seen := map[string]bool{}
	for i := range r.SCTs {
		s := &r.SCTs[i]
		if !s.Eligible {
			continue
		}
		if _, blocked := limited.Load(s.LogID); blocked {
			s.Inclusion, s.ProofDetail = "unconfirmed", "Rate limited at an earlier hop. No additional lookup sent."
			continue
		}
		if seen[s.LogID] || len(seen) >= 8 {
			s.Inclusion, s.ProofDetail = "skipped", "One proof per log, up to eight logs"
			continue
		}
		seen[s.LogID] = true
		wg.Go(func() {
			var index, size int64
			var err error
			if s.spec.monitor != "" {
				index, size, err = s.tiledProof(ctx)
			} else {
				index, size, err = s.classicProof(ctx)
			}
			if err != nil {
				if errors.Is(err, errLogRate) {
					limited.Store(s.LogID, true)
				}
				s.Inclusion, s.ProofDetail = "unconfirmed", err.Error()
				return
			}
			s.Inclusion = "verified"
			s.ProofDetail = fmt.Sprintf("Leaf %d in a signed tree of %d entries", index, size)
		})
	}
	wg.Wait()
}

func (s *timestamp) classicProof(ctx context.Context) (int64, int64, error) {
	prefix := strings.TrimRight(s.spec.url, "/") + "/ct/v1/"
	data, err := fetchProof(ctx, prefix+"get-sth")
	if err != nil {
		return 0, 0, err
	}
	var resp ct.GetSTHResponse
	if err = json.Unmarshal(data, &resp); err != nil {
		return 0, 0, err
	}
	sth, err := resp.ToSignedTreeHead()
	if err != nil || sth.TreeSize == 0 || sth.TreeSize > 1<<62 || s.spec.verifier.VerifySTHSignature(*sth) != nil {
		return 0, 0, errors.New("invalid signed tree head")
	}
	hash := url.QueryEscape(base64.StdEncoding.EncodeToString(s.hash[:]))
	data, err = fetchProof(ctx, fmt.Sprintf("%sget-proof-by-hash?hash=%s&tree_size=%d", prefix, hash, sth.TreeSize))
	if err != nil {
		return 0, 0, err
	}
	var proof ct.GetProofByHashResponse
	if err = json.Unmarshal(data, &proof); err != nil {
		return 0, 0, err
	}
	size := int64(sth.TreeSize)
	if proof.LeafIndex < 0 || proof.LeafIndex >= size || len(proof.AuditPath) > 63 {
		return 0, 0, errors.New("invalid proof dimensions")
	}
	var path tlog.RecordProof
	for _, h := range proof.AuditPath {
		if len(h) != tlog.HashSize {
			return 0, 0, errors.New("invalid proof hash")
		}
		path = append(path, tlog.Hash(h))
	}
	err = tlog.CheckRecord(path, size, tlog.Hash(sth.SHA256RootHash), proof.LeafIndex, s.hash)
	return proof.LeafIndex, size, err
}

func leafIndex(b []byte) (int64, error) {
	raw := cryptobyte.String(b)
	index := int64(-1)
	var seen [256]bool
	for !raw.Empty() {
		var typ uint8
		var data cryptobyte.String
		if !raw.ReadUint8(&typ) || seen[typ] || !raw.ReadUint16LengthPrefixed(&data) {
			return 0, errors.New("invalid log extension")
		}
		seen[typ] = true
		if typ == 0 {
			if len(data) != 5 {
				return 0, errors.New("invalid leaf index")
			}
			index = int64(data[0])<<32 | int64(binary.BigEndian.Uint32(data[1:]))
		}
	}
	if index < 0 {
		return 0, errors.New("missing leaf index")
	}
	return index, nil
}

func (s *timestamp) tiledProof(ctx context.Context) (int64, int64, error) {
	index := s.index
	prefix := strings.TrimRight(s.spec.monitor, "/") + "/"
	data, err := fetchProof(ctx, prefix+"checkpoint")
	if err != nil {
		return 0, 0, err
	}
	key, err := note.RFC6962VerifierString(s.spec.url, s.spec.verifier.PubKey)
	if err != nil {
		return 0, 0, err
	}
	verifier, err := note.NewRFC6962Verifier(key)
	if err != nil {
		return 0, 0, err
	}
	cp, _, _, err := log.ParseCheckpoint(data, verifier.Name(), verifier)
	if err != nil {
		return 0, 0, fmt.Errorf("checkpoint verification: %w", err)
	}
	if cp.Size <= uint64(index) || cp.Size > 1<<40 || len(cp.Hash) != tlog.HashSize {
		return 0, 0, errors.New("index outside signed tree")
	}
	tree := tlog.Tree{N: int64(cp.Size), Hash: tlog.Hash(cp.Hash)}
	// TileHashReader authenticates each tile up to the verified checkpoint root.
	reader := tlog.TileHashReader(tree, tiles{ctx, prefix})
	hashes, err := reader.ReadHashes([]int64{tlog.StoredHashIndex(0, index)})
	if err != nil {
		return 0, 0, err
	}
	if len(hashes) != 1 || hashes[0] != s.hash {
		return 0, 0, errors.New("inclusion hash mismatch")
	}
	return index, tree.N, nil
}

type tiles struct {
	ctx    context.Context
	prefix string
}

func (tiles) Height() int                     { return 8 }
func (tiles) SaveTiles([]tlog.Tile, [][]byte) {}
func (tr tiles) ReadTiles(requests []tlog.Tile) ([][]byte, error) {
	// Parallelize across logs only. Stop requesting tiles at the first failure.
	data := make([][]byte, len(requests))
	read := func(t tlog.Tile) ([]byte, error) {
		path := strings.Replace(t.Path(), "tile/8/", "tile/", 1)
		b, err := fetchProof(tr.ctx, tr.prefix+path)
		if err == nil && len(b) != t.W*tlog.HashSize {
			err = errors.New("unexpected tile width")
		}
		return b, err
	}
	for i, t := range requests {
		b, err := read(t)
		if errors.Is(err, errLogMissing) && t.W < 256 {
			// Static CT logs may replace a partial tile with its full successor.
			full := t
			full.W = 256
			b, err = read(full)
		}
		if err != nil {
			return nil, err
		}
		data[i] = b[:t.W*tlog.HashSize]
	}
	return data, nil
}
