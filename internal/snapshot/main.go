// Command snapshot rebuilds the bundled TLS roots from reviewed, pinned revisions.
package main

import (
	"crypto/sha256"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	chromeURL = "https://raw.githubusercontent.com/chromium/chromium/%s/net/data/ssl/chrome_root_store/root_store."
	nssURL    = "https://api.github.com/repos/nss-dev/nss/contents/lib/ckfw/builtins/certdata.txt?ref=%s"
)

type root struct {
	DER                           []byte
	Chrome, Mozilla               bool
	RemovedChrome, RemovedMozilla bool
	SCTNotAfter, DistrustAfter    int64
}

var roots = map[string]*root{}

func main() {
	chrome("a15d7aef12df7c29cbef002adf743ea8257e4273", "f97d7aefaf5b2c5ca41be7a257b47f6fbc8b12d74d471e617e32aab070880a35", "88e1faab5a1850114dc5826a73008ccb18db1b379466a8ba8b5333fa63b490bb", true)
	chrome("bc012bb30d1e3f6996b6c85fba15eaa70f212f1f", "b4f2690e1a566530d288f6c4d6b0cf726fe1827bf48cb8338a6a19293eaef4d5", "88fdf305210c64f1946e650175017f6f6bfd2df94c275ecb4568dc37dca8dd81", false)
	mozilla("77a08203e547b73f8e8d9724ea4e0fd1b1e19c5c", "a903b3cd05231e39332515ef7ebe37e697262f39515a52015c23c62805b73cd0", true)
	mozilla("dc58fd395ea971969c2a42b8f04efadfeacc6801", "7feb7e5999cbe4a2d528ecfcc851f4e21f39ed86ea3f93bc1b0c149093944b3a", false)
	data, err := json.MarshalIndent(roots, "", "  ")
	check(err)
	check(os.WriteFile("data/roots.json", append(data, '\n'), 0644))
	fmt.Println(len(roots), "unique current and historical certificates")
}

func check(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

func fetch(url, digest string) []byte {
	req, err := http.NewRequest("GET", url, nil)
	check(err)
	req.Header.Set("Accept", "application/vnd.github.raw+json")
	resp, err := (&http.Client{Timeout: 30 * time.Second}).Do(req)
	check(err)
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	check(err)
	if resp.StatusCode != 200 || fmt.Sprintf("%x", sha256.Sum256(data)) != digest {
		log.Fatalf("unexpected status or digest for %s (%s)", url, resp.Status)
	}
	return data
}

func add(der []byte) *root {
	if len(der) == 0 {
		log.Fatal("missing DER")
	}
	id := fmt.Sprintf("%x", sha256.Sum256(der))
	if roots[id] == nil {
		roots[id] = &root{DER: der}
	}
	return roots[id]
}

func chrome(commit, protoHash, certHash string, old bool) {
	url := fmt.Sprintf(chromeURL, commit)
	proto := fetch(url+"textproto", protoHash)
	certs := fetch(url+"certs", certHash)
	byID := map[string][]byte{}
	for block, rest := pem.Decode(certs); block != nil; block, rest = pem.Decode(rest) {
		byID[fmt.Sprintf("%x", sha256.Sum256(block.Bytes))] = block.Bytes
	}
	blocks := regexp.MustCompile(`(?ms)^trust_anchors \{.*?^\}`)
	hashes := regexp.MustCompile(`sha256_hex: "([a-f0-9]{64})"`)
	cutoff := regexp.MustCompile(`sct_not_after_sec: (\d+)`)
	for _, b := range blocks.FindAllString(string(proto), -1) {
		r := add(byID[hashes.FindStringSubmatch(b)[1]])
		r.Chrome, r.RemovedChrome = !old, old
		if m := cutoff.FindStringSubmatch(b); !old && m != nil {
			var err error
			r.SCTNotAfter, err = strconv.ParseInt(m[1], 10, 64)
			check(err)
		}
	}
}

func octets(entry, key string) []byte {
	_, value, ok := strings.Cut(entry, "\n"+key+" MULTILINE_OCTAL\n")
	if !ok {
		return nil
	}
	raw, _, ok := strings.Cut(value, "\nEND")
	if !ok {
		log.Fatal("unterminated field ", key)
	}
	s, err := strconv.Unquote(`"` + strings.ReplaceAll(raw, "\n", "") + `"`)
	check(err)
	return []byte(s)
}

func mozilla(commit, digest string, old bool) {
	data := fetch(fmt.Sprintf(nssURL, commit), digest)
	for _, entry := range strings.Split(string(data), "\n# Certificate \"")[1:] {
		if !strings.Contains(entry, "\nCKA_TRUST_SERVER_AUTH CK_TRUST CKT_NSS_TRUSTED_DELEGATOR\n") {
			continue
		}
		r := add(octets(entry, "CKA_VALUE"))
		r.Mozilla, r.RemovedMozilla = !old, old
		if date := octets(entry, "CKA_NSS_SERVER_DISTRUST_AFTER"); !old && date != nil {
			t, err := time.Parse("060102150405Z", string(date))
			check(err)
			r.DistrustAfter = t.Unix()
		}
	}
}
