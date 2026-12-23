# Verification data · 23 December 2026

TLS Trail bundles public evidence so a trace can explain its decisions without uploading the target to a scanning service. The data changes with the binary. Check `tlstrail -version` and use `tlstrail -check-update` to look for a new release. The tool warns when the CT list is older than 70 days or the clock appears to predate it by more than a day.

## Trust stores and removals

The operating system or Go system roots determine the local result. Two additional server-authentication path builds use the supplied intermediates and independent snapshots in `roots.json`. Hostname verification is also shown separately.

| TLS root data | Baseline | Comparison | Current roots | Present only in the baseline of that store |
| --- | --- | --- | ---: | ---: |
| Chrome Root Store | [v28](https://github.com/chromium/chromium/blob/a15d7aef12df7c29cbef002adf743ea8257e4273/net/data/ssl/chrome_root_store/root_store.textproto) | [v46](https://github.com/chromium/chromium/blob/bc012bb30d1e3f6996b6c85fba15eaa70f212f1f/net/data/ssl/chrome_root_store/root_store.textproto) | 95 | 24 |
| Mozilla NSS | [23 Oct 2025](https://github.com/nss-dev/nss/blob/77a08203e547b73f8e8d9724ea4e0fd1b1e19c5c/lib/ckfw/builtins/certdata.txt) | [16 Dec 2026](https://github.com/nss-dev/nss/blob/dc58fd395ea971969c2a42b8f04efadfeacc6801/lib/ckfw/builtins/certdata.txt) | 112 | 37 |

The two comparisons yield 41 distinct former roots across 150 current and historical certificates. The generator uses Chrome `trust_anchors` and NSS `CKA_TRUST_SERVER_AUTH = CKT_NSS_TRUSTED_DELEGATOR`. From the repository root, run `go run ./internal/snapshot`. The [generator](../internal/snapshot/main.go) checks the input bytes against pinned SHA-256 values before rebuilding the snapshot. Review the resulting diff and run `go test ./...`.

- A removal means the exact DER fingerprint disappeared from that store between those revisions. It does not establish the reason, the specific removal date or a complete history. A root can still be present in another store.
- If a former root was omitted from the chain, a matching subject and successful signature verification can identify a possible historical signer. A different certificate using the same key and subject may also explain the signature. A historical match never adds trust to a path.
- TLS Trail evaluates Chrome `sct_not_after_sec` against the earliest eligible SCT and Mozilla `CKA_NSS_SERVER_DISTRUST_AFTER` against leaf issuance and available SCT evidence. Missing evidence can produce an unknown result. See the [Chromium verifier](https://github.com/chromium/chromium/blob/bc012bb30d1e3f6996b6c85fba15eaa70f212f1f/net/cert/cert_verify_proc_builtin.cc) and [Mozilla CT verifier](https://github.com/mozilla-firefox/firefox/blob/main/security/ct/MultiLogCTVerifier.cpp).
- These are selected comparisons. Browser-specific path building, alternate trust anchors, additional root constraints, enterprise settings, intermediate preloading, CRLSets, CRLite and every vendor’s revocation policies are outside their scope.

## eMudhra

The [Go incident response](https://go.dev/blog/emudhra-incident) and [Go 1.27.5 verifier](https://github.com/golang/go/blob/go1.27.5/src/crypto/x509/verify.go) identify eight compromised intermediate public keys. TLS Trail compares SHA-256 of the DER SubjectPublicKeyInfo against these eight values even for rejected or cross-signed chains. A match fails the trace independently of the issuing root.

The [public test fixture](../testdata/emudhra.pem) contains 16 intermediate certificates from the [Common CA Database](https://www.ccadb.org/resources) public PEM report for 2025. The DER fingerprints were checked against [Microsoft’s incident list](https://github.com/TrustedRootProgram/Program-Requirements/blob/87e1355dc6acae4fae4f161d218a90cfe4410739/Announcements.md). Tests cover both copies of each key, including the code-signing intermediates. See the [CCADB data license](../testdata/CDLA-Permissive-2.0.txt).

The [Chrome announcement](https://blog.google/security/protecting-chrome-and-android-users-from-compromised-emudhra-intermediate-ca-certificates/) and [Mozilla change](https://bugzilla.mozilla.org/show_bug.cgi?id=2089115) inform the separate root findings. The emSign ECC Root CA G3 disappeared from both public snapshots. The emSign Root CA G1 remains subject to an issuance cutoff at 16 November 2026, 23:59:59 UTC. Microsoft separately [announced G1 removal](https://github.com/TrustedRootProgram/Program-Requirements/blob/87e1355dc6acae4fae4f161d218a90cfe4410739/Announcements.md#november-10-2026). TLS Trail does not simulate the Windows root program.

## Revocation

`onecrl.jsonl` contains the enabled certificate identifiers in the [Mozilla Remote Settings OneCRL collection](https://firefox.settings.services.mozilla.com/v1/buckets/security-state/collections/onecrl/records) retrieved on 23 December 2026. The capture included 404 enabled records, which yield 394 distinct issuer/serial pairs and nine subject/public-key pairs after normalization. The original response’s SHA-256 was `ae5cc2daa6e12e16932037df922501ea64c5d3c60d40715b1e8cf1ffe2295e01`. This is a snapshot fetched over HTTPS. The binary does not run Firefox’s remote update or signature-validation protocol.

To refresh, download the full collection over HTTPS, check pagination and review the additions and removals. With the reviewed response saved as `onecrl.json`, extract only matching fields.

```sh
jq -c '[.data[] | select(.enabled) |
  {issuerName,serialNumber,subject,pubKeyHash} |
  with_entries(select(.value != null))] |
  sort_by(.issuerName,.subject,.serialNumber,.pubKeyHash)[]' onecrl.json > data/onecrl.jsonl
```

For a stapled OCSP response, the tool checks the serial and issuer hashes, response signature, responder identity, delegated signer authorization and time bounds. A missing staple yields **Unknown** unless the completed handshake requires OCSP Must-Staple. The program makes no independent OCSP or CRL requests. See [RFC 6960](https://www.rfc-editor.org/rfc/rfc6960) and [RFC 7633](https://www.rfc-editor.org/rfc/rfc7633).

## Certificate Transparency

`logs.json` is version 103.0 of [Chrome’s published log list](https://googlechrome.github.io/CertificateTransparency/log_lists.html), timestamped 23 December 2026 at 13:59:01 UTC. It contains 26 traditional logs and 62 tiled logs. The program checks the pinned signing key in `logs.pem`, the detached signature in `logs.sig` and each log’s public-key identifier before use. Refresh the list and signature together, keeping the exact signed bytes. A signing-key change requires independent review.

- Embedded SCTs are verified against the reconstructed precertificate using its issuer. TLS extension SCTs are verified against the final certificate. The tool considers the log state, applicable certificate-expiry interval and operator at issuance.
- The [Chrome count and diversity rules](https://googlechrome.github.io/CertificateTransparency/ct_policy.html) require two distinct embedded logs for lifetimes up to 180 days and three for longer certificates, with at least one current eligible log. Alternatively, two eligible TLS logs can qualify. Both routes require at least two operators. SCTs available only through OCSP are outside this check.
- `-proof` contacts up to eight distinct eligible logs per hop. For [RFC 6962](https://www.rfc-editor.org/rfc/rfc6962) logs it authenticates the signed tree head and inclusion path. For [Static CT](https://c2sp.org/static-ct-api@v1.1.0) it authenticates the checkpoint and tiles down to the signed leaf index. A proof binds the observed entry to a signed tree. It does not test consistency across time or observers. Network errors, a pending merge and unavailable log data can leave a proof unconfirmed.

Different logs can be queried concurrently. Tile requests to an individual log run in sequence. A missing partial tile can be replaced by its complete successor. After a log returns HTTP 429, TLS Trail leaves that proof unconfirmed and sends no more requests to that log during the trace.

The [example certificate chain](../testdata/example.pem) and `demo.json` came from `example.com`. The demo is a recorded TLS Trail trace, including capture metadata from a Linux container. Its local address was replaced with `192.0.2.1`. Treat all dates and results in that demo as historical.

Root data carries the [Chromium](chrome.LICENSE) and [Mozilla](nss.LICENSE) notices. See also [third-party notices](../THIRD_PARTY_NOTICES.txt).
