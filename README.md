# TLS Trail

Follow an HTTPS request from DNS to the server’s response. Inspect every certificate, compare trust paths and expand individual TCP packets and TLS records in a local Go dashboard.

<picture>
  <source media="(prefers-reduced-motion: reduce)" srcset="docs/dashboard.png">
  <img src="docs/demo.gif" width="100%" alt="TLS Trail opens a certificate extension, compares trust stores, verifies inclusion proofs, expands a SYN-ACK packet and runs a new trace.">
</picture>

The recording follows `example.com` through a real Linux capture, then removes the demo in **Settings** and runs a fresh trace. The demo’s local IP was replaced with a documentation address.

## Install

### Verified release binary for macOS and Linux

Use [GitHub CLI](https://cli.github.com/) with `gh release verify-asset` support (tested with `2.103.3`). Sign in with `gh auth login` if needed. This installs [v1.0.0](https://github.com/sbabicz-labs/tlstrail/releases/tag/v1.0.0) only after GitHub verifies the immutable release and the exact binary against its [release attestation](https://cli.github.com/manual/gh_release_verify-asset).

```sh
(
  set -eu
  repo=sbabicz-labs/tlstrail
  tag=v1.0.0
  case "$(uname -s)/$(uname -m)" in
    Darwin/arm64)         asset=tlstrail-darwin-arm64 ;;
    Darwin/x86_64)        asset=tlstrail-darwin-amd64 ;;
    Linux/aarch64|Linux/arm64) asset=tlstrail-linux-arm64 ;;
    Linux/x86_64)         asset=tlstrail-linux-amd64 ;;
    *) echo "Unsupported platform" >&2; exit 1 ;;
  esac
  tmp=$(mktemp -d)
  trap 'rm -f "$tmp/$asset"; rmdir "$tmp"' EXIT
  gh release verify "$tag" -R "$repo"
  gh release download "$tag" -R "$repo" --pattern "$asset" --dir "$tmp"
  gh release verify-asset "$tag" "$tmp/$asset" -R "$repo"
  mkdir -p "$HOME/.local/bin"
  install -m 0755 "$tmp/$asset" "$HOME/.local/bin/tlstrail"
  "$HOME/.local/bin/tlstrail" -version
)
```

Start the dashboard with `"$HOME/.local/bin/tlstrail" -ui`. Open the private loopback URL printed in your terminal. If `~/.local/bin` is on your `PATH`, use `tlstrail` directly.

<details>
<summary><strong>Verified binary for Windows (PowerShell)</strong></summary>

Run this with the same GitHub CLI prerequisite.

```powershell
$ErrorActionPreference = 'Stop'
$repo = 'sbabicz-labs/tlstrail'
$tag = 'v1.0.0'
$arch = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture
$asset = switch ($arch.ToString()) {
  'X64'   { 'tlstrail-windows-amd64.exe' }
  'Arm64' { 'tlstrail-windows-arm64.exe' }
  default { throw 'Unsupported platform' }
}
$tmp = New-Item -ItemType Directory -Path (Join-Path $env:TEMP ([guid]::NewGuid().ToString()))
$file = Join-Path $tmp.FullName $asset
try {
  gh release verify $tag -R $repo
  if ($LASTEXITCODE -ne 0) { throw 'Release verification failed' }
  gh release download $tag -R $repo --pattern $asset --dir $tmp.FullName
  if ($LASTEXITCODE -ne 0) { throw 'Download failed' }
  gh release verify-asset $tag $file -R $repo
  if ($LASTEXITCODE -ne 0) { throw 'Asset verification failed' }
  $dir = Join-Path $env:LOCALAPPDATA 'Programs\TLS-Trail'
  New-Item -ItemType Directory -Force -Path $dir | Out-Null
  Copy-Item -LiteralPath $file -Destination (Join-Path $dir 'tlstrail.exe') -Force
} finally {
  Remove-Item -LiteralPath $tmp.FullName -Recurse -Force
}
& (Join-Path $dir 'tlstrail.exe') -ui
```

</details>

<details>
<summary><strong>Build from source with Go 1.27.5</strong></summary>

```sh
go install github.com/sbabicz-labs/tlstrail@v1.0.0
tlstrail -ui
```

Use your Go binary directory on `PATH`. [Release builds](RELEASE.md) use the pinned compiler and produce a separate CycloneDX SBOM for each OS and CPU.

</details>

## Run a trace

```sh
tlstrail -ui
tlstrail example.com
tlstrail -proof -html trace.html https://example.com/
tlstrail -redirects 0 -json example.com > trace.json
tlstrail -chain chain.pem example.com
```

- **Dashboard** · Enter a hostname, `host:port` or HTTPS URL, then select **Trace**. Each trace replaces the previous result in memory. **Save HTML** produces a standalone, interactive report. **JSON** exports the same evidence.
- **Terminal** · A normal run prints a summary and the path to a new HTML report. `-json` writes only JSON to standard output. Add `-html FILE` for both. Existing reports are never overwritten.
- **Saved chain** · Supply a leaf-first PEM file with up to 32 public certificates and a total size of at most 2 MiB. TLS Trail checks it against the supplied hostname without connecting to the website. Handshake-only evidence is unavailable.
- **Demo** · **Settings → Remove demo data** clears the example and keeps it off across restarts. A live trace stays intact. The CLI never mixes example data into a trace.
- **Updates** · Run `tlstrail -version` or `tlstrail -check-update`. In Settings, choose **Check now** or opt into **Check on startup**. The latter checks once per dashboard launch. Only stable releases trigger an update notice. No automatic installation or background service.

Options come before the target. `-timeout 15s` sets the per-hop deadline and a separate budget for all optional proof requests. `-redirects 5` allows up to five redirects by default, with a maximum of ten. Exit status `0` includes review findings, `1` means a failed trace or update check, and `2` means invalid input or a local error. For stricter automation, inspect `status` and `hops[].findings` in JSON.

## See the packets

TLS record headers appear automatically for live connections, including on Windows. To capture TCP packets as well, choose the active interface in **Settings → Packet capture** before tracing, or pass its name.

```sh
tlstrail -capture en0 example.com    # macOS example
tlstrail -capture eth0 example.com   # Linux example
```

The interface name depends on your machine. Capture requires an existing system `tcpdump` and permission to capture on that interface. Run the dashboard as your regular user. If capture fails, the report explains why and keeps the available TLS records.

Open **Packets & records** and filter by direction. Expand a TCP row to inspect endpoints, flags, sequence and acknowledgment numbers, the unscaled receive window, TTL or hop limit, and frame and payload sizes. Expand a TLS record for its stream offset, header version and completeness. The negotiated protocol can differ from the legacy record version.

Capture starts before the TCP connect. The filter uses the peer address, peer port and reserved client port for this connection. The first 256 packets and 256 TLS records per hop are shown. Packet sizes can reflect NIC offload or coalescing. A TLS record can span packets. Encrypted TLS 1.3 records can contain handshake messages. Reports contain metadata, never payload bytes or session keys.

## Read the evidence

| View | What to look for |
| --- | --- |
| **Connection timeline** | Expand DNS → TCP → TLS → Verify → HTTP to see addresses, peer, SNI, cipher suite, key exchange, ALPN, timing and the `HEAD` response. Choose any redirect hop to see its own connection. |
| **Certificate chain** | Switch between presented order, verified paths and the full inventory. Select a certificate to inspect validity, issuer, subject, serial, SHA-256 and SPKI fingerprints. Filter extensions by name, OID or value and expand raw DER. |
| **Findings** | Jump to the exact certificate behind a warning or failure. Check expiry, hostname mismatches, unhandled critical extensions, blocked keys, removed roots or trust differences. |
| **Verification** | Compare the local verifier with the bundled Chrome and Mozilla TLS root snapshots. Inspect selected issuance cutoffs, OneCRL matches, the eMudhra incident check and stapled OCSP evidence. |
| **Transparency** | Inspect signed certificate timestamps (SCTs), log operators and eligibility. Enable **Verify inclusion proofs** or `-proof` to check actual inclusion against signed log trees. |

For example, if a site passes locally but neither public snapshot builds a path, compare the leaf issuer and the last certificate of each path. A locally installed corporate CA, missing intermediate or root program change can explain the difference. A path difference alone cannot establish interception.

The [policy snapshot](data/README.md) distinguishes removal from a root store, a cutoff for new issuance, and a match against a compromised public key. It covers the [eMudhra incident](https://go.dev/blog/emudhra-incident) including cross-signed copies. Historical roots are evidence only. Snapshot results approximate selected browser rules. Your browser may use different trust data, cached intermediates and platform policy.

## Privacy and limits

- A live trace uses a direct TCP connection and TLS 1.2 or newer. It sends a `HEAD` request over the inspected connection only after the handshake and required checks succeed. The target receives the path and query you enter. Avoid URLs with secrets. The client neither forwards cookies nor follows a downgrade to HTTP.
- A valid SCT is a signed promise. Only a verified inclusion proof establishes membership in a signed tree. Online proofs are off by default. Enabling them discloses a leaf hash or tile requests to public log operators. A failed lookup is inconclusive.
- OneCRL is a partial blocklist. Missing OCSP evidence leaves leaf revocation unknown. TLS Trail does not fetch issuer certificates, CRLs or OCSP URLs from untrusted extensions. The OS verifier can perform its own network checks.
- The dashboard binds only to `127.0.0.1`. Keep its session URL private. Stop it with Ctrl+C. Reports can identify internal hosts, IPs, certificate names and network details. Review them before sharing.

## Support

[Issues](https://github.com/sbabicz-labs/tlstrail/issues) are open for bugs and feedback. Public pull requests are disabled. Report vulnerabilities through [private security reporting](SECURITY.md). See [LICENSE](LICENSE) and [third-party notices](THIRD_PARTY_NOTICES.txt).
