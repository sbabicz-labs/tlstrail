#!/usr/bin/env bash
# Build the same six files on a maintainer machine and on the read-only CI runner.
set -euo pipefail
export GOTOOLCHAIN=local GOENV=off GOFLAGS='' GOWORK=off CGO_ENABLED=0
export GOAMD64=v1 GOARM64=v8.0 GOEXPERIMENT=''
test "$(go env GOVERSION)" = go1.27.5 || { echo "Go 1.27.5 required" >&2; exit 1; }
out=${1:-dist}
mkdir "$out"
tools=$(mktemp -d)
trap 'rm -f "$tools/cyclonedx-gomod"; rmdir "$tools"' EXIT
GOBIN="$tools" go install -trimpath github.com/CycloneDX/cyclonedx-gomod/cmd/cyclonedx-gomod@v1.12.0
go version -m "$tools/cyclonedx-gomod" | grep -Fq 'h1:OuFUYNhnjpju7RNArOVPPchFPWNobGfhrHODDPKcgZs='
go mod verify
tag=$(go run -mod=readonly -buildvcs=false . -version | awk '{print "v"$2}')
[[ $tag =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]

for platform in darwin-amd64 darwin-arm64 linux-amd64 linux-arm64 windows-amd64 windows-arm64; do
  binary="$out/tlstrail-$platform"
  if [[ $platform == windows-* ]]; then binary+=.exe; fi
  GOOS="${platform%-*}" GOARCH="${platform#*-}" \
    go build -mod=readonly -trimpath -buildvcs=false -ldflags='-s -w -buildid=' -o "$binary" .
  "$tools/cyclonedx-gomod" bin -json -std -notimestamp -noserial -output-version 1.6 \
    -version "$tag" -output "$binary.cdx.json" "$binary"
done
cp LICENSE THIRD_PARTY_NOTICES.txt "$out"
cd "$out"
if command -v sha256sum >/dev/null; then
  sha256sum LICENSE THIRD_PARTY_NOTICES.txt tlstrail-* > SHA256SUMS
else
  shasum -a 256 LICENSE THIRD_PARTY_NOTICES.txt tlstrail-* > SHA256SUMS
fi
cat SHA256SUMS
