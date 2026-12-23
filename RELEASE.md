# Release procedure

Releases are published by a maintainer from a tested commit on `main`. CI runs on Namespace with no token permissions. Git fetches the exact public commit without credentials. The Go container uses a manifest digest. No external checkout action or Git cache is required. Forks and pull requests cannot trigger the release build in this repository.

## Build and compare

1. Review the policy sources in [data](data/README.md), update `version` in `main.go` and the pinned install examples, then update the recorded demo if its metadata or behavior changed. Review module versions, `go.sum` and third-party notices.
2. Use Go **1.27.5** and a clean checkout. Run the following from the repository root. The script requires a fresh output directory and installs the pinned CycloneDX generator **v1.12.0** in a temporary directory. It checks the generator’s module sum before use.

```sh
export GOTOOLCHAIN=local
go mod download
go mod verify
go mod tidy -diff
test -z "$(gofmt -l .)"
go vet ./...
go test -race -count=1 ./...
go run golang.org/x/vuln/cmd/govulncheck@v1.11.0 ./...
./scripts/release.sh
```

3. Compare all six executable SHA-256 values in `dist/SHA256SUMS` with the successful [CI run](https://github.com/sbabicz-labs/tlstrail/actions/workflows/ci.yml) for that exact commit. Inspect the per-binary `.cdx.json` files. Their `cdx:gomod:binary:hash:SHA-256` properties must match the corresponding executables. Generator hashes can differ across build hosts.
4. Test the native binary with `-version`, `-ui` and a real HTTPS target. For an opt-in test against public transparency logs, run `TLSTRAIL_LIVE=1 go test -count=1 -run TestLiveProof .`. Exercise the packet path on a capture-enabled test host. Keep live network tests separate from unit tests.

The build disables cgo, strips local build paths and VCS metadata, and uses the same flags for macOS, Linux and Windows on amd64 and arm64. Binaries are distributed directly so each one can be checked against the release attestation. The release also carries CycloneDX 1.6 SBOMs including the Go standard library, `LICENSE`, `THIRD_PARTY_NOTICES.txt` and `SHA256SUMS`.

## Publish once

Use an authenticated maintainer CLI. Confirm immutable releases are enabled, the release tag does not exist and the working tree is clean. Choose the exact tested commit and review the draft before publishing. For v1.0.0 the commands are

```sh
repo=sbabicz-labs/tlstrail
tag=v1.0.0
commit=$(git rev-parse HEAD)
gh release create "$tag" -R "$repo" --target "$commit" --draft \
  --title "TLS Trail $tag" --notes-file docs/release-v1.0.0.md dist/*
gh release view "$tag" -R "$repo"
```

After reviewing all 15 assets, publish the draft, then verify it and a fresh download.

```sh
gh release edit "$tag" -R "$repo" --draft=false --latest
gh release verify "$tag" -R "$repo"
dir=$(mktemp -d)
gh release download "$tag" -R "$repo" --dir "$dir"
gh release verify-asset "$tag" "$dir/SHA256SUMS" -R "$repo"
(cd "$dir" && shasum -a 256 -c SHA256SUMS)
```

Verify the actual binary installation instructions from [the README](README.md#install) too. A checksum file alone cannot establish its own origin. Correct a published release by issuing a new version.
