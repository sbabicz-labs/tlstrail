TLS Trail follows an HTTPS request through DNS, TCP, TLS verification and redirects. Start with `tlstrail -ui` to explore the local dashboard, or run `tlstrail example.com` to create a standalone report.

- Inspect X.509 extensions and signatures along each presented or verified path.
- Compare the platform trust result with Chrome and Mozilla root snapshots. Review eMudhra compromised-key matches, removed roots, issuance cutoffs, Mozilla OneCRL and stapled OCSP evidence.
- Check embedded and TLS-delivered signed timestamps. Use `-proof` for online inclusion proofs.
- Inspect TLS records on every platform. On macOS and Linux, choose a capture interface to add TCP header details using system `tcpdump` with existing capture permission.
- Remove the recorded example or opt into startup update notifications in Settings.

[Verify and install the binary](https://github.com/sbabicz-labs/tlstrail/blob/v1.0.0/README.md#install). Choose the file matching your OS and architecture. Every executable has a matching `.cdx.json` CycloneDX SBOM. The policy snapshot is dated 23 December 2026. [Coverage and limitations](https://github.com/sbabicz-labs/tlstrail/blob/v1.0.0/data/README.md).
