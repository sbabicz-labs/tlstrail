# Security policy

## Report a vulnerability

Use [GitHub private vulnerability reporting](https://github.com/sbabicz-labs/tlstrail/security/advisories/new). Keep security reports out of public issues. Include the output of `tlstrail -version`, OS and architecture, whether capture or online proofs were enabled, expected behavior, observed behavior and a minimal reproduction with public or synthetic data.

Never attach private keys, session secrets, raw captures, internal hostnames, sensitive URLs, a dashboard link or an unreviewed report. A public certificate can still disclose internal infrastructure.

Security fixes target the newest stable release. Upgrade to receive current policy data. When updating, verify the immutable release and the binary as described in [Install](README.md#install). An update notification is informational. TLS Trail does not download or execute updates.

## Trust boundaries

- Use TLS Trail on endpoints you are authorized to inspect. The local session binds to loopback and requires its random URL, exact host and same-origin form submissions. Do not forward the port, publish the session or run the dashboard as root.
- The initial destination is user-selected and may be internal. Redirects are bounded. A redirect to a different non-public address, a new nonstandard port, an HTTP URL or a URL with credentials is refused. Set `-redirects 0` when only the original endpoint should receive a request.
- TLS Trail verifies the handshake before sending `HEAD`. Failed handshakes may still yield an untrusted chain for diagnosis. Warnings such as different trust snapshots do not by themselves stop HTTP. An HTTP error response is useful transport evidence and is reported as a status code.
- Packet capture is opt-in on macOS and Linux. TLS Trail invokes the system `tcpdump` with a filter specific to the connection and a 160-byte snapshot limit. Short frame prefixes can include payload in transient memory. Only header metadata and sizes go into the report. No packet file or TLS key log is produced.
- Online inclusion proofs use only the signed log list. A lookup can reveal the certificate to the log, an upstream proxy or a network observer. Update checks contact the project’s public GitHub Releases API without a token or trace contents. Both features default to off.
- Live reports stay in memory until replaced or the server stops. The per-user configuration directory can contain empty preference files under `tlstrail` named `no-demo` and `check-updates`. Explicitly saved reports and browser history are outside that lifecycle.
- The standalone HTML embeds its own scripts, styles and evidence. Treat reports from other people as untrusted documents. Inspect third-party JSON as data and verify any executable separately.

## Scope of a verdict

The tool explains what this client saw for one connection. The observed peer, DNS result, server-supplied chain and platform trust decisions can differ from those on another device. A passing result cannot rule out every revocation, interception, CA incident or policy change. Review the [snapshot dates and coverage](data/README.md) before making a trust decision.
