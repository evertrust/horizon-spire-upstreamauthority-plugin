# Security Policy

## Supported versions

The Horizon SPIRE UpstreamAuthority Plugin follows semantic versioning. Until `v1.0.0`, only the latest minor version receives security fixes.

| Version         | Supported |
| --------------- | --------- |
| `0.1.x` (latest)| Yes       |
| Older `0.x`     | No        |

## Reporting a vulnerability

Please report suspected security vulnerabilities privately to the Evertrust security team:

- Email: `security@evertrust.fr`
- PGP key: published at https://www.evertrust.fr/.well-known/security.txt

Include a description of the issue, reproduction steps, the plugin version, the SPIRE Server version, and the impact you observed. Do not open a public GitHub issue for security reports.

## Disclosure timeline

We aim to:

1. Acknowledge receipt within 3 business days.
2. Confirm the vulnerability and provide an initial assessment within 10 business days.
3. Release a fix and a public advisory within 90 days, coordinating disclosure with the reporter where appropriate.

## Scope

In scope:

- The plugin binary released from this repository.
- Configuration handling, authentication, request building, response parsing, and revocation paths.
- Build and release pipelines hosted in this repository.

Out of scope:

- SPIRE Server itself; please report SPIRE issues at https://github.com/spiffe/spire.
- Evertrust Horizon itself; commercial customers should use the Evertrust support channel.
- Third-party dependencies (please report to the respective project upstream).

## Threat model

The plugin runs as a SPIRE Server plugin process and inherits the SPIRE Server's principal and hardening. It exposes no inbound network surface other than the SPIRE plugin pipe. Outbound traffic is limited to the configured Horizon endpoint over HTTPS plus, optionally, a Prometheus scraper to the metrics listener.

A STRIDE-light walkthrough of the trust boundaries:

- **Spoofing.** TLS pins the Horizon endpoint via `ServerName` derived from the operator-supplied URL. CA bundles are loaded from operator-controlled paths. `allow_insecure_endpoint` disables verification only when explicitly set; it always emits a permanent `WARN` diagnostic. The optional `revocation_jwt_auth` block lets operators bind the revoke channel to a dedicated certificate / key pair distinct from the issuance credential, supporting privilege separation at the credential-selection layer. The full JWT proof-of-possession signing wrapper (signed JWT bearer assertion per request) is planned for a subsequent release; until it ships, the revoke channel authenticates via mTLS with the dedicated cert.
- **Tampering.** CSR signatures are verified at the SPIRE boundary before any HTTP call. Horizon's response chain is decoded and the final entry is required to be a self-signed CA before being promoted to `UpstreamX509Roots`. Path-only secrets (no inline PEM in HCL) prevent operator-supplied values from being smuggled through HCL into logs.
- **Repudiation.** Each `MintX509CA` invocation generates a fresh UUIDv4 used as the `X-Request-Id` header to Horizon and as a `request_id` log field. Operators can correlate plugin and Horizon entries.
- **Information disclosure.** HTTP error bodies from Horizon are deliberately not echoed into errors that surface back to SPIRE. The HCL decode error is generic to avoid quoting fragments that may contain operator-supplied credential values. The metrics endpoint exposes only label-bucketed counters; no certificate material reaches it. Operators should bind `metrics_addr` to a loopback interface unless the host network is trusted.
- **Denial of service.** HTTP responses are capped at 4 MiB. Retries are bounded by `max_retries` with jittered backoff, preventing tight failure loops. The metrics HTTP server sets `ReadHeaderTimeout`, `ReadTimeout`, `WriteTimeout`, and `IdleTimeout`. `max_retries` is operator-controlled; setting it large is a misconfiguration but `delayFor` caps shifts at 30 to avoid `int64` overflow.
- **Elevation of privilege.** The plugin does not parse any user-supplied data outside SPIRE's CSR (which is signed and verified) and the operator-supplied HCL. The Horizon profile, not the plugin, decides which CA issues and what validity is granted. The plugin cannot escalate beyond the Horizon identity it is configured with.

## Operational guidance

- Bind `metrics_addr` to `127.0.0.1` or `[::1]` unless an authenticated reverse proxy fronts it. The exposed metrics include certificate issuance cadence and Horizon error rates.
- Rotate the SPIRE-side Horizon credentials whenever a SPIRE Server is decommissioned or replaced. The plugin is stateless across restarts other than the in-memory `previousCertID` tracker, which is reset on every Configure.
- Keep `revoke_previous_on_rotate = false` unless Horizon's own lifecycle automation does not already revoke superseded SPIRE intermediates. When enabling, `revocation_auth_mode = "jwt_pop"` lets operators wire a dedicated cert/key pair so the revoke identity is distinct from the issuance identity. The full JWT bearer-token signing wrapper is planned for a future release; today the dedicated identity authenticates via mTLS only.
