# Security Policy

## Supported versions

The Horizon SPIRE UpstreamAuthority Plugin follows semantic versioning. Security fixes are released for the latest minor version of the current major version.

| Version | Supported |
| ------- | --------- |
| `1.0.x` | Yes       |

## Reporting a vulnerability

Report suspected vulnerabilities privately to the Evertrust CSIRT at `csirt@evertrust.fr`. Do not open a public GitHub issue.

Encrypt the report with the CSIRT key:

- `Evertrust CSIRT <csirt@evertrust.fr>`, RSA 4096
- Fingerprint `00C2 634A 9C25 79AA D917 92AC 1FE1 9D44 E6CC 102B`
- Published at https://docs.evertrust.fr/security/pgp-key.asc

Include a description of the issue, reproduction steps, the plugin, SPIRE Server and Horizon versions, and the impact you observed.

Evertrust's vulnerability disclosure policy is at https://docs.evertrust.fr/security. Once the CSIRT has triaged a report, the maintainers publish a GitHub security advisory for this repository and request a CVE where one applies.

## Scope

In scope:

- The plugin binary released from this repository.
- Configuration handling, authentication, request building, and response parsing.
- Build and release pipelines hosted in this repository.

Out of scope:

- SPIRE Server itself; please report SPIRE issues at https://github.com/spiffe/spire.
- Evertrust Horizon itself; commercial customers should use the Evertrust support channel.
- Third-party dependencies (please report to the respective project upstream).

## Threat model

The plugin runs as a SPIRE Server plugin process and inherits the SPIRE Server's principal and hardening. Inbound, it exposes the SPIRE plugin pipe and, when `metrics_addr` is set, a Prometheus HTTP listener that a scraper connects to. Outbound, it connects only to the configured Horizon endpoint, or to the proxy in `proxy_url` when one is set, over HTTPS, or plain HTTP when `allow_insecure_endpoint` permits an `http://` endpoint.

A STRIDE-light walkthrough of the trust boundaries:

- **Spoofing.** TLS verifies the Horizon endpoint's certificate against the host name in the operator-supplied URL (standard verification, no certificate pinning). CA bundles are loaded from operator-controlled paths. `allow_insecure_endpoint` disables verification only when explicitly set; it always emits a permanent `WARN` diagnostic.
- **Tampering.** CSR signatures are verified at the SPIRE boundary before any HTTP call. Horizon's response is verified before SPIRE sees it: the issued certificate must carry the CSR's public key and be a CA allowed to sign certificates, each chain certificate must be signed by the next, and the final entry must be a self-signed CA before being promoted to `UpstreamX509Roots`. The root is not pinned: whichever self-signed CA Horizon returns over the authenticated connection becomes SPIRE's upstream root, so the TLS configuration of the Horizon endpoint is what protects it. Path-only secrets (no inline PEM or service-account token in HCL) prevent operator-supplied values from being smuggled through HCL into logs.
- **Repudiation.** Each `MintX509CA` invocation generates a fresh UUIDv4 used as the `X-Request-Id` header to Horizon and as a `request_id` log field. Operators can correlate plugin and Horizon entries.
- **Information disclosure.** Horizon's HTTP error bodies are never echoed whole into errors that surface back to SPIRE. When Horizon answers with its JSON error envelope, only the `error`, `message`, `title` and `detail` fields are copied, with control characters stripped and each field truncated at 512 bytes; any other body leaves only the HTTP status. The HCL decode error is generic to avoid quoting fragments that may contain operator-supplied credential values. A service-account token is sent only in the `X-API-TOKEN` header; errors name its file, never its content. The Horizon client never follows a redirect, so credentials are sent to the configured endpoint only; a 3xx answer fails the request. The metrics endpoint exposes only label-bucketed counters; no certificate material reaches it. Operators should bind `metrics_addr` to a loopback interface unless the host network is trusted.
- **Denial of service.** HTTP responses are capped at 4 MiB. Retries are bounded by `max_retries` with jittered backoff, preventing tight failure loops. The metrics HTTP server sets `ReadHeaderTimeout`, `ReadTimeout`, `WriteTimeout`, and `IdleTimeout`. `max_retries` is operator-controlled; setting it large is a misconfiguration, but a single backoff delay is capped at one minute before jitter, so it can neither overflow nor grow without bound, and `retry_backoff` may not exceed that cap.
- **Elevation of privilege.** The plugin does not parse any user-supplied data outside SPIRE's CSR (which is signed and verified) and the operator-supplied HCL. The Horizon profile, not the plugin, decides which CA issues and what validity is granted. The plugin cannot escalate beyond the Horizon identity it is configured with.

## Operational guidance

- Bind `metrics_addr` to `127.0.0.1` or `[::1]` unless an authenticated reverse proxy fronts it. The exposed metrics include certificate issuance cadence and Horizon error rates.
- Rotate the SPIRE-side Horizon credentials whenever a SPIRE Server is decommissioned or replaced. The plugin keeps no state beyond its configuration.
- Where the platform can issue it, prefer `service_account_auth` with a short-lived token the platform rotates, such as a Kubernetes projected service-account token with a Horizon-specific audience: SPIRE Server then holds no long-lived Horizon credential. Pin the Horizon service account's claim rules to the SPIRE Server's identity (`sub`) and to that audience (`aud`).
- The plugin never revokes certificates, so its Horizon identity only needs permission to enroll on the SPIRE profile. When an intermediate's key leaks, follow [Compromised SPIRE intermediate](#compromised-spire-intermediate).
- Keep the validity of the Horizon profile that issues SPIRE intermediates short. The plugin does not pass SPIRE's `ca_ttl` to Horizon: the profile alone sets an intermediate's lifetime, and that lifetime bounds how long a leaked intermediate key stays usable.

### Compromised SPIRE intermediate

Whoever holds the private key of a SPIRE intermediate can sign X.509-SVIDs for any SPIFFE ID in the trust domain, and workloads accept them because they chain to the Horizon root in the trust bundle. SPIRE Server can stop signing with that intermediate, but while an UpstreamAuthority is configured it cannot withdraw trust in it. Run these steps against SPIRE Server `>= 1.11.0`:

1. Rotate to a new intermediate:

   ```sh
   spire-server localauthority x509 prepare
   spire-server localauthority x509 activate -authorityID <authority ID printed by prepare>
   ```

   `prepare` mints the new intermediate through the plugin, so Horizon must be reachable and the mint breaker closed. Once activated, SPIRE signs every new SVID with the new intermediate, and `spire-server localauthority x509 show` lists the compromised one as the old authority.
2. Revoke the compromised intermediate in Horizon. A SPIRE authority ID is the intermediate's Subject Key Identifier in lowercase hex. To find its Horizon certificate ID, look for SPIRE's `X509 CA prepared` log line with that `local_authority_id`: the plugin's `Horizon issued SPIRE intermediate` line just before it carries the `cert_id`. Revocation records the compromise in Horizon, but it does not protect workloads: SPIRE does not distribute revocation information and go-spiffe does not check it.
3. Treat SVIDs signed with the leaked key as accepted until the compromised intermediate expires. With an UpstreamAuthority, SPIRE refuses `spire-server localauthority x509 taint` and `revoke` (`local authority can't be tainted if there is an upstream authority`), and refuses `spire-server upstreamauthority taint` for the Horizon CA that also signs the new intermediate. Short of that expiry, only replacing the trust domain's root ends the trust.
