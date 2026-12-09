# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

First release. This section becomes `1.0.0` when the version is tagged.

### Added

- SPIRE Server `UpstreamAuthority` plugin implementing `MintX509CAAndSubscribe` end to end against Evertrust Horizon's WebRA enrollment workflow. X.509 only: SPIRE's JWT and WIT signing keys are not published upstream, and SPIRE keeps them in its own trust bundle.
- Authentication: `password_auth`, `cert_auth` or `service_account_auth` for issuance. `service_account_auth` (Horizon `>= 2.10.0`) authenticates as a Horizon JWKS service account with a JWT read from a file on every request, so a token rotated in place, such as a Kubernetes projected service-account token, is used without a restart.
- `proxy_url` accepts an `https://` proxy: its certificate is verified against the proxy's own host name, Horizon's against the endpoint's.
- TLS to Horizon: the endpoint must use `https`, with TLS 1.2 at least and private CAs trusted through `ca_bundle_path`. `allow_insecure_endpoint` permits `http://` and turns certificate verification off, and Configure warns about it every time. Each credential and `ca_bundle_path` can come from a `HORIZON_*` environment variable when its HCL field is empty; the authentication block must still be declared.
- Defense-in-depth at the SPIRE boundary: CSR signature verification, optional `allowed_trust_domains` allowlist. What Horizon returns is checked before SPIRE sees it: the issued certificate must carry the CSR's public key and be a CA with `keyCertSign`, each chain certificate must be signed by the next, and the last must be a self-signed CA (SHA-1 self-signatures accepted, as SPIRE accepts them). A failure fails the mint with the check that failed and logs the Horizon certificate ID; the root is not pinned. Redirects from Horizon are never followed, so credentials only go to the configured endpoint.
- Resilience: configurable HTTP timeout, jittered exponential backoff retries on transient failures (HTTP 5xx, 408, 429, network errors, but not TLS failures such as an untrusted Horizon certificate or a refused client certificate), each delay doubling up to one minute before ±50 % jitter, 4 MiB response body cap.
- A mint that fails after Horizon acted on the request (certificate rejected or unreadable, trust chain not fetched, Horizon's answer unreadable, request pending or denied, outcome unknown after sending) stops further submissions for 5 minutes, doubling up to 1 hour, and SPIRE gets `Unavailable` meanwhile. A success, a reconfigure or a restart lets the next mint through. SPIRE retries a failed CA preparation every 10 seconds, so without it each retry would leave one more certificate or request in Horizon.
- The enrollment submission is never resent once it reached Horizon, since WebRA has no idempotency key: a timeout or error after sending fails the mint instead of submitting the CSR again. A failed mint can still leave one issued certificate in Horizon when SPIRE retries.
- Reconfiguration is atomic: a Configure that fails leaves the previous configuration, Horizon client and metrics listener in use; with an unchanged `metrics_addr` the listener and its series are kept rather than rebound. A new `metrics_addr` on the port the listener holds, such as `127.0.0.1:9090` to `localhost:9090` or `0.0.0.0:9090`, cannot be bound beside it: the listener is released first and, if the new address cannot be bound, bound again on the address it had.
- Error text never carries a secret: an invalid `endpoint` or `proxy_url` is reported without echoing the URL and its userinfo. Transport errors name the route template instead of the concrete URL, which for the trust-chain GET fallback holds the URL-encoded leaf PEM, and an unexpected request status from Horizon is sanitised and capped.
- Observability: UUIDv4 correlation ID per mint propagated as `X-Request-Id`, optional Prometheus exposition behind `metrics_addr` with `horizon_spire_mint_total`, `horizon_spire_mint_duration_seconds`, and `horizon_spire_horizon_request_total` labelled by route template.
- `plugin_data` is checked strictly: an unknown setting, a setting given twice, or a setting with the wrong shape fails Configure and Validate. HCL v1 would otherwise ignore a misspelt setting (a misspelt `allowed_trust_domains` silently permitted every trust domain) and could crash the plugin on input such as `endpoint{}`.
- Subject DN from `dn_strategy` (one value picked from the CSR) or `dn_template` (an RFC 4514 string). `dn_template` attributes are matched in any case and sent in Horizon's spelling (`serialNumber.1`), backslash escapes in values are resolved, and an attribute Horizon does not accept fails Configure.
- Operator label templates with `${spire.<key>}` substitution. Available variables: `spire.trust_domain`, `spire.spire_role`, `spire.issued_by`, `spire.plugin_version`. The plugin does not inject built-in labels of its own.
- Trust chain fetch via `multipart/form-data` POST to `/api/v1/rfc5280/tc` per the `horizon-go/v2` SDK contract, with a path-parameter GET fallback bounded by a 6 KiB URL-length cap. Both ask for the issuers only (`order=iltr`): Horizon's default order starts the chain with the issued certificate itself, which SPIRE would otherwise receive twice.
- Horizon calls go through the `horizon-go/v2` generated client, with typed request bodies and typed responses. A response the `horizon-go` model rejects (a missing field the model requires, a status value it does not know) is read for the few fields the plugin needs and logged as a warning instead of failing the mint, because Horizon has already issued by then.
- Release archives for Linux `amd64` and `arm64`, each with an SPDX SBOM, listed in `checksums.txt` and covered by a GitHub build provenance attestation.
- Test infrastructure: race-clean unit tests, Go fuzz targets for the parsers, testcontainers-go end-to-end harness against a real Horizon `2.8` instance with vendored fixtures, SPIRE plugin-host conformance smoke test isolated in a sub-module.

[Unreleased]: https://github.com/evertrust/horizon-spire-upstreamauthority-plugin/compare/main...HEAD
