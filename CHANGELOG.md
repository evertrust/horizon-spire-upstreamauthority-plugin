# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-05-09

First open-source release.

### Added

- SPIRE Server `UpstreamAuthority` plugin implementing `MintX509CAAndSubscribe` end to end against Evertrust Horizon's WebRA enrollment workflow.
- Authentication: `password_auth` or `cert_auth` for issuance. Revocation reuses the issuance identity.
- Defense-in-depth at the SPIRE boundary: CSR signature verification, optional `allowed_trust_domains` allowlist, self-signed-CA verification on the trust anchor.
- Optional revoke-on-rotate: best-effort revoke of the previous SPIRE intermediate after a successful rotation, gated on `revoke_previous_on_rotate`.
- Resilience: configurable HTTP timeout, jittered exponential backoff retries on transient failures (HTTP 5xx, 408, 429, network errors), 4 MiB response body cap.
- Observability: UUIDv4 correlation ID per mint propagated as `X-Request-Id`, optional Prometheus exposition behind `metrics_addr` with `horizon_spire_mint_total`, `horizon_spire_mint_duration_seconds`, and `horizon_spire_horizon_request_total`.
- Operator label templates with `${spire.<key>}` substitution. Available variables: `spire.trust_domain`, `spire.spire_role`, `spire.issued_by`, `spire.plugin_version`. The plugin no longer injects built-in labels of its own.
- Test infrastructure: race-clean unit tests, Go fuzz targets for the parsers, testcontainers-go end-to-end skeleton against a real Horizon instance, SPIRE plugin-host conformance smoke test isolated in a sub-module.

[Unreleased]: https://github.com/evertrust/horizon-spire-upstreamauthority-plugin/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/evertrust/horizon-spire-upstreamauthority-plugin/releases/tag/v0.1.0
