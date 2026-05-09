# Horizon SPIRE UpstreamAuthority Plugin

[![CI](https://github.com/evertrust/horizon-spire-upstreamauthority-plugin/actions/workflows/ci.yml/badge.svg)](https://github.com/evertrust/horizon-spire-upstreamauthority-plugin/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)

A SPIRE Server [UpstreamAuthority](https://github.com/spiffe/spire/blob/main/doc/spire_server.md#upstream-authority-plugins) plugin that delegates X.509 SVID intermediate CA issuance to [Evertrust Horizon](https://www.evertrust.fr/horizon/), the Evertrust Certificate Lifecycle Management (CLM) platform.

## What it does

When SPIRE Server needs to mint or rotate its X.509 signing intermediate, the plugin submits a CSR to Horizon's WebRA enrollment workflow. Horizon issues the certificate against an operator-defined profile (which CA, validity, signing algorithm, approval policy) and returns the chain. SPIRE uses the chain as its upstream authority for SVID issuance.

The plugin is the SPIFFE-side counterpart to Horizon's broader CLM feature set: it places Horizon in the position of a trust anchor or sub-CA for a SPIFFE deployment, lets workload identity be governed by a Horizon profile, and lets Evertrust customers see and operate SPIRE-issued certificates through the Horizon UI in the same way they operate any other certificate.

## Status

Pre-release. This is a work in progress; the first tagged release will be `v0.1.0`.

## Requirements

- Go 1.23 or newer (build only)
- SPIRE Server 1.10 or newer
- Evertrust Horizon 2.7 or newer with at least one WebRA profile configured to issue intermediate CAs
- A Horizon identity (local account or mTLS certificate) authorized to submit enroll requests on that profile

## Installation

See [docs/install.md](docs/install.md).

## Configuration

See [docs/usage.md](docs/usage.md).

## Documentation

- Install guide: [docs/install.md](docs/install.md)
- Configuration reference: [docs/usage.md](docs/usage.md)
- Troubleshooting: [docs/troubleshooting.md](docs/troubleshooting.md)
- Security policy: [SECURITY.md](SECURITY.md)
- Contributing: [CONTRIBUTING.md](CONTRIBUTING.md)
- Code of conduct: [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)

## License

Apache License, Version 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
