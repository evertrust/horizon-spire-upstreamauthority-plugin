# Horizon SPIRE UpstreamAuthority Plugin

[![CI](https://github.com/evertrust/horizon-spire-upstreamauthority-plugin/actions/workflows/ci.yml/badge.svg)](https://github.com/evertrust/horizon-spire-upstreamauthority-plugin/actions/workflows/ci.yml)
[![Security scan](https://github.com/evertrust/horizon-spire-upstreamauthority-plugin/actions/workflows/scan.yml/badge.svg)](https://github.com/evertrust/horizon-spire-upstreamauthority-plugin/actions/workflows/scan.yml)
[![License](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)

A SPIRE Server [`UpstreamAuthority`](https://github.com/spiffe/spire/blob/main/doc/spire_server.md#upstream-authority-plugins) plugin that delegates X.509 SVID intermediate CA issuance to [Evertrust Horizon](https://www.evertrust.io/horizon/), the Evertrust Certificate Lifecycle Management (CLM) platform.

## What it does

When SPIRE Server needs to mint or rotate its X.509 signing intermediate, the plugin submits the supplied CSR to a Horizon WebRA enrollment workflow. Horizon issues the certificate against an operator-defined profile (which CA, validity, signing algorithm, approval policy) and returns the chain. SPIRE uses the chain as its upstream authority for SVID issuance.

The plugin is the SPIFFE-side counterpart to Horizon's broader CLM feature set: it places Horizon in the position of a trust anchor or sub-CA for a SPIFFE deployment, lets workload identity be governed by a Horizon profile, and lets Evertrust customers see and operate SPIRE-issued certificates through the Horizon UI in the same way they operate any other certificate.

## Architecture

```text
                           +---------------------------+
                           |     SPIRE Server          |
                           |                           |
                           | UpstreamAuthority horizon |
                           +-----------+---------------+
                                       | gRPC over local
                                       | hashicorp/go-plugin
                           +-----------v---------------+
                           |  horizon-spire-           |
                           |  upstreamauthority-plugin |
                           |                           |
                           |  Configure / Validate     |
                           |  MintX509CAAndSubscribe   |
                           +-----------+---------------+
                                       |
                                       | HTTPS, REST
                                       | horizon-go/v2
                           +-----------v---------------+
                           |     Horizon (Evertrust)   |
                           |  /api/v1/requests/submit  |
                           |  /api/v1/rfc5280/tc       |
                           +---------------------------+
```

## Quickstart

1. Until `v0.1.0` is tagged, build from source: `make build` produces the binary at `bin/horizon-spire-upstreamauthority-plugin`. After tagging, signed release binaries will be published on the [GitHub releases](https://github.com/evertrust/horizon-spire-upstreamauthority-plugin/releases) page. Copy the binary to the SPIRE plugin directory.
2. Compute the SHA-256 checksum of the binary and remember it.
3. Add the following block to `server.conf`:

   ```hcl
   UpstreamAuthority "horizon" {
       plugin_cmd      = "/opt/spire/plugins/bin/horizon-spire-upstreamauthority-plugin"
       plugin_checksum = "<sha256 of binary>"

       plugin_data {
           endpoint = "https://horizon.example.com"
           profile  = "spire-intermediate-ca"

           password_auth {
               api_id  = "spire-server"
               api_key = "<api key>"
           }

           ca_bundle_path = "/etc/spire/horizon-ca.pem"
       }
   }
   ```

4. Restart SPIRE Server. The plugin will mint the first SPIRE intermediate at the next rotation.

Full configuration reference: [docs/usage.md](docs/usage.md). Detailed install steps: [docs/install.md](docs/install.md).

## Status

`v0.1.0` is in pre-release validation. No tag has been cut yet; build from source while the operator-driven validation against a real Horizon environment completes. See [SECURITY.md](SECURITY.md) for the supported-versions policy.

## Compatibility matrix

| Plugin version | SPIRE Server  | Horizon       | Go (build) | spire-plugin-sdk |
| -------------- | ------------- | ------------- | ---------- | ---------------- |
| `0.1.x`        | `>= 1.10.0`   | `>= 2.7.0`    | `1.26`     | `1.14.x`         |

The Go version requirement applies only when building from source. Binary releases are statically linked and run on any modern Linux or macOS.

## Features

- **WebRA-driven issuance.** Profiles in Horizon control CA selection, validity, signing algorithm, and approval workflow. The plugin does not encode policy.
- **Authentication.** Local-account password (`X-Api-ID` / `X-Api-Key`) or mTLS. Mutually exclusive. Revocation reuses the issuance identity.
- **Defense-in-depth at the SPIRE boundary.** CSR signature verification, optional trust-domain allowlist, self-signed-CA verification on the trust anchor.
- **Optional revoke-on-rotate.** Off by default. When enabled, the plugin best-effort revokes the previous SPIRE intermediate after a successful rotation.
- **Resilience.** Configurable HTTP timeout, jittered exponential backoff for retries, request size cap.
- **Observability.** UUIDv4 correlation ID per mint propagated as `X-Request-Id`, optional Prometheus exposition with mint counter, mint duration histogram, and Horizon request counter.
- **Horizon-native metadata.** Operator label templates can reference `${spire.trust_domain}`, `${spire.spire_role}`, `${spire.issued_by}`, and `${spire.plugin_version}` to populate Horizon labels with SPIRE-derived values at mint time.

## Documentation

- [Install guide](docs/install.md)
- [Configuration reference](docs/usage.md)
- [Troubleshooting](docs/troubleshooting.md)
- [Security policy](SECURITY.md)
- [Contributing](CONTRIBUTING.md)
- [Code of conduct](CODE_OF_CONDUCT.md)

## Building from source

```bash
git clone https://github.com/evertrust/horizon-spire-upstreamauthority-plugin.git
cd horizon-spire-upstreamauthority-plugin
make ci
```

`make ci` runs `go vet`, `golangci-lint`, race tests, `gosec`, and `govulncheck`. `make build` produces the plugin binary in `bin/`.

## License

Apache License, Version 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
