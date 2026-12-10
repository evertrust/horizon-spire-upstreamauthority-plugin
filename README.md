# Horizon SPIRE UpstreamAuthority Plugin

[![CI](https://github.com/evertrust/horizon-spire-upstreamauthority-plugin/actions/workflows/ci.yml/badge.svg)](https://github.com/evertrust/horizon-spire-upstreamauthority-plugin/actions/workflows/ci.yml)
[![Security scan](https://github.com/evertrust/horizon-spire-upstreamauthority-plugin/actions/workflows/scan.yml/badge.svg)](https://github.com/evertrust/horizon-spire-upstreamauthority-plugin/actions/workflows/scan.yml)
[![License](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)

A SPIRE Server [`UpstreamAuthority`](https://github.com/spiffe/spire/blob/main/doc/spire_server.md#upstream-authority-plugins) plugin that delegates X.509 SVID intermediate CA issuance to [Evertrust Horizon](https://www.evertrust.io/horizon/), the Evertrust Certificate Lifecycle Management (CLM) platform.

## What it does

The plugin obtains a **SPIRE intermediate CA certificate** from Horizon. It does not issue workload SVIDs through Horizon.

SPIRE Server invokes the plugin only when it needs to mint or rotate its own signing intermediate. The plugin submits the SPIRE-generated CSR to a Horizon WebRA enrollment workflow. Horizon issues the intermediate against an operator-defined profile (which root CA, validity, signing algorithm, approval policy) and returns the certificate chain. SPIRE then uses that intermediate as its upstream authority and signs **every X.509 SVID locally** with the intermediate's private key. Workload SVIDs never traverse Horizon and are never visible in the Horizon UI; only the SPIRE intermediate is.

This places Horizon as a sub-CA for the SPIFFE trust domain: workload identity policy stays in SPIRE, while CA-level governance (key strength, validity, approvals, revocation, audit) stays in Horizon alongside every other certificate in the operator's CLM tenant.

### How a SPIRE intermediate CA is obtained

```mermaid
sequenceDiagram
    autonumber
    participant SS as SPIRE Server
    participant P as horizon-spire-upstreamauthority-plugin
    participant H as Horizon (WebRA)

    Note over SS: Startup or scheduled CA rotation
    SS->>SS: Generate intermediate key pair + CSR<br/>(SPIFFE URI SAN = trust domain)
    SS->>P: MintX509CAAndSubscribe(CSR)
    P->>P: Verify CSR signature<br/>Check trust-domain allowlist<br/>Render labels (${spire.*})
    P->>H: POST /api/v1/requests/submit<br/>(profile, CSR, labels, owner/team)<br/>X-Api-ID / X-Api-Key, mTLS,<br/>or X-API-SVA / X-API-TOKEN
    H->>H: Apply WebRA profile<br/>(approval policy, CA selection, validity)
    H-->>P: Issued intermediate + chain (PEM)
    P->>H: POST /api/v1/rfc5280/tc (multipart)<br/>issuers only (order=iltr), GET fallback
    H-->>P: Trust chain bundle
    P->>P: Check certificate and chain<br/>(CSR key, CA + keyCertSign,<br/>signatures, self-signed root)
    P-->>SS: X509CA { cert, upstream_chain, roots }
    SS->>SS: Store intermediate key + cert<br/>Trust bundle propagated to agents
```

### How SVIDs are issued afterward (SPIRE-local, no Horizon involvement)

```mermaid
sequenceDiagram
    autonumber
    participant W as Workload
    participant A as SPIRE Agent
    participant SS as SPIRE Server
    participant P as horizon plugin
    participant H as Horizon

    W->>A: Workload API: FetchX509SVID
    A->>A: Attest workload (selectors)
    A->>SS: Request SVID for matching entry
    SS->>SS: Sign SVID locally with<br/>intermediate CA key from previous flow
    Note over SS,P: Plugin NOT invoked.<br/>SVID issuance is fully local.
    SS-->>A: X509-SVID + intermediate chain
    A-->>W: SVID delivered via Workload API

    rect rgba(200,200,200,0.15)
        Note over SS,H: Plugin and Horizon are only re-engaged<br/>when the intermediate expires or rotates,<br/>repeating the flow above.
    end
```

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

1. Download the Linux archive for your architecture (`amd64` or `arm64`) from the [GitHub releases](https://github.com/evertrust/horizon-spire-upstreamauthority-plugin/releases) page, then check and extract it as [docs/install.md](docs/install.md#option-1-install-a-release-binary) describes. On macOS, or to build it yourself, `mise run build` produces the binary at `bin/horizon-spire-upstreamauthority-plugin`. Copy the binary to the SPIRE plugin directory.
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

## Compatibility matrix

| Plugin version | SPIRE Server  | Horizon       | Go (build) | spire-plugin-sdk |
| -------------- | ------------- | ------------- | ---------- | ---------------- |
| `1.0.x`        | `>= 1.11.0`   | `>= 2.8.0`    | `1.27`     | `1.16.x`         |

`service_account_auth` requires Horizon `>= 2.10.0`; the other authentication modes work from `2.8.0`. SPIRE Server `1.11.0` is the floor because the [compromised intermediate procedure](SECURITY.md#compromised-spire-intermediate) needs `spire-server localauthority x509 prepare` and `activate`. CI loads the plugin in SPIRE `1.16.0`'s plugin host. It also runs the plugin end to end against Horizon `2.8.14` and `2.12.2` with `password_auth`, and against `2.12.2` with `service_account_auth`; `cert_auth` is covered by unit tests only. The Go version requirement applies only when building from source. Release archives are statically linked Linux binaries for `amd64` and `arm64`, published with a `checksums.txt`, an SPDX SBOM per archive and a build provenance attestation (see [docs/install.md](docs/install.md)). On macOS, build from source.

## Features

- **WebRA-driven issuance.** Profiles in Horizon control CA selection, validity, signing algorithm, and approval workflow. The plugin does not encode policy.
- **Authentication.** Local-account password (`X-Api-ID` / `X-Api-Key`), mTLS, or a Horizon JWKS service account (`X-API-SVA` / `X-API-TOKEN`, Horizon `>= 2.10.0`) whose short-lived JWT is re-read from a file on every request, such as a Kubernetes projected service-account token. Mutually exclusive.
- **Defense-in-depth at the SPIRE boundary.** CSR signature verification and an optional trust-domain allowlist before anything is sent; then checks on what Horizon returns: the issued certificate carries the CSR's key and is a CA allowed to sign certificates, each certificate in the chain is signed by the next, and the last one is a self-signed CA. The root is not pinned.
- **Resilience.** Configurable HTTP timeout, jittered exponential backoff for retries, 4 MiB cap on Horizon response bodies. When a mint fails after Horizon has acted on the request, the plugin stops submitting for 5 minutes, doubling up to 1 hour, so SPIRE's 10-second retries do not fill Horizon with unusable certificates or pending requests.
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

The toolchain is pinned in `mise.toml` and installed by [mise](https://mise.jdx.dev):

```bash
git clone https://github.com/evertrust/horizon-spire-upstreamauthority-plugin.git
cd horizon-spire-upstreamauthority-plugin
mise install
mise run check
```

`mise run check` runs what CI checks on every pull request: `go mod tidy -diff` in both modules, `go vet`, `golangci-lint`, race tests, `gosec`, `govulncheck`, and the third-party licence check. CI also runs the SPIRE plugin-host conformance test, which is `mise run spire-host` locally. `mise run build` produces the plugin binary in `bin/`.

## License

Apache License, Version 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE). Release archives also carry `THIRD_PARTY_LICENSES`: the licence of every module linked into the binary, including the Go standard library, and the source of the modules under the Mozilla Public License 2.0.
