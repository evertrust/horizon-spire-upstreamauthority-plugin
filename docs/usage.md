# Configuration reference

This document covers every field accepted by the Horizon SPIRE UpstreamAuthority plugin. The plugin is loaded by SPIRE Server via an `UpstreamAuthority "horizon"` block whose `plugin_data` is HCL.

## Top-level fields

| Field                       | Type     | Required | Description                                                                                                                          |
| --------------------------- | -------- | -------- | ------------------------------------------------------------------------------------------------------------------------------------ |
| `endpoint`                  | string   | yes      | Horizon endpoint, must use `https://` unless `allow_insecure_endpoint = true`. URL must include a host and must not embed userinfo.  |
| `allow_insecure_endpoint`   | bool     | no       | When `true`, disables TLS verification on Horizon traffic and permits an `http://` endpoint. Always emits a `WARN` diagnostic.        |
| `profile`                   | string   | yes      | Horizon WebRA profile that issues SPIRE intermediate CAs.                                                                            |
| `password_auth` block       | block    | one of   | Local-account credentials. Mutually exclusive with `cert_auth`.                                                                       |
| `cert_auth` block           | block    | one of   | mTLS credentials. Mutually exclusive with `password_auth`.                                                                            |
| `ca_bundle_path`            | string   | no       | Path to a PEM bundle of CAs trusted for the Horizon TLS handshake.                                                                    |
| `proxy_url`                 | string   | no       | HTTP or HTTPS proxy URL (must include a scheme and a host; SOCKS not supported).                                                      |
| `owner`                     | string   | no       | Horizon Owner element applied to every issued intermediate.                                                                          |
| `team`                      | string   | no       | Horizon Team element applied to every issued intermediate.                                                                           |
| `contact_email`             | string   | no       | Horizon Contact Email element applied to every issued intermediate.                                                                  |
| `dn_strategy`               | string   | no       | One of `cn`, `dns`, `uri`, `ip`, or any literal value. Default `uri`. Picks a single CN-equivalent value from the SPIRE-supplied CSR. |
| `dn_template`               | string   | no       | RFC 4514-style DN template. When present, overrides `dn_strategy` and applies as-is. A non-standard `dn_strategy` value (anything other than `cn`, `dns`, `uri`, `ip`) cannot be combined with a non-empty `dn_template`. |
| `labels`                    | map      | no       | Operator-supplied Horizon labels merged with the plugin's built-ins.                                                                  |
| `allowed_trust_domains`     | list     | no       | Allowlist of SPIFFE trust domains. Empty (default) permits any. Match is case-sensitive.                                              |
| `revoke_previous_on_rotate` | bool     | no       | When `true`, the plugin best-effort revokes the previous SPIRE intermediate after a successful rotation. Default `false`.            |
| `revocation_reason`         | string   | yes when revoking | Horizon revocation reason. One of `UNSPECIFIED`, `KEYCOMPROMISE`, `CACOMPROMISE`, `AFFILIATIONCHANGED`, `SUPERSEDED`, `CESSATIONOFOPERATION`. |
| `revocation_auth_mode`      | string   | no       | `primary` (default) reuses the issuance identity for revoke; `jwt_pop` uses a dedicated identity from `revocation_jwt_auth`. The signing layer for the JWT proof-of-possession bearer assertion is planned for a future release; today the dedicated identity authenticates via mTLS only. |
| `revocation_jwt_auth` block | block    | yes when `jwt_pop` | Cert and key paths for the dedicated revocation identity.                                                                            |
| `timeout`                   | duration | no       | Horizon HTTP timeout. Default `30s`.                                                                                                  |
| `max_retries`               | int      | no       | Maximum retries on transient failures (HTTP 5xx, 408, 429, network errors). Default `3`.                                              |
| `retry_backoff`             | duration | no       | Base delay for exponential backoff. Default `1s`.                                                                                     |
| `metrics_addr`              | string   | no       | Optional `host:port` for the Prometheus exposition endpoint. When unset, no listener is started.                                      |

## Authentication blocks

### `password_auth`

| Field      | Required | Env override         |
| ---------- | -------- | -------------------- |
| `api_id`   | yes      | `HORIZON_API_ID`     |
| `api_key`  | yes      | `HORIZON_API_KEY`    |

Headers `X-Api-ID` and `X-Api-Key` are added to every Horizon request.

### `cert_auth`

| Field              | Required | Env override                   |
| ------------------ | -------- | ------------------------------ |
| `client_cert_path` | yes      | `HORIZON_CLIENT_CERT_PATH`     |
| `client_key_path`  | yes      | `HORIZON_CLIENT_KEY_PATH`      |

PEM-encoded files. Both required. The plugin presents the certificate during the Horizon TLS handshake.

### `revocation_jwt_auth`

| Field              | Required | Env override                          |
| ------------------ | -------- | ------------------------------------- |
| `client_cert_path` | yes      | `HORIZON_REVOCATION_JWT_CERT_PATH`    |
| `client_key_path`  | yes      | `HORIZON_REVOCATION_JWT_KEY_PATH`     |

Required only when `revocation_auth_mode = "jwt_pop"`. Forbidden otherwise.

## Built-in labels

Every issued intermediate carries the following Horizon labels in addition to anything supplied via `labels = {}`:

| Label                 | Value                                                                                       |
| --------------------- | ------------------------------------------------------------------------------------------- |
| `spire.trust_domain`  | The trust domain extracted from the CSR's SPIFFE URI SAN. Empty when the CSR has none.      |
| `spire.spire_role`    | Always `intermediate-ca`.                                                                    |
| `spire.issued_by`     | Always `horizon-spire-upstreamauthority-plugin`.                                             |
| `spire.plugin_version`| Build-time `-ldflags -X main.version=...` string. `dev` for unbuilt/local dev binaries.      |

Operator-supplied labels with the reserved keys above are overridden by the built-ins.

## Metrics

When `metrics_addr` is set, the plugin exposes the following Prometheus series at `/metrics`:

| Metric                                            | Type      | Labels             | Meaning                                                                       |
| ------------------------------------------------- | --------- | ------------------ | ----------------------------------------------------------------------------- |
| `horizon_spire_mint_total`                        | counter   | `outcome`          | MintX509CA invocations grouped by outcome (`success`, `csr_invalid`, `trust_domain_denied`, `horizon_error`, `horizon_pending`, `horizon_denied`, `enroll_build_failed`, `chain_decode_failed`, `stream_send_failed`). |
| `horizon_spire_mint_duration_seconds`             | histogram | -                  | End-to-end MintX509CA duration. Buckets sized to typical Horizon latency.     |
| `horizon_spire_horizon_request_total`             | counter   | `path`, `status`   | Outbound HTTP requests issued to Horizon. `status` is bucketed (`2xx`/`3xx`/`4xx`/`5xx`/`error`/`oversize`). |

Bind `metrics_addr` to a loopback interface (`127.0.0.1:9090` or `[::1]:9090`) unless the host network is trusted: the metrics expose certificate issuance cadence and could fingerprint a deployment.

## Correlation

Every `MintX509CAAndSubscribe` invocation generates a fresh UUIDv4 used as:

- the `X-Request-Id` HTTP header on every Horizon request issued during that mint, and
- the `request_id` field on every plugin log line for that mint.

Operators can grep both sides on the same identifier for end-to-end tracing.

## Worked examples

### Password authentication

```hcl
UpstreamAuthority "horizon" {
    plugin_cmd      = "/opt/spire/plugins/bin/horizon-spire-upstreamauthority-plugin"
    plugin_checksum = "<sha256>"

    plugin_data {
        endpoint = "https://horizon.example.com"
        profile  = "spire-intermediate-ca"

        password_auth {
            api_id  = "spire-server"
            api_key = "<api key>"
        }

        ca_bundle_path = "/etc/spire/horizon-ca.pem"
        timeout        = "15s"
        max_retries    = 5
        metrics_addr   = "127.0.0.1:9090"

        labels = {
            environment = "production"
            cluster     = "us-east-1"
        }
    }
}
```

### mTLS with revoke-on-rotate (primary mode)

```hcl
UpstreamAuthority "horizon" {
    plugin_cmd      = "/opt/spire/plugins/bin/horizon-spire-upstreamauthority-plugin"
    plugin_checksum = "<sha256>"

    plugin_data {
        endpoint = "https://horizon.example.com"
        profile  = "spire-intermediate-ca"

        cert_auth {
            client_cert_path = "/etc/spire/horizon-client.crt"
            client_key_path  = "/etc/spire/horizon-client.key"
        }

        ca_bundle_path = "/etc/spire/horizon-ca.pem"

        revoke_previous_on_rotate = true
        revocation_reason         = "SUPERSEDED"
        revocation_auth_mode      = "primary"
    }
}
```

### Revocation via dedicated JWT-PoP identity

```hcl
UpstreamAuthority "horizon" {
    plugin_cmd      = "/opt/spire/plugins/bin/horizon-spire-upstreamauthority-plugin"
    plugin_checksum = "<sha256>"

    plugin_data {
        endpoint = "https://horizon.example.com"
        profile  = "spire-intermediate-ca"

        password_auth {
            api_id  = "spire-server"
            api_key = "<api key>"
        }

        ca_bundle_path = "/etc/spire/horizon-ca.pem"

        revoke_previous_on_rotate = true
        revocation_reason         = "SUPERSEDED"
        revocation_auth_mode      = "jwt_pop"

        revocation_jwt_auth {
            client_cert_path = "/etc/spire/horizon-revoke.crt"
            client_key_path  = "/etc/spire/horizon-revoke.key"
        }

        allowed_trust_domains = ["example.org", "internal.example.org"]
    }
}
```

## See also

- [Install guide](install.md)
- [Troubleshooting](troubleshooting.md)
- [Security policy](../SECURITY.md)
