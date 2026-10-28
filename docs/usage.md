# Configuration reference

This document covers every field accepted by the Horizon SPIRE UpstreamAuthority plugin. The plugin is loaded by SPIRE Server via an `UpstreamAuthority "horizon"` block whose `plugin_data` is HCL.

## Scope

The plugin's only job is to obtain (and optionally revoke) the **SPIRE intermediate CA** through Horizon. SPIRE Server signs every X.509 SVID locally with that intermediate's private key. Workload SVIDs are never submitted to Horizon and never appear in the Horizon UI.

Configuration in this document therefore controls the intermediate CA lifecycle (which Horizon profile mints it, what labels it carries, how rotation and revocation behave). It does not affect SVID signing, validity, or selectors. Those remain governed by SPIRE Server's own configuration and registration entries. See the [README architecture diagrams](../README.md#what-it-does) for the full mint and SVID-issuance flows.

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
| `dn_strategy`               | string   | no       | Picks a single CN value from the SPIRE-supplied CSR. One of `cn`, `dns`, `uri`, `ip`, or any literal value. Default `uri`. **Ignored when `dn_template` is set.** See [Subject DN](#subject-dn). |
| `dn_template`               | string   | no       | Full RFC 4514 DN string sent to Horizon as-is. **Takes precedence over `dn_strategy`**; when set, the strategy is not consulted. See [Subject DN](#subject-dn). |
| `labels`                    | map      | no       | Operator-supplied Horizon labels. Values may reference `${spire.<key>}` runtime variables; see [Label templates](#label-templates).    |
| `allowed_trust_domains`     | list     | no       | Allowlist of SPIFFE trust domains. Empty (default) permits any. Match is case-sensitive.                                              |
| `revoke_previous_on_rotate` | bool     | no       | When `true`, the plugin best-effort revokes the previous SPIRE intermediate after a successful rotation. Default `false`.            |
| `revocation_reason`         | string   | yes when revoking | Horizon revocation reason. One of `UNSPECIFIED`, `KEYCOMPROMISE`, `CACOMPROMISE`, `AFFILIATIONCHANGED`, `SUPERSEDED`, `CESSATIONOFOPERATION`. |
| `timeout`                   | duration | no       | Horizon HTTP timeout. Default `30s`.                                                                                                  |
| `max_retries`               | int      | no       | Maximum retries on transient failures (HTTP 5xx, 408, 429, network errors). The enrollment submission is retried only when it never reached Horizon (DNS, connection or TLS failure), never after. Default `3`. |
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

Revocation requests reuse the same authenticated identity as issuance. The plugin does not hold the private key of the SPIRE intermediate it asks Horizon to issue, so a JWT proof-of-possession revocation channel is not feasible.

## Subject DN

The Horizon WebRA enrollment request needs a Subject DN for the issued intermediate. The CSR that SPIRE Server produces typically carries a SPIFFE URI SAN but no Subject CN, so the plugin builds the DN from configuration. Two mutually-exclusive mechanisms exist; **`dn_template` always wins when both are present.**

### Precedence: there is no merge

```
if dn_template != "":
    DN = parse(dn_template)        # dn_strategy is NOT consulted
else:
    DN = CN = pickFromCSR(dn_strategy)
```

The two fields do not compose. The CN written in `dn_template` is not overridden by `dn_strategy`, and a value picked by `dn_strategy` is not appended to a template. Pick one mechanism per deployment.

The plugin rejects the combination `dn_template` + custom-literal `dn_strategy` (any string outside `cn`/`dns`/`uri`/`ip`) at Configure time, because that pairing is ambiguous and almost always a misconfiguration. Standard `dn_strategy` values combined with a non-empty `dn_template` are accepted but the strategy is silently ignored; the template alone determines the DN.

### `dn_strategy` (default mechanism)

Builds a single-element DN of the form `CN=<value>` where the value comes from the CSR or from a fixed literal.

| Value           | CN comes from                              | Fails when                   |
| --------------- | ------------------------------------------ | ---------------------------- |
| `cn`            | `csr.Subject.CommonName`                   | never; empty CN → no DN sent, Horizon profile decides |
| `dns`           | First DNS SAN in the CSR                   | CSR has no DNS SANs          |
| `uri` (default) | First URI SAN (the SPIFFE URI)             | CSR has no URI SANs          |
| `ip`            | First IP SAN, stringified                  | CSR has no IP SANs           |
| any other text  | The literal string itself, used verbatim   | never                        |

`uri` is the default because SPIRE-generated intermediate CSRs always carry the trust-domain SPIFFE URI as a URI SAN.

### `dn_template` (override mechanism)

A comma-separated RFC 4514 DN string. Each entry is `TYPE=VALUE`. The plugin parses it, assigns implicit per-type indices (`cn.1`, `o.1`, `ou.1`, `ou.2`, …), and sends those as Horizon Subject elements.

```hcl
dn_template = "CN=spire-intermediate,O=Evertrust,OU=Platform"
```

Produces:

```
cn.1 = "spire-intermediate"
o.1  = "Evertrust"
ou.1 = "Platform"
```

Rules:
- Literal commas inside a value must be backslash-escaped: `CN=Acme\, Inc.,O=Acme`.
- Leading and trailing whitespace around each entry is trimmed.
- Empty entries are skipped silently; an entry with no `=` or with an empty TYPE/VALUE is a fatal parse error.
- Unicode is preserved (UTF-8). Invalid UTF-8 bytes are replaced with U+FFFD before being sent to Horizon.

### Choosing between them

| Situation                                                                 | Use                                                |
| ------------------------------------------------------------------------- | -------------------------------------------------- |
| Horizon profile fully templates the DN itself                             | Leave both empty; the default `uri` is harmless    |
| You want CN to be the SPIFFE URI / DNS / IP from the CSR                  | `dn_strategy = "uri"` (or `dns` / `ip` / `cn`)     |
| You want a fixed CN regardless of CSR content                             | `dn_strategy = "spire-intermediate-prod"`          |
| You want a multi-element DN (CN + O + OU + …)                             | `dn_template`                                      |
| You want CN from CSR **and** extra O/OU elements                          | Not supported. Pre-render the DN string yourself or template it Horizon-side. |

The last row is the single biggest source of confusion. If you set `dn_template = "CN=fallback,O=Evertrust"` hoping that `dn_strategy = "uri"` will swap the CN in, you will get `CN=fallback,O=Evertrust`. The SPIFFE URI is never read.

## Label templates

The plugin exposes the following runtime values that operator label templates can reference via `${spire.<key>}` substitution. The plugin no longer injects any Horizon labels of its own; operators decide which Horizon labels to populate, with what.

| Variable                 | Value                                                                                       |
| ------------------------ | ------------------------------------------------------------------------------------------- |
| `${spire.trust_domain}`  | The trust domain extracted from the CSR's SPIFFE URI SAN. Omitted when the CSR has none.    |
| `${spire.spire_role}`    | Always `intermediate-ca`.                                                                    |
| `${spire.issued_by}`     | Always `horizon-spire-upstreamauthority-plugin`.                                             |
| `${spire.plugin_version}`| Build-time `-ldflags -X main.version=...` string. Omitted when the binary has no version.    |

Example:

```hcl
labels = {
  environment   = "production"
  trust_domain  = "${spire.trust_domain}"
  managed_by    = "${spire.issued_by}"
  spire_version = "${spire.plugin_version}"
}
```

Unknown references (`${spire.something_undefined}`) are fatal at mint time so misconfigured templates fail fast instead of silently producing empty labels.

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

### mTLS with revoke-on-rotate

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

        allowed_trust_domains = ["example.org", "internal.example.org"]
    }
}
```

## See also

- [Install guide](install.md)
- [Troubleshooting](troubleshooting.md)
- [Security policy](../SECURITY.md)
