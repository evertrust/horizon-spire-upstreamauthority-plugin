# Configuration reference

This document covers every field accepted by the Horizon SPIRE UpstreamAuthority plugin. The plugin is loaded by SPIRE Server via an `UpstreamAuthority "horizon"` block whose `plugin_data` is HCL.

## Scope

The plugin's only job is to obtain the **SPIRE intermediate CA** through Horizon. SPIRE Server signs every X.509 SVID locally with that intermediate's private key. Workload SVIDs are never submitted to Horizon and never appear in the Horizon UI.

Configuration in this document therefore controls how the intermediate CA is obtained (which Horizon profile mints it, what labels it carries, how the plugin reaches Horizon). It does not affect SVID signing, validity, or selectors. Those remain governed by SPIRE Server's own configuration and registration entries. See the [README architecture diagrams](../README.md#what-it-does) for the full mint and SVID-issuance flows.

The plugin implements `MintX509CAAndSubscribe` only. It does not publish SPIRE's JWT signing keys (`PublishJWTKeyAndSubscribe`) or, as of SPIRE 1.16, its WIT signing keys (`PublishWITKeyAndSubscribe`), and it does not maintain a local trust bundle (`SubscribeToLocalBundle`). SPIRE Server treats these RPCs as optional: it keeps its JWT and WIT signing keys in its own trust bundle, and with `enable_wit_svids` it logs once that the UpstreamAuthority plugin does not support WIT-SVIDs.

## Top-level fields

`plugin_data` is checked strictly at Configure and Validate: a setting not listed in this document, a setting given twice, or a setting with the wrong shape (a block where a single value is expected, for example) is a fatal error, so a misspelt optional setting cannot be silently ignored.

| Field                       | Type     | Required | Description                                                                                                                          |
| --------------------------- | -------- | -------- | ------------------------------------------------------------------------------------------------------------------------------------ |
| `endpoint`                  | string   | yes      | Horizon endpoint, must use `https://` unless `allow_insecure_endpoint = true`. URL must include a host and must not embed userinfo. Redirects are never followed: a `3xx` answer fails the request, so point it at Horizon itself. |
| `allow_insecure_endpoint`   | bool     | no       | When `true`, disables TLS certificate verification on Horizon traffic, including the certificate of an `https://` proxy, and permits an `http://` endpoint. Always emits a `WARN` diagnostic. |
| `profile`                   | string   | yes      | Horizon WebRA profile that issues SPIRE intermediate CAs.                                                                            |
| `password_auth` block       | block    | one of   | Local-account credentials. Mutually exclusive with `cert_auth` and `service_account_auth`.                                            |
| `cert_auth` block           | block    | one of   | mTLS credentials. Mutually exclusive with `password_auth` and `service_account_auth`.                                                 |
| `service_account_auth` block| block    | one of   | Horizon JWKS service account and a JWT read from a file (Horizon `>= 2.10.0`). Mutually exclusive with `password_auth` and `cert_auth`. |
| `ca_bundle_path`            | string   | no       | Path to a PEM bundle of CAs trusted for the Horizon TLS handshake. Falls back to `HORIZON_CA_BUNDLE_PATH` when empty. Read at Configure only, so a replaced bundle is used from the next Configure. |
| `proxy_url`                 | string   | no       | HTTP or HTTPS proxy URL (must include a scheme and a host; SOCKS not supported). An HTTPS proxy's certificate is verified against the proxy's host name, with `ca_bundle_path` when it is set, otherwise the system roots, so the bundle must then hold the CA of both the proxy and Horizon. Without `proxy_url` the plugin connects to Horizon directly: the `HTTPS_PROXY`, `HTTP_PROXY` and `NO_PROXY` environment variables are ignored. |
| `owner`                     | string   | no       | Horizon Owner element applied to every issued intermediate.                                                                          |
| `team`                      | string   | no       | Horizon Team element applied to every issued intermediate.                                                                           |
| `contact_email`             | string   | no       | Horizon Contact Email element applied to every issued intermediate.                                                                  |
| `dn_strategy`               | string   | no       | Picks a single CN value from the SPIRE-supplied CSR. One of `cn`, `dns`, `uri`, `ip` (matched in any case), or any literal value. Default `uri`. **Ignored when `dn_template` is set.** See [Subject DN](#subject-dn). |
| `dn_template`               | string   | no       | RFC 4514 DN string, parsed into Horizon subject elements and checked at Configure. **Takes precedence over `dn_strategy`**; when set, the strategy is not consulted. See [Subject DN](#subject-dn). |
| `labels`                    | map      | no       | Operator-supplied Horizon labels. Values may reference `${spire.<key>}` runtime variables; see [Label templates](#label-templates).    |
| `allowed_trust_domains`     | list     | no       | Allowlist of SPIFFE trust domains. Empty (default) permits any. Match is case-sensitive.                                              |
| `timeout`                   | duration | no       | Horizon HTTP timeout, positive. Default `30s`.                                                                                        |
| `max_retries`               | int      | no       | Maximum retries on transient failures (HTTP 5xx, 408, 429, network errors). A TLS failure is not retried: a Horizon certificate that does not verify, or Horizon refusing the client certificate, fails the same way every time. The enrollment submission is retried only when it never reached Horizon (a DNS or connection failure, or a TLS handshake that timed out or was cut off), never after. Must be `>= 0`; `0` disables retries. Default `3`. |
| `retry_backoff`             | duration | no       | Base delay for exponential backoff, positive and at most `1m`. Each retry doubles the delay up to `1m`, then applies ±50 % jitter. Default `1s`.                                                                                     |
| `metrics_addr`              | string   | no       | Optional `host:port` for the Prometheus exposition endpoint. When unset, no listener is started. An address that cannot be bound fails Configure ([troubleshooting](troubleshooting.md), item 7). |

## Authentication blocks

Each field can also come from the environment variable in its "Env fallback" column, which the plugin reads only when the HCL field is empty: a value set in HCL always wins. The block itself must still be declared, and may be empty (`password_auth {}`): environment variables never select an authentication mode.

### `password_auth`

| Field      | Required | Env fallback         |
| ---------- | -------- | -------------------- |
| `api_id`   | yes      | `HORIZON_API_ID`     |
| `api_key`  | yes      | `HORIZON_API_KEY`    |

Headers `X-Api-ID` and `X-Api-Key` are added to every Horizon request.

### `cert_auth`

| Field              | Required | Env fallback                   |
| ------------------ | -------- | ------------------------------ |
| `client_cert_path` | yes      | `HORIZON_CLIENT_CERT_PATH`     |
| `client_key_path`  | yes      | `HORIZON_CLIENT_KEY_PATH`      |

PEM-encoded files. Both required. The plugin presents the certificate during the Horizon TLS handshake. Both files are read at Configure only, so a renewed certificate is used from the next Configure.

### `service_account_auth`

Requires Horizon `>= 2.10.0`.

| Field        | Required | Env fallback                         |
| ------------ | -------- | ------------------------------------ |
| `name`       | yes      | `HORIZON_SERVICE_ACCOUNT`            |
| `token_path` | yes      | `HORIZON_SERVICE_ACCOUNT_TOKEN_PATH` |

The plugin authenticates as a Horizon service account with a short-lived JWT issued by an identity provider Horizon trusts, such as the Kubernetes API server, GitLab CI or GitHub Actions. In Horizon, the service account declares the JWKS that verifies the token's signature (a static key set, or a URL Horizon fetches and refreshes itself), the rules its claims must satisfy, and the roles it is granted. Grant it only the right to enroll on the SPIRE profile.

How the plugin uses it:

- Headers `X-API-SVA` (the account name) and `X-API-TOKEN` (the JWT) are added to every Horizon request. Horizon opens no session for a service account, so the token travels on every call. The token is not sent as `Authorization: Bearer`, because Horizon applies its CSRF check to any non-GET request carrying an `Authorization` header, and an enrollment is a POST.
- `token_path` is read on every request, so a token rotated in place is used without restarting SPIRE Server. The file must hold one compact JWT; surrounding whitespace is ignored.
- The file is also read once at Configure, so a missing or empty file, or one that does not hold a single token (whitespace or control characters inside it), fails the configuration instead of the first mint. The JWT itself (structure, signature, expiry) is checked only by Horizon, when a mint sends it.
- The plugin never obtains or renews the token itself. Something else must keep the file current: on Kubernetes, a projected service-account token, which the kubelet rotates (see the [worked example](#service-account-on-kubernetes)); elsewhere, a sidecar or a timer that fetches a fresh token from the identity provider and replaces the file atomically. Once the token expires, Horizon answers `401`.
- A token that cannot be read fails the attempt before anything is sent to Horizon, and is not retried.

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

The plugin rejects the combination `dn_template` + custom-literal `dn_strategy` (any string outside `cn`/`dns`/`uri`/`ip`, in any case) at Configure time, because that pairing is ambiguous and almost always a misconfiguration. Standard `dn_strategy` values combined with a non-empty `dn_template` are accepted but the strategy is silently ignored; the template alone determines the DN.

### `dn_strategy` (default mechanism)

Builds a single-element DN of the form `CN=<value>` where the value comes from the CSR or from a fixed literal.

| Value           | CN comes from                              | Fails when                   |
| --------------- | ------------------------------------------ | ---------------------------- |
| `cn`            | `csr.Subject.CommonName`                   | never; empty CN → no DN sent, Horizon profile decides |
| `dns`           | First DNS SAN in the CSR                   | CSR has no DNS SANs          |
| `uri` (default) | First URI SAN (the SPIFFE URI)             | CSR has no URI SANs          |
| `ip`            | First IP SAN, stringified                  | CSR has no IP SANs           |
| any other text  | The literal string itself, used verbatim   | never                        |

The keywords are matched in any case (`URI` is the `uri` strategy, not a literal CN), and the value is trimmed of surrounding whitespace.

`uri` is the default because SPIRE-generated intermediate CSRs always carry the trust-domain SPIFFE URI as a URI SAN.

### `dn_template` (override mechanism)

A comma-separated RFC 4514 DN string. Each entry is `TYPE=VALUE`. The plugin parses it, assigns implicit per-type indices (`cn.1`, `o.1`, `ou.1`, `ou.2`, …), and sends those as Horizon Subject elements. The template is checked at Configure, so a mistake fails there rather than at the first CA rotation.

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
- `TYPE` is one of the attributes Horizon accepts, in any case: `cn`, `e`, `ou`, `st`, `l`, `o`, `c`, `dc`, `uid`, `serialNumber`, `surname`, `givenName`, `unstructuredAddress`, `unstructuredName`, `organizationIdentifier`, `uniqueIdentifier`, `street`, `description`, `t`. The plugin sends Horizon's spelling: `SERIALNUMBER=FR-001` becomes `serialNumber.1`. Any other attribute (`OU1`, `EMAILADDRESS`, `SN`) is a fatal Configure error.
- Literal commas inside a value must be backslash-escaped in the DN: `CN=Acme\, Inc.,O=Acme` sends `Acme, Inc.`. A backslash escapes the character after it (`\\` in the DN is one backslash); a value ending in a lone backslash is a fatal Configure error.
- HCL resolves its own backslash escapes before the plugin parses the DN, and refuses `\,`, so double every DN backslash in `server.conf`: `dn_template = "CN=Acme\\, Inc.,O=Acme"`. A literal backslash in a value is `\\\\` in HCL.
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

The plugin exposes the following runtime values that operator label templates can reference via `${spire.<key>}` substitution. The plugin does not inject any Horizon labels of its own; operators decide which Horizon labels to populate, with what.

| Variable                 | Value                                                                                       |
| ------------------------ | ------------------------------------------------------------------------------------------- |
| `${spire.trust_domain}`  | The trust domain extracted from the CSR's SPIFFE URI SAN. Omitted when the CSR has none.    |
| `${spire.spire_role}`    | Always `intermediate-ca`.                                                                    |
| `${spire.issued_by}`     | Always `horizon-spire-upstreamauthority-plugin`.                                             |
| `${spire.plugin_version}`| Build-time `-ldflags -X main.version=...` string: the release version for a released binary, `dev` for a binary built without the flag. |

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
| `horizon_spire_mint_total`                        | counter   | `outcome`          | MintX509CA invocations grouped by outcome (`success`, `csr_invalid`, `trust_domain_denied`, `enroll_build_failed`, `horizon_error`, `horizon_pending`, `horizon_denied`, `submit_outcome_unknown`, `horizon_response_unreadable`, `chain_fetch_failed`, `chain_decode_failed`, `chain_rejected`, `stream_send_failed`, `circuit_open`). `chain_rejected` means Horizon issued a certificate the plugin's checks refused; `circuit_open` means the plugin did not submit because an earlier mint failed after Horizon acted. See [troubleshooting](troubleshooting.md). |
| `horizon_spire_mint_duration_seconds`             | histogram | -                  | MintX509CA duration, from SPIRE's request to the response sent back, excluding the time SPIRE then keeps the stream open. Buckets sized to typical Horizon latency. A mint is counted in `horizon_spire_mint_total` at the same moment. |
| `horizon_spire_horizon_request_total`             | counter   | `path`, `status`   | Outbound HTTP requests issued to Horizon. `path` is the route template (`/api/v1/requests/submit`, `/api/v1/rfc5280/tc`, `/api/v1/rfc5280/tc/{pem}`), never the concrete path. `status` is bucketed (`2xx`/`3xx`/`4xx`/`5xx`/`other`/`error`/`oversize`), `other` being an HTTP status outside 200-599. |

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

### mTLS with a trust-domain allowlist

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

        allowed_trust_domains = ["example.org", "internal.example.org"]
    }
}
```

### Service account on Kubernetes

SPIRE Server runs as the Kubernetes service account `spire-server` in the `spire` namespace. A projected token with a Horizon-specific audience replaces any long-lived Horizon credential:

```yaml
# SPIRE Server pod spec (excerpt)
spec:
  serviceAccountName: spire-server
  containers:
    - name: spire-server
      volumeMounts:
        - name: horizon-token
          mountPath: /var/run/secrets/horizon
          readOnly: true
  volumes:
    - name: horizon-token
      projected:
        sources:
          - serviceAccountToken:
              path: token
              audience: horizon
              expirationSeconds: 3600
```

```hcl
UpstreamAuthority "horizon" {
    plugin_cmd      = "/opt/spire/plugins/bin/horizon-spire-upstreamauthority-plugin"
    plugin_checksum = "<sha256>"

    plugin_data {
        endpoint = "https://horizon.example.com"
        profile  = "spire-intermediate-ca"

        service_account_auth {
            name       = "spire-server"
            token_path = "/var/run/secrets/horizon/token"
        }

        ca_bundle_path = "/etc/spire/horizon-ca.pem"
    }
}
```

The kubelet rotates the token before it expires (once it is older than 80% of its lifetime, or 24 hours), and the plugin picks up the new file on its next request. On the Horizon side, the `spire-server` service account trusts the cluster's key set: the `jwks_uri` of the cluster's service-account issuer when Horizon can reach it, or a static copy of that key set otherwise (which then has to be updated when the cluster rotates its signing keys). Its claim rules should pin the issuer (`iss`), the audience (`aud = horizon`) and the subject (`sub = system:serviceaccount:spire:spire-server`), so no other workload of the cluster can use the account.

## See also

- [Install guide](install.md)
- [Troubleshooting](troubleshooting.md)
- [Security policy](../SECURITY.md)
