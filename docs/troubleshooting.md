# Troubleshooting

This page lists the most common operator-facing issues. For configuration field meanings, see [usage.md](usage.md).

## Diagnose

The plugin emits `INFO` on lifecycle (Configure complete, MintX509CA OK), `WARN` on retries and deprecated config, `ERROR` on parsable failure. Diagnostics from `Validate` carry `error:` or `warning:` prefixes in the SPIRE Server logs. Every `MintX509CA` log line includes a `request_id` field; the same value is sent as the `X-Request-Id` header to Horizon for correlation across both systems.

## Top issues

### 1. `endpoint must use https`

The plugin rejects an `http://` endpoint by default. To opt out (only acceptable in local development against a Horizon test instance behind a trusted proxy), set:

```hcl
allow_insecure_endpoint = true
```

The plugin then emits a permanent `WARN` on every Configure. TLS certificate verification is also disabled.

### 2. `endpoint must not embed userinfo`

`https://user:pass@horizon.example.com` is rejected. Move the credentials into a `password_auth` block:

```hcl
password_auth {
    api_id  = "user"
    api_key = "pass"
}
```

### 3. `password_auth and cert_auth are mutually exclusive`

Only one primary authentication mode is permitted. Pick one block and remove the other.

### 4. `revocation_reason is required when revoke_previous_on_rotate = true`

When opting into plugin-driven revocation, set the reason explicitly. Acceptable values are `UNSPECIFIED`, `KEYCOMPROMISE`, `CACOMPROMISE`, `AFFILIATIONCHANGED`, `SUPERSEDED`, `CESSATIONOFOPERATION`.

### 5. `Horizon profile returned status=pending`

The plugin only consumes profiles that auto-approve enrollment requests. If your profile has a manual approval step, the plugin returns `FailedPrecondition` and SPIRE Server blocks rotation. Either:

- Configure the Horizon profile to auto-approve, or
- Use a separate profile dedicated to the SPIRE plugin.

### 6. `last chain entry is not a self-signed CA`

Horizon's `/api/v1/rfc5280/tc` returned a chain whose final entry is not self-signed. The plugin refuses to promote a non-anchor to `UpstreamX509Roots`. Verify the issuing CA in Horizon is configured correctly (the chain must terminate at a self-signed root).

### 7. `metrics_addr is not a valid host:port listen address`

`metrics_addr` requires a numeric port. Use `127.0.0.1:9090`, not `localhost:prometheus`. Bind to a loopback interface unless the host network is trusted; the metrics expose certificate issuance cadence and rate.

### 8. `EADDRINUSE` from the metrics listener on Configure

The plugin shuts down the previous metrics listener before binding the new one, so a Configure RPC with the same `metrics_addr` should succeed. If the address is held by another process, Configure fails. Either change `metrics_addr` to a free port or stop the conflicting process.

### 9. `client_key is required for mTLS authentication`

Both `client_cert_path` and `client_key_path` are required when `cert_auth` is set. If you supply one via env (`HORIZON_CLIENT_CERT_PATH`) and one via HCL, the plugin still requires both to be non-empty.

### 10. `horizon POST /api/v1/requests/submit returned HTTP 400: REQ-XXX: <detail>`

When Horizon rejects a submit, the plugin extracts the structured fields from Horizon's JSON error envelope (`error`, `message`, `title`, `detail`) and appends them to the error returned to SPIRE Server. Example log line:

```
level=error msg="Fatal run error" error="rpc error: code = Internal desc = upstreamauthority(horizon): submit enroll: submit enroll: horizon POST /api/v1/requests/submit returned HTTP 400: REQ-002: SAN Element: 'URI' must have at least 1 value(s), found 0"
```

The `REQ-002: ...` suffix is the Horizon-side diagnostic. Look it up in the Horizon admin guide for the exact remediation. Common causes:

- `REQ-002 SAN Element: 'URI' must have at least 1 value(s)`: the Horizon profile mandates a URI SAN but the CSR submitted by SPIRE has none. Either relax the profile or ensure SPIRE Server is configured with a trust domain (the SPIFFE URI SAN comes from there).
- Validation errors on `Subject` elements: revisit `dn_strategy` / `dn_template` against the Horizon profile schema. See [Subject DN in usage.md](usage.md#subject-dn).

If the suffix is absent (only `returned HTTP <code>` is printed), Horizon either returned a non-JSON body (typically a reverse-proxy error page) or a body that did not match the envelope schema. Inspect Horizon-side logs using the `X-Request-Id` value the plugin propagates on every request.

## Security warnings

The plugin emits a `WARN` log when `allow_insecure_endpoint = true` regardless of the endpoint scheme. This warning is intentional and persistent: the flag flips `InsecureSkipVerify` on the HTTP transport. Production deployments must keep the flag off and use a trusted CA bundle for the Horizon TLS handshake.

## Reporting bugs

Open a GitHub issue with the SPIRE Server version, Horizon version, plugin version, the relevant section of `server.conf` (with secrets redacted), and the `request_id` from a failing `MintX509CA` log line.
