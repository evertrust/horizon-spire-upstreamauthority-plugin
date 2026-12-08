# Troubleshooting

This page lists the most common operator-facing issues. For configuration field meanings, see [usage.md](usage.md).

## Diagnose

The plugin logs at `INFO` when Configure completes (`horizon upstreamauthority plugin configured`) and when Horizon issues an intermediate (`Horizon issued SPIRE intermediate`); at `WARN` for configuration warnings, such as `allow_insecure_endpoint`, and when a Horizon response does not match the `horizon-go` model; at `ERROR` when an enrollment submission fails, when Horizon issues a certificate SPIRE cannot use, when a mint fails after Horizon acted on its request and the plugin stops submitting for a while (item 12), and when the metrics listener stops unexpectedly or a reconfigure loses it (item 7). `spire-server validate` prints the plugin's configuration diagnostics with an `error:` or `warning:` prefix; at Configure, a fatal one fails with `invalid plugin_data: <message>` and each warning is logged as `plugin configuration warning`. Every `MintX509CA` log line includes a `request_id` field; the same value is sent as the `X-Request-Id` header to Horizon for correlation across both systems.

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

### 3. `password_auth, cert_auth and service_account_auth are mutually exclusive`

Only one primary authentication mode is permitted. Keep one block and remove the others.

### 4. `Horizon profile returned status=pending`

The plugin only consumes profiles that auto-approve enrollment requests. If your profile has a manual approval step, the plugin returns `FailedPrecondition` and SPIRE Server blocks rotation. Either:

- Configure the Horizon profile to auto-approve, or
- Use a separate profile dedicated to the SPIRE plugin.

### 5. `verify Horizon chain: ...`

The plugin checks what Horizon returns before SPIRE sees it. When a check fails, the mint fails with `verify Horizon chain:` followed by the check, the `horizon_spire_mint_total` outcome is `chain_rejected`, and an `ERROR` line names the Horizon certificate (`cert_id`). That certificate was issued and stays in Horizon: the plugin has no permission to revoke it, so revoke it there if your policy requires it. The plugin then stops submitting for a while (see item 12) instead of letting SPIRE's retries issue a new certificate every 10 seconds.

- `issued certificate is not a CA allowed to sign certificates`: the Horizon profile issues an end-entity certificate (for example a server and client profile). SPIRE needs a CA: configure the profile to issue a certificate with basic constraints `CA:TRUE` and the `keyCertSign` key usage.
- `issued certificate does not carry the CSR's public key`: the profile does not use the key of the CSR SPIRE submitted (for example it generates the key server-side). SPIRE holds only the CSR's private key and cannot sign with any other.
- `chain is not signed in order`: a certificate in Horizon's chain is not signed by the next one. Check the issuing CA's chain in Horizon.
- `last chain entry is not a self-signed CA`: Horizon's `/api/v1/rfc5280/tc` returned a chain that does not end at a self-signed root, usually because Horizon does not know the issuing CA's own issuer. Import the full chain up to the root into Horizon.

`decode chain: ...`, with the outcome `chain_decode_failed`, is the same situation one step earlier: Horizon returned a certificate or a chain entry that does not parse as X.509, or an empty trust chain (`chain returned no certificates`). The `ERROR` line names the certificate, which stays in Horizon, and the plugin stops submitting for a while, as above.

### 6. `metrics_addr "<addr>" is not a valid host:port listen address`

`metrics_addr` requires a numeric port. Use `127.0.0.1:9090`, not `localhost:prometheus`. Bind to a loopback interface unless the host network is trusted; the metrics expose certificate issuance cadence and rate.

### 7. `start metrics listener: listen tcp <addr>: bind: address already in use`

Configure binds a metrics listener only when `metrics_addr` changes. With the same `metrics_addr`, the running listener and its series are kept. With a new `metrics_addr`, the plugin binds the new address and then shuts the previous listener down. When the new address has the port the previous listener holds, for example `127.0.0.1:9090` to `localhost:9090` or `0.0.0.0:9090`, the two cannot be bound side by side, so the plugin releases the previous listener first.

When the bind fails, Configure fails with this error and leaves the plugin as it was: the previous configuration and listener, if any, stay in use. Another process holds the address: change `metrics_addr` to a free port or stop that process.

If the previous listener was released first and its address cannot be bound again either, the plugin runs without a metrics listener and logs `metrics listener lost` at `ERROR`. The next Configure binds `metrics_addr` again.

### 8. `cert_auth.client_key_path (or HORIZON_CLIENT_KEY_PATH) is required`

Both `client_cert_path` and `client_key_path` are required when `cert_auth` is set, and Configure names the one that is missing (`cert_auth.client_cert_path (or HORIZON_CLIENT_CERT_PATH) is required` for the certificate). Each can come from HCL or, when the HCL field is empty, from its environment variable; one from each is fine, but both must end up non-empty.

### 9. `horizon POST /api/v1/requests/submit returned HTTP 400: REQ-XXX: <detail>`

When Horizon rejects a submit, the plugin reads Horizon's JSON error envelope and appends Horizon's error code (`error`) and the first non-empty of `detail`, `message` and `title`, each sanitised and capped at 512 bytes, to the error returned to SPIRE Server. Example log line:

```
level=error msg="Fatal run error" error="rpc error: code = Internal desc = upstreamauthority(horizon): submit enroll: horizon POST /api/v1/requests/submit returned HTTP 400: REQ-002: SAN Element: 'URI' must have at least 1 value(s), found 0; not retried, the request had already reached Horizon"
```

The `REQ-002: ...` part after `returned HTTP 400:` is the Horizon-side diagnostic: look it up in the Horizon admin guide for the exact remediation. A submission Horizon answers with an error status always ends with `; not retried, the request had already reached Horizon`. Common causes:

- `REQ-002 SAN Element: 'URI' must have at least 1 value(s)`: the Horizon profile mandates a URI SAN but the CSR submitted by SPIRE has none. Either relax the profile or ensure SPIRE Server is configured with a trust domain (the SPIFFE URI SAN comes from there).
- Validation errors on `Subject` elements: revisit `dn_strategy` / `dn_template` against the Horizon profile schema. See [Subject DN in usage.md](usage.md#subject-dn).

If nothing but that note follows `returned HTTP <code>`, Horizon returned a non-JSON body (typically a reverse-proxy error page), a body over 64 KiB, or JSON without the envelope fields. Inspect Horizon-side logs using the `X-Request-Id` value the plugin propagates on every request.

### 10. `read service account token`, `service account token file ... is empty` or `does not hold a single compact JWT`

With `service_account_auth`, the plugin reads `token_path` at Configure and before every Horizon request. Check that the file is mounted where `token_path` points, is readable by the SPIRE Server user, and holds exactly one JWT. On Kubernetes, check the projected volume in the SPIRE Server pod spec. During a mint, an unreadable token fails the attempt before anything reaches Horizon, without retries; SPIRE Server tries the mint again later.

### 11. `HTTP 401` with `service_account_auth`

Horizon does not say why it refused a service-account token: the cause appears only in Horizon's technical logs, not in the response and not in audit events. Check, in order:

- Horizon is `>= 2.10.0`.
- `name` matches the service account declared in Horizon.
- The account's JWKS holds the key that signed the token. With a JWKS URL, Horizon must be able to reach it (through its HTTP proxy if one is configured).
- The token's claims satisfy the account's rules, typically `iss`, `aud` and `sub`. Decode the token's payload (it is base64url, not encrypted) to compare.
- The token has not expired. The plugin never renews it; whatever writes the file must.

### 12. `not submitting to Horizon before <time>: the last mint failed after Horizon acted on its request`

SPIRE Server retries a failed CA preparation every 10 seconds. When a mint fails after Horizon has acted on the request, each retry would leave another certificate or request in Horizon, so the plugin stops submitting for a while and answers SPIRE with `Unavailable`, `horizon_spire_mint_total{outcome="circuit_open"}`, without calling Horizon.

It opens after a mint ends with one of these outcomes:

| Outcome | What Horizon has |
| --- | --- |
| `chain_rejected`, `chain_decode_failed` | an issued certificate SPIRE cannot use (item 5) |
| `chain_fetch_failed` | an issued certificate whose trust chain the plugin could not fetch |
| `horizon_response_unreadable` | an accepted request whose answer the plugin could not read |
| `horizon_pending` | a request waiting for approval (item 4) |
| `horizon_denied` | a denied request |
| `submit_outcome_unknown` | a request that reached Horizon and then failed with a 5xx, a timeout or a dropped connection: Horizon may have issued |

A failure before the request reaches Horizon, or a 4xx answer from Horizon (a refused request creates nothing), does not open it.

The first wait is 5 minutes. When it is over, one mint goes through; if that one fails the same way, the wait doubles, up to 1 hour. A successful mint closes it. The error names the failure, the certificate ID when there is one, and the time of the next attempt; an `ERROR` log line says the same when it opens.

Fix the cause first, usually the Horizon profile. Then restart SPIRE Server, or have it reconfigure the plugin, to try again at once instead of waiting.

## Security warnings

The plugin emits a `WARN` log when `allow_insecure_endpoint = true` regardless of the endpoint scheme. This warning is intentional and persistent: the flag flips `InsecureSkipVerify` on the HTTP transport. Production deployments must keep the flag off and use a trusted CA bundle for the Horizon TLS handshake.

## Reporting bugs

Evertrust customers: contact Evertrust support. Support can take your `server.conf`, logs and Horizon details privately.

Community reports go to [GitHub Issues](https://github.com/evertrust/horizon-spire-upstreamauthority-plugin/issues). Include the SPIRE Server, Horizon and plugin versions, the error message, and the `request_id` from a failing `MintX509CA` log line. Do not paste `server.conf` or unredacted logs into a public issue: they name your endpoints and may hold credentials.

Security issues follow [SECURITY.md](../SECURITY.md), never a public issue.
