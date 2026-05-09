# Security Policy

## Supported versions

The Horizon SPIRE UpstreamAuthority Plugin follows semantic versioning. Until `v1.0.0`, only the latest minor version receives security fixes.

| Version         | Supported |
| --------------- | --------- |
| `0.1.x` (latest)| Yes       |
| Older `0.x`     | No        |

## Reporting a vulnerability

Please report suspected security vulnerabilities privately to the Evertrust security team:

- Email: `security@evertrust.fr`
- PGP key: published at https://www.evertrust.fr/.well-known/security.txt

Include a description of the issue, reproduction steps, the plugin version, the SPIRE Server version, and the impact you observed. Do not open a public GitHub issue for security reports.

## Disclosure timeline

We aim to:

1. Acknowledge receipt within 3 business days.
2. Confirm the vulnerability and provide an initial assessment within 10 business days.
3. Release a fix and a public advisory within 90 days, coordinating disclosure with the reporter where appropriate.

## Scope

In scope:

- The plugin binary released from this repository.
- Configuration handling, authentication, request building, response parsing, and revocation paths.
- Build and release pipelines hosted in this repository.

Out of scope:

- SPIRE Server itself; please report SPIRE issues at https://github.com/spiffe/spire.
- Evertrust Horizon itself; commercial customers should use the Evertrust support channel.
- Third-party dependencies (please report to the respective project upstream).
