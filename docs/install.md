# Install

This guide covers installing the Horizon SPIRE UpstreamAuthority plugin alongside an existing SPIRE Server.

## Prerequisites

- SPIRE Server `>= 1.11.0` already deployed.
- A reachable Horizon endpoint (`>= 2.8.0`) with at least one WebRA profile configured to issue intermediate CAs and a Horizon identity (local account, mTLS certificate, or service account on Horizon `>= 2.10.0`) authorised to submit enroll requests against that profile.
- Either:
  - A pre-built plugin binary from [GitHub releases](https://github.com/evertrust/horizon-spire-upstreamauthority-plugin/releases) (Linux `amd64` or `arm64`), or
  - git, and either mise or Go `1.27` or newer, on the build host (Option 2).

## Option 1: install a release binary

Release archives are built for Linux, `amd64` and `arm64`. On macOS, build from source (Option 2).

1. Download the archive for your architecture and the release's `checksums.txt`. For example, version `<VERSION>` on `linux/amd64`:

   ```bash
   BASE=https://github.com/evertrust/horizon-spire-upstreamauthority-plugin/releases/download/v<VERSION>
   ARCHIVE=horizon-spire-upstreamauthority-plugin_<VERSION>_linux_amd64.tar.gz
   curl -sSLO "$BASE/$ARCHIVE"
   curl -sSLO "$BASE/checksums.txt"
   ```

2. Check the archive against `checksums.txt`, which lists every archive and SBOM of the release:

   ```bash
   sha256sum --ignore-missing -c checksums.txt
   ```

3. Optionally, check that GitHub Actions built the archive from this repository. Each release carries a signed build provenance attestation:

   ```bash
   gh attestation verify "$ARCHIVE" --repo evertrust/horizon-spire-upstreamauthority-plugin
   ```

   The release also ships an SPDX SBOM per archive (`<archive>.sbom.json`).

   Besides the binary, each archive holds `LICENSE`, `NOTICE`, `README.md` and `THIRD_PARTY_LICENSES`, the licences of the modules linked into the binary.

4. Extract the archive:

   ```bash
   tar -xzf "$ARCHIVE"
   ```

5. Move the binary to the SPIRE plugin directory and capture its checksum for the SPIRE Server configuration:

   ```bash
   sudo install -m 0755 horizon-spire-upstreamauthority-plugin /opt/spire/plugins/bin/
   export PLUGIN_CHECKSUM=$(shasum -a 256 /opt/spire/plugins/bin/horizon-spire-upstreamauthority-plugin | awk '{print $1}')
   echo "$PLUGIN_CHECKSUM"
   ```

## Option 2: build from source

1. Clone the repository:

   ```bash
   git clone https://github.com/evertrust/horizon-spire-upstreamauthority-plugin.git
   cd horizon-spire-upstreamauthority-plugin
   ```

2. Build with [mise](https://mise.jdx.dev), which installs the Go toolchain pinned in `mise.toml`:

   ```bash
   mise install
   mise run build
   ```

   `mise.lock` pins the tools for Linux (`x64`, `arm64`) and Apple-silicon macOS. Without mise, Go `1.27` or newer builds the same binary:

   ```bash
   go build -ldflags "-s -w -X main.version=$(git describe --tags --always --dirty 2>/dev/null || echo dev)" \
     -o bin/horizon-spire-upstreamauthority-plugin ./cmd/horizon-spire-upstreamauthority-plugin
   ```

3. The binary lands at `bin/horizon-spire-upstreamauthority-plugin`. Install it the same way as the release binary in Option 1.

## Configure SPIRE Server

Add an `UpstreamAuthority` block to your `server.conf`:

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

Restart SPIRE Server. The plugin emits a `horizon upstreamauthority plugin configured` log line on successful Configure. Verify with:

```bash
sudo journalctl -u spire-server --since "5 minutes ago" | grep horizon
```

For the full configuration surface, see [usage.md](usage.md).

## Permissions

- The plugin binary must be readable and executable by the SPIRE Server process owner.
- Sensitive files (client cert, client key, service-account token, CA bundle) must be readable by the same owner. Permissions of `0400` for keys and `0444` for certificates are recommended.
- The plugin connects only to the configured Horizon endpoint, through `proxy_url` when one is set. Its inbound surface is the SPIRE plugin pipe, plus the Prometheus listener when `metrics_addr` is set: bind that to a loopback address.

## Updating

1. Download or build the new version.
2. Replace the binary on disk.
3. Update `plugin_checksum` in `server.conf`.
4. Restart SPIRE Server.

## Uninstalling

Remove the `UpstreamAuthority "horizon"` block from `server.conf`, restart SPIRE Server, then delete the binary.
