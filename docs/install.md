# Install

This guide covers installing the Horizon SPIRE UpstreamAuthority plugin alongside an existing SPIRE Server.

## Prerequisites

- SPIRE Server `>= 1.10.0` already deployed.
- A reachable Horizon endpoint (`>= 2.7.0`) with at least one WebRA profile configured to issue intermediate CAs and a Horizon identity (local account, mTLS certificate, or service account on Horizon `>= 2.10.0`) authorised to submit enroll requests against that profile.
- Either:
  - A pre-built plugin binary from [GitHub releases](https://github.com/evertrust/horizon-spire-upstreamauthority-plugin/releases), or
  - Go `1.27` or newer on the build host.

## Option 1: install a release binary

1. Download the archive for your OS and architecture from the releases page. For example, on `linux/amd64`:

   ```bash
   curl -sSL -o plugin.tar.gz \
     https://github.com/evertrust/horizon-spire-upstreamauthority-plugin/releases/latest/download/horizon-spire-upstreamauthority-plugin_<VERSION>_linux_amd64.tar.gz
   tar -xzf plugin.tar.gz
   ```

2. Verify the SHA-256 checksum against the `checksums.txt` artifact published with the release:

   ```bash
   shasum -a 256 horizon-spire-upstreamauthority-plugin
   ```

3. Move the binary to the SPIRE plugin directory and capture its checksum for the SPIRE Server configuration:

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
- Sensitive files (client cert, client key, CA bundle) must be readable by the same owner. Permissions of `0400` for keys and `0444` for certificates are recommended.
- The plugin only ever calls Horizon and exposes no inbound network surface other than the SPIRE plugin pipe.

## Updating

1. Download or build the new version.
2. Replace the binary on disk.
3. Update `plugin_checksum` in `server.conf`.
4. Restart SPIRE Server.

## Uninstalling

Remove the `UpstreamAuthority "horizon"` block from `server.conf`, restart SPIRE Server, then delete the binary.
