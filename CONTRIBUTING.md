# Contributing

Thank you for considering a contribution to the Horizon SPIRE UpstreamAuthority Plugin.

## Reporting issues

Please report bugs and feature requests through [GitHub Issues](https://github.com/evertrust/horizon-spire-upstreamauthority-plugin/issues). Include the SPIRE Server, Horizon and plugin versions, the error message, and the `request_id` from the failing log line. Do not paste `server.conf` or unredacted logs into a public issue. Evertrust customers should contact Evertrust support instead, which can take configuration and logs privately.

For suspected security issues, do **not** open a public issue; see [SECURITY.md](SECURITY.md).

## Development setup

Requirements:

- [mise](https://mise.jdx.dev), which installs the Go toolchain and the analysis tools pinned in `mise.toml`
- Docker (for the optional end-to-end test suite), with pull access to a registry that serves the Horizon image `horizon:<HRZ_VERSION>`. Set `REGISTRY_URL` to that registry and project, such as `registry.example.com/library`, and run `docker login` first if it needs credentials. `HRZ_VERSION` defaults to `2.8.0`, the only version with fixtures under `test/e2e/fixtures`. To run a newer Horizon, set `HRZ_FIXTURES_VERSION=2.8` as well: Horizon starts from the 2.8 database dump and migrates it. CI runs the suite against Horizon `2.8.14` and `2.12.2` that way, with `E2E_REQUIRED=1`, which makes a missing `HORIZON_LICENSE` fail the suite instead of skipping it.
- `mongoimport` from MongoDB Database Tools (only required for the e2e suite)

Get the source:

```bash
git clone https://github.com/evertrust/horizon-spire-upstreamauthority-plugin.git
cd horizon-spire-upstreamauthority-plugin
mise install
mise run test
```

Useful tasks (`mise tasks` lists them all):

| Task                  | Description                                                           |
| --------------------- | --------------------------------------------------------------------- |
| `mise run build`      | Build the plugin binary into `bin/`                                   |
| `mise run test`       | Run unit tests with the race detector                                 |
| `mise run lint`       | Run `golangci-lint`                                                   |
| `mise run vet`        | Run `go vet`                                                          |
| `mise run tidy`       | `go mod tidy` in both modules                                         |
| `mise run coverage`   | Generate `coverage.html` and print summary                            |
| `mise run fuzz`       | Run fuzz targets for FUZZTIME (default 30s)                           |
| `mise run spire-host` | Run the SPIRE plugin-host conformance smoke test                      |
| `mise run scan`       | Run `gosec` and `govulncheck`                                         |
| `mise run licenses`   | Rewrite `NOTICE` and collect third-party licences into `_build/`; run it after a dependency change and commit `NOTICE` |
| `mise run licenses-check` | Fail on a licence not accepted in the binary or on a stale `NOTICE` |
| `mise run e2e`        | Run end-to-end tests (Docker, `mongoimport`, a Horizon licence in `HORIZON_LICENSE`) |
| `mise run check`      | The CI gate except the SPIRE host test: `tidy-check`, `vet`, `lint`, `licenses-check`, `test`, `scan` |

## Pull request workflow

1. Fork the repository and create a topic branch from `main`.
2. Add tests for any behaviour change. The plugin targets at least 80% line coverage on `internal/horizon/...` with the race detector enabled.
3. Run `mise run check` and `mise run spire-host` locally and ensure both are green. Together they are what CI requires before merge.
4. Open a pull request describing the change, the motivation, and any operator-visible impact.
5. PRs are reviewed by Evertrust engineering. Expect at least one review round before merge.

## Toolchain changes

`mise.toml` pins every tool, and `mise.lock` records each one's version and, for downloaded archives, its URL and checksum. Installs are locked: a pin that is not in `mise.lock` fails `mise install`. After changing a pin in `mise.toml`, run `mise lock` and commit `mise.lock` in the same pull request.

## Coding conventions

- Standard Go formatting (`gofumpt`, `goimports`).
- All public symbols documented with one-line Go doc comments.
- Errors include actionable context.
- Logs through `hclog` only. Never log secrets or full upstream error bodies.
- Configuration changes update `docs/usage.md` in the same PR.

## Commit messages

Pull requests are squash-merged, so the pull request title becomes the commit on `main`. Write it as a [Conventional Commit](https://www.conventionalcommits.org/en/v1.0.0/): the release tooling reads it to choose the next version and to write the changelog.

```
feat: add proxy_url support to Configure
fix: reject inline PEM in cert_auth block
docs: clarify dn_strategy fallback ordering
test: cover trust-domain whitelist edge cases
```

A `fix` gives a patch release, a `feat` a minor one, and a `!` after the type or a `BREAKING CHANGE:` footer a major one. `docs`, `test`, `ci`, `build`, `refactor` and `chore` commits stay out of the changelog.

## Releases

[release-please](https://github.com/googleapis/release-please) cuts the releases, in `.github/workflows/release-please.yml`:

1. Every push to `main` updates the release pull request, `chore(main): release <version>`. It holds the next version and its `CHANGELOG.md` entry.
2. GitHub Actions opens that pull request, so its checks do not start on their own. Before merging it, a maintainer chooses "Approve workflows to run" on the pull request. The workflow starts E2E on the release branch itself; if the two E2E checks do not appear, run the E2E workflow by hand on that branch.
3. Merging that pull request tags `v<version>` and publishes the GitHub release with its notes.
4. The same workflow run builds the archives with goreleaser, attests their build provenance, then uploads them to the release. If that job fails, choose "Re-run failed jobs". "Re-run all jobs" finds no release left to cut and skips the build.

The release pull request opens once `main` holds a `feat`, `fix`, `perf` or `revert` commit, or a breaking change. Dependabot updates are `chore(deps)` commits and do not open it. To release them, or to choose the version yourself, end the squash commit message of a pull request with a `Release-As: 1.2.3` footer.

## License

By submitting a contribution you agree that it is released under the Apache License, Version 2.0 of the project.
