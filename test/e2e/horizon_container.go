// Copyright 2026 Evertrust SAS
// SPDX-License-Identifier: Apache-2.0

//go:build e2e

// Package e2e contains the integration test suite that exercises the plugin
// against a real Horizon instance brought up via testcontainers-go. The
// suite is gated by the e2e build tag and the HORIZON_LICENSE environment
// variable (the Horizon image refuses to start without a license). Run with
//
//	mise run e2e
//
// or
//
//	go test -tags=e2e -count=1 ./test/e2e/...
//
// Required environment:
//
//	HORIZON_LICENSE - contents of a valid Horizon license
//	HRZ_VERSION     - Horizon container tag (e.g. "2.9.0")
//	MONGO_VERSION   - MongoDB container tag (e.g. "7.0")
//
// The DB dump under fixtures/horizon_conf/<major>/db must match HRZ_VERSION.
package e2e

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/network"
	"github.com/testcontainers/testcontainers-go/wait"
	"golang.org/x/sync/errgroup"
)

// Defaults credential / profile names match the DB dumps under fixtures/.
// They are the conventional Horizon admin credentials used across the
// terraform-provider-horizon e2e suite.
const (
	AdminUsername      = "administrator"
	AdminPassword      = "kVQF8XWPbrSTSx32QFhZUMbU" // #nosec G101 -- test-only fixture credential
	IntermediateCAProf = "spire-intermediate-ca"
)

// HorizonInstance bundles the three containers that make up a working
// Horizon deployment: MongoDB, the Horizon application, and an Nginx in
// front of Horizon to terminate TLS and serve REST. The Docker network is
// owned by the instance and removed by Down so repeated suite runs do not
// exhaust the daemon's address pool.
type HorizonInstance struct {
	Mongo   testcontainers.Container
	Horizon testcontainers.Container
	Nginx   testcontainers.Container
	// URL is Nginx's HTTPS endpoint. Its certificate is signed by a CA made
	// for this run: CAPath holds that CA, for the plugin's ca_bundle_path,
	// and Client trusts it, for the calls tests make to Horizon themselves.
	URL    string
	CAPath string
	Client *http.Client
	netRm  func(context.Context) error
}

// Up brings up the three containers, loads the Horizon database dump, and
// returns a HorizonInstance pointing at the Nginx HTTPS endpoint. The caller
// is responsible for invoking Down on test cleanup.
//
// The function returns errSkip when HORIZON_LICENSE is unset, signalling to
// the caller that the test should be skipped, unless E2E_REQUIRED is set:
// CI sets it so that a missing licence fails the run instead of passing
// unseen. Any other error is treated as a setup failure.
func Up(ctx context.Context, t *testing.T) (*HorizonInstance, error) {
	t.Helper()

	license := os.Getenv("HORIZON_LICENSE")
	if license == "" {
		if os.Getenv("E2E_REQUIRED") != "" {
			return nil, errors.New("HORIZON_LICENSE is unset but E2E_REQUIRED is set: the end-to-end suite must run, not skip")
		}
		return nil, errSkip
	}

	hrzVersion := envOrDefault("HRZ_VERSION", "2.8.0")
	fixtures := fixturesVersion(hrzVersion)
	image, err := horizonImage(hrzVersion)
	if err != nil {
		return nil, err
	}
	mongoVersion := envOrDefault("MONGO_VERSION", "7.0")

	hosts, err := nginxHosts(ctx)
	if err != nil {
		return nil, fmt.Errorf("nginx: %w", err)
	}
	serverTLS, err := newServerTLS(t.TempDir(), hosts)
	if err != nil {
		return nil, fmt.Errorf("nginx: TLS: %w", err)
	}

	netResource, err := network.New(ctx)
	if err != nil {
		return nil, fmt.Errorf("docker network: %w", err)
	}
	cleanupNet := func() { _ = netResource.Remove(ctx) }

	mongo, mongoExternal, err := startMongo(ctx, mongoVersion, netResource.Name)
	if err != nil {
		cleanupNet()
		return nil, fmt.Errorf("mongo: %w", err)
	}

	if err := loadDBDump(ctx, t, fixtures, mongoExternal); err != nil {
		_ = mongo.Terminate(ctx)
		cleanupNet()
		return nil, fmt.Errorf("load db dump: %w", err)
	}

	hrzName := fmt.Sprintf("horizon-%d", time.Now().UnixNano())
	extraEnv, err := loadHorizonEnvFile(fixtures)
	if err != nil {
		_ = mongo.Terminate(ctx)
		cleanupNet()
		return nil, fmt.Errorf("horizon: load .env: %w", err)
	}
	horizon, err := startHorizon(ctx, hrzName, image, license, mongoInternalCS(ctx, mongo), netResource.Name, extraEnv)
	if err != nil {
		dumpHorizonLogs(ctx, t, horizon)
		_ = mongo.Terminate(ctx)
		cleanupNet()
		return nil, fmt.Errorf("horizon: %w", err)
	}

	nginx, httpsURL, err := startNginx(ctx, hrzName, netResource.Name, serverTLS)
	if err != nil {
		_ = horizon.Terminate(ctx)
		_ = mongo.Terminate(ctx)
		cleanupNet()
		return nil, fmt.Errorf("nginx: %w", err)
	}

	return &HorizonInstance{
		Mongo:   mongo,
		Horizon: horizon,
		Nginx:   nginx,
		URL:     httpsURL,
		CAPath:  serverTLS.CAPath,
		Client:  serverTLS.client(),
		netRm:   netResource.Remove,
	}, nil
}

// Down terminates every container in reverse start order, removes the Docker
// network, and ignores the individual termination errors so cleanup always
// runs to completion even after partial setup failures.
func (h *HorizonInstance) Down(ctx context.Context) {
	if h == nil {
		return
	}
	if h.Nginx != nil {
		_ = h.Nginx.Terminate(ctx)
	}
	if h.Horizon != nil {
		_ = h.Horizon.Terminate(ctx)
	}
	if h.Mongo != nil {
		_ = h.Mongo.Terminate(ctx)
	}
	if h.netRm != nil {
		_ = h.netRm(ctx)
	}
}

// errSkip is the sentinel returned by Up when prerequisites are missing. The
// suite_test treats it as a t.Skip so the suite is silent in environments
// without Horizon credentials.
var errSkip = errors.New("e2e prerequisites missing: set HORIZON_LICENSE")

// majorVersion returns the "MAJOR.MINOR" prefix of a SemVer-shaped version
// string. Returns an error when version contains fewer than two
// dot-separated segments to avoid panicking on a malformed HRZ_VERSION env.
func majorVersion(version string) (string, error) {
	parts := strings.Split(version, ".")
	if len(parts) < 2 {
		return "", fmt.Errorf("version %q must be in MAJOR.MINOR[.PATCH] form", version)
	}
	return parts[0] + "." + parts[1], nil
}

func envOrDefault(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func startMongo(ctx context.Context, version, networkName string) (testcontainers.Container, string, error) {
	req := testcontainers.ContainerRequest{
		Image:        "mongo:" + version,
		ExposedPorts: []string{"27017/tcp"},
		WaitingFor: wait.ForAll(
			wait.ForLog("aiting for connections"),
			wait.ForListeningPort("27017/tcp"),
		),
		Networks: []string{networkName},
	}
	c, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
		ContainerRequest: req,
		Started:          true,
	})
	if err != nil {
		return nil, "", err
	}
	endpoint, err := c.Endpoint(ctx, "mongodb")
	if err != nil {
		_ = c.Terminate(ctx)
		return nil, "", err
	}
	return c, endpoint + "/horizon", nil
}

func mongoInternalCS(ctx context.Context, mongo testcontainers.Container) string {
	insp, err := mongo.Inspect(ctx)
	if err != nil {
		return ""
	}
	// Docker prefixes container names with "/"; Podman does not. TrimPrefix
	// is a no-op when the prefix is absent so the call is safe on both.
	return fmt.Sprintf("mongodb://%s:27017/horizon", strings.TrimPrefix(insp.Name, "/"))
}

func loadDBDump(ctx context.Context, t *testing.T, version, externalCS string) error {
	t.Helper()
	major, err := majorVersion(version)
	if err != nil {
		return err
	}
	cwd, err := os.Getwd()
	if err != nil {
		return err
	}
	dbPath := filepath.Join(cwd, "fixtures", "horizon_conf", major, "db")
	entries, err := os.ReadDir(dbPath)
	if err != nil {
		return fmt.Errorf("read fixtures %s: %w (download from terraform-provider-horizon)", dbPath, err)
	}
	g, gctx := errgroup.WithContext(ctx)
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		g.Go(func() error {
			// Use the errgroup-derived context so a failure in one import
			// cancels the rest instead of letting them run to completion.
			cmd := exec.CommandContext(
				gctx, "mongoimport", // #nosec G204 -- controlled args, fixture filenames
				"--db=horizon",
				"--jsonArray",
				"--file="+filepath.Join(dbPath, name),
				externalCS,
			)
			if out, err := cmd.CombinedOutput(); err != nil {
				return fmt.Errorf("mongoimport %s: %w\n%s", name, err, out)
			}
			return nil
		})
	}
	return g.Wait()
}

func startHorizon(ctx context.Context, name, image, license, mongoCS, networkName string, extraEnv map[string]string) (testcontainers.Container, error) {
	env := map[string]string{
		// LICENSE is the Horizon container env key for the license value.
		// Do not log the `license` variable; GitHub Actions redacts the
		// raw secret string but a derived value would not be redacted.
		"LICENSE":                 license,
		"MONGODB_URI":             mongoCS,
		"APPLICATION_SECRET":      "arandomsecretthatisverylongotherwiseplaywillnotbehappy", // #nosec G101 -- ephemeral test container secret
		"EVENT_SEAL_SECRET":       "arandomsecretthatisverylongotherwiseplaywillnotbehappy", // #nosec G101 -- ephemeral test container secret
		"HOSTS_ALLOWED.0":         ".",
		"HTTP_CERTIFICATE_HEADER": "SSL_CLIENT_CERT",
		"ACME_URL_SCHEME":         "http",
	}
	for k, v := range extraEnv {
		env[k] = v
	}
	req := testcontainers.ContainerRequest{
		Name:       name,
		Image:      image,
		WaitingFor: wait.ForLog("GRADING-START").WithStartupTimeout(3 * time.Minute),
		Networks:   []string{networkName},
		Env:        env,
	}
	return testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
		ContainerRequest: req,
		Started:          true,
	})
}

// loadHorizonEnvFile reads fixtures/horizon_conf/<major>/.env (KEY=VALUE per
// line, blanks and # comments ignored) and returns the parsed map. Missing
// file returns an empty map without error so older fixtures still work.
func loadHorizonEnvFile(version string) (map[string]string, error) {
	major, err := majorVersion(version)
	if err != nil {
		return nil, err
	}
	path := filepath.Join("fixtures", "horizon_conf", major, ".env")
	b, err := os.ReadFile(path) // #nosec G304 -- controlled fixture path
	if err != nil {
		if os.IsNotExist(err) {
			return map[string]string{}, nil
		}
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	out := map[string]string{}
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		// Trim CR/LF on the value so a CRLF-terminated .env (Windows
		// authored, or copied through a CRLF-translating shell) does not
		// inject a stray \r into Horizon's container env.
		out[strings.TrimSpace(k)] = strings.TrimRight(v, "\r\n")
	}
	return out, nil
}

// nginxHosts lists the names the nginx certificate must carry: the loopback
// names, and the Docker host the mapped port is reached on when it is
// another, such as a remote daemon named by DOCKER_HOST.
func nginxHosts(ctx context.Context) ([]string, error) {
	hosts := []string{"localhost", "127.0.0.1", "::1"}
	provider, err := testcontainers.NewDockerProvider()
	if err != nil {
		return nil, err
	}
	defer func() { _ = provider.Close() }()
	daemon, err := provider.DaemonHost(ctx)
	if err != nil {
		return nil, err
	}
	if !slices.Contains(hosts, daemon) {
		hosts = append(hosts, daemon)
	}
	return hosts, nil
}

func startNginx(ctx context.Context, horizonName, networkName string, s *serverTLS) (testcontainers.Container, string, error) {
	req := testcontainers.ContainerRequest{
		Image:        "nginx:1",
		ExposedPorts: []string{"443/tcp"},
		WaitingFor:   wait.ForListeningPort("443/tcp").WithStartupTimeout(30 * time.Second),
		Networks:     []string{networkName},
		Env: map[string]string{
			"HORIZON_HOST":              horizonName,
			"HORIZON_PORT":              "9000",
			"NGINX_ENVSUBST_OUTPUT_DIR": "/etc/nginx",
		},
		Files: []testcontainers.ContainerFile{
			{
				HostFilePath:      filepath.Join("etc", "nginx", "templates", "nginx.conf.template"),
				ContainerFilePath: "/etc/nginx/templates/nginx.conf.template",
				FileMode:          0o644,
			},
			{
				HostFilePath:      s.ChainPath,
				ContainerFilePath: "/var/ssl/chain.pem",
				FileMode:          0o644,
			},
			{
				HostFilePath:      s.KeyPath,
				ContainerFilePath: "/var/ssl/key.pem",
				FileMode:          0o600,
			},
		},
	}
	c, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
		ContainerRequest: req,
		Started:          true,
	})
	if err != nil {
		return nil, "", err
	}
	host, err := c.Host(ctx)
	if err != nil {
		_ = c.Terminate(ctx)
		return nil, "", err
	}
	port, err := c.MappedPort(ctx, "443/tcp")
	if err != nil {
		_ = c.Terminate(ctx)
		return nil, "", err
	}
	return c, "https://" + net.JoinHostPort(host, port.Port()), nil
}

// IsSkip reports whether err signals missing e2e prerequisites.
func IsSkip(err error) bool { return errors.Is(err, errSkip) }

// DumpHorizonLogs streams the horizon container's stdout/stderr to the test
// log. Exported so tests can call it on mint failure as well as startup.
func DumpHorizonLogs(ctx context.Context, t *testing.T, c testcontainers.Container) {
	dumpHorizonLogs(ctx, t, c)
}

// dumpHorizonLogs streams the horizon container's stdout/stderr to the test
// log on startup failure. Best-effort, errors are ignored.
func dumpHorizonLogs(ctx context.Context, t *testing.T, c testcontainers.Container) {
	if c == nil {
		return
	}
	rc, err := c.Logs(ctx)
	if err != nil {
		t.Logf("horizon logs unavailable: %v", err)
		return
	}
	defer func() { _ = rc.Close() }()
	b, err := io.ReadAll(rc)
	if err != nil {
		t.Logf("horizon logs read error: %v", err)
		return
	}
	t.Logf("horizon container logs:\n%s", string(b))
}

// fixturesVersion is the version whose fixtures under fixtures/horizon_conf
// seed Horizon: HRZ_FIXTURES_VERSION when set, else the Horizon version
// itself. Setting it lets a newer Horizon image start from an older
// version's database dump and migrate it.
func fixturesVersion(hrzVersion string) string {
	return envOrDefault("HRZ_FIXTURES_VERSION", hrzVersion)
}

// horizonImage names the Horizon image for version in the registry set in
// REGISTRY_URL. There is no default registry: the Horizon image is not
// public, so whoever runs the suite says where to pull it from.
func horizonImage(version string) (string, error) {
	registry := strings.TrimSuffix(os.Getenv("REGISTRY_URL"), "/")
	if registry == "" {
		return "", errors.New("REGISTRY_URL is unset: set it to the registry and project that serve the horizon image, for example registry.example.com/library")
	}
	return registry + "/horizon:" + version, nil
}
