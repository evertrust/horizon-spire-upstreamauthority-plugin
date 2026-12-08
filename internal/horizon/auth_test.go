// Copyright 2026 Evertrust SAS
// SPDX-License-Identifier: Apache-2.0

package horizon

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

type fakeFS map[string][]byte

func (f fakeFS) read(path string) ([]byte, error) {
	b, ok := f[path]
	if !ok {
		return nil, fmt.Errorf("file not found: %s", path)
	}
	return append([]byte(nil), b...), nil
}

func generateClientPair(t *testing.T) (certPEM, keyPEM []byte) {
	t.Helper()

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "horizon-client"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	require.NoError(t, err)
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})

	keyDER, err := x509.MarshalECPrivateKey(priv)
	require.NoError(t, err)
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM
}

func generateCABundle(t *testing.T) []byte {
	t.Helper()

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "horizon-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	require.NoError(t, err)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestBuildPrimaryAuth(t *testing.T) {
	t.Parallel()

	certPEM, keyPEM := generateClientPair(t)
	caPEM := generateCABundle(t)
	fs := fakeFS{
		"/etc/h/client.crt": certPEM,
		"/etc/h/client.key": keyPEM,
		"/etc/h/ca.pem":     caPEM,
	}

	t.Run("password primary, no revocation", func(t *testing.T) {
		t.Parallel()
		cfg := &Config{
			Endpoint:     "https://horizon.example.com",
			PasswordAuth: &PasswordAuthConfig{APIID: "id", APIKey: "key"},
			Timeout:      45 * time.Second,
		}
		hcfg, sa, err := buildPrimaryAuth(cfg, fs.read)
		require.NoError(t, err)
		require.NotNil(t, hcfg)
		require.Nil(t, sa)
		require.Equal(t, "id", hcfg.DefaultHeader["X-Api-ID"])
		require.Equal(t, "key", hcfg.DefaultHeader["X-Api-Key"])
		require.Equal(t, 45*time.Second, hcfg.HTTPClient.Timeout, "Config.Timeout must propagate to http.Client.Timeout")
		tlsCfg := hcfg.GetTlsConfig()
		require.Equal(t, uint16(tls.VersionTLS12), tlsCfg.MinVersion)
		// No pinned ServerName: net/http sets it per handshake, which an
		// https proxy needs (auth_proxy_test.go).
		require.Empty(t, tlsCfg.ServerName)
	})

	t.Run("mTLS primary, no revocation", func(t *testing.T) {
		t.Parallel()
		cfg := &Config{
			Endpoint: "https://horizon.example.com",
			CertAuth: &CertAuthConfig{
				ClientCertPath: "/etc/h/client.crt",
				ClientKeyPath:  "/etc/h/client.key",
			},
			CABundlePath: "/etc/h/ca.pem",
		}
		hcfg, sa, err := buildPrimaryAuth(cfg, fs.read)
		require.NoError(t, err)
		require.NotNil(t, hcfg)
		require.Nil(t, sa)
		require.Len(t, hcfg.GetTlsConfig().Certificates, 1)
		require.NotNil(t, hcfg.GetTlsConfig().RootCAs)
	})

	t.Run("unreadable cert file is reported", func(t *testing.T) {
		t.Parallel()
		cfg := &Config{
			Endpoint: "https://horizon.example.com",
			CertAuth: &CertAuthConfig{
				ClientCertPath: "/missing/cert",
				ClientKeyPath:  "/etc/h/client.key",
			},
		}
		_, _, err := buildPrimaryAuth(cfg, fs.read)
		require.Error(t, err)
	})

	t.Run("service account primary", func(t *testing.T) {
		t.Parallel()
		cfg := &Config{
			Endpoint: "https://horizon.example.com",
			ServiceAccountAuth: &ServiceAccountAuthConfig{
				Name:      "spire-server",
				TokenPath: "/etc/h/token",
			},
		}
		withToken := fakeFS{"/etc/h/token": []byte("header.payload.signature\n")}
		hcfg, sa, err := buildPrimaryAuth(cfg, withToken.read)
		require.NoError(t, err)
		require.NotNil(t, hcfg)
		require.NotNil(t, sa)
		require.Equal(t, "spire-server", sa.name)
		require.Empty(t, hcfg.DefaultHeader, "the token is read per request, never stored as a static header")
		require.Equal(t, uint16(tls.VersionTLS12), hcfg.GetTlsConfig().MinVersion)
		token, err := sa.token()
		require.NoError(t, err)
		require.Equal(t, "header.payload.signature", token)
	})

	t.Run("unusable service account token fails the build", func(t *testing.T) {
		t.Parallel()
		cfg := &Config{
			Endpoint: "https://horizon.example.com",
			ServiceAccountAuth: &ServiceAccountAuthConfig{
				Name:      "spire-server",
				TokenPath: "/etc/h/token",
			},
		}
		for name, files := range map[string]fakeFS{
			"missing":   {},
			"empty":     {"/etc/h/token": []byte(" \n")},
			"two lines": {"/etc/h/token": []byte("a.b.c\nd.e.f\n")},
		} {
			_, _, err := buildPrimaryAuth(cfg, files.read)
			require.ErrorContains(t, err, "service_account_auth", name)
		}
	})

	t.Run("invalid CA bundle is reported", func(t *testing.T) {
		t.Parallel()
		cfg := &Config{
			Endpoint:     "https://horizon.example.com",
			PasswordAuth: &PasswordAuthConfig{APIID: "id", APIKey: "key"},
			CABundlePath: "/etc/h/garbage.pem",
		}
		bad := fakeFS{"/etc/h/garbage.pem": []byte("not pem")}
		_, _, err := buildPrimaryAuth(cfg, bad.read)
		require.Error(t, err)
	})
}

// A token file that disappears after Configure fails the attempt before
// anything is sent, and retrying cannot bring it back.
func TestServiceAccountTokenReadErrorIsNotRetryable(t *testing.T) {
	t.Parallel()
	sa := &serviceAccountAuth{
		name:      "spire-server",
		tokenPath: filepath.Join(t.TempDir(), "missing"),
		readFile:  os.ReadFile,
	}
	_, err := sa.token()
	require.Error(t, err)
	require.False(t, (&retryPolicy{}).shouldRetry(err))
}
