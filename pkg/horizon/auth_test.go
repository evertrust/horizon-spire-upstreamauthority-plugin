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
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

type fakeFS map[string][]byte

func (f fakeFS) read(path string) ([]byte, error) {
	b, ok := f[path]
	if !ok {
		return nil, errors.New("file not found: " + path)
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
	return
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
		hcfg, err := buildPrimaryAuth(cfg, fs.read)
		require.NoError(t, err)
		require.NotNil(t, hcfg)
		require.Equal(t, "id", hcfg.DefaultHeader["X-Api-ID"])
		require.Equal(t, "key", hcfg.DefaultHeader["X-Api-Key"])
		require.Equal(t, 45*time.Second, hcfg.HTTPClient.Timeout, "Config.Timeout must propagate to http.Client.Timeout")
		tlsCfg := hcfg.GetTlsConfig()
		require.Equal(t, uint16(tls.VersionTLS12), tlsCfg.MinVersion)
		require.Equal(t, "horizon.example.com", tlsCfg.ServerName)

		rev, err := buildRevocationAuth(cfg, fs.read)
		require.NoError(t, err)
		require.Nil(t, rev, "revocation client should reuse primary when revoke_previous_on_rotate is false")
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
		hcfg, err := buildPrimaryAuth(cfg, fs.read)
		require.NoError(t, err)
		require.NotNil(t, hcfg)
		require.Len(t, hcfg.GetTlsConfig().Certificates, 1)
		require.NotNil(t, hcfg.GetTlsConfig().RootCAs)
	})

	t.Run("password primary plus primary-mode revocation", func(t *testing.T) {
		t.Parallel()
		cfg := &Config{
			Endpoint:               "https://horizon.example.com",
			PasswordAuth:           &PasswordAuthConfig{APIID: "id", APIKey: "key"},
			RevokePreviousOnRotate: true,
			RevocationAuthMode:     revocationAuthModePrimary,
			RevocationReason:       "SUPERSEDED",
		}
		_, err := buildPrimaryAuth(cfg, fs.read)
		require.NoError(t, err)

		rev, err := buildRevocationAuth(cfg, fs.read)
		require.NoError(t, err)
		require.Nil(t, rev, "primary-mode revocation must reuse primary configuration")
	})

	t.Run("password primary plus jwt_pop revocation", func(t *testing.T) {
		t.Parallel()
		cfg := &Config{
			Endpoint:               "https://horizon.example.com",
			PasswordAuth:           &PasswordAuthConfig{APIID: "id", APIKey: "key"},
			RevokePreviousOnRotate: true,
			RevocationAuthMode:     revocationAuthModeJwtPop,
			RevocationReason:       "SUPERSEDED",
			RevocationJwtAuth: &JwtAuthConfig{
				ClientCertPath: "/etc/h/client.crt",
				ClientKeyPath:  "/etc/h/client.key",
			},
		}
		_, err := buildPrimaryAuth(cfg, fs.read)
		require.NoError(t, err)

		rev, err := buildRevocationAuth(cfg, fs.read)
		require.NoError(t, err)
		require.NotNil(t, rev, "jwt_pop revocation must build a separate configuration")
	})

	t.Run("mTLS primary plus jwt_pop revocation", func(t *testing.T) {
		t.Parallel()
		cfg := &Config{
			Endpoint: "https://horizon.example.com",
			CertAuth: &CertAuthConfig{
				ClientCertPath: "/etc/h/client.crt",
				ClientKeyPath:  "/etc/h/client.key",
			},
			RevokePreviousOnRotate: true,
			RevocationAuthMode:     revocationAuthModeJwtPop,
			RevocationReason:       "SUPERSEDED",
			RevocationJwtAuth: &JwtAuthConfig{
				ClientCertPath: "/etc/h/client.crt",
				ClientKeyPath:  "/etc/h/client.key",
			},
		}
		_, err := buildPrimaryAuth(cfg, fs.read)
		require.NoError(t, err)

		rev, err := buildRevocationAuth(cfg, fs.read)
		require.NoError(t, err)
		require.NotNil(t, rev)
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
		_, err := buildPrimaryAuth(cfg, fs.read)
		require.Error(t, err)
	})

	t.Run("invalid CA bundle is reported", func(t *testing.T) {
		t.Parallel()
		cfg := &Config{
			Endpoint:     "https://horizon.example.com",
			PasswordAuth: &PasswordAuthConfig{APIID: "id", APIKey: "key"},
			CABundlePath: "/etc/h/garbage.pem",
		}
		bad := fakeFS{"/etc/h/garbage.pem": []byte("not pem")}
		_, err := buildPrimaryAuth(cfg, bad.read)
		require.Error(t, err)
	})
}
