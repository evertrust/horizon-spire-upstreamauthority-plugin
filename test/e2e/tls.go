// Copyright 2026 Evertrust SAS
// SPDX-License-Identifier: Apache-2.0

//go:build e2e

package e2e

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
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"
)

// serverTLS is the TLS material nginx serves in front of Horizon, made for
// one run: a CA and a server certificate it signs. The plugin trusts the CA
// through ca_bundle_path, as an operator with a private CA does, so the suite
// exercises certificate verification instead of turning it off. Nothing is
// committed: the key lives in the test's temporary directory.
type serverTLS struct {
	CAPath    string // the CA certificate, for ca_bundle_path
	ChainPath string // the server certificate then the CA, for nginx
	KeyPath   string // the server key, for nginx
	Pool      *x509.CertPool
}

// newServerTLS writes the CA and a server certificate valid for hosts (DNS
// names or IP addresses) into dir.
func newServerTLS(dir string, hosts []string) (*serverTLS, error) {
	now := time.Now()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "horizon-spire-e2e CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		return nil, fmt.Errorf("CA certificate: %w", err)
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		return nil, err
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "nginx-horizon"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	for _, h := range hosts {
		if ip := net.ParseIP(h); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, h)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		return nil, fmt.Errorf("server certificate: %w", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}

	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	chainPEM := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), caPEM...)
	s := &serverTLS{
		CAPath:    filepath.Join(dir, "ca.pem"),
		ChainPath: filepath.Join(dir, "chain.pem"),
		KeyPath:   filepath.Join(dir, "key.pem"),
		Pool:      x509.NewCertPool(),
	}
	s.Pool.AddCert(ca)
	for path, data := range map[string][]byte{
		s.CAPath:    caPEM,
		s.ChainPath: chainPEM,
		s.KeyPath:   pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}),
	} {
		if err := os.WriteFile(path, data, 0o600); err != nil {
			return nil, err
		}
	}
	return s, nil
}

// client returns an HTTP client that trusts only the run's CA, for the calls
// the tests make to Horizon's API themselves.
func (s *serverTLS) client() *http.Client {
	return &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: s.Pool, MinVersion: tls.VersionTLS12},
		},
	}
}
