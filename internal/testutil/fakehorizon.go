// Copyright 2026 Evertrust SAS
// SPDX-License-Identifier: Apache-2.0

// Package testutil provides shared test helpers for the Horizon SPIRE
// UpstreamAuthority plugin, including an in-memory Horizon stub that serves
// the small subset of endpoints the plugin uses.
package testutil

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"
)

// FakeHorizon is a minimal in-memory Horizon stub. It serves:
//
//   - POST /api/v1/requests/submit         (WebRA enroll and revoke)
//   - GET  /api/v1/rfc5280/tc/{pem}        (trust chain by leaf PEM)
//
// Tests configure response behaviour via the public fields, then read counters
// and the LastSubmitBody / LastRevokeBody fields for assertions.
type FakeHorizon struct {
	srv *httptest.Server

	// Identity used when generating canned chains. Populated by NewFakeHorizon.
	Root         *x509.Certificate
	RootKey      *ecdsa.PrivateKey
	Intermediate *x509.Certificate
	IntKey       *ecdsa.PrivateKey

	// IssueCounts and bodies, guarded by mtx.
	mtx              sync.Mutex
	submitCalls      int
	revokeCalls      int
	tcCalls          int
	LastSubmitBody   map[string]any
	LastRevokeBody   map[string]any
	LastSubmitWfl    string
	LastRevokeReason string
	LastCertID       string

	// Behaviour switches.
	SubmitStatusCode int    // override for /api/v1/requests/submit (default 201)
	SubmitErrorBody  []byte // optional explicit error body for non-2xx
	SubmitPending    bool   // when true, response certificate is nil (pending workflow)
	RevokeStatusCode int    // override for revoke submit (default 201)
	TCStatusCode     int    // override for /api/v1/rfc5280/tc (default 200)

	// LeafOverride lets a test inject a custom leaf certificate PEM rather than
	// signing the request's CSR with the canned intermediate.
	LeafOverride string
}

// NewFakeHorizon spins up a stub Horizon server with a freshly minted root +
// intermediate CA pair used to sign incoming CSRs. The returned server must be
// closed by the test (via t.Cleanup or Close).
func NewFakeHorizon(t *testing.T) *FakeHorizon {
	t.Helper()

	root, rootKey := mustSelfSignCA(t, "horizon-fake-root")
	inter, interKey := mustSignCA(t, "horizon-fake-intermediate", root, rootKey)

	f := &FakeHorizon{
		Root:         root,
		RootKey:      rootKey,
		Intermediate: inter,
		IntKey:       interKey,
	}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

// URL returns the stub server base URL. Suitable for cfg.Endpoint.
func (f *FakeHorizon) URL() string { return f.srv.URL }

// SubmitCalls returns the count of POST /api/v1/requests/submit calls.
func (f *FakeHorizon) SubmitCalls() int {
	f.mtx.Lock()
	defer f.mtx.Unlock()
	return f.submitCalls
}

// RevokeCalls returns the count of revoke submissions.
func (f *FakeHorizon) RevokeCalls() int {
	f.mtx.Lock()
	defer f.mtx.Unlock()
	return f.revokeCalls
}

// TCCalls returns the count of /api/v1/rfc5280/tc fetches.
func (f *FakeHorizon) TCCalls() int {
	f.mtx.Lock()
	defer f.mtx.Unlock()
	return f.tcCalls
}

// Close shuts the stub server down. NewFakeHorizon already registers cleanup.
func (f *FakeHorizon) Close() { f.srv.Close() }

func (f *FakeHorizon) serve(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.URL.Path == "/api/v1/requests/submit" && r.Method == http.MethodPost:
		f.handleSubmit(w, r)
	case r.URL.Path == "/api/v1/rfc5280/tc" && r.Method == http.MethodPost:
		f.handleTC(w, r)
	case r.Method == http.MethodGet && len(r.URL.Path) > len("/api/v1/rfc5280/tc/") && r.URL.Path[:len("/api/v1/rfc5280/tc/")] == "/api/v1/rfc5280/tc/":
		f.handleTC(w, r)
	default:
		http.Error(w, `{"error":"not found"}`, http.StatusNotFound)
	}
}

func (f *FakeHorizon) handleSubmit(w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()

	var body map[string]any
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, `{"error":"bad request"}`, http.StatusBadRequest)
		return
	}

	workflow, _ := body["workflow"].(string)

	f.mtx.Lock()
	switch workflow {
	case "revoke":
		f.revokeCalls++
		f.LastRevokeBody = body
		f.LastRevokeReason = ""
		if tpl, ok := body["template"].(map[string]any); ok {
			if reason, ok := tpl["revocationReason"].(string); ok {
				f.LastRevokeReason = reason
			}
		}
		if cid, ok := body["certificateId"].(string); ok {
			f.LastCertID = cid
		}
		status := f.RevokeStatusCode
		f.mtx.Unlock()
		if status == 0 {
			status = http.StatusCreated
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(`{"_id":"revoke-1","module":"webra","workflow":"revoke","status":"approved"}`))
		return
	default:
		f.submitCalls++
		f.LastSubmitBody = body
		f.LastSubmitWfl = workflow
		status := f.SubmitStatusCode
		errBody := f.SubmitErrorBody
		pending := f.SubmitPending
		leafOverride := f.LeafOverride
		f.mtx.Unlock()
		if status == 0 {
			status = http.StatusCreated
		}
		if status >= 400 {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			if errBody != nil {
				_, _ = w.Write(errBody)
			} else {
				_, _ = w.Write([]byte(`{"error":"synthetic","message":"forced by test"}`))
			}
			return
		}

		var leafPEM string
		if leafOverride != "" {
			leafPEM = leafOverride
		} else if !pending {
			leafPEM = f.signCSRFromBody(body)
		}

		resp := map[string]any{
			"_id":      "req-1",
			"module":   "webra",
			"workflow": "enroll",
			"profile":  body["profile"],
			"holderId": "holder-1",
		}
		if pending {
			resp["status"] = "pending"
		} else {
			resp["status"] = "approved"
			resp["certificate"] = map[string]any{
				"_id":         "cert-1",
				"certificate": leafPEM,
				"dn":          "CN=spire-intermediate",
			}
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(resp)
	}
}

func (f *FakeHorizon) handleTC(w http.ResponseWriter, _ *http.Request) {
	f.mtx.Lock()
	f.tcCalls++
	status := f.TCStatusCode
	f.mtx.Unlock()
	if status == 0 {
		status = http.StatusOK
	}

	chain := []map[string]any{
		{"pem": pemEncode(f.Intermediate)},
		{"pem": pemEncode(f.Root)},
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(chain)
}

// signCSRFromBody parses the CSR PEM out of the submit body and signs it with
// the canned intermediate, returning the leaf PEM.
func (f *FakeHorizon) signCSRFromBody(body map[string]any) string {
	tpl, ok := body["template"].(map[string]any)
	if !ok {
		return ""
	}
	csrPEM, ok := tpl["csr"].(string)
	if !ok || csrPEM == "" {
		return ""
	}
	block, _ := pem.Decode([]byte(csrPEM))
	if block == nil {
		return ""
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return ""
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               csr.Subject,
		URIs:                  csr.URIs,
		DNSNames:              csr.DNSNames,
		IPAddresses:           csr.IPAddresses,
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, f.Intermediate, csr.PublicKey, f.IntKey)
	if err != nil {
		return ""
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func mustSelfSignCA(t *testing.T, cn string) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	mustNoErr(t, err)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	mustNoErr(t, err)
	cert, err := x509.ParseCertificate(der)
	mustNoErr(t, err)
	return cert, priv
}

func mustSignCA(t *testing.T, cn string, parent *x509.Certificate, parentKey *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	mustNoErr(t, err)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &priv.PublicKey, parentKey)
	mustNoErr(t, err)
	cert, err := x509.ParseCertificate(der)
	mustNoErr(t, err)
	return cert, priv
}

func pemEncode(c *x509.Certificate) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}))
}

// EncodePEM returns the PEM encoding of the supplied DER-encoded certificate.
// Helper exported for tests building custom chains.
func EncodePEM(der []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// AdditionalErrorBody is a pre-built JSON body matching Horizon's error
// envelope shape, useful when a test wants a recognisable failure payload.
var AdditionalErrorBody = []byte(`{"error":"REQ-001","message":"submit failed"}`)

// EncodeURL encodes a PEM block for use in /api/v1/rfc5280/tc/{pem} path
// segments.
func EncodeURL(s string) string { return url.PathEscape(s) }

// errExpected is a sentinel returned by mustNoErr to surface t.Fatal failure
// without leaking nil-interface assertions; only used internally.
var errExpected = errors.New("test setup")

func mustNoErr(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("test setup: %v: %v", errExpected, err)
	}
}
