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
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/evertrust/horizon-go/v2/models"
)

// FakeHorizon is a minimal in-memory Horizon stub. It serves:
//
//   - POST /api/v1/requests/submit         (WebRA enroll)
//   - POST /api/v1/rfc5280/tc              (trust chain, multipart leaf PEM)
//   - GET  /api/v1/rfc5280/tc/{pem}        (trust chain by leaf PEM)
//
// The trust chain follows the order query parameter the way Horizon does:
// without it the chain starts with the leaf itself.
//
// By default its responses carry every field the horizon-go models require,
// built from those models, so the plugin's typed decoding path is exercised.
// MinimalResponses, SubmitStatus and OmitSubmitField produce responses the
// models reject, for the plugin's lenient fallback.
//
// Tests configure response behaviour via the public fields, then read counters,
// the LastSubmitBody field, RequestAuths and Requests for assertions.
type FakeHorizon struct {
	srv *httptest.Server

	// Identity used when generating canned chains. Populated by NewFakeHorizon.
	Root         *x509.Certificate
	RootKey      *ecdsa.PrivateKey
	Intermediate *x509.Certificate
	IntKey       *ecdsa.PrivateKey

	// IssueCounts and bodies, guarded by mtx.
	mtx            sync.Mutex
	submitCalls    int
	tcCalls        int
	requestAuths   []RequestAuth
	requests       []SeenRequest
	LastSubmitBody map[string]any
	LastSubmitWfl  string
	LastTCLeaf     string // leaf PEM received by the last trust-chain request
	LastTCOrder    string // order query parameter of the last trust-chain request

	// Behaviour switches.
	SubmitStatusCode int    // override for /api/v1/requests/submit (default 201)
	SubmitErrorBody  []byte // optional explicit error body for non-2xx
	SubmitPending    bool   // when true, response certificate is nil (pending workflow)
	TCStatusCode     int    // override for /api/v1/rfc5280/tc (default 200)
	TCPostStatusCode int    // override for the multipart POST only, such as 404 to force the GET fallback

	// MinimalResponses answers with only the fields the plugin reads, which
	// the horizon-go models reject as incomplete.
	MinimalResponses bool
	// SubmitStatus overrides the request status of a successful submit,
	// including with a value the horizon-go status enum does not know.
	SubmitStatus string
	// OmitSubmitField deletes one top-level field from the submit response.
	OmitSubmitField string

	// LeafOverride lets a test inject a custom leaf certificate PEM rather than
	// signing the request's CSR with the canned intermediate.
	LeafOverride string
}

// RequestAuth is the authentication material one request carried. The stub
// records it for every request and authenticates nothing.
type RequestAuth struct {
	Path           string
	APIID          string // X-API-ID
	ServiceAccount string // X-API-SVA
	Token          string // X-API-TOKEN
	Authorization  string // Authorization
}

// SeenRequest records the request line and the plugin-identifying headers of
// one request served.
type SeenRequest struct {
	Method      string
	Path        string
	RequestID   string // X-Request-Id
	UserAgent   string
	ContentType string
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

// TCCalls returns the count of /api/v1/rfc5280/tc fetches.
func (f *FakeHorizon) TCCalls() int {
	f.mtx.Lock()
	defer f.mtx.Unlock()
	return f.tcCalls
}

// RequestAuths returns the authentication headers of every request served, in
// arrival order.
func (f *FakeHorizon) RequestAuths() []RequestAuth {
	f.mtx.Lock()
	defer f.mtx.Unlock()
	return append([]RequestAuth(nil), f.requestAuths...)
}

// Requests returns the request line and headers of every request served, in
// arrival order.
func (f *FakeHorizon) Requests() []SeenRequest {
	f.mtx.Lock()
	defer f.mtx.Unlock()
	return append([]SeenRequest(nil), f.requests...)
}

// Close shuts the stub server down. NewFakeHorizon already registers cleanup.
func (f *FakeHorizon) Close() { f.srv.Close() }

func (f *FakeHorizon) serve(w http.ResponseWriter, r *http.Request) {
	f.mtx.Lock()
	f.requestAuths = append(f.requestAuths, RequestAuth{
		Path:           r.URL.Path,
		APIID:          r.Header.Get("X-API-ID"),
		ServiceAccount: r.Header.Get("X-API-SVA"),
		Token:          r.Header.Get("X-API-TOKEN"),
		Authorization:  r.Header.Get("Authorization"),
	})
	f.requests = append(f.requests, SeenRequest{
		Method:      r.Method,
		Path:        r.URL.Path,
		RequestID:   r.Header.Get("X-Request-Id"),
		UserAgent:   r.Header.Get("User-Agent"),
		ContentType: r.Header.Get("Content-Type"),
	})
	f.mtx.Unlock()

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

	resp := f.submitResponse(body, pending, leafPEM)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(resp)
}

// submitResponse builds the submit response body: complete per the
// horizon-go model by default, or shaped by the response switches.
func (f *FakeHorizon) submitResponse(body map[string]any, pending bool, leafPEM string) map[string]any {
	f.mtx.Lock()
	minimal, statusOverride, omit := f.MinimalResponses, f.SubmitStatus, f.OmitSubmitField
	f.mtx.Unlock()

	profile, _ := body["profile"].(string)
	requestStatus := "approved"
	if pending {
		requestStatus = "pending"
	}
	if statusOverride != "" {
		requestStatus = statusOverride
	}

	var resp map[string]any
	if minimal {
		resp = map[string]any{
			"_id":      "req-1",
			"module":   "webra",
			"workflow": "enroll",
			"profile":  profile,
		}
		if !pending {
			resp["certificate"] = map[string]any{"_id": "cert-1", "certificate": leafPEM}
		}
	} else {
		now := time.Now().UnixMilli()
		m := models.NewWebRAEnrollRequestOnSubmitResponse("webra", *models.NewWebRAEnrollRequestTemplateResponse(),
			"enroll", "req-1", now, profile, now, models.REQUESTSTATUS_APPROVED)
		if !pending {
			m.SetCertificate(*models.NewCertificate("cert-1", leafPEM, "CN=spire-intermediate", false, "holder-1",
				"CN=horizon-fake-intermediate", "ec-secp256r1", []models.CertificateMetadata{}, "webra",
				now+3600_000, now, "pk-thumbprint", false, false, "01", "SHA256WITHECDSA",
				[]models.SubjectAlternateName{}, "thumbprint"))
		}
		resp = toMap(m)
	}
	resp["status"] = requestStatus
	if omit != "" {
		delete(resp, omit)
	}
	return resp
}

// toMap round-trips v through JSON so a test switch can edit the result.
func toMap(v any) map[string]any {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		panic(err)
	}
	return m
}

func (f *FakeHorizon) handleTC(w http.ResponseWriter, r *http.Request) {
	leaf := tcLeaf(r)
	order := r.URL.Query().Get("order")

	f.mtx.Lock()
	f.tcCalls++
	f.LastTCLeaf = leaf
	f.LastTCOrder = order
	status := f.TCStatusCode
	if r.Method == http.MethodPost && f.TCPostStatusCode != 0 {
		status = f.TCPostStatusCode
	}
	minimal := f.MinimalResponses
	f.mtx.Unlock()
	if status == 0 {
		status = http.StatusOK
	}
	if status >= 400 {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(`{"error":"synthetic","message":"forced by test"}`))
		return
	}

	certs, err := f.trustChain(leaf, order)
	if err != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"synthetic","message":"unreadable leaf or unknown order"}`))
		return
	}

	var chain []any
	for _, c := range certs {
		if minimal {
			chain = append(chain, map[string]any{"pem": pemEncode(c)})
			continue
		}
		chain = append(chain, models.NewCFCertificateResponse("sha1", "sha256", c.Subject.String(),
			[]models.CFDistinguishedName{}, []string{}, false, true, c.Issuer.String(), "ec-secp256r1",
			[]string{"keyCertSign"}, c.NotAfter.UnixMilli(), c.NotBefore.UnixMilli(), pemEncode(c), "pk-thumbprint",
			c.Issuer.String() == c.Subject.String(), "SHA256WITHECDSA", "ski"))
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(chain)
}

// trustChain orders the chain of leafPEM the way Horizon orders it for the
// order query parameter. The default, "ltr", runs from the leaf itself to the
// root; the "i" orders leave the leaf out. Read in Horizon 2.7.0 and in the
// latest patch of 2.7 to 2.11, CertificateAuthorityManagerActor.
func (f *FakeHorizon) trustChain(leafPEM, order string) ([]*x509.Certificate, error) {
	switch order {
	case "iltr":
		return []*x509.Certificate{f.Intermediate, f.Root}, nil
	case "irtl":
		return []*x509.Certificate{f.Root, f.Intermediate}, nil
	case "", "ltr", "rtl":
	default:
		return nil, errors.New("unknown trust chain order " + order)
	}
	block, _ := pem.Decode([]byte(leafPEM))
	if block == nil {
		return nil, errors.New("leaf is not PEM")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, err
	}
	if order == "rtl" {
		return []*x509.Certificate{f.Root, f.Intermediate, leaf}, nil
	}
	return []*x509.Certificate{leaf, f.Intermediate, f.Root}, nil
}

// tcLeaf extracts the leaf PEM from a trust-chain request: the "x509" form
// file of the multipart POST, or the path parameter of the GET.
func tcLeaf(r *http.Request) string {
	if r.Method == http.MethodGet {
		leaf, err := url.PathUnescape(strings.TrimPrefix(r.URL.EscapedPath(), "/api/v1/rfc5280/tc/"))
		if err != nil {
			return ""
		}
		return leaf
	}
	file, _, err := r.FormFile("x509")
	if err != nil {
		return ""
	}
	defer file.Close()
	b, err := io.ReadAll(file)
	if err != nil {
		return ""
	}
	return string(b)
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
