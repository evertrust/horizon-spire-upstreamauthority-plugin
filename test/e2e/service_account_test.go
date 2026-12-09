// Copyright 2026 Evertrust SAS
// SPDX-License-Identifier: Apache-2.0

//go:build e2e

package e2e

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	upstreamauthorityv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/plugin/server/upstreamauthority/v1"
	"github.com/stretchr/testify/require"
)

// The service account the test creates in Horizon, and the claims of the
// token it signs for it. aud is a single string, as in a Kubernetes projected
// token with one audience (go-jose's Audience writes one value as a string),
// so the rule reads {{aud}}. A token whose aud is an array would need
// {{aud.1}}: Horizon exposes array claims to rules by index only.
const (
	serviceAccountName = "spire-e2e"
	serviceAccountKid  = "spire-e2e-1"
	serviceAccountIss  = "https://spire-e2e.invalid"
	serviceAccountSub  = "system:serviceaccount:spire:spire-server"
	serviceAccountAud  = "horizon"
)

// TestE2EServiceAccountMint mints through service_account_auth: a Horizon
// JWKS service account with a static key set, claim rules pinning iss, sub
// and aud, and only the enroll permission on the SPIRE profile.
func TestE2EServiceAccountMint(t *testing.T) {
	version := envOrDefault("HRZ_VERSION", "2.8.0")
	supported, err := horizonAtLeast(version, 2, 10)
	require.NoError(t, err)
	if !supported {
		t.Skipf("service accounts need Horizon >= 2.10.0; HRZ_VERSION is %s", version)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	hrz, err := Up(ctx, t)
	if IsSkip(err) {
		t.Skip(err.Error())
	}
	require.NoError(t, err)
	t.Cleanup(func() {
		bg, bgCancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer bgCancel()
		if t.Failed() {
			DumpHorizonLogs(bg, t, hrz.Horizon)
		}
		hrz.Down(bg)
	})

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	createServiceAccount(ctx, t, hrz.HTTPURL, &key.PublicKey)

	token := signServiceAccountToken(t, key, serviceAccountSub, time.Now())
	waitForServiceAccount(ctx, t, hrz.HTTPURL, token)
	// The claim rules are enforced: the same key with another subject is
	// refused.
	other := signServiceAccountToken(t, key, "system:serviceaccount:spire:other", time.Now())
	status, body := serviceAccountSelf(ctx, t, hrz.HTTPURL, other)
	require.NotEqual(t, http.StatusOK, status, "a token with another sub was accepted: %s", body)
	tokenPath := filepath.Join(t.TempDir(), "token")
	require.NoError(t, os.WriteFile(tokenPath, []byte(token+"\n"), 0o600))

	plugin := configurePluginHCL(t, fmt.Sprintf(`
endpoint                = %q
allow_insecure_endpoint = true
profile                 = %q
service_account_auth {
  name       = %q
  token_path = %q
}
`, hrz.HTTPURL, IntermediateCAProf, serviceAccountName, tokenPath))

	streamCtx, streamCancel := context.WithCancel(ctx)
	defer streamCancel()
	stream := &fakeMintStream{ctx: streamCtx}
	done := make(chan error, 1)
	go func() {
		done <- plugin.MintX509CAAndSubscribe(&upstreamauthorityv1.MintX509CARequest{Csr: newCSR(t, "example.org")}, stream)
	}()
	select {
	case err := <-done:
		t.Fatalf("MintX509CAAndSubscribe returned without sending a response: %v", err)
	case <-waitForResponses(stream, 1, time.Minute):
	}
	streamCancel()
	require.NoError(t, <-done)

	resps := stream.snapshot()
	require.Len(t, resps, 1)
	require.NotEmpty(t, resps[0].X509CaChain)
	require.NotEmpty(t, resps[0].UpstreamX509Roots)
}

// waitForResponses closes the returned channel once stream holds n
// responses, or after timeout.
func waitForResponses(stream *fakeMintStream, n int, timeout time.Duration) <-chan struct{} {
	ch := make(chan struct{})
	go func() {
		defer close(ch)
		deadline := time.Now().Add(timeout)
		for len(stream.snapshot()) < n && time.Now().Before(deadline) {
			time.Sleep(100 * time.Millisecond)
		}
	}()
	return ch
}

// horizonAtLeast reports whether version is at least major.minor.
func horizonAtLeast(version string, major, minor int) (bool, error) {
	mm, err := majorVersion(version)
	if err != nil {
		return false, err
	}
	parts := strings.SplitN(mm, ".", 2)
	gotMajor, err := strconv.Atoi(parts[0])
	if err != nil {
		return false, fmt.Errorf("version %q: %w", version, err)
	}
	gotMinor, err := strconv.Atoi(parts[1])
	if err != nil {
		return false, fmt.Errorf("version %q: %w", version, err)
	}
	return gotMajor > major || (gotMajor == major && gotMinor >= minor), nil
}

// createServiceAccount creates the service account with the administrator's
// local account. It uses net/http rather than horizon-go, so the test does
// not depend on how horizon-go decodes the response.
func createServiceAccount(ctx context.Context, t *testing.T, endpoint string, pub *ecdsa.PublicKey) {
	t.Helper()
	// Uncompressed point: 0x04, then X and Y, 32 bytes each on P-256.
	point, err := pub.Bytes()
	require.NoError(t, err)
	jwks, err := json.Marshal(map[string]any{"keys": []map[string]string{{
		"kty": "EC",
		"crv": "P-256",
		"kid": serviceAccountKid,
		"use": "sig",
		"alg": "ES256",
		"x":   b64url(point[1:33]),
		"y":   b64url(point[33:65]),
	}}})
	require.NoError(t, err)
	body, err := json.Marshal(map[string]any{
		"name": serviceAccountName,
		"trustConfig": map[string]any{
			"type": "static_jwks",
			"jwks": string(jwks),
		},
		"validationRules": []string{
			fmt.Sprintf("{{iss}} equals %q", serviceAccountIss),
			fmt.Sprintf("{{sub}} equals %q", serviceAccountSub),
			fmt.Sprintf("{{aud}} equals %q", serviceAccountAud),
		},
		"permissions": []map[string]string{{"value": "lifecycle:webra:" + IntermediateCAProf + ":enroll"}},
		"roles":       []string{},
	})
	require.NoError(t, err)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint+"/api/v1/security/service-accounts", bytes.NewReader(body))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-API-ID", AdminUsername)
	req.Header.Set("X-API-KEY", AdminPassword)
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(resp.Body)
	require.Equal(t, http.StatusCreated, resp.StatusCode, "create service account: %s", respBody)
}

// waitForServiceAccount polls Horizon with the token until it authenticates:
// Horizon adds a new service account to its authentication cache
// asynchronously.
func waitForServiceAccount(ctx context.Context, t *testing.T, endpoint, token string) {
	t.Helper()
	var status int
	var body []byte
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		status, body = serviceAccountSelf(ctx, t, endpoint, token)
		if status == http.StatusOK {
			return
		}
		time.Sleep(time.Second)
	}
	t.Fatalf("service account token not accepted after 30s: last answer %d: %s", status, body)
}

// serviceAccountSelf asks Horizon who the token authenticates as and returns
// the status and body of the answer.
func serviceAccountSelf(ctx context.Context, t *testing.T, endpoint, token string) (int, []byte) {
	t.Helper()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint+"/api/v1/security/principals/self", nil)
	require.NoError(t, err)
	req.Header.Set("X-API-SVA", serviceAccountName)
	req.Header.Set("X-API-TOKEN", token)
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, body
}

// signServiceAccountToken signs an ES256 JWT for the service account with
// subject sub, valid for 15 minutes from now.
func signServiceAccountToken(t *testing.T, key *ecdsa.PrivateKey, sub string, now time.Time) string {
	t.Helper()
	header, err := json.Marshal(map[string]string{"alg": "ES256", "typ": "JWT", "kid": serviceAccountKid})
	require.NoError(t, err)
	claims, err := json.Marshal(map[string]any{
		"iss": serviceAccountIss,
		"sub": sub,
		"aud": serviceAccountAud,
		"iat": now.Unix(),
		"exp": now.Add(15 * time.Minute).Unix(),
	})
	require.NoError(t, err)
	signingInput := b64url(header) + "." + b64url(claims)
	digest := sha256.Sum256([]byte(signingInput))
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	require.NoError(t, err)
	sig := append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
	return signingInput + "." + b64url(sig)
}

func b64url(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// TestHorizonAtLeast covers the version gate without a Horizon.
func TestHorizonAtLeast(t *testing.T) {
	for _, tc := range []struct {
		version string
		want    bool
	}{
		{"2.8.14", false},
		{"2.9", false},
		{"2.10.0", true},
		{"2.12.2", true},
		{"3.0.0", true},
	} {
		got, err := horizonAtLeast(tc.version, 2, 10)
		require.NoError(t, err, tc.version)
		require.Equal(t, tc.want, got, tc.version)
	}
	_, err := horizonAtLeast("two.ten", 2, 10)
	require.Error(t, err)
}
