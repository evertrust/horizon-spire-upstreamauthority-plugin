// Copyright 2026 Evertrust SAS
// SPDX-License-Identifier: Apache-2.0

package horizon

import (
	"context"
	"crypto/x509"
	"errors"
	"time"

	"github.com/hashicorp/go-hclog"
	upstreamauthorityv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/plugin/server/upstreamauthority/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// MintX509CAAndSubscribe issues a fresh X.509 intermediate CA for SPIRE by
// submitting the supplied CSR to Horizon's WebRA enroll workflow. Behaviour:
//
//  1. Validate CSR (parse + signature + optional trust domain allowlist).
//  2. Build the WebRA enroll payload from the validated config.
//  3. Submit through the primary Horizon client.
//  4. Decode the leaf and the trust chain; split into [leaf+intermediates]
//     and [root].
//  5. Send a single MintX509CAResponse on the stream.
//  6. Hold the stream open until SPIRE cancels the request context.
func (p *Plugin) MintX509CAAndSubscribe(req *upstreamauthorityv1.MintX509CARequest, stream upstreamauthorityv1.UpstreamAuthority_MintX509CAAndSubscribeServer) error {
	cfg, primary, version, metrics := p.snapshotState()
	if cfg == nil || primary == nil {
		return status.Error(codes.FailedPrecondition, "plugin is not configured")
	}

	requestID := newRequestID()
	startedAt := time.Now()
	logger := p.snapshotLogger().Named("MintX509CA").With("request_id", requestID)

	// The mint is recorded once: on return for a failure, and as soon as the
	// response is sent for a success, since the stream then stays open for
	// a whole CA rotation and that wait is not part of the mint.
	var outcome string
	recorded := false
	record := func() {
		if !recorded {
			recorded = true
			metrics.observeMint(outcome, time.Since(startedAt))
		}
	}
	defer record()

	csr, trustDomain, outcome, err := checkMintCSR(req.GetCsr(), cfg.AllowedTrustDomains)
	if err != nil {
		return err
	}
	logger = logger.With("trust_domain", trustDomain)

	if ok, retryAt, cause := p.breaker.admit(); !ok {
		outcome = "circuit_open"
		return status.Errorf(codes.Unavailable,
			"not submitting to Horizon before %s: the last mint failed after Horizon acted on its request (%s); fix the cause, then restart SPIRE Server or reconfigure the plugin to try again now",
			retryAt.UTC().Format(time.RFC3339), cause)
	}

	ctx := withRequestID(stream.Context(), requestID)
	result, outcome, issuedCertID, err := enrollWithHorizon(ctx, primary, cfg, csr, req.GetCsr(), version, logger)
	if err != nil {
		p.recordMintFailure(outcome, issuedCertID, logger)
		return err
	}

	resp, outcome, err := mintResponse(result, csr, logger)
	if err != nil {
		p.recordMintFailure(outcome, result.CertificateID, logger)
		return err
	}
	p.breaker.succeeded()

	if err := stream.Send(resp); err != nil {
		outcome = "stream_send_failed"
		return status.Errorf(codes.Internal, "stream send: %v", err)
	}
	outcome = "success"
	record()

	// Hold the stream open until SPIRE cancels. SPIRE expects the
	// MintX509CAAndSubscribe stream to remain open for trust bundle updates;
	// since Horizon does not push events, we wait until the request context
	// is cancelled and return without sending further messages.
	<-ctx.Done()
	return nil
}

// checkMintCSR is mint step 1: parse the CSR SPIRE sent and check its
// signature and the trust-domain allowlist. On failure it returns the metrics
// outcome and the gRPC status to send back.
func checkMintCSR(der []byte, allowedTrustDomains []string) (*x509.CertificateRequest, string, string, error) {
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		return nil, "", "csr_invalid", status.Errorf(codes.InvalidArgument, "parse CSR: %v", err)
	}
	trustDomain, err := validateCSR(csr, allowedTrustDomains)
	if err != nil {
		// Allowlist failure surfaces as PermissionDenied; signature failures
		// and other validation issues surface as InvalidArgument.
		if errors.Is(err, errTrustDomainNotAllowed) {
			return nil, "", "trust_domain_denied", status.Errorf(codes.PermissionDenied, "%v", err)
		}
		return nil, "", "csr_invalid", status.Errorf(codes.InvalidArgument, "%v", err)
	}
	return csr, trustDomain, "", nil
}

// enrollWithHorizon is mint steps 2 and 3: build the WebRA enroll request,
// submit it, and accept only an approved or completed request. On failure it
// returns the metrics outcome, the ID of the certificate Horizon issued when
// it issued one, and the gRPC status to send back.
func enrollWithHorizon(ctx context.Context, primary Client, cfg *Config, csr *x509.CertificateRequest, csrDER []byte, version string, logger hclog.Logger) (*EnrollResult, string, string, error) {
	enroll, err := buildEnrollRequest(cfg, csr, pemFromCSRBytes(csrDER), version)
	if err != nil {
		return nil, "enroll_build_failed", "", status.Errorf(codes.InvalidArgument, "build enroll request: %v", err)
	}

	result, err := primary.SubmitEnroll(ctx, enroll)
	if err != nil {
		certID := issuedCertificateID(err)
		if certID != "" {
			// Horizon has issued by now, and the plugin holds no revoke
			// permission: name the certificate so the operator can find it.
			logger.Error("Horizon issued a certificate whose trust chain could not be fetched; it stays in Horizon",
				"cert_id", certID, "error", err)
		} else {
			logger.Error("Horizon enroll submit failed", "error", err)
		}
		// SubmitEnroll already prefixes its error with "submit enroll:";
		// re-wrapping here would produce "submit enroll: submit enroll: ..."
		// in SPIRE Server logs.
		return nil, submitFailureOutcome(err), certID, status.Errorf(codes.Internal, "%v", err)
	}
	if result.Lenient {
		logger.Warn("Horizon response did not match the horizon-go model; read only the fields the plugin needs",
			"cert_id", result.CertificateID, "status", result.Status)
	}

	switch result.Status {
	case "approved", "completed":
		return result, "", "", nil
	case "pending":
		return nil, "horizon_pending", "", status.Error(codes.FailedPrecondition,
			"Horizon profile returned status=pending; configure the profile to auto-approve SPIRE enrollment requests")
	case "denied":
		return nil, "horizon_denied", "", status.Error(codes.PermissionDenied, "Horizon denied the enrollment request")
	default:
		return nil, "horizon_error", "", status.Errorf(codes.Internal, "Horizon returned unexpected request status %q", sanitizeField(result.Status))
	}
}

// mintResponse is mint step 4: check what Horizon issued and split it into
// SPIRE's CA chain and upstream root. On failure it returns the metrics
// outcome and the gRPC status to send back.
func mintResponse(result *EnrollResult, csr *x509.CertificateRequest, logger hclog.Logger) (*upstreamauthorityv1.MintX509CAResponse, string, error) {
	leaf, caChain, root, err := parseChain(result.CertificatePEM, result.ChainPEM, csr.PublicKey)
	if err != nil {
		// Horizon has issued by now, and the plugin holds no revoke
		// permission: name the certificate so the operator can find it.
		logger.Error("Horizon issued a certificate SPIRE cannot use; it stays in Horizon",
			"cert_id", result.CertificateID, "error", err)
		if isChainRejection(err) {
			return nil, "chain_rejected", status.Errorf(codes.Internal, "verify Horizon chain: %v", err)
		}
		return nil, "chain_decode_failed", status.Errorf(codes.Internal, "decode chain: %v", err)
	}
	logger.Info(
		"Horizon issued SPIRE intermediate",
		"cert_id", result.CertificateID,
		"leaf_dn", leaf.Subject.String(),
		"chain_len", len(caChain),
	)
	return &upstreamauthorityv1.MintX509CAResponse{
		X509CaChain:       toPluginCerts(caChain),
		UpstreamX509Roots: toPluginCerts([]*x509.Certificate{root}),
	}, "", nil
}

// recordMintFailure opens the mint breaker when Horizon acted on the request
// that failed, so SPIRE's 10-second retries stop creating certificates or
// requests in Horizon.
func (p *Plugin) recordMintFailure(outcome, certID string, logger hclog.Logger) {
	if !breakerOutcomes[outcome] {
		return
	}
	cause := outcome
	if certID != "" {
		cause += ", certificate " + certID
	}
	p.breaker.failedAfterHorizonActed(cause)
	_, retryAt, _ := p.breaker.admit()
	logger.Error("Mint failed after Horizon acted on the request; not submitting again until the wait is over",
		"outcome", outcome, "cert_id", certID, "retry_at", retryAt.UTC().Format(time.RFC3339))
}
