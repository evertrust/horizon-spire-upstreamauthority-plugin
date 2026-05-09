// Copyright 2026 Evertrust SAS
// SPDX-License-Identifier: Apache-2.0

package horizon

import (
	"context"
	"errors"

	horizon "github.com/evertrust/horizon-go/v2"
)

// errNotImplemented is returned by client methods that are stubbed at this
// stage. Mint and revoke flows are wired in subsequent issues.
var errNotImplemented = errors.New("horizon client method not implemented in this build")

// EnrollRequest is the plugin-internal request shape for issuing a SPIRE
// intermediate CA through Horizon WebRA. It is intentionally decoupled from
// the horizon-go model types so tests can build requests without depending on
// the SDK.
type EnrollRequest struct {
	Profile      string
	CSRPEM       string
	Subject      []SubjectElement
	Owner        string
	Team         string
	ContactEmail string
	Labels       map[string]string
}

// SubjectElement is one entry of a Horizon Subject DN template.
type SubjectElement struct {
	Element string
	Type    string
	Value   string
}

// EnrollResult carries the certificate and chain returned by Horizon for a
// successful enroll, plus the Horizon certificate identifier used for later
// lifecycle operations.
type EnrollResult struct {
	CertificateID  string
	CertificatePEM string
	ChainPEM       []string
}

// RevokeRequest carries the inputs for a WebRA revoke submission.
type RevokeRequest struct {
	CertificateID  string
	CertificatePEM string
	Reason         string
}

// Client is the surface the plugin uses to talk to Horizon. It is small on
// purpose: fakes used in unit tests only need to satisfy these three methods.
type Client interface {
	// SubmitEnroll synchronously submits a WebRA enroll request and returns
	// the issued certificate plus its chain.
	SubmitEnroll(ctx context.Context, req EnrollRequest) (*EnrollResult, error)

	// GetRequest fetches a Horizon request by ID. Used to drive polling when
	// Horizon returns an asynchronous status.
	GetRequest(ctx context.Context, id string) (*EnrollResult, error)

	// SubmitRevoke submits a WebRA revoke request for a previously issued
	// certificate identified by Horizon ID.
	SubmitRevoke(ctx context.Context, req RevokeRequest) error
}

// horizonAPIClient is the adapter implementing Client on top of the
// horizon-go/v2 generated API client. The mint and revoke methods are wired
// in subsequent issues; the type is materialised here so the plugin lifecycle
// can hold a non-nil client after Configure.
type horizonAPIClient struct {
	api *horizon.APIClient
}

// newHorizonAPIClient builds a horizonAPIClient from a configured
// horizon-go/v2 Configuration.
func newHorizonAPIClient(cfg *horizon.Configuration) (Client, error) {
	if cfg == nil {
		return nil, errors.New("horizon configuration is nil")
	}
	return &horizonAPIClient{api: horizon.NewAPIClient(cfg)}, nil
}

func (c *horizonAPIClient) SubmitEnroll(_ context.Context, _ EnrollRequest) (*EnrollResult, error) {
	return nil, errNotImplemented
}

func (c *horizonAPIClient) GetRequest(_ context.Context, _ string) (*EnrollResult, error) {
	return nil, errNotImplemented
}

func (c *horizonAPIClient) SubmitRevoke(_ context.Context, _ RevokeRequest) error {
	return errNotImplemented
}
