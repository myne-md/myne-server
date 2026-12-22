// SPDX-License-Identifier: AGPL-3.0-only

// Package vaultns is the ONE session and vault-namespace resolver shared by the
// sync routes and the live streams (poke and awareness).
//
// A request carries a bearer credential and optionally a `?account=<hex>`
// selector. Resolution has three cases, and the order is the security property:
//
//  1. No selector: the bearer's own namespace (the pre-selector behaviour).
//  2. Selector equal to the session's own account: accepted.
//  3. Selector different from the session's account: accepted only when the
//     session account is bound to the selected vault.
//
// Per-vault membership tokens resolve directly to their binding's vault, after
// checking the issuing device is still active. A malformed selector is a client
// error (400), never a silent fallback to the caller's own namespace.
package vaultns

import (
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/myne-md/myne-server/internal/auth"
	"github.com/myne-md/myne-server/internal/ids"
	"github.com/myne-md/myne-server/internal/membership"
)

// Closed refusal codes shared by every route that resolves a vault namespace.
const (
	CodeUnauthenticated = "unauthenticated"
	CodeDeviceRevoked   = "device_revoked"
	CodeBadRequest      = "bad_request"
	CodeForbidden       = "forbidden"
)

// TokenAuth is the device-token session path (satisfied by *auth.TokenStore).
type TokenAuth interface {
	AuthenticateSession(token ids.DeviceToken) (auth.Session, error)
}

// Membership is the B2B membership authority as namespace resolution needs it
// (satisfied by *authapi.Handler).
type Membership interface {
	ResolveMember(bearerHex string) (b membership.Binding, ok bool)
	// DeviceActive reports whether `device` is still an active, approved device of
	// the SCRAM account it is registered under. A membership token names the device
	// it was issued to, so revoking that device ends every shared vault it joined.
	// A binding with a zero device or zero account is unattributable and is not
	// refused by this check.
	DeviceActive(account ids.AccountNumberHash, device ids.DeviceID) bool
	// BoundTo reports whether `person` holds a binding to `vault`.
	BoundTo(vault ids.AccountNumberHash, person ids.AccountNumberHash) (owner bool, ok bool)
}

// Resolver resolves a request's bearer credential and optional selector to the
// vault namespace the request may act on.
type Resolver struct {
	tokens     TokenAuth
	membership Membership
}

// New returns a resolver over the device-token authenticator.
func New(tokens TokenAuth) *Resolver {
	return &Resolver{tokens: tokens}
}

// WithMembership installs the B2B membership authority. nil leaves the resolver
// on the legacy device-token path with no person-selector bindings.
func (r *Resolver) WithMembership(m Membership) *Resolver {
	r.membership = m
	return r
}

// SessionWithCode authenticates the bearer credential and returns the session
// plus the closed failure code ("" on success). It accepts a device token first,
// then a per-vault membership token whose issuing device must still be active.
func (r *Resolver) SessionWithCode(req *http.Request) (auth.Session, string) {
	authz := req.Header.Get("Authorization")
	const pfx = "Bearer "
	if !strings.HasPrefix(authz, pfx) {
		return auth.Session{}, CodeUnauthenticated
	}
	hexTok := strings.TrimPrefix(authz, pfx)
	tok, err := hex.DecodeString(hexTok)
	if err != nil {
		return auth.Session{}, CodeUnauthenticated
	}
	sess, err := r.tokens.AuthenticateSession(ids.DeviceToken(tok))
	if err == nil {
		return sess, ""
	}
	// B2B member (myne-md/myne#711): a per-vault MEMBERSHIP token authorizes the
	// vault's sync namespace, so a member with no account of its own can read and
	// write shared content. The vault.meta write gate still refuses a member token
	// for the credential blob.
	if r.membership != nil {
		if b, ok := r.membership.ResolveMember(hexTok); ok {
			// One revocation covers every vault: the token still resolves (its
			// binding stands), but the device it was issued to is gone, so every
			// request it makes is refused the same way a revoked DEVICE token is.
			// `device_revoked` rather than `unauthenticated` keeps the client from
			// re-enrolling into an account whose owner removed it.
			if b.Device != (ids.DeviceID{}) && b.Account != (ids.AccountNumberHash{}) && !r.membership.DeviceActive(b.Account, ids.DeviceID(b.Device)) {
				return auth.Session{}, CodeDeviceRevoked
			}
			return auth.Session{Account: b.Vault}, ""
		}
	}
	return auth.Session{}, auth.FailureCode(err)
}

// Session authenticates the bearer credential without applying a namespace
// selector. It is the boolean form for callers that only need identity.
func (r *Resolver) Session(req *http.Request) (auth.Session, bool) {
	sess, code := r.SessionWithCode(req)
	return sess, code == ""
}

// RequestedNamespace reads the optional `?account=<hex>` selector.
//
// The return values are (vault, hasSelector, parsed). A malformed present value
// yields hasSelector=true and parsed=false; callers must refuse it rather than
// falling back to the bearer's own namespace.
func RequestedNamespace(req *http.Request) (ids.AccountNumberHash, bool, bool) {
	raw := req.URL.Query().Get("account")
	if raw == "" {
		return ids.AccountNumberHash{}, false, true
	}
	vault, ok := ids.ParseAccountNumberHash(raw)
	return vault, true, ok
}

// RefusalStatus maps a refusal code to its HTTP status. A refusal about
// AUTHORITY (403) must not be reported as a refusal about IDENTITY (401): a
// client that reads 401 as "my token died" would re-enrol on a request that was
// correctly refused.
func RefusalStatus(code string) int {
	switch code {
	case CodeForbidden:
		return http.StatusForbidden
	case CodeBadRequest:
		return http.StatusBadRequest
	default:
		return http.StatusUnauthorized
	}
}

// WriteRefusal writes the sync surface's machine-readable error envelope using
// the status mapped from the refusal code.
func WriteRefusal(w http.ResponseWriter, code string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(RefusalStatus(code))
	_ = json.NewEncoder(w).Encode(struct {
		ErrorCode string `json:"error_code"`
	}{ErrorCode: code})
}

// NamespaceSession authenticates the bearer and applies the selector rules
// described in the package comment. On success the returned session's Account is
// the resolved vault namespace; a person session's Device is preserved so cursors
// stay per namespace and device.
func (r *Resolver) NamespaceSession(req *http.Request) (auth.Session, string) {
	sess, code := r.SessionWithCode(req)
	if code != "" {
		return auth.Session{}, code
	}
	vault, hasSelector, ok := RequestedNamespace(req)
	if !hasSelector {
		return sess, ""
	}
	if !ok {
		return auth.Session{}, CodeBadRequest
	}
	if vault == sess.Account {
		return sess, ""
	}
	if r.membership == nil {
		return auth.Session{}, CodeForbidden
	}
	if _, bound := r.membership.BoundTo(vault, sess.Account); !bound {
		return auth.Session{}, CodeForbidden
	}
	// The device slot is the person's own: cursors are per (namespace, device),
	// and a person driving two vaults must not share one cursor across them.
	return auth.Session{Account: vault, Device: sess.Device}, ""
}
