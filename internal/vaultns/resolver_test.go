// SPDX-License-Identifier: AGPL-3.0-only

package vaultns

import (
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/myne-md/myne-server/internal/auth"
	"github.com/myne-md/myne-server/internal/ids"
	"github.com/myne-md/myne-server/internal/membership"
)

type fakeTokens struct {
	sessions map[string]auth.Session
}

func (f fakeTokens) AuthenticateSession(token ids.DeviceToken) (auth.Session, error) {
	if sess, ok := f.sessions[hex.EncodeToString(token)]; ok {
		return sess, nil
	}
	return auth.Session{}, auth.ErrUnauthenticated
}

type bindKey struct {
	vault  ids.AccountNumberHash
	person ids.AccountNumberHash
}

type deviceKey struct {
	account ids.AccountNumberHash
	device  ids.DeviceID
}

type fakeMembership struct {
	tokens   map[string]membership.Binding
	bindings map[bindKey]bool
	inactive map[deviceKey]bool
}

func (f *fakeMembership) ResolveMember(bearerHex string) (membership.Binding, bool) {
	b, ok := f.tokens[bearerHex]
	return b, ok
}

func (f *fakeMembership) DeviceActive(account ids.AccountNumberHash, device ids.DeviceID) bool {
	if device == (ids.DeviceID{}) || account == (ids.AccountNumberHash{}) {
		return true
	}
	return !f.inactive[deviceKey{account: account, device: device}]
}

func (f *fakeMembership) BoundTo(vault, person ids.AccountNumberHash) (bool, bool) {
	ok := f.bindings[bindKey{vault: vault, person: person}]
	return false, ok
}

func acct(b byte) ids.AccountNumberHash {
	var a ids.AccountNumberHash
	a[0] = b
	return a
}

func TestNamespaceSessionTable(t *testing.T) {
	const (
		vaultDeviceToken = "aa"
		personToken      = "bb"
		memberToken      = "cc"
		otherToken       = "dd"
	)
	repeat := func(s string) string { return strings.Repeat(s, 32) }
	vault := acct(0x5a)
	person := acct(0x77)
	otherVault := acct(0x88)
	deviceA := ids.DeviceID{0x01}
	deviceP := ids.DeviceID{0x02}
	deviceM := ids.DeviceID{0x03}
	memberAccount := acct(0x99)

	tokens := fakeTokens{sessions: map[string]auth.Session{
		repeat(vaultDeviceToken): {Account: vault, Device: deviceA},
		repeat(personToken):      {Account: person, Device: deviceP},
	}}
	bindingBase := fakeMembership{
		tokens: map[string]membership.Binding{
			repeat(memberToken): {
				Vault:   vault,
				Device:  deviceM,
				Account: memberAccount,
			},
		},
		bindings: map[bindKey]bool{
			{vault: vault, person: person}: true,
		},
		inactive: map[deviceKey]bool{},
	}

	cases := []struct {
		name         string
		bearer       string
		selector     string
		noMembership bool
		markInactive *deviceKey
		wantAccount  ids.AccountNumberHash
		wantDevice   ids.DeviceID
		wantCode     string
		wantStatus   int
	}{
		{
			name:        "no selector keeps session account",
			bearer:      repeat(vaultDeviceToken),
			wantAccount: vault,
			wantDevice:  deviceA,
		},
		{
			name:        "same selector accepted",
			bearer:      repeat(vaultDeviceToken),
			selector:    hex.EncodeToString(vault[:]),
			wantAccount: vault,
			wantDevice:  deviceA,
		},
		{
			name:        "bound person selector resolves vault",
			bearer:      repeat(personToken),
			selector:    hex.EncodeToString(vault[:]),
			wantAccount: vault,
			wantDevice:  deviceP,
		},
		{
			name:       "unbound person selector forbidden",
			bearer:     repeat(personToken),
			selector:   hex.EncodeToString(otherVault[:]),
			wantCode:   CodeForbidden,
			wantStatus: http.StatusForbidden,
		},
		{
			name:       "malformed selector bad request",
			bearer:     repeat(personToken),
			selector:   "zzzz",
			wantCode:   CodeBadRequest,
			wantStatus: http.StatusBadRequest,
		},
		{
			name:        "membership token resolves binding vault",
			bearer:      repeat(memberToken),
			wantAccount: vault,
		},
		{
			name:         "membership token with revoked device refused",
			bearer:       repeat(memberToken),
			markInactive: &deviceKey{account: memberAccount, device: deviceM},
			wantCode:     CodeDeviceRevoked,
			wantStatus:   http.StatusUnauthorized,
		},
		{
			name:        "membership token with same selector accepted",
			bearer:      repeat(memberToken),
			selector:    hex.EncodeToString(vault[:]),
			wantAccount: vault,
		},
		{
			name:       "membership token with foreign selector forbidden",
			bearer:     repeat(memberToken),
			selector:   hex.EncodeToString(otherVault[:]),
			wantCode:   CodeForbidden,
			wantStatus: http.StatusForbidden,
		},
		{
			name:         "person selector without membership seam forbidden",
			bearer:       repeat(personToken),
			selector:     hex.EncodeToString(vault[:]),
			noMembership: true,
			wantCode:     CodeForbidden,
			wantStatus:   http.StatusForbidden,
		},
		{
			name:       "unknown bearer unauthenticated",
			bearer:     repeat(otherToken),
			wantCode:   CodeUnauthenticated,
			wantStatus: http.StatusUnauthorized,
		},
		{
			name:       "missing bearer unauthenticated",
			bearer:     "",
			wantCode:   CodeUnauthenticated,
			wantStatus: http.StatusUnauthorized,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mem := bindingBase
			mem.tokens = make(map[string]membership.Binding, len(bindingBase.tokens))
			for k, v := range bindingBase.tokens {
				mem.tokens[k] = v
			}
			if tc.markInactive != nil {
				mem.inactive = map[deviceKey]bool{*tc.markInactive: true}
			}
			r := New(tokens)
			if !tc.noMembership {
				r.WithMembership(&mem)
			}
			req := httptest.NewRequest(http.MethodGet, "/sync/pull?cursor=0", nil)
			if tc.selector != "" {
				req.URL.RawQuery += "&account=" + tc.selector
			}
			if tc.bearer != "" {
				req.Header.Set("Authorization", "Bearer "+tc.bearer)
			}

			sess, code := r.NamespaceSession(req)
			if code != tc.wantCode {
				t.Fatalf("code = %q, want %q", code, tc.wantCode)
			}
			if code != "" {
				if got := RefusalStatus(code); got != tc.wantStatus {
					t.Fatalf("status for %q = %d, want %d", code, got, tc.wantStatus)
				}
				return
			}
			if sess.Account != tc.wantAccount {
				t.Fatalf("account = %x, want %x", sess.Account, tc.wantAccount)
			}
			if sess.Device != tc.wantDevice {
				t.Fatalf("device = %x, want %x", sess.Device, tc.wantDevice)
			}
		})
	}
}

func TestUnattributableMembershipTokenAccepted(t *testing.T) {
	const memberToken = "cc"
	repeat := strings.Repeat(memberToken, 32)
	vault := acct(0x5a)
	mem := &fakeMembership{tokens: map[string]membership.Binding{
		repeat: {Vault: vault},
	}}
	r := New(fakeTokens{}).WithMembership(mem)
	req := httptest.NewRequest(http.MethodGet, "/sync/pull?cursor=0", nil)
	req.Header.Set("Authorization", "Bearer "+repeat)
	sess, code := r.NamespaceSession(req)
	if code != "" {
		t.Fatalf("unattributable membership token refused: %s", code)
	}
	if sess.Account != vault {
		t.Fatalf("account = %x, want %x", sess.Account, vault)
	}
}

func TestWriteRefusalEnvelope(t *testing.T) {
	rec := httptest.NewRecorder()
	WriteRefusal(rec, CodeForbidden)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
		t.Fatalf("content-type = %q, want application/json", ct)
	}
	if !strings.Contains(rec.Body.String(), `"error_code":"forbidden"`) {
		t.Fatalf("body = %q, want forbidden error envelope", rec.Body.String())
	}
}

func TestResolveIdentity(t *testing.T) {
	const (
		personToken = "bb"
		memberToken = "cc"
	)
	repeat := func(s string) string { return strings.Repeat(s, 32) }
	vault := acct(0x5a)
	person := acct(0x77)
	memberAccount := acct(0x99)
	personDevice := ids.DeviceID{0x02}
	memberDevice := ids.DeviceID{0x03}

	tokens := fakeTokens{sessions: map[string]auth.Session{
		repeat(personToken): {Account: person, Device: personDevice},
	}}
	mem := &fakeMembership{
		tokens: map[string]membership.Binding{
			repeat(memberToken): {
				Vault:   vault,
				Person:  membership.PersonID(person),
				Device:  memberDevice,
				Account: memberAccount,
			},
		},
		bindings: map[bindKey]bool{
			{vault: vault, person: person}: true,
		},
		inactive: map[deviceKey]bool{},
	}
	r := New(tokens).WithMembership(mem)

	t.Run("device token no selector", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/sync/pull?cursor=0", nil)
		req.Header.Set("Authorization", "Bearer "+repeat(personToken))
		res, code := r.Resolve(req)
		if code != "" {
			t.Fatalf("Resolve code = %q, want success", code)
		}
		if res.Session.Account != person || res.Session.Device != personDevice {
			t.Fatalf("session = %+v, want account %x device %x", res.Session, person, personDevice)
		}
		if res.Namespace != person || res.Person != person || res.Device != personDevice {
			t.Fatalf("resolved namespace=%x person=%x device=%x, want own account/device", res.Namespace, res.Person, res.Device)
		}
		if res.ViaMembership {
			t.Fatal("a device token must not resolve via membership")
		}
	})

	t.Run("device token with bound selector keeps person identity", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/sync/pull?cursor=0&account="+hex.EncodeToString(vault[:]), nil)
		req.Header.Set("Authorization", "Bearer "+repeat(personToken))
		res, code := r.Resolve(req)
		if code != "" {
			t.Fatalf("Resolve code = %q, want success", code)
		}
		if res.Namespace != vault {
			t.Fatalf("namespace = %x, want vault %x", res.Namespace, vault)
		}
		if res.Person != person {
			t.Fatalf("person = %x, want selecting account %x", res.Person, person)
		}
		if res.Device != personDevice {
			t.Fatalf("device = %x, want session device %x", res.Device, personDevice)
		}
		if res.Session.Account != vault || res.Session.Device != personDevice {
			t.Fatalf("session = %+v, want vault %x device %x", res.Session, vault, personDevice)
		}
		if res.ViaMembership {
			t.Fatal("a device token must not resolve via membership")
		}
	})

	t.Run("membership token carries binding identity", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/sync/pull?cursor=0", nil)
		req.Header.Set("Authorization", "Bearer "+repeat(memberToken))
		res, code := r.Resolve(req)
		if code != "" {
			t.Fatalf("Resolve code = %q, want success", code)
		}
		if res.Namespace != vault || res.Session.Account != vault {
			t.Fatalf("namespace = %x session account = %x, want vault %x", res.Namespace, res.Session.Account, vault)
		}
		if res.Person != person {
			t.Fatalf("person = %x, want binding person %x", res.Person, person)
		}
		if res.Device != memberDevice {
			t.Fatalf("device = %x, want binding device %x", res.Device, memberDevice)
		}
		if !res.ViaMembership {
			t.Fatal("a membership token must resolve via membership")
		}
		if res.Session.Device != (ids.DeviceID{}) {
			t.Fatalf("membership session device = %x, want zero to preserve sync behaviour", res.Session.Device)
		}
	})

	t.Run("membership token selector validates against bound vault", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/sync/pull?cursor=0&account="+hex.EncodeToString(vault[:]), nil)
		req.Header.Set("Authorization", "Bearer "+repeat(memberToken))
		if _, code := r.Resolve(req); code != "" {
			t.Fatalf("bound vault selector code = %q, want success", code)
		}
		otherVault := acct(0x88)
		for _, tc := range []struct {
			selector string
			want     string
		}{
			{"zzzz", CodeBadRequest},
			{hex.EncodeToString(otherVault[:]), CodeForbidden},
		} {
			req := httptest.NewRequest(http.MethodGet, "/sync/pull?cursor=0&account="+tc.selector, nil)
			req.Header.Set("Authorization", "Bearer "+repeat(memberToken))
			if _, code := r.Resolve(req); code != tc.want {
				t.Fatalf("selector %q code = %q, want %q", tc.selector, code, tc.want)
			}
		}
	})
}
