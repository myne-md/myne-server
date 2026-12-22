// SPDX-License-Identifier: AGPL-3.0-only

package authapi

import (
	"net/http"
	"testing"

	"github.com/myne-md/myne-server/internal/ids"
	"github.com/myne-md/myne-server/internal/membership"
)

type revokedBinding struct {
	vault  membership.VaultID
	person membership.PersonID
}

func TestMemberRemovalFiresBindingObserver(t *testing.T) {
	e := newB2BEnv(t)
	_, vaultTok := e.account(t, b2bVaultA, 0x0b)
	_, _ = e.account(t, b2bOwner, 0x0a)
	_, owner := e.bind(t, b2bVaultA, vaultTok, b2bOwner, "owner")
	if owner.TokenHex == "" {
		t.Fatal("owner binding must issue a token")
	}

	// No membership token is issued for this member, so only the binding
	// observer can report the removal (a stream opened with the member's person
	// device token plus this vault selector carries no membership token).
	vault := acct(t, b2bVaultA)
	member := b2bPersonID(t, b2bMember)
	if err := e.h.Membership().BindMember(vault, member); err != nil {
		t.Fatalf("BindMember: %v", err)
	}
	var events []revokedBinding
	e.h.MemberTokens().SetOnRevokeBinding(func(v membership.VaultID, p membership.PersonID) {
		events = append(events, revokedBinding{vault: v, person: p})
	})

	if resp := e.remove(t, b2bVaultA, owner.TokenHex, b2bMember); resp.StatusCode != http.StatusOK {
		t.Fatalf("remove member status = %d, want 200", resp.StatusCode)
	}
	if len(events) != 1 {
		t.Fatalf("binding observer fired %d times, want 1", len(events))
	}
	if events[0].vault != vault || events[0].person != member {
		t.Fatalf("observer got vault=%x person=%x, want %x %x", events[0].vault, events[0].person, vault, member)
	}
}

func TestDeviceRevokeFiresObserver(t *testing.T) {
	e := newB2BEnv(t)
	_, tok := e.account(t, b2bOwner, 0x0a)
	var events []struct {
		account ids.AccountNumberHash
		device  ids.DeviceID
	}
	e.h.SetOnDeviceRevoked(func(a ids.AccountNumberHash, d ids.DeviceID) {
		events = append(events, struct {
			account ids.AccountNumberHash
			device  ids.DeviceID
		}{account: a, device: d})
	})

	resp, body := postJSON(t, e.srv.URL+"/auth/devices/revoke", tok, deviceActionReq{
		DeviceIDHex: devHex(0x01),
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("revoke status = %d: %s", resp.StatusCode, body)
	}
	if len(events) != 1 {
		t.Fatalf("device revoke observer fired %d times, want 1", len(events))
	}
	if events[0].account != acct(t, b2bOwner) || events[0].device != devID(0x01) {
		t.Fatalf("observer got account=%x device=%x, want %x %x", events[0].account, events[0].device, acct(t, b2bOwner), devID(0x01))
	}
}
