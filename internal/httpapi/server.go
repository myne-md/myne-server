// SPDX-License-Identifier: AGPL-3.0-only

// Package httpapi is the bootstrap HTTP surface: a health endpoint behind the
// no-IP middleware, wired with the deny-by-default Authenticator seam. The
// push/pull/poke wire handlers land in MYND-421 (after auth, MYND-420); they will
// register on the same router behind a requireSession(Authenticator) guard.
package httpapi

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"time"

	"github.com/myne-md/myne-server/internal/accounts"
	"github.com/myne-md/myne-server/internal/adminapi"
	"github.com/myne-md/myne-server/internal/attachments"
	"github.com/myne-md/myne-server/internal/auth"
	"github.com/myne-md/myne-server/internal/authapi"
	"github.com/myne-md/myne-server/internal/authpersist"
	"github.com/myne-md/myne-server/internal/awareness"
	"github.com/myne-md/myne-server/internal/b2bpersist"
	"github.com/myne-md/myne-server/internal/backup"
	"github.com/myne-md/myne-server/internal/console"
	"github.com/myne-md/myne-server/internal/gcquota"
	"github.com/myne-md/myne-server/internal/ids"
	"github.com/myne-md/myne-server/internal/membership"
	"github.com/myne-md/myne-server/internal/panel"
	"github.com/myne-md/myne-server/internal/poke"
	"github.com/myne-md/myne-server/internal/store"
	"github.com/myne-md/myne-server/internal/syncapi"
)

// gcInterval is how often the horizon-GC scheduler sweeps (MYND-440). Coarse —
// reclamation is not latency-sensitive; the marker is a day bucket.
const gcInterval = time.Hour

// Connection-level timeouts (defense-in-depth). TB5 self-hosters may front the server
// with an untuned reverse proxy, so the server hardens itself rather than relying on
// the edge. ReadHeaderTimeout is the load-bearing slowloris defense (gosec G112): it
// bounds the time to receive request headers WITHOUT limiting body transfer, so a
// legitimate large opaque-blob push (up to syncapi.MaxBlobSize, 64 MiB) on a slow
// link is not truncated. IdleTimeout bounds kept-alive idle connections. ReadTimeout
// and WriteTimeout are deliberately left unset: a wall-clock cap on the whole request
// or response would cut off a slow but legitimate 64 MiB blob transfer — body-size
// abuse is bounded by http.MaxBytesReader in the handlers, not by a connection clock.
const (
	readHeaderTimeout = 15 * time.Second
	idleTimeout       = 120 * time.Second
)

// newHTTPServer builds an http.Server with the hardened connection timeouts applied.
// Both the public edge and the internal metrics listener route through it so neither
// is left with Go's unlimited defaults.
//
// ErrorLog is discarded, and that is a privacy control rather than tidiness.
// `net/http` writes its own connection-level lines there, and they embed
// `http.conn.remoteAddr` — the address captured at accept time, NOT
// `http.Request.RemoteAddr`. The `noIP` middleware blanks the latter and cannot
// reach the former: it is a request-struct mutation and these lines are emitted
// above the handler chain entirely. With ErrorLog nil they default to the `log`
// package, i.e. stderr, i.e. the container's log stream — which is precisely the
// persistent record `threat-model.md` AS14 and `server-protocol.md` §5.2 say does
// not exist.
//
// Two stdlib sites reach it. A handler panic logs "http: panic serving %v" with
// the address, and a failed TLS handshake logs "http: TLS handshake error from
// %s" — the second never passes through any middleware at all, so no amount of
// handler-level care would have covered it.
//
// Discarding does not make a panic invisible: `recoverPanic` (see noip.go) logs
// a bounded, IP-free line and returns 500. Discarding without that would trade an
// IP leak for silence.
func newHTTPServer(h http.Handler) *http.Server {
	return &http.Server{
		Handler:           h,
		ReadHeaderTimeout: readHeaderTimeout,
		IdleTimeout:       idleTimeout,
		ErrorLog:          log.New(io.Discard, "", 0),
	}
}

// operatorPanelHandler is the panel's whole HTTP chain, named so a test can pin it.
//
// recoverPanic is not optional decoration here. server-protocol.md 5.2 pairs the
// DISCARDED error log with a recovery of its own, because the standard library's
// per-connection panic log carries the peer address; discarding without recovering
// trades a privacy leak for silence, and a silent panic on the roster is exactly the
// failure an operator would report as "the panel just goes blank". The public mux gets
// the same middleware; the panel is the surface most likely to be on a network.
func operatorPanelHandler(mux http.Handler) http.Handler { return recoverPanic(mux) }

// listenInternal binds an operator-only TCP listener, and says so when the resolved
// address is reachable from the network rather than only from this machine.
//
// It WARNS and does not REFUSE, and the distinction is measured rather than preferred.
// A non-loopback metrics bind is frequently the CORRECT configuration, because
// Prometheus scraping from another host is the ordinary deployment, so a refusal would
// break working setups and turn an opt-in variable into noise. The panel is not in that
// position (off by default, and no legitimate reason to want an account roster
// readable from a network) but goes through this same function for consistency and
// because it costs nothing.
//
// Both operator surfaces bind here rather than each doing its own thing, so the rule is
// one function and not two ad-hoc prints that can drift apart.
func listenInternal(what, addr string) (net.Listener, error) {
	if addr == "" {
		return nil, nil
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("cannot bind %s on %s: %w", what, addr, err)
	}
	if !isLoopbackAddr(ln.Addr().String()) {
		log.Printf("myne-server: WARN %s is bound to %s, reachable from your network and not only from this machine", what, ln.Addr())
	}
	return ln, nil
}

// isLoopbackAddr reports whether a resolved host:port is confined to this machine. An
// empty host means every interface, so it is not loopback. The literal loopback name is
// honoured because it is what an operator actually types.
func isLoopbackAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// boundPort returns the resolved TCP port a listener is bound to (0 if the
// listener is not TCP). With addr ":0" the OS assigns an ephemeral port; this is
// how the E2E harness (MYND-428) reads back the actual port race-free.
func boundPort(ln net.Listener) int {
	if tcp, ok := ln.Addr().(*net.TCPAddr); ok {
		return tcp.Port
	}
	return 0
}

// surfaceBoundAddr reports the resolved listen address so a harness binding ":0"
// can discover the ephemeral port without a race: it always logs the address,
// and — when MYNE_SERVER_PORTFILE is set — writes the bare port number to that
// file (the harness reads it back). Best-effort: a portfile write error is
// logged, not fatal (the log line still carries the address).
func surfaceBoundAddr(ln net.Listener) {
	log.Printf("myne-server: listening on %s", ln.Addr().String())
	pf := os.Getenv("MYNE_SERVER_PORTFILE")
	if pf == "" {
		return
	}
	if err := os.WriteFile(pf, []byte(strconv.Itoa(boundPort(ln))), 0o600); err != nil {
		log.Printf("myne-server: could not write portfile %q: %v", pf, err)
	}
}

// Run resolves the listener for addr (so ":0" picks an ephemeral port), surfaces
// the bound address (log + optional portfile, MYND-428), then serves until ctx
// is cancelled and shuts down gracefully. It wires the in-memory blind store +
// device registry + per-device token auth + push/pull routes + per-account
// rate-limit + quota guard (MYND-422), all behind the no-IP middleware.
func Run(ctx context.Context, addr string) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	surfaceBoundAddr(ln)
	return runListener(ctx, ln)
}

// runListener serves on an already-bound listener (the testable seam; Run
// resolves the listener and surfaces its port first).
func runListener(ctx context.Context, ln net.Listener) error {
	// Operator config from MYNE_* env vars (MYND-438, SYNC-23) — fail fast on any
	// invalid value so a misconfigured server never starts.
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	// Forward-only on-disk migrations run at boot, BEFORE listen (no concurrent
	// writes → nothing lost on rollback). Snapshot-verify-then-migrate is fail-closed;
	// a newer on-disk version than this binary supports refuses to start (SYNC-30).
	if cfg.StorageBackend == "fs" {
		if err := store.NewMigrator(cfg.StoragePath).Run(); err != nil {
			return err
		}
	}
	blobStore, err := cfg.newStore()
	if err != nil {
		return err
	}
	log.Printf("myne-server: storage=%s rate-limit=%d/%d quota-ceiling=%d horizon=%d extended-retention=%t",
		cfg.StorageBackend, cfg.RateLimitBurst, cfg.RateLimitRefill,
		cfg.Policy.QuotaCeilingBytes, cfg.Policy.HorizonMarkers, cfg.Policy.ExtendedRetention)

	// Pre-auth global limiters (DoS hardening): one for the /auth/* surface, one for
	// the pre-auth vault.meta GET. Two independent buckets so a meta-fetch flood does
	// not starve enrollment (and vice versa). Account/IP-independent by construction
	// (C4/AS14) — they smooth pre-auth churn; the hard bounds are the maps' caps.
	preAuthAuth := gcquota.NewGlobalLimiter(cfg.PreAuthBurst, cfg.PreAuthRefill)
	preAuthMeta := gcquota.NewGlobalLimiter(cfg.PreAuthBurst, cfg.PreAuthRefill)

	reg := auth.NewRegistry()
	tokens := auth.NewTokenStore(reg)
	authHandler := authapi.New(reg, tokens).
		WithPreAuthLimiter(preAuthAuth).
		WithInviteCode(cfg.InviteCode).
		WithLimits(int(cfg.MaxAccounts), int(cfg.MaxHandshakes), time.Duration(cfg.HandshakeTTLSeconds)*time.Second)

	// B2B surface rate limit (myne-md/myne-server#18): its OWN bucket, the same shape and the
	// same numbers as the sync routes, kept separate so neither can starve the other — the
	// awareness relay's reasoning one surface over. No new env knob: these are the existing
	// per-account budget's numbers, and a knob nobody asked for is a roster row nobody asked
	// for (the roster guard would demand an entry for it, which is the right price only when
	// the number is really operator policy).
	b2bRL := gcquota.NewRateLimiter(cfg.RateLimitBurst, cfg.RateLimitRefill)
	authHandler.WithB2BRateLimiter(b2bRL)

	// Persist device-auth state (registry + per-device tokens + per-account SCRAM
	// verifiers) so a restart does not de-enroll every device (clients would otherwise
	// 401 after every deploy/reboot/crash). fs-backend only — the mem backend stays
	// pure in-RAM. Load happens BEFORE listen: a corrupt/too-new auth.json fails closed
	// (refuses to start) rather than silently de-enrolling the fleet; an ABSENT file is
	// the legitimate first-boot path (start empty → one re-enroll → persists thereafter).
	var authCoord *authpersist.Coordinator
	if cfg.StorageBackend == "fs" {
		authCoord, err = authpersist.Wire(reg, tokens, authHandler, filepath.Join(cfg.StoragePath, "auth.json"))
		if err != nil {
			return err
		}
		// Coalesce auth-state writes: the handler hook marks dirty; this flusher writes
		// at most once per debounce window (kills the O(N²) save-per-mutation), and
		// flushes a final time on ctx cancel (below, synchronously) so nothing is lost.
		go authCoord.Start(ctx)
	}

	// Namespace-retirement registry (myne-md/myne#711): hoisted out of the sync
	// surface's constructor so the B2B persistence coordinator can own it. It was
	// created inline at the `WithRetirements` call, which is why nothing could
	// persist it — and why a retired namespace became writable again after a
	// restart, the availability regression it exists to prevent.
	retirements := store.NewRetirements(0)

	// Persist the B2B surface (person↔vault bindings, per-vault member tokens, the
	// invite relay, the person-private profile store, the group-package relay and the
	// retirement registry) so a restart does not drop pending invites, lose the only
	// copy of a member's sealed profile, revoke every member token, or reopen a retired
	// namespace. fs-backend only (mem is the dev/E2E reference); load BEFORE listen so
	// a corrupt/too-new b2b.json fails closed rather than silently coming up with no
	// members and a writable retired namespace. An ABSENT file is first boot.
	var b2bCoord *b2bpersist.Coordinator
	if cfg.StorageBackend == "fs" {
		b2bCoord, err = b2bpersist.Wire(b2bpersist.Stores{
			Membership:    authHandler.Membership(),
			MemberTokens:  authHandler.MemberTokens(),
			Invites:       authHandler.Relay(),
			Profiles:      authHandler.Profiles(),
			GroupPackages: authHandler.GroupPackages(),
			Retirements:   retirements,
		}, filepath.Join(cfg.StoragePath, b2bpersist.FileName))
		if err != nil {
			return err
		}
		go b2bCoord.Start(ctx)
	}

	// Per-account operator enforcement policy (MYND-506): freeze + quota/device-cap
	// overrides, persisted to accounts.json beside auth.json. fs-backend only (mem is
	// the dev/E2E reference — no enforcement, like authpersist). Load fails closed on a
	// too-new/corrupt file; an absent file is first boot (empty → all defaults).
	var acctStore *accounts.Store
	if cfg.StorageBackend == "fs" {
		acctStore = accounts.New(filepath.Join(cfg.StoragePath, "accounts.json"))
		if err := acctStore.Load(); err != nil {
			return err
		}
		go acctStore.Start(ctx)
	}

	// Rate-limit keyed on account_number_hash, never IP (C4). Quota ceiling
	// 0 = unlimited until set (SYNC-23; hosted value lands with MYND-430). The
	// clamped horizon policy (cfg.Policy) is consumed by the GC scheduler (MYND-440).
	rl := gcquota.NewRateLimiter(cfg.RateLimitBurst, cfg.RateLimitRefill)
	// The live-awareness relay's OWN account-keyed bucket (live-collab,
	// decisions/sync/0657): separate from the shared sync bucket so awareness
	// traffic can neither starve nor be starved by push/pull (server-protocol §3.5).
	awarenessRL := gcquota.NewRateLimiter(cfg.AwarenessRateLimitBurst, cfg.AwarenessRateLimitRefill)
	qg := gcquota.NewQuotaGuard(cfg.Policy.QuotaCeilingBytes)
	if acctStore != nil {
		// A per-account quota override wins over the global ceiling; the enroll gate
		// enforces freeze + the effective per-account device cap (MYND-506).
		qg.WithOverride(acctStore.EffectiveQuota)
		authHandler.WithAccountGate(acctStore.Frozen, func(a ids.AccountNumberHash) uint64 {
			return acctStore.EffectiveMaxDevices(a, cfg.MaxDevicesPerAccount)
		})
	}

	// Refill the rate-limiter buckets periodically (server-internal timer; not a
	// user-facing timestamp).
	go func() {
		t := time.NewTicker(time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				rl.Refill()
				awarenessRL.Refill()
				preAuthAuth.Refill()
				preAuthMeta.Refill()
				b2bRL.Refill()
			}
		}
	}()

	// Attachment store follows the SAME backend selection as the blob store
	// (MYND-468): fs shares the volume (one snapshot = blobs + attachments +
	// auth), mem is the dev/E2E reference. Before this the attachment store was
	// unconditionally in-memory — bodies vanished on restart and 64 MiB uploads
	// lived in RSS.
	var attachStore attachments.Backend
	if cfg.StorageBackend == "fs" {
		fsAttach, err := attachments.NewFSStore(cfg.StoragePath)
		if err != nil {
			return err
		}
		attachStore = fsAttach.WithMaxIDs(int(cfg.MaxAttachmentsPerVault))
	} else {
		attachStore = attachments.NewStore().WithMaxIDs(int(cfg.MaxAttachmentsPerVault))
	}

	ready := NewReadiness()
	metrics := NewMetrics()
	// F4: the production activity recorder — every authed sync touch stamps the
	// device's LastActivity with the shared day-bucket marker (the SAME unit the
	// horizon-GC sweep uses), so a long-silent device soft-retires and stops
	// blocking tombstone reclaim. Registry is in scope here; the closure keeps
	// syncapi decoupled from auth.Registry.
	activityTouch := func(a ids.AccountNumberHash, d ids.DeviceID) {
		_ = reg.TouchActivity(a, d, gcquota.DayBucketMarker())
	}
	// usedBytes is the unified AS17 stored-byte total the quota gate is defined
	// against — blobs + attachments. One definition, read by both /account/status and
	// the operator admin API so the two projections can't drift.
	usedBytes := gcquota.UnifiedUsedBytes(blobStore, attachStore)
	// GET /account/status projection (MYND-506): the caller's own stored bytes +
	// device count + frozen + EFFECTIVE ceilings. Same sources as the admin API,
	// scoped to one (token-resolved) account.
	accountStatus := func(scope syncapi.StatusScope) any {
		return accountStatusFor(scope, usedBytes, reg.CountActiveDevices, acctStore,
			cfg.Policy.QuotaCeilingBytes, cfg.MaxDevicesPerAccount)
	}
	srv := newHTTPServer(NewServer(blobStore, tokens, authHandler, rl, qg, ready, metrics, preAuthMeta, attachStore, activityTouch, acctStore, accountStatus, cfg.AllowedOrigins, awarenessRL, int(cfg.AwarenessMaxSubscribers), WithRetirementRegistry(retirements)))

	// Aggregate-only metrics on a SEPARATE listener (SYNC-24) — never the public edge.
	// Disabled unless MYNE_METRICS_ADDR is set; bind it to localhost/internal only.
	var metricsSrv *http.Server
	metricsLn, err := listenInternal("metrics listener", cfg.MetricsAddr)
	if err != nil {
		return err
	}
	if metricsLn != nil {
		metricsSrv = newHTTPServer(metrics.MetricsHandler())
		go func() {
			if err := metricsSrv.Serve(metricsLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Printf("myne-server: metrics listener: %v", err)
			}
		}()
	}

	// Horizon-GC scheduler (MYND-440, SYNC-25): periodically drive the existing
	// MYND-422 substrate across all accounts; report reclaimed count as an aggregate
	// metric. Only when the backend can enumerate accounts (mem/fs both can).
	// MYND-468: a reclaimed ATTACHMENT tombstone record also drops its stored body
	// via the reclaim bridge — one horizon, one ack rule, one retention switch
	// ("no parallel attachment-GC path", ledger SYNC-8). Enumeration stays the blob
	// store's: attachment bodies only become reclaimable through a blob-plane
	// tombstone record, so an account with bodies but no records has nothing to sweep.
	if lister, ok := blobStore.(interface {
		ListAccounts() []ids.AccountNumberHash
	}); ok {
		gc := gcquota.NewHorizonGC(blobStore, reg, cfg.Policy).
			WithAttachmentReclaim(func(a ids.AccountNumberHash, attHex string) (uint64, bool) {
				id, ok := attachments.ParseID(attHex)
				if !ok {
					return 0, false
				}
				freed, ok := attachStore.Reclaim(a, id)
				if ok {
					metrics.ObserveAttachmentReclaimed(freed)
				}
				return freed, ok
			})
		sched := gcquota.NewScheduler(gc, lister.ListAccounts, func(n int) {
			for i := 0; i < n; i++ {
				metrics.IncTombstoneReclaimed()
			}
		}, gcInterval)
		go sched.Start(ctx)
	}

	// Retirement reclamation (myne-md/myne-server#17): the registry recorded a grace
	// window and NOTHING ever read it, so a retired namespace's ciphertext was refused for
	// writes forever and never physically released. This drives the due list into the store:
	// reclaim the body, then mark the id reclaimed — in that order, so a reclaim that fails
	// stays due and is retried instead of being lost.
	reclaimer := gcquota.NewRetirementReclaimer(
		retirements.DueRetirements,
		blobStore.ReclaimRetired,
		retirements.Reclaimed,
		func(err error) bool { return errors.Is(err, store.ErrNotFound) },
		func(n int) {
			for i := 0; i < n; i++ {
				metrics.IncRetiredBlobReclaimed()
			}
		},
		gcInterval,
	)
	go reclaimer.Start(ctx)

	// Built-in encrypted off-box backup (MYND-505). Best-effort: a failed run logs
	// and is retried on the next tick — it never blocks serving. Only started when
	// enabled (which loadConfig already gates on the fs backend + a repo + a
	// password file). The ticker is an internal timer only; no wall-clock/IP surface.
	if cfg.BackupEnabled {
		backupSched := backup.NewScheduler(
			cfg.backupRunner(),
			cfg.StoragePath,
			time.Duration(cfg.BackupIntervalSeconds)*time.Second,
			func(err error) {
				log.Printf("backup: scheduled run failed, will retry next interval: %v", err)
			},
		)
		go backupSched.Start(ctx)
		log.Printf("backup: scheduled encrypted off-box backup every %ds (retention %dd)", cfg.BackupIntervalSeconds, cfg.BackupRetentionDays)
	}

	// Shared READ projection of enforcement state, built ONCE and unconditionally
	// (myne-md/myne#787). Both operator surfaces attach to it: the admin API on a
	// local Unix domain socket, and the browser panel on its own TCP listener. Neither
	// one's environment variable gates the other's construction, which is what makes
	// MYNE_ADMIN_PANEL_ADDR alone sufficient to bring the panel up.
	//
	// Live values only: accounts from the store, stored bytes = blobs + attachments
	// (the unified AS17 total), device count from the registry, policy from the
	// accounts store (nil on the mem backend, so reads report defaults). No wall-clock
	// / activity / time-series is exposed (MYND-440 aggregate-only).
	listAccounts := func() []ids.AccountNumberHash {
		seen := make(map[ids.AccountNumberHash]struct{})
		var out []ids.AccountNumberHash
		add := func(a ids.AccountNumberHash) {
			if _, dup := seen[a]; dup {
				return
			}
			seen[a] = struct{}{}
			out = append(out, a)
		}
		if l, ok := blobStore.(interface {
			ListAccounts() []ids.AccountNumberHash
		}); ok {
			for _, a := range l.ListAccounts() {
				add(a)
			}
		}
		// A person account holds no blobs of its own, so the store above never
		// lists one. Without this union an operator cannot target a person account
		// for erasure at all (myne-md/myne#911).
		if m := authHandler.Membership(); m != nil {
			for _, p := range m.Persons() {
				add(ids.AccountNumberHash(p))
			}
		}
		sort.Slice(out, func(i, j int) bool {
			return bytes.Compare(out[i][:], out[j][:]) < 0
		})
		return out
	}
	// Irreversible account delete (MYND-506), remove-then-forget: everything the
	// account OWNS first, then the account row itself, so no half-deleted account
	// is served if a later step fails. This is the write side and is never handed
	// to the projection.
	//
	// Person accounts (myne-md/myne#911) own more than one namespace, which the
	// pre-B2B shape could not express: a person namespace holds no blobs, and each
	// vault they own is a separate namespace reached only through the membership
	// table. Erasing "the account" therefore has to enumerate what that account
	// owns, or the vaults, the bindings and the sealed profiles all survive a
	// deletion the published privacy text sells as complete. The person id is
	// derived from the recovery phrase, so a surviving binding is worse than a
	// leftover row: re-registering recreates the SAME account hash and `BoundTo`
	// answers owner again, resurrecting access to vaults the user asked to erase.
	//
	// A vault this person owns ALONE goes with the account. A vault they share
	// keeps its bytes and loses only this binding: the other members' data is not
	// this person's to destroy, and the vault is left owner-less rather than
	// silently deleted. That trade is stated in `server-protocol.md`
	// §3.1a ("Account erasure").
	deleteAccount := func(a ids.AccountNumberHash) error {
		person := membership.PersonID(a)
		if m := authHandler.Membership(); m != nil {
			for _, b := range m.Vaults(person) {
				if b.Role == membership.RoleOwner && len(m.Members(b.Vault)) == 1 {
					if err := blobStore.DeleteAccount(b.Vault); err != nil {
						return err
					}
					attachStore.DeleteAccount(b.Vault)
					if acctStore != nil {
						acctStore.Delete(b.Vault)
					}
				}
				// The sealed per-person profile is keyed per (vault, person) and
				// lives in the vault's namespace, so a shared vault needs it
				// removed explicitly.
				if ps := authHandler.Profiles(); ps != nil {
					ps.DeleteByPerson(b.Vault, b.Person)
				}
				// Removing the binding is what makes the token inert; Revoke also
				// drops the row, so a restart cannot resurrect a credential for an
				// account that no longer exists.
				authHandler.MemberTokens().Revoke(b.Vault, b.Person)
				_ = m.Remove(b.Vault, b.Person)
			}
		}
		if err := blobStore.DeleteAccount(a); err != nil {
			return err
		}
		attachStore.DeleteAccount(a)
		authHandler.DeleteAccount(a)
		if acctStore != nil {
			acctStore.Delete(a)
		}
		return nil
	}
	operatorState := console.NewProjection(listAccounts, usedBytes, reg.CountActiveDevices, acctStore, cfg.MaxAccounts)

	// Operator console admin API (MYND-506) on a LOCAL Unix domain socket. Access is
	// filesystem permissions on the socket, never a TCP port or the public edge.
	// Disabled unless MYNE_ADMIN_SOCKET is set. A bind failure fails startup; it
	// serves until ctx cancel.
	adminLn, err := adminapi.Listen(cfg.AdminSocket)
	if err != nil {
		return err
	}
	if adminLn != nil {
		adminMux := adminapi.New(listAccounts, usedBytes, reg.CountActiveDevices, acctStore, cfg.MaxAccounts).
			WithDelete(deleteAccount).Mux()
		go adminapi.Serve(ctx, adminLn, adminMux)
		log.Printf("myne-server: operator admin API on unix socket %s", cfg.AdminSocket)
	}

	// Operator panel (myne-md/myne#787): the browser console, READ-ONLY, on its own
	// listener. Disabled unless MYNE_ADMIN_PANEL_ADDR is set, and independent of the
	// socket above. It gets the hardened server constructor, so the standard library's
	// connection-level error log (which carries the peer address) is discarded, and NO
	// access-log middleware is added: self-host-policy 3 prohibits IP logging anywhere
	// in an operator's stack, so a request log here would make a deployment violate
	// its own contract.
	panelLn, err := listenInternal("operator panel", cfg.PanelAddr)
	if err != nil {
		return err
	}
	if panelLn != nil {
		// recoverPanic, not just newHTTPServer: server-protocol.md 5.2 pairs the
		// DISCARDED error log with a recovery of its own, because a stdlib panic log
		// carries the peer address. Discarding without recovering trades a privacy
		// leak for silence, and the panel is the surface most likely to be on a
		// network. No surfaceBoundAddr here: it writes MYNE_SERVER_PORTFILE, and
		// calling it twice would make the PANEL's port overwrite the main server's in
		// the same file, which is precisely the ephemeral-port deployment that file
		// exists for.
		panelSrv := newHTTPServer(operatorPanelHandler(panel.New(operatorState, cfg.PanelHosts).Mux()))
		log.Printf("myne-server: operator panel (read-only) bound to %s", panelLn.Addr())
		go func() {
			<-ctx.Done()
			_ = panelSrv.Shutdown(context.Background())
		}()
		go func() {
			if err := panelSrv.Serve(panelLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Printf("myne-server: operator panel: %v", err)
			}
		}()
	}

	// Migrations already ran (pre-listen, above) and the store is open → ready to serve.
	ready.SetReady()

	errCh := make(chan error, 1)
	go func() { errCh <- srv.Serve(ln) }()

	select {
	case <-ctx.Done():
		// Graceful shutdown: stop reporting ready so an orchestrator stops routing
		// before in-flight connections drain.
		ready.SetNotReady()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if authCoord != nil {
			authCoord.Flush() // synchronously persist any coalesced-but-unwritten auth state
		}
		if b2bCoord != nil {
			b2bCoord.Flush() // same for the B2B surface
		}
		if metricsSrv != nil {
			_ = metricsSrv.Shutdown(shutdownCtx)
		}
		return srv.Shutdown(shutdownCtx)
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}

// NewRouter builds a health-only HTTP handler behind the no-IP middleware. The
// Authenticator is the deny-by-default seam; used for the bootstrap health surface
// and tests. Use NewServer for the full server (health + sync routes).
func NewRouter(a auth.Authenticator) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", healthz)
	_ = a
	return noIP(mux)
}

// Option is a late-bound switch on NewServer. Variadic so every existing caller —
// tests included — keeps its positional call, and every current behaviour stays the
// default.
type Option func(*serverOptions)

type serverOptions struct {
	retirements *store.Retirements
}

// WithRetirementRegistry injects the retirement registry the caller already owns, so
// the surface that enforces retirement and the registry the B2B persistence
// coordinator restores are the SAME object. See the constructor for why that matters.
func WithRetirementRegistry(r *store.Retirements) Option {
	return func(o *serverOptions) { o.retirements = r }
}

// NewServer builds the full HTTP handler: health + the push/pull sync routes, all
// behind the no-IP middleware. Every sync route is session-bound via the token
// store (MYND-420); the health probe is the only open endpoint. rl/qg may be nil
// (policy disabled). attachStore is the attachment Backend (MYND-468 — the caller
// selects mem/fs to match the blob store; nil constructs a fresh in-memory one,
// the pre-468 behavior tests rely on).
// accountStatusView is the caller-facing GET /account/status body (MYND-506): the
// user's own live stats + EFFECTIVE ceilings + frozen state. Effective = the
// per-account override when set, else the global default (0 = unlimited).
type accountStatusView struct {
	StoredBytes uint64 `json:"stored_bytes"`
	DeviceCount uint64 `json:"device_count"`
	Frozen      bool   `json:"frozen"`
	QuotaBytes  uint64 `json:"quota_bytes"`
	MaxDevices  uint64 `json:"max_devices"`
	// Person reports that `stored_bytes` is an ACCOUNT total over `vault_count`
	// owned vaults rather than one vault's own figure (myne-md/myne#911 task 11).
	// A client that ignores this reads the aggregate as a vault figure, so it is
	// part of the contract rather than decoration. Absent on a vault session, so
	// an older client's rendering is unchanged there.
	Person bool `json:"person,omitempty"`
	// VaultCount is how many owned vaults the account total covers; 0 for a vault
	// session. Reported so the client can say what the figure spans instead of
	// implying it is one vault.
	VaultCount int `json:"vault_count,omitempty"`
}

// aggregateStoredBytes is a person account's usage: the sum of the unified byte
// totals of the vaults it owns (myne-md/myne#911 task 11).
//
// Named and extracted rather than inlined in the projection so the one arithmetic
// claim this feature makes ("quota sums across vaults") is testable without
// standing up a server. An empty list is zero, which is the honest answer for a
// person who owns nothing: their own namespace holds no blobs, so there is
// nothing else it could be.
func aggregateStoredBytes(usedBytes func(ids.AccountNumberHash) uint64, vaults []ids.AccountNumberHash) uint64 {
	var total uint64
	for _, vault := range vaults {
		total += usedBytes(vault)
	}
	return total
}

// accountStatusFor is the whole GET /account/status projection: the caller's own
// live stats plus the EFFECTIVE ceilings and frozen state, for either scope.
//
// A named function rather than the inline closure it used to be, because the two
// claims this feature adds are about which key the figures come from: a person
// scope sums the vaults it OWNS and resolves the ceiling from the PERSON's policy
// row, a vault scope does neither. A closure inside `NewServer` could only be
// tested through a full HTTP round trip, which would measure the wiring and leave
// the choice of key unmeasured.
func accountStatusFor(
	scope syncapi.StatusScope,
	usedBytes func(ids.AccountNumberHash) uint64,
	deviceCount func(ids.AccountNumberHash) uint64,
	acctStore *accounts.Store,
	quotaBase uint64,
	maxDevicesBase uint64,
) accountStatusView {
	v := accountStatusView{
		DeviceCount: deviceCount(scope.Account),
		QuotaBytes:  quotaBase,
		MaxDevices:  maxDevicesBase,
	}
	if scope.Person {
		// ONE figure for the account (myne-md/myne#911 task 11): the sum of the
		// vaults this person owns. The person's own namespace holds no blobs, so
		// reading it here would report zero for an account with ten full vaults.
		//
		// The ceiling stays REPORTED, never enforced: the push guard resolves a
		// vault's own ceiling, because that is the namespace whose counter it reads
		// (server-protocol §5.1). A client must therefore not render a meter
		// against this figure, which is why `person` crosses the wire.
		v.StoredBytes = aggregateStoredBytes(usedBytes, scope.Vaults)
		v.Person = true
		v.VaultCount = len(scope.Vaults)
	} else {
		v.StoredBytes = usedBytes(scope.Account)
	}
	if acctStore != nil {
		v.Frozen = acctStore.Frozen(scope.Account)
		v.QuotaBytes = acctStore.EffectiveQuota(scope.Account, quotaBase)
		v.MaxDevices = acctStore.EffectiveMaxDevices(scope.Account, maxDevicesBase)
	}
	return v
}

func NewServer(s store.BlobStore, tokens *auth.TokenStore, authHandler *authapi.Handler, rl syncapi.RateLimiter, qg *gcquota.QuotaGuard, ready *Readiness, metrics *Metrics, preAuthMeta syncapi.PreAuthLimiter, attachStore attachments.Backend, activityTouch func(ids.AccountNumberHash, ids.DeviceID), acctStore *accounts.Store, accountStatus func(syncapi.StatusScope) any, allowedOrigins string, awarenessRL awareness.RateLimiter, awarenessMaxSubs int, options ...Option) http.Handler {
	opts := serverOptions{}
	for _, o := range options {
		o(&opts)
	}
	// The retirement registry is INJECTED in production and minted here otherwise.
	// Injecting it is load-bearing: the boot-time B2B persistence coordinator loads the
	// retired-namespace set back into one instance, and the sync surface must enforce on
	// THAT instance. A constructor that always minted its own would leave the restored
	// registry unread, so a restart would reopen a retired namespace while the loaded
	// copy sat unused — the exact regression the persistence exists to prevent.
	retirements := opts.retirements
	if retirements == nil {
		retirements = store.NewRetirements(0)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", healthz)
	if ready != nil {
		mux.HandleFunc("/readyz", ready.handler) // readiness probe (MYND-440)
	}
	if attachStore == nil {
		attachStore = attachments.NewStore()
	}

	authHandler.Register(mux) // device auth + management (MYND-420/425); persistence-wired upstream
	notifier := poke.NewNotifier()
	syncMux := syncapi.New(s, tokens).WithPolicy(rl, qg).WithNotifier(notifier).WithPreAuthLimiter(preAuthMeta).
		// MYND-468 §11.4 bridge: an attachment tombstone record marks the stored
		// body deleted (absent to HEAD/GET); physical reclaim rides horizon-GC.
		WithAttachmentDeleter(func(a ids.AccountNumberHash, id [32]byte) {
			attachStore.MarkDeleted(a, attachments.AttachmentID(id))
		}).
		// F4: record device activity on every authed pull/push so the horizon-GC
		// soft-retire actually fires (a long-silent device leaves the must-ack set,
		// unblocking tombstone reclaim). nil when the caller wires no registry.
		WithActivityTouch(activityTouch).
		// #8: the push gate resolves "current" from the SAME unified total the
		// attachment route and /account/status use. It used to read the blob
		// store alone, so an account whose attachments already filled the quota
		// kept pushing note blobs past a ceiling its own status endpoint
		// reported as full.
		WithUsedBytes(gcquota.UnifiedUsedBytes(s, attachStore)).
		// B2B (myne-md/myne#711): the owner's per-vault membership token gates
		// the vault.meta write, and the retirement registry refuses writes to a
		// retired namespace. authHandler is the membership authority; both are
		// nil-safe (a B2B-less deployment behaves as before).
		WithMembership(authHandler).
		WithRetirements(retirements)
	if metrics != nil {
		syncMux = syncMux.WithMetrics(metrics.ObserveBlobStored)
	}
	if acctStore != nil {
		// Operator freeze gates PUSH here; pull never consults it (MYND-506).
		syncMux = syncMux.WithFrozenCheck(acctStore.Frozen)
	}
	if accountStatus != nil {
		syncMux = syncMux.WithAccountStatus(accountStatus) // GET /account/status (token-derived)
	}
	syncMux.Register(mux)
	// SSE poke (MYND-423): same per-account token bucket as the sync routes (one
	// token per connection attempt), plus the notifier's per-account stream cap
	// and a heartbeat keep-alive — the low-latency layer clients keep open while
	// unlocked (sync-protocol §8.3 as amended).
	poke.NewHandler(notifier, tokens).WithPolicy(rl).WithMembership(authHandler).Register(mux)
	// Live-awareness relay (live-collab, decisions/sync/0657): a separate SSE-down
	// + POST-up pair carrying opaque frames, on its own account-keyed rate bucket,
	// with its own (larger) subscriber cap, accepting a device token or a per-vault
	// membership token. The relay reads no frame byte (server-protocol §3.5).
	awarenessRelay := awareness.NewRelay()
	awarenessHandler := awareness.NewHandler(awarenessRelay, tokens).
		WithPolicy(awarenessRL).
		WithMembership(authHandler).
		WithCaps(awarenessMaxSubs, awareness.MaxFrameSize, awareness.MaxFramesPerPost)
	// Member removal closes the removed member's open awareness streams at once:
	// the membership token store reports each revoked token (terminating the
	// streams registered under it) and the revoked binding (terminating every
	// stream in the vault whose principal is the removed person, including those
	// opened with a person device token plus a vault selector). Device revocation
	// closes membership-token streams through those same token observers and
	// person device-token streams through the auth handler's observer.
	// server-protocol §3.5.
	if mt := authHandler.MemberTokens(); mt != nil {
		mt.SetOnRevoke(awarenessRelay.TerminateToken)
		mt.SetOnRevokeBinding(func(vault membership.VaultID, person membership.PersonID) {
			awarenessRelay.TerminateMember(vault, ids.AccountNumberHash(person))
		})
	}
	authHandler.SetOnDeviceRevoked(awarenessRelay.TerminateDevice)
	awarenessHandler.Register(mux)
	// Attachment transport: same per-account rate-limit + a UNIFIED quota — attachment
	// bytes are added to the blob store's per-account total against one AS17 ceiling
	// (no separate, bypassable budget), plus a per-vault id cap (OOM bound).
	attachMux := attachments.New(attachStore, tokens).
		WithPolicy(rl, qg, func(a ids.AccountNumberHash) uint64 { return s.QuotaBytes(a) })
	// A person session carries no vault, so it names one with `?account=` on
	// these routes exactly as it does on `/sync/*` (myne-md/myne#911 checklist).
	// The membership table decides; the handler refuses an unbound caller before
	// it touches the store. Legacy vault sessions pass no parameter and are
	// unaffected, byte for byte.
	if authHandler != nil {
		attachMux = attachMux.WithVaultSelector(authHandler.BoundTo)
	}
	if metrics != nil {
		attachMux = attachMux.WithMetrics(metrics.ObserveAttachmentStored)
	}
	if acctStore != nil {
		// #9: the same operator freeze the sync push honours. Uploads precede
		// the push, so gating one route and not the other let a frozen account
		// keep writing the bytes GC cannot reclaim.
		attachMux = attachMux.WithFrozenCheck(acctStore.Frozen)
	}
	attachMux.Register(mux) // resumable transport (MYND-423)

	// noIP stays the OUTERMOST layer, blanking RemoteAddr before anything reads it.
	// The request-count + structured access-log middleware sit INSIDE noIP, so they
	// never observe a client IP (defense in depth, SYNC-24).
	var h http.Handler = mux
	if metrics != nil {
		h = metrics.middleware(h)
	}
	h = accessLog(nil, h)
	// Panic recovery sits INSIDE noIP and outside the router, so a panic in any
	// handler becomes a bounded IP-free log line plus a 500 rather than a
	// stdlib line carrying the client address (see newHTTPServer's ErrorLog).
	h = recoverPanic(h)
	// CORS for the browser client (main repo phase3-web-client task 34) sits
	// directly INSIDE noIP and outside everything else: preflights must be
	// answered before any router or token check runs, because the routes the
	// browser hits first are pre-auth ones and several do not implement OPTIONS
	// at all. Empty allowlist = nil policy = no CORS code path.
	h = cors(parseAllowedOrigins(allowedOrigins), h)
	return noIP(h)
}
