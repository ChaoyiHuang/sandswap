// Copyright 2026 Chaoyi Huang. All rights reserved.
//
// SPDX-License-Identifier: BUSL-1.1
//
// Use of this software is governed by the Business Source License
// included in the LICENSE file at the root of this repository.
//
// As of the Change Date specified in that file, in accordance with
// the Business Source License, use of this software will be governed
// by the Apache License, Version 2.0.

package handler

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"gateway/identity"
	"gateway/lease"
)

// TestGateActiveFrozenSnapshotDoesNotReadStore pins the freeze half of the
// shared gate: a frozen snapshot refuses immediately. An unfreeze can only
// turn this into a transient false rejection (the watch clears the field
// within milliseconds), and a quorum read per retry of a long-lived freeze
// would turn an ops pause into etcd load.
func TestGateActiveFrozenSnapshotDoesNotReadStore(t *testing.T) {
	frozen := &identity.Record{ID: "sf", Frozen: true}
	st := &gateReadStore{local: frozen, fresh: frozen}
	err := gateActive(st, &ResolvedIdentity{SandfsID: "sf", Frozen: true})
	if err == nil {
		t.Fatal("frozen record passed the gate")
	}
	if _, code, _, _, _, ok := AsResilienceError(err); !ok || code != "SANDFS_FROZEN" {
		t.Fatalf("error = %v (code %q), want SANDFS_FROZEN", err, code)
	}
	if st.freshCalls != 0 {
		t.Fatalf("frozen gate performed %d store reads, want 0", st.freshCalls)
	}
}

// TestGateActiveLifecycleSnapshotSeesConcurrentFreeze pins the fresh-read
// path for a detaching snapshot: an attach that completed after the snapshot
// is allowed through, but a record that also became frozen refuses.
func TestGateActiveLifecycleSnapshotSeesConcurrentFreeze(t *testing.T) {
	detaching := &identity.Record{ID: "sf", Status: identity.SandfsStatusDetaching}
	frozenActive := &identity.Record{ID: "sf", Frozen: true}
	st := &gateReadStore{local: detaching, fresh: frozenActive}
	err := gateActive(st, &ResolvedIdentity{SandfsID: "sf", Status: identity.SandfsStatusDetaching})
	if _, code, _, _, _, ok := AsResilienceError(err); !ok || code != "SANDFS_FROZEN" {
		t.Fatalf("error = %v (code %q), want SANDFS_FROZEN", err, code)
	}
	if st.freshCalls != 1 {
		t.Fatalf("fresh reads = %d, want 1", st.freshCalls)
	}
}

// TestGateActiveActiveFreezePathDoesNotReadFresh pins the hot-path rule for
// the freeze field: active+not-frozen is a struct comparison, no store read.
func TestGateActiveActiveFreezePathDoesNotReadFresh(t *testing.T) {
	active := &identity.Record{ID: "sf"}
	st := &gateReadStore{local: active, fresh: active}
	if err := gateActive(st, &ResolvedIdentity{SandfsID: "sf"}); err != nil {
		t.Fatalf("active record: %v", err)
	}
	if st.freshCalls != 0 {
		t.Fatalf("fresh reads = %d, want 0", st.freshCalls)
	}
}

// TestFreezeLocalGateRefusesWithoutStoreRead pins the prep-window gate: while
// this process is freezing a sandfs, requests are refused even though the
// durable record is still active, and the refusal needs no store access.
func TestFreezeLocalGateRefusesWithoutStoreRead(t *testing.T) {
	active := &identity.Record{ID: "sf"}
	st := &gateReadStore{local: active, fresh: active}

	freezeGateBegin("sf")
	defer freezeGateEnd("sf")
	if !freezeGateActive("sf") {
		t.Fatal("local freeze gate not active")
	}
	err := gateActive(st, &ResolvedIdentity{SandfsID: "sf"})
	if err == nil {
		t.Fatal("request admitted while the local freeze gate was active")
	}
	if _, code, _, _, _, ok := AsResilienceError(err); !ok || code != "SANDFS_FROZEN" {
		t.Fatalf("error = %v (code %q), want SANDFS_FROZEN", err, code)
	}
	if st.freshCalls != 0 {
		t.Fatalf("local gate performed %d store reads, want 0", st.freshCalls)
	}
}

// TestFreezeAdmissionCoversPreGateRequests pins the race the admission
// counter closes: a request that passed gateActive just before freezeGateBegin
// is not yet in the lease/mount registries. The freeze must still see it and
// wait for its release; a request admitted while the gate is active is refused.
func TestFreezeAdmissionCoversPreGateRequests(t *testing.T) {
	const id = "sf-freeze-admit"
	admission, ok := freezeAdmit(id)
	if !ok {
		t.Fatal("admission refused before any freeze started")
	}
	freezeGateBegin(id)
	defer freezeGateEnd(id)

	if got := freezeAdmissionCount(id); got != 1 {
		t.Fatalf("admission count = %d, want 1", got)
	}
	if _, ok := freezeAdmit(id); ok {
		t.Fatal("a request admitted AFTER the gate closed must be refused")
	}

	h := &ExecuteHandler{leaseMgr: lease.New(30*time.Millisecond, 5*time.Second)}
	defer h.leaseMgr.Close()
	done := make(chan error, 1)
	go func() { done <- h.waitFreezeAdmission(context.Background(), id, time.Second) }()

	select {
	case err := <-done:
		t.Fatalf("waitFreezeAdmission returned %v with an admitted request in flight", err)
	case <-time.After(25 * time.Millisecond):
	}

	admission.release()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("waitFreezeAdmission: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("waitFreezeAdmission did not observe the admission release")
	}
	if got := freezeAdmissionCount(id); got != 0 {
		t.Fatalf("admission count after release = %d, want 0", got)
	}
}

// TestFreezePrepRequestUsesDedicatedTimeout pins the large-rootfs fix: the
// preparation sweep must not inherit the 30s agent-command default.
func TestFreezePrepRequestUsesDedicatedTimeout(t *testing.T) {
	req := freezePrepRequest("sf-prep")
	if req.Timeout != freezePrepTimeoutSec {
		t.Fatalf("prep timeout = %d, want %d", req.Timeout, freezePrepTimeoutSec)
	}
	if freezePrepTimeoutSec <= 30 {
		t.Fatalf("prep timeout %ds must exceed the 30s agent default", freezePrepTimeoutSec)
	}
	if req.SandfsID != "sf-prep" || req.Language != "shell" {
		t.Fatalf("prep request shape = %+v", req)
	}
	if !strings.Contains(req.Code, "find /") || !strings.Contains(req.Code, "chmod") {
		t.Fatalf("prep request does not carry the sweep command: %q", req.Code)
	}
}

type fakeFreezeOwnership struct {
	claimErr error
	ownerURL string
}

func (f *fakeFreezeOwnership) Claim(string, string) (string, error) { return "", f.claimErr }
func (f *fakeFreezeOwnership) OwnerGatewayURL(context.Context, string) string {
	return f.ownerURL
}

// TestClaimFreezeOwnership pins the unfreeze routing: a non-owner redirects to
// the owner, an unrouteable owner is a retryable 503, and single-node (nil
// ownership) is a no-op.
func TestClaimFreezeOwnership(t *testing.T) {
	ctx := context.Background()
	if err := claimFreezeOwnership(ctx, nil, "sf"); err != nil {
		t.Fatalf("nil ownership must be a no-op: %v", err)
	}
	if err := claimFreezeOwnership(ctx, &fakeFreezeOwnership{}, "sf"); err != nil {
		t.Fatalf("successful claim: %v", err)
	}

	err := claimFreezeOwnership(ctx, &fakeFreezeOwnership{
		claimErr: lease.ErrOwnershipConflict,
		ownerURL: "https://owner:3000",
	}, "sf")
	url, ok := IsOwnerRedirect(err)
	if !ok || url != "https://owner:3000" {
		t.Fatalf("conflict with a routable owner: got (%q,%v) err=%v", url, ok, err)
	}

	err = claimFreezeOwnership(ctx, &fakeFreezeOwnership{
		claimErr: lease.ErrOwnershipConflict,
	}, "sf")
	re, ok := err.(*resilienceError)
	if !ok || re.errorCode != "OWNERSHIP_CONFLICT" || re.code != http.StatusServiceUnavailable {
		t.Fatalf("unroutable conflict = %#v, want a 503 OWNERSHIP_CONFLICT", err)
	}

	err = claimFreezeOwnership(ctx, &fakeFreezeOwnership{claimErr: lease.ErrOwnerNodeDown}, "sf")
	re, ok = err.(*resilienceError)
	if !ok || re.errorCode != "OWNER_NODE_DOWN" {
		t.Fatalf("owner-node-down = %#v, want OWNER_NODE_DOWN", err)
	}
}

// BenchmarkFreezeAdmitRelease measures the only hot-path addition of the
// freeze-admission fix: one sync.Map lookup, the counter add/sub, and the
// gate recheck per admitted request (no syscall, no allocation after the
// per-sandfs counter exists).
func BenchmarkFreezeAdmitRelease(b *testing.B) {
	const id = "sf-freeze-bench"
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		admission, ok := freezeAdmit(id)
		if !ok {
			b.Fatal("admission refused with no freeze active")
		}
		admission.release()
	}
}

func TestFreezeGateAccounting(t *testing.T) {
	freezeGateBegin("a")
	freezeGateBegin("b")
	if !freezeGateActive("a") || !freezeGateActive("b") || freezeGateActive("c") {
		t.Fatal("freeze gate membership wrong")
	}
	if got := freezeInFlight.Load(); got != 2 {
		t.Fatalf("freezeInFlight = %d, want 2", got)
	}
	freezeGateEnd("a")
	if freezeGateActive("a") || !freezeGateActive("b") {
		t.Fatal("freeze gate end removed the wrong entry")
	}
	freezeGateEnd("b")
	if got := freezeInFlight.Load(); got != 0 {
		t.Fatalf("freezeInFlight = %d, want 0", got)
	}
}

func TestWriteFreezeResultOwnerRedirect(t *testing.T) {
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/ops/sandfs/sf/freeze", nil)
	(&ExecuteHandler{}).writeFreezeResult(w, r, "sf", nil, &OwnerRedirectError{OwnerURL: "http://owner:8080"})
	if w.Code != http.StatusTemporaryRedirect {
		t.Fatalf("status = %d, want 307 (%s)", w.Code, w.Body.String())
	}
	if loc := w.Header().Get("Location"); loc != "http://owner:8080/ops/sandfs/sf/freeze" {
		t.Fatalf("Location = %q", loc)
	}
	if w.Header().Get(RedirectHeader) != "1" {
		t.Fatal("redirect anti-loop header missing")
	}
}

func TestWriteFreezeResultFrozenError(t *testing.T) {
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/ops/sandfs/sf/freeze", nil)
	(&ExecuteHandler{}).writeFreezeResult(w, r, "sf", nil, errFrozen())
	if w.Code != http.StatusConflict {
		t.Fatalf("status = %d, want 409", w.Code)
	}
	if !strings.Contains(w.Body.String(), "SANDFS_FROZEN") {
		t.Fatalf("body missing the named error code: %s", w.Body.String())
	}
}

// TestWriteFreezeResultHidesInternalError pins the text-stable 503: a store
// failure (whose message can embed etcd keys/endpoints) never reaches the
// client, and the internal cause is logged — while an execHTTPError carrying
// a cause keeps its own client-facing message.
func TestWriteFreezeResultHidesInternalError(t *testing.T) {
	var logged bytes.Buffer
	h := &ExecuteHandler{logger: slog.New(slog.NewTextHandler(&logged, nil))}

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/ops/sandfs/sf/freeze", nil)
	h.writeFreezeResult(w, r, "sf", nil, fmt.Errorf("persist frozen state: %w", errors.New("etcd put: rpc error: endpoint=10.0.0.5:2379 key=/sandswap/sandfs/sf")))
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503 (%s)", w.Code, w.Body.String())
	}
	body := w.Body.String()
	if strings.Contains(body, "10.0.0.5") || strings.Contains(body, "etcd") {
		t.Fatalf("internal error text leaked to the client: %s", body)
	}
	if !strings.Contains(logged.String(), "10.0.0.5:2379") {
		t.Fatalf("internal cause not logged: %s", logged.String())
	}

	// An execHTTPError with a cause: stable message, cause logged.
	logged.Reset()
	w = httptest.NewRecorder()
	h.writeFreezeResult(w, r, "sf", nil, &execHTTPError{code: http.StatusServiceUnavailable, msg: "identity store unavailable; retry", cause: errors.New("lookup limited")})
	if w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), "identity store unavailable") {
		t.Fatalf("execHTTPError mapping = %d %s", w.Code, w.Body.String())
	}
	if !strings.Contains(logged.String(), "lookup limited") {
		t.Fatalf("execHTTPError cause not logged: %s", logged.String())
	}
}

// TestFreezeOpLockIsPerSandfs pins the per-sandfs serialization: the same
// sandfs maps to one lock, different sandfs to independent locks, so an
// unfreeze never queues behind another sandfs's freeze.
func TestFreezeOpLockIsPerSandfs(t *testing.T) {
	a1, a2, b := freezeOpLock("sf-a"), freezeOpLock("sf-a"), freezeOpLock("sf-b")
	if a1 != a2 {
		t.Fatal("the same sandfs resolved to two different locks")
	}
	if a1 == b {
		t.Fatal("different sandfs share one lock")
	}
	// Holding a's lock must not block b's.
	a1.Lock()
	b.Lock()
	b.Unlock()
	a1.Unlock()
}

// TestFreezeLookupError pins the read-error mapping: a proven miss is the 404;
// a store failure is a retryable 503 that carries the cause for the log.
func TestFreezeLookupError(t *testing.T) {
	if he := freezeLookupError(fmt.Errorf("%w: sf", identity.ErrSandFSNotFound)).(*authHTTPError); he.code != http.StatusNotFound {
		t.Fatalf("not-found mapped to %d", he.code)
	}
	he := freezeLookupError(errors.New("etcd get: context deadline exceeded")).(*execHTTPError)
	if he.code != http.StatusServiceUnavailable || he.cause == nil {
		t.Fatalf("store failure mapped to %+v", he)
	}
	if he := freezeLookupError(nil).(*execHTTPError); he.code != http.StatusServiceUnavailable || he.cause == nil {
		t.Fatalf("nil record/error must be a 503 with a cause, got %+v", he)
	}
}

func TestDecodeFreezeBody(t *testing.T) {
	overlong := strings.Repeat("x", identity.MaxFreezeReasonRunes+1)
	cases := []struct {
		body    string
		wantOn  bool
		wantOK  bool
		wantReq string
	}{
		{`{"on":true}`, true, true, "template capture"},
		{`{"on":true,"reason":"  build snapshot  "}`, true, true, "build snapshot"},
		{`{"on":false,"reason":"x"}`, false, true, ""}, // off ignores the reason
		{`{"on":true,"reason":"` + overlong + `"}`, false, false, ""},
		{`{}`, false, false, ""},
		{`{not json`, false, false, ""},
	}
	for _, tc := range cases {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, "/ops/sandfs/sf/freeze", strings.NewReader(tc.body))
		on, _, reason, ok := decodeFreezeBody(w, r)
		if ok != tc.wantOK || (ok && on != tc.wantOn) || (ok && reason != tc.wantReq) {
			t.Errorf("decodeFreezeBody(%q) = on=%v reason=%q ok=%v (status %d), want on=%v reason=%q ok=%v",
				tc.body, on, reason, ok, w.Code, tc.wantOn, tc.wantReq, tc.wantOK)
		}
	}
}

func TestFrozenLifecycleRefusal(t *testing.T) {
	if frozenLifecycleRefusal(httptest.NewRecorder(), nil) {
		t.Fatal("nil record refused")
	}
	if frozenLifecycleRefusal(httptest.NewRecorder(), &identity.Record{}) {
		t.Fatal("active record refused")
	}
	w := httptest.NewRecorder()
	now := time.Now()
	rec := &identity.Record{ID: "sf", Frozen: true, FrozenAt: &now}
	if !frozenLifecycleRefusal(w, rec) {
		t.Fatal("frozen record not refused")
	}
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "SANDFS_FROZEN") {
		t.Fatalf("refusal = %d %s", w.Code, w.Body.String())
	}
}

func TestResolvedIdentityFromRecord(t *testing.T) {
	rec := &identity.Record{
		ID: "sf", AgentID: "a", RootFSPath: "/v", VolumeEpoch: "e",
		MinVCPUs: 2, MinMemoryMB: 512, Template: "t:v1", Mode: "flat", Frozen: true,
	}
	id := resolvedIdentityFromRecord(rec)
	if id.SandfsID != "sf" || id.AgentID != "a" || id.RootFSPath != "/v" || id.VolumeEpoch != "e" ||
		id.MinVCPUs != 2 || id.MinMemoryMB != 512 || id.Template != "t:v1" || id.Mode != "flat" ||
		!id.Frozen || !id.InstallPackages {
		t.Fatalf("resolved identity = %+v", id)
	}
}

func TestTailString(t *testing.T) {
	if got := tailString("abcdef", 3); got != "def" {
		t.Fatalf("tailString = %q", got)
	}
	if got := tailString("ab", 3); got != "ab" {
		t.Fatalf("tailString short = %q", got)
	}
	if got := tailString("abc", 0); got != "" {
		t.Fatalf("tailString n=0 = %q", got)
	}
}

// TestRecheckLifecycleGateRefusesFrozen pins the cold-mount fence: a request
// admitted before a freeze committed (its resolve snapshot predates the flag)
// re-checks under the mount lock and must not mount a quiesced volume. The
// refusal is the same named SANDFS_FROZEN a frozen snapshot gets.
func TestRecheckLifecycleGateRefusesFrozen(t *testing.T) {
	frozen := &identity.Record{ID: "sf", Frozen: true}
	st := &gateReadStore{local: frozen, fresh: frozen}
	err := recheckLifecycleGate(st, &ResolvedIdentity{SandfsID: "sf"})
	if _, code, _, _, _, ok := AsResilienceError(err); !ok || code != "SANDFS_FROZEN" {
		t.Fatalf("recheck on a frozen record = %v, want SANDFS_FROZEN", err)
	}
}

// TestRecheckLifecycleGateAllowsActive pins the normal path: an active,
// unfrozen record passes and the cold path's snapshot is refreshed.
func TestRecheckLifecycleGateAllowsActive(t *testing.T) {
	active := &identity.Record{ID: "sf", Template: "t:v2", MinVCPUs: 4, MinMemoryMB: 2048}
	st := &gateReadStore{local: active, fresh: active}
	id := &ResolvedIdentity{SandfsID: "sf", Template: "t:v1"}
	if err := recheckLifecycleGate(st, id); err != nil {
		t.Fatalf("active record refused: %v", err)
	}
	if id.Template != "t:v2" || id.MinVCPUs != 4 || id.MinMemoryMB != 2048 {
		t.Fatalf("snapshot not refreshed: %+v", id)
	}
}
