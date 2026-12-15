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

package handler_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"gateway/authn"
	"gateway/handler"
	"gateway/identity"
	"gateway/pool"
	"gateway/storage"
)

// saveOKOps is the storage double for save success paths: the real
// storagetest.Ops refuses SaveAsTemplate outright.
type saveOKOps struct {
	storage.Ops
	calls   int
	lastRef string
}

func (o *saveOKOps) SaveAsTemplate(sandfsID string, req storage.SaveAsRequest) (*storage.SaveResult, error) {
	o.calls++
	o.lastRef = req.TemplateRef
	return &storage.SaveResult{TemplateRef: req.TemplateRef, Path: "/tmp/captured", SizeKB: 1}, nil
}

func resilienceCode(t *testing.T, err error) string {
	t.Helper()
	if err == nil {
		t.Fatal("expected an error, got nil")
	}
	_, code, _, _, _, ok := handler.AsResilienceError(err)
	if !ok {
		t.Fatalf("error is not a resilience refusal: %v", err)
	}
	return code
}

// TestFreezeOnOffFlow is the core contract: freeze on refuses agent exec/file
// operations with a retryable SANDFS_FROZEN, persists the state, and freeze
// off resumes execution.
func TestFreezeOnOffFlow(t *testing.T) {
	gw := setupTestGateway(t)
	id := createTestSandFS(t, gw, "freeze-flow")
	ctx := context.Background()

	res, err := gw.execHandler.FreezeDirect(ctx, id, true, false, "test capture")
	if err != nil {
		t.Fatalf("freeze on: %v", err)
	}
	if !res.Frozen || !res.Drained || res.Prep == nil || res.Prep.ExitCode != 0 {
		t.Fatalf("freeze result = %+v", res)
	}
	rec, err := gw.reg.Store().GetSandFS(id)
	if err != nil || !rec.Frozen || rec.FrozenAt.IsZero() || rec.FreezeReason != "test capture" {
		t.Fatalf("record after freeze = %+v (err %v)", rec, err)
	}

	// Agent discovery exposes the state so a client understands the refusal.
	listReq := httptest.NewRequest(http.MethodGet, "/agent/sandfs", nil)
	listReq.Header.Set("Authorization", "Bearer "+gw.agentAPIKey)
	listRec := httptest.NewRecorder()
	gw.agentHandler.ListSandFS(listRec, listReq)
	if listRec.Code != http.StatusOK || !strings.Contains(listRec.Body.String(), `"frozen":true`) {
		t.Fatalf("agent sandfs listing does not expose frozen: %d %s", listRec.Code, listRec.Body.String())
	}

	_, err = gw.execHandler.ExecuteDirect(ctx, gw.agentAPIKey, handler.ExecuteRequest{SandfsID: id, Code: "true"})
	if code := resilienceCode(t, err); code != "SANDFS_FROZEN" {
		t.Fatalf("frozen exec code = %q, want SANDFS_FROZEN", code)
	}
	_, err = gw.fileHandler.DoFileOpDirect(ctx, id, gw.agentAPIKey, pool.FileOpRequest{Action: "read", Path: "x"})
	if code := resilienceCode(t, err); code != "SANDFS_FROZEN" {
		t.Fatalf("frozen file-op code = %q, want SANDFS_FROZEN", code)
	}

	if _, err := gw.execHandler.FreezeDirect(ctx, id, false, false, ""); err != nil {
		t.Fatalf("freeze off: %v", err)
	}
	rec, _ = gw.reg.Store().GetSandFS(id)
	if rec.Frozen || rec.FrozenAt != nil || rec.FreezeReason != "" {
		t.Fatalf("record after unfreeze = %+v", rec)
	}
	if _, err := gw.execHandler.ExecuteDirect(ctx, gw.agentAPIKey, handler.ExecuteRequest{SandfsID: id, Code: "true"}); err != nil {
		t.Fatalf("exec after unfreeze: %v", err)
	}
}

func TestFreezeIdempotent(t *testing.T) {
	gw := setupTestGateway(t)
	id := createTestSandFS(t, gw, "freeze-idem")
	ctx := context.Background()

	first, err := gw.execHandler.FreezeDirect(ctx, id, true, false, "first")
	if err != nil {
		t.Fatalf("first freeze: %v", err)
	}
	second, err := gw.execHandler.FreezeDirect(ctx, id, true, false, "second")
	if err != nil {
		t.Fatalf("idempotent freeze: %v", err)
	}
	if !second.Frozen || !second.Drained || second.Prep != nil {
		t.Fatalf("idempotent result = %+v (prep must be nil, no second sweep)", second)
	}
	rec, _ := gw.reg.Store().GetSandFS(id)
	if rec.FreezeReason != "first" {
		t.Fatalf("idempotent re-freeze changed the reason to %q", rec.FreezeReason)
	}
	_ = first
}

// TestFreezeBusyBackgroundExec pins the explicit background-exec policy:
// without force the freeze refuses (the drain would kill the exec); with
// force it proceeds and the drain clears it.
func TestFreezeBusyBackgroundExec(t *testing.T) {
	gw := setupTestGateway(t)
	id := createTestSandFS(t, gw, "freeze-busy")
	ctx := context.Background()

	gw.lm.StartBgExec(id, "localhost", "bg-1", time.Hour)
	if _, err := gw.execHandler.FreezeDirect(ctx, id, true, false, ""); resilienceCode(t, err) != "FREEZE_BUSY" {
		t.Fatalf("freeze with a bg exec was not refused: %v", err)
	}
	res, err := gw.execHandler.FreezeDirect(ctx, id, true, true, "forced")
	if err != nil {
		t.Fatalf("forced freeze: %v", err)
	}
	if !res.Frozen || !res.Drained {
		t.Fatalf("forced freeze result = %+v", res)
	}
	if active, bg := gw.lm.BusyState(id); active != 0 || bg != 0 {
		t.Fatalf("exec state survived the drain: active=%d bg=%d", active, bg)
	}
}

func TestFreezeRefusesOverlayAndLifecycleStates(t *testing.T) {
	gw := setupTestGateway(t)
	ctx := context.Background()

	overlay, err := gw.reg.Store().CreateSandFS(gw.agentID, identity.CreateSandFSRequest{
		Name: "ov", Template: "test:v1", Mode: "overlay",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := gw.execHandler.FreezeDirect(ctx, overlay.ID, true, false, ""); resilienceCode(t, err) != "SANDFS_FREEZE_FLAT_ONLY" {
		t.Fatalf("overlay freeze code = %v", err)
	}

	overlayRW, err := gw.reg.Store().CreateSandFS(gw.agentID, identity.CreateSandFSRequest{
		Name: "ov-rw", Template: "test:v1", Mode: "overlay-rw",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := gw.execHandler.FreezeDirect(ctx, overlayRW.ID, true, false, ""); resilienceCode(t, err) != "SANDFS_FREEZE_UNSUPPORTED" {
		t.Fatalf("overlay-rw freeze code = %v", err)
	}

	flat := createTestSandFS(t, gw, "freeze-detaching")
	if err := gw.reg.Store().SetSandfsStatus(flat, identity.SandfsStatusDetaching); err != nil {
		t.Fatal(err)
	}
	if _, err := gw.execHandler.FreezeDirect(ctx, flat, true, false, ""); resilienceCode(t, err) != "SANDFS_NOT_ACTIVE" {
		t.Fatalf("detaching freeze code = %v", err)
	}
}

func TestFreezeHTTPRoute(t *testing.T) {
	gw := setupTestGateway(t)
	id := createTestSandFS(t, gw, "freeze-http")

	req := httptest.NewRequest(http.MethodPost, "/ops/sandfs/"+id+"/freeze", strings.NewReader(`{"on":true}`))
	w := httptest.NewRecorder()
	gw.execHandler.HandleFreeze(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("freeze route: %d %s", w.Code, w.Body.String())
	}
	var res handler.FreezeResult
	if err := json.Unmarshal(w.Body.Bytes(), &res); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if res.SandfsID != id || !res.Frozen || !res.Drained {
		t.Fatalf("response = %+v", res)
	}

	// Body/route refusals.
	for _, tc := range []struct {
		path string
		body string
		want int
	}{
		{"/ops/sandfs/" + id + "/freeze", `{}`, http.StatusBadRequest},
		{"/ops/sandfs/" + id + "/freeze", `{not json`, http.StatusBadRequest},
		{"/ops/sandfs/a/b/freeze", `{"on":true}`, http.StatusNotFound},
	} {
		req := httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader(tc.body))
		w := httptest.NewRecorder()
		gw.execHandler.HandleFreeze(w, req)
		if w.Code != tc.want {
			t.Errorf("%s %s: %d, want %d (%s)", tc.path, tc.body, w.Code, tc.want, w.Body.String())
		}
	}
	req = httptest.NewRequest(http.MethodGet, "/ops/sandfs/"+id+"/freeze", nil)
	w = httptest.NewRecorder()
	gw.execHandler.HandleFreeze(w, req)
	if w.Code != http.StatusMethodNotAllowed {
		t.Errorf("GET freeze: %d, want 405", w.Code)
	}

	// Unknown sandfs -> 404 through the shared error mapping.
	req = httptest.NewRequest(http.MethodPost, "/ops/sandfs/sandfs-missing/freeze", strings.NewReader(`{"on":true}`))
	w = httptest.NewRecorder()
	gw.execHandler.HandleFreeze(w, req)
	if w.Code != http.StatusNotFound {
		t.Errorf("unknown sandfs freeze: %d, want 404 (%s)", w.Code, w.Body.String())
	}
}

// TestHumanAPIHasNoFreezeRoute pins the surface split: freeze is an exec-plane
// ops operation (POST /ops/sandfs/{id}/freeze on the exec listener). The human
// API must never serve it — not even in single-node, where the same process
// hosts both planes. A 404 is the fail-closed answer; the ops surface lives on
// the agent listener.
func TestHumanAPIHasNoFreezeRoute(t *testing.T) {
	gw := setupTestGateway(t)
	id := createTestSandFS(t, gw, "freeze-not-human")

	if w := doHumanRequest(gw.humanHandler, http.MethodPost, "/human/sandfs/"+id+"/freeze", `{"on":true}`); w.Code != http.StatusNotFound {
		t.Fatalf("unscoped human freeze route: %d, want 404 (%s)", w.Code, w.Body.String())
	}

	// Namespaced twin: create a visible in-namespace sandfs so the request
	// reaches the action switch, then assert the action does not exist.
	agent, _, err := gw.reg.Store().CreateAgent(identity.CreateAgentRequest{Name: "ns-freeze-agent", Namespace: "acme"})
	if err != nil {
		t.Fatal(err)
	}
	rec, err := gw.reg.Store().CreateSandFS(agent.ID, identity.CreateSandFSRequest{Name: "ns-freeze-sf", Template: "test:v1", Mode: "flat"})
	if err != nil {
		t.Fatal(err)
	}
	claims := &authn.TokenClaims{Subject: "ops-user", Scopes: []string{authn.ScopeOps}, Raw: map[string]any{authn.NamespaceClaim: []any{"acme"}}}
	if w := doNSRequest(gw.humanHandler, http.MethodPost, "/human/ns/acme/sandfs/"+rec.ID+"/freeze", `{"on":true}`, claims); w.Code != http.StatusNotFound {
		t.Fatalf("namespaced human freeze route: %d, want 404 (%s)", w.Code, w.Body.String())
	}
}

// TestSaveTemplateRequiresFreeze pins the save precondition and the
// save-lock lifecycle on the success path.
func TestSaveTemplateRequiresFreeze(t *testing.T) {
	gw := setupTestGateway(t)
	id := createTestSandFS(t, gw, "save-frozen")
	ops := &saveOKOps{Ops: gw.storage}
	gw.reg.SetStorageOps(ops)

	w := doHumanRequest(gw.humanHandler, http.MethodPost, "/human/sandfs/"+id+"/save-template", `{"template_ref":"shot:v1"}`)
	if w.Code != http.StatusConflict {
		t.Fatalf("save without freeze: %d, want 409 (%s)", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "FREEZE_REQUIRED") {
		t.Fatalf("save refusal missing FREEZE_REQUIRED: %s", w.Body.String())
	}
	if ops.calls != 0 {
		t.Fatal("save reached the storage plane without a freeze")
	}

	if _, err := gw.execHandler.FreezeDirect(context.Background(), id, true, false, ""); err != nil {
		t.Fatalf("freeze: %v", err)
	}
	w = doHumanRequest(gw.humanHandler, http.MethodPost, "/human/sandfs/"+id+"/save-template", `{"template_ref":"shot:v1"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("save while frozen: %d, want 200 (%s)", w.Code, w.Body.String())
	}
	if ops.calls != 1 || ops.lastRef != "shot:v1" {
		t.Fatalf("storage saw calls=%d ref=%q", ops.calls, ops.lastRef)
	}
	rec, _ := gw.reg.Store().GetSandFS(id)
	if rec.SaveLock != nil {
		t.Fatalf("save lock not cleared: %+v", rec.SaveLock)
	}
	if !rec.Frozen {
		t.Fatal("save must not clear the frozen state (unfreeze is explicit)")
	}
}

// TestSaveTemplateLifecycleRefusalIsNamed pins the state refusal class: a
// capture against a sandfs mid swap/deletion answers the same named
// SANDFS_NOT_ACTIVE code the exec-plane gate uses.
func TestSaveTemplateLifecycleRefusalIsNamed(t *testing.T) {
	gw := setupTestGateway(t)
	id := createTestSandFS(t, gw, "save-detaching")
	if err := gw.reg.Store().SetSandfsStatus(id, identity.SandfsStatusDetaching); err != nil {
		t.Fatal(err)
	}
	w := doHumanRequest(gw.humanHandler, http.MethodPost, "/human/sandfs/"+id+"/save-template", `{"template_ref":"never:v1"}`)
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "SANDFS_NOT_ACTIVE") {
		t.Fatalf("save on a detaching sandfs: %d %s", w.Code, w.Body.String())
	}
}

// TestFrozenRootfsPathRepointRefused pins the last lifecycle-adjacent
// mutation: moving a frozen sandfs's volume out from under the capture is
// refused (a repoint during the save would copy the wrong directory).
func TestFrozenRootfsPathRepointRefused(t *testing.T) {
	gw := setupTestGateway(t)
	id := createTestSandFS(t, gw, "freeze-repoint")
	if _, err := gw.execHandler.FreezeDirect(context.Background(), id, true, false, ""); err != nil {
		t.Fatalf("freeze: %v", err)
	}
	moved := filepath.Join(gw.reg.VolRoot(), "sf-moved") // passes the shape check; the frozen gate must fire first
	w := doHumanRequest(gw.humanHandler, http.MethodPost, "/human/sandfs/"+id+"/rootfs-path",
		`{"rootfs_path":"`+moved+`"}`)
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "SANDFS_FROZEN") {
		t.Fatalf("rootfs-path repoint while frozen: %d %s", w.Code, w.Body.String())
	}
}

// TestFreezeOffRefusedDuringSave pins the save/unfreeze mutual exclusion.
func TestFreezeOffRefusedDuringSave(t *testing.T) {
	gw := setupTestGateway(t)
	id := createTestSandFS(t, gw, "save-lock")
	ctx := context.Background()
	if _, err := gw.execHandler.FreezeDirect(ctx, id, true, false, ""); err != nil {
		t.Fatalf("freeze: %v", err)
	}

	store, ok := gw.reg.Store().(identity.FreezeStore)
	if !ok {
		t.Fatal("test store lacks FreezeStore")
	}
	if err := store.AcquireSaveLock(id, "tok-1", time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("AcquireSaveLock: %v", err)
	}
	if _, err := gw.execHandler.FreezeDirect(ctx, id, false, false, ""); resilienceCode(t, err) != "SAVE_IN_PROGRESS" {
		t.Fatalf("unfreeze during save was not refused: %v", err)
	}
	if err := store.ClearSaveLock(id, "tok-1"); err != nil {
		t.Fatal(err)
	}
	if _, err := gw.execHandler.FreezeDirect(ctx, id, false, false, ""); err != nil {
		t.Fatalf("unfreeze after the save: %v", err)
	}
}

// TestFrozenDeleteRefused pins the lifecycle ceiling: a frozen sandfs cannot
// be deleted (the volume is the capture source).
func TestFrozenDeleteRefused(t *testing.T) {
	gw := setupTestGateway(t)
	id := createTestSandFS(t, gw, "freeze-delete")
	if _, err := gw.execHandler.FreezeDirect(context.Background(), id, true, false, ""); err != nil {
		t.Fatalf("freeze: %v", err)
	}
	w := doHumanRequest(gw.humanHandler, http.MethodDelete, "/human/sandfs/"+id, "")
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "SANDFS_FROZEN") {
		t.Fatalf("delete while frozen: %d %s", w.Code, w.Body.String())
	}
}

// TestFrozenAgentDeleteRefused pins the cascade hole: deleting an agent tears
// its sandfs down through the SAME teardown as a direct delete, so the frozen
// ceiling must hold there too — all-or-nothing BEFORE any teardown (an agent
// owning a frozen sandfs and a plain one loses neither), the refusal names
// the frozen sandfs, and the unfreeze lets the cascade proceed. The
// namespaced agent delete reaches the same implementation: pinned for the
// surface, not just the unscoped route. (Exactly one real teardown runs —
// the harness's fake pool never settles a drain, so each costs its budget.)
func TestFrozenAgentDeleteRefused(t *testing.T) {
	gw := setupTestGateway(t)
	ctx := context.Background()
	plain := createTestSandFS(t, gw, "agent-delete-plain")
	frozen := createTestSandFS(t, gw, "agent-delete-frozen")
	if _, err := gw.execHandler.FreezeDirect(ctx, frozen, true, false, "capture"); err != nil {
		t.Fatalf("freeze: %v", err)
	}

	w := doHumanRequest(gw.humanHandler, http.MethodDelete, "/human/agent/"+gw.agentID, "")
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "SANDFS_FROZEN") || !strings.Contains(w.Body.String(), frozen) {
		t.Fatalf("agent delete with a frozen sandfs: %d %s", w.Code, w.Body.String())
	}
	// All-or-nothing: the agent and BOTH sandfs still exist.
	if _, err := gw.reg.Store().(identity.PagedLister).GetAgent(gw.agentID); err != nil {
		t.Fatalf("agent was deleted despite the frozen sandfs: %v", err)
	}
	for _, id := range []string{plain, frozen} {
		if rec, err := gw.reg.Store().GetSandFS(id); err != nil || rec == nil {
			t.Fatalf("sandfs %s torn down before the refusal: %v", id, err)
		}
	}

	// Namespaced twin: the same refusal through /human/ns/{ns}/agent/{id},
	// then the unfreeze lets the cascade proceed.
	agent, _, err := gw.reg.Store().CreateAgent(identity.CreateAgentRequest{Name: "ns-frozen-agent", Namespace: "acme"})
	if err != nil {
		t.Fatal(err)
	}
	nsFrozen, err := gw.reg.Store().CreateSandFS(agent.ID, identity.CreateSandFSRequest{Name: "ns-frozen-sf", Template: "test:v1", Mode: "flat"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := gw.execHandler.FreezeDirect(ctx, nsFrozen.ID, true, false, ""); err != nil {
		t.Fatalf("freeze: %v", err)
	}
	claims := &authn.TokenClaims{Subject: "ops-user", Scopes: []string{authn.ScopeOps}, Raw: map[string]any{authn.NamespaceClaim: []any{"acme"}}}
	w = doNSRequest(gw.humanHandler, http.MethodDelete, "/human/ns/acme/agent/"+agent.ID, "", claims)
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "SANDFS_FROZEN") || !strings.Contains(w.Body.String(), nsFrozen.ID) {
		t.Fatalf("namespaced agent delete with a frozen sandfs: %d %s", w.Code, w.Body.String())
	}
	if rec, err := gw.reg.Store().GetSandFS(nsFrozen.ID); err != nil || rec == nil {
		t.Fatalf("namespaced sandfs torn down before the refusal: %v", err)
	}
	if _, err := gw.execHandler.FreezeDirect(ctx, nsFrozen.ID, false, false, ""); err != nil {
		t.Fatalf("unfreeze: %v", err)
	}
	w = doNSRequest(gw.humanHandler, http.MethodDelete, "/human/ns/acme/agent/"+agent.ID, "", claims)
	if w.Code != http.StatusNoContent {
		t.Fatalf("namespaced agent delete after unfreeze: %d %s", w.Code, w.Body.String())
	}
	if _, err := gw.reg.Store().GetSandFS(nsFrozen.ID); !errors.Is(err, identity.ErrSandFSNotFound) {
		t.Fatalf("sandfs survived the cascade: %v", err)
	}
	if _, err := gw.reg.Store().(identity.PagedLister).GetAgent(agent.ID); err == nil {
		t.Fatal("agent survived its delete")
	}
}

// blockingSaveOps blocks inside SaveAsTemplate until released, so the test can
// take the capture slot over mid-copy.
type blockingSaveOps struct {
	storage.Ops
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

func (o *blockingSaveOps) SaveAsTemplate(sandfsID string, req storage.SaveAsRequest) (*storage.SaveResult, error) {
	o.once.Do(func() { close(o.entered) })
	<-o.release
	return &storage.SaveResult{TemplateRef: req.TemplateRef, Path: "/tmp/captured", SizeKB: 1}, nil
}

// TestSaveTemplateReportsLostCaptureSlot pins the consistency contract when
// the capture slot is taken over mid-copy (the record's reservation changes
// hands — the crashed-saver backstop expiring, or a store-side change): the
// published template is NOT reported as a clean 200; the operator gets a 502
// naming it so it is verified or deleted before use.
func TestSaveTemplateReportsLostCaptureSlot(t *testing.T) {
	defer handler.SetSaveLockRenewEveryForTest(10 * time.Millisecond)()

	gw := setupTestGateway(t)
	id := createTestSandFS(t, gw, "save-lost")
	ctx := context.Background()
	if _, err := gw.execHandler.FreezeDirect(ctx, id, true, false, ""); err != nil {
		t.Fatalf("freeze: %v", err)
	}
	ops := &blockingSaveOps{Ops: gw.storage, entered: make(chan struct{}), release: make(chan struct{})}
	gw.reg.SetStorageOps(ops)

	done := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		done <- doHumanRequest(gw.humanHandler, http.MethodPost, "/human/sandfs/"+id+"/save-template", `{"template_ref":"lost:v1"}`)
	}()
	select {
	case <-ops.entered:
	case <-time.After(10 * time.Second):
		t.Fatal("save never reached the storage plane")
	}

	// Take the slot over: the live reservation is replaced under the copy.
	store, ok := gw.reg.Store().(identity.FreezeStore)
	if !ok {
		t.Fatal("test store lacks FreezeStore")
	}
	rec, _ := gw.reg.Store().GetSandFS(id)
	if rec.SaveLock == nil {
		t.Fatal("save lock not held during the copy")
	}
	if err := store.ClearSaveLock(id, rec.SaveLock.Token); err != nil {
		t.Fatal(err)
	}
	if err := store.AcquireSaveLock(id, "takeover", time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("takeover: %v", err)
	}
	// Let the renewal observe the loss, then let the copy finish.
	time.Sleep(100 * time.Millisecond)
	close(ops.release)

	select {
	case w := <-done:
		if w.Code != http.StatusBadGateway || !strings.Contains(w.Body.String(), "lost:v1") {
			t.Fatalf("save with a lost slot: %d %s", w.Code, w.Body.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatal("save did not return")
	}
	// The takeover's lock must survive the stale holder's release.
	rec, _ = gw.reg.Store().GetSandFS(id)
	if rec.SaveLock == nil || rec.SaveLock.Token != "takeover" {
		t.Fatalf("stale release clobbered the takeover lock: %+v", rec.SaveLock)
	}
}
