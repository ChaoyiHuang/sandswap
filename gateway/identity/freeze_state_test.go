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

package identity

import (
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"strings"
	"testing"
	"time"
)

func newFreezeStore(t *testing.T) (*MemoryStore, string) {
	t.Helper()
	s := NewMemoryStore(t.TempDir())
	agent, _, err := s.CreateAgent(CreateAgentRequest{Name: "freeze-agent"})
	if err != nil {
		t.Fatalf("CreateAgent: %v", err)
	}
	rec, err := s.CreateSandFS(agent.ID, CreateSandFSRequest{
		Name: "sf", Template: "t:v1", Mode: "flat",
	})
	if err != nil {
		t.Fatalf("CreateSandFS: %v", err)
	}
	return s, rec.ID
}

func TestMemoryStoreFreezeLifecycle(t *testing.T) {
	s, id := newFreezeStore(t)

	if err := s.SetSandfsFrozen(id, true, "capture"); err != nil {
		t.Fatalf("freeze: %v", err)
	}
	rec, _ := s.GetSandFS(id)
	if rec == nil || !rec.Frozen {
		t.Fatalf("record not frozen: %+v", rec)
	}
	if rec.FrozenAt == nil || rec.FreezeReason != "capture" {
		t.Fatalf("freeze metadata not stored: %+v", rec)
	}

	// Idempotent re-freeze keeps the original timestamp/reason and any lock.
	until := time.Now().Add(time.Hour)
	if err := s.AcquireSaveLock(id, "tok-1", until); err != nil {
		t.Fatalf("AcquireSaveLock: %v", err)
	}
	firstFrozenAt := rec.FrozenAt
	if err := s.SetSandfsFrozen(id, true, "again"); err != nil {
		t.Fatalf("re-freeze: %v", err)
	}
	rec, _ = s.GetSandFS(id)
	if rec.FrozenAt == nil || firstFrozenAt == nil || !rec.FrozenAt.Equal(*firstFrozenAt) || rec.FreezeReason != "capture" {
		t.Fatalf("idempotent re-freeze clobbered metadata: %+v", rec)
	}
	if rec.SaveLock == nil || rec.SaveLock.Token != "tok-1" {
		t.Fatalf("idempotent re-freeze clobbered the save lock: %+v", rec)
	}

	// A live save lock refuses the unfreeze (the transactional guard); clear
	// the slot first, then unfreeze.
	if err := s.SetSandfsFrozen(id, false, ""); !errors.Is(err, ErrSaveLockBusy) {
		t.Fatalf("unfreeze under a live lock err = %v, want ErrSaveLockBusy", err)
	}
	if err := s.ClearSaveLock(id, "tok-1"); err != nil {
		t.Fatal(err)
	}
	if err := s.SetSandfsFrozen(id, false, ""); err != nil {
		t.Fatalf("unfreeze: %v", err)
	}
	rec, _ = s.GetSandFS(id)
	if rec.Frozen || rec.FrozenAt != nil || rec.SaveLock != nil {
		t.Fatalf("unfreeze left state behind: %+v", rec)
	}
}

func TestMemoryStoreFreezeRequiresActiveFlat(t *testing.T) {
	s, id := newFreezeStore(t)
	rec, _ := s.GetSandFS(id)

	// Overlay record.
	overlay, err := s.CreateSandFS(rec.AgentID, CreateSandFSRequest{Name: "ov", Template: "t:v1", Mode: "overlay"})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetSandfsFrozen(overlay.ID, true, ""); !errors.Is(err, ErrSandfsNotFlat) {
		t.Fatalf("overlay freeze err = %v, want ErrSandfsNotFlat", err)
	}

	// Lifecycle transition.
	if err := s.SetSandfsStatus(id, SandfsStatusDetaching); err != nil {
		t.Fatal(err)
	}
	if err := s.SetSandfsFrozen(id, true, ""); !errors.Is(err, ErrSandfsNotActive) {
		t.Fatalf("detaching freeze err = %v, want ErrSandfsNotActive", err)
	}

	// Reason length is bounded at the store seam too (a 200-rune note fits;
	// 201 is refused before any record write).
	if err := s.SetSandfsFrozen(id, true, strings.Repeat("x", MaxFreezeReasonRunes)); !errors.Is(err, ErrSandfsNotActive) && err != nil {
		t.Fatalf("max-length reason on an active record: %v", err)
	}
	if err := s.SetSandfsFrozen(id, true, strings.Repeat("x", MaxFreezeReasonRunes+1)); err == nil {
		t.Fatal("overlong freeze reason accepted")
	}

	if err := s.SetSandfsFrozen("missing", true, ""); !errors.Is(err, ErrSandFSNotFound) {
		t.Fatalf("missing freeze err = %v, want ErrSandFSNotFound", err)
	}
	if err := s.AcquireSaveLock("missing", "tok", time.Now().Add(time.Hour)); !errors.Is(err, ErrSandFSNotFound) {
		t.Fatalf("missing save lock err = %v, want ErrSandFSNotFound", err)
	}
}

// TestRecordJSONOmitsFreezeStateWhenActive pins the fleet-API shape: absent
// freeze state must emit NO keys (a zero time.Time would otherwise serialize
// as "0001-01-01T00:00:00Z" under omitempty, which encoding/json does not
// apply to structs — the pointer fields are what make the omission real).
func TestRecordJSONOmitsFreezeStateWhenActive(t *testing.T) {
	data, err := json.Marshal(&Record{ID: "sf", Status: ""})
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"frozen", "frozen_at", "freeze_reason", "save_lock"} {
		if strings.Contains(string(data), key) {
			t.Fatalf("active record JSON carries %q: %s", key, data)
		}
	}
}

// TestMemoryStoreUnfreezeRefusedUnderLiveSaveLock pins the transactional
// unfreeze guard: the frozen state cannot be cleared under a live capture
// slot. The handler's pre-check is only a fast path; a save that acquires the
// slot between the check and the write must still be protected.
func TestMemoryStoreUnfreezeRefusedUnderLiveSaveLock(t *testing.T) {
	s, id := newFreezeStore(t)
	if err := s.SetSandfsFrozen(id, true, ""); err != nil {
		t.Fatal(err)
	}
	until := time.Now().Add(time.Hour)
	if err := s.AcquireSaveLock(id, "tok", until); err != nil {
		t.Fatal(err)
	}
	if err := s.SetSandfsFrozen(id, false, ""); !errors.Is(err, ErrSaveLockBusy) {
		t.Fatalf("unfreeze under a live save lock err = %v, want ErrSaveLockBusy", err)
	}
	rec, _ := s.GetSandFS(id)
	if !rec.Frozen || rec.SaveLock == nil || rec.SaveLock.Token != "tok" {
		t.Fatalf("refused unfreeze changed the record: %+v", rec)
	}

	// An EXPIRED lock is the crashed saver's backstop: unfreeze clears it.
	if err := s.AcquireSaveLock(id, "tok", time.Now().Add(-time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := s.SetSandfsFrozen(id, false, ""); err != nil {
		t.Fatalf("unfreeze under an expired lock: %v", err)
	}
	rec, _ = s.GetSandFS(id)
	if rec.Frozen || rec.SaveLock != nil {
		t.Fatalf("unfreeze did not clear the expired lock: %+v", rec)
	}
}

func TestMemoryStoreSaveLock(t *testing.T) {
	s, id := newFreezeStore(t)

	if err := s.AcquireSaveLock(id, "tok", time.Now().Add(time.Hour)); !errors.Is(err, ErrSandfsNotFrozen) {
		t.Fatalf("save lock on an unfrozen sandfs err = %v, want ErrSandfsNotFrozen", err)
	}
	if err := s.SetSandfsFrozen(id, true, ""); err != nil {
		t.Fatal(err)
	}

	until := time.Now().Add(time.Hour)
	if err := s.AcquireSaveLock(id, "tok-a", until); err != nil {
		t.Fatalf("AcquireSaveLock: %v", err)
	}
	if err := s.AcquireSaveLock(id, "tok-b", until); !errors.Is(err, ErrSaveLockBusy) {
		t.Fatalf("second token err = %v, want ErrSaveLockBusy", err)
	}
	// Re-acquiring with the SAME token is idempotent.
	if err := s.AcquireSaveLock(id, "tok-a", until); err != nil {
		t.Fatalf("same-token re-acquire: %v", err)
	}

	// An expired lock can be replaced by another save.
	if err := s.AcquireSaveLock(id, "tok-a", time.Now().Add(-time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := s.AcquireSaveLock(id, "tok-c", until); err != nil {
		t.Fatalf("expired lock takeover: %v", err)
	}

	// Extension is token-scoped.
	if err := s.ExtendSaveLock(id, "tok-b", until); !errors.Is(err, ErrSaveLockBusy) {
		t.Fatalf("wrong-token extend err = %v, want ErrSaveLockBusy", err)
	}
	later := time.Now().Add(2 * time.Hour)
	if err := s.ExtendSaveLock(id, "tok-c", later); err != nil {
		t.Fatalf("extend: %v", err)
	}
	rec, _ := s.GetSandFS(id)
	if rec.SaveLock == nil || !rec.SaveLock.Until.Equal(later) {
		t.Fatalf("extend: lock = %+v, want until %v", rec.SaveLock, later)
	}

	// A stale clear does not clobber a newer lock.
	if err := s.ClearSaveLock(id, "tok-b"); err != nil {
		t.Fatalf("stale clear: %v", err)
	}
	rec, _ = s.GetSandFS(id)
	if rec.SaveLock == nil || rec.SaveLock.Token != "tok-c" {
		t.Fatalf("stale clear removed the live lock: %+v", rec)
	}
	if err := s.ClearSaveLock(id, "tok-c"); err != nil {
		t.Fatalf("clear: %v", err)
	}
	rec, _ = s.GetSandFS(id)
	if rec.SaveLock != nil {
		t.Fatalf("clear left the lock: %+v", rec)
	}
}

// TestMemoryStoreFreezeSurvivesSnapshot pins the restart contract: a
// single-node gateway reloading its snapshot must not resurrect a frozen
// sandfs as active.
func TestMemoryStoreFreezeSurvivesSnapshot(t *testing.T) {
	volRoot := t.TempDir()
	path := volRoot + "/identity.json"
	s := NewMemoryStore(volRoot)
	agent, _, err := s.CreateAgent(CreateAgentRequest{Name: "a"})
	if err != nil {
		t.Fatal(err)
	}
	rec, err := s.CreateSandFS(agent.ID, CreateSandFSRequest{Name: "sf", Template: "t:v1", Mode: "flat"})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetRootFSPath(rec.ID, volRoot+"/vol-"+rec.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.SetSandfsFrozen(rec.ID, true, "snapshot"); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(volRoot+"/vol-"+rec.ID, 0o755); err != nil {
		t.Fatal(err)
	}

	// Persist through the public seam, then reload from the same file.
	s.mu.Lock()
	s.snapshotPath = path
	s.persistLocked()
	s.mu.Unlock()

	reloaded := NewMemoryStore(volRoot)
	if err := reloaded.loadSnapshot(volRoot, path, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatalf("loadSnapshot: %v", err)
	}
	got, err := reloaded.GetSandFS(rec.ID)
	if err != nil || got == nil {
		t.Fatalf("reloaded GetSandFS: %v", err)
	}
	if !got.Frozen || got.FreezeReason != "snapshot" || got.FrozenAt == nil {
		t.Fatalf("freeze state did not survive the snapshot: %+v", got)
	}
}

// TestMemoryStoreLifecycleWritersRefuseFrozen pins the store-seam half of the
// frozen ceiling: a CLOSING lifecycle transition (detaching / detached /
// deleting — the delete gate the sandfs-delete and agent-delete cascades
// both go through) is refused atomically on a frozen record by BOTH status
// writers, so a freeze that commits inside a handler's pre-check window
// still cannot be torn down. Opening transitions (back to "") stay allowed,
// and a non-frozen record is unaffected.
func TestMemoryStoreLifecycleWritersRefuseFrozen(t *testing.T) {
	s, id := newFreezeStore(t)
	if err := s.SetSandfsFrozen(id, true, "capture"); err != nil {
		t.Fatalf("freeze: %v", err)
	}
	for _, status := range []string{SandfsStatusDetaching, SandfsStatusDetached, SandfsStatusDeleting} {
		if err := s.SetSandfsStatus(id, status); !errors.Is(err, ErrSandfsFrozen) {
			t.Fatalf("SetSandfsStatus(%q) on a frozen record err = %v, want ErrSandfsFrozen", status, err)
		}
		applied, current, err := s.CompareAndSetSandfsStatus(id, "", status)
		if !errors.Is(err, ErrSandfsFrozen) || applied || current != "" {
			t.Fatalf("CAS(\"\"->%q) on a frozen record = applied=%v current=%q err=%v, want refused", status, applied, current, err)
		}
	}
	rec, _ := s.GetSandFS(id)
	if rec.Status != "" || !rec.Frozen {
		t.Fatalf("a refused transition mutated the record: %+v", rec)
	}

	// Unfrozen: the same transitions apply (the ceiling is freeze-only).
	if err := s.SetSandfsFrozen(id, false, ""); err != nil {
		t.Fatal(err)
	}
	if applied, _, err := s.CompareAndSetSandfsStatus(id, "", SandfsStatusDeleting); !applied || err != nil {
		t.Fatalf("CAS after unfreeze = applied=%v err=%v", applied, err)
	}
	// Opening is never refused, frozen or not (nothing to un-freeze).
	if err := s.SetSandfsStatus(id, ""); err != nil {
		t.Fatalf("opening transition refused: %v", err)
	}
}

// TestErrFrozenTransition pins the predicate directly: only a non-empty
// target on a frozen record refuses.
func TestErrFrozenTransition(t *testing.T) {
	frozen := &Record{Frozen: true}
	if err := errFrozenTransition("sf", SandfsStatusDeleting, frozen); !errors.Is(err, ErrSandfsFrozen) {
		t.Fatalf("closing on frozen err = %v", err)
	}
	if err := errFrozenTransition("sf", "", frozen); err != nil {
		t.Fatalf("opening on frozen err = %v", err)
	}
	if err := errFrozenTransition("sf", SandfsStatusDeleting, &Record{}); err != nil {
		t.Fatalf("closing on a non-frozen record err = %v", err)
	}
}

// TestMemoryStoreRootFSPathRefusedWhenFrozen pins the volume-identity fence:
// a repoint while frozen (the record's volume path is the capture source) is
// refused atomically by the store, so a freeze committing inside the
// handler's pre-check window still cannot have its copy source moved.
func TestMemoryStoreRootFSPathRefusedWhenFrozen(t *testing.T) {
	s, id := newFreezeStore(t)
	rec, _ := s.GetSandFS(id)
	orig := rec.RootFSPath

	if err := s.SetSandfsFrozen(id, true, "capture"); err != nil {
		t.Fatalf("freeze: %v", err)
	}
	if err := s.SetRootFSPath(id, "/moved/elsewhere"); !errors.Is(err, ErrSandfsFrozen) {
		t.Fatalf("repoint while frozen err = %v, want ErrSandfsFrozen", err)
	}
	rec, _ = s.GetSandFS(id)
	if rec.RootFSPath != orig {
		t.Fatalf("refused repoint still mutated the record: %q", rec.RootFSPath)
	}

	if err := s.SetSandfsFrozen(id, false, ""); err != nil {
		t.Fatalf("unfreeze: %v", err)
	}
	if err := s.SetRootFSPath(id, "/moved/elsewhere"); err != nil {
		t.Fatalf("repoint after unfreeze: %v", err)
	}
}

// TestMemoryStoreSaveLockExtendIsCopyOnWrite pins the clone-safety contract:
// GetSandFS hands out clones that SHARE the SaveLock pointer, so a renewal
// must replace the pointer instead of mutating the struct — otherwise a
// handler reading a previously returned clone (the unfreeze pre-check reads
// SaveLock.Until) races the renewal goroutine outside the store lock.
func TestMemoryStoreSaveLockExtendIsCopyOnWrite(t *testing.T) {
	s, id := newFreezeStore(t)
	if err := s.SetSandfsFrozen(id, true, ""); err != nil {
		t.Fatal(err)
	}
	until := time.Now().Add(time.Hour)
	if err := s.AcquireSaveLock(id, "tok", until); err != nil {
		t.Fatal(err)
	}
	clone, err := s.GetSandFS(id) // the handler's snapshot
	if err != nil || clone.SaveLock == nil {
		t.Fatalf("clone has no lock: %+v (err %v)", clone, err)
	}
	later := until.Add(2 * time.Hour)
	if err := s.ExtendSaveLock(id, "tok", later); err != nil {
		t.Fatal(err)
	}
	if !clone.SaveLock.Until.Equal(until) {
		t.Fatalf("an outstanding clone observed the renewal (aliased SaveLock): until=%v, want the pre-extend snapshot %v", clone.SaveLock.Until, until)
	}
	fresh, _ := s.GetSandFS(id)
	if fresh.SaveLock == nil || !fresh.SaveLock.Until.Equal(later) {
		t.Fatalf("store does not carry the renewal: %+v", fresh.SaveLock)
	}
}
