// Copyright 2026 Chaoyi Huang. All rights reserved.
//
// SPDX-License-Identifier: BUSL-1.1
//
// Use of this software is governed by the Business Source License
// included in the LICENSE file in the root of this repository.
//
// As of the Change Date specified in that file, in accordance with
// the Business Source License, your use of this software will be governed
// by the Apache License, Version 2.0.

package handler

import (
	"errors"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"gateway/identity"
)

// fakeFreezeStore is the renewal's view of a FreezeStore: only ExtendSaveLock
// is ever called. failNext failures are returned (first come first served),
// then calls succeed until loseAt, after which every call fails with
// loseErr (a definitive loss injected mid-loop).
type fakeFreezeStore struct {
	identity.FreezeStore // nil: never reached

	mu       sync.Mutex
	extends  int
	failNext int
	failErr  error
	loseAt   int
	loseErr  error
}

func (f *fakeFreezeStore) ExtendSaveLock(sandfsID, token string, until time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.extends++
	if f.failNext > 0 {
		f.failNext--
		return f.failErr
	}
	if f.loseAt > 0 && f.extends >= f.loseAt {
		return f.loseErr
	}
	return nil
}

func (f *fakeFreezeStore) calls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.extends
}

// waitFor polls cond until it holds or the budget ends.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

// TestSaveLockRenewalRetriesTransientFailures pins the multi-hour-copy
// contract: a transient store failure does NOT end the reservation — the
// loop keeps renewing on the retry cadence and the slot is never flagged
// lost. (The first implementation stopped on the first error, so one etcd
// blip let the one-hour deadline expire under a long copy.)
func TestSaveLockRenewalRetriesTransientFailures(t *testing.T) {
	defer SetSaveLockRenewEveryForTest(5 * time.Millisecond)()
	store := &fakeFreezeStore{failNext: 3, failErr: errors.New("etcd session: context deadline exceeded")}
	lost := &atomic.Bool{}
	h := &HumanHandler{}

	stop := h.startSaveLockRenewal(store, "sf", "tok", saveLockRenewEvery, lost)
	waitFor(t, "renewals past the transient failures", func() bool { return store.calls() >= 6 })
	if lost.Load() {
		t.Fatal("a transient renewal failure flagged the slot lost")
	}
	stop()
	settled := store.calls()
	time.Sleep(50 * time.Millisecond)
	if store.calls() != settled {
		t.Fatalf("renewal continued after stop: %d -> %d", settled, store.calls())
	}
}

// TestSaveLockRenewalStopsOnDefinitiveLoss pins the other direction: a token
// mismatch (the slot was taken over) or a vanished record is definitive —
// lost is flagged for the handler, and the loop exits instead of hammering
// the store.
func TestSaveLockRenewalStopsOnDefinitiveLoss(t *testing.T) {
	for name, loseErr := range map[string]error{
		"token replaced": identity.ErrSaveLockBusy,
		"record deleted": identity.ErrSandFSNotFound,
	} {
		t.Run(name, func(t *testing.T) {
			defer SetSaveLockRenewEveryForTest(5 * time.Millisecond)()
			store := &fakeFreezeStore{loseAt: 2, loseErr: loseErr}
			lost := &atomic.Bool{}
			h := &HumanHandler{}
			stop := h.startSaveLockRenewal(store, "sf", "tok", saveLockRenewEvery, lost)
			defer stop()
			waitFor(t, "the loss to be flagged", func() bool { return lost.Load() })
			settled := store.calls()
			time.Sleep(50 * time.Millisecond)
			if store.calls() != settled {
				t.Fatalf("renewal continued after a definitive loss: %d -> %d", settled, store.calls())
			}
			if settled != 2 {
				t.Fatalf("the loss must be detected on the failing call (2), got %d calls", settled)
			}
		})
	}
}

// TestStartSaveLockRenewalHappyPath pins the plain cadence: every tick
// renews, nothing is flagged, stop ends it.
func TestStartSaveLockRenewalHappyPath(t *testing.T) {
	defer SetSaveLockRenewEveryForTest(5 * time.Millisecond)()
	store := &fakeFreezeStore{}
	lost := &atomic.Bool{}
	h := &HumanHandler{}
	stop := h.startSaveLockRenewal(store, "sf", "tok", saveLockRenewEvery, lost)
	waitFor(t, "several renewals", func() bool { return store.calls() >= 3 })
	stop()
	if lost.Load() {
		t.Fatal("healthy renewal flagged lost")
	}
}

// gatedExtendStore lets the test hold one ExtendSaveLock call in flight, so
// the release path can run while the renewal is mid-store-call.
type gatedExtendStore struct {
	identity.FreezeStore // nil: never reached
	entered              chan struct{}
	release              chan struct{}
	once                 sync.Once
}

func (g *gatedExtendStore) ExtendSaveLock(string, string, time.Time) error {
	g.once.Do(func() { close(g.entered) })
	<-g.release
	return identity.ErrSaveLockBusy // what the release's Clear makes the extend see
}

// TestSaveLockRenewalShutdownIsNotALoss pins the release-path ordering: a
// renewal in flight when the save finishes sees its extend fail with a token
// mismatch (release already cleared the slot), but that is NORMAL SHUTDOWN,
// not a takeover. Before the done-check the loop logged a false "the template
// may be inconsistent" ERROR and set lost on every save that completed while
// a renewal tick was in flight.
func TestSaveLockRenewalShutdownIsNotALoss(t *testing.T) {
	defer SetSaveLockRenewEveryForTest(5 * time.Millisecond)()

	var logBuf lockedBuffer
	store := &gatedExtendStore{entered: make(chan struct{}), release: make(chan struct{})}
	lost := &atomic.Bool{}
	h := &HumanHandler{logger: slog.New(slog.NewTextHandler(&logBuf, nil))}

	stop := h.startSaveLockRenewal(store, "sf", "tok", saveLockRenewEvery, lost)
	select {
	case <-store.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("renewal never called the store")
	}
	// release(): stop first, then clear (the gated store stands in for the
	// clear having landed before this extend's read).
	stop()
	close(store.release)
	time.Sleep(50 * time.Millisecond) // let the goroutine observe the result

	if lost.Load() {
		t.Fatal("a shutdown-race extend failure was flagged as a lost slot")
	}
	if got := logBuf.String(); strings.Contains(got, "save lock lost") {
		t.Fatalf("false loss alarm logged: %s", got)
	}
}

// lockedBuffer is a concurrency-safe bytes.Buffer for log assertions.
type lockedBuffer struct {
	mu sync.Mutex
	b  []byte
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.b = append(l.b, p...)
	return len(p), nil
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return string(l.b)
}
