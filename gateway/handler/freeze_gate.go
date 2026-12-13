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
	"sync"
	"sync/atomic"
)

// Process-local freeze admission gate: while a freeze is preparing/draining
// on this gateway (the durable flag is written only after the drain, see
// FreezeDirect) it refuses new exec/file requests here; other gateways are
// fenced by ownership. Losing it (a crash) loses no durable state.
//
// The hot path pays one atomic load; the map is consulted only while a freeze
// is in progress in this process.
var (
	freezeInFlight atomic.Int64
	freezeGateMu   sync.RWMutex
	freezeGateIDs  = make(map[string]struct{})
)

// freezeGateBegin marks a sandfs as freeze-in-progress on this gateway. The map
// entry and the counter move under the same lock so a reader that observes a
// non-zero counter is guaranteed to observe the entry (no counter>0/id-absent
// window).
func freezeGateBegin(sandfsID string) {
	freezeGateMu.Lock()
	freezeGateIDs[sandfsID] = struct{}{}
	freezeInFlight.Add(1)
	freezeGateMu.Unlock()
}

// freezeGateEnd clears the entry and decrements the counter under the same
// lock (the mirror of freezeGateBegin).
func freezeGateEnd(sandfsID string) {
	freezeGateMu.Lock()
	delete(freezeGateIDs, sandfsID)
	freezeInFlight.Add(-1)
	freezeGateMu.Unlock()
}

// freezeGateActive reports whether sandfsID is being frozen in this process.
func freezeGateActive(sandfsID string) bool {
	if freezeInFlight.Load() == 0 {
		return false
	}
	freezeGateMu.RLock()
	_, ok := freezeGateIDs[sandfsID]
	freezeGateMu.RUnlock()
	return ok
}

// freezeAdmission tracks requests that already passed the lifecycle/freeze
// gate and have not yet finished their handler. Without it, a request that
// passes gateActive just before freezeGateBegin is invisible to the freeze's
// admission wait (it has not reached the lease/mount registration yet) and can
// start an exec after the drain settles.
//
// Increment-then-recheck pairs with freezeGateBegin-then-count:
//   - freeze sets the gate before reading the count, so either the request's
//     recheck sees the gate (and withdraws), or the freeze's count sees the
//     request (and waits for its release).
//   - a request that passes both checks is counted before the freeze reads the
//     count, so the wait covers it.
//
// Counters are kept per sandfs for the gateway process's lifetime. They are
// tiny (one atomic word + map slot) and only created for sandfs that actually
// ran on this gateway; this mirrors the existing per-sandfs freezeLocks map.
type freezeAdmission struct{ n atomic.Int64 }

var freezeAdmissions sync.Map // sandfsID -> *freezeAdmission

func freezeAdmissionFor(sandfsID string) *freezeAdmission {
	// Fast path: Load first. Passing `&freezeAdmission{}` straight to
	// LoadOrStore allocates the candidate on every request even when the key
	// exists; the hot path must not allocate.
	if v, ok := freezeAdmissions.Load(sandfsID); ok {
		return v.(*freezeAdmission)
	}
	v, _ := freezeAdmissions.LoadOrStore(sandfsID, &freezeAdmission{})
	return v.(*freezeAdmission)
}

// release ends one admitted request. A method (rather than a closure returned
// by freezeAdmit) keeps the hot path allocation-free: `defer c.release()` is
// open-coded, while returning a captured closure allocated on every request.
func (c *freezeAdmission) release() { c.n.Add(-1) }

// freezeAdmit registers an admitted request. It returns false when a freeze
// is already active; the caller must then answer SANDFS_FROZEN.
func freezeAdmit(sandfsID string) (*freezeAdmission, bool) {
	c := freezeAdmissionFor(sandfsID)
	c.n.Add(1)
	if freezeGateActive(sandfsID) {
		c.n.Add(-1)
		return nil, false
	}
	return c, true
}

// freezeAdmissionCount is the number of admitted requests still running for
// this sandfs. Zero when no request has ever been admitted.
func freezeAdmissionCount(sandfsID string) int64 {
	if v, ok := freezeAdmissions.Load(sandfsID); ok {
		return v.(*freezeAdmission).n.Load()
	}
	return 0
}
