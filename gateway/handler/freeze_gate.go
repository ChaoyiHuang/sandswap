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
