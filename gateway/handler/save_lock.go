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
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sync/atomic"
	"time"

	"gateway/identity"
)

// The lock deadline is a crash backstop (a dead saver stops blocking unfreeze
// after the TTL); a live save renews it, retrying a failed renewal on the
// short cadence. The cadences are variables only so tests can shorten them.
const saveLockTTL = time.Hour

var (
	saveLockRenewEvery = 60 * time.Second
	saveLockRetryEvery = 5 * time.Second
)

// SetSaveLockRenewEveryForTest shortens the renewal and retry cadences and
// returns the restore func. Tests only.
func SetSaveLockRenewEveryForTest(d time.Duration) (restore func()) {
	prevRenew, prevRetry := saveLockRenewEvery, saveLockRetryEvery
	saveLockRenewEvery, saveLockRetryEvery = d, d
	return func() { saveLockRenewEvery, saveLockRetryEvery = prevRenew, prevRetry }
}

// writeFreezeRequired is the named save-template refusal when the sandfs is
// not frozen: the capture is not a point-in-time snapshot.
func writeFreezeRequired(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Retry-After", "1")
	w.WriteHeader(http.StatusConflict)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"error":      "sandfs is not frozen: freeze it for template capture first (POST .../freeze {\"on\":true}) so the volume is quiesced and the save is a consistent snapshot",
		"error_code": "FREEZE_REQUIRED",
	})
}

// writeSandfsNotActive is the named refusal for a capture attempted during a
// template swap or deletion. The same code the exec-plane lifecycle gate
// returns, so clients see one error class for the state.
func writeSandfsNotActive(w http.ResponseWriter, status string) {
	msg := "sandfs is not active: template swap or deletion in progress"
	if status != "" {
		msg = fmt.Sprintf("sandfs is not active (status %q): template swap or deletion in progress", status)
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Retry-After", "1")
	w.WriteHeader(http.StatusConflict)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"error":      msg,
		"error_code": "SANDFS_NOT_ACTIVE",
	})
}

// writeSaveInProgress is the named refusal while another save holds the slot.
func writeSaveInProgress(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Retry-After", "1")
	w.WriteHeader(http.StatusConflict)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"error":      "a save-template capture is already in progress for this sandfs; retry after it returns",
		"error_code": "SAVE_IN_PROGRESS",
	})
}

// newSaveLockToken returns the random token that scopes the lock clear. The
// token is never exposed to tenants (admin-only record field).
func newSaveLockToken() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

// acquireSaveLock reserves the capture slot atomically with the frozen check
// (identity.FreezeStore.AcquireSaveLock) and starts the renewal loop. On
// success it returns the guard; the caller MUST release it (defer). On
// refusal it has already written the response and returns ok=false.
func (h *HumanHandler) acquireSaveLock(w http.ResponseWriter, sandfsID string) (guard *saveLockGuard, ok bool) {
	store, supported := h.identityStore.(identity.FreezeStore)
	if !supported {
		writeJSONError(w, "the configured identity store does not support save-lock state", http.StatusNotImplemented)
		return nil, false
	}
	token, err := newSaveLockToken()
	if err != nil {
		h.logInternal("save lock token", err)
		writeJSONError(w, "could not reserve the capture slot; retry", http.StatusInternalServerError)
		return nil, false
	}
	if err := store.AcquireSaveLock(sandfsID, token, time.Now().Add(saveLockTTL)); err != nil {
		switch {
		case errors.Is(err, identity.ErrSandfsNotFrozen):
			writeFreezeRequired(w)
		case errors.Is(err, identity.ErrSaveLockBusy):
			writeSaveInProgress(w)
		case errors.Is(err, identity.ErrSandfsNotActive):
			writeSandfsNotActive(w, "")
		case errors.Is(err, identity.ErrSandFSNotFound):
			writeJSONError(w, "sandfs not found", http.StatusNotFound)
		default:
			h.logInternal("acquire save lock", err)
			writeJSONError(w, "could not reserve the capture slot; retry", http.StatusServiceUnavailable)
		}
		return nil, false
	}
	g := &saveLockGuard{lost: &atomic.Bool{}}
	g.stop = h.startSaveLockRenewal(store, sandfsID, token, saveLockRenewEvery, g.lost)
	g.release = func() {
		g.stop()
		if err := store.ClearSaveLock(sandfsID, token); err != nil && h.logger != nil {
			// The deadline is the backstop; a failed clear is logged, not
			// surfaced (the save itself completed).
			h.logger.Warn("save lock clear failed (deadline will expire it)", "sandfsID", sandfsID, "error", err)
		}
	}
	return g, true
}

// saveLockGuard is one live capture reservation.
type saveLockGuard struct {
	// release stops renewal and clears the lock (token-scoped: a stale
	// holder's clear never clobbers a newer reservation).
	release func()
	stop    func()
	// lost is set when renewal hit a definitive loss (token replaced, or the
	// record unfrozen/deleted under the copy): the copy's result may be
	// inconsistent.
	lost *atomic.Bool
}

// startSaveLockRenewal extends the lock every interval while the copy runs.
// Transient store failures are retried after saveLockRetryEvery; a
// definitive loss (ErrSaveLockBusy / ErrSandFSNotFound) flags lost and
// exits.
func (h *HumanHandler) startSaveLockRenewal(store identity.FreezeStore, sandfsID, token string, interval time.Duration, lost *atomic.Bool) (stop func()) {
	done := make(chan struct{})
	go func() {
		t := time.NewTicker(interval)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-t.C:
				err := store.ExtendSaveLock(sandfsID, token, time.Now().Add(saveLockTTL))
				if err == nil {
					continue
				}
				// release() closes done before clearing the lock: an extend that
				// failed because of that clear is normal shutdown, not a loss
				// (a real takeover leaves done open).
				select {
				case <-done:
					return
				default:
				}
				if errors.Is(err, identity.ErrSaveLockBusy) || errors.Is(err, identity.ErrSandFSNotFound) {
					lost.Store(true)
					if h.logger != nil {
						// Error: from here on the copy runs without its slot.
						h.logger.Error("save lock lost during template capture; the published template may be inconsistent",
							"sandfsID", sandfsID, "error", err)
					}
					return
				}
				if h.logger != nil {
					h.logger.Warn("save lock renewal failed; retrying", "sandfsID", sandfsID, "error", err)
				}
				// Retry sooner than the cadence: the deadline is one hour
				// out, so there is a large budget, but do not wait a full
				// interval after a failure.
				select {
				case <-done:
					return
				case <-time.After(saveLockRetryEvery):
				}
			}
		}
	}()
	return func() { close(done) }
}

// logInternal records an internal failure whose text must not reach the
// client (store errors can embed endpoints/keys).
func (h *HumanHandler) logInternal(what string, err error) {
	if h.logger != nil {
		h.logger.Error(what+" failed", "error", err)
	}
}
