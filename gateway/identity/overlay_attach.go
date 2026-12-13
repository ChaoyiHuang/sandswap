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
	"errors"
	"time"
)

// OverlayAttachStore serializes the storage reset and the record commit
// across gateways. The storage-plane lock covers only the RPC itself.
type OverlayAttachStore interface {
	ReserveOverlayAttach(id, token string, until time.Time) error
	// An empty ref releases a failed attempt without making the record active.
	FinishOverlayAttach(id, token, ref string, cpus uint32, memory uint64) error
}

var ErrAttachBusy = errors.New("overlay-rw attach already in progress or reservation lost")

func checkReservation(rec *Record) error {
	if rec.Status != SandfsStatusDetached || rec.Mode != "overlay-rw" {
		return ErrSandfsNotDetached
	}
	if rec.AttachLock != nil && rec.AttachLock.Until.After(time.Now()) {
		return ErrAttachBusy
	}
	return nil
}

func checkCompletion(rec *Record, token, ref string) error {
	if rec.AttachLock == nil || rec.AttachLock.Token != token {
		return ErrAttachBusy
	}
	if ref != "" && rec.Status != SandfsStatusDetached {
		return ErrSandfsNotDetached
	}
	return nil
}

func completeAttach(rec *Record, ref string, cpus uint32, memory uint64) {
	rec.AttachLock = nil
	if ref != "" {
		rec.Template, rec.MinVCPUs, rec.MinMemoryMB, rec.Status = ref, cpus, memory, ""
	}
}

func (s *MemoryStore) ReserveOverlayAttach(id, token string, until time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec := s.sandfs[id]
	if rec == nil {
		return ErrSandFSNotFound
	}
	if err := checkReservation(rec); err != nil {
		return err
	}
	rec.AttachLock = &SaveLock{Token: token, Until: until}
	return nil
}

func (s *MemoryStore) FinishOverlayAttach(id, token, ref string, cpus uint32, memory uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec := s.sandfs[id]
	if rec == nil {
		return ErrSandFSNotFound
	}
	if err := checkCompletion(rec, token, ref); err != nil {
		return err
	}
	completeAttach(rec, ref, cpus, memory)
	s.persistLocked()
	return nil
}

func (s *EtcdStore) ReserveOverlayAttach(id, token string, until time.Time) error {
	return s.updateRecordChecked(id, checkReservation, func(rec *Record) {
		rec.AttachLock = &SaveLock{Token: token, Until: until}
	})
}

func (s *EtcdStore) FinishOverlayAttach(id, token, ref string, cpus uint32, memory uint64) error {
	return s.updateRecordChecked(id, func(rec *Record) error { return checkCompletion(rec, token, ref) }, func(rec *Record) {
		completeAttach(rec, ref, cpus, memory)
	})
}
