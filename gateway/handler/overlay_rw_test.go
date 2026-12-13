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
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"gateway/identity"
	"gateway/lease"
	"gateway/storage"
)

type captureProbe struct {
	storage.Ops
	calls int
}

func (s *captureProbe) SaveAsTemplate(id string, req storage.SaveAsRequest) (*storage.SaveResult, error) {
	s.calls++
	return s.Ops.SaveAsTemplate(id, req)
}

func TestOverlayRWLifecycle(t *testing.T) {
	gw := setupTestGateway(t)
	gw.humanHandler.SetDrainer(&lease.Drainer{Pool: gw.pm, Lease: gw.lm})
	spy := &captureProbe{Ops: gw.storage}
	gw.reg.SetStorageOps(spy)
	newVolume := func(t *testing.T, mode string) string {
		t.Helper()
		rec, _, err := gw.reg.CreateSandFS(t.Context(), gw.agentID, identity.CreateSandFSRequest{
			Name: t.Name()[len("TestOverlayRWLifecycle/"):], Template: "test:v1", Mode: mode,
		})
		if err != nil {
			t.Fatal(err)
		}
		return rec.ID
	}
	t.Run("gate_default", func(t *testing.T) {
		w := doHumanRequest(gw.humanHandler, "POST", "/human/sandfs", fmt.Sprintf(`{"agent_id":%q,"mode":"overlay-rw","template":"test:v1"}`, gw.agentID))
		if w.Code < 400 || w.Code >= 500 {
			t.Errorf("create without deployment opt-in got HTTP %d, want refusal", w.Code)
		}
	})
	gw.reg.EnableOverlayRW = true
	for _, endpoint := range []string{"detach-template", "attach-template", "swap-template", "save-template"} {
		t.Run(endpoint, func(t *testing.T) {
			id := newVolume(t, "overlay-rw")
			body := `{"template_ref":"test:v2","home":"reset"}`
			if endpoint == "detach-template" {
				body = "{}"
			}
			if endpoint == "attach-template" {
				setSandfsStatus(t, gw, id, identity.SandfsStatusDetached)
			}
			if endpoint == "save-template" {
				body = `{"template_ref":"capture:v2"}`
			}
			w := doHumanRequest(gw.humanHandler, "POST", "/human/sandfs/"+id+"/"+endpoint, body)
			if endpoint == "save-template" {
				if spy.calls != 0 {
					t.Errorf("want zero storage capture calls, got %d", spy.calls)
				}
				var resp struct {
					Code string `json:"error_code"`
				}
				_ = json.Unmarshal(w.Body.Bytes(), &resp)
				if w.Code < 400 || w.Code >= 500 || resp.Code != "SANDFS_SAVE_UNSUPPORTED_MODE" {
					t.Errorf("want mode-specific refusal before capture, got HTTP %d, code=%q, body=%s", w.Code, resp.Code, w.Body.String())
				}
			} else if w.Code != http.StatusOK {
				t.Errorf("want HTTP 200 with inline drainer, got HTTP %d %s", w.Code, w.Body.String())
			}
		})
	}
	for _, policy := range []string{"keep", "archive"} {
		t.Run("reject_"+policy, func(t *testing.T) {
			id := newVolume(t, "overlay-rw")
			w := doHumanRequest(gw.humanHandler, "POST", "/human/sandfs/"+id+"/swap-template", fmt.Sprintf(`{"template_ref":"test:v2","home":%q}`, policy))
			rec, err := gw.reg.Store().GetSandFS(id)
			if err != nil || w.Code != 400 || rec.Status != "" || rec.Template != "test:v1" {
				t.Fatalf("invalid policy changed record: %v, HTTP %d", err, w.Code)
			}
		})
	}
	t.Run("overlay_reset_control", func(t *testing.T) {
		id := newVolume(t, "overlay")
		vol := filepath.Join(gw.reg.VolRoot(), id)
		for _, sub := range []string{"home", "workspace"} {
			if err := os.WriteFile(filepath.Join(vol, sub, "item"), []byte("abc"), 0600); err != nil {
				t.Fatal(err)
			}
		}
		w := doHumanRequest(gw.humanHandler, "POST", "/human/sandfs/"+id+"/swap-template", `{"template_ref":"test:v2","home":"reset"}`)
		if w.Code != http.StatusOK {
			t.Fatalf("overlay reset HTTP %d: %s", w.Code, w.Body.String())
		}
		if _, err := os.Stat(filepath.Join(vol, "home", "item")); !os.IsNotExist(err) {
			t.Fatalf("old home still present: %v", err)
		}
		if data, err := os.ReadFile(filepath.Join(vol, "workspace", "item")); err != nil || string(data) != "abc" {
			t.Fatalf("workspace changed: %v", err)
		}
	})
	t.Run("template_pin_control", func(t *testing.T) {
		n, _ := gw.reg.Store().CountSandFSByTemplate("test:v1")
		id := newVolume(t, "overlay-rw")
		setSandfsStatus(t, gw, id, identity.SandfsStatusDetached)
		now, _ := gw.reg.Store().CountSandFSByTemplate("test:v1")
		if now != n+1 {
			t.Errorf("template pins %d -> %d", n, now)
		}
	})
}
