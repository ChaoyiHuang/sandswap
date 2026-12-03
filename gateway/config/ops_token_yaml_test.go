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

package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestOpsTokenFileConfigSurface pins the documented config surface: the YAML
// key is `ops_token_file`, an explicit -ops-token-file overrides it, and
// strict parsing refuses every other spelling (including the lowercased Go
// field name an untagged field would have silently accepted).
func TestOpsTokenFileConfigSurface(t *testing.T) {
	p := filepath.Join(t.TempDir(), "gateway.yaml")
	if err := os.WriteFile(p, []byte("ops_token_file: /etc/sandswap/ops.token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadFromFile(p)
	if err != nil {
		t.Fatalf("YAML ops_token_file rejected: %v", err)
	}
	if cfg.OpsTokenFile != "/etc/sandswap/ops.token" {
		t.Fatalf("OpsTokenFile = %q", cfg.OpsTokenFile)
	}

	// Explicit CLI flag wins over the YAML value.
	cfg.ApplyFlagOverrides(&GatewayFlags{OpsTokenFile: "/from/flag.token"}, map[string]bool{"ops-token-file": true})
	if cfg.OpsTokenFile != "/from/flag.token" {
		t.Fatalf("flag override = %q, want /from/flag.token", cfg.OpsTokenFile)
	}
	// Absent flag leaves the YAML value alone (fresh load, no explicit flag).
	cfg, err = LoadFromFile(p)
	if err != nil {
		t.Fatal(err)
	}
	cfg.ApplyFlagOverrides(&GatewayFlags{}, map[string]bool{})
	if cfg.OpsTokenFile != "/etc/sandswap/ops.token" {
		t.Fatalf("YAML value lost without an explicit flag: %q", cfg.OpsTokenFile)
	}

	for _, key := range []string{"opstokenfile", "ops-token-file", "OpsTokenFile"} {
		p := filepath.Join(t.TempDir(), "gateway.yaml")
		if err := os.WriteFile(p, []byte(key+": /etc/sandswap/ops.token\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadFromFile(p); err == nil {
			t.Errorf("YAML key %q was accepted; only ops_token_file is the documented key", key)
		} else if !strings.Contains(err.Error(), "not found") {
			t.Errorf("YAML key %q error = %v, want the strict unknown-field refusal", key, err)
		}
	}
}
