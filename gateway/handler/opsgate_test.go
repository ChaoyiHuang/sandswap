// Copyright 2026 Chaoyi Huang. All rights reserved.
//
// SPDX-License-Identifier: BUSL-1.1
//
// Use of this software is governed by the Business Source License
// included in the LICENSE file at the root of this repository.
//
// As of the Change Date specified in that file, in accordance with
// the Business Source License, this software will be governed by
// the Apache License, Version 2.0.

package handler

import (
	"crypto/sha256"
	"encoding/hex"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// opsTokenDigest renders the gateway-side credential file for a plaintext
// bearer: the ONLY format NewOpsTokenGate accepts.
func opsTokenDigest(token string) string {
	sum := sha256.Sum256([]byte(token))
	return OpsTokenHashPrefix + hex.EncodeToString(sum[:]) + "\n"
}

func newOpsGate(t *testing.T, token string) (*OpsTokenGate, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ops.token.sha256")
	if err := os.WriteFile(path, []byte(opsTokenDigest(token)), 0o600); err != nil {
		t.Fatal(err)
	}
	g, err := NewOpsTokenGate(path, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatalf("NewOpsTokenGate(%q): %v", token, err)
	}
	return g, path
}

func gateDo(g *OpsTokenGate, auth string) *httptest.ResponseRecorder {
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("ops-data"))
	})
	req := httptest.NewRequest(http.MethodGet, "/stats", nil)
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	rec := httptest.NewRecorder()
	g.Wrap(inner).ServeHTTP(rec, req)
	return rec
}

// Construction fail-fast: a configured-but-wrong credential file must refuse
// to boot, not serve open and not crash mid-serve. That includes a file
// holding the plaintext bearer: the gateway-side artifact is the digest.
func TestOpsTokenGateConstructionValidation(t *testing.T) {
	logger := slog.New(slog.DiscardHandler)
	if _, err := NewOpsTokenGate(filepath.Join(t.TempDir(), "absent"), logger); err == nil {
		t.Fatal("missing file accepted")
	}
	cases := map[string]string{
		"empty":         "",
		"whitespace":    "  \n \t ",
		"plaintext":     "opswire-secret",
		"bad hex":       OpsTokenHashPrefix + strings.Repeat("z", 64),
		"short digest":  OpsTokenHashPrefix + strings.Repeat("a", 63),
		"long digest":   OpsTokenHashPrefix + strings.Repeat("a", 65),
		"unknown algo":  "md5:" + strings.Repeat("a", 32),
		"missing colon": "sha256" + strings.Repeat("a", 64),
	}
	for name, content := range cases {
		p := filepath.Join(t.TempDir(), "t")
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := NewOpsTokenGate(p, logger); err == nil {
			t.Fatalf("%s: accepted", name)
		}
	}
	p := filepath.Join(t.TempDir(), "big")
	if err := os.WriteFile(p, make([]byte, OpsTokenMaxBytes+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewOpsTokenGate(p, logger); err == nil {
		t.Fatal("oversized file accepted")
	}
}

// The request matrix: no header, wrong scheme, wrong token → 401; the right
// token passes through to the handler. The bearer scheme is case-insensitive
// (RFC 7235, matching identity.ExtractAPIKey).
func TestOpsTokenGateRequestMatrix(t *testing.T) {
	g, _ := newOpsGate(t, "opswire-secret")
	cases := []struct {
		name string
		auth string
		want int
	}{
		{"no header", "", http.StatusUnauthorized},
		{"not bearer", "Basic opswire-secret", http.StatusUnauthorized},
		{"wrong token", "Bearer nope", http.StatusUnauthorized},
		{"right token", "Bearer opswire-secret", http.StatusOK},
		{"lowercase scheme", "bearer opswire-secret", http.StatusOK},
		{"uppercase scheme", "BEARER opswire-secret", http.StatusOK},
		{"ows around value", "Bearer  opswire-secret ", http.StatusOK},
		{"empty guess", "Bearer ", http.StatusUnauthorized},
	}
	for _, tc := range cases {
		if got := gateDo(g, tc.auth).Code; got != tc.want {
			t.Errorf("%s: code = %d, want %d", tc.name, got, tc.want)
		}
	}
}

// The configured digest is a verifier, never a bearer: presenting it (with
// or without its prefix) must not authenticate.
func TestOpsTokenGateDigestIsNotABearer(t *testing.T) {
	g, _ := newOpsGate(t, "secret-token")
	sum := sha256.Sum256([]byte("secret-token"))
	digestHex := hex.EncodeToString(sum[:])
	for _, presented := range []string{
		"Bearer " + digestHex,
		"Bearer " + OpsTokenHashPrefix + digestHex,
	} {
		if got := gateDo(g, presented).Code; got != http.StatusUnauthorized {
			t.Errorf("%q: code = %d, want 401", presented, got)
		}
	}
}

// Rotation by file write: the mtime change re-reads the digest. The new token
// serves, the old one stops serving — no restart involved.
func TestOpsTokenGateHotReload(t *testing.T) {
	g, path := newOpsGate(t, "old-token")
	if got := gateDo(g, "Bearer old-token").Code; got != http.StatusOK {
		t.Fatalf("old token before rotation: %d", got)
	}
	// mtime granularity: force a change the stat check can observe.
	time.Sleep(1100 * time.Millisecond)
	if err := os.WriteFile(path, []byte(opsTokenDigest("new-token")), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := gateDo(g, "Bearer new-token").Code; got != http.StatusOK {
		t.Fatalf("new token after rotation: %d", got)
	}
	if got := gateDo(g, "Bearer old-token").Code; got != http.StatusUnauthorized {
		t.Fatalf("old token after rotation: %d, want 401", got)
	}
}

// A rotation that lands the file in a BROKEN state (emptied or malformed)
// must fail CLOSED; once a valid file returns the gate reopens — the closed
// window is exactly the broken-file window.
func TestOpsTokenGateFailClosedOnBrokenRotation(t *testing.T) {
	g, path := newOpsGate(t, "good-token")
	if got := gateDo(g, "Bearer good-token").Code; got != http.StatusOK {
		t.Fatalf("pre-rotation: %d", got)
	}
	for name, broken := range map[string]string{
		"emptied":   "   ",
		"malformed": "not-a-digest",
		"plaintext": "good-token",
	} {
		time.Sleep(1100 * time.Millisecond)
		if err := os.WriteFile(path, []byte(broken), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := gateDo(g, "Bearer good-token").Code; got != http.StatusUnauthorized {
			t.Fatalf("%s rotation must fail closed, got %d", name, got)
		}
	}
	time.Sleep(1100 * time.Millisecond)
	if err := os.WriteFile(path, []byte(opsTokenDigest("back-token")), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := gateDo(g, "Bearer back-token").Code; got != http.StatusOK {
		t.Fatalf("recovered rotation must reopen, got %d", got)
	}
}

// The disabled (empty-flag) handler is a 404, not a redirect to open data.
func TestOpsEndpointsDisabled(t *testing.T) {
	rec := httptest.NewRecorder()
	OpsEndpointsDisabled(rec, httptest.NewRequest(http.MethodGet, "/stats", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("code = %d, want 404", rec.Code)
	}
}

// A revoked (empty) digest must reject the EMPTY bearer value — "Bearer "
// with a trailing space is preserved on HTTP/2, and must never authenticate.
func TestOpsTokenGateEmptyBearerNeverMatchesEmptyToken(t *testing.T) {
	g, path := newOpsGate(t, "good-token")
	time.Sleep(1100 * time.Millisecond)
	if err := os.WriteFile(path, []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := gateDo(g, "Bearer ").Code; got != http.StatusUnauthorized {
		t.Fatalf("empty Bearer against a revoked token: code = %d, want 401", got)
	}
	if got := gateDo(g, "Bearer good-token").Code; got != http.StatusUnauthorized {
		t.Fatalf("withdrawn token served after revoke: code = %d, want 401", got)
	}
}

// Deleting the token file is a revocation, not a reason to keep serving the
// cached digest.
func TestOpsTokenGateFileRemovedRevokes(t *testing.T) {
	g, path := newOpsGate(t, "good-token")
	if got := gateDo(g, "Bearer good-token").Code; got != http.StatusOK {
		t.Fatalf("pre-removal: %d", got)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if got := gateDo(g, "Bearer good-token").Code; got != http.StatusUnauthorized {
		t.Fatalf("token served after the file was removed: code = %d, want 401", got)
	}
}

// TestOpsTokenGateRedirectSafeHeader pins the cross-host redirect credential:
// a 307 to the owner gateway preserves custom headers but strips
// Authorization, so the gate must accept the same token in
// X-Sandswap-Ops-Token. The value semantics are identical to the bearer.
func TestOpsTokenGateRedirectSafeHeader(t *testing.T) {
	g, _ := newOpsGate(t, "opswire-secret")
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	for _, tc := range []struct {
		name  string
		value string
		want  int
	}{
		{"right", "opswire-secret", http.StatusOK},
		{"ows around value", " opswire-secret ", http.StatusOK},
		{"wrong", "nope", http.StatusUnauthorized},
		{"empty", "", http.StatusUnauthorized},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/ops/sandfs/sf/freeze", nil)
			if tc.value != "" {
				req.Header.Set(OpsTokenHeader, tc.value)
			}
			rec := httptest.NewRecorder()
			g.Wrap(inner).ServeHTTP(rec, req)
			if rec.Code != tc.want {
				t.Fatalf("status = %d, want %d", rec.Code, tc.want)
			}
		})
	}
}
