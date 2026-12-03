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
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// OpsTokenGate authenticates the agent listener's ops endpoints (/stats,
// /metrics, /ops/*) with a static bearer whose SHA-256 digest the gateway
// holds in a file — the gateway never learns the plaintext, so a leaked file
// or process image yields no usable credential (clients hold the bearer).
//
// Semantics:
//   - missing/malformed Authorization, or a wrong token → 401
//   - a token file that becomes empty/unreadable/malformed AFTER startup →
//     fail closed (401 for everything) until a valid file returns.

// OpsTokenHashPrefix marks the only accepted server-side file format:
// "sha256:" followed by the lowercase-or-uppercase hex SHA-256 of the bearer.
// The plaintext bearer is a CLIENT artifact; refusing it here by name keeps
// an operator from enabling the gateway with a directly usable credential.
const OpsTokenHashPrefix = "sha256:"

// OpsTokenMaxBytes bounds the token file: it is a credential, not a
// document. The digest line is 71 bytes; 256 leaves room for any realistic
// future format.
const OpsTokenMaxBytes = 256

// OpsTokenHeader is the redirect-safe spelling of the ops bearer. Standard
// HTTP clients strip `Authorization` when a redirect crosses hosts (Go's
// net/http, curl without --location-trusted), so a 307 to the owner gateway
// would arrive unauthenticated. A custom header is copied on redirects, so
// the SAME credential can travel the owner-routing hop. Both spellings are
// accepted; the value semantics are identical.
const OpsTokenHeader = "X-Sandswap-Ops-Token"

type OpsTokenGate struct {
	path   string
	logger *slog.Logger

	mu      sync.RWMutex
	digest  []byte // decoded SHA-256 of the bearer; nil = revoked
	modTime time.Time
	size    int64
}

// NewOpsTokenGate validates the token file up front (fail-fast at startup:
// a configured-but-broken ops credential must refuse to boot, mirroring the
// other startup validators) and returns a gate that re-reads it whenever the
// file's mtime or size changes.
func NewOpsTokenGate(path string, logger *slog.Logger) (*OpsTokenGate, error) {
	g := &OpsTokenGate{path: path, logger: logger}
	digest, err := g.load()
	if err != nil {
		return nil, err
	}
	if len(digest) == 0 {
		return nil, &fileHTTPError{code: http.StatusInternalServerError, msg: "ops token file is empty"}
	}
	return g, nil
}

// load reads the digest file and installs it as the active credential.
// Returns the installed digest — possibly EMPTY, which is the
// revoked-credential state (the file was observably emptied: rotation
// truncation or an explicit withdrawal; the gate serves 401s until a valid
// digest returns). On a FAILED read or parse the installed digest is left
// untouched and the error is returned; current() turns that into a
// revocation, so every post-startup failure fails closed. Construction treats
// the empty result as an error (a configured gate must not boot revoked).
// Caller serializes via g.mu.
func (g *OpsTokenGate) load() ([]byte, error) {
	st, err := os.Stat(g.path)
	if err != nil {
		return nil, &fileHTTPError{code: http.StatusInternalServerError, msg: ("ops token file: " + err.Error())}
	}
	if !st.Mode().IsRegular() {
		return nil, &fileHTTPError{code: http.StatusInternalServerError, msg: "ops token file is not a regular file"}
	}
	if st.Size() > OpsTokenMaxBytes {
		return nil, &fileHTTPError{code: http.StatusInternalServerError, msg: "ops token file exceeds the token size cap"}
	}
	raw, err := os.ReadFile(g.path)
	if err != nil {
		return nil, &fileHTTPError{code: http.StatusInternalServerError, msg: ("ops token file: " + err.Error())}
	}
	digest, err := parseOpsTokenDigest(string(raw))
	if err != nil {
		return nil, &fileHTTPError{code: http.StatusInternalServerError, msg: err.Error()}
	}
	g.digest = digest // possibly nil: the fail-closed revoked state
	g.modTime = st.ModTime()
	g.size = st.Size()
	return digest, nil
}

// parseOpsTokenDigest parses the server-side credential file. The ONLY
// accepted format is "sha256:<64 hex>"; a plaintext bearer in the gateway's
// file is refused by name (it is the client artifact, never the server's).
// Empty/whitespace-only content is the revoked state (nil, nil).
func parseOpsTokenDigest(content string) ([]byte, error) {
	s := strings.TrimSpace(content)
	if s == "" {
		return nil, nil
	}
	rest, ok := strings.CutPrefix(s, OpsTokenHashPrefix)
	if !ok {
		return nil, errors.New("ops token file must hold " + OpsTokenHashPrefix + "<64 hex>, the SHA-256 of the bearer, never the bearer itself")
	}
	if len(rest) != sha256.Size*2 {
		return nil, errors.New("ops token file digest must be " + strconv.Itoa(sha256.Size*2) + " hex characters")
	}
	digest, err := hex.DecodeString(rest)
	if err != nil {
		return nil, errors.New("ops token file digest is not valid hex")
	}
	return digest, nil
}

// current returns the active digest, re-reading the file when its mtime or
// size changed (rotation). See load for the empty-vs-failed distinction.
func (g *OpsTokenGate) current() []byte {
	g.mu.RLock()
	modTime, size := g.modTime, g.size
	g.mu.RUnlock()

	st, err := os.Stat(g.path)
	if err != nil {
		// The configured credential is gone or unreadable (deleted, chmod 000,
		// a failed rotation): that is a REVOCATION, not a reason to keep
		// serving the old digest. Clear it; a restored file re-loads below.
		g.mu.Lock()
		g.digest = nil
		g.modTime = time.Time{}
		g.size = -1
		g.mu.Unlock()
		return nil
	}
	if st.ModTime() != modTime || st.Size() != size {
		g.mu.Lock()
		// Re-check under the write lock: a concurrent request may have
		// completed the same reload.
		if st.ModTime() != g.modTime || st.Size() != g.size {
			if _, err := g.load(); err != nil {
				// Fail closed: an unreadable/empty/malformed rotation state
				// must not keep accepting the withdrawn token.
				g.digest = nil
				g.modTime = time.Time{}
				g.size = -1
				g.logger.Warn("ops token reload failed; token revoked until a valid file returns", "error", err)
			}
		}
		g.mu.Unlock()
	}

	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.digest
}

// Wrap gates an ops endpoint behind the bearer token.
func (g *OpsTokenGate) Wrap(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		const prefix = "Bearer "
		auth := r.Header.Get("Authorization")
		var presented []byte
		switch {
		case len(auth) >= len(prefix) && strings.EqualFold(auth[:len(prefix)], prefix):
			// Case-insensitive scheme (RFC 7235, like identity.ExtractAPIKey);
			// OWS around the value tolerated on both spellings.
			presented = []byte(strings.TrimSpace(auth[len(prefix):]))
		case r.Header.Get(OpsTokenHeader) != "":
			// Redirect-safe spelling: a 307 to the owner gateway preserves
			// custom headers but not Authorization across hosts.
			presented = []byte(strings.TrimSpace(r.Header.Get(OpsTokenHeader)))
		default:
			w.Header().Set("WWW-Authenticate", `Bearer realm="sandswap-ops"`)
			writeJSONError(w, "missing bearer token", http.StatusUnauthorized)
			return
		}
		digest := g.current()
		// An empty presented value never authenticates (hashing "" would only
		// obscure that rule); the compare is constant-time on the value.
		if len(digest) == 0 || len(presented) == 0 {
			w.Header().Set("WWW-Authenticate", `Bearer realm="sandswap-ops", error="invalid_token"`)
			writeJSONError(w, "invalid ops token", http.StatusUnauthorized)
			return
		}
		sum := sha256.Sum256(presented)
		if subtle.ConstantTimeCompare(sum[:], digest) != 1 {
			w.Header().Set("WWW-Authenticate", `Bearer realm="sandswap-ops", error="invalid_token"`)
			writeJSONError(w, "invalid ops token", http.StatusUnauthorized)
			return
		}
		h.ServeHTTP(w, r)
	})
}

// OpsEndpointsDisabled is the empty-flag handler: with no -ops-token-file
// configured, the exec-mode agent listener serves NO ops endpoints at all
// (fail-closed default — these are fleet-wide ops views on a
// tenant-reachable listener; redaction alone was never authorization).
func OpsEndpointsDisabled(w http.ResponseWriter, r *http.Request) {
	writeJSONError(w, "ops endpoints are disabled on this listener (configure -ops-token-file to enable /stats, /metrics and /ops/*)", http.StatusNotFound)
}
