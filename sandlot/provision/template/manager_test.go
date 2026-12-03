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

package template

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"common/sandfs"
)

// TestManager_PullTemplate tests template pulling from a mock registry.
func TestManager_PullTemplate(t *testing.T) {
	// Create temp directories
	templatesDir := t.TempDir()
	overlayBase := t.TempDir()

	// Create mock template layers
	templateDir := t.TempDir()
	createMockTemplate(t, templateDir, "test-template", "1.0.0")

	// Create manager (anonymous auth for testing)
	cfg := Config{
		Registry:     "localhost:5000/sandswap-templates", // Would use mock in real test
		TemplatesDir: templatesDir,
		OverlayBase:  overlayBase,
	}

	// Note: In a real test, we would use a mock registry or local registry
	// For now, we test the local caching logic
	m, err := NewManager(cfg)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	// Verify layers/ and refs/ directories were created
	if _, err := os.Stat(filepath.Join(templatesDir, "layers")); os.IsNotExist(err) {
		t.Error("Layers directory not created")
	}
	if _, err := os.Stat(filepath.Join(templatesDir, "refs")); os.IsNotExist(err) {
		t.Error("Refs directory not created")
	}

	_ = m // Use in actual pull test with mock registry
}

// TestManager_RegisterLocalTemplate tests registering a local directory as an overlay template.
func TestManager_RegisterLocalTemplate(t *testing.T) {
	templatesDir := t.TempDir()
	overlayBase := t.TempDir()

	cfg := Config{
		TemplatesDir: templatesDir,
		OverlayBase:  overlayBase,
	}
	m, err := NewManager(cfg)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	// Create a local template directory
	localDir := t.TempDir()
	createMockRootfs(t, localDir)

	// Register it (overlay mode)
	if err := m.RegisterLocalTemplate("test:v1", localDir); err != nil {
		t.Fatalf("RegisterLocalTemplate: %v", err)
	}

	// Verify ref file was created with mode suffix
	refFile := filepath.Join(templatesDir, "refs", "test_v1.overlay.json")
	if _, err := os.Stat(refFile); os.IsNotExist(err) {
		t.Fatalf("Ref file not created: %s", refFile)
	}

	// Verify ref file content
	ref, err := m.loadRefFile("test:v1", "overlay")
	if err != nil {
		t.Fatalf("loadRefFile: %v", err)
	}
	if ref.Name != "test" || ref.Version != "v1" {
		t.Errorf("Ref entry: got name=%s version=%s, want test/v1", ref.Name, ref.Version)
	}
	if ref.GetMode() != "overlay" {
		t.Errorf("Ref mode: got %s, want overlay", ref.GetMode())
	}
	if len(ref.Layers) != 1 {
		t.Fatalf("Ref layers: got %d, want 1", len(ref.Layers))
	}
	// Layer path should be the resolved absolute path
	absLocal, _ := filepath.Abs(localDir)
	if ref.Layers[0] != absLocal {
		t.Errorf("Ref layer path: got %s, want %s", ref.Layers[0], absLocal)
	}

	// Verify template is accessible via GetTemplate
	tmpl, err := m.GetTemplate("test:v1", "overlay")
	if err != nil {
		t.Fatalf("GetTemplate: %v", err)
	}
	if tmpl.Name != "test" || tmpl.Version != "v1" {
		t.Errorf("Template: got name=%s version=%s", tmpl.Name, tmpl.Version)
	}
}

// TestManager_RegisterFlatTemplate tests registering a local directory as a flat template.
func TestManager_RegisterFlatTemplate(t *testing.T) {
	templatesDir := t.TempDir()
	overlayBase := t.TempDir()

	cfg := Config{
		TemplatesDir: templatesDir,
		OverlayBase:  overlayBase,
	}
	m, err := NewManager(cfg)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	localDir := t.TempDir()
	createMockRootfs(t, localDir)

	if err := m.RegisterFlatTemplate("ubuntu:24.04", localDir); err != nil {
		t.Fatalf("RegisterFlatTemplate: %v", err)
	}

	// Verify ref file was created with flat mode suffix
	refFile := filepath.Join(templatesDir, "refs", "ubuntu_24.04.flat.json")
	if _, err := os.Stat(refFile); os.IsNotExist(err) {
		t.Fatalf("Flat ref file not created: %s", refFile)
	}

	// Verify ref file content
	ref, err := m.loadRefFile("ubuntu:24.04", "flat")
	if err != nil {
		t.Fatalf("loadRefFile: %v", err)
	}
	if ref.Name != "ubuntu" || ref.Version != "24.04" {
		t.Errorf("Ref entry: got name=%s version=%s, want ubuntu/24.04", ref.Name, ref.Version)
	}
	if ref.GetMode() != "flat" {
		t.Errorf("Ref mode: got %s, want flat", ref.GetMode())
	}
}

// TestManager_SameNameFlatAndOverlay tests that same-name templates can coexist
// with different modes.
func TestManager_SameNameFlatAndOverlay(t *testing.T) {
	templatesDir := t.TempDir()
	overlayBase := t.TempDir()

	cfg := Config{
		TemplatesDir: templatesDir,
		OverlayBase:  overlayBase,
	}
	m, err := NewManager(cfg)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	flatDir := t.TempDir()
	createMockRootfs(t, flatDir)
	overlayDir := t.TempDir()
	createMockRootfs(t, overlayDir)

	// Register both flat and overlay with the same ref
	if err := m.RegisterFlatTemplate("myapp:v1", flatDir); err != nil {
		t.Fatalf("RegisterFlatTemplate: %v", err)
	}
	if err := m.RegisterLocalTemplate("myapp:v1", overlayDir); err != nil {
		t.Fatalf("RegisterLocalTemplate: %v", err)
	}

	// Both ref files should exist
	if _, err := os.Stat(filepath.Join(templatesDir, "refs", "myapp_v1.flat.json")); os.IsNotExist(err) {
		t.Error("Flat ref file not created")
	}
	if _, err := os.Stat(filepath.Join(templatesDir, "refs", "myapp_v1.overlay.json")); os.IsNotExist(err) {
		t.Error("Overlay ref file not created")
	}

	// Both should be loadable with their respective modes
	flatRef, err := m.LoadRefEntry("myapp:v1", "flat")
	if err != nil {
		t.Fatalf("LoadRefEntry flat: %v", err)
	}
	if flatRef.GetMode() != "flat" {
		t.Errorf("Flat ref mode: got %s", flatRef.GetMode())
	}

	overlayRef, err := m.LoadRefEntry("myapp:v1", "overlay")
	if err != nil {
		t.Fatalf("LoadRefEntry overlay: %v", err)
	}
	if overlayRef.GetMode() != "overlay" {
		t.Errorf("Overlay ref mode: got %s", overlayRef.GetMode())
	}
}

// TestManager_ScanLocalTemplates tests auto-scanning TemplatesDir for local templates.
func TestManager_ScanLocalTemplates(t *testing.T) {
	templatesDir := t.TempDir()
	overlayBase := t.TempDir()

	// Create versioned local templates INSIDE templatesDir
	// (NewManager auto-scans templatesDir for these)
	sqliteDir := filepath.Join(templatesDir, "sqlite", "v1")
	if err := os.MkdirAll(sqliteDir, 0755); err != nil {
		t.Fatal(err)
	}
	createMockRootfs(t, sqliteDir)

	pythonDir := filepath.Join(templatesDir, "python", "v1")
	if err := os.MkdirAll(pythonDir, 0755); err != nil {
		t.Fatal(err)
	}
	createMockRootfs(t, pythonDir)

	cfg := Config{
		TemplatesDir: templatesDir,
		OverlayBase:  overlayBase,
	}
	m, err := NewManager(cfg)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	// Verify both templates were auto-discovered
	refs := m.ListLocalTemplates()
	if len(refs) < 2 {
		t.Errorf("Expected at least 2 templates, got %d: %v", len(refs), refs)
	}

	tmpl1, err := m.GetTemplate("sqlite:v1", "overlay")
	if err != nil {
		t.Errorf("GetTemplate sqlite:v1 overlay: %v", err)
	} else if tmpl1.Name != "sqlite" || tmpl1.Version != "v1" {
		t.Errorf("Template sqlite:v1: got name=%s version=%s", tmpl1.Name, tmpl1.Version)
	}

	tmpl2, err := m.GetTemplate("python:v1", "overlay")
	if err != nil {
		t.Errorf("GetTemplate python:v1 overlay: %v", err)
	} else if tmpl2.Name != "python" || tmpl2.Version != "v1" {
		t.Errorf("Template python:v1: got name=%s version=%s", tmpl2.Name, tmpl2.Version)
	}
}

// TestManager_scanRefs tests that ref files are loaded on startup.
func TestManager_scanRefs(t *testing.T) {
	templatesDir := t.TempDir()
	overlayBase := t.TempDir()

	// Create a local template and register it with the first manager
	localDir := t.TempDir()
	createMockRootfs(t, localDir)

	cfg := Config{
		TemplatesDir: templatesDir,
		OverlayBase:  overlayBase,
	}
	m1, err := NewManager(cfg)
	if err != nil {
		t.Fatalf("NewManager 1: %v", err)
	}
	if err := m1.RegisterLocalTemplate("persist:v1", localDir); err != nil {
		t.Fatalf("RegisterLocalTemplate: %v", err)
	}

	// Create a second manager with the same templatesDir — it should discover the ref file
	m2, err := NewManager(cfg)
	if err != nil {
		t.Fatalf("NewManager 2: %v", err)
	}

	tmpl, err := m2.GetTemplate("persist:v1", "overlay")
	if err != nil {
		t.Fatalf("GetTemplate after restart: %v", err)
	}
	if tmpl.Name != "persist" || tmpl.Version != "v1" {
		t.Errorf("Template after restart: got name=%s version=%s", tmpl.Name, tmpl.Version)
	}
}

// TestManager_ListLocalTemplates tests that ListLocalTemplates scans disk.
func TestManager_ListLocalTemplates(t *testing.T) {
	templatesDir := t.TempDir()
	overlayBase := t.TempDir()

	cfg := Config{
		TemplatesDir: templatesDir,
		OverlayBase:  overlayBase,
	}
	m, err := NewManager(cfg)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	localDir1 := t.TempDir()
	createMockRootfs(t, localDir1)
	localDir2 := t.TempDir()
	createMockRootfs(t, localDir2)

	if err := m.RegisterFlatTemplate("app1:v1", localDir1); err != nil {
		t.Fatalf("RegisterFlatTemplate app1: %v", err)
	}
	if err := m.RegisterLocalTemplate("app2:v1", localDir2); err != nil {
		t.Fatalf("RegisterLocalTemplate app2: %v", err)
	}

	refs := m.ListLocalTemplates()
	if len(refs) != 2 {
		t.Errorf("Expected 2 templates, got %d: %v", len(refs), refs)
	}

	// Verify both are present
	found1, found2 := false, false
	for _, ref := range refs {
		if ref == "app1:v1" {
			found1 = true
		}
		if ref == "app2:v1" {
			found2 = true
		}
	}
	if !found1 {
		t.Error("app1:v1 not in ListLocalTemplates")
	}
	if !found2 {
		t.Error("app2:v1 not in ListLocalTemplates")
	}
}

// TestManager_SaveAsTemplate tests saving a flat SandFS as a local template.
func TestManager_SaveAsTemplate(t *testing.T) {
	templatesDir := t.TempDir()
	overlayBase := t.TempDir()

	cfg := Config{
		TemplatesDir:  templatesDir,
		OverlayBase:   overlayBase,
		ResolveVolume: legacyResolver(overlayBase),
	}
	m, err := NewManager(cfg)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	// Create a flat SandFS directory (no .template marker) under overlayBase.
	// SaveAsTemplate only works for flat SandFS (no overlay .template marker).
	sandfsDir := filepath.Join(overlayBase, "test-save-agent")
	if err := os.MkdirAll(sandfsDir, 0755); err != nil {
		t.Fatal(err)
	}
	createMockRootfs(t, sandfsDir)

	// Write a file to simulate agent activity
	if err := os.WriteFile(filepath.Join(sandfsDir, "agent-created.txt"), []byte("hello"), 0644); err != nil {
		t.Fatal(err)
	}

	// Save as new template
	resp, err := m.SaveAsTemplate(context.Background(), "test-save-agent", SaveAsTemplateRequest{
		TemplateRef: "saved:v1",
		Description: "Saved from test agent",
	})
	if err != nil {
		t.Fatalf("SaveAsTemplate: %v", err)
	}

	// Verify the response
	if resp.TemplateRef != "saved:v1" {
		t.Errorf("TemplateRef: got %s, want saved:v1", resp.TemplateRef)
	}
	if _, err := os.Stat(resp.Path); os.IsNotExist(err) {
		t.Errorf("Template path does not exist: %s", resp.Path)
	}

	// Verify the saved template has the agent's file
	if _, err := os.Stat(filepath.Join(resp.Path, "agent-created.txt")); os.IsNotExist(err) {
		t.Error("Saved template missing agent-created.txt")
	}

	// Verify the new template is registered (overlay mode — SaveAsTemplate
	// always saves as overlay for efficient lowerdir consumption)
	tmpl, err := m.GetTemplate("saved:v1", "overlay")
	if err != nil {
		t.Fatalf("GetTemplate saved:v1 overlay: %v", err)
	}
	if tmpl.Name != "saved" || tmpl.Version != "v1" {
		t.Errorf("Template: got name=%s version=%s", tmpl.Name, tmpl.Version)
	}
}

// TestSaveAsTemplateDeniesCredentialPaths pins the fail-closed credential
// policy: a well-known secret path in the rootfs fails the save with the path
// named, and no template ref is published.
func TestSaveAsTemplateDeniesCredentialPaths(t *testing.T) {
	templatesDir := t.TempDir()
	overlayBase := t.TempDir()
	m, err := NewManager(Config{
		TemplatesDir:  templatesDir,
		OverlayBase:   overlayBase,
		ResolveVolume: legacyResolver(overlayBase),
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	sandfsDir := filepath.Join(overlayBase, "deny-agent")
	if err := os.MkdirAll(filepath.Join(sandfsDir, "root", ".ssh"), 0o755); err != nil {
		t.Fatal(err)
	}
	createMockRootfs(t, sandfsDir)
	if err := os.WriteFile(filepath.Join(sandfsDir, "root", ".ssh", "id_test"), []byte("PRIVATE KEY"), 0o600); err != nil {
		t.Fatal(err)
	}

	_, err = m.SaveAsTemplate(context.Background(), "deny-agent", SaveAsTemplateRequest{TemplateRef: "deny:v1"})
	if err == nil {
		t.Fatal("SaveAsTemplate accepted a rootfs carrying /root/.ssh")
	}
	if !errors.Is(err, ErrCaptureCredentialDenied) {
		t.Fatalf("error is not ErrCaptureCredentialDenied: %v", err)
	}
	if !strings.Contains(err.Error(), "root/.ssh") {
		t.Fatalf("error does not name the denied path: %v", err)
	}
	if m.refFileExists("deny:v1", "overlay") {
		t.Fatal("a template ref was published for a denied save")
	}
}

// TestSaveAsTemplateSkipsPrivateContent pins the private-content policy:
// home/ and workspace/ directory entries survive (the skeleton guarantees
// them) but their contents are never copied, and the live volume's modes are
// not touched by the save.
func TestSaveAsTemplateSkipsPrivateContent(t *testing.T) {
	templatesDir := t.TempDir()
	overlayBase := t.TempDir()
	m, err := NewManager(Config{
		TemplatesDir:  templatesDir,
		OverlayBase:   overlayBase,
		ResolveVolume: legacyResolver(overlayBase),
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	sandfsDir := filepath.Join(overlayBase, "private-agent")
	if err := os.MkdirAll(filepath.Join(sandfsDir, "home", "agent", ".ssh"), 0o755); err != nil {
		t.Fatal(err)
	}
	createMockRootfs(t, sandfsDir)
	// Stock empty credential dir: must not deny the save.
	if err := os.MkdirAll(filepath.Join(sandfsDir, "etc", "ssl", "private"), 0o710); err != nil {
		t.Fatal(err)
	}
	homeKey := filepath.Join(sandfsDir, "home", "agent", ".ssh", "id_ed25519")
	if err := os.WriteFile(homeKey, []byte("PRIVATE KEY"), 0o600); err != nil {
		t.Fatal(err)
	}
	wsSecret := filepath.Join(sandfsDir, "workspace", "private.txt")
	if err := os.WriteFile(wsSecret, []byte("tenant data"), 0o600); err != nil {
		t.Fatal(err)
	}

	resp, err := m.SaveAsTemplate(context.Background(), "private-agent", SaveAsTemplateRequest{TemplateRef: "private:v1"})
	if err != nil {
		t.Fatalf("SaveAsTemplate: %v", err)
	}

	// The skeleton directories exist in the layer; their private contents do not.
	for _, d := range []string{"workspace", "home", "home/agent"} {
		info, err := os.Stat(filepath.Join(resp.Path, d))
		if err != nil || !info.IsDir() {
			t.Fatalf("saved layer is missing skeleton dir %s: %v", d, err)
		}
	}
	for _, p := range []string{"home/agent/.ssh", "workspace/private.txt"} {
		if _, err := os.Lstat(filepath.Join(resp.Path, p)); !os.IsNotExist(err) {
			t.Fatalf("private content %s leaked into the template (err=%v)", p, err)
		}
	}
	// The live sandbox's private modes are untouched.
	for _, p := range []string{homeKey, wsSecret} {
		info, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Mode().Perm(); got != 0o600 {
			t.Fatalf("live mode changed for %s: %o", p, got)
		}
	}
}

// TestManager_SaveAsTemplateHealsAbortedRun pins the aborted-save heal: a
// target directory whose ref file is MISSING is a crashed previous run (the
// ref is written LAST on success), so a retry must wipe and redo instead of
// wedging on "template already exists" — the storage-plane retry loop treats
// that as a final business error, and without the heal a half-copied
// directory would block the template name until manual cleanup.
func TestManager_SaveAsTemplateHealsAbortedRun(t *testing.T) {
	templatesDir := t.TempDir()
	overlayBase := t.TempDir()
	cfg := Config{
		TemplatesDir:  templatesDir,
		OverlayBase:   overlayBase,
		ResolveVolume: legacyResolver(overlayBase),
	}
	m, err := NewManager(cfg)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	sandfsDir := filepath.Join(overlayBase, "agent-x")
	if err := os.MkdirAll(sandfsDir, 0755); err != nil {
		t.Fatal(err)
	}
	createMockRootfs(t, sandfsDir)
	if err := os.WriteFile(filepath.Join(sandfsDir, "real-content.txt"), []byte("real"), 0644); err != nil {
		t.Fatal(err)
	}

	// Simulate the aborted run: the target layer directory exists (partial
	// copy), but the ref file was never written.
	partial := filepath.Join(templatesDir, "layers", "local-healed-v1")
	if err := os.MkdirAll(partial, 0755); err != nil {
		t.Fatal(err)
	}
	// A real aborted run leaves the save-staging marker (the heal
	// only wipes sandfs-created dirs).
	if err := os.WriteFile(filepath.Join(partial, ".save-staging"), []byte("save in progress\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(partial, "half-copied.bin"), []byte("junk"), 0644); err != nil {
		t.Fatal(err)
	}

	resp, err := m.SaveAsTemplate(context.Background(), "agent-x", SaveAsTemplateRequest{TemplateRef: "healed:v1"})
	if err != nil {
		t.Fatalf("SaveAsTemplate must heal the aborted run, got: %v", err)
	}
	// The healed layer carries the real content, not the partial junk.
	if _, err := os.Stat(filepath.Join(resp.Path, "real-content.txt")); err != nil {
		t.Errorf("healed template missing the real content: %v", err)
	}
	if _, err := os.Stat(filepath.Join(resp.Path, "half-copied.bin")); !os.IsNotExist(err) {
		t.Errorf("partial-run junk survived the heal: %v", err)
	}
	if _, err := m.GetTemplate("healed:v1", "overlay"); err != nil {
		t.Errorf("healed template not registered: %v", err)
	}

	// A COMPLETE save (ref present) must still refuse: that is a real
	// duplicate, not an aborted run.
	if _, err := m.SaveAsTemplate(context.Background(), "agent-x", SaveAsTemplateRequest{TemplateRef: "healed:v1"}); err == nil {
		t.Error("re-saving over a completed template must refuse (already exists)")
	}
}

// TestManager_SaveAsTemplateRejectsOverlay tests that overlay SandFS cannot be saved.
func TestManager_SaveAsTemplateRejectsOverlay(t *testing.T) {
	templatesDir := t.TempDir()
	overlayBase := t.TempDir()

	cfg := Config{
		TemplatesDir: templatesDir,
		OverlayBase:  overlayBase,
	}
	m, err := NewManager(cfg)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	// Create a fake overlay SandFS directory with .template marker
	sandfsDir := filepath.Join(overlayBase, "overlay-sandfs-1")
	if err := os.MkdirAll(sandfsDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sandfsDir, ".template"), []byte("base:v1"), 0644); err != nil {
		t.Fatal(err)
	}

	// SaveAsTemplate should reject overlay SandFS
	_, err = m.SaveAsTemplate(context.Background(), "overlay-sandfs-1", SaveAsTemplateRequest{
		TemplateRef: "should:v1",
	})
	if err == nil {
		t.Fatal("expected error when saving overlay SandFS as template")
	}
}

// TestManager_HasOCIRegistry tests the HasOCIRegistry method.
func TestManager_HasOCIRegistry(t *testing.T) {
	templatesDir := t.TempDir()
	overlayBase := t.TempDir()

	// Without OCI registry
	cfg := Config{
		TemplatesDir: templatesDir,
		OverlayBase:  overlayBase,
	}
	m, err := NewManager(cfg)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	if m.HasOCIRegistry() {
		t.Error("HasOCIRegistry should be false without registry config")
	}

	// With OCI registry (will fail to connect, but config is set)
	cfg2 := Config{
		Registry:     "localhost:5000/test",
		TemplatesDir: t.TempDir(),
		OverlayBase:  overlayBase,
	}
	m2, err := NewManager(cfg2)
	if err != nil {
		t.Fatalf("NewManager with registry: %v", err)
	}
	if !m2.HasOCIRegistry() {
		t.Error("HasOCIRegistry should be true with registry config")
	}
}

// TestManager_RefFilenameWithMode tests the ref filename format with mode suffix.
func TestManager_RefFilenameWithMode(t *testing.T) {
	templatesDir := t.TempDir()
	overlayBase := t.TempDir()

	cfg := Config{
		TemplatesDir: templatesDir,
		OverlayBase:  overlayBase,
	}
	m, err := NewManager(cfg)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	localDir := t.TempDir()
	createMockRootfs(t, localDir)

	// Register flat template
	if err := m.RegisterFlatTemplate("myapp:v2", localDir); err != nil {
		t.Fatalf("RegisterFlatTemplate: %v", err)
	}

	// Verify the ref file has .flat.json suffix
	expected := filepath.Join(templatesDir, "refs", "myapp_v2.flat.json")
	if _, err := os.Stat(expected); os.IsNotExist(err) {
		t.Errorf("Expected ref file %s not found", expected)
	}

	// Register overlay template with same name
	if err := m.RegisterLocalTemplate("myapp:v2", localDir); err != nil {
		t.Fatalf("RegisterLocalTemplate: %v", err)
	}

	// Verify the overlay ref file has .overlay.json suffix
	expectedOverlay := filepath.Join(templatesDir, "refs", "myapp_v2.overlay.json")
	if _, err := os.Stat(expectedOverlay); os.IsNotExist(err) {
		t.Errorf("Expected overlay ref file %s not found", expectedOverlay)
	}

	// Both should still exist
	if _, err := os.Stat(expected); os.IsNotExist(err) {
		t.Error("Flat ref file disappeared after overlay registration")
	}
}

// TestRefToFilename tests the ref filename sanitization.
func TestRefToFilename(t *testing.T) {
	tests := []struct {
		input    string
		expected string
	}{
		{"sqlite:v1", "sqlite_v1"},
		{"mysql:v2", "mysql_v2"},
		{"simple", "simple"},
		{"a:b:c", "a_b_c"},
	}
	for _, tt := range tests {
		got := sandfs.RefToFilename(tt.input)
		if got != tt.expected {
			t.Errorf("sandfs.RefToFilename(%q) = %q, want %q", tt.input, got, tt.expected)
		}
	}
}

// TestFilenameToRef tests the filename-to-ref conversion.
func TestFilenameToRef(t *testing.T) {
	tests := []struct {
		input    string
		expected string
	}{
		{"sqlite_v1", "sqlite:v1"},
		{"mysql_v2", "mysql:v2"},
		{"simple", "simple"},
		{"ubuntu_24.04", "ubuntu:24.04"},
		{"my_app_v1", "my_app:v1"},
	}
	for _, tt := range tests {
		got := filenameToRef(tt.input)
		if got != tt.expected {
			t.Errorf("filenameToRef(%q) = %q, want %q", tt.input, got, tt.expected)
		}
	}
}

// TestAuthConfig_ToClient tests authentication configuration. The credential
// axis (basic / bearer / anonymous) and the TLS axis (mTLS pair, CA) are
// independent — combinations must configure BOTH.
func TestAuthConfig_ToClient(t *testing.T) {
	certPath, keyPath := generateTestCert(t)
	tests := []struct {
		name    string
		config  AuthConfig
		wantTLS bool // expect a custom http.Client (cert/key/ca configured)
	}{
		{
			name: "username/password",
			config: AuthConfig{
				Username: "testuser",
				Password: "testpass",
			},
		},
		{
			name: "bearer token",
			config: AuthConfig{
				Token: "test-token-12345",
			},
		},
		{
			name:   "anonymous",
			config: AuthConfig{},
		},
		{
			// The Harbor shape: basic auth over TLS with a private CA — the
			// credential AND the TLS transport must both be configured.
			name: "username/password + CA",
			config: AuthConfig{
				Username: "testuser",
				Password: "testpass",
				CAFile:   certPath,
			},
			wantTLS: true,
		},
		{
			name: "bearer token + mTLS",
			config: AuthConfig{
				Token:    "test-token-12345",
				CertFile: certPath,
				KeyFile:  keyPath,
			},
			wantTLS: true,
		},
		{
			name:    "CA-only (server verification, no client cert)",
			config:  AuthConfig{CAFile: certPath},
			wantTLS: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client, err := tt.config.toClient()
			if err != nil {
				t.Fatalf("toClient: %v", err)
			}
			if client == nil {
				t.Fatal("Client is nil")
			}
			if (client.Client != nil) != tt.wantTLS {
				t.Errorf("custom http.Client configured = %v, want %v", client.Client != nil, tt.wantTLS)
			}
			if client.Credential == nil {
				t.Fatal("Credential func must always be set")
			}
			// The credential must still be the configured one when TLS is added.
			cred, err := client.Credential(context.Background(), "example.com")
			if err != nil {
				t.Fatalf("Credential: %v", err)
			}
			switch {
			case tt.config.Username != "":
				if cred.Username != tt.config.Username || cred.Password != tt.config.Password {
					t.Errorf("credential = %q/%q, want %q/%q", cred.Username, cred.Password, tt.config.Username, tt.config.Password)
				}
			case tt.config.Token != "":
				if cred.AccessToken != tt.config.Token {
					t.Errorf("access token = %q, want %q", cred.AccessToken, tt.config.Token)
				}
			default:
				if cred.Username != "" || cred.AccessToken != "" {
					t.Errorf("expected anonymous credential, got %+v", cred)
				}
			}
		})
	}
}

// Helper functions

func createMockTemplate(t *testing.T, dir, name, version string) {
	t.Helper()

	// Create template.json
	templateJSON := `{
		"name": "` + name + `",
		"version": "` + version + `",
		"description": "Test template",
		"workspace_path": "/workspace"
	}`

	if err := os.WriteFile(filepath.Join(dir, "template.json"), []byte(templateJSON), 0644); err != nil {
		t.Fatal(err)
	}

	// Create some directories
	for _, subdir := range []string{"bin", "etc", "workspace"} {
		if err := os.MkdirAll(filepath.Join(dir, subdir), 0755); err != nil {
			t.Fatal(err)
		}
	}
}

func createMockRootfs(t *testing.T, dir string) {
	t.Helper()

	// Create a minimal rootfs structure
	for _, subdir := range []string{"bin", "etc", "usr", "workspace"} {
		if err := os.MkdirAll(filepath.Join(dir, subdir), 0755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "test.txt"), []byte("test content"), 0644); err != nil {
		t.Fatal(err)
	}
}

func createMockRootfsWithFiles(t *testing.T, dir string, fileCount int) {
	t.Helper()

	// Create a minimal rootfs structure
	for _, subdir := range []string{"bin", "etc", "usr", "workspace"} {
		if err := os.MkdirAll(filepath.Join(dir, subdir), 0755); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < fileCount; i++ {
		content := fmt.Sprintf("file content %d", i)
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("file-%d.txt", i)), []byte(content), 0644); err != nil {
			t.Fatal(err)
		}
	}
}

// createMockOCILayer creates an OCI-style layer under layers/sha256-<digest>/.
// Returns the short digest (first 16 chars of sha256 hex).
func createMockOCILayer(t *testing.T, templatesDir, name string) string {
	t.Helper()

	// Create tar.gz content
	var buf bytes.Buffer
	gzw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gzw)

	content := fmt.Sprintf("layer content for %s", name)
	hdr := &tar.Header{
		Name: name + ".txt",
		Mode: 0644,
		Size: int64(len(content)),
	}
	if err := tw.WriteHeader(hdr); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write([]byte(content)); err != nil {
		t.Fatal(err)
	}
	tw.Close()
	gzw.Close()

	// Calculate digest
	hash := sha256.Sum256(buf.Bytes())
	digest := hex.EncodeToString(hash[:])
	shortDigest := "sha256-" + digest[:16]

	// Create layer directory
	layerPath := filepath.Join(templatesDir, "layers", shortDigest)
	if err := os.MkdirAll(layerPath, 0755); err != nil {
		t.Fatal(err)
	}

	// Extract the tar.gz to the layer directory
	if err := extractTarGz(bytes.NewReader(buf.Bytes()), layerPath); err != nil {
		t.Fatal(err)
	}

	return shortDigest
}

func extractTarGz(r io.Reader, dest string) error {
	gzr, err := gzip.NewReader(r)
	if err != nil {
		return err
	}
	defer gzr.Close()

	tr := tar.NewReader(gzr)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}

		target := filepath.Join(dest, hdr.Name)

		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, os.FileMode(hdr.Mode)); err != nil {
				return err
			}
		case tar.TypeReg:
			if err := os.MkdirAll(filepath.Dir(target), 0755); err != nil {
				return err
			}
			f, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY, os.FileMode(hdr.Mode))
			if err != nil {
				return err
			}
			if _, err := io.Copy(f, tr); err != nil {
				f.Close()
				return err
			}
			f.Close()
		}
	}
	return nil
}

func verifyTarGzContains(archivePath, filename string) error {
	f, err := os.Open(archivePath)
	if err != nil {
		return err
	}
	defer f.Close()

	gzr, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	defer gzr.Close()

	tr := tar.NewReader(gzr)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		if hdr.Name == filename {
			return nil
		}
	}

	return fmt.Errorf("file %s not found in archive", filename)
}

// TestManager_LazyRescanNoRestart pins the no-restart discovery contract: a
// template directory dropped into a scan root AFTER the manager started must
// be found by the next reader (list, LoadRefEntry, GetTemplate) — discovery
// walks re-run lazily on reader misses, never requiring a gateway restart.
func TestManager_LazyRescanNoRestart(t *testing.T) {
	templatesDir := t.TempDir()
	overlayBase := t.TempDir()
	flatDir := t.TempDir()

	// Startup state: one flat template, no overlay templates.
	startFlat := filepath.Join(flatDir, "ubuntu", "24.04")
	if err := os.MkdirAll(startFlat, 0755); err != nil {
		t.Fatal(err)
	}
	createMockRootfs(t, startFlat)

	m, err := NewManager(Config{TemplatesDir: templatesDir, OverlayBase: overlayBase, ResolveVolume: legacyResolver(overlayBase)})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	if err := m.ScanFlatTemplates(flatDir); err != nil {
		t.Fatalf("ScanFlatTemplates: %v", err)
	}

	// After startup: drop a new flat template dir AND a new overlay source
	// dir into their scan roots — simulating an operator (or a peer gateway
	// on shared storage) adding templates without restarting this gateway.
	newFlat := filepath.Join(flatDir, "alpine", "3.20")
	if err := os.MkdirAll(newFlat, 0755); err != nil {
		t.Fatal(err)
	}
	createMockRootfs(t, newFlat)
	newOverlay := filepath.Join(templatesDir, "sqlite", "v2")
	if err := os.MkdirAll(newOverlay, 0755); err != nil {
		t.Fatal(err)
	}
	createMockRootfs(t, newOverlay)

	// Listing discovers both without any restart.
	refs := m.ListLocalTemplates()
	got := map[string]bool{}
	for _, r := range refs {
		got[r] = true
	}
	for _, want := range []string{"ubuntu:24.04", "alpine:3.20", "sqlite:v2"} {
		if !got[want] {
			t.Errorf("ListLocalTemplates missing %q after post-startup drop: %v", want, refs)
		}
	}

	// Create-path lookup discovers the flat template and resolves its layer
	// to the dropped directory (absolute path in the ref file).
	entry, err := m.LoadRefEntry("alpine:3.20", "flat")
	if err != nil {
		t.Fatalf("LoadRefEntry alpine:3.20 flat: %v", err)
	}
	if entry.GetMode() != "flat" || len(entry.Layers) != 1 || entry.Layers[0] != newFlat {
		t.Errorf("alpine:3.20 ref = %+v, want mode=flat layers=[%s]", entry, newFlat)
	}

	// Same for the overlay source dir (mode overlay, absolute path).
	overlayEntry, err := m.LoadRefEntry("sqlite:v2", "overlay")
	if err != nil {
		t.Fatalf("LoadRefEntry sqlite:v2 overlay: %v", err)
	}
	if len(overlayEntry.Layers) != 1 || overlayEntry.Layers[0] != newOverlay {
		t.Errorf("sqlite:v2 ref layers = %v, want [%s]", overlayEntry.Layers, newOverlay)
	}
	if _, err := m.GetTemplate("sqlite:v2", "overlay"); err != nil {
		t.Errorf("GetTemplate sqlite:v2 overlay: %v", err)
	}

	// Sanity: a genuinely unknown ref still fails after the rescan attempt.
	if _, err := m.LoadRefEntry("nosuch:v9", "flat"); err == nil {
		t.Error("LoadRefEntry nosuch:v9 flat: expected error, got nil")
	}
}

// TestManager_RescanConcurrent exercises concurrent readers hitting the lazy
// rescan path at once (plus a concurrent scan registration) — the walks are
// serialized and ref writes are atomic, so this must be race-clean.
func TestManager_RescanConcurrent(t *testing.T) {
	templatesDir := t.TempDir()
	overlayBase := t.TempDir()
	flatDir := t.TempDir()

	m, err := NewManager(Config{TemplatesDir: templatesDir, OverlayBase: overlayBase, ResolveVolume: legacyResolver(overlayBase)})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	done := make(chan struct{})
	for i := 0; i < 8; i++ {
		go func() {
			defer func() { done <- struct{}{} }()
			for j := 0; j < 20; j++ {
				_, _ = m.LoadRefEntry("ghost:v1", "flat") // always misses → rescan each time
				_ = m.ListLocalTemplates()
			}
		}()
	}
	// Meanwhile a template appears mid-rescan-storm.
	newFlat := filepath.Join(flatDir, "late", "v1")
	if err := os.MkdirAll(newFlat, 0755); err != nil {
		t.Fatal(err)
	}
	createMockRootfs(t, newFlat)
	if err := m.ScanFlatTemplates(flatDir); err != nil {
		t.Fatalf("ScanFlatTemplates: %v", err)
	}

	for i := 0; i < 8; i++ {
		<-done
	}

	// The storm registered the flat root; a final lookup must find it.
	if _, err := m.LoadRefEntry("late:v1", "flat"); err != nil {
		t.Errorf("LoadRefEntry late:v1 flat after concurrent rescans: %v", err)
	}
}

// TestManager_RescanNeverRewritesExistingRef pins the discovery trust rule:
// the lazy rescan (which makes new template directories usable without a
// restart) must only CREATE ref files — an existing ref is the authoritative
// record and is never "healed" by a later walk. Otherwise a tampered refs
// file (e.g. layers:["/etc"] host-path injection) would be silently
// regenerated back to a legal state before the sandlot's mount-time layer
// validation ever sees it (e2e overlayfs-isolation 8.1).
func TestManager_RescanNeverRewritesExistingRef(t *testing.T) {
	templatesDir := t.TempDir()
	overlayBase := t.TempDir()

	// evil/v1 exists as a directory; the startup scan registers it.
	evilDir := filepath.Join(templatesDir, "evil", "v1")
	if err := os.MkdirAll(evilDir, 0755); err != nil {
		t.Fatal(err)
	}
	createMockRootfs(t, evilDir)

	m, err := NewManager(Config{TemplatesDir: templatesDir, OverlayBase: overlayBase, ResolveVolume: legacyResolver(overlayBase)})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	refFile := filepath.Join(m.refsDir(), "evil_v1.overlay.json")
	if _, err := os.Stat(refFile); err != nil {
		t.Fatalf("startup scan did not register evil:v1: %v", err)
	}

	// Tamper the ref exactly like the e2e does: valid JSON, hostile layer.
	tampered := `{"name":"evil","version":"v1","mode":"overlay","layers":["/etc"]}`
	if err := os.WriteFile(refFile, []byte(tampered), 0644); err != nil {
		t.Fatal(err)
	}

	// A brand-new template directory elsewhere in the scan root plus a
	// reader miss trigger the lazy rescan — the new template MUST be
	// discovered (the no-restart feature) while the tampered ref MUST be
	// left byte-identical (the trust boundary).
	newDir := filepath.Join(templatesDir, "alpine", "3.20")
	if err := os.MkdirAll(newDir, 0755); err != nil {
		t.Fatal(err)
	}
	createMockRootfs(t, newDir)
	if _, err := m.LoadRefEntry("alpine:3.20", "overlay"); err != nil {
		t.Fatalf("lazy rescan did not discover the new template: %v", err)
	}

	got, err := os.ReadFile(refFile)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != tampered {
		t.Fatalf("rescan rewrote the existing ref — discovery must be create-only.\n got: %s", string(got))
	}

	// RegisterLocalTemplate/RegisterFlatTemplate are no-ops for existing
	// refs, and still register absent ones.
	if err := m.RegisterLocalTemplate("evil:v1", evilDir); err != nil {
		t.Fatalf("re-register should be an idempotent no-op: %v", err)
	}
	got, _ = os.ReadFile(refFile)
	if string(got) != tampered {
		t.Fatalf("explicit discovery re-registration rewrote the ref")
	}
}

// TestManager_DeletedTemplateReflectsReality pins the deletion half of the
// lifecycle contract: refs are durable records (never pruned by discovery),
// but every READ surface reflects actual existence — a template directory
// deleted after registration disappears from the listing, creation would
// fail fast, and re-creating the directory at the same path restores the
// template instantly (the kept ref is reused, still no restart).
func TestManager_DeletedTemplateReflectsReality(t *testing.T) {
	templatesDir := t.TempDir()
	overlayBase := t.TempDir()

	dir := filepath.Join(templatesDir, "gone", "v1")
	if err := os.MkdirAll(dir, 0755); err != nil {
		t.Fatal(err)
	}
	createMockRootfs(t, dir)

	m, err := NewManager(Config{TemplatesDir: templatesDir, OverlayBase: overlayBase, ResolveVolume: legacyResolver(overlayBase)})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	if !contains(m.ListLocalTemplates(), "gone:v1") {
		t.Fatalf("registered template missing from list: %v", m.ListLocalTemplates())
	}
	entry, err := m.LoadRefEntry("gone:v1", "overlay")
	if err != nil || !m.RefEntryExists(entry) {
		t.Fatalf("RefEntryExists should hold while the directory exists")
	}

	// Delete the backing directory; the ref file stays (durable record).
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	if contains(m.ListLocalTemplates(), "gone:v1") {
		t.Fatalf("ghost template still listed after its directory was deleted")
	}
	if fresh, _ := m.LoadRefEntry("gone:v1", "overlay"); m.RefEntryExists(fresh) {
		t.Fatalf("RefEntryExists should be false for a deleted template")
	}
	if _, err := os.Stat(filepath.Join(m.refsDir(), "gone_v1.overlay.json")); err != nil {
		t.Fatalf("ref file must survive deletion (durable record): %v", err)
	}

	// Re-create the directory at the same path: the template returns via the
	// kept ref — no restart, no re-registration.
	if err := os.MkdirAll(dir, 0755); err != nil {
		t.Fatal(err)
	}
	createMockRootfs(t, dir)
	if !contains(m.ListLocalTemplates(), "gone:v1") {
		t.Fatalf("re-created template not listed via its kept ref: %v", m.ListLocalTemplates())
	}

	// OCI-backed flat refs have nothing local to stat — they always count as
	// existing (the ref is the record; blobs re-stream at creation).
	if err := os.MkdirAll(filepath.Join(m.refsDir()), 0755); err != nil {
		t.Fatal(err)
	}
	ociRef := `{"name":"remote","version":"v1","mode":"flat","oci_layers":[{"digest":"sha256:aaaaaaaa","size":1}]}`
	if err := os.WriteFile(filepath.Join(m.refsDir(), "remote_v1.flat.json"), []byte(ociRef), 0644); err != nil {
		t.Fatal(err)
	}
	if !contains(m.ListLocalTemplates(), "remote:v1") {
		t.Fatalf("OCI-backed ref should be listed regardless of local dirs: %v", m.ListLocalTemplates())
	}
}

func contains(list []string, want string) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}

// legacyResolver is the identity resolver the fixtures use: their volumes live
// at <overlayBase>/<id>, so resolving means joining. Production injects the
// seed-aware resolver instead (see sandlot/provision/volname).
func legacyResolver(overlayBase string) func(string) (string, error) {
	return func(id string) (string, error) {
		return filepath.Join(overlayBase, id), nil
	}
}

// Template completeness: every template must carry the directories the warden mounts
// into — an overlay template's merged root is read-only, so a missing one
// cannot be created at attach time and degrades silently (busybox fallback,
// no resolv.conf). The guarantee lives at template BUILD/IMPORT time.
func TestEnsureTemplateSkeleton(t *testing.T) {
	dir := t.TempDir()
	// A template that already has some entries keeps them untouched.
	if err := os.MkdirAll(filepath.Join(dir, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(dir, "bin", "busybox")
	if err := os.WriteFile(marker, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}

	created, err := ensureTemplateSkeleton(dir)
	if err != nil {
		t.Fatalf("ensureTemplateSkeleton: %v", err)
	}
	if len(created) == 0 {
		t.Fatalf("expected missing skeleton dirs to be created, got none")
	}
	for _, name := range templateSkeletonDirs {
		info, err := os.Stat(filepath.Join(dir, name))
		if err != nil || !info.IsDir() {
			t.Fatalf("skeleton dir %q missing after ensure (err=%v)", name, err)
		}
	}
	if b, err := os.ReadFile(marker); err != nil || string(b) != "x" {
		t.Fatalf("existing template content must be preserved (err=%v content=%q)", err, b)
	}
	// Idempotent: second call creates nothing.
	if created2, err := ensureTemplateSkeleton(dir); err != nil || len(created2) != 0 {
		t.Fatalf("second ensure must be a no-op, got created=%v err=%v", created2, err)
	}
	// A file where a directory belongs is a template defect, not silently ok.
	if err := os.Remove(filepath.Join(dir, "proc")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "proc"), []byte("not a dir"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ensureTemplateSkeleton(dir); err == nil {
		t.Fatalf("a non-directory at a skeleton name must be reported")
	}
}

// The stock-image shape: an OCI image carries an empty home/ and nothing
// under it, while the overlay attach binds the volume's home/ onto
// <rootfs>/home/agent (the warden sets HOME=/home/agent on every exec in
// both modes). ensureTemplateSkeleton must add the nested entry, report it,
// and refuse it when something else already sits there.
func TestEnsureTemplateSkeletonCreatesHomeAgent(t *testing.T) {
	dir := t.TempDir()
	for _, d := range []string{"bin", "etc", "dev", "proc", "workspace", "home"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	created, err := ensureTemplateSkeleton(dir)
	if err != nil {
		t.Fatalf("ensureTemplateSkeleton: %v", err)
	}
	if len(created) != 1 || created[0] != "home/agent" {
		t.Fatalf("want exactly home/agent created, got %v", created)
	}
	info, err := os.Lstat(filepath.Join(dir, "home", "agent"))
	if err != nil || !info.IsDir() {
		t.Fatalf("home/agent missing after ensure (err=%v)", err)
	}
	if created2, err := ensureTemplateSkeleton(dir); err != nil || len(created2) != 0 {
		t.Fatalf("second ensure must be a no-op, got created=%v err=%v", created2, err)
	}

	// A regular file at home/agent is a defect the import paths cannot heal
	// (MkdirAll over an existing file fails) — reported, never replaced.
	if err := os.RemoveAll(filepath.Join(dir, "home", "agent")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "home", "agent"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ensureTemplateSkeleton(dir); err == nil {
		t.Fatalf("a non-directory at home/agent must be reported")
	}
}

// This file adds coverage-focused unit tests for the gateway/template package.
// It targets the 0% and <50% functions in manager.go: ref storage helpers,
// the scan/register family and SaveAsTemplate error paths, plus
// auth/pack/extract helpers, and the validation logic. Filesystem-based tests
// use t.TempDir (auto-cleaned); mount-based tests rely on the test running as
// root (the CI environment does) and otherwise skip.

// -----------------------------------------------------------------------------
// RefEntry.GetMode
// -----------------------------------------------------------------------------

// TestGetMode verifies that an empty Mode defaults to "overlay" (backward
// compatibility with pre-mode ref files), while explicit modes pass through.
func TestGetMode(t *testing.T) {
	cases := []struct {
		name string
		mode string
		want string
	}{
		{"empty defaults to overlay", "", "overlay"},
		{"flat", "flat", "flat"},
		{"overlay", "overlay", "overlay"},
		{"unknown passes through", "weird", "weird"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := RefEntry{Mode: c.mode}
			if got := e.GetMode(); got != c.want {
				t.Errorf("GetMode() = %q, want %q", got, c.want)
			}
		})
	}
}

// -----------------------------------------------------------------------------
// parseTemplateRef / filenameToRef
// -----------------------------------------------------------------------------

func TestParseTemplateRef(t *testing.T) {
	cases := []struct {
		ref     string
		name    string
		version string
	}{
		{"sqlite:v1", "sqlite", "v1"},
		{"ubuntu:24.04", "ubuntu", "24.04"},
		{"sqlite", "sqlite", "local"}, // unversioned -> "local"
		{"", "", "local"},
		{"a:b:c", "a", "b:c"}, // SplitN(2): only the first colon splits
		{"sqlite:", "sqlite", ""},
		{"my_app:v1", "my_app", "v1"},
	}
	for _, c := range cases {
		t.Run(c.ref, func(t *testing.T) {
			n, v := parseTemplateRef(c.ref)
			if n != c.name || v != c.version {
				t.Errorf("parseTemplateRef(%q) = (%q,%q), want (%q,%q)", c.ref, n, v, c.name, c.version)
			}
		})
	}
}

// TestFilenameToRef_DottedVersions covers the filename -> ref conversion
// including dotted versions, which are the common case (24.04, 3.20, 1.0), and
// complements the basic cases in TestFilenameToRef above.
func TestFilenameToRef_DottedVersions(t *testing.T) {
	cases := []struct {
		base string
		want string
	}{
		{"ubuntu_24.04", "ubuntu:24.04"},
		{"alpine_3.20", "alpine:3.20"},
		{"sqlite_v1", "sqlite:v1"},
		{"simple", "simple"}, // no underscore -> no version
		{"", ""},
		{"my_app_v1", "my_app:v1"}, // last underscore splits (name may contain _)
	}
	for _, c := range cases {
		t.Run(c.base, func(t *testing.T) {
			if got := filenameToRef(c.base); got != c.want {
				t.Errorf("filenameToRef(%q) = %q, want %q", c.base, got, c.want)
			}
		})
	}
}

// TestRefFilenameRoundTrip verifies the round-trip property for refs whose
// version contains no underscore: RefToFilename(ref) -> filenameToRef == ref.
// Underscores inside the version are inherently ambiguous (the last underscore
// is treated as the name/version separator) and are documented here as a known
// limitation rather than asserted.
func TestRefFilenameRoundTrip(t *testing.T) {
	refs := []string{
		"sqlite:v1",
		"ubuntu:24.04",
		"alpine:3.20",
		"my_app:v1", // underscore in NAME is fine (last underscore splits)
		"simple",
	}
	for _, ref := range refs {
		got := filenameToRef(sandfs.RefToFilename(ref))
		if got != ref {
			t.Errorf("round-trip %q -> %q -> %q (not identity)", ref, sandfs.RefToFilename(ref), got)
		}
	}

	// Underscore inside the VERSION does not round-trip: "app:v1_beta" is
	// ambiguous and would be recovered as "app:v1:beta"-ish. This is an
	// accepted limitation of the underscore encoding; assert it so a future
	// change to the encoding is conscious of it.
	ambiguous := "app:v1_beta"
	round := filenameToRef(sandfs.RefToFilename(ambiguous))
	if round == ambiguous {
		t.Fatalf("expected underscore-in-version to be ambiguous; got identity %q", round)
	}
	t.Logf("known ambiguity: %q encodes to %q and decodes to %q", ambiguous, sandfs.RefToFilename(ambiguous), round)
}

// -----------------------------------------------------------------------------
// resolveLayerPath / ResolveLayerPath / TemplatesDir
// -----------------------------------------------------------------------------

func TestResolveLayerPath(t *testing.T) {
	templatesDir := t.TempDir()
	m := &Manager{templatesDir: templatesDir}

	cases := []struct {
		name    string
		layerID string
		want    string
	}{
		{"absolute path returned as-is", "/abs/path/to/layer", "/abs/path/to/layer"},
		{"relative path joined under layers/", "sha256-deadbeef", filepath.Join(templatesDir, "layers", "sha256-deadbeef")},
		{"local- relative layer", "local-sqlite-v1", filepath.Join(templatesDir, "layers", "local-sqlite-v1")},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := m.ResolveLayerPath(c.layerID)
			if got != c.want {
				t.Errorf("ResolveLayerPath(%q) = %q, want %q", c.layerID, got, c.want)
			}
		})
	}
}

// TestManager_TemplatesDir verifies the getter returns the configured root.
func TestManager_TemplatesDir(t *testing.T) {
	templatesDir := t.TempDir()
	m, err := NewManager(Config{TemplatesDir: templatesDir, OverlayBase: t.TempDir(), ResolveVolume: legacyResolver(t.TempDir())})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	if got := m.TemplatesDir(); got != templatesDir {
		t.Errorf("TemplatesDir() = %q, want %q", got, templatesDir)
	}
}

// -----------------------------------------------------------------------------
// ListLocalTemplates (disk scan, mode-suffix stripping, dedup)
// -----------------------------------------------------------------------------

// TestListLocalTemplates_ModeSuffixAndDedup asserts the fixed behavior:
// same-name flat+overlay collapse to one ref, and versions containing '.'
// (e.g. 24.04) are preserved. A legacy (mode-less) ref file is also recovered
// correctly rather than being truncated at the version's dot.
func TestListLocalTemplates_ModeSuffixAndDedup(t *testing.T) {
	templatesDir := t.TempDir()
	m, err := NewManager(Config{TemplatesDir: templatesDir, OverlayBase: t.TempDir(), ResolveVolume: legacyResolver(t.TempDir())})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	refsDir := filepath.Join(templatesDir, "refs")

	writeRef := func(name, body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(refsDir, name), []byte(body), 0644); err != nil {
			t.Fatal(err)
		}
	}

	// Refs must name REAL backing directories: ListLocalTemplates filters
	// ghosts whose layers no longer exist (RefEntryExists), so the fixtures
	// point at directories created here.
	// Outside templatesDir: the lazy rescan walks the scan roots, and a
	// directory planted there would be discovered as a template itself.
	realDir := filepath.Join(t.TempDir(), "fixture-rootfs")
	if err := os.MkdirAll(realDir, 0755); err != nil {
		t.Fatal(err)
	}
	// Same-name flat + overlay must collapse to a single ref entry.
	writeRef("ubuntu_24.04.flat.json", fmt.Sprintf(`{"name":"ubuntu","version":"24.04","mode":"flat","layers":[%q]}`, realDir))
	writeRef("ubuntu_24.04.overlay.json", fmt.Sprintf(`{"name":"ubuntu","version":"24.04","mode":"overlay","layers":[%q]}`, realDir))
	// Legacy (no mode suffix) with a dotted version must not be truncated.
	writeRef("debian_11.5.json", fmt.Sprintf(`{"name":"debian","version":"11.5","layers":[%q]}`, realDir))
	// Non-json files and directories must be ignored.
	writeRef("README", "ignore me")
	if err := os.MkdirAll(filepath.Join(refsDir, "subdir.json"), 0755); err != nil {
		t.Fatal(err)
	}

	got := m.ListLocalTemplates()
	want := map[string]bool{"ubuntu:24.04": true, "debian:11.5": true}
	if len(got) != len(want) {
		t.Fatalf("ListLocalTemplates = %v, want %d unique refs", got, len(want))
	}
	for _, r := range got {
		if !want[r] {
			t.Errorf("unexpected ref %q in %v", r, got)
		}
	}
	// ubuntu:24.04 must appear exactly once despite two mode files.
	count := 0
	for _, r := range got {
		if r == "ubuntu:24.04" {
			count++
		}
	}
	if count != 1 {
		t.Errorf("ubuntu:24.04 appeared %d times, want 1 (flat+overlay dedup)", count)
	}
}

// TestListLocalTemplates_Empty asserts an empty refs/ dir yields nil/empty
// rather than erroring.
func TestListLocalTemplates_Empty(t *testing.T) {
	m, err := NewManager(Config{TemplatesDir: t.TempDir(), OverlayBase: t.TempDir(), ResolveVolume: legacyResolver(t.TempDir())})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	if got := m.ListLocalTemplates(); len(got) != 0 {
		t.Errorf("empty refs dir: got %v, want empty", got)
	}
}

// -----------------------------------------------------------------------------
// RegisterLocalTemplate / RegisterFlatTemplate (error paths + path resolution)
// -----------------------------------------------------------------------------

func TestRegisterLocalTemplate_Errors(t *testing.T) {
	m, err := NewManager(Config{TemplatesDir: t.TempDir(), OverlayBase: t.TempDir(), ResolveVolume: legacyResolver(t.TempDir())})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	t.Run("nonexistent directory", func(t *testing.T) {
		if err := m.RegisterLocalTemplate("x:v1", filepath.Join(t.TempDir(), "nope")); err == nil {
			t.Error("expected error for nonexistent dir")
		}
	})
	t.Run("path is a file not a directory", func(t *testing.T) {
		f := filepath.Join(t.TempDir(), "file")
		if err := os.WriteFile(f, []byte("x"), 0644); err != nil {
			t.Fatal(err)
		}
		if err := m.RegisterLocalTemplate("x:v1", f); err == nil {
			t.Error("expected error when path is a file")
		}
	})
	t.Run("relative path is resolved to absolute", func(t *testing.T) {
		// Use a relative path; RegisterLocalTemplate must Abs() it before stat
		// and store the absolute path in the ref file.
		base := t.TempDir()
		rel, err := filepath.Rel(mustCwd(t), base)
		if err != nil {
			t.Skipf("cannot make relative path: %v", err)
		}
		if err := m.RegisterLocalTemplate("rel:v1", rel); err != nil {
			t.Fatalf("RegisterLocalTemplate relative: %v", err)
		}
		ref, err := m.LoadRefEntry("rel:v1", "overlay")
		if err != nil {
			t.Fatalf("LoadRefEntry: %v", err)
		}
		abs, _ := filepath.Abs(base)
		if len(ref.Layers) != 1 || ref.Layers[0] != abs {
			t.Errorf("stored layer = %v, want absolute %q", ref.Layers, abs)
		}
	})
}

func TestRegisterFlatTemplate_Errors(t *testing.T) {
	m, err := NewManager(Config{TemplatesDir: t.TempDir(), OverlayBase: t.TempDir(), ResolveVolume: legacyResolver(t.TempDir())})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	t.Run("nonexistent directory", func(t *testing.T) {
		if err := m.RegisterFlatTemplate("x:v1", filepath.Join(t.TempDir(), "nope")); err == nil {
			t.Error("expected error for nonexistent dir")
		}
	})
	t.Run("path is a file not a directory", func(t *testing.T) {
		f := filepath.Join(t.TempDir(), "file")
		if err := os.WriteFile(f, []byte("x"), 0644); err != nil {
			t.Fatal(err)
		}
		if err := m.RegisterFlatTemplate("x:v1", f); err == nil {
			t.Error("expected error when path is a file")
		}
	})
	t.Run("stores mode=flat", func(t *testing.T) {
		d := t.TempDir()
		createMockRootfs(t, d)
		if err := m.RegisterFlatTemplate("alpine:3.20", d); err != nil {
			t.Fatalf("RegisterFlatTemplate: %v", err)
		}
		ref, err := m.LoadRefEntry("alpine:3.20", "flat")
		if err != nil {
			t.Fatalf("LoadRefEntry flat: %v", err)
		}
		if ref.GetMode() != "flat" {
			t.Errorf("mode = %q, want flat", ref.GetMode())
		}
	})
}

// -----------------------------------------------------------------------------
// ScanLocalTemplates / ScanFlatTemplates (auto-discovery + skip rules)
// -----------------------------------------------------------------------------

// TestScanLocalTemplates_SkipsLayersAndRefs verifies the auto-scan does not
// recurse into the internal layers/ and refs/ directories of the unified
// storage layout.
func TestScanLocalTemplates_SkipsLayersAndRefs(t *testing.T) {
	templatesDir := t.TempDir()

	// Create a layer dir directly under templatesDir/layers that looks like a
	// rootfs; it must NOT be registered as a template.
	sneaky := filepath.Join(templatesDir, "layers", "sha256-sneaky")
	if err := os.MkdirAll(sneaky, 0755); err != nil {
		t.Fatal(err)
	}
	createMockRootfs(t, sneaky)
	// A refs dir with a json file must not be scanned as a template either.
	if err := os.MkdirAll(filepath.Join(templatesDir, "refs"), 0755); err != nil {
		t.Fatal(err)
	}

	// One legitimate versioned template.
	legit := filepath.Join(templatesDir, "sqlite", "v1")
	if err := os.MkdirAll(legit, 0755); err != nil {
		t.Fatal(err)
	}
	createMockRootfs(t, legit)

	m, err := NewManager(Config{TemplatesDir: templatesDir, OverlayBase: t.TempDir(), ResolveVolume: legacyResolver(t.TempDir())})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	// Only sqlite:v1 should be discoverable.
	if _, err := m.GetTemplate("sqlite:v1", "overlay"); err != nil {
		t.Errorf("expected sqlite:v1 to be registered: %v", err)
	}
	// The sneaky layer dir must not have been registered under any ref.
	for _, ref := range m.ListLocalTemplates() {
		if strings.Contains(ref, "sneaky") || strings.Contains(ref, "layers") || strings.Contains(ref, "sha256-sneaky") {
			t.Errorf("internal layers/ leaked into ListLocalTemplates: %q", ref)
		}
	}
}

// TestScanLocalTemplates_FlatRootfs verifies that a top-level directory that is
// itself a rootfs (has bin/etc/usr) is registered as an unversioned overlay
// template (backward-compatible flat-layout detection).
func TestScanLocalTemplates_FlatRootfs(t *testing.T) {
	templatesDir := t.TempDir()
	flatRootfs := filepath.Join(templatesDir, "myrootfs")
	if err := os.MkdirAll(flatRootfs, 0755); err != nil {
		t.Fatal(err)
	}
	createMockRootfs(t, flatRootfs)

	m, err := NewManager(Config{TemplatesDir: templatesDir, OverlayBase: t.TempDir(), ResolveVolume: legacyResolver(t.TempDir())})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	tmpl, err := m.GetTemplate("myrootfs", "overlay")
	if err != nil {
		t.Fatalf("expected myrootfs registered as overlay (version local): %v", err)
	}
	if tmpl.Name != "myrootfs" {
		t.Errorf("name = %q, want myrootfs", tmpl.Name)
	}
}

// TestScanLocalTemplates_NonexistentDir verifies a missing scan target errors.
func TestScanLocalTemplates_NonexistentDir(t *testing.T) {
	m, err := NewManager(Config{TemplatesDir: t.TempDir(), OverlayBase: t.TempDir(), ResolveVolume: legacyResolver(t.TempDir())})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	if err := m.ScanLocalTemplates(filepath.Join(t.TempDir(), "nope")); err == nil {
		t.Error("expected error scanning nonexistent dir")
	}
}

// TestScanFlatTemplates covers the flat-templates scanner: versioned layout,
// flat layout, empty directory, and that all registrations are mode=flat.
func TestScanFlatTemplates(t *testing.T) {
	t.Run("versioned and flat layouts", func(t *testing.T) {
		flatDir := t.TempDir()
		// Versioned: ubuntu/24.04, ubuntu/26.04
		for _, ver := range []string{"24.04", "26.04"} {
			d := filepath.Join(flatDir, "ubuntu", ver)
			if err := os.MkdirAll(d, 0755); err != nil {
				t.Fatal(err)
			}
			createMockRootfs(t, d)
		}
		// Flat: alpine/ is itself a rootfs
		alpine := filepath.Join(flatDir, "alpine")
		if err := os.MkdirAll(alpine, 0755); err != nil {
			t.Fatal(err)
		}
		createMockRootfs(t, alpine)

		m, err := NewManager(Config{TemplatesDir: t.TempDir(), OverlayBase: t.TempDir(), ResolveVolume: legacyResolver(t.TempDir())})
		if err != nil {
			t.Fatalf("NewManager: %v", err)
		}
		if err := m.ScanFlatTemplates(flatDir); err != nil {
			t.Fatalf("ScanFlatTemplates: %v", err)
		}

		// All discovered templates must be flat mode.
		for _, ref := range []string{"ubuntu:24.04", "ubuntu:26.04", "alpine"} {
			entry, err := m.LoadRefEntry(ref, "flat")
			if err != nil {
				t.Errorf("LoadRefEntry(%q, flat): %v", ref, err)
				continue
			}
			if entry.GetMode() != "flat" {
				t.Errorf("ref %q mode = %q, want flat", ref, entry.GetMode())
			}
		}
		// And must NOT be loadable as overlay (no overlay ref file written).
		if _, err := m.LoadRefEntry("ubuntu:24.04", "overlay"); err == nil {
			t.Error("flat-scan template should not have an overlay ref file")
		}
	})

	t.Run("empty directory", func(t *testing.T) {
		m, err := NewManager(Config{TemplatesDir: t.TempDir(), OverlayBase: t.TempDir(), ResolveVolume: legacyResolver(t.TempDir())})
		if err != nil {
			t.Fatalf("NewManager: %v", err)
		}
		if err := m.ScanFlatTemplates(t.TempDir()); err != nil {
			t.Errorf("ScanFlatTemplates on empty dir: unexpected error %v", err)
		}
	})

	t.Run("nonexistent directory errors", func(t *testing.T) {
		m, err := NewManager(Config{TemplatesDir: t.TempDir(), OverlayBase: t.TempDir(), ResolveVolume: legacyResolver(t.TempDir())})
		if err != nil {
			t.Fatalf("NewManager: %v", err)
		}
		if err := m.ScanFlatTemplates(filepath.Join(t.TempDir(), "missing")); err == nil {
			t.Error("expected error scanning missing dir")
		}
	})
}

// TestScanFlatTemplates_NoDoubleScanIntoOverlay verifies that scanning a flat
// templates directory via ScanFlatTemplates does NOT accidentally register the
// same templates as overlay (mode isolation between the two scanners).
func TestScanFlatTemplates_NoDoubleScanIntoOverlay(t *testing.T) {
	flatDir := t.TempDir()
	d := filepath.Join(flatDir, "redis", "v1")
	if err := os.MkdirAll(d, 0755); err != nil {
		t.Fatal(err)
	}
	createMockRootfs(t, d)

	m, err := NewManager(Config{TemplatesDir: t.TempDir(), OverlayBase: t.TempDir(), ResolveVolume: legacyResolver(t.TempDir())})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	if err := m.ScanFlatTemplates(flatDir); err != nil {
		t.Fatalf("ScanFlatTemplates: %v", err)
	}
	if _, err := m.LoadRefEntry("redis:v1", "overlay"); err == nil {
		t.Error("ScanFlatTemplates must not write overlay ref files")
	}
}

// -----------------------------------------------------------------------------
// scanRefs (startup validation, legacy + malformed tolerance)
// -----------------------------------------------------------------------------

// TestScanRefs_TolerantOfBadEntries verifies NewManager does not fail when refs/
// contains malformed JSON, refs pointing at missing layers, non-json files, or
// legacy (mode-less) ref files. Bad entries are silently skipped.
func TestScanRefs_TolerantOfBadEntries(t *testing.T) {
	templatesDir := t.TempDir()
	refsDir := filepath.Join(templatesDir, "refs")
	if err := os.MkdirAll(refsDir, 0755); err != nil {
		t.Fatal(err)
	}
	layersDir := filepath.Join(templatesDir, "layers")
	if err := os.MkdirAll(layersDir, 0755); err != nil {
		t.Fatal(err)
	}

	// A valid layer that exists.
	goodLayer := filepath.Join(layersDir, "local-good-v1")
	if err := os.MkdirAll(goodLayer, 0755); err != nil {
		t.Fatal(err)
	}

	// Malformed JSON -> skipped.
	os.WriteFile(filepath.Join(refsDir, "broken.overlay.json"), []byte("{not json"), 0644)
	// Valid JSON but first layer missing -> skipped.
	os.WriteFile(filepath.Join(refsDir, "ghost.overlay.json"),
		[]byte(`{"name":"ghost","version":"v1","mode":"overlay","layers":["local-missing-v1"]}`), 0644)
	// Non-json file -> skipped.
	os.WriteFile(filepath.Join(refsDir, "notes.txt"), []byte("hi"), 0644)
	// Legacy (mode-less) ref with a valid layer -> tolerated (no crash).
	os.WriteFile(filepath.Join(refsDir, "legacy_v1.json"),
		[]byte(`{"name":"legacy","version":"v1","layers":["local-good-v1"]}`), 0644)
	// A valid mode-suffixed ref with an existing layer -> discoverable.
	os.WriteFile(filepath.Join(refsDir, "good_v1.overlay.json"),
		[]byte(`{"name":"good","version":"v1","mode":"overlay","layers":["local-good-v1"]}`), 0644)

	m, err := NewManager(Config{TemplatesDir: templatesDir, OverlayBase: t.TempDir(), ResolveVolume: legacyResolver(t.TempDir())})
	if err != nil {
		t.Fatalf("NewManager with bad refs: %v", err)
	}

	// good:v1 must be loadable (mode-suffixed, layer present).
	if _, err := m.GetTemplate("good:v1", "overlay"); err != nil {
		t.Errorf("good:v1 should be loadable: %v", err)
	}
	// ghost:v1 was skipped because its layer is missing.
	if _, err := m.GetTemplate("ghost:v1", "overlay"); err == nil {
		t.Error("ghost:v1 should not be loadable (missing layer)")
	}
}

// -----------------------------------------------------------------------------
// SaveAsTemplate (full coverage: success, rejections, content copy)
// -----------------------------------------------------------------------------

func TestSaveAsTemplate_Success(t *testing.T) {
	templatesDir := t.TempDir()
	overlayBase := t.TempDir()
	m, err := NewManager(Config{TemplatesDir: templatesDir, OverlayBase: overlayBase, ResolveVolume: legacyResolver(overlayBase)})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	// A flat SandFS: directory directly under overlayBase, no .template marker.
	sandfsDir := filepath.Join(overlayBase, "flat-sandfs-1")
	if err := os.MkdirAll(sandfsDir, 0755); err != nil {
		t.Fatal(err)
	}
	createMockRootfs(t, sandfsDir)
	if err := os.WriteFile(filepath.Join(sandfsDir, "agent.txt"), []byte("hello"), 0644); err != nil {
		t.Fatal(err)
	}
	// Write a payload > 1KiB so the integer-KiB SizeKB field is non-zero.
	if err := os.WriteFile(filepath.Join(sandfsDir, "payload.bin"), bytes.Repeat([]byte("x"), 2048), 0644); err != nil {
		t.Fatal(err)
	}

	resp, err := m.SaveAsTemplate(context.Background(), "flat-sandfs-1", SaveAsTemplateRequest{
		TemplateRef: "saved:v2",
		Description: "from flat sandfs",
	})
	if err != nil {
		t.Fatalf("SaveAsTemplate: %v", err)
	}
	if resp.TemplateRef != "saved:v2" {
		t.Errorf("TemplateRef = %q", resp.TemplateRef)
	}

	// The saved layer must live under layers/local-<name>-<ver>/.
	expectedLayer := filepath.Join(templatesDir, "layers", "local-saved-v2")
	if resp.Path != expectedLayer {
		t.Errorf("Path = %q, want %q", resp.Path, expectedLayer)
	}
	if _, err := os.Stat(resp.Path); err != nil {
		t.Errorf("saved layer dir missing: %v", err)
	}
	// Content copied through.
	if _, err := os.Stat(filepath.Join(resp.Path, "agent.txt")); err != nil {
		t.Errorf("agent.txt not copied: %v", err)
	}
	if resp.SizeKB <= 0 {
		t.Errorf("SizeKB = %d, want > 0", resp.SizeKB)
	}

	// Ref file must store the RELATIVE layer path (OCI-style) and mode=overlay
	// so the saved template is consumed as an overlay lowerdir.
	entry, err := m.LoadRefEntry("saved:v2", "overlay")
	if err != nil {
		t.Fatalf("LoadRefEntry: %v", err)
	}
	if entry.GetMode() != "overlay" {
		t.Errorf("mode = %q, want overlay", entry.GetMode())
	}
	if len(entry.Layers) != 1 || entry.Layers[0] != "local-saved-v2" {
		t.Errorf("layers = %v, want [local-saved-v2] (relative)", entry.Layers)
	}
	// ResolveLayerPath must expand the relative path back to the absolute dir.
	if got := m.ResolveLayerPath(entry.Layers[0]); got != expectedLayer {
		t.Errorf("ResolveLayerPath = %q, want %q", got, expectedLayer)
	}
	// GetTemplate must see it.
	if _, err := m.GetTemplate("saved:v2", "overlay"); err != nil {
		t.Errorf("GetTemplate: %v", err)
	}
}

// A saved template is consumed as an overlay lowerdir, so anything the copy
// leaves in the layer shows at the merged root of every guest booted from it.
// The volume tree's control files are VOLUME state, not template content:
// the identity stamp would leak the source tenant's sandfs id, generation
// fingerprint and creation time across tenants.
func TestSaveAsTemplate_StripsVolumeControlFiles(t *testing.T) {
	templatesDir := t.TempDir()
	overlayBase := t.TempDir()
	m, err := NewManager(Config{TemplatesDir: templatesDir, OverlayBase: overlayBase, ResolveVolume: legacyResolver(overlayBase)})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	sandfsDir := filepath.Join(overlayBase, "flat-stamped")
	if err := os.MkdirAll(sandfsDir, 0755); err != nil {
		t.Fatal(err)
	}
	createMockRootfs(t, sandfsDir)
	if err := os.WriteFile(filepath.Join(sandfsDir, ".sandfs-id"),
		[]byte("sandfs_id: sandfs-abc123\ngeneration: deadbeef\ncreated_unix: 1700000000\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sandfsDir, ".provisioning"), []byte("provisioning\n"), 0644); err != nil {
		t.Fatal(err)
	}

	resp, err := m.SaveAsTemplate(context.Background(), "flat-stamped", SaveAsTemplateRequest{TemplateRef: "stripped:v1"})
	if err != nil {
		t.Fatalf("SaveAsTemplate: %v", err)
	}
	for _, residue := range []string{".sandfs-id", ".provisioning"} {
		if _, err := os.Stat(filepath.Join(resp.Path, residue)); err == nil {
			t.Errorf("volume control file %s survived into the saved layer — it would appear at every consuming guest's merged root", residue)
		}
	}
	// The source volume keeps its own stamp: stripping is copy-side only.
	if _, err := os.Stat(filepath.Join(sandfsDir, ".sandfs-id")); err != nil {
		t.Errorf("the source volume must keep its stamp: %v", err)
	}
	// Ordinary content still copies through.
	if _, err := os.Stat(filepath.Join(resp.Path, "etc")); err != nil {
		t.Errorf("template content missing: %v", err)
	}
}

func TestSaveAsTemplate_Rejections(t *testing.T) {
	m, err := NewManager(Config{TemplatesDir: t.TempDir(), OverlayBase: t.TempDir(), ResolveVolume: legacyResolver(t.TempDir())})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	t.Run("sandfs not found", func(t *testing.T) {
		_, err := m.SaveAsTemplate(context.Background(), "missing", SaveAsTemplateRequest{TemplateRef: "x:v1"})
		if err == nil || !strings.Contains(err.Error(), "sandfs not found") {
			t.Errorf("expected sandfs-not-found error, got %v", err)
		}
	})
	t.Run("overlay sandfs rejected (.template marker)", func(t *testing.T) {
		overlayBase := t.TempDir()
		m2, err := NewManager(Config{TemplatesDir: t.TempDir(), OverlayBase: overlayBase, ResolveVolume: legacyResolver(overlayBase)})
		if err != nil {
			t.Fatal(err)
		}
		d := filepath.Join(overlayBase, "ov-sandfs")
		if err := os.MkdirAll(d, 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, ".template"), []byte("base:v1"), 0644); err != nil {
			t.Fatal(err)
		}
		_, err = m2.SaveAsTemplate(context.Background(), "ov-sandfs", SaveAsTemplateRequest{TemplateRef: "x:v1"})
		if err == nil || !strings.Contains(err.Error(), "cannot save overlay SandFS") {
			t.Errorf("expected overlay rejection, got %v", err)
		}
	})
	t.Run("unversioned ref rejected", func(t *testing.T) {
		overlayBase := t.TempDir()
		m2, err := NewManager(Config{TemplatesDir: t.TempDir(), OverlayBase: overlayBase, ResolveVolume: legacyResolver(overlayBase)})
		if err != nil {
			t.Fatal(err)
		}
		d := filepath.Join(overlayBase, "f1")
		if err := os.MkdirAll(d, 0755); err != nil {
			t.Fatal(err)
		}
		for _, bad := range []string{"nocolon", "name:local"} {
			_, err := m2.SaveAsTemplate(context.Background(), "f1", SaveAsTemplateRequest{TemplateRef: bad})
			if err == nil {
				t.Errorf("expected error for ref %q", bad)
			}
		}
	})
	t.Run("already exists", func(t *testing.T) {
		templatesDir := t.TempDir()
		overlayBase := t.TempDir()
		m2, err := NewManager(Config{TemplatesDir: templatesDir, OverlayBase: overlayBase, ResolveVolume: legacyResolver(overlayBase)})
		if err != nil {
			t.Fatal(err)
		}
		d := filepath.Join(overlayBase, "f2")
		if err := os.MkdirAll(d, 0755); err != nil {
			t.Fatal(err)
		}
		req := SaveAsTemplateRequest{TemplateRef: "dup:v1"}
		if _, err := m2.SaveAsTemplate(context.Background(), "f2", req); err != nil {
			t.Fatalf("first save: %v", err)
		}
		if _, err := m2.SaveAsTemplate(context.Background(), "f2", req); err == nil {
			t.Error("expected already-exists error on second save")
		}
	})
}

// -----------------------------------------------------------------------------
// GetTemplate / LoadRefEntry error handling
// -----------------------------------------------------------------------------

func TestGetTemplate_NotFound(t *testing.T) {
	m, err := NewManager(Config{TemplatesDir: t.TempDir(), OverlayBase: t.TempDir(), ResolveVolume: legacyResolver(t.TempDir())})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	if _, err := m.GetTemplate("missing:v1", "overlay"); err == nil {
		t.Error("expected error for missing template")
	}
}

// TestLoadRefEntry_BothModes verifies a same-name flat+overlay pair is loadable
// under each respective mode and that the wrong mode misses.
func TestLoadRefEntry_BothModes(t *testing.T) {
	m, err := NewManager(Config{TemplatesDir: t.TempDir(), OverlayBase: t.TempDir(), ResolveVolume: legacyResolver(t.TempDir())})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	d := t.TempDir()
	createMockRootfs(t, d)
	if err := m.RegisterLocalTemplate("pair:v1", d); err != nil {
		t.Fatal(err)
	}
	if err := m.RegisterFlatTemplate("pair:v1", d); err != nil {
		t.Fatal(err)
	}
	if _, err := m.LoadRefEntry("pair:v1", "overlay"); err != nil {
		t.Errorf("overlay mode: %v", err)
	}
	if _, err := m.LoadRefEntry("pair:v1", "flat"); err != nil {
		t.Errorf("flat mode: %v", err)
	}
}

// -----------------------------------------------------------------------------
// Layer dedup (same identifier -> same directory)
// -----------------------------------------------------------------------------

// TestLayerDedup_SharedDirectory verifies that two ref files referencing the
// same layer identifier resolve to the same on-disk directory. This is the
// storage-dedup invariant for OCI layers (same digest -> same dir) and for
// locally-saved templates (relative name -> single layersDir entry).
func TestLayerDedup_SharedDirectory(t *testing.T) {
	templatesDir := t.TempDir()
	m, err := NewManager(Config{TemplatesDir: templatesDir, OverlayBase: t.TempDir(), ResolveVolume: legacyResolver(t.TempDir())})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	layersDir := filepath.Join(templatesDir, "layers")

	// One shared layer directory (simulating a pulled OCI layer).
	shared := filepath.Join(layersDir, "sha256-shared")
	if err := os.MkdirAll(shared, 0755); err != nil {
		t.Fatal(err)
	}
	createMockRootfs(t, shared)

	// Two distinct ref files both reference the SAME relative layer id.
	for _, ref := range []string{"appA:v1", "appB:v1"} {
		name, ver := parseTemplateRef(ref)
		entry := RefEntry{Name: name, Version: ver, Mode: "overlay", Layers: []string{"sha256-shared"}}
		if err := m.writeRefFile(ref, entry); err != nil {
			t.Fatalf("writeRefFile %s: %v", ref, err)
		}
	}

	// Both refs resolve to the identical absolute path -> single dir on disk.
	a := m.ResolveLayerPath("sha256-shared")
	b := m.ResolveLayerPath("sha256-shared")
	if a != shared || b != shared {
		t.Errorf("dedup paths = %q / %q, want %q", a, b, shared)
	}
	// And both refs are independently loadable.
	for _, ref := range []string{"appA:v1", "appB:v1"} {
		e, err := m.LoadRefEntry(ref, "overlay")
		if err != nil {
			t.Errorf("LoadRefEntry %s: %v", ref, err)
			continue
		}
		if e.Layers[0] != "sha256-shared" {
			t.Errorf("ref %s layer = %q, want sha256-shared", ref, e.Layers[0])
		}
	}
}

// -----------------------------------------------------------------------------
// NewManager: auth error path + idempotent re-init
// -----------------------------------------------------------------------------

// TestNewManager_BadAuthErrors verifies a malformed auth config (bad cert/key
// paths) causes NewManager to fail with a setup-auth error rather than a panic.
func TestNewManager_BadAuthErrors(t *testing.T) {
	_, err := NewManager(Config{
		Registry:     "localhost:5000/repo",
		TemplatesDir: t.TempDir(),
		OverlayBase:  t.TempDir(),
		Auth:         AuthConfig{CertFile: "/nonexistent-cert", KeyFile: "/nonexistent-key"},
	})
	if err == nil || !strings.Contains(err.Error(), "setup auth") {
		t.Errorf("expected setup-auth error, got %v", err)
	}
}

// TestNewManager_IdempotentReinit verifies that re-creating a manager over the
// same templatesDir is safe and re-discovers existing templates (disk is the
// source of truth, no in-memory cache to corrupt).
func TestNewManager_IdempotentReinit(t *testing.T) {
	templatesDir := t.TempDir()
	m1, err := NewManager(Config{TemplatesDir: templatesDir, OverlayBase: t.TempDir(), ResolveVolume: legacyResolver(t.TempDir())})
	if err != nil {
		t.Fatalf("NewManager 1: %v", err)
	}
	d := t.TempDir()
	createMockRootfs(t, d)
	if err := m1.RegisterLocalTemplate("persist:v1", d); err != nil {
		t.Fatal(err)
	}

	// Second manager over the same dir must rediscover persist:v1.
	m2, err := NewManager(Config{TemplatesDir: templatesDir, OverlayBase: t.TempDir(), ResolveVolume: legacyResolver(t.TempDir())})
	if err != nil {
		t.Fatalf("NewManager 2: %v", err)
	}
	if _, err := m2.GetTemplate("persist:v1", "overlay"); err != nil {
		t.Errorf("persist:v1 not rediscovered: %v", err)
	}
	// No in-memory cache: ListLocalTemplates reads disk both times.
	list1 := m1.ListLocalTemplates()
	list2 := m2.ListLocalTemplates()
	if len(list1) != len(list2) {
		t.Errorf("ListLocalTemplates diverged across managers: %v vs %v", list1, list2)
	}
}

// -----------------------------------------------------------------------------
// PullTemplate / PushTemplate (error paths - registry integration out of scope)
// -----------------------------------------------------------------------------

func TestPullTemplate_NoRegistry(t *testing.T) {
	m, err := NewManager(Config{TemplatesDir: t.TempDir(), OverlayBase: t.TempDir(), ResolveVolume: legacyResolver(t.TempDir())})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.PullTemplate(context.Background(), "x:v1", ""); err == nil {
		t.Error("expected error pulling with no registry configured")
	}
}

func TestPushTemplate_NoRegistry(t *testing.T) {
	m, err := NewManager(Config{TemplatesDir: t.TempDir(), OverlayBase: t.TempDir(), ResolveVolume: legacyResolver(t.TempDir())})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.PushTemplate(context.Background(), "x:v1", ""); err == nil {
		t.Error("expected error pushing with no registry configured")
	}
}

func TestPushTemplate_TemplateNotFound(t *testing.T) {
	m, err := NewManager(Config{
		Registry:     "localhost:5000/repo",
		TemplatesDir: t.TempDir(),
		OverlayBase:  t.TempDir(),
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = m.PushTemplate(context.Background(), "missing:v1", "")
	if err == nil || !strings.Contains(err.Error(), "not found") {
		t.Errorf("expected not-found error, got %v", err)
	}
}

// -----------------------------------------------------------------------------
// packTarGz / extractTarGzToDir (PullTemplate/PushTemplate helpers)
// -----------------------------------------------------------------------------

func TestPackTarGz_AndExtractRoundTrip(t *testing.T) {
	// Build a source tree with a file, a subdir+file, and a symlink.
	src := t.TempDir()
	if err := os.MkdirAll(filepath.Join(src, "sub"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "top.txt"), []byte("top"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "sub", "nested.txt"), []byte("nested"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("top.txt", filepath.Join(src, "link.txt")); err != nil {
		t.Fatal(err)
	}

	archive := filepath.Join(t.TempDir(), "layer.tar.gz")
	if err := packTarGz(src, archive); err != nil {
		t.Fatalf("packTarGz: %v", err)
	}

	// Verify the archive is a valid tar.gz containing the expected entries.
	if err := tarGzContains(archive, []string{"top.txt", "sub", "sub/nested.txt", "link.txt"}); err != nil {
		t.Fatalf("archive contents: %v", err)
	}

	// Round-trip: extract into a fresh dir and compare tree.
	dst := t.TempDir()
	archiveBytes, err := os.Open(archive)
	if err != nil {
		t.Fatal(err)
	}
	defer archiveBytes.Close()
	if err := extractTarGzToDir(archiveBytes, dst, extractOptions{}); err != nil {
		t.Fatalf("extractTarGzToDir: %v", err)
	}
	for _, p := range []string{"top.txt", "sub/nested.txt"} {
		if _, err := os.Stat(filepath.Join(dst, p)); err != nil {
			t.Errorf("extracted %s missing: %v", p, err)
		}
	}
	// Symlink must be reconstructed as a symlink with the original target.
	linkTarget, err := os.Readlink(filepath.Join(dst, "link.txt"))
	if err != nil {
		t.Errorf("readlink link.txt: %v", err)
	} else if linkTarget != "top.txt" {
		t.Errorf("link target = %q, want top.txt", linkTarget)
	}
}

// TestExtractTarGzToDir_HardLinkFallback verifies the hardlink branch (with a
// cross-device fallback copy when os.Link fails). We place both the target and
// the link in the same archive so the hardlink can succeed within dst.
func TestExtractTarGzToDir_HardLinkFallback(t *testing.T) {
	// Build a tar.gz manually containing a regular file + a hardlink to it.
	var buf bytes.Buffer
	gzw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gzw)
	if err := tw.WriteHeader(&tar.Header{Name: "base.txt", Mode: 0644, Size: 4, Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}
	tw.Write([]byte("base"))
	if err := tw.WriteHeader(&tar.Header{Name: "linked.txt", Mode: 0644, Typeflag: tar.TypeLink, Linkname: "base.txt"}); err != nil {
		t.Fatal(err)
	}
	tw.Close()
	gzw.Close()

	dst := t.TempDir()
	if err := extractTarGzToDir(bytes.NewReader(buf.Bytes()), dst, extractOptions{}); err != nil {
		t.Fatalf("extractTarGzToDir: %v", err)
	}
	data, err := os.ReadFile(filepath.Join(dst, "linked.txt"))
	if err != nil {
		t.Fatalf("read linked.txt: %v", err)
	}
	if string(data) != "base" {
		t.Errorf("linked.txt = %q, want base", string(data))
	}
}

// TestExtractTarGzToDir_BadGzip verifies a non-gzip stream errors cleanly.
func TestExtractTarGzToDir_BadGzip(t *testing.T) {
	dst := t.TempDir()
	if err := extractTarGzToDir(bytes.NewReader([]byte("not gzip at all")), dst, extractOptions{}); err == nil {
		t.Error("expected error for non-gzip input")
	}
}

// -----------------------------------------------------------------------------
// AuthConfig.toClient (cert branch)
// -----------------------------------------------------------------------------

func TestAuthConfig_ToClient_Cert(t *testing.T) {
	t.Run("cert + key", func(t *testing.T) {
		certPath, keyPath := generateTestCert(t)
		c, err := AuthConfig{CertFile: certPath, KeyFile: keyPath}.toClient()
		if err != nil {
			t.Fatalf("toClient: %v", err)
		}
		if c == nil || c.Client == nil {
			t.Error("expected http.Client configured for mTLS")
		}
	})
	t.Run("cert + key + CA", func(t *testing.T) {
		certPath, keyPath := generateTestCert(t)
		// Use the same cert as the CA bundle (self-signed).
		c, err := AuthConfig{CertFile: certPath, KeyFile: keyPath, CAFile: certPath}.toClient()
		if err != nil {
			t.Fatalf("toClient: %v", err)
		}
		if c == nil || c.Client == nil {
			t.Error("expected http.Client with CA pool")
		}
	})
	t.Run("bad CA file errors", func(t *testing.T) {
		certPath, keyPath := generateTestCert(t)
		_, err := AuthConfig{CertFile: certPath, KeyFile: keyPath, CAFile: "/nonexistent-ca"}.toClient()
		if err == nil || !strings.Contains(err.Error(), "read CA cert") {
			t.Errorf("expected read-CA error, got %v", err)
		}
	})
	t.Run("cert without key is rejected", func(t *testing.T) {
		// CertFile set but KeyFile empty is always a configuration mistake —
		// silently falling back to anonymous would surface far away as an
		// auth failure. Same for the mirror image.
		for _, cfg := range []AuthConfig{
			{CertFile: "/some-cert"},
			{KeyFile: "/some-key"},
		} {
			if _, err := cfg.toClient(); err == nil || !strings.Contains(err.Error(), "requires both cert and key") {
				t.Errorf("toClient(%+v): expected cert/key pairing error, got %v", cfg, err)
			}
		}
	})
	t.Run("CA file without a PEM certificate errors", func(t *testing.T) {
		// AppendCertsFromPEM returns false on garbage; ignoring it would leave
		// an empty pool and fail TLS verification far from the cause.
		caPath := filepath.Join(t.TempDir(), "not-a-cert.pem")
		if err := os.WriteFile(caPath, []byte("this is not a pem"), 0644); err != nil {
			t.Fatal(err)
		}
		if _, err := (AuthConfig{CAFile: caPath}).toClient(); err == nil || !strings.Contains(err.Error(), "read CA cert") {
			t.Errorf("expected read-CA error for garbage PEM, got %v", err)
		}
	})
}

// -----------------------------------------------------------------------------
// isVersionedTemplateDir / isRootfsDir (heuristics)
// -----------------------------------------------------------------------------

func TestIsVersionedTemplateDir(t *testing.T) {
	t.Run("nonexistent -> false", func(t *testing.T) {
		if isVersionedTemplateDir(filepath.Join(t.TempDir(), "nope")) {
			t.Error("nonexistent dir should not be versioned")
		}
	})
	t.Run("empty dir -> false", func(t *testing.T) {
		d := t.TempDir()
		if isVersionedTemplateDir(d) {
			t.Error("empty dir should not be versioned")
		}
	})
	t.Run("has rootfs marker (bin/) -> false (is itself a rootfs)", func(t *testing.T) {
		d := t.TempDir()
		if err := os.MkdirAll(filepath.Join(d, "bin"), 0755); err != nil {
			t.Fatal(err)
		}
		if isVersionedTemplateDir(d) {
			t.Error("dir with bin/ should be treated as a rootfs (flat)")
		}
	})
	t.Run("has files at top level -> false (looks like a rootfs)", func(t *testing.T) {
		d := t.TempDir()
		if err := os.MkdirAll(filepath.Join(d, "v1"), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, "README"), []byte("x"), 0644); err != nil {
			t.Fatal(err)
		}
		if isVersionedTemplateDir(d) {
			t.Error("dir with top-level files should be flat")
		}
	})
	t.Run("subdirs that are rootfs -> true (versioned)", func(t *testing.T) {
		d := t.TempDir()
		v1 := filepath.Join(d, "v1")
		if err := os.MkdirAll(filepath.Join(v1, "bin"), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(v1, "etc"), 0755); err != nil {
			t.Fatal(err)
		}
		if !isVersionedTemplateDir(d) {
			t.Error("dir with rootfs-looking subdirs should be versioned")
		}
	})
	t.Run("subdirs that are NOT rootfs -> false (heuristic limitation)", func(t *testing.T) {
		// All subdirs, none look like a rootfs (no bin/etc/usr): the heuristic
		// conservatively treats it as flat. This documents the known limitation
		// that minimal version dirs without rootfs markers are misclassified.
		d := t.TempDir()
		if err := os.MkdirAll(filepath.Join(d, "v1", "data"), 0755); err != nil {
			t.Fatal(err)
		}
		if isVersionedTemplateDir(d) {
			t.Error("dir with non-rootfs subdirs should be flat per heuristic")
		}
	})
}

func TestIsRootfsDir(t *testing.T) {
	t.Run("has bin -> true", func(t *testing.T) {
		d := t.TempDir()
		os.MkdirAll(filepath.Join(d, "bin"), 0755)
		if !isRootfsDir(d) {
			t.Error("dir with bin/ should be a rootfs")
		}
	})
	t.Run("has etc -> true", func(t *testing.T) {
		d := t.TempDir()
		os.MkdirAll(filepath.Join(d, "etc"), 0755)
		if !isRootfsDir(d) {
			t.Error("dir with etc/ should be a rootfs")
		}
	})
	t.Run("has usr -> true", func(t *testing.T) {
		d := t.TempDir()
		os.MkdirAll(filepath.Join(d, "usr"), 0755)
		if !isRootfsDir(d) {
			t.Error("dir with usr/ should be a rootfs")
		}
	})
	t.Run("no markers -> false", func(t *testing.T) {
		d := t.TempDir()
		os.MkdirAll(filepath.Join(d, "workspace"), 0755)
		if isRootfsDir(d) {
			t.Error("dir without rootfs markers should not be a rootfs")
		}
	})
	t.Run("nonexistent -> false", func(t *testing.T) {
		if isRootfsDir(filepath.Join(t.TempDir(), "nope")) {
			t.Error("nonexistent dir should not be a rootfs")
		}
	})
}

// -----------------------------------------------------------------------------
// writeRefFile / loadRefFile round-trip (mode-suffixed filenames)
// -----------------------------------------------------------------------------

// TestWriteLoadRefFile_RoundTrip verifies the on-disk filename uses the
// mode suffix and that the entry round-trips losslessly.
func TestWriteLoadRefFile_RoundTrip(t *testing.T) {
	templatesDir := t.TempDir()
	m, err := NewManager(Config{TemplatesDir: templatesDir, OverlayBase: t.TempDir(), ResolveVolume: legacyResolver(t.TempDir())})
	if err != nil {
		t.Fatal(err)
	}
	entry := RefEntry{
		Name:        "myapp",
		Version:     "v3",
		Description: "desc",
		Mode:        "overlay",
		Layers:      []string{"/abs/path"},
	}
	if err := m.writeRefFile("myapp:v3", entry); err != nil {
		t.Fatal(err)
	}
	// Filename must be mode-suffixed.
	if _, err := os.Stat(filepath.Join(templatesDir, "refs", "myapp_v3.overlay.json")); err != nil {
		t.Errorf("mode-suffixed ref file not created: %v", err)
	}
	got, err := m.loadRefFile("myapp:v3", "overlay")
	if err != nil {
		t.Fatal(err)
	}
	if got.Name != entry.Name || got.Version != entry.Version || got.GetMode() != "overlay" || len(got.Layers) != 1 || got.Layers[0] != "/abs/path" {
		t.Errorf("round-trip mismatch: %+v", got)
	}
	// Reading with the wrong mode must miss.
	if _, err := m.loadRefFile("myapp:v3", "flat"); err == nil {
		t.Error("loading with wrong mode should fail")
	}
}

// TestLoadRefFile_ParseError verifies a malformed ref file yields a parse error
// (not a panic) and a missing ref file yields a read error.
func TestLoadRefFile_ParseError(t *testing.T) {
	templatesDir := t.TempDir()
	m, err := NewManager(Config{TemplatesDir: templatesDir, OverlayBase: t.TempDir(), ResolveVolume: legacyResolver(t.TempDir())})
	if err != nil {
		t.Fatal(err)
	}
	// Malformed JSON at the expected path.
	badPath := filepath.Join(templatesDir, "refs", "bad_v1.overlay.json")
	if err := os.WriteFile(badPath, []byte("{not valid json"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := m.loadRefFile("bad:v1", "overlay"); err == nil || !strings.Contains(err.Error(), "parse ref file") {
		t.Errorf("expected parse ref file error, got %v", err)
	}
	// Missing file -> read error.
	if _, err := m.loadRefFile("missing:v1", "overlay"); err == nil || !strings.Contains(err.Error(), "read ref file") {
		t.Errorf("expected read ref file error, got %v", err)
	}
}

// TestScanRefs_MissingRefsDir verifies scanRefs tolerates a missing refs/
// directory (returns nil rather than erroring). This can happen if the
// directory is removed between NewManager calls.
func TestScanRefs_MissingRefsDir(t *testing.T) {
	templatesDir := t.TempDir()
	m, err := NewManager(Config{TemplatesDir: templatesDir, OverlayBase: t.TempDir(), ResolveVolume: legacyResolver(t.TempDir())})
	if err != nil {
		t.Fatal(err)
	}
	// Remove refs/ after construction; scanRefs must not error.
	if err := os.RemoveAll(m.refsDir()); err != nil {
		t.Fatal(err)
	}
	if err := m.scanRefs(); err != nil {
		t.Errorf("scanRefs with missing refs dir: unexpected error %v", err)
	}
}

// TestWriteRefFile_EmptyModeDefaultsToOverlay verifies writeRefFile normalizes
// an empty Mode to "overlay" in the on-disk filename (via GetMode).
func TestWriteRefFile_EmptyModeDefaultsToOverlay(t *testing.T) {
	templatesDir := t.TempDir()
	m, err := NewManager(Config{TemplatesDir: templatesDir, OverlayBase: t.TempDir(), ResolveVolume: legacyResolver(t.TempDir())})
	if err != nil {
		t.Fatal(err)
	}
	entry := RefEntry{Name: "n", Version: "v1", Layers: []string{"/x"}} // Mode empty
	if err := m.writeRefFile("n:v1", entry); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(templatesDir, "refs", "n_v1.overlay.json")); err != nil {
		t.Errorf("empty mode should write to .overlay.json: %v", err)
	}
}

// -----------------------------------------------------------------------------
// helpers
// -----------------------------------------------------------------------------

func mustCwd(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	return wd
}

// tarGzContains checks that a tar.gz archive contains all of the named entries.
func tarGzContains(archivePath string, names []string) error {
	f, err := os.Open(archivePath)
	if err != nil {
		return err
	}
	defer f.Close()
	gzr, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	defer gzr.Close()
	tr := tar.NewReader(gzr)
	seen := map[string]bool{}
	for {
		hdr, err := tr.Next()
		if err != nil {
			break
		}
		seen[hdr.Name] = true
	}
	for _, n := range names {
		if !seen[n] {
			return fmt.Errorf("entry %q not found in archive (have %v)", n, keysOf(seen))
		}
	}
	return nil
}

func keysOf(m map[string]bool) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}

// generateTestCert creates a self-signed cert + key PEM pair in temp files and
// returns their paths. Used to exercise the mTLS branch of AuthConfig.toClient.
func generateTestCert(t *testing.T) (certPath, keyPath string) {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "sandswap-test"},
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("x509.CreateCertificate: %v", err)
	}
	dir := t.TempDir()
	certPath = filepath.Join(dir, "cert.pem")
	keyPath = filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0644); err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatalf("MarshalPKCS8: %v", err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0600); err != nil {
		t.Fatal(err)
	}
	// Sanity: confirm the pair loads (same code path toClient uses).
	if _, err := tls.LoadX509KeyPair(certPath, keyPath); err != nil {
		t.Fatalf("generated cert/key do not load: %v", err)
	}
	return certPath, keyPath
}

// TestSaveAsTemplateUsesSignedStampMode pins the flat/overlay decision: a
// SIGNED stamp's mode is authoritative, so a tenant-planted .template marker
// in a flat volume cannot block its own backup. An absent/unsigned stamp is
// legacy and the marker still decides.
func TestSaveAsTemplateUsesSignedStampMode(t *testing.T) {
	newMgr := func(base string, verify func(string) (VolumeStamp, bool, error)) *Manager {
		t.Helper()
		m, err := NewManager(Config{
			TemplatesDir:      t.TempDir(),
			OverlayBase:       base,
			ResolveVolume:     legacyResolver(base),
			VerifyVolumeStamp: verify,
		})
		if err != nil {
			t.Fatalf("NewManager: %v", err)
		}
		return m
	}
	mkVolume := func(base, name string, marker bool) string {
		t.Helper()
		dir := filepath.Join(base, name)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		createMockRootfs(t, dir)
		if marker {
			if err := os.WriteFile(filepath.Join(dir, ".template"), []byte("base:v1"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		return dir
	}

	// Signed flat + a tenant-planted .template marker: must save.
	base1 := t.TempDir()
	mkVolume(base1, "flat-signed", true)
	m1 := newMgr(base1, func(string) (VolumeStamp, bool, error) {
		return VolumeStamp{SandfsID: "flat-signed", Mode: "flat"}, true, nil
	})
	if _, err := m1.SaveAsTemplate(context.Background(), "flat-signed", SaveAsTemplateRequest{TemplateRef: "saved-flat:v1"}); err != nil {
		t.Fatalf("signed flat volume with a .template marker was rejected: %v", err)
	}

	// Signed overlay: refused even without the marker.
	base2 := t.TempDir()
	mkVolume(base2, "overlay-signed", false)
	m2 := newMgr(base2, func(string) (VolumeStamp, bool, error) {
		return VolumeStamp{SandfsID: "overlay-signed", Mode: "overlay"}, true, nil
	})
	if _, err := m2.SaveAsTemplate(context.Background(), "overlay-signed", SaveAsTemplateRequest{TemplateRef: "saved-ov:v1"}); err == nil {
		t.Fatal("signed overlay volume was accepted")
	}

	// Unsigned legacy + marker: the marker still means overlay, refused.
	base3 := t.TempDir()
	mkVolume(base3, "legacy-overlay", true)
	m3 := newMgr(base3, func(string) (VolumeStamp, bool, error) { return VolumeStamp{}, false, nil })
	if _, err := m3.SaveAsTemplate(context.Background(), "legacy-overlay", SaveAsTemplateRequest{TemplateRef: "saved-legacy:v1"}); err == nil {
		t.Fatal("unsigned legacy volume with a .template marker was accepted")
	}
}

// TestSaveAsTemplateUnreadableClass pins the second capture refusal class:
// an entry the provision identity cannot read fails with ErrCaptureUnreadable
// and the path named. Root can read mode-000 entries, so the test is
// meaningful only as an unprivileged identity.
func TestSaveAsTemplateUnreadableClass(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can read mode-000 entries; the check is only meaningful as an unprivileged identity")
	}
	templatesDir := t.TempDir()
	overlayBase := t.TempDir()
	m, err := NewManager(Config{
		TemplatesDir:  templatesDir,
		OverlayBase:   overlayBase,
		ResolveVolume: legacyResolver(overlayBase),
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	sandfsDir := filepath.Join(overlayBase, "unreadable-agent")
	createMockRootfs(t, sandfsDir)
	p := filepath.Join(sandfsDir, "var-secret")
	if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, 0o000); err != nil {
		t.Fatal(err)
	}
	_, err = m.SaveAsTemplate(context.Background(), "unreadable-agent", SaveAsTemplateRequest{TemplateRef: "unreadable:v1"})
	if !errors.Is(err, ErrCaptureUnreadable) {
		t.Fatalf("SaveAsTemplate err = %v, want ErrCaptureUnreadable", err)
	}
	if !strings.Contains(err.Error(), "var-secret") {
		t.Fatalf("error does not name the unreadable path: %v", err)
	}
}
