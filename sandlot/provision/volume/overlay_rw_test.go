// Copyright 2026 Chaoyi Huang. All rights reserved.
//
// SPDX-License-Identifier: BUSL-1.1
//
// Use of this software is governed by the Business Source License
// included in the LICENSE file at the root of this repository.
//
// As of the Change Date specified in that file, in accordance with
// the Business Source License, sandswap's use of this software will be governed
// by the Apache License, Version 2.0.

package volume

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"sandlot/provision/template"
)

// newOverlayRWFixture builds a Provisioner with one overlay-rw volume created
// from an overlay ref ("app:v1"), plus a second ref ("app:v2") to swap to.
func newOverlayRWFixture(t *testing.T) (*Provisioner, string) {
	t.Helper()
	volRoot := t.TempDir()
	tplRoot := t.TempDir()

	mgr, err := template.NewManager(template.Config{TemplatesDir: filepath.Join(tplRoot, "store")})
	if err != nil {
		t.Fatal(err)
	}
	for _, ref := range []string{"app:v1", "app:v2"} {
		layer := filepath.Join(tplRoot, strings.ReplaceAll(ref, ":", "-"))
		if err := os.MkdirAll(filepath.Join(layer, "bin"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(layer, "bin", "run"), []byte(ref), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := mgr.RegisterLocalTemplate(ref, layer); err != nil {
			t.Fatal(err)
		}
	}
	p := newTestProvisioner(t, volRoot, mgr)
	if _, err := p.EnsureVolume(context.Background(), "sandfs-rw", "overlay-rw", "app:v1"); err != nil {
		t.Fatal(err)
	}
	vol := volPath(p, "sandfs-rw")
	if err := os.WriteFile(filepath.Join(vol, "workspace", "work.txt"), []byte("agent work"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(vol, "home", ".profile"), []byte("dotfile"), 0o644); err != nil {
		t.Fatal(err)
	}
	return p, vol
}

func rootUpperStamp(t *testing.T, vol string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(vol, rootUpperDirName, rootUpperStampName))
	if err != nil {
		t.Fatalf("read root upper stamp: %v", err)
	}
	return strings.TrimSpace(string(b))
}

func TestOverlayRWCreateLayoutAndStamp(t *testing.T) {
	_, vol := newOverlayRWFixture(t)

	if got := markerRef(t, vol); got != "app:v1" {
		t.Fatalf(".template = %q, want app:v1", got)
	}
	fi, err := os.Stat(filepath.Join(vol, rootUpperDirName))
	if err != nil {
		t.Fatalf("root upper missing: %v", err)
	}
	if !fi.IsDir() {
		t.Fatal("root upper is not a directory")
	}
	if fi.Mode()&os.ModeSetgid == 0 {
		t.Fatalf("root upper mode %v lacks setgid", fi.Mode())
	}
	if got := rootUpperStamp(t, vol); got != "app:v1" {
		t.Fatalf("root upper stamp = %q, want app:v1", got)
	}
	// The upper starts empty apart from its stamp: creation moves no
	// template bytes.
	entries, err := os.ReadDir(filepath.Join(vol, rootUpperDirName))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != rootUpperStampName {
		t.Fatalf("root upper entries = %v, want only %s", entries, rootUpperStampName)
	}
}

func TestOverlayRWRetryPreservesUnverifiedUpper(t *testing.T) {
	for _, tc := range []string{"unreadable", "invalid", "missing", "mismatch"} {
		check := func(t *testing.T, ref string) {
			// Root bypasses mode 000. Pass the test executable by fd since
			// the go-build directory may itself be root-only.
			if tc == "unreadable" && os.Geteuid() == 0 {
				bin, err := os.Open(os.Args[0])
				if err != nil {
					t.Fatal(err)
				}
				defer bin.Close()
				cmd := exec.Command("/proc/self/fd/3", "-test.run="+t.Name())
				cmd.ExtraFiles = []*os.File{bin}
				cmd.Dir = "/tmp"
				cmd.Env = append(os.Environ(), "TMPDIR=/tmp")
				cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534}}
				if out, err := cmd.CombinedOutput(); err != nil {
					t.Fatalf("unprivileged retry: %v\n%s", err, out)
				}
				return
			}
			p, vol := newOverlayRWFixture(t)
			upper := filepath.Join(vol, rootUpperDirName)
			stamp := filepath.Join(upper, rootUpperStampName)
			installed := filepath.Join(upper, "installed")
			if err := os.WriteFile(installed, []byte("keep"), 0o600); err != nil {
				t.Fatal(err)
			}
			var err error
			switch tc {
			case "unreadable":
				err = os.Chmod(stamp, 0)
			case "invalid":
				if err := os.Remove(stamp); err != nil {
					t.Fatal(err)
				}
				err = os.Mkdir(stamp, 0o700)
			case "missing":
				err = os.Remove(stamp)
			case "mismatch":
				err = os.WriteFile(stamp, []byte("app:v2"), 0o644)
			}
			if err != nil {
				t.Fatal(err)
			}
			_, err = p.EnsureVolume(context.Background(), "sandfs-rw", "overlay-rw", ref)
			if err == nil || (tc == "unreadable" && !errors.Is(err, os.ErrPermission)) {
				t.Errorf("unexpected retry error: %v", err)
			}
			if got, err := os.ReadFile(installed); err != nil || string(got) != "keep" {
				t.Fatalf("retry lost installed file: %q, %v", got, err)
			}
			if _, err := p.SwapTemplate(context.Background(), "sandfs-rw", ref, HomeReset); err != nil {
				t.Fatal(err)
			}
			if _, err := os.Stat(installed); !os.IsNotExist(err) {
				t.Fatalf("swap did not reset the upper: %v", err)
			}
			if markerRef(t, vol) != ref || rootUpperStamp(t, vol) != ref {
				t.Fatalf("swap did not stamp %s", ref)
			}
		}
		for _, ref := range []string{"app:v1", "app:v2"} {
			t.Run(tc+"/"+ref, func(t *testing.T) { check(t, ref) })
		}
	}
}

func TestOverlayRWRetryUsesInstalledTemplate(t *testing.T) {
	p, vol := newOverlayRWFixture(t)
	installed := filepath.Join(vol, rootUpperDirName, "installed")
	if err := os.WriteFile(installed, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := p.EnsureVolume(context.Background(), "sandfs-rw", "overlay-rw", "app:v2"); err != nil {
		t.Fatal(err)
	}
	if markerRef(t, vol) != "app:v1" || rootUpperStamp(t, vol) != "app:v1" {
		t.Fatal("retry switched the installed template")
	}
	if got, err := os.ReadFile(installed); err != nil || string(got) != "keep" {
		t.Fatalf("retry lost installed file: %q, %v", got, err)
	}
}

func TestOverlayRWSwapIsWorkspaceOnly(t *testing.T) {
	p, vol := newOverlayRWFixture(t)

	// Simulate an OS install in the root delta.
	if err := os.MkdirAll(filepath.Join(vol, rootUpperDirName, "usr", "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(vol, rootUpperDirName, "usr", "bin", "tool"), []byte("installed"), 0o755); err != nil {
		t.Fatal(err)
	}
	// A stash left by an earlier failed swap must be swept by this one, not
	// just the stash this attempt creates.
	stale := filepath.Join(vol, rootUpperStashPrefix+"1")
	if err := os.MkdirAll(stale, 0o770); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stale, "old-tool"), []byte("stale"), 0o644); err != nil {
		t.Fatal(err)
	}

	if _, err := p.SwapTemplate(context.Background(), "sandfs-rw", "app:v2", HomeReset); err != nil {
		t.Fatalf("SwapTemplate: %v", err)
	}
	if got := markerRef(t, vol); got != "app:v2" {
		t.Fatalf(".template = %q, want app:v2", got)
	}
	// /workspace survives the swap.
	if b, err := os.ReadFile(filepath.Join(vol, "workspace", "work.txt")); err != nil || string(b) != "agent work" {
		t.Fatalf("workspace file lost: %q %v", b, err)
	}
	// /home and the root delta are reset.
	if _, err := os.Stat(filepath.Join(vol, "home", ".profile")); !os.IsNotExist(err) {
		t.Fatalf("home dotfile survived the workspace-only swap (err=%v)", err)
	}
	if _, err := os.Stat(filepath.Join(vol, rootUpperDirName, "usr", "bin", "tool")); !os.IsNotExist(err) {
		t.Fatalf("installed tool survived the workspace-only swap (err=%v)", err)
	}
	if got := rootUpperStamp(t, vol); got != "app:v2" {
		t.Fatalf("root upper stamp = %q, want app:v2", got)
	}
	// The stashed old upper is removed after a successful swap.
	entries, err := os.ReadDir(vol)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".rootfs-upper.pre-swap-") {
			t.Fatalf("old root upper left behind: %s", e.Name())
		}
	}
}

// Same-ref attach is still an attach: the workspace-only contract discards the
// writable upper and /home/agent even though the marker does not move.
func TestOverlayRWSameRefResetsUpperAndHome(t *testing.T) {
	p, vol := newOverlayRWFixture(t)

	if err := os.MkdirAll(filepath.Join(vol, rootUpperDirName, "usr", "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(vol, rootUpperDirName, "usr", "bin", "tool"), []byte("installed"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := p.SwapTemplate(context.Background(), "sandfs-rw", "app:v1", ""); err != nil {
		t.Fatalf("same-ref SwapTemplate: %v", err)
	}
	if got := markerRef(t, vol); got != "app:v1" {
		t.Fatalf(".template = %q, want app:v1", got)
	}
	if b, err := os.ReadFile(filepath.Join(vol, "workspace", "work.txt")); err != nil || string(b) != "agent work" {
		t.Fatalf("workspace file lost: %q %v", b, err)
	}
	if _, err := os.Stat(filepath.Join(vol, "home", ".profile")); !os.IsNotExist(err) {
		t.Fatalf("home dotfile survived a same-ref attach (err=%v)", err)
	}
	if _, err := os.Stat(filepath.Join(vol, rootUpperDirName, "usr", "bin", "tool")); !os.IsNotExist(err) {
		t.Fatalf("installed tool survived a same-ref attach (err=%v)", err)
	}
	if got := rootUpperStamp(t, vol); got != "app:v1" {
		t.Fatalf("root upper stamp = %q, want app:v1", got)
	}
	entries, err := os.ReadDir(vol)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), rootUpperStashPrefix) {
			t.Fatalf("same-ref attach left a root upper stash: %s", e.Name())
		}
	}
}

func TestOverlayRWSwapRejectsNonResetPolicy(t *testing.T) {
	p, vol := newOverlayRWFixture(t)
	for _, policy := range []string{HomeKeep, HomeArchive} {
		if _, err := p.SwapTemplate(context.Background(), "sandfs-rw", "app:v2", policy); !errors.Is(err, ErrInvalidArgument) {
			t.Fatalf("policy %q: want ErrInvalidArgument, got %v", policy, err)
		}
		if got := markerRef(t, vol); got != "app:v1" {
			t.Fatalf("policy %q moved the marker to %q", policy, got)
		}
	}
}

func TestOverlayRWSameRefHealsMissingUpper(t *testing.T) {
	p, vol := newOverlayRWFixture(t)

	if err := os.RemoveAll(filepath.Join(vol, rootUpperDirName)); err != nil {
		t.Fatal(err)
	}
	if _, err := p.SwapTemplate(context.Background(), "sandfs-rw", "app:v1", ""); err != nil {
		t.Fatalf("same-ref swap (heal) failed: %v", err)
	}
	if got := rootUpperStamp(t, vol); got != "app:v1" {
		t.Fatalf("healed upper stamp = %q, want app:v1", got)
	}
	if b, err := os.ReadFile(filepath.Join(vol, "workspace", "work.txt")); err != nil || string(b) != "agent work" {
		t.Fatalf("workspace file lost during heal: %q %v", b, err)
	}
}

func TestEnsureVolumeIdempotentHealsOverlayRWUpper(t *testing.T) {
	p, vol := newOverlayRWFixture(t)

	if err := os.RemoveAll(filepath.Join(vol, rootUpperDirName)); err != nil {
		t.Fatal(err)
	}
	if _, err := p.EnsureVolume(context.Background(), "sandfs-rw", "overlay-rw", "app:v1"); err != nil {
		t.Fatalf("idempotent EnsureVolume: %v", err)
	}
	if got := rootUpperStamp(t, vol); got != "app:v1" {
		t.Fatalf("healed upper stamp = %q, want app:v1", got)
	}
}

func TestDeleteTemplatePinsOverlayRW(t *testing.T) {
	p, _ := newOverlayRWFixture(t)
	err := p.DeleteTemplate(context.Background(), "app:v1", "overlay", false)
	var inUse *TemplateInUseError
	if !errors.As(err, &inUse) {
		t.Fatalf("want TemplateInUseError from an overlay-rw volume, got %v", err)
	}
}
