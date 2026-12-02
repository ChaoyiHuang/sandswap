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
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func writeTree(t *testing.T, root string, files map[string]os.FileMode) {
	t.Helper()
	for rel, mode := range files {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("x"), mode); err != nil {
			t.Fatal(err)
		}
	}
}

func TestPrecheckCleanStockTree(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]os.FileMode{
		"bin/sh":                0o755,
		"etc/os-release":        0o644,
		"etc/shadow":            0o640,
		"etc/gshadow":           0o640,
		"usr/bin/python3":       0o755,
		"workspace/app.py":      0o600, // private content is skipped, not inspected
		"home/agent/.ssh/id_ed": 0o600,
		"root/.bashrc":          0o644,
		volumeIdentityFile:      0o600, // stripped control file, never inspected
	})
	// Stock base images ship these EMPTY.
	for _, d := range []string{"etc/ssl/private", "etc/apt/auth.conf.d"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o710); err != nil {
			t.Fatal(err)
		}
	}
	denied, unreadable := precheckFlatRootfs(root, 10)
	if len(denied) != 0 || len(unreadable) != 0 {
		t.Fatalf("clean stock tree: denied=%v unreadable=%v", denied, unreadable)
	}
}

func TestPrecheckDeniesCredentials(t *testing.T) {
	tests := []struct {
		name string
		file string
		mode os.FileMode
	}{
		{"root ssh dir", "root/.ssh/id_ed25519", 0o600},
		{"root aws", "root/.aws/credentials", 0o600},
		{"gcloud", "root/.config/gcloud/application_default_credentials.json", 0o600},
		{"kube", "root/.kube/config", 0o600},
		{"gnupg", "root/.gnupg/secring.gpg", 0o600},
		{"docker config", "root/.docker/config.json", 0o600},
		{"root netrc", "root/.netrc", 0o600},
		{"npmrc root", "root/.npmrc", 0o600},
		{"pypirc root", "root/.pypirc", 0o600},
		{"git credentials root", "root/.git-credentials", 0o600},
		{"apt auth", "etc/apt/auth.conf", 0o600},
		{"ssh host key", "etc/ssh/ssh_host_ed25519_key", 0o600},
		{"netrc anywhere", "usr/local/share/.netrc", 0o600},
		{"git-credentials anywhere", "opt/tool/.git-credentials", 0o600},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			writeTree(t, root, map[string]os.FileMode{tc.file: tc.mode})
			denied, _ := precheckFlatRootfs(root, 10)
			if len(denied) == 0 {
				t.Fatalf("precheck did not deny %s", tc.file)
			}
		})
	}
}

func TestPrecheckDeniesNonEmptyStockDirs(t *testing.T) {
	for _, dir := range []string{"etc/ssl/private", "etc/apt/auth.conf.d"} {
		t.Run(dir, func(t *testing.T) {
			root := t.TempDir()
			writeTree(t, root, map[string]os.FileMode{dir + "/auth": 0o600})
			denied, _ := precheckFlatRootfs(root, 10)
			if len(denied) == 0 {
				t.Fatalf("precheck did not deny a non-empty %s", dir)
			}
			// The same directory empty is the stock, allowed shape.
			empty := t.TempDir()
			if err := os.MkdirAll(filepath.Join(empty, dir), 0o710); err != nil {
				t.Fatal(err)
			}
			denied, _ = precheckFlatRootfs(empty, 10)
			if len(denied) != 0 {
				t.Fatalf("empty %s must be allowed, got %v", dir, denied)
			}
		})
	}
}

func TestPrecheckSkipsPrivateTopLevelContents(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]os.FileMode{
		"home/agent/.ssh/id_ed": 0o600, // would be denied if home were inspected
		"workspace/.netrc":      0o600,
	})
	// An unreadable home directory must not fail the precheck: the copier
	// never enters it.
	if err := os.Chmod(filepath.Join(root, "home"), 0o000); err != nil {
		t.Fatal(err)
	}
	denied, unreadable := precheckFlatRootfs(root, 10)
	if len(denied) != 0 || len(unreadable) != 0 {
		t.Fatalf("private top-level trees must be skipped: denied=%v unreadable=%v", denied, unreadable)
	}
}

func TestPrecheckReportsUnreadableEntries(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can read mode-000 entries; the check is only meaningful as an unprivileged identity")
	}
	root := t.TempDir()
	writeTree(t, root, map[string]os.FileMode{"var/secret": 0o600})
	p := filepath.Join(root, "var/secret")
	if err := os.Chmod(p, 0o000); err != nil {
		t.Fatal(err)
	}
	_, unreadable := precheckFlatRootfs(root, 10)
	if len(unreadable) == 0 || !strings.Contains(unreadable[0], "var/secret") {
		t.Fatalf("unreadable file not reported: %v", unreadable)
	}
}

func TestPrecheckCapsReportedPaths(t *testing.T) {
	root := t.TempDir()
	for i := 0; i < 20; i++ {
		dir := filepath.Join(root, "opt", "d"+string(rune('a'+i%26))+strings.Repeat("z", i))
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, ".netrc"), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	denied, _ := precheckFlatRootfs(root, 7)
	if len(denied) > 7 {
		t.Fatalf("denied list not capped: %d", len(denied))
	}
	if len(denied) == 0 {
		t.Fatal("expected denied entries")
	}
}

// TestPrecheckDeniesSymlinksAtDeniedPaths pins the symlink ordering: the
// credential policy is decided by NAME before the symlink readability skip.
// The copier preserves in-tree symlinks verbatim, so a credential reached by
// its denied name through a link must fail the save exactly like a real file
// there would. (The first implementation skipped symlinks before the policy
// match, which let /root/.netrc -> /var/lib/.netrc through.)
func TestPrecheckDeniesSymlinksAtDeniedPaths(t *testing.T) {
	tests := []struct {
		name   string
		link   string // the symlink, relative to root
		target string // its target, relative to root (created as a file or dir)
		dir    bool
	}{
		{"netrc by link", "root/.netrc", "var/lib/.netrc", false},
		{"ssh dir by link", "root/.ssh", "opt/keys", true},
		{"host key by link", "etc/ssh/ssh_host_ed25519_key", "var/lib/hostkey", false},
		{"basename by link", "usr/local/bin/.netrc", "var/lib/other", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			target := filepath.Join(root, tc.target)
			if tc.dir {
				if err := os.MkdirAll(target, 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(target, "id_ed25519"), []byte("x"), 0o600); err != nil {
					t.Fatal(err)
				}
			} else {
				writeTree(t, root, map[string]os.FileMode{tc.target: 0o600})
			}
			link := filepath.Join(root, tc.link)
			if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink("/"+tc.target, link); err != nil {
				t.Fatal(err)
			}
			denied, _ := precheckFlatRootfs(root, 10)
			if len(denied) == 0 {
				t.Fatalf("precheck did not deny the symlink at %s", tc.link)
			}
			found := false
			for _, d := range denied {
				if d == tc.link {
					found = true
				}
			}
			if !found {
				t.Fatalf("denied list %v does not name the symlink %s", denied, tc.link)
			}
		})
	}
}

// TestPrecheckStockDirSymlinkJudgedByTarget pins the DirContents rule for a
// symlink: the stock-empty directories are judged by CONTENT, so a link
// there follows its in-tree target — a populated target denies, an empty
// one passes, and an escaping/dangling link (dropped by the copier) carries
// nothing and passes.
func TestPrecheckStockDirSymlinkJudgedByTarget(t *testing.T) {
	t.Run("populated in-tree target denies", func(t *testing.T) {
		root := t.TempDir()
		writeTree(t, root, map[string]os.FileMode{"var/lib/ssl-private/server.key": 0o600})
		if err := os.MkdirAll(filepath.Join(root, "etc/ssl"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("/var/lib/ssl-private", filepath.Join(root, "etc/ssl/private")); err != nil {
			t.Fatal(err)
		}
		denied, _ := precheckFlatRootfs(root, 10)
		if len(denied) == 0 || denied[0] != "etc/ssl/private" {
			t.Fatalf("populated stock dir by link not denied: %v", denied)
		}
	})
	t.Run("empty in-tree target passes", func(t *testing.T) {
		root := t.TempDir()
		if err := os.MkdirAll(filepath.Join(root, "var/lib/ssl-private"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(root, "etc/ssl"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("/var/lib/ssl-private", filepath.Join(root, "etc/ssl/private")); err != nil {
			t.Fatal(err)
		}
		denied, unreadable := precheckFlatRootfs(root, 10)
		if len(denied) != 0 || len(unreadable) != 0 {
			t.Fatalf("empty stock dir by link: denied=%v unreadable=%v", denied, unreadable)
		}
	})
	t.Run("escaping link passes", func(t *testing.T) {
		// A RELATIVE target that climbs out of the rootfs: the copier drops
		// it, so nothing of the host directory it names reaches the template.
		// (A guest-absolute "/x" target is rooted INSIDE the rootfs by the
		// copier, so it can never name a host path.)
		root := t.TempDir()
		outside := t.TempDir()
		if err := os.WriteFile(filepath.Join(outside, "server.key"), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(root, "etc/ssl"), 0o755); err != nil {
			t.Fatal(err)
		}
		rel, err := filepath.Rel(filepath.Join(root, "etc/ssl"), outside)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(rel, filepath.Join(root, "etc/ssl/private")); err != nil {
			t.Fatal(err)
		}
		denied, unreadable := precheckFlatRootfs(root, 10)
		if len(denied) != 0 || len(unreadable) != 0 {
			t.Fatalf("escaping link: denied=%v unreadable=%v", denied, unreadable)
		}
	})
}

// TestPrecheckReportsUnwalkableRoot pins the fail-closed root handling: a
// missing root (WalkDir cannot start) and a root whose listing fails are
// reported as unreadable instead of passing as an empty clean tree.
func TestPrecheckReportsUnwalkableRoot(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "gone")
	if _, unreadable := precheckFlatRootfs(missing, 10); len(unreadable) == 0 || unreadable[0] != "." {
		t.Fatalf("missing root passed the precheck: %v", unreadable)
	}
	if os.Geteuid() == 0 {
		t.Log("root bypasses DAC; the unreadable-root case runs in the unprivileged sub-process")
		return
	}
	root := t.TempDir()
	if err := os.Chmod(root, 0o000); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(root, 0o755)
	if _, unreadable := precheckFlatRootfs(root, 10); len(unreadable) == 0 || unreadable[0] != "." {
		t.Fatalf("unreadable root passed the precheck: %v", unreadable)
	}
}

// TestPrecheckUnreadableAsUnprivilegedIdentity runs the readability checks
// under a dropped identity when the battery runs as root (the usual shape of
// run-round.sh): mode-000 entries are then genuinely unreadable, so the
// readability half of the precheck is exercised in the real battery instead
// of being skipped. The child re-runs this test with SANDSWAP_TEST_UNPRIV=1
// set and reports through the exit code.
func TestPrecheckUnreadableAsUnprivilegedIdentity(t *testing.T) {
	if os.Getenv("SANDSWAP_TEST_UNPRIV") == "1" {
		if os.Geteuid() == 0 {
			t.Fatal("child still root; privilege drop did not apply")
		}
		root := t.TempDir()
		// The temp dir is root-owned 0700 by the parent; hand it over so the
		// unprivileged child can walk it.
		if err := os.Chmod(root, 0o755); err != nil {
			t.Fatal(err)
		}
		writeTree(t, root, map[string]os.FileMode{"var/secret": 0o600})
		if err := os.Chmod(filepath.Join(root, "var/secret"), 0o000); err != nil {
			t.Fatal(err)
		}
		_, unreadable := precheckFlatRootfs(root, 10)
		if len(unreadable) == 0 || !strings.Contains(unreadable[0], "var/secret") {
			t.Fatalf("unreadable file not reported: %v", unreadable)
		}
		return
	}
	if os.Geteuid() != 0 {
		t.Skip("not root; the direct test covers this")
	}
	// The go-build directory holding this test binary is root-only 0700 (and
	// so is every t.TempDir() parent); the unprivileged child needs a
	// world-traversable copy of the binary to exec.
	dir, err := os.MkdirTemp("", "sandswap-unpriv-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(dir, "template.test")
	data, err := os.ReadFile(os.Args[0])
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bin, data, 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, "-test.run=^TestPrecheckUnreadableAsUnprivilegedIdentity$", "-test.v")
	cmd.Env = append(os.Environ(), "SANDSWAP_TEST_UNPRIV=1")
	nobody := uint32(65534)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Credential: &syscall.Credential{Uid: nobody, Gid: nobody, NoSetGroups: true},
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("unprivileged child failed: %v\n%s", err, out)
	}
}

// TestPrecheckSymlinkedRoot pins the root resolution: the volume root may be
// reached through a symlinked storage path. Comparing its lexical form
// against an evaluated symlink target would misjudge every in-tree link as
// escaping and silently drop the DirContents content check.
func TestPrecheckSymlinkedRoot(t *testing.T) {
	// The realistic shape: the volumes tree lives on a mounted store reached
	// through a symlinked path, and the volume directory itself is reached
	// through that link (WalkDir stats the root's ancestors, so the root
	// resolves to a real directory).
	realParent := t.TempDir()
	vol := filepath.Join(realParent, "vol")
	if err := os.MkdirAll(vol, 0o755); err != nil {
		t.Fatal(err)
	}
	writeTree(t, vol, map[string]os.FileMode{"var/lib/ssl-private/server.key": 0o600})
	if err := os.MkdirAll(filepath.Join(vol, "etc/ssl"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/var/lib/ssl-private", filepath.Join(vol, "etc/ssl/private")); err != nil {
		t.Fatal(err)
	}
	linkParent := filepath.Join(t.TempDir(), "store-link")
	if err := os.Symlink(realParent, linkParent); err != nil {
		t.Fatal(err)
	}
	denied, unreadable := precheckFlatRootfs(filepath.Join(linkParent, "vol"), 10)
	if len(unreadable) != 0 {
		t.Fatalf("symlinked root reported unreadable: %v", unreadable)
	}
	if len(denied) == 0 || denied[0] != "etc/ssl/private" {
		t.Fatalf("populated stock dir not denied through a symlinked root: %v", denied)
	}
}
