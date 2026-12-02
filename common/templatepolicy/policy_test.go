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

package templatepolicy

import (
	"strings"
	"testing"
)

func TestMatchRules(t *testing.T) {
	tests := []struct {
		name        string
		rel         string
		isDir       bool
		dirNonEmpty bool
		want        bool
	}{
		{"ssh dir", "root/.ssh", true, false, true},
		{"ssh dir with content", "root/.ssh", true, true, true},
		{"ssh sibling is not a prefix match", "root/.sshx", true, false, false},
		// DirPresence matches the directory, not its children: the walker
		// denies /root/.ssh and never descends, so this child is never tested.
		{"nested ssh path", "root/.ssh/id_ed25519", false, false, false},
		{"aws dir", "root/.aws", true, false, true},
		{"gcloud dir", "root/.config/gcloud", true, false, true},
		{"kube dir", "root/.kube", true, false, true},
		{"gnupg dir", "root/.gnupg", true, false, true},

		{"docker config", "root/.docker/config.json", false, false, true},
		{"netrc root", "root/.netrc", false, false, true},
		{"netrc anywhere", "home/other/.netrc", false, false, true},
		{"git-credentials anywhere", "usr/share/.git-credentials", false, false, true},
		{"npmrc root", "root/.npmrc", false, false, true},
		{"pypirc root", "root/.pypirc", false, false, true},
		{"apt auth.conf", "etc/apt/auth.conf", false, false, true},

		{"apt auth.conf.d empty stock dir", "etc/apt/auth.conf.d", true, false, false},
		{"apt auth.conf.d with a file", "etc/apt/auth.conf.d", true, true, true},
		{"ssl private empty stock dir", "etc/ssl/private", true, false, false},
		{"ssl private with a key", "etc/ssl/private", true, true, true},

		{"ssh host ed25519 key", "etc/ssh/ssh_host_ed25519_key", false, false, true},
		{"ssh host rsa key", "etc/ssh/ssh_host_rsa_key", false, false, true},
		{"ssh host public key is allowed", "etc/ssh/ssh_host_ed25519_key.pub", false, false, false},

		{"shadow is explicitly allowed", "etc/shadow", false, false, false},
		{"gshadow is explicitly allowed", "etc/gshadow", false, false, false},
		{"ordinary rootfs file", "usr/bin/python3", false, false, false},
		{"ordinary workspace file", "workspace/app.py", false, false, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, got := Match(tc.rel, tc.isDir, tc.dirNonEmpty)
			if got != tc.want {
				t.Fatalf("Match(%q, isDir=%v, nonEmpty=%v) = %v, want %v", tc.rel, tc.isDir, tc.dirNonEmpty, got, tc.want)
			}
		})
	}
}

// root/.ssh/id_ed25519 is inside a DirPresence directory: the walker denies
// the directory itself and never descends, so Match is not asked about the
// child. The test above pins that the child alone is not a basename rule.
func TestMatchDirContentsHelper(t *testing.T) {
	for _, p := range []string{"etc/apt/auth.conf.d", "etc/ssl/private"} {
		if _, ok := MatchDirContents(p); !ok {
			t.Errorf("MatchDirContents(%q) = false, want true", p)
		}
		if _, ok := MatchDirContents("/" + p); !ok {
			t.Errorf("MatchDirContents(/%s) = false, want true", p)
		}
	}
	if _, ok := MatchDirContents("etc/ssl"); ok {
		t.Error("MatchDirContents(etc/ssl) = true, want false")
	}
}

func TestSkipTopLevelDirs(t *testing.T) {
	got := strings.Join(SkipTopLevelDirs, ",")
	if got != "home,workspace" {
		t.Fatalf("SkipTopLevelDirs = %q", got)
	}
}

func TestPrepCommandCoversEveryRule(t *testing.T) {
	cmd := PrepCommand()
	for _, want := range []string{
		"command -v find",
		"command -v chmod",
		"-path '/proc'",
		"-path '/sys'",
		"-path '/dev'",
		"-path '/tmp'",
		"-path '/home'",
		"-path '/workspace'",
		"-path '/root/.ssh'",
		"-path '/root/.aws'",
		"-path '/root/.config/gcloud'",
		"-path '/root/.kube'",
		"-path '/root/.gnupg'",
		"-path '/root/.docker/config.json'",
		"-path '/root/.netrc'",
		"-path '/root/.npmrc'",
		"-path '/root/.pypirc'",
		"-path '/root/.git-credentials'",
		"-path '/etc/apt/auth.conf'",
		"-path '/etc/apt/auth.conf.d'",
		"-path '/etc/ssl/private'",
		"-path '/etc/ssh/ssh_host_*_key'",
		"-name '.netrc'",
		"-name '.git-credentials'",
		"-type d -exec chmod g+rx {} + 2>/dev/null || true",
		"-type f -exec chmod g+r {} + 2>/dev/null || true",
		"-type f -perm -100 -exec chmod g+x {} + 2>/dev/null || true",
		"-xdev",
	} {
		if !strings.Contains(cmd, want) {
			t.Errorf("PrepCommand() missing %q\n%s", want, cmd)
		}
	}
	// The command must be one script; each pass is its own line.
	if lines := strings.Count(cmd, "find /"); lines != 3 {
		t.Errorf("PrepCommand() has %d find passes, want 3", lines)
	}
}

func TestShQuote(t *testing.T) {
	if got := shQuote("a'b"); got != `'a'\''b'` {
		t.Fatalf("shQuote = %s", got)
	}
}
