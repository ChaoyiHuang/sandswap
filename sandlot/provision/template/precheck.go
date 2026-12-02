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
	"io"
	"os"
	"path/filepath"
	"strings"

	"common/templatepolicy"
)

// precheckFlatRootfs runs the capture policy (common/templatepolicy) over the
// flat volume's rootfs subset before any staging, returning up to max paths:
// denied (denylisted credentials) and unreadable (entries the provision
// identity cannot read — reported here instead of as a mid-copy EACCES).
//
// Like the copy, it never inspects the contents of top-level home/ and
// workspace/ and skips the root's volume control files. Readability is
// checked with the same open/ReadDir operations the copy performs, so the
// two cannot disagree (ACLs included).
func precheckFlatRootfs(root string, max int) (denied, unreadable []string) {
	if max <= 0 {
		max = 10
	}
	limitReached := func() bool { return len(denied)+len(unreadable) >= max }
	add := func(dst *[]string, rel string) {
		if len(*dst) < max {
			*dst = append(*dst, rel)
		}
	}

	walkErr := filepath.WalkDir(root, func(p string, d os.DirEntry, walkErr error) error {
		if limitReached() {
			return filepath.SkipAll
		}
		rel, rerr := filepath.Rel(root, p)
		if rerr != nil {
			return nil
		}
		if rel == "." {
			// The root itself: a ReadDir failure here means the copier cannot
			// even list the top level — report the root, do not pass silently.
			if walkErr != nil {
				add(&unreadable, ".")
			}
			return nil
		}
		rel = filepath.ToSlash(rel)

		// Private top-level trees: keep the entry, never descend. They are
		// intentionally allowed to be unreadable by the provision identity.
		if !strings.Contains(rel, "/") && templatepolicy.IsSkippedTopLevel(rel) {
			if d != nil && d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		// Volume control files at the root are stripped from the copy.
		if !strings.Contains(rel, "/") && isRootControlFile(rel) {
			if d != nil && d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}

		if walkErr != nil {
			// A directory WalkDir could not read (second callback), or an
			// entry that disappeared. Both make the subset unreadable.
			add(&unreadable, rel)
			return nil
		}
		if d == nil {
			return nil
		}
		isSymlink := d.Type()&os.ModeSymlink != 0

		// Credential policy, decided from the path/type alone and BEFORE the
		// symlink skip: a symlink AT a denylisted path is denied like any
		// other entry there. The copier preserves in-tree symlinks verbatim,
		// so /root/.netrc -> /var/lib/.netrc would otherwise carry the
		// credential into the template by its denied name while the target
		// (not denylisted) is copied beside it. DirContents directories are
		// stock-empty in base images, so they need a content check.
		if _, ok := templatepolicy.MatchNoContents(rel, d.IsDir()); ok {
			add(&denied, rel)
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if isSymlink {
			// A DirContents rule names a stock-EMPTY directory; a symlink
			// there is judged by its target, exactly as a real directory is
			// judged by its contents. Only an in-tree target matters (the
			// copier preserves those verbatim; escaping/dangling links are
			// dropped and carry nothing).
			if _, ok := templatepolicy.MatchDirContents(rel); ok {
				if resolved := resolveGuestSymlink(root, p); resolved != "" {
					if nonEmpty, err := dirNonEmpty(resolved); err == nil && nonEmpty {
						add(&denied, rel)
					}
				}
			}
			// Symlink targets are read by readlinkat, which needs no file
			// read permission on the target.
			return nil
		}
		if d.IsDir() {
			if _, ok := templatepolicy.MatchDirContents(rel); ok {
				nonEmpty, err := dirNonEmpty(p)
				if err != nil {
					add(&unreadable, rel)
				} else if nonEmpty {
					add(&denied, rel)
				}
				return filepath.SkipDir
			}
			// Directories are read by WalkDir as it descends; a failure
			// arrives as the second callback with walkErr above.
			return nil
		}
		if d.Type().IsRegular() {
			f, err := os.Open(p)
			if err != nil {
				add(&unreadable, rel)
				return nil
			}
			_ = f.Close()
		}
		return nil
	})
	if walkErr != nil && len(unreadable) == 0 {
		// WalkDir could not even start (the root is missing or its lstat
		// failed): the subset is unreadable as a whole.
		unreadable = append(unreadable, ".")
	}
	return denied, unreadable
}

// dirNonEmpty reports whether the directory holds at least one entry. The
// stock base-image directories under /etc are EMPTY; anything inside is a
// credential or a build residue the policy refuses.
func dirNonEmpty(path string) (bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer f.Close()
	_, rerr := f.Readdirnames(1)
	if rerr == io.EOF {
		return false, nil
	}
	if rerr != nil {
		return false, rerr
	}
	return true, nil
}

// resolveGuestSymlink resolves a symlink inside the copied rootfs the way
// the copier interprets targets (copyfs.copySymlink): an ABSOLUTE target is
// rooted at the rootfs (the guest chroot), a relative one at the link's own
// directory. Returns "" when the link escapes the rootfs or cannot be
// resolved — the copier drops such links, so they carry nothing.
func resolveGuestSymlink(root, link string) string {
	target, err := os.Readlink(link)
	if err != nil {
		return ""
	}
	var resolved string
	if filepath.IsAbs(target) {
		resolved = filepath.Join(root, target)
	} else {
		resolved = filepath.Join(filepath.Dir(link), target)
	}
	// Compare RESOLVED paths on both sides: the volume root itself may be
	// reached through a symlinked storage path (a mounted store behind a
	// link), and comparing its lexical form against an evaluated target
	// would misjudge every in-tree link as escaping.
	realRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return ""
	}
	real, err := filepath.EvalSymlinks(resolved)
	if err != nil {
		return ""
	}
	if !underPath(realRoot, real) {
		return ""
	}
	return real
}

// underPath reports whether target lies inside dir (both compared as
// cleaned absolute paths; a path equals its root).
func underPath(dir, target string) bool {
	dirAbs, err := filepath.Abs(dir)
	if err != nil {
		return false
	}
	targetAbs, err := filepath.Abs(target)
	if err != nil {
		return false
	}
	rel, err := filepath.Rel(dirAbs, targetAbs)
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator)))
}

// isRootControlFile reports whether rel (a root-level name) is one of the
// volume control files stripped from the saved layer.
func isRootControlFile(rel string) bool {
	switch rel {
	case volumeIdentityFile, provisioningMarkerFile, saveStagingMarker:
		return true
	}
	return false
}

// skipTopLevelDirsLimit is the copyfs limit mirror of the private-tree policy:
// top-level home/ and workspace/ entries are created but their contents are
// never copied.
func skipTopLevelDirsLimit() map[string]bool {
	m := make(map[string]bool, len(templatepolicy.SkipTopLevelDirs))
	for _, d := range templatepolicy.SkipTopLevelDirs {
		m[d] = true
	}
	return m
}
