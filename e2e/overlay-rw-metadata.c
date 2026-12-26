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
//
// Guest probe for overlay-rw.sh. Exercise the actual FUSE interface without
// depending on an Ubuntu image, a package mirror or the metadata wire format.
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <unistd.h>

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "%s failed at line %d (errno %d)\n", #expr, __LINE__, errno); \
    exit(1); \
} } while (0)

static const char *lower = "/etc/ovl-truncate";
static const char *moved = "/ovl-after/file";
static const char *hard_src = "/ovl-hard-src";
static const char *hard_link = "/ovl-hard-link";
static const char *open_path = "/ovl-open";
static const char *names[] = {".sandswap-meta", ".sandswap-meta.tmp", ".sandswap-tmp-meta-pending"};

static char long_dir[4096];
static char long_file1[4096];
static char long_file2[4096];
static char long_xname[256];

static void build_long_paths(void)
{
    CHECK(sizeof(long_file1) >= 4096);
    strcpy(long_dir, "/lp");
    for (int i = 0; i < 16; ++i) {
        char comp[251];
        memset(comp, 'a' + (i % 20), 250);
        comp[250] = 0;
        CHECK(strlen(long_dir) + 1 + strlen(comp) < sizeof(long_dir));
        strcat(long_dir, "/");
        strcat(long_dir, comp);
    }
    char tail[61];
    memset(tail, 'z', 60);
    tail[60] = 0;
    strcat(long_dir, "/");
    strcat(long_dir, tail);
    CHECK(strlen(long_dir) < 4090);
    snprintf(long_file1, sizeof(long_file1), "%s/f1", long_dir);
    snprintf(long_file2, sizeof(long_file2), "%s/f2", long_dir);
    CHECK(strlen(long_file1) < 4096 && strlen(long_file2) < 4096);
    strcpy(long_xname, "user.");
    for (size_t i = 5; i < 255; ++i)
        long_xname[i] = 'n';
    long_xname[255] = 0;
}

static void check_hidden(void)
{
    DIR *dir = opendir("/");
    CHECK(dir);
    const size_t count = sizeof(names) / sizeof(names[0]);
    struct dirent *entry;
    errno = 0;
    while ((entry = readdir(dir))) {
        for (size_t i = 0; i < count; ++i)
            CHECK(strcmp(entry->d_name, names[i]));
    }
    CHECK(errno == 0);
    for (size_t i = 0; i < count; ++i) {
        struct stat st;
        CHECK(fstatat(dirfd(dir), names[i], &st, AT_SYMLINK_NOFOLLOW) == -1 && errno == ENOENT);
        CHECK(openat(dirfd(dir), names[i], O_RDONLY) == -1 && errno == ENOENT);
    }
    CHECK(closedir(dir) == 0);
}

static void write_metadata(void)
{
    CHECK(chown(lower, 0, 1234) == 0);
    CHECK(chmod(lower, 0600) == 0);
    check_hidden();
    int fd = open(lower, O_CREAT | O_TRUNC | O_WRONLY, 0666);
    CHECK(fd >= 0 && close(fd) == 0);

    // Truncating a lower file materializes its parent as a merged
    // directory. Moving it into a new opaque parent must keep its origin.
    CHECK(truncate("/ovl-merged/shorten", 3) == 0);
    struct stat st;
    CHECK(stat("/ovl-merged", &st) == 0);
    CHECK((st.st_mode & 07777) == 0755);
    CHECK(mkdir("/ovl-parent", 0755) == 0);
    CHECK(rename("/ovl-merged", "/ovl-parent/moved") == 0);

    CHECK(mkdir("/ovl-before", 0700) == 0);
    const char *src = "/ovl-before/file";
    fd = open(src, O_CREAT | O_EXCL | O_WRONLY, 0600);
    CHECK(fd >= 0 && close(fd) == 0);
    CHECK(setxattr(src, "user.move", "kept", 4, 0) == 0);
    CHECK(rename("/ovl-before", "/ovl-after") == 0);

    // Hard links share virtual metadata and xattrs; unlinking one name
    // leaves them on the other.
    static char hard_data[8192];
    for (size_t j = 0; j < sizeof(hard_data); ++j)
        hard_data[j] = (char)(j * 7 + 3);
    fd = open(hard_src, O_CREAT | O_EXCL | O_RDWR, 0640);
    CHECK(fd >= 0);
    CHECK(write(fd, "hard", 4) == 4 && close(fd) == 0);
    CHECK(chmod(hard_src, 0640) == 0);
    CHECK(chown(hard_src, 0, 4321) == 0);
    CHECK(setxattr(hard_src, "user.hard", hard_data, sizeof(hard_data), 0) == 0);
    CHECK(link(hard_src, hard_link) == 0);
    CHECK(stat(hard_link, &st) == 0);
    CHECK((st.st_mode & 07777) == 0640 && st.st_gid == 4321);
    char hard_read[sizeof(hard_data)];
    CHECK(getxattr(hard_link, "user.hard", hard_read, sizeof(hard_read)) == (ssize_t)sizeof(hard_data));
    CHECK(memcmp(hard_data, hard_read, sizeof(hard_data)) == 0);
    CHECK(chmod(hard_link, 0600) == 0);
    CHECK(setxattr(hard_link, "user.linkonly", "L", 1, XATTR_CREATE) == 0);
    struct stat shared;
    CHECK(stat(hard_src, &shared) == 0);
    CHECK((shared.st_mode & 07777) == 0600);
    char shared_only[2] = {0};
    CHECK(getxattr(hard_src, "user.linkonly", shared_only, sizeof(shared_only)) == 1);
    CHECK(shared_only[0] == 'L');
    CHECK(unlink(hard_src) == 0);

    // An open-but-unlinked inode keeps its frozen metadata snapshot after a
    // same-name file is recreated; fd operations stay confined to that inode.
    fd = open(open_path, O_CREAT | O_EXCL | O_RDWR, 0660);
    CHECK(fd >= 0);
    CHECK(fchmod(fd, 0640) == 0);
    CHECK(fchown(fd, 0, 5678) == 0);
    struct stat fst;
    CHECK(fstat(fd, &fst) == 0);
    CHECK((fst.st_mode & 07777) == 0640 && fst.st_gid == 5678);
    CHECK(unlink(open_path) == 0);
    CHECK(fstat(fd, &fst) == 0);
    CHECK((fst.st_mode & 07777) == 0640 && fst.st_gid == 5678);
    int newfd = open(open_path, O_CREAT | O_EXCL | O_WRONLY, 0600);
    CHECK(newfd >= 0 && close(newfd) == 0);
    CHECK(stat(open_path, &st) == 0);
    CHECK((st.st_mode & 07777) == 0600 && st.st_gid == 0);
    CHECK(fchmod(fd, 0400) == 0);
    CHECK(fstat(fd, &fst) == 0 && (fst.st_mode & 07777) == 0400);
    CHECK(stat(open_path, &st) == 0 && (st.st_mode & 07777) == 0600);
    CHECK(close(fd) == 0);

    // Fill the aggregate xattr budget, then reuse the bytes of one
    // removed name. A monotonic leak of masked names fails this check.
    static char data[32768];
    char key[32];
    int i;
    for (i = 0; i < 256; ++i) {
        snprintf(key, sizeof(key), "user.fill%03d", i);
        if (setxattr(moved, key, data, sizeof(data), XATTR_CREATE) == -1)
            break;
    }
    CHECK(i > 0 && i < 256 && errno == ENOSPC);
    CHECK(getxattr(moved, key, NULL, 0) == -1 && errno == ENODATA);
    CHECK(removexattr(moved, "user.fill000") == 0);
    data[0] = 'x';
    CHECK(setxattr(moved, "user.reclaim", data, sizeof(data), XATTR_CREATE) == 0);
    // Same-file hard links: rename(a, b) where both names share the host
    // inode is a no-op and metadata stays shared.
    fd = open("/ovl-same", O_CREAT | O_EXCL | O_RDWR, 0600);
    CHECK(fd >= 0 && close(fd) == 0);
    CHECK(chmod("/ovl-same", 0600) == 0);
    CHECK(link("/ovl-same", "/ovl-same-link") == 0);
    CHECK(rename("/ovl-same", "/ovl-same-link") == 0);
    CHECK(stat("/ovl-same", &st) == 0 && stat("/ovl-same-link", &st) == 0);
    CHECK(chmod("/ovl-same-link", 0640) == 0);
    CHECK(stat("/ovl-same", &st) == 0 && (st.st_mode & 07777) == 0640);

    // Long metadata keys (path > 4076 bytes, and a 255-byte xattr name):
    // B+tree splits must keep working at the maximum path length.
    CHECK(mkdir("/lp", 0755) == 0);
    char cur[4096];
    strcpy(cur, "/lp");
    for (int i = 0; i < 16; ++i) {
        char comp[251];
        memset(comp, 'a' + (i % 20), 250);
        comp[250] = 0;
        strcat(cur, "/");
        strcat(cur, comp);
        if (mkdir(cur, 0755) != 0) {
            fprintf(stderr, "long mkdir i=%d len=%zu errno=%d\n", i, strlen(cur), errno);
            exit(1);
        }
    }
    char tail[61];
    memset(tail, 'z', 60);
    tail[60] = 0;
    strcat(cur, "/");
    strcat(cur, tail);
    CHECK(mkdir(cur, 0755) == 0);
    fd = open(long_file1, O_CREAT | O_EXCL | O_WRONLY, 0600);
    CHECK(fd >= 0 && close(fd) == 0);
    CHECK(chmod(long_file1, 0600) == 0);
    fd = open(long_file2, O_CREAT | O_EXCL | O_WRONLY, 0600);
    CHECK(fd >= 0 && close(fd) == 0);
    CHECK(chmod(long_file2, 0640) == 0);
    CHECK(setxattr(long_file1, long_xname, "long", 4, 0) == 0);

    // Leave a final small, unsynced record to exercise dirty metadata release.
    CHECK(chmod(moved, 0640) == 0);
}

static void verify_metadata(void)
{
    struct stat st;
    CHECK(stat(lower, &st) == 0 && st.st_size == 0);
    CHECK((st.st_mode & 07777) == 0600 && st.st_uid == 0 && st.st_gid == 1234);
    CHECK(stat("/ovl-merged", &st) == -1 && errno == ENOENT);
    CHECK(stat("/ovl-parent/moved", &st) == 0);
    CHECK((st.st_mode & 07777) == 0755);
    CHECK(stat("/ovl-parent/moved/lower", &st) == 0 && st.st_size == 6);
    int fd = open("/ovl-parent/moved/shorten", O_RDONLY);
    char prefix[4];
    CHECK(fd >= 0 && read(fd, prefix, sizeof(prefix)) == 3);
    CHECK(memcmp(prefix, "pre", 3) == 0 && close(fd) == 0);
    CHECK(stat("/ovl-before", &st) == -1 && errno == ENOENT);
    CHECK(stat(moved, &st) == 0 && (st.st_mode & 07777) == 0640);
    char data[32768];
    CHECK(getxattr(moved, "user.move", data, sizeof(data)) == 4);
    CHECK(memcmp(data, "kept", 4) == 0);
    CHECK(getxattr(moved, "user.fill000", NULL, 0) == -1 && errno == ENODATA);
    CHECK(getxattr(moved, "user.reclaim", data, sizeof(data)) == sizeof(data));
    CHECK(data[0] == 'x');
    CHECK(stat(hard_src, &st) == -1 && errno == ENOENT);
    CHECK(stat(hard_link, &st) == 0);
    CHECK((st.st_mode & 07777) == 0600 && st.st_gid == 4321);
    static char hard_data_check[8192];
    for (size_t j = 0; j < sizeof(hard_data_check); ++j)
        hard_data_check[j] = (char)(j * 7 + 3);
    char hard_read[sizeof(hard_data_check)];
    CHECK(getxattr(hard_link, "user.hard", hard_read, sizeof(hard_read)) == (ssize_t)sizeof(hard_data_check));
    CHECK(memcmp(hard_data_check, hard_read, sizeof(hard_read)) == 0);
    char only[2] = {0};
    CHECK(getxattr(hard_link, "user.linkonly", only, sizeof(only)) == 1 && only[0] == 'L');
    CHECK(stat(open_path, &st) == 0);
    CHECK((st.st_mode & 07777) == 0600 && st.st_uid == 0 && st.st_gid == 0);
    CHECK(stat("/ovl-same", &st) == 0 && (st.st_mode & 07777) == 0640);
    CHECK(stat("/ovl-same-link", &st) == 0 && (st.st_mode & 07777) == 0640);
    CHECK(stat(long_dir, &st) == 0 && (st.st_mode & 07777) == 0755);
    CHECK(stat(long_file1, &st) == 0 && (st.st_mode & 07777) == 0600);
    CHECK(stat(long_file2, &st) == 0 && (st.st_mode & 07777) == 0640);
    char long_val[8] = {0};
    CHECK(getxattr(long_file1, long_xname, long_val, sizeof(long_val)) == 4);
    CHECK(memcmp(long_val, "long", 4) == 0);
}

int main(int argc, char **argv)
{
    CHECK(argc == 2);
    build_long_paths();
    check_hidden();
    if (strcmp(argv[1], "write") == 0)
        write_metadata();
    else
        CHECK(strcmp(argv[1], "verify") == 0);
    verify_metadata();
    puts("metadata-ok");
    return 0;
}
