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

#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <dirent.h>
#include <errno.h>
#include <time.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <sys/types.h>

static double now_ms(void) {
    struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000.0 + ts.tv_nsec / 1e6;
}
static char buf[64*1024];
static int D, F, B;

static int create_tree(const char *root, int meta) {
    int rfd = open(root, O_RDONLY|O_DIRECTORY);
    if (rfd < 0) { perror("open root"); return 1; }
    for (int d = 0; d < D; d++) {
        char dn[32]; snprintf(dn, sizeof dn, "d%04d", d);
        if (mkdirat(rfd, dn, 0755) < 0) { perror("mkdirat"); return 1; }
        int dfd = openat(rfd, dn, O_RDONLY|O_DIRECTORY);
        if (dfd < 0) { perror("openat dir"); return 1; }
        for (int f = 0; f < F; f++) {
            char fn[32]; snprintf(fn, sizeof fn, "f%05d", f);
            int fd = openat(dfd, fn, O_CREAT|O_WRONLY|O_TRUNC, 0644);
            if (fd < 0) { perror("openat create"); return 1; }
            int left = B;
            while (left > 0) {
                int n = left > (int)sizeof(buf) ? (int)sizeof(buf) : left;
                if (write(fd, buf, n) != n) { perror("write"); return 1; }
                left -= n;
            }
            if (meta) {
                if (fchmod(fd, 0644) < 0) { perror("fchmod"); return 1; }
                struct timespec ts[2] = {{1700000000,0},{1700000000,0}};
                if (futimens(fd, ts) < 0 && errno != ENOSYS && errno != EPERM) { perror("futimens"); return 1; }
            }
            if (close(fd) < 0) { perror("close"); return 1; }
        }
        close(dfd);
    }
    close(rfd);
    return 0;
}

static int read_tree(const char *root) {
    long total = 0;
    int rfd = open(root, O_RDONLY|O_DIRECTORY);
    if (rfd < 0) { perror("open root"); return 1; }
    for (int d = 0; d < D; d++) {
        char dn[32]; snprintf(dn, sizeof dn, "d%04d", d);
        int dfd = openat(rfd, dn, O_RDONLY|O_DIRECTORY);
        if (dfd < 0) { perror("openat dir"); return 1; }
        for (int f = 0; f < F; f++) {
            char fn[32]; snprintf(fn, sizeof fn, "f%05d", f);
            int fd = openat(dfd, fn, O_RDONLY);
            if (fd < 0) { perror("openat read"); return 1; }
            for (;;) {
                ssize_t n = read(fd, buf, sizeof buf);
                if (n < 0) { perror("read"); return 1; }
                if (n == 0) break;
                total += n;
            }
            close(fd);
        }
        close(dfd);
    }
    close(rfd);
    fprintf(stderr, "read_bytes=%ld\n", total);
    return 0;
}

static int stat_tree(const char *root) {
    long n = 0;
    int rfd = open(root, O_RDONLY|O_DIRECTORY);
    if (rfd < 0) { perror("open root"); return 1; }
    for (int d = 0; d < D; d++) {
        char dn[32]; snprintf(dn, sizeof dn, "d%04d", d);
        int dfd = openat(rfd, dn, O_RDONLY|O_DIRECTORY);
        if (dfd < 0) { perror("openat dir"); return 1; }
        DIR *dir = fdopendir(dup(dfd));
        struct dirent *de;
        while ((de = readdir(dir))) {
            if (de->d_name[0] == '.') continue;
            struct stat st;
            if (fstatat(dfd, de->d_name, &st, AT_SYMLINK_NOFOLLOW) < 0) { perror("fstatat"); return 1; }
            n++;
        }
        closedir(dir);
        for (int f = 0; f < F; f++) {
            char fn[32]; snprintf(fn, sizeof fn, "f%05d", f);
            struct stat st;
            if (fstatat(dfd, fn, &st, AT_SYMLINK_NOFOLLOW) < 0) { perror("fstatat"); return 1; }
            n++;
        }
        close(dfd);
    }
    close(rfd);
    fprintf(stderr, "stat_entries=%ld\n", n);
    return 0;
}

static int unlink_tree(const char *root) {
    int rfd = open(root, O_RDONLY|O_DIRECTORY);
    if (rfd < 0) { perror("open root"); return 1; }
    for (int d = 0; d < D; d++) {
        char dn[32]; snprintf(dn, sizeof dn, "d%04d", d);
        int dfd = openat(rfd, dn, O_RDONLY|O_DIRECTORY);
        if (dfd < 0) { perror("openat dir"); return 1; }
        for (int f = 0; f < F; f++) {
            char fn[32]; snprintf(fn, sizeof fn, "f%05d", f);
            if (unlinkat(dfd, fn, 0) < 0) { perror("unlinkat"); return 1; }
        }
        close(dfd);
        if (unlinkat(rfd, dn, AT_REMOVEDIR) < 0) { perror("rmdir"); return 1; }
    }
    close(rfd);
    return 0;
}


static int big_io(const char *path, long mb, int do_sync) {
    int fd = open(path, O_CREAT|O_WRONLY|O_TRUNC, 0644);
    if (fd < 0) { perror("open big"); return 1; }
    memset(buf, 0x5a, sizeof(buf));
    long left = mb * 1024L * 1024L;
    while (left > 0) {
        int n = left > (long)sizeof(buf) ? (int)sizeof(buf) : (int)left;
        if (write(fd, buf, n) != n) { perror("write big"); return 1; }
        left -= n;
    }
    if (do_sync) {
        double ts = now_ms();
        if (fsync(fd) < 0) { perror("fsync big"); return 1; }
        printf("PHASE=fsync ms=%.3f\n", now_ms()-ts);
    }
    close(fd);
    return 0;
}

static int run_tar(const char *arc, const char *dest) {
    double t0 = now_ms();
    pid_t p = fork();
    if (p == 0) {
        if (chdir(dest) < 0) _exit(101);
        char *argv[] = {"/bin/busybox", "tar", "xf", (char*)arc, NULL};
        execv("/bin/busybox", argv);
        _exit(102);
    }
    int st = 0; wait4(p, &st, 0, NULL);
    double dt = now_ms() - t0;
    if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) { fprintf(stderr, "tar failed status=%d\n", st); return 1; }
    printf("PHASE=tar ms=%.3f\n", dt);
    return 0;
}


static int single_io(const char *path, int bytes, int iters) {
    if (bytes > (int)sizeof(buf)) bytes = (int)sizeof(buf);
    memset(buf, 0x3c, sizeof(buf));
    for (int i = 0; i < iters; i++) {
        int fd = open(path, O_CREAT|O_WRONLY|O_TRUNC, 0644);
        if (fd < 0) { perror("single open write"); return 1; }
        if (write(fd, buf, bytes) != bytes) { perror("single write"); return 1; }
        close(fd);
        fd = open(path, O_RDONLY);
        if (fd < 0) { perror("single open read"); return 1; }
        int total = 0;
        for (;;) {
            ssize_t n = read(fd, buf, sizeof buf);
            if (n < 0) { perror("single read"); return 1; }
            if (n == 0) break;
            total += n;
        }
        close(fd);
        if (total != bytes) { fprintf(stderr, "short read %d\n", total); return 1; }
    }
    return 0;
}

static int tar_create(const char *arc, const char *srcdir) {
    char tmp[4096];
    snprintf(tmp, sizeof tmp, "%s", srcdir);
    char *slash = strrchr(tmp, '/');
    const char *base = srcdir;
    const char *parent = ".";
    if (slash) { *slash = 0; parent = tmp[0] ? tmp : "/"; base = slash + 1; }
    double t0 = now_ms();
    pid_t p = fork();
    if (p == 0) {
        if (chdir(parent) < 0) _exit(101);
        char *argv[] = {"/bin/busybox", "tar", "cf", (char*)arc, (char*)base, NULL};
        execv("/bin/busybox", argv);
        _exit(102);
    }
    int st = 0; wait4(p, &st, 0, NULL);
    double dt = now_ms() - t0;
    if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) { fprintf(stderr, "tar_create failed status=%d\n", st); return 1; }
    printf("PHASE=tar_create ms=%.3f\n", dt);
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 2) { fprintf(stderr, "usage: bench_io create|read|stat|unlink <root> <D> <F> <B> [meta] | tar <arc> <dest>\n"); return 2; }
    const char *mode = argv[1];
    if (strcmp(mode, "tar") == 0) {
        if (argc < 4) return 2;
        return run_tar(argv[2], argv[3]);
    }
    if (strcmp(mode, "tar_create") == 0) {
        if (argc < 4) return 2;
        return tar_create(argv[2], argv[3]);
    }
    if (strcmp(mode, "single") == 0) {
        if (argc < 5) return 2;
        double t0 = now_ms();
        int rc = single_io(argv[2], atoi(argv[3]), atoi(argv[4]));
        double dt = now_ms() - t0;
        printf("PHASE=single iters=%d bytes=%d ms=%.3f avg_us=%.3f\n", atoi(argv[4]), atoi(argv[3]), dt, dt*1000.0/atoi(argv[4]));
        return rc;
    }
    if (strcmp(mode, "big") == 0) {
        if (argc < 4) return 2;
        double t0 = now_ms();
        int rc = big_io(argv[2], atol(argv[3]), argc > 4 ? atoi(argv[4]) : 0);
        printf("PHASE=big mb=%ld ms=%.3f\n", atol(argv[3]), now_ms()-t0);
        return rc;
    }
    if (argc < 6) return 2;
    const char *root = argv[2];
    D = atoi(argv[3]); F = atoi(argv[4]); B = atoi(argv[5]);
    int meta = (argc > 6 && strcmp(argv[6], "meta") == 0);
    double t0 = now_ms();
    int rc = 0;
    if (strcmp(mode, "create") == 0) rc = create_tree(root, meta);
    else if (strcmp(mode, "read") == 0) rc = read_tree(root);
    else if (strcmp(mode, "stat") == 0) rc = stat_tree(root);
    else if (strcmp(mode, "unlink") == 0) rc = unlink_tree(root);
    else { fprintf(stderr, "unknown mode %s\n", mode); return 2; }
    double dt = now_ms() - t0;
    printf("PHASE=%s dirs=%d files=%d bytes=%d ms=%.3f file_ms=%.4f\n", mode, D, F, B, dt, (D*F)?dt/(D*F):0);
    return rc;
}
