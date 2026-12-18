// SPDX-License-Identifier: BUSL-1.1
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
static const char *names[] = {".sandswap-meta", ".sandswap-meta.tmp"};

static void check_hidden(void)
{
    DIR *dir = opendir("/");
    CHECK(dir);
    struct dirent *entry;
    errno = 0;
    while ((entry = readdir(dir))) {
        CHECK(strcmp(entry->d_name, names[0]) && strcmp(entry->d_name, names[1]));
    }
    CHECK(errno == 0);
    for (size_t i = 0; i < 2; ++i) {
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
    // Leave a final small, unsynced record to exercise dirty-WAL release.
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
}

int main(int argc, char **argv)
{
    CHECK(argc == 2);
    check_hidden();
    if (strcmp(argv[1], "write") == 0)
        write_metadata();
    else
        CHECK(strcmp(argv[1], "verify") == 0);
    verify_metadata();
    puts("metadata-ok");
    return 0;
}
