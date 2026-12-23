/*
 * Remembers what a program has flushed, so that a test can tell what a power failure would leave.
 *
 * Preloaded into the program, it takes over fsync and fdatasync. A flush of a file keeps a copy of
 * its contents in $POWER_SHADOW, and a flush of a directory keeps its list of names. Everything
 * else that is on the disk was only ever in memory, as far as the program can know.
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

static void fail(const char *what) { perror(what); abort(); }

/* Inode numbers are used again. Together with the time of birth they are unique. */
static void identify(int fd, const char *name, char *id, size_t size, mode_t *mode) {
  struct statx info;
  if (statx(fd, name, *name ? AT_SYMLINK_NOFOLLOW : AT_EMPTY_PATH, STATX_BASIC_STATS | STATX_BTIME, &info)) { *id = 0; return; }
  if (!(info.stx_mask & STATX_BTIME)) { errno = ENOTSUP; fail("time of birth"); }
  snprintf(id, size, "%llu-%llu", (unsigned long long)info.stx_ino, info.stx_btime.tv_sec * 1000000000ull + info.stx_btime.tv_nsec);
  *mode = info.stx_mode;
}

static void copy(int from, int to) {
  size_t size = 1 << 20;
  char *buffer = malloc(size);
  off_t at = 0;
  if (!buffer) fail("malloc");
  for (;;) {
    ssize_t count = pread(from, buffer, size, at);
    if (count < 0) fail("read");
    if (!count) { free(buffer); return; }
    if (write(to, buffer, count) != count) fail("write");
    at += count;
  }
}

static void list(const char *path, int to) {
  DIR *directory = opendir(path);
  if (!directory) fail("opendir");
  struct dirent *entry;
  while ((entry = readdir(directory))) {
    char id[64];
    mode_t mode;
    if (!strcmp(entry->d_name, ".") || !strcmp(entry->d_name, "..")) continue;
    identify(dirfd(directory), entry->d_name, id, sizeof id, &mode);
    if (*id) dprintf(to, "%s\t%s\t%s\n", entry->d_name, S_ISDIR(mode) ? "directory" : "file", id);
  }
  closedir(directory);
}

static int flush(int fd) {
  const char *shadow = getenv("POWER_SHADOW"), *root = getenv("POWER_ROOT");
  char link[64], path[PATH_MAX], temporary[PATH_MAX], final[PATH_MAX], id[64];
  mode_t mode = 0;
  if (!shadow || !root) return 0;
  snprintf(link, sizeof link, "/proc/self/fd/%d", fd);
  ssize_t length = readlink(link, path, sizeof path - 1);
  if (length < 0) return -1;
  path[length] = 0;
  if (strncmp(path, root, strlen(root))) return 0;
  identify(fd, "", id, sizeof id, &mode);
  snprintf(final, sizeof final, "%s/%s", shadow, id);
  snprintf(temporary, sizeof temporary, "%s.%ld", final, (long)syscall(SYS_gettid));

  /* One flush after the other, so that an older copy cannot replace a newer one. */
  char lock[PATH_MAX];
  snprintf(lock, sizeof lock, "%s/lock-%s", shadow, id);
  int locked = open(lock, O_CREAT | O_RDWR | O_CLOEXEC, 0600);
  if (locked < 0 || flock(locked, LOCK_EX)) fail("lock");
  int to = open(temporary, O_CREAT | O_TRUNC | O_WRONLY | O_CLOEXEC, 0600);
  if (to < 0) fail("open");
  if (S_ISDIR(mode)) list(path, to);
  else {
    int from = open(link, O_RDONLY | O_CLOEXEC);
    if (from < 0) fail("open");
    copy(from, to);
    close(from);
  }
  close(to);
  if (rename(temporary, final)) fail("rename");
  close(locked);
  return 0;
}

int fsync(int fd) { return flush(fd); }
int fdatasync(int fd) { return flush(fd); }
