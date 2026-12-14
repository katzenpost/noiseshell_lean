/*
 * SPDX-FileCopyrightText: Copyright (C) 2026 David Stainton
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * File mode's system calls (noisesh spec section 6): every name is resolved beneath a
 * directory descriptor, with openat2(RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS) on Linux,
 * O_RESOLVE_BENEATH on FreeBSD and O_NOFOLLOW elsewhere, so nothing is opened outside the
 * root a server was given.
 */

#include <lean/lean.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>
#ifdef __linux__
#include <sys/syscall.h>
#include <linux/openat2.h>
#endif

static lean_obj_res fm_errno(void) {
  return lean_io_result_mk_error(lean_decode_io_error(errno, NULL));
}

static lean_obj_res fm_unit(void) { return lean_io_result_mk_ok(lean_box(0)); }

static lean_obj_res fm_fd(int fd) {
  if (fd < 0) return fm_errno();
  return lean_io_result_mk_ok(lean_box_uint32((uint32_t)fd));
}

/* The spec's access bits. */
#define FM_READ 1
#define FM_WRITE 2
#define FM_APPEND 4
#define FM_CREATE 8
#define FM_TRUNCATE 16
#define FM_EXCL 32
#define FM_DIRECTORY 64
#define FM_NOFOLLOW 128

/* A name that would leave the root (EXDEV from openat2, ENOTCAPABLE from O_RESOLVE_BENEATH)
   is reported as EACCES, the spec's permission_denied; EINTR is retried. */
static int open_beneath(int dir, const char *name, int flags, mode_t mode) {
  int fd;
  flags |= O_CLOEXEC;
  for (;;) {
#if defined(__linux__) && defined(SYS_openat2)
    struct open_how how;
    memset(&how, 0, sizeof how);
    how.flags = (unsigned long long)flags;
    how.mode = (flags & O_CREAT) ? mode : 0;
    how.resolve = RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS;
    fd = (int)syscall(SYS_openat2, dir, name, &how, sizeof how);
    if (fd < 0 && errno == ENOSYS) fd = openat(dir, name, flags | O_NOFOLLOW, mode);
    else if (fd < 0 && errno == EXDEV) errno = EACCES;
#elif defined(O_RESOLVE_BENEATH)
    fd = openat(dir, name, flags | O_RESOLVE_BENEATH, mode);
#ifdef ENOTCAPABLE
    if (fd < 0 && errno == ENOTCAPABLE) errno = EACCES;
#endif
#else
    fd = openat(dir, name, flags | O_NOFOLLOW, mode);
#endif
    if (fd >= 0 || errno != EINTR) return fd;
  }
}

/* The root directory a server serves. */
LEAN_EXPORT lean_obj_res noisesh_fm_open_root(b_lean_obj_arg path) {
  return fm_fd(open(lean_string_cstr(path), O_RDONLY | O_DIRECTORY | O_CLOEXEC));
}

/* The directory name beneath dir, for walk. */
LEAN_EXPORT lean_obj_res noisesh_fm_open_dir(uint32_t dir, b_lean_obj_arg name) {
  return fm_fd(open_beneath((int)dir, lean_string_cstr(name), O_RDONLY | O_DIRECTORY, 0));
}

LEAN_EXPORT lean_obj_res noisesh_fm_dup(uint32_t fd) {
  return fm_fd(fcntl((int)fd, F_DUPFD_CLOEXEC, 0));
}

/* openat(dir, name) for the spec's access bits; only regular files and directories open. The
   result is the descriptor, with bit 32 set for a directory. */
LEAN_EXPORT lean_obj_res noisesh_fm_openat(uint32_t dir, b_lean_obj_arg name, uint32_t access,
                                           uint32_t mode) {
  int flags = O_NOCTTY | O_NONBLOCK; /* a fifo or device must not stall the open */
  if ((access & FM_WRITE) && (access & FM_READ)) flags |= O_RDWR;
  else if (access & (FM_WRITE | FM_APPEND)) flags |= O_WRONLY;
  else flags |= O_RDONLY;
  if (access & FM_APPEND) flags |= O_APPEND;
  if (access & FM_CREATE) flags |= O_CREAT;
  if (access & FM_TRUNCATE) flags |= O_TRUNC;
  if (access & FM_EXCL) flags |= O_EXCL;
  if (access & FM_DIRECTORY) flags |= O_DIRECTORY;
  if (access & FM_NOFOLLOW) flags |= O_NOFOLLOW;
  int fd = open_beneath((int)dir, lean_string_cstr(name), flags, (mode_t)mode);
  if (fd < 0) return fm_errno();
  struct stat st;
  if (fstat(fd, &st) < 0) {
    int e = errno;
    close(fd);
    errno = e;
    return fm_errno();
  }
  if (!S_ISREG(st.st_mode) && !S_ISDIR(st.st_mode)) {
    close(fd);
    errno = EOPNOTSUPP;
    return fm_errno();
  }
  int fl = fcntl(fd, F_GETFL);
  if (fl < 0 || fcntl(fd, F_SETFL, fl & ~O_NONBLOCK) < 0) {
    int e = errno;
    close(fd);
    errno = e;
    return fm_errno();
  }
  uint64_t r = (uint32_t)fd | (S_ISDIR(st.st_mode) ? (1ULL << 32) : 0);
  return lean_io_result_mk_ok(lean_box_uint64(r));
}

static uint64_t type_of(mode_t m) {
  if (S_ISREG(m)) return 1;
  if (S_ISDIR(m)) return 2;
  if (S_ISLNK(m)) return 3;
  if (S_ISSOCK(m)) return 6;
  if (S_ISCHR(m)) return 7;
  if (S_ISBLK(m)) return 8;
  if (S_ISFIFO(m)) return 9;
  return 5;
}

/* [type, size, alloc, uid, gid, mode, atime s, ns, mtime s, ns, ctime s, ns, btime s, ns,
   has btime, nlink]; seconds are two's complement. */
static lean_obj_res stat_array(struct stat *st) {
  uint64_t v[16];
  v[0] = type_of(st->st_mode);
  v[1] = (uint64_t)st->st_size;
  v[2] = (uint64_t)st->st_blocks * 512;
  v[3] = st->st_uid;
  v[4] = st->st_gid;
  v[5] = st->st_mode & 07777;
#if defined(__APPLE__)
  v[6] = (uint64_t)st->st_atimespec.tv_sec; v[7] = (uint64_t)st->st_atimespec.tv_nsec;
  v[8] = (uint64_t)st->st_mtimespec.tv_sec; v[9] = (uint64_t)st->st_mtimespec.tv_nsec;
  v[10] = (uint64_t)st->st_ctimespec.tv_sec; v[11] = (uint64_t)st->st_ctimespec.tv_nsec;
  v[12] = (uint64_t)st->st_birthtimespec.tv_sec; v[13] = (uint64_t)st->st_birthtimespec.tv_nsec;
  v[14] = 1;
#else
  v[6] = (uint64_t)st->st_atim.tv_sec; v[7] = (uint64_t)st->st_atim.tv_nsec;
  v[8] = (uint64_t)st->st_mtim.tv_sec; v[9] = (uint64_t)st->st_mtim.tv_nsec;
  v[10] = (uint64_t)st->st_ctim.tv_sec; v[11] = (uint64_t)st->st_ctim.tv_nsec;
#if defined(__FreeBSD__) || defined(__NetBSD__) || defined(__DragonFly__)
  v[12] = (uint64_t)st->st_birthtim.tv_sec; v[13] = (uint64_t)st->st_birthtim.tv_nsec;
  v[14] = 1;
#else
  v[12] = 0; v[13] = 0; v[14] = 0;
#endif
#endif
  v[15] = (uint64_t)st->st_nlink;
  lean_object *arr = lean_alloc_array(16, 16);
  for (int i = 0; i < 16; i++) lean_array_set_core(arr, i, lean_box_uint64(v[i]));
  return lean_io_result_mk_ok(arr);
}

/* lstat of a name beneath dir. */
LEAN_EXPORT lean_obj_res noisesh_fm_fstatat(uint32_t dir, b_lean_obj_arg name) {
  struct stat st;
  if (fstatat((int)dir, lean_string_cstr(name), &st, AT_SYMLINK_NOFOLLOW) < 0) return fm_errno();
  return stat_array(&st);
}

LEAN_EXPORT lean_obj_res noisesh_fm_fstat(uint32_t fd) {
  struct stat st;
  if (fstat((int)fd, &st) < 0) return fm_errno();
  return stat_array(&st);
}

/* Up to len bytes at off, as many as there are before the end of the file. */
LEAN_EXPORT lean_obj_res noisesh_fm_pread(uint32_t fd, uint64_t off, uint32_t len) {
  lean_object *buf = lean_alloc_sarray(1, 0, len);
  size_t got = 0;
  while (got < len) {
    ssize_t r = pread((int)fd, lean_sarray_cptr(buf) + got, len - got, (off_t)(off + got));
    if (r < 0) {
      if (errno == EINTR) continue;
      lean_dec(buf);
      return fm_errno();
    }
    if (r == 0) break;
    got += (size_t)r;
  }
  lean_to_sarray(buf)->m_size = got;
  return lean_io_result_mk_ok(buf);
}

/* pwrite all of data at off, or write it when append (the offset is ignored then). */
LEAN_EXPORT lean_obj_res noisesh_fm_pwrite(uint32_t fd, uint64_t off, b_lean_obj_arg data,
                                           uint8_t append) {
  const uint8_t *p = lean_sarray_cptr(data);
  size_t left = lean_sarray_size(data);
  while (left > 0) {
    ssize_t w = append ? write((int)fd, p, left) : pwrite((int)fd, p, left, (off_t)off);
    if (w < 0) {
      if (errno == EINTR) continue;
      return fm_errno();
    }
    p += w;
    left -= (size_t)w;
    off += (uint64_t)w;
  }
  return fm_unit();
}

LEAN_EXPORT lean_obj_res noisesh_fm_mkdirat(uint32_t dir, b_lean_obj_arg name, uint32_t mode) {
  if (mkdirat((int)dir, lean_string_cstr(name), (mode_t)mode) < 0) return fm_errno();
  return fm_unit();
}

LEAN_EXPORT lean_obj_res noisesh_fm_unlinkat(uint32_t dir, b_lean_obj_arg name, uint8_t rmdir) {
  if (unlinkat((int)dir, lean_string_cstr(name), rmdir ? AT_REMOVEDIR : 0) < 0) return fm_errno();
  return fm_unit();
}

LEAN_EXPORT lean_obj_res noisesh_fm_renameat(uint32_t od, b_lean_obj_arg on, uint32_t nd,
                                             b_lean_obj_arg nn) {
  if (renameat((int)od, lean_string_cstr(on), (int)nd, lean_string_cstr(nn)) < 0) return fm_errno();
  return fm_unit();
}

LEAN_EXPORT lean_obj_res noisesh_fm_linkat(uint32_t od, b_lean_obj_arg on, uint32_t nd,
                                           b_lean_obj_arg nn) {
  if (linkat((int)od, lean_string_cstr(on), (int)nd, lean_string_cstr(nn), 0) < 0) return fm_errno();
  return fm_unit();
}

LEAN_EXPORT lean_obj_res noisesh_fm_symlinkat(b_lean_obj_arg target, uint32_t dir, b_lean_obj_arg name) {
  if (symlinkat(lean_string_cstr(target), (int)dir, lean_string_cstr(name)) < 0) return fm_errno();
  return fm_unit();
}

/* The link's target, up to 4097 bytes so that a longer one can be refused. */
LEAN_EXPORT lean_obj_res noisesh_fm_readlinkat(uint32_t dir, b_lean_obj_arg name) {
  char buf[4098];
  ssize_t n = readlinkat((int)dir, lean_string_cstr(name), buf, 4097);
  if (n < 0) return fm_errno();
  return lean_io_result_mk_ok(lean_mk_string_from_bytes(buf, (size_t)n));
}

/* Every name in the directory open on fd except . and .., read through a fresh descriptor so
   the handle's own position is untouched. */
LEAN_EXPORT lean_obj_res noisesh_fm_readdir(uint32_t fd) {
  int d;
  do d = openat((int)fd, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  while (d < 0 && errno == EINTR);
  if (d < 0) return fm_errno();
  DIR *dp = fdopendir(d);
  if (!dp) {
    int e = errno;
    close(d);
    errno = e;
    return fm_errno();
  }
  lean_object *arr = lean_mk_empty_array();
  struct dirent *de;
  errno = 0;
  while ((de = readdir(dp)) != NULL) {
    if (strcmp(de->d_name, ".") != 0 && strcmp(de->d_name, "..") != 0)
      arr = lean_array_push(arr, lean_mk_string(de->d_name));
    errno = 0;
  }
  int e = errno;
  closedir(dp);
  if (e != 0) {
    lean_dec(arr);
    errno = e;
    return fm_errno();
  }
  return lean_io_result_mk_ok(arr);
}

LEAN_EXPORT lean_obj_res noisesh_fm_fsync(uint32_t fd) {
  if (fsync((int)fd) < 0) return fm_errno();
  return fm_unit();
}

/* [bsize, frsize, blocks, bfree, bavail, files, ffree, favail, namemax] */
LEAN_EXPORT lean_obj_res noisesh_fm_fstatvfs(uint32_t fd) {
  struct statvfs s;
  if (fstatvfs((int)fd, &s) < 0) return fm_errno();
  uint64_t v[9] = {s.f_bsize, s.f_frsize, s.f_blocks, s.f_bfree, s.f_bavail, s.f_files,
                   s.f_ffree, s.f_favail, s.f_namemax};
  lean_object *arr = lean_alloc_array(9, 9);
  for (int i = 0; i < 9; i++) lean_array_set_core(arr, i, lean_box_uint64(v[i]));
  return lean_io_result_mk_ok(arr);
}

/* Set the times whose flag is set; a time is (sec, nsec), sec two's complement. */
LEAN_EXPORT lean_obj_res noisesh_fm_futimens(uint32_t fd, uint8_t seta, uint64_t asec, uint32_t ansec,
                                             uint8_t setm, uint64_t msec, uint32_t mnsec) {
  struct timespec ts[2];
  ts[0].tv_sec = (time_t)(int64_t)asec;
  ts[0].tv_nsec = seta ? (long)ansec : UTIME_OMIT;
  ts[1].tv_sec = (time_t)(int64_t)msec;
  ts[1].tv_nsec = setm ? (long)mnsec : UTIME_OMIT;
  if (futimens((int)fd, ts) < 0) return fm_errno();
  return fm_unit();
}

LEAN_EXPORT lean_obj_res noisesh_fm_fchmod(uint32_t fd, uint32_t mode) {
  if (fchmod((int)fd, (mode_t)(mode & 07777)) < 0) return fm_errno();
  return fm_unit();
}

/* The account and group names of ids, falling back to the decimal id. */
LEAN_EXPORT lean_obj_res noisesh_fm_username(uint32_t uid) {
  char buf[4096], num[16];
  struct passwd pw, *res = NULL;
  if (getpwuid_r((uid_t)uid, &pw, buf, sizeof buf, &res) == 0 && res)
    return lean_io_result_mk_ok(lean_mk_string(pw.pw_name));
  snprintf(num, sizeof num, "%u", uid);
  return lean_io_result_mk_ok(lean_mk_string(num));
}

LEAN_EXPORT lean_obj_res noisesh_fm_groupname(uint32_t gid) {
  char buf[4096], num[16];
  struct group gr, *res = NULL;
  if (getgrgid_r((gid_t)gid, &gr, buf, sizeof buf, &res) == 0 && res)
    return lean_io_result_mk_ok(lean_mk_string(gr.gr_name));
  snprintf(num, sizeof num, "%u", gid);
  return lean_io_result_mk_ok(lean_mk_string(num));
}

/* The spec's error code for an errno (spec 6.4), as Go's filemode.codeOf maps it. */
LEAN_EXPORT uint32_t noisesh_fm_errno_code(uint32_t e) {
  switch ((int)e) {
  case ENOENT: return 2;
  case EACCES: case EPERM: return 3;
  case EEXIST: return 11;
  case ENOTEMPTY: return 18;
  case ENOTDIR: return 19;
  case EISDIR: return 24;
  case ELOOP: case EMLINK: return 21; /* FreeBSD reports O_NOFOLLOW on a symlink as EMLINK */
  case ENOSPC: return 14;
#ifdef EDQUOT
  case EDQUOT: return 15;
#endif
  case EROFS: return 12;
  case EBADF: return 9;
  case EINVAL: return 23;
  case ENAMETOOLONG: return 20;
  case ENXIO: case ENODEV: return 13;
  case EOPNOTSUPP: case ENOSYS: return 8;
  default: return 4;
  }
}

/* The errno text, lowercased the way Go's syscall.Errno prints it, for the reply's msg. */
LEAN_EXPORT lean_obj_res noisesh_fm_strerror(uint32_t e) {
  char buf[256];
  snprintf(buf, sizeof buf, "%s", strerror((int)e));
  if (buf[0] >= 'A' && buf[0] <= 'Z' && !(buf[1] >= 'A' && buf[1] <= 'Z')) buf[0] = (char)(buf[0] - 'A' + 'a');
  return lean_mk_string(buf);
}
