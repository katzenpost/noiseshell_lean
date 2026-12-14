/-
SPDX-FileCopyrightText: Copyright (C) 2026 David Stainton
SPDX-License-Identifier: AGPL-3.0-only
-/

/-! # File mode's system calls (`c/noisesh_filemode.c`)

Descriptors are `UInt32`. Every name is one component resolved beneath a directory
descriptor; the C side refuses a name that would leave it with `EACCES`. A stat is an array
`[type, size, alloc, uid, gid, mode, atime s, ns, mtime s, ns, ctime s, ns, btime s, ns,
has btime, nlink]`, seconds in two's complement. -/

namespace Noisesh.FileMode.Sys

@[extern "noisesh_fm_open_root"] opaque openRoot (path : @& String) : IO UInt32
@[extern "noisesh_fm_open_dir"] opaque openDir (dir : UInt32) (name : @& String) : IO UInt32
@[extern "noisesh_fm_dup"] opaque dup (fd : UInt32) : IO UInt32
/-- The descriptor, bit 32 set when it is a directory. -/
@[extern "noisesh_fm_openat"]
opaque openat (dir : UInt32) (name : @& String) (access mode : UInt32) : IO UInt64
@[extern "noisesh_fm_fstatat"] opaque fstatat (dir : UInt32) (name : @& String) : IO (Array UInt64)
@[extern "noisesh_fm_fstat"] opaque fstat (fd : UInt32) : IO (Array UInt64)
@[extern "noisesh_fm_pread"] opaque pread (fd : UInt32) (off : UInt64) (len : UInt32) : IO ByteArray
@[extern "noisesh_fm_pwrite"]
opaque pwrite (fd : UInt32) (off : UInt64) (data : @& ByteArray) (append : Bool) : IO Unit
@[extern "noisesh_fm_mkdirat"] opaque mkdirat (dir : UInt32) (name : @& String) (mode : UInt32) : IO Unit
@[extern "noisesh_fm_unlinkat"] opaque unlinkat (dir : UInt32) (name : @& String) (rmdir : Bool) : IO Unit
@[extern "noisesh_fm_renameat"]
opaque renameat (od : UInt32) (on : @& String) (nd : UInt32) (nn : @& String) : IO Unit
@[extern "noisesh_fm_linkat"]
opaque linkat (od : UInt32) (on : @& String) (nd : UInt32) (nn : @& String) : IO Unit
@[extern "noisesh_fm_symlinkat"]
opaque symlinkat (target : @& String) (dir : UInt32) (name : @& String) : IO Unit
@[extern "noisesh_fm_readlinkat"] opaque readlinkat (dir : UInt32) (name : @& String) : IO String
/-- Every name in the directory but `.` and `..`. -/
@[extern "noisesh_fm_readdir"] opaque readdir (fd : UInt32) : IO (Array String)
@[extern "noisesh_fm_fsync"] opaque fsync (fd : UInt32) : IO Unit
@[extern "noisesh_fm_fstatvfs"] opaque fstatvfs (fd : UInt32) : IO (Array UInt64)
@[extern "noisesh_fm_futimens"]
opaque futimens (fd : UInt32) (seta : Bool) (asec : UInt64) (ansec : UInt32) (setm : Bool)
  (msec : UInt64) (mnsec : UInt32) : IO Unit
@[extern "noisesh_fm_fchmod"] opaque fchmod (fd mode : UInt32) : IO Unit
@[extern "noisesh_fm_username"] opaque username (uid : UInt32) : IO String
@[extern "noisesh_fm_groupname"] opaque groupname (gid : UInt32) : IO String
/-- The spec's error code for an errno. -/
@[extern "noisesh_fm_errno_code"] opaque errnoCode (e : UInt32) : UInt32
/-- The errno's text, as Go prints it. -/
@[extern "noisesh_fm_strerror"] opaque strerror (e : UInt32) : String

/-- The errno an `IO.Error` from a system call carries. -/
def osCode : IO.Error → Option UInt32
  | .alreadyExists _ c _ | .otherError c _ | .resourceBusy c _ | .resourceVanished c _
  | .unsupportedOperation c _ | .hardwareFault c _ | .unsatisfiedConstraints c _
  | .illegalOperation c _ | .protocolError c _ | .timeExpired c _ | .interrupted _ c _
  | .noFileOrDirectory _ c _ | .invalidArgument _ c _ | .permissionDenied _ c _
  | .resourceExhausted _ c _ | .inappropriateType _ c _ | .noSuchThing _ c _ => some c
  | _ => none

/-- A two's complement second count. -/
def toInt (x : UInt64) : Int :=
  if x.toNat < 2 ^ 63 then Int.ofNat x.toNat else Int.ofNat x.toNat - 2 ^ 64

def ofInt (i : Int) : UInt64 := if i < 0 then (2 ^ 64 + i).toNat.toUInt64 else i.toNat.toUInt64

end Noisesh.FileMode.Sys
