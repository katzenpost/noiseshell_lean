import Lake
open Lake DSL System

package noisesh where
  version := v!"0.2.0"
  description := "Secure remote shell based on PQ Noise"
  keywords := #["ssh", "remote-shell", "noise", "post-quantum", "cryptography"]
  license := "AGPL-3.0-only"
  leanOptions := #[⟨`pp.unicode.fun, true⟩, ⟨`autoImplicit, false⟩, ⟨`relaxedAutoImplicit, false⟩]

require uproar from git "https://github.com/katzenpost/uproar.git" @ "93e09c06ba5e66e9801509859b093bfd24f5d356"

require lean_quic from git "https://github.com/katzenpost/lean_quic.git" @ "1af2400553b253e252fdbc55e7cd03cdf98c7ddc"

-- Directly, for Argon2 (Cryptlib.Primitives.KDF.Argon2). Declared last so that its pins, Mathlib.s
-- included, take precedence over those inherited through uproar and lean_quic.
require cryptlib from git "https://github.com/katzenpost/cryptlib.git" @ "973cb6767b9791534a06977f93c4b1be8aa4f104"

@[default_target]
lean_lib Noisesh

lean_lib Tests

target noisesh_ffi.o pkg : FilePath := do
  let src ← inputTextFile (pkg.dir / "c" / "noisesh_ffi.c")
  buildO (pkg.buildDir / "c" / "noisesh_ffi.o") src
    #["-I", (← getLeanIncludeDir).toString] #["-fPIC", "-O2", "-Wall", "-D_GNU_SOURCE"]

target noisesh_filemode.o pkg : FilePath := do
  let src ← inputTextFile (pkg.dir / "c" / "noisesh_filemode.c")
  buildO (pkg.buildDir / "c" / "noisesh_filemode.o") src
    #["-I", (← getLeanIncludeDir).toString] #["-fPIC", "-O2", "-Wall", "-D_GNU_SOURCE"]

extern_lib noiseshffi pkg := do
  buildStaticLib (pkg.staticLibDir / nameToStaticLib "noiseshffi")
    #[← noisesh_ffi.o.fetch, ← noisesh_filemode.o.fetch]

lean_exe noisesh where
  root := `Main.Noisesh

lean_exe noiseshd where
  root := `Main.Noiseshd

lean_exe «noisesh-keygen» where
  root := `Main.Keygen

lean_exe «noisesh-test» where
  root := `Tests.Main

lean_exe «noisesh-interop-peer» where
  root := `Tests.InteropPeer
