import Lake
open Lake DSL System

package huh where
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
lean_lib Huh

lean_lib Tests

target huh_ffi.o pkg : FilePath := do
  let src ← inputTextFile (pkg.dir / "c" / "huh_ffi.c")
  buildO (pkg.buildDir / "c" / "huh_ffi.o") src
    #["-I", (← getLeanIncludeDir).toString] #["-fPIC", "-O2", "-Wall", "-D_GNU_SOURCE"]

extern_lib huhffi pkg := do
  buildStaticLib (pkg.staticLibDir / nameToStaticLib "huhffi") #[← huh_ffi.o.fetch]

lean_exe huh where
  root := `Main.Huh

lean_exe huhd where
  root := `Main.Huhd

lean_exe «huh-keygen» where
  root := `Main.Keygen

lean_exe «huh-test» where
  root := `Tests.Main

lean_exe «huh-pty-test» where
  root := `Tests.PtyE2E
