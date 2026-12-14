# Building

You need:

- [elan](https://github.com/leanprover/elan), which installs the Lean version pinned in
  `lean-toolchain`
- a C compiler, for the small shim in `c/noisesh_ffi.c`
- git

Fetch Mathlib's prebuilt files, so that the first build does not compile Mathlib itself, and
build everything:

    lake exe cache get
    make build

The binaries land in `.lake/build/bin/`: `noisesh`, `noiseshd` and `noisesh-keygen`. The first
build fetches and compiles the other dependencies, so it still takes a while. Some of Cryptlib's
proof modules need several GB of memory each to compile, and Lake runs one job per core; on a
machine with 8 GB, `LEAN_NUM_THREADS=1 make build` keeps the kernel from killing them.

To install them:

    install -m 755 .lake/build/bin/{noisesh,noiseshd,noisesh-keygen} /usr/local/bin/

These names are the same as those of noiseshell_go's and noiseshell_rust's binaries, which speak
another protocol for now (see the README's
[status](../README.md#status-and-compatibility)); install only one implementation on a machine.

## FreeBSD

Lean is in ports as `math/lean4`, without elan, so the installed version has to be the one in
`lean-toolchain`. Two more things differ from an elan install:

- Mathlib's cache unpacks its files with `leantar`, which it looks for in Lean's sysroot
  (`lean --print-prefix`, `/usr/local`). The `math/leangz` port installs it there.
- The ports build of Lean reports no git hash (`lean --githash` prints nothing), and Lake mixes
  that hash into every build trace, so Lake would rebuild the whole downloaded cache from
  source. Give it the commit of the pinned release instead, before any `lake` or `make` command:

      export LEAN_GITHASH=611c117bfaf7b7ae1cfcf246ce6fba31e8f509e9   # leanprover/lean4:v4.36.0
