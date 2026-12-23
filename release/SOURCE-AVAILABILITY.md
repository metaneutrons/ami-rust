# AROS source availability and licences

ami-rust builds no AROS SDK and no AROS compiler of its own. For ABI-v1 it uses
the compilers and the `pc-x86_64` C SDK of one
[aros-toolchains](https://github.com/metaneutrons/aros-toolchains) release. That
release builds both from [upstream AROS](https://github.com/aros-development-team/AROS)
at one exact commit, with one patch: `host-cc-name.patch` changes the build
configuration files `acinclude.m4`, `configure` and `configure.in`.
[aros-toolchains.json](aros-toolchains.json) names the release, the upstream
commit and every asset with its size and SHA-256 digest.

**The corresponding source is the `sources` asset of that release.** It holds the
upstream AROS source tree at the named commit, that patch, the compiler and
collector sources and their original notices and licences. AROS code is licensed
under the AROS Public License 1.1; read [the complete licence](APL-1.1.txt).
Other components keep their own terms. ami-rust does not modify these files, so it adds no
modification record of its own.

For ABI-v11, ami-rust selects files from the official Deadwood SDK without
changing them; see [abi11-csdk](abi11-csdk/README.md). **The corresponding source is
part of the `ami-rust-<version>-sources.tar.xz` asset** of each ami-rust release from
0.3.0 on. It is the file `sources/materials/abi11-csdk-sources/AROS-ABIv11_2026.09-fbc242c1.tar.gz`,
the complete source tree of the release `ABIv11_2026.09`.

Releases up to and including ami-rust 0.2.0 shipped a C SDK built in this
repository. Their corresponding source is the `ami-rust-<version>-sources.tar.xz`
asset of each GitHub release and the repository at the release tag. Those
sources stay available for the period that APL 1.1 section 3.2 requires.

Keep this notice, the licence and the source references when you redistribute
an ami-rust SDK.
