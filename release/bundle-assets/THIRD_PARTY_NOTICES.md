# Copyright, notices and corresponding source

Original ami-rust code and documentation: Copyright (c) 2026 Fabian Schmieder,
licensed at your option under MIT OR Apache-2.0. See LICENSE-MIT,
LICENSE-APACHE and LICENSE.md. Third-party material retains its original terms;
workspace metadata does not relicense it.

## Native reference and Rust target libraries

SHAUTIL statically incorporates Rust core/alloc/compiler-builtins and selected
AROS native startup and C library members. The qualified R4 native-profile
reference is 928,208 bytes, SHA-256
`85a2171d918423eb56b1a65757b72597e8902dad72f3a924fe277d253b7db162`. It is
bound to source commit `1d0fe4f10c8f264fd4b8fd50baccadd34869a802` and source SDK
archive SHA-256 `fec161ac9d80f3775ce413e45279cc708dfe0e14403879001ff2cdcd249c3e34`.
The R4 native profile qualifies the changed allocator/runtime implementation;
compiler and Rust target input pins and dependency licence inputs remain
unchanged. Final candidate consumer outputs must still be compared with the
reference, and final binary/licence review and R1 acceptance remain pending.
The selected target crates include sha2, digest, block-buffer, crypto-common,
generic-array, typenum, cfg-if and cpufeatures. Original manifest declarations
and notices are in the licence review of 2026-10-15
(`release/licence-reviews/2026-10-15.json` in the ami-rust repository),
`sbom.spdx.json` and `licences/`.
Other locked crates support SDK qualification recipes or host builds; a lockfile
entry alone does not establish inclusion in SHAUTIL. Rust library attribution,
Unicode terms and compiler-builtins notices remain preserved.

The retained native link map identifies 23 members from libamiga, libautoinit,
libexec, liblibinit and libstdc, plus the transformed stock startup object.
AROS headers, vector contracts, startup and libraries originate with the AROS
Development Team (Initial Developer) and original contributors. Our AROS-covered
modifications are derived from their Original Code. Applicable AROS Public
License 1.1 and per-file LEGAL exceptions remain in force.

The source version of that AROS Covered Code and covered modifications is
available under APL 1.1 on the same media in `aros-corresponding-sources.tar.xz`
and `sdk.tar.xz`. Extract both using standard tar/XZ tools. They preserve the
linked C/startup sources, interface headers, generated stubs, associated build
inputs, full APL and applicable LEGAL texts. Their `MODIFICATIONS.md` records
the original lineage, dates, ABI translations, startup symbol rename and
source-path comment changes. The licence review of 2026-10-15 covers that
selected runtime scope; it is not a claim to review every host-tool dependency.

## GNU compiler component

The SDK contains GCC 16.2.0 and binutils 2.47 programs, modified for AROS, once
for x86-64 AROS in `libexec/aros/gnu` and once for AArch64 AROS in
`libexec/aros/gnu-aarch64`. Both are built from the same sources by the aros-toolchains release that `release/aros-toolchains.json` names.
GMP 6.3.0, which is linked into the GCC programs, is modified as well. The
modifications are these patches of upstream AROS, at the commit that the same
file names:

| Component | Patch in the AROS source tree | Last changed |
|---|---|---|
| GCC 16.2.0 | `tools/crosstools/gnu/gcc-16.2.0-aros.diff` | 2026-12-25 |
| binutils 2.47 | `tools/crosstools/gnu/binutils-2.47-aros.diff` | 2026-08-12 |
| GMP 6.3.0 | `tools/crosstools/gnu/gmp-6.3.0-aros.diff` | 2026-07-20 |

ami-rust makes no further changes to these programs. They are separate programs
that Cargo builds run; ami-rust's own licence does not apply to them. Their
licence texts are in `share/doc/ami-rust`:

- GCC and binutils: GNU General Public License, version 3 or later
  (`GPL-3.0.txt`).
- GMP, MPFR and MPC, linked into the GCC programs: GNU Lesser General Public
  License, version 3 or later (`LGPL-3.0.txt` with `GPL-3.0.txt`).
- isl, linked into the GCC programs: MIT licence (`ISL.txt`).
- Zstandard, linked into the GCC programs: BSD licence, delivered with the
  compiler in `share/licenses/zstd/LICENSE` of its directory.

The collectors `x86_64-aros-collect-aros` and `aarch64-aros-collect-aros` are
builds of one program of aros-tools under the GNU General Public License,
version 3 or later (`GPL-3.0.txt`). It contains Rust packages under permissive
licences. Each compiler delivers their licence texts, the list of the packages
and the complete GNU licence texts in `share/licenses` of its directory.

AROS executables can contain parts of `libgcc`. It is licensed under the GPL,
version 3 or later, with the GCC Runtime Library Exception, version 3.1
(`GCC-RUNTIME-LIBRARY-EXCEPTION-3.1.txt`). The exception covers programs that a
GCC compilation process combines with it. It also covers code from compilers
that do not use GCC, such as rustc. It does not cover a program if a part of it
was produced by processing GCC's intermediate code with software that is not
GPL-compatible.

The corresponding source of all of these, with the build recipes and patches, is
the `sources` asset of the same aros-toolchains release.

## Third-party code in the C SDK

Most of the C SDK is AROS code under the AROS Public License. The projects below
have their own terms. The licence texts are in `share/doc/ami-rust`;
`C-SDK-NOTICES.txt` holds the original notices of the code that is compiled
into the static libraries, with the source file of each one. The C SDK for
AArch64 contains the same projects; `C-SDK-NOTICES.txt` marks the notices that
only its static libraries need.

A program that is linked with one of these static libraries contains its code,
so the terms of that code also apply when the program is passed on.

| Project | Where in the C SDK | Licence | Text |
|---|---|---|---|
| zlib, with parts by the Chromium project | `libz.static.a`, `libz-nogzip.static.a` | zlib; BSD, three conditions | `C-SDK-NOTICES.txt` |
| minizip, with code adapted from Info-ZIP | `libminizip.a` | zlib; Info-ZIP | `C-SDK-NOTICES.txt` |
| libpng 1.6.59 | `libpng_nostdio.a` | PNG Reference Library License, version 2 | `C-SDK-NOTICES.txt` |
| bzip2 1.0.8, modified for AROS | `libbz2_nostdio.a` | bzip2 | `C-SDK-NOTICES.txt` |
| FreeBSD and OpenBSD mathematics code | `libstdc.static.a` | Sun Microsystems notice; BSD, two conditions; ISC | `C-SDK-NOTICES.txt` |
| BSD string functions | `libstdc.static.a` | BSD | `C-SDK-NOTICES.txt` |
| BSD `getopt` and `getopt_long` | `libposixc.a`, `libcrt.a` (ABI-v11) | BSD, four conditions; ISC | `C-SDK-NOTICES.txt` |
| `ACrypt` by Olaf Barthel | `libamiga.a` | BSD-style | `C-SDK-NOTICES.txt` |
| POSIX threads by Szilard Biro and Harry Sintonen | `libpthread.a` | zlib | `C-SDK-NOTICES.txt` |
| c_iff by Joerg Dietrich | `libc_iff.a` | AROS Public License 1.1 | `APL-1.1.txt` |
| AmiTCP/IP network link libraries | `libnet.a`, `libsana2.a` | GNU Library GPL, version 2; parts BSD, four conditions | `LGPL-2.0.txt`, `C-SDK-NOTICES.txt` |
| AROSTCP `libkvm` | `libkvm.a` | GNU GPL, version 2 | `GPL-2.0.txt` |
| GNU libatomic | `libatomic.a`, `libatomic_asneeded.a` | GNU GPL, version 3 or later, with the GCC Runtime Library Exception, version 3.1 | `GPL-3.0.txt`, `GCC-RUNTIME-LIBRARY-EXCEPTION-3.1.txt` |
| AmiTCP/IP headers | `netdb.h`, `syslog.h`, `netinet/in.h` | GNU Library GPL, version 2 | `LGPL-2.0.txt` |
| USB headers by Michal Schulz | `usb/hid.h`, `usb/mstorage.h`, `usb/usb.h` | GNU Library GPL, version 2 or later | `LGPL-2.0.txt` |
| codesets, libssh, and the BetterString, NList and TextEditor MUI classes | headers | GNU LGPL, version 2.1 or later | `LGPL-2.1.txt` |
| Zune classes that the `LEGAL` file of AROS names | headers in `zune/` | GNU LGPL, version 2.1 | `LGPL-2.1.txt` |
| Boost.Preprocessor | `boost/` | Boost Software License, version 1.0 | `BSL-1.0.txt` |

The source files of `libkvm` name no licence. The table follows the `LEGAL` file
of AROSTCP, which puts every file that it does not name under version 2 of the
GNU GPL. ami-rust does not link `libkvm.a`, `libnet.a` or `libsana2.a` into any
program by itself.

Other headers, such as those of the BSD network code, ACPICA, Mbed TLS, Mesa,
Khronos, FreeType, libtiff and liblzma, carry their own notices, which remain in
the files. Where such a header offers a choice between the GNU GPL and another
licence, ami-rust distributes it under the other licence.

The C SDK also delivers the licence texts of its third-party projects, with
their versions and source archives, in its directory `licenses`.

Some of the BSD notices ask for these acknowledgements:

- This product includes software developed by the University of California,
  Berkeley and its contributors.
- This product includes software developed by the NetBSD Foundation, Inc. and
  its contributors.

The corresponding source of the ABI-v1 libraries is the `sources` asset of the
aros-toolchains release named above.

## Complete C-SDK prerequisites

The two ABI-v1 C SDKs, for x86-64 and AArch64, and the compilers are assets of one
[aros-toolchains](https://github.com/metaneutrons/aros-toolchains) release,
built from upstream AROS at one exact commit. That build does
not change the AROS source.
`release/aros-toolchains.json` names the release, the commit and every asset
by size and SHA-256 digest. The APL-covered corresponding source, with the
original APL, LGPL and vendor notices, is the `sources` asset of that release;
read `release/SOURCE-AVAILABILITY.md` and `release/APL-1.1.txt`. ami-rust does
not modify these files.

The ABI-v11 C SDK is a selection of files from the official release
`ABIv11_2026.09`. Its corresponding source is part of the
`ami-rust-<version>-sources.tar.xz` asset of each ami-rust release from 0.3.0 on.

Releases up to and including 0.2.0 shipped a C SDK built in this repository.
Its corresponding source is the `ami-rust-<version>-sources.tar.xz` asset of
each GitHub release and the repository at the source commit recorded by
`sdk/contract/sdk.json` after installation. The distributor remains
responsible for APL section 3.2 source availability; repository policy retains
source for at least 12 months after the latest distribution of each covered
version, including if a hosting provider changes.

The FreeType components of the separately provided C-SDK are based in part on
the work of the FreeType Team. Portions are copyright © 1996–2026 The FreeType
Project (<https://freetype.org>); all rights reserved. The applicable FreeType
Project License (FTL) and original file-specific notices are preserved in the
corresponding-source capsule, including
`evidence/licence-texts/texts/vendors/by-sha256/5a5ee54c5001bbad1cdc1a57cc3dd4c42199b2da09d39c7ee41fab002d02967f.txt`.
The FTL alternative covers the original FreeType engine and demo-package files
without separate explicit terms; embedded BDF, PCF and zlib notices retain their
own scope. AROS port additions retain their applicable source-tree terms.

## BSD notices for C-SDK standard-C routines

The separately provided C-SDK contains upstream BSD code in the following
standard-C routines. The corresponding AROS source retains its existing notices
and adaptations. These additional notices preserve the terms for the identified
upstream portions. The unchanged source capsule and the AROS modifications keep
their recorded identities.

The matching NetBSD source publishes a three-condition BSD notice. FreeBSD
removed the Regents advertising condition in its recorded 2007 notice change;
the conversion-loop source below carries that revised three-condition notice.
The exact historical AROS import revisions are not asserted.

### qsort and __qsort.h

Corresponding source: `compiler/crt/stdc/qsort.c and compiler/crt/stdc/__qsort.h`. Original notice from
[the pinned upstream source](https://github.com/NetBSD/src/blob/622891ccc881b06f72a8997e99d0fecf8a3c377e/lib/libc/stdlib/qsort.c):

```text
/*-
 * Copyright (c) 1992, 1993
 *	The Regents of the University of California.  All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. Neither the name of the University nor the names of its contributors
 *    may be used to endorse or promote products derived from this software
 *    without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 */
```

### strtoul conversion loop

Corresponding source: `compiler/crt/stdc/strtoul.c`. Original notice from
[the pinned upstream source](https://github.com/freebsd/freebsd-src/blob/c879ae3536e6d92b8d96c8965c5b05fcb9541520/lib/libc/stdlib/strtoul.c):

```text
/*
 * Copyright (c) 1990, 1993
 *	The Regents of the University of California.  All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 4. Neither the name of the University nor the names of its contributors
 *    may be used to endorse or promote products derived from this software
 *    without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 */
```

### strtoull conversion loop

Corresponding source: `compiler/crt/stdc/strtoull.c`. Original notice from
[the pinned upstream source](https://github.com/freebsd/freebsd-src/blob/c879ae3536e6d92b8d96c8965c5b05fcb9541520/lib/libc/stdlib/strtoull.c):

```text
/*-
 * Copyright (c) 1992, 1993
 *	The Regents of the University of California.  All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 4. Neither the name of the University nor the names of its contributors
 *    may be used to endorse or promote products derived from this software
 *    without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 */
```

## Host Cargo and other prerequisites

The custom host Cargo component is a separately identified archive within the
candidate bundle, not target AROS code. It derives from Cargo commit
`3efb1f477e99b42974b982d939fd100303cdf7db` with versioned source patches;
Cargo's MIT OR Apache-2.0 terms and original third-party notices are preserved.
The OpenSSL source overlay is based on openssl-src `300.6.1+3.6.3`.

`cargo-notices-corresponding-source.tar.xz` contains notice records for all 523
locked host registry packages, complete source for the three selected MPL
packages, recovered original licence texts, and the complete lock-matched
libgit2-sys source including its libgit2 notices and linking-exception terms.
Its SHA-256 is
`a86b2e26191c7d59ed123d401de589850c5a7880de6bc09d81c6ab92c26ae6d1`.
Extract it using standard tar/XZ tools. Package declarations, source inventory
and per-component SBOM records retain their respective scopes. Actual packaged
Cargo linkage is captured separately for final distribution review on each host;
a declaration or lock entry does not itself establish static binary inclusion.

Rust/compiler, native C toolchain, collector, complete C-SDK and vendor inputs
retain their independently pinned producer/component identities. They are
verified as prerequisites rather than relicensed by the ami-rust installer.
System libraries used by the macOS or Linux host remain system prerequisites;
no Apple SDK files are distributed in this bundle.

This notice documents attribution, licences and source availability. Release
qualification and authentic publisher provenance require their own verified
records; fixture keys and signatures do not identify a release publisher.
