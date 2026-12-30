---
title: Platform roadmap
---

## Releases so far

Every release so far targets PC x86-64 AROS ABI-v1 and ABI-v11 through the canonical
`x86_64-unknown-aros-abi1` and `x86_64-unknown-aros-abi11` targets. The
supported cross-development hosts are macOS Apple Silicon, Linux x86-64, and
Linux ARM64. All three hosts produce every AROS target from the same pinned
input contract. Since 0.5.0 the toolchain also contains the experimental target
`aarch64-unknown-aros-abi1`.

## Next targets

Additional AROS targets are independent ports, not aliases of x86-64:

1. define and qualify the target ABI and linker contract;
2. produce matching `core`, `alloc`, startup, and C-SDK components;
3. add native runtime and memory qualification on real or emulated hardware;
4. extend rustup distribution metadata without changing existing toolchain
   identities.

AArch64 with ABI-v1, `aarch64-unknown-aros-abi1`, is part of the toolchain since 0.5.0 and experimental. It
has a GCC and a C SDK of its own next to those for x86-64, and the compiled `core`, `alloc`
and `std`. The examples and the qualification fixture ran on the upstream AROS system image for the
Raspberry Pi in QEMU (`raspi4b`). It has not been tested on Raspberry Pi hardware, which is the next step. RV32 remains exploratory until AROS itself
has a stable ABI and bootable baseline for it.

## Rust `std`

Release 0.3.0 was the first to ship an experimental `std`: an installed toolchain contains the compiled standard library for both targets. The
[plan](https://github.com/metaneutrons/ami-rust/blob/main/docs/plans/ami-rust-std.md) ordered the work: runtime start-up, standard streams,
arguments, environment and panic handling first; then time, random numbers and the file system; then threads and synchronisation, built on
Exec tasks, signals and semaphores; then the toolchain pipeline and documentation, so that an installed toolchain ships the compiled `std`
for both targets. Child processes and networking followed and are part of 0.3.0 too. Since 0.4.0, ordinary programs and crates from crates.io build without the attribute that 0.3.0 required.

What works, what does not and what is known to be wrong is on the [Rust std](/std/) page. The supported
baseline stays `no_std` plus `alloc`, as the [compatibility](/compatibility/) page states.

## Native AROS toolchain

Running rustc, Cargo, and rustup on AROS requires a separate host port. It needs
process, filesystem, networking, dynamic-loading, and update semantics that are
not established by the cross-compiler. Native x86-64 and native AArch64 host
support therefore have their own acceptance work and cannot be inferred from a
successful cross-build.
