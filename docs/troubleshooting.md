---
title: Troubleshooting
description: Causes and fixes for the build and start-up problems you are most likely to meet with ami-rust.
---

Find your symptom by its message. Build problems come first, then problems on the AROS system. Each build message below was reproduced with the 0.5.0 toolchain, except two: `can't find crate for 'std'`, which toolchains without `std` print and which was reproduced with 0.2.0, and `restricted_std`, which only 0.3.0 prints.

## Build problems

### `RUSTC_WRAPPER conflicts with the pinned compiler selection`

```text
AROS native bridge: Refusal { message: "RUSTC_WRAPPER conflicts with the pinned compiler selection", exit_code: 2 }
```

**Cause.** A compiler wrapper is active. The build refuses wrappers because a wrapper can replace the pinned compiler. People often set a wrapper once in `~/.cargo/config.toml` (`[build] rustc-wrapper = "…"`), so it can surprise you in a project that never mentions it. `RUSTC_WORKSPACE_WRAPPER` is treated the same way.

- **The caching wrapper `sccache`** is accepted by release 0.2.0 and later. It only caches the output of the compiler that Cargo selected, and the checks on the compiler, Cargo and linker still apply. Release 0.1.0 refuses `sccache` too. With that release, either disable the wrapper as below or move to 0.2.0 or later.
- **Any other wrapper** is refused by every release. Disable it as below.

Release 0.2.0 and later print this explanation and the fix next to the refusal. Release 0.1.0 prints only the message above.

**Fix.** Disable the wrapper for this build, in whichever way suits you:

```sh
# one command
CARGO_BUILD_RUSTC_WRAPPER= cargo +0.6.0 build --target x86_64-unknown-aros-abi11 --release
```

```toml
# or in the project's .cargo/config.toml, which overrides your user-wide setting
[build]
rustc-wrapper = ""
```

### `custom targets are unstable and require -Zunstable-options`

```text
error: failed to run `rustc` to learn about target-specific information
  error: error loading target specification: custom targets are unstable and require `-Zunstable-options`
```

**Cause.** The AROS targets are custom target specifications, so rustc needs `-Zunstable-options`. Your project's `.cargo/config.toml` supplies it. The flag is missing when:

- there is no `.cargo/config.toml` in the directory you run Cargo from, or in a parent. Cargo looks for configuration relative to the **current directory**, not the manifest;
- the `RUSTFLAGS` environment variable is set, which *replaces* the `rustflags` from the configuration file.

**Fix.** Add the [Cargo configuration](/quickstart-toolchain/#configure-cargo), run Cargo from inside the project, and unset `RUSTFLAGS` (or include `-Zunstable-options` in it).

### `the option 'Z' is only accepted on the nightly compiler`

**Cause.** Cargo ran with a stable toolchain, not the ami-rust one.

**Fix.** Select the toolchain explicitly with `cargo +0.6.0 …`, or pin it for the project with a `rust-toolchain.toml`:

```toml
[toolchain]
channel = "0.6.0"
```

### `RUST_TARGET_PATH must be unset or empty for the selected toolchain`

**Cause.** `RUST_TARGET_PATH` is set in your environment. The toolchain brings its own, paired target specification, and a search path could substitute another.

**Fix.** `unset RUST_TARGET_PATH`.

### `error: no matching package named 'libc' found` with `--offline`

**Cause.** You passed `--offline` before Cargo had fetched the dependencies on this machine, for example on a clean checkout or with a fresh `CARGO_HOME`.

**Fix.** Fetch once, then build offline:

```sh
cargo +0.6.0 fetch --locked
cargo +0.6.0 build --target x86_64-unknown-aros-abi11 --release --locked --offline
```

### `no global memory allocator found but one is required`

**Cause.** A dependency such as `aros-mui` uses `alloc`, but the program installed no allocator.

**Fix.** Use `aros::entry!(application, alloc);` instead of `aros::entry!(application);`, and keep the `alloc` feature of `aros` enabled (it is the default).

### `can't find crate for 'std'`

**Cause.** Either the toolchain does not ship `std` (toolchains up to and including 0.2.0 do not), or your code or a dependency uses `std` without the rest of the setup. `std` is [experimental](/std/).

**Fix.** With a toolchain that ships `std`, follow [Rust std](/std/): write a `fn main`, and with toolchain 0.3.0 also declare `#![feature(restricted_std)]`. With one that does not, or when you want the supported baseline, declare `#![no_std]` in your own crates and choose dependencies that support `no_std`. Many crates support it once you turn off their default features (`default-features = false`), and some have a `no_std` or `alloc` feature to turn on.

### `use of unstable library feature restricted_std` (error `E0658`)

**Cause.** The toolchain is 0.3.0, and the program or one of its dependencies lacks the attribute that this version requires. The message says that `std` is built for a platform it does not know how to support.

**Fix.** Use a later toolchain, which does not need the attribute, or add `#![feature(restricted_std)]` at the top of the crate. A dependency from crates.io that uses `std` cannot be built with 0.3.0 unless you change its source.

### `found duplicate lang item panic_impl` (error `E0152`)

**Cause.** A program uses `aros::entry!` and `std`. `entry!` installs a panic handler, and `std` already has one.

**Fix.** Choose one. A `std` program has a `fn main` and does not use `entry!`; it can still use the `aros` crates as a library (see [Rust std](/std/#using-the-aros-crates-from-a-std-program)). A `no_std` program uses `entry!` and no `std`.

### A `std` program returns 10 or 20, or prints nothing

**Cause.** 10 is an error returned from `main`, 20 is a panic, an abort, a failed allocation, or a refused start. With a program built with 0.5.0 or earlier, that includes on ABI-v1 a stack that is not 128 KiB. A `std` program writes errors to standard error, which the AROS shell does not redirect.

**Fix.** See the table of return codes under [Rust std](/std/#how-a-program-starts-and-ends). If the program was built with 0.5.0 or earlier, build it again or run `Stack 131072` before you start it.

### `unresolved import 'aros_mui::classes::Panel'` (or another MUI item)

**Cause.** The item exists only for ABI-v1, and you are building for ABI-v11.

**Fix.** Build for `x86_64-unknown-aros-abi1`, or do without the item. The [ABI differences](/reference/abi-differences/) page lists every such item.

## Problems on the AROS system

### The program returns code 20 immediately

The native start-up refuses to run when one of its checks fails, and it prints nothing. Check, in order:

1. **`exec.library` and `dos.library` versions.** `exec.library` must be version 51 and `dos.library` version 50. `Version exec.library` and `Version dos.library` report them. A different version usually means an AROS build that this release was not qualified against.
2. **Stack size, for programs built with 0.5.0 or earlier.** On ABI-v1 their stack must be exactly 128 KiB. Build the program again with a later version, or run `Stack 131072` in the shell before you start it. Later versions take care of their stack themselves, and print a message if there is no memory for it.
3. **`Resident`, for programs built with 0.6.0 or earlier.** They run only once from memory, and every later start returns 20. Build the program again with a later version, or start it by its path. See [Keep a program in memory](/run-on-aros/#keep-a-program-in-memory).

Return code 20 is also what `AppStatus::Fatal` and a panic produce. If your program does start, look for those too.

### The program returns code 10 before doing anything

Programs built with 0.6.0 or earlier do not start from Workbench, and they refuse more than 32 arguments, counting the program name as one, and more than 4096 bytes in total. Build the program again with a later version, or start it from a shell with fewer arguments.

Return code 10 is also what `AppStatus::Error` produces, so if your program does start, look for that too.

### The system stops with a kernel exception when the program starts

**Cause.** The executable was built for the other ABI. In our tests on the qualified images, an ABI-v11 executable on the ABI-v1 system, and an ABI-v1 executable on the ABI-v11 system, both stopped the system with a kernel exception. The program does not return an error code.

**Fix.** Build for the target that matches the AROS you run, then start the system again. See [targets and ABIs](/targets-and-abis/).

### No output appears

`Context::diagnostic` writes through the system's low-level debug output, which many AROS configurations do not show. Use `Stdout` or `Stderr` for output that you want to see. See [Run on AROS](/run-on-aros/#diagnostics).

### A MUI program starts but the shell never returns

That is expected. A MUI application stays in its event loop until MUI reports `QUIT`. In [MUI hello](/mui-hello/), that happens when you close the window. A program that never arranges a `QUIT` return ID, for example when the window is asked to close, as MUI hello does, will not end by itself.

## Still stuck?

Open an issue on [GitHub](https://github.com/metaneutrons/ami-rust/issues) with the exact command, the full message, the target you built for and the AROS build you ran on.
