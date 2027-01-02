---
title: Choosing and using the crates
description: Which ami-rust crates to depend on, how to add them to a project, and complete minimal programs.
---

ami-rust is a standard Cargo cross-toolchain for PC x86-64 AROS, with a small set of crates you add to your project as ordinary dependencies. This page tells you which crates to use, how to depend on them, and shows two complete programs.

The Cargo **target** selects the AROS ABI, and your source is the same for both. See [targets and ABIs](/targets-and-abis/).

| Target | Select when the system runs |
| --- | --- |
| `x86_64-unknown-aros-abi1` | Upstream AROS, ABI-v1 |
| `x86_64-unknown-aros-abi11` | Deadwood's AROS, ABI-v11 |

## Select a crate

| Crate | Use it for | Safe boundary |
| --- | --- | --- |
| [`aros`](/api/aros/) | Application entry, task-local context, Exec-backed allocation, files, streams, libraries, signals, local ports and messages | The default application crate |
| [`aros-mui`](/api/aros-mui/) | Typed MUI objects, ownership scopes, attributes, notifications, callbacks, requesters and the application loop | The preferred MUI crate |
| [`aros-timer`](/api/aros-timer/) | Time and timers: the monotonic clock, calendar and up time, sleeping and signalled alarms (since 0.2.0) | Safe, built on `aros` |
| [`aros-graphics`](/api/aros-graphics/) | Off-screen bitmaps and drawing: pens, lines, rectangles, ellipses, polygons, text, pixels and blits (since 0.2.0) | Safe, built on `aros` |
| [`aros-intuition`](/api/aros-intuition/) | Windows on a public screen with typed events (close, keys, mouse, refresh, resize) and drawing through `aros-graphics` (since 0.2.0) | Safe, built on `aros` and `aros-graphics` |
| [`aros-asl`](/api/aros-asl/) | The file requester: open, save and drawer selection, multi-selection, returning owned paths (since 0.2.0) | Safe, built on `aros` and `aros-intuition` |
| [`aros-locale`](/api/aros-locale/) | Message catalogs with built-in default strings, the user's locale and date formatting (since 0.2.0) | Safe, built on `aros` |
| [`aros-icon`](/api/aros-icon/) | Icons (`.info` files): type, default tool, tool types, stack size, and tool value matching (since 0.2.0) | Safe, built on `aros` |
| [`aros-workbench`](/api/aros-workbench/) | A window that accepts dropped icons, an icon on the desktop and a Tools menu item, with message receipt (since 0.2.0) | Safe, built on `aros`, `aros-icon` and `aros-intuition` |
| [`aros-clipboard`](/api/aros-clipboard/) | Copy and paste: text and whole clips of any type, and noticing that the clip has changed (since 0.5.0) | Safe, built on `aros` |
| [`aros-cybergraphics`](/api/aros-cybergraphics/) | RGB pixel buffers: drawn, scaled, blended and read back, and drawing with colors in place of pens (since 0.5.0) | Safe, built on `aros` and `aros-graphics` |
| [`aros-font`](/api/aros-font/) | Fonts from memory and `FONTS:`, the list of installed fonts, and bold, italic and underlined text (since 0.5.0) | Safe, built on `aros` and `aros-graphics` |
| [`aros-rexx`](/api/aros-rexx/) | An ARexx port so scripts can control the program, commands to other programs, and running scripts (since 0.5.0) | Safe, built on `aros` |
| [`aros-commodities`](/api/aros-commodities/) | Hotkeys that work in every window, and the entry in Exchange with its commands (since 0.5.0) | Safe, built on `aros` |
| [`aros-audio`](/api/aros-audio/) | Sound output and recording through `ahi.device`, with or without waiting (since 0.5.0, recording since 0.7.0) | Safe, built on `aros` |
| [`aros-datatypes`](/api/aros-datatypes/) | Pictures, sounds and texts from files of any format the system knows (since 0.5.0) | Safe, built on `aros` |
| [`aros-iff`](/api/aros-iff/) | IFF files: ILBM pictures, 8SVX sounds and preferences as groups and chunks (since 0.7.0) | Safe, needs no other crate |
| [`aros-devices`](/api/aros-devices/) | Serial ports, printers, joysticks and MIDI (since 0.7.0) | Safe, built on `aros` |
| [`aros-sys`](/api/aros-sys/) | A raw AROS declaration or library vector call that `aros` does not cover yet | Unsafe: you own every pointer, library base and lifetime |
| [`aros-mui-sys`](/api/aros-mui-sys/) | A raw MUI vector, class, tag or message that `aros-mui` does not model safely | Unsafe: you own the complete native contract |
| [`aros-native-build`](/api/aros-native-build/) | A build dependency. Your `build.rs` calls `aros_native_build::prepare`; your application code never uses it. | Not an application API |
| [`aros-elf`](/api/aros-elf/) | A host library that audits AROS ELF objects and shortens their section names; `aros-native-build` and the maintainer tools use it. | Not an application API |

The other tools in the repository are internal; see [architecture](/architecture/).

Start with `aros`, add `aros-mui` for a graphical interface, and reach for a `-sys` crate only when you can document the raw pointer, tag, vector and lifetime contract that prevents a safe wrapper. For the concepts behind the safe crates, read the [programming model](/api/).

## Depend on the crates

The crates are not on crates.io yet; that publication is planned once their names and public APIs have stabilised. Until then they come from Git or from the ami-rust registry. Pin a release by its tag:

```toml
[dependencies]
aros = { git = "https://github.com/metaneutrons/ami-rust", tag = "v0.6.0", features = ["alloc"] }
aros-mui = { git = "https://github.com/metaneutrons/ami-rust", tag = "v0.6.0" }

[build-dependencies]
aros-native-build = { git = "https://github.com/metaneutrons/ami-rust", tag = "v0.6.0" }
```

Alternatively, `crates.metaneutrons.cc` is a read-only Cargo registry that holds the `aros-*` library crates and the build tooling (`aros-native-build`, `aros-elf`) of each release, starting with 0.2.0. Add it once to `.cargo/config.toml` and depend on the crates by version:

```toml
# .cargo/config.toml
[registries.metaneutrons]
index = "sparse+https://crates.metaneutrons.cc/"
```

```toml
# Cargo.toml
[dependencies]
aros = { version = "0.6", registry = "metaneutrons" }

[build-dependencies]
aros-native-build = { version = "=0.6.0", registry = "metaneutrons" }
```

`aros-native-build` is pinned to the toolchain release it was packaged with, so depend on it with `=` and the version of the toolchain you installed. Registry and Git dependencies mix freely.

Release tags are immutable, and `Cargo.lock` records the exact commit that the tag pointed to when you resolved, so commit it. Use the tag of the release you installed the toolchain for. See [releases and versions](/releases/) for how this documentation relates to each release.

## A minimal program

A text-mode program that prints one line. `Cargo.toml` needs only `aros` and the build dependency:

```toml
[package]
name = "hello-aros"
version = "0.1.0"
edition = "2024"

[dependencies]
aros = { git = "https://github.com/metaneutrons/ami-rust", tag = "v0.6.0", features = ["alloc"] }

[build-dependencies]
aros-native-build = { git = "https://github.com/metaneutrons/ami-rust", tag = "v0.6.0" }
```

`build.rs` compiles the native bridge that the SDK needs, inside Cargo's own output directory:

```rust
fn main() {
    aros_native_build::prepare(Default::default()).expect("AROS native bridge");
}
```

`src/main.rs`:

```rust
#![no_main]
#![no_std]

use aros::{AppStatus, Context, Stdout};

fn application(context: &Context) -> AppStatus {
    let written = Stdout::new(context)
        .and_then(|mut out| out.write_all(b"Hello from Rust on AROS\n"));
    match written {
        Ok(()) => AppStatus::Success,
        Err(_) => AppStatus::Error,
    }
}

aros::entry!(application);
```

`entry!` defines the native entry symbol and a panic handler, so use it exactly once in the final application crate. Use `entry!(application, alloc)` when your program needs the global allocator.

Add the [Cargo configuration](/quickstart-toolchain/#configure-cargo), build with `cargo +0.6.0 build --target x86_64-unknown-aros-abi11 --release`, and [run it on AROS](/run-on-aros/).

## A graphical program

The same project can open a MUI window. Add `aros-mui` to `[dependencies]` as shown above, then replace `src/main.rs`. This is the standalone form of the [MUI hello example](/mui-hello/):

```rust
#![no_main]
#![no_std]

use aros::{AppStatus, Context};
use aros_mui::{
    Error, LoopControl, Mui, ReturnId, Trigger,
    attributes::{
        ApplicationBase, ApplicationTitle, Frame, GroupHoriz, TextContents, WindowCloseGadget,
        WindowCloseRequest, WindowOpen, WindowTitle,
    },
    classes::{Application, Group, Text, Window},
    values::FrameValue,
};

fn run(context: &Context) -> Result<(), Error> {
    let mui = Mui::open(context)?;
    let result = mui.scope(|scope| {
        let heading = scope
            .builder::<Text>()
            .with::<TextContents>(c"Hello from Rust on AROS")?
            .with::<Frame>(FrameValue::Text)?
            .build()?;
        let root = scope
            .builder::<Group>()
            .with::<GroupHoriz>(false)?
            .build()?;
        root.adopt(heading)?;
        let window = scope
            .builder::<Window>()
            .with::<WindowTitle>(c"My AROS window")?
            .with::<WindowCloseGadget>(true)?
            .build()?;
        window.adopt(root)?;
        let app = scope
            .builder::<Application>()
            .with::<ApplicationBase>(c"MYAROSWINDOW")?
            .with::<ApplicationTitle>(c"My AROS window")?
            .build()?;
        app.adopt(window)?;
        window
            .notify::<WindowCloseRequest>(Trigger::Value(true))?
            .return_id(app, ReturnId::QUIT)?;
        window.set::<WindowOpen>(true)?;
        app.run(|_| LoopControl::Continue).map(|_| ())
    });
    mui.close()?;
    result
}

fn application(context: &Context) -> AppStatus {
    run(context).map_or(AppStatus::Error, |_| AppStatus::Success)
}

aros::entry!(application, alloc);
```

The application owns native MUI objects only inside `Mui::scope`. Children are attached with `adopt`, and the scope disposes the native roots when it returns. Do not move an object, hook, callback or custom-class handle out of that scope: the types prevent it.

## Build

The Cargo configuration, the toolchain and the `--locked --offline` workflow are on the [install and build](/quickstart-toolchain/) page. Every dependency, including these crates, must be built for the same target as your program.

## Scope and compatibility

The supported baseline is `no_std` plus `alloc`; a toolchain that ships `std` also has an experimental [`std`](/std/). The native evidence covers the qualified QEMU profiles for ABI-v1 and ABI-v11. It does not establish support for a different CPU, physical hardware, arbitrary crates, networking or an AROS-hosted Rust compiler. See the [compatibility boundary](/compatibility/) and the [API reference](/reference/) for the exact limits.
