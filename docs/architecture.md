---
title: Architecture
description: How the ami-rust crates, native bridge, generators and toolchain fit together.
---

ami-rust has four layers. Applications use the top one; the lower layers exist so that the top one can be safe, and so that the toolchain produces binaries that match what was tested.

```text
   your application
        │
   ┌────┴─────────────┐
   │ aros   aros-mui  │   safe, task-affine APIs                 (you use these)
   │ + seven others   │   (timer, graphics, intuition, asl, ...)
   ├──────────────────┤
   │ aros-sys         │   raw declarations and library calls,    (unsafe, escape hatch)
   │ aros-mui-sys     │   one generated backend per ABI
   ├──────────────────┤
   │ native bridge    │   small C layer compiled per build       (aros-native-build)
   ├──────────────────┤
   │ toolchain        │   rustc, Cargo, target libraries,        (rustup, aros-link)
   │                  │   C SDK, collector, target specs
   └──────────────────┘
```

## Application-facing crates

| Crate | Role |
| --- | --- |
| [`aros`](/api/aros/) | Entry point, `Context`, allocator, files, streams, libraries, signals, ports, messages. The safe core. |
| [`aros-mui`](/api/aros-mui/) | Typed, scope-owned MUI objects. Built on `aros` and `aros-mui-sys`. |
| [`aros-timer`](/api/aros-timer/) | Time and timers on `timer.device`. Built on `aros` and the raw timer calls in `aros-sys`. |
| [`aros-graphics`](/api/aros-graphics/) | Off-screen bitmaps and drawing on `graphics.library`. Built on `aros` and the raw graphics calls in `aros-sys`. |
| [`aros-intuition`](/api/aros-intuition/) | Windows, public screens and typed IDCMP events on `intuition.library`. Built on `aros`, `aros-graphics` and the raw Intuition calls in `aros-sys`. |
| [`aros-asl`](/api/aros-asl/) | File requesters on `asl.library` that return owned paths. Built on `aros`, `aros-intuition` and the raw asl calls in `aros-sys`. |
| [`aros-locale`](/api/aros-locale/) | Message catalogs with built-in default strings and date formatting on `locale.library`. Built on `aros` and the raw locale calls in `aros-sys`. |
| [`aros-icon`](/api/aros-icon/) | Disk objects, tool types and tool value matching on `icon.library`. Built on `aros` and the raw icon calls in `aros-sys`. |
| [`aros-workbench`](/api/aros-workbench/) | Application windows, icons and menu items with message receipt on `workbench.library`. Built on `aros`, `aros-icon`, `aros-intuition` and the raw Workbench calls in `aros-sys`. |
| [`aros-clipboard`](/api/aros-clipboard/) | The clipboard on `clipboard.device`, and the IFF forms clips are made of. Built on `aros`. |
| [`aros-cybergraphics`](/api/aros-cybergraphics/) | Pixel buffers and direct colors on `cybergraphics.library`. Built on `aros`, `aros-graphics` and the raw calls in `aros-sys`. |
| [`aros-font`](/api/aros-font/) | Fonts, their measures and text styles on `diskfont.library`. Built on `aros`, `aros-graphics` and the raw calls in `aros-sys`. |
| [`aros-rexx`](/api/aros-rexx/) | ARexx ports, commands to other programs and scripts on `rexxsyslib.library`. Built on `aros` and the bridge calls in `aros-sys`. |
| [`aros-commodities`](/api/aros-commodities/) | Commodities brokers and hotkeys on `commodities.library`. Built on `aros` and the bridge calls in `aros-sys`. |
| [`aros-audio`](/api/aros-audio/) | Sound output and recording on `ahi.device`: buffers without gaps, volume and position. Built on `aros` and the bridge calls in `aros-sys`. |
| [`aros-datatypes`](/api/aros-datatypes/) | Loads pictures, sounds and texts through `datatypes.library`. Built on `aros` and the raw calls in `aros-sys`. |
| [`aros-iff`](/api/aros-iff/) | The IFF container in memory. It uses neither `aros` nor a system library. |
| [`aros-devices`](/api/aros-devices/) | Serial ports, printers, joysticks and MIDI. Built on `aros` and the bridge calls in `aros-sys`. |
| [`aros-sys`](/api/aros-sys/) | Raw, allocation-free declarations and calls for the exec, dos, utility, intuition, timer, graphics, asl, locale, icon and workbench libraries, plus the bridge's C interface. |
| [`aros-mui-sys`](/api/aros-mui-sys/) | Raw MUI: every public class ID, attribute, method, value, enum value and `MUIP_*` message in the pinned headers, and the reviewed muimaster vector calls. |

Every safe type is built on the raw crates, and none of them exposes a raw pointer except through an `unsafe` item. The raw crates choose their library-call backend from the Cargo target, which is how the two [ABIs](/targets-and-abis/) are kept out of the safe API.

## The native bridge

The bridge is a small C library (about 2,000 lines of production source). It owns the registries that enforce the [resource limits](/api/aros/#errors-and-bounds), the owner-task check, resource cleanup after the entry function returns, and the startup checks described in [Run on AROS](/run-on-aros/). It is compiled for the selected ABI during each build by [`aros-native-build`](/build-system/), using the toolchain's pinned C SDK, so it always matches the system headers the program targets.

## Build and tooling crates

| Crate | Audience | Role |
| --- | --- | --- |
| [`aros-native-build`](/api/aros-native-build/) | Build dependency | `prepare()` for `build.rs` and the `aros-link` target linker. See also [build system](/build-system/). |
| [`aros-elf`](/api/aros-elf/) | Build tooling | Shared host library for validating AROS ELF output and compacting section names. `aros-link` uses it to audit the executable before Cargo sees it. It does not run a compiler or linker. |
| `aros-api-gen` | Maintainers | Generates the committed `aros-sys` backends from a reviewed allowlist (`bindings/aros-api.json`) and two complete SDKs, verifying every function and vector against both. |
| `ami-rust-core`, `ami-rust-xtask` | Maintainers | Producing, qualifying, signing and publishing the SDK, and the MUI generator. Not a public CLI or Cargo plugin. |

`aros-native-build` and `aros-elf` are published to the ami-rust registry with the other crates, but they are not application APIs; `aros-api-gen` and the maintainer tools are not published. Applications use `aros-native-build` only through `build.rs`.

## Generated code

Three sets of Rust sources are generated and committed, so application builds never run a generator and never need an AROS source tree:

- **`aros-sys` backends** (`crates/aros-sys/src/generated/`) are produced by `aros-api-gen` from the allowlist and the two SDKs. They differ per ABI because the call convention differs.
- **The C interface** (`crates/aros-sys/src/ndk/`) has the structures, constants and functions of the AROS headers under their C names. `bindgen` reads the structures and constants of each SDK, and `bindings/ndk/generator` reads the functions and divides everything by ABI.
- **The MUI surface** (`aros-mui-sys` bindings and the `aros-mui` classes, attributes, methods and values) is produced by `cargo xtask generate mui` from a canonical model, `bindings/mui/api.json`. The model is derived from pinned commits of the two AROS source trees and records, for every symbol, which ABI profiles declare it. The same generator writes the ABI-specific `cfg` gating, the documentation comments on every generated item (including the sentence "Available on ABI-v1 targets only." where it applies) and independent C layout checks.

`cargo xtask check mui` regenerates everything and fails if a committed file differs, which keeps the committed sources reproducible from the pinned inputs.

## The toolchain

The versioned toolchain is a nightly-based Rust compiler and Cargo, the target libraries for each ABI, the AROS target specifications, a relocatable C SDK, a collector (AROS's link driver) and `aros-link`. Rustup installs it under a single versioned name. See [Install and build](/quickstart-toolchain/). The two targets differ only in their ABI name, `abi1` or `abi11`, in the target specification. Everything else about the compiler configuration is shared.

## Documentation

This site is built with Astro and Starlight from the repository's `docs/` directory. The [API reference](/reference/) is generated from the crates' Rustdoc comments and type relations by `tools/generate-astro-api.sh`, once per ABI and merged. The generator fails the build if an ABI restriction stated in an item's docs disagrees with what the two builds actually declare. Examples in Rustdoc and in the guides are compiled for both targets by `tools/check-doc-examples.mjs`.
