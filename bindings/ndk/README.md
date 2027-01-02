# The C interface of AROS

`aros_sys::ndk` has the structures, constants and functions of the AROS headers under their C
names. `headers.txt` lists the headers whose structures and constants are taken over, and the
libraries are listed in `generator/src/main.rs`.

```sh
bindings/ndk/generate.sh generate /path/to/abi1/sdk /path/to/abi11/Development \
  /path/to/aarch64/sdk /path/to/bindgen /path/to/work
```

The SDKs are those of [`../README.md`](../README.md) and the AArch64 SDK of the same
aros-toolchains release. `bindgen` must be version 0.73.2 (`cargo install bindgen-cli --version
0.73.2 --locked`); it is a tool of maintainers only. Use `check` instead of `generate` to compare
the committed files without changing them.

`bindgen` reads the headers with the C rules of the target and not with the AROS compiler. The
generated files state every size, alignment and offset as an assertion of the Rust compiler, and
`tests/ndk` calls the functions on AROS.
