# aros-mui

Task-affine, typed MUI access for the selected AROS ABI profile. `Mui::open`
owns explicit `muimaster.library` and `intuition.library` references.
`Mui::scope` owns all native objects created inside its closure and disposes
only native roots; MUI parents recursively dispose children after ownership
transfer.

Builders, attributes and methods are typed: the compiler refuses an attribute
that a class does not have or a value of the wrong kind. The crate covers the
complete standard classes of MUI and the external classes that AROS installs,
such as TextEditor and NList.

- Notifications, hooks and an event loop that also waits for your own signals.
- Lists whose lines are values of a Rust type.
- Your own widgets, which draw themselves and react to the mouse and the keys.
- Menus, requesters, saved settings and children that come and go.

Values of a scope cannot outlive it, so MUI never calls a hook whose borrowed
data is gone. Foreign pointers and message layouts that the crate does not know
need explicit `unsafe` calls. Raw tags and library vectors are in `aros-mui-sys`.

Use `aros-mui` with the `aros` application crate and the
`aros-native-build` build dependency. The full consumer manifest and the
`mui-hello` application are in [the consumer guide](../../docs/consumer-guide.md).

```rust
let result = mui.scope(|scope| {
    let text = scope
        .builder::<Text>()
        .with::<TextContents>(c"Hello from AROS")?
        .build()?;
    let group = scope.builder::<Group>().build()?;
    group.adopt(text)?;
    Ok::<_, aros_mui::Error>(())
});
```
