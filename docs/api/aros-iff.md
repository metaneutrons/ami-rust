---
title: "aros-iff: IFF files"
description: "Reads and writes the IFF container of ILBM pictures, 8SVX sounds and the preferences files of AROS, in memory and without a system library."
---

`aros-iff` reads and writes IFF, the container format of the Amiga. ILBM pictures, 8SVX sounds, clipboard texts and the preferences files of AROS use it. The crate works on bytes in memory and calls no system library, so it also runs in a build tool on another system. It is `no_std` with `alloc`; every item is listed in the [reference](/reference/aros_iff/). It is available since 0.7.0.

An IFF file is one *group*. A `FORM` holds one object in named chunks, a `LIST` or `CAT ` holds further groups.

| Item | Use |
| --- | --- |
| `Group::parse(bytes)` | Checks the header of a file and returns its group. |
| `Group::chunk(name)` | The data of the first chunk with this name. |
| `Group::entries()` | All chunks and groups in their order. |
| `Group::forms()` | Every form in the file, however deep, with the properties that its lists share. |
| `Writer::begin`, `chunk`, `end`, `finish` | Builds a file. |

```rust
use aros::Context;
use aros_iff::{Error, Group, GroupKind, Writer};

fn note(context: &Context) -> Result<(), Error> {
    let mut writer = Writer::new();
    writer.begin(GroupKind::Form, *b"FTXT")?;
    writer.chunk(*b"CHRS", b"Hello")?;
    writer.end()?;
    let file = writer.finish()?;

    let form = Group::parse(&file)?;
    if let Some(text) = form.chunk(*b"CHRS")? {
        context.diagnostic(b"characters", text.len() as u64);
    }
    Ok(())
}
```

`Writer` fills in the sizes and the padding. Read and write the bytes with `aros::File`.

## Damaged files

The sizes in a file are checked before the data is used, and the data is not copied. A file that ends too early gives `Error::Truncated`, a structure that IFF does not allow `Error::Structure`. Groups may be nested 32 deep. `Group::parse` checks only the outer header; the content is checked while you read it.

## Pictures and sounds

The crate does not decode the chunks of a format. To load a picture or a sound of any format, use [`aros-datatypes`](/api/aros-datatypes/).
