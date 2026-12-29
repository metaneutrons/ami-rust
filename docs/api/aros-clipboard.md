---
title: "aros-clipboard: copy and paste"
description: "The system clipboard on clipboard.device: text as IFF FTXT, whole clips of any type and change detection."
---

`aros-clipboard` reads and writes the clipboard that all programs share. `Clipboard::open` owns a unit of `clipboard.device`. The crate is `no_std` with `alloc` and is the same on ABI-v1 and ABI-v11. The rules shared by every handle are in the [programming model](/api/); every item is listed in the [reference](/reference/aros_clipboard/). It is available since 0.5.0.

| Item | Use |
| --- | --- |
| `Clipboard::open(context)`, `open_unit(context, unit)` | Opens unit 0, the one for copy and paste, or one of the 256 independent units. |
| `Clipboard::write_text(text)`, `read_text()` | Text as other programs exchange it. `read_text` returns `None` if the clip is not text. |
| `Clipboard::write(clip)`, `read()`, `read_up_to(limit)` | A whole clip as bytes. |
| `Clipboard::write_id()` | A number that grows with every write by any program, to notice a change. |
| `iff::build`, `iff::Form`, `iff::text` | Build and read the IFF forms that clips are made of. |

```rust
use aros::Context;
use aros_clipboard::{Clipboard, Error};

fn upper_case(context: &Context) -> Result<(), Error> {
    let clipboard = Clipboard::open(context)?;
    if let Some(mut text) = clipboard.read_text()? {
        text.make_ascii_uppercase();
        clipboard.write_text(&text)?;
    }
    Ok(())
}
```

## Clips and their types

By convention a clip is one IFF form. Text is a `FTXT` form with `CHRS` chunks, a picture an `ILBM` form. `write` stores any bytes, but programs that follow the convention ignore a clip that is not a form. `iff::build` adds the header, the sizes and the padding; `Form::chunks` walks a form that was read, and accepts one that is cut off.

Text is bytes in the character set of the system, which is not UTF-8 on a usual installation. Convert a Rust string before writing it if it has characters outside ASCII.

## Whole transfers

`clipboard.device` keeps a unit locked from the first to the last access of a transfer, and a program that stops half-way blocks all others. Every method therefore runs its transfer to the end before it returns, also after an error. A clip over the limit is read to its end and discarded, then reported as `Error::TooLarge`. `read` and `read_text` accept up to 64 MiB; `read_up_to` sets another limit.

A call waits while another program is in the middle of its own transfer. It also waits if a program has announced a clip without storing it, until that program delivers it.

## Noticing a change

`write_id` costs one device command and reads no data. Remember the value and compare it later, for example when a window becomes active, to decide whether a Paste menu item has something new to look at.
