---
title: "aros-datatypes: pictures, sounds and texts"
description: "Loads files of any format that the system knows, on datatypes.library: the pixels of a picture, the samples of a sound, the characters of a text, and what a file is."
---

`aros-datatypes` loads files of any format for which the system has a datatype, such as PNG, JPEG, GIF, BMP and ILBM pictures or WAV and 8SVX sounds. The user can install more, and the program reads them without a change. The crate is `no_std` with `alloc` and is the same on ABI-v1 and ABI-v11. The rules shared by every handle are in the [programming model](/api/); every item is listed in the [reference](/reference/aros_datatypes/). It is available since 0.5.0.

| Item | Use |
| --- | --- |
| `DataTypes::open(context)` | Opens `datatypes.library`. |
| `DataTypes::identify(path)` → `FileType` | The group, the format and the datatype of a file, without loading it. |
| `DataTypes::picture(path, format)` → `Picture` | Width, height and pixels. |
| `DataTypes::sound(path)` → `Sound` | Frequency, channels and samples. |
| `DataTypes::text(path)` → `Vec<u8>` | The characters. |
| `DataTypes::save_picture(path, &picture, format, file)` | Saves a picture as PNG, JPEG or BMP (since 0.7.0). |

```rust
use aros::Context;
use aros_datatypes::{DataTypes, Error, Group, PixelFormat};

fn describe(context: &Context) -> Result<(), Error> {
    let datatypes = DataTypes::open(context)?;
    let path = b"PROGDIR:Images/logo.png";
    match datatypes.identify(path)?.group {
        Group::Picture => {
            let picture = datatypes.picture(path, PixelFormat::Rgba)?;
            context.diagnostic(b"width", picture.width.into());
        }
        Group::Sound => {
            let sound = datatypes.sound(path)?;
            context.diagnostic(b"frequency", sound.frequency.into());
        }
        _ => {}
    }
    Ok(())
}
```

Every method opens the file, copies its content and closes it. The results are ordinary values that can outlive the library handle.

## Pictures

`Picture::pixels` holds the rows from the top without gaps, so `Image::new` of [`aros-cybergraphics`](/api/aros-cybergraphics/) takes it as it is. Choose `PixelFormat::Argb` for a picture that is blended with its background. A palette picture gets the colors of its palette. Its transparent color is not marked.

`save_picture` writes PNG, JPEG or BMP with the datatype for that format. PNG keeps alpha values. If writing fails, no incomplete file remains.

## Sounds

`Sound::samples` are 16-bit samples, the left one first in a stereo sound. The `play` method of [`aros-audio`](/api/aros-audio/) takes them. Many datatypes of the system reduce a sound to 8 bits when they load it. A program that needs the full quality has to read the file itself.

## Errors

A file of the wrong kind gives `Error::WrongGroup`, a missing one `Error::NotFound`. The datatypes of the system report damaged files in different ways: some give `Error::Unreadable` with or without a number, others load what is there.
