---
title: "aros-cybergraphics: pixel buffers and colors"
description: "RGB pixel buffers on cybergraphics.library: draw, scale, blend and read back, and drawing with colors in place of pens."
---

`aros-cybergraphics` moves rectangles of RGB pixels between the memory of a program and a window or bitmap. It works on everything `aros-graphics` draws on: `CyberGraphics` takes a `Canvas`, so one program can mix pixel buffers with lines, shapes and text. The crate is `no_std` with `alloc` and is the same on ABI-v1 and ABI-v11. The rules shared by every handle are in the [programming model](/api/); every item is listed in the [reference](/reference/aros_cybergraphics/). It is available since 0.5.0.

| Item | Use |
| --- | --- |
| `Image::new(pixels, width, height, format)`, `with_stride`, `crop` | Describes pixels in memory: `Rgb` (3 bytes), `Rgba` or `Argb` (4 bytes). |
| `CyberGraphics::write(canvas, image, x, y)` | Draws the image. |
| `CyberGraphics::scale(canvas, image, x, y, width, height)` | Draws it in another size. |
| `CyberGraphics::blend(canvas, image, x, y)` | Draws an `Argb` image over what is there, weighted by its alpha. |
| `CyberGraphics::fill(canvas, x, y, width, height, color)` | Fills a rectangle with `0xAARRGGBB`. |
| `CyberGraphics::read`, `read_into` | Copies pixels back into memory. |
| `CyberGraphics::set_colors(canvas, foreground, background)` | Lets the drawing methods of the canvas use colors. |
| `CyberGraphics::attributes(canvas)` | Size and depth of the bitmap behind the canvas. |
| `Graphics::rgb_bitmap(width, height)` in `aros-graphics` | An off-screen bitmap of 32-bit color pixels. |

```rust
use aros::Context;
use aros_cybergraphics::{CyberGraphics, Error, Image, PixelFormat};
use aros_graphics::{Canvas, Graphics};

fn gradient(context: &Context) -> Result<(), Error> {
    let graphics = Graphics::open(context)?;
    let cyber = CyberGraphics::open(context)?;
    let mut bitmap = graphics.rgb_bitmap(256, 32)?;
    let mut canvas = bitmap.rastport()?;

    let mut row = [0u8; 256 * 3];
    for (x, pixel) in row.chunks_exact_mut(3).enumerate() {
        pixel[0] = x as u8;
    }
    let image = Image::new(&row, 256, 1, PixelFormat::Rgb)?;
    cyber.scale(&mut canvas, &image, 0, 0, 256, 32)?;

    cyber.set_colors(&mut canvas, 0xffff_ffff, 0xff00_0000)?;
    canvas.move_to(8, 20)?;
    canvas.text(b"red")?;
    Ok(())
}
```

## Windows and bitmaps

A window works as it is: pass the canvas from `Window::rastport`. Off-screen, use `rgb_bitmap`. The bitmaps of `Graphics::bitmap` hold pen numbers in planes, and the library cannot put pixels there; every call returns `Error::Unsupported`.

On a screen with 256 or fewer colors the library picks the nearest color of the palette. What `read` returns can then differ from what `write` was given. `attributes` tells the depth.

## Bounds

A bitmap from memory does not clip, so a rectangle that is not completely inside is refused with `Error::Invalid` before the library sees it. A window clips to its visible part. Every drawing call returns the number of pixels it drew, which is smaller than the rectangle if a part was hidden.

An image is checked when it is described: its buffer must hold every row, and a row, with its gap, is at most 65,535 bytes long, a limit of the library.

## Speed

One call for a whole picture is much faster than one per row or pixel. Prepare a frame in memory, then write it once.
