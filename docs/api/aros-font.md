---
title: "aros-font: fonts and text styles"
description: "Fonts from memory and FONTS: on diskfont.library, the list of installed fonts, measures, and bold, italic and underlined text."
---

`aros-font` opens fonts and draws text with them on everything `aros-graphics` draws on. `Fonts::open` owns the libraries, a `Font` closes itself when it is dropped. The crate is `no_std` with `alloc` and is the same on ABI-v1 and ABI-v11. The rules shared by every handle are in the [programming model](/api/); every item is listed in the [reference](/reference/aros_font/). It is available since 0.5.0.

| Item | Use |
| --- | --- |
| `Fonts::open_font(name, height)` | Loads the font that comes closest to the height, from memory or `FONTS:`. |
| `Fonts::available()` | Lists every installed font and size as a `FontList`. |
| `Font::name`, `height`, `width`, `baseline`, `is_proportional`, `style` | Measures of the font. |
| `Font::draw(canvas, style, closure)` | Draws with the font. `Style::BOLD`, `ITALIC` and `UNDERLINED` combine with the or operator. |

```rust
use aros::Context;
use aros_font::{Error, Fonts, Style};
use aros_graphics::{Canvas, Graphics};

fn heading(context: &Context) -> Result<i16, Error> {
    let graphics = Graphics::open(context)?;
    let fonts = Fonts::open(context)?;
    let mut bitmap = graphics.bitmap(320, 40, 4)?;
    let mut canvas = bitmap.rastport()?;

    let font = fonts.open_font(b"topaz", 8)?;
    let width = font.draw(&mut canvas, Style::BOLD | Style::UNDERLINED, |canvas| {
        canvas.set_pen(1)?;
        canvas.move_to(8, 8 + font.baseline() as i16)?;
        canvas.text(b"Results")?;
        canvas.text_length(b"Results")
    })??;
    Ok(width)
}
```

## Why drawing takes a closure

A rastport keeps a pointer to its font and does not own it. If the font were closed first, the next text would read freed memory. `Font::draw` sets the font, runs the closure and puts the former font and style back, so this cannot happen. Calls can be nested, for example to draw one word in another font.

The outer `Result` tells whether the canvas could be used; the inner one is what the closure returned.

## Which font you get

`open_font` returns the closest match. If the font has no version of the asked height, the library can scale one or return another size, so use `Font::height` for the layout and not the number you asked for. The name is matched without a path; `.font` is added if it is missing.

`Fonts::available` reads the font directories. The names of its entries borrow from the list.
