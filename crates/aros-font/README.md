# aros-font

Fonts for the selected AROS ABI profile, on top of `diskfont.library` and
`graphics.library`. `Fonts::open_font` loads a font from memory or from
`FONTS:`, `Fonts::available` lists what is installed, and `Font::draw` draws
text with it, bold, italic or underlined if asked. A canvas gets its former font
back, so it never points to a font that is closed.

The crate is `no_std` with `alloc` and is the same on ABI-v1 and ABI-v11.
