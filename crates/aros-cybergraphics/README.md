# aros-cybergraphics

Pixel buffers and direct colors for the selected AROS ABI profile, on top of
`cybergraphics.library`. `CyberGraphics` draws an `Image` of RGB, RGBA or ARGB
pixels on a window or an RGB bitmap, scaled or blended by its alpha if asked,
reads pixels back, fills rectangles and lets `aros-graphics` draw with colors
in place of pens.

The crate is `no_std` with `alloc` and is the same on ABI-v1 and ABI-v11.
