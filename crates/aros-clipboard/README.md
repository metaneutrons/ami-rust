# aros-clipboard

The system clipboard for the selected AROS ABI profile, on top of
`clipboard.device`. `Clipboard::write_text` and `Clipboard::read_text` exchange
text with every program that follows the Amiga convention, an IFF `FTXT` form
with `CHRS` chunks. `Clipboard::write` and `Clipboard::read` move a whole clip
of any type, and `iff::Form` walks its chunks. `Clipboard::write_id` tells
whether the clip has changed.

Every call is a complete transfer: it opens, moves and ends the clip, so no
half-finished access keeps the clipboard locked for other programs.

The crate is `no_std` with `alloc` and is the same on ABI-v1 and ABI-v11.
