# aros-commodities

Commodities for the selected AROS ABI profile, on top of
`commodities.library`. A `Broker` makes a program known to Exchange, with a
name that only one running program can use. `Broker::hotkey` adds a key
combination that works in every window, and `Broker::next` returns the hotkeys
that were pressed and the commands from Exchange, such as enable, disable, show
and quit.

The crate is `no_std` with `alloc` and is the same on ABI-v1 and ABI-v11.
