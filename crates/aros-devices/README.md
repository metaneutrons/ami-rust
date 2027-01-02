# aros-devices

Hardware for the selected AROS ABI profile: `SerialPort` on `serial.device` and
the devices of USB adapters, `Printer` on `printer.device`, `Joysticks` on
`lowlevel.library`, and `Midi` on `camd.library`.

The crate is `no_std` with `alloc` and is the same on ABI-v1 and ABI-v11.
