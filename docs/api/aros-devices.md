---
title: "aros-devices: serial ports, printers, joysticks and MIDI"
description: "Hardware at the ports of the computer, on serial.device, printer.device, lowlevel.library and camd.library."
---

`aros-devices` has four independent types for hardware outside the computer: `SerialPort`, `Printer`, `Joysticks` and `Midi`. The crate is `no_std` with `alloc` and is the same on ABI-v1 and ABI-v11. The rules shared by every handle are in the [programming model](/api/); every item is listed in the [reference](/reference/aros_devices/). It is available since 0.7.0.

| Item | Use |
| --- | --- |
| `SerialPort::open(context, device, unit, &options)` | Opens a serial port with the rate, bits and flow control of `SerialOptions`. |
| `SerialPort::write`, `read`, `start_read`, `status`, `send_break` | Sends, takes what has arrived, waits for bytes, and asks for the state of the line. |
| `Printer::open(context, unit)` | Opens a printer from the preferences. |
| `Printer::text`, `raw`, `end_page` | Prints through the driver or past it. |
| `Joysticks::open(context)`, `read(port)` → `PortState` | The state of a joystick, game pad or mouse. |
| `Midi::open(context)`, `clusters`, `port(name)` → `MidiPort` | MIDI connections by name. |
| `MidiPort::receive_from`, `next`, `send_to`, `send`, `send_sysex` | Receives and sends messages. |

## Serial ports

```rust
use aros::Context;
use aros_devices::{Error, SerialOptions, SerialPort};

fn ask_modem(context: &Context) -> Result<(), Error> {
    let port = SerialPort::open(context, b"serial.device", 0, &SerialOptions::new(19_200))?;
    port.write(b"AT\r")?;
    let answer = port.start_read(2)?;
    while !answer.is_done()? {
        aros::wait_signals(context, port.signal_mask())?;
    }
    let mut bytes = [0; 2];
    answer.finish(&mut bytes)?;
    Ok(())
}
```

`read` never waits. `start_read` waits for an exact number of bytes, and its signal can be combined with others, such as a timer that ends the wait. A USB adapter has a device name of its own, which the user sees in the USB settings.

## Printers

```rust
use aros::Context;
use aros_devices::{Error, Printer};

fn print(context: &Context) -> Result<(), Error> {
    let printer = Printer::open(context, 0)?;
    printer.text(b"\x1b[1mInvoice\x1b[0m\nThank you.\n")?;
    printer.end_page()
}
```

The text is ISO 8859-1. The user chooses the printer, its driver and its port in the preferences. Graphics are not covered.

## Joysticks

Read each port once per frame. `PortState` tells a game pad, a joystick and a mouse apart. AROS has no driver for the old joystick ports: only a USB pad or stick that the user has assigned to a port in the USB settings is reported. Everything else is `PortState::Nothing`.

## MIDI

```rust
use aros::Context;
use aros_devices::{Error, Midi, MidiMessage};

fn play_note(context: &Context) -> Result<(), Error> {
    let midi = Midi::open(context)?;
    let port = midi.port(b"Example")?;
    port.send_to(b"out.0")?;
    port.send(MidiMessage::note_on(0, 60, 100))
}
```

`camd.library` connects ports through *clusters*, which are names such as `out.0`. Everything that is sent to a cluster reaches all ports that receive from it. A name that does not exist yet makes a new cluster, so two programs can also talk to each other.

## Limits

- On the ABI-v11 image that the tests use, `serial.device` does not open in QEMU. The AArch64 image has neither `serial.device` nor a printer port.
- MIDI needs `camd.library` 41.2. Older versions give their clusters random names on 64-bit computers, so `Midi::open` returns `Error::Outdated`. The ABI-v11 image has 41.1.
- Serial ports, printers and MIDI were tested in QEMU, without real hardware. No joystick was connected.
