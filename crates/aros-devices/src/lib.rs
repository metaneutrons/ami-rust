#![cfg_attr(not(test), no_std)]
//! Hardware at the ports of the computer: serial ports, printers, joysticks and
//! MIDI.
//!
//! ```ignore
//! # use aros_devices::{SerialPort, SerialOptions};
//! let port = SerialPort::open(context, b"serial.device", 0, &SerialOptions::new(19200))?;
//! port.write(b"AT\r")?;
//! ```
//!
//! Each of the four types stands for itself: [`SerialPort`], [`Printer`],
//! [`Joysticks`] and [`Midi`]. All are task-affine, close themselves when they
//! are dropped, and are closed at the end of the program if they are forgotten.

extern crate alloc;

mod joystick;
mod midi;
mod printer;
mod serial;

pub use joystick::{Buttons, Directions, Joysticks, PortState};
pub use midi::{Midi, MidiEvent, MidiMessage, MidiPort};
pub use printer::{Printer, PrinterError};
pub use serial::{PendingRead, SerialError, SerialOptions, SerialPort, SerialStatus};

use aros::{ErrorKind, Library, Operation};
use aros_sys as sys;

/// Why an operation on a device failed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// The SDK refused the operation; see the [`aros::Error`]. A device or library that is not
    /// there is reported in this way too.
    Aros(aros::Error),
    /// An argument is out of range.
    Invalid,
    /// The library of the system is too old and has a defect that rules out its use.
    Outdated,
    /// A serial port reported an error.
    Serial(SerialError),
    /// A printer reported an error.
    Printer(PrinterError),
}

impl From<aros::Error> for Error {
    fn from(error: aros::Error) -> Self {
        Self::Aros(error)
    }
}

fn base(library: &Library<'_>) -> Result<*mut sys::Library, Error> {
    // SAFETY: the pointer is this open library's base, used immediately by the
    // owner task for its own library API.
    unsafe { library.raw_base() }
        .map(|base| base.cast())
        .ok_or(Error::Invalid)
}

fn no_error() -> sys::SdkError {
    sys::SdkError { kind: 0, native: 0 }
}

fn refusal(error: sys::SdkError) -> Error {
    if error.kind == 2 {
        return Error::Invalid;
    }
    Error::Aros(aros::Error {
        kind: match error.kind {
            1 => ErrorKind::Native,
            3 => ErrorKind::Limit,
            4 => ErrorKind::Owner,
            _ => ErrorKind::State,
        },
        native: error.native,
        operation: Operation::LibraryOpen,
    })
}
