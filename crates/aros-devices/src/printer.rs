//! Printers.

use aros::{BytePath, Context, Device, IoOutcome, Request, RequestKind};

use crate::Error;

const CMD_WRITE: u16 = 3;
const PRD_RAWWRITE: u16 = 9;
const PART: usize = 4096;

/// An error that `printer.device` reports.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum PrinterError {
    /// The user or the program stopped the printout.
    Cancelled,
    /// The printer is not ready or its device does not work.
    NotReady,
    /// The printer driver ran out of memory.
    OutOfMemory,
    /// Any other `io_Error` value.
    Other(i8),
}

impl PrinterError {
    const fn new(code: i8) -> Self {
        match code {
            1 | -2 => Self::Cancelled,
            -1 | -6 => Self::NotReady,
            6 | 7 => Self::OutOfMemory,
            other => Self::Other(other),
        }
    }
}

fn checked(outcome: IoOutcome) -> Result<(), Error> {
    if outcome.is_ok() {
        Ok(())
    } else {
        Err(Error::Printer(PrinterError::new(outcome.device_error)))
    }
}

/// A printer that the user has set up in the preferences.
///
/// Text goes through the printer driver, which also understands the control sequences of AROS:
/// `\x1b[1m` begins bold text, `\x1b[3m` italic text, `\x1b[4m` underlined text, and `\x1b[0m`
/// ends them. Dropping the printer closes it, and only then may another program print on it.
pub struct Printer<'ctx> {
    device: Device<'ctx>,
}

impl<'ctx> Printer<'ctx> {
    /// Opens a printer: unit 0 is the first one in the preferences.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Aros`] if no printer is set up, its driver or port does not work, or
    /// another program prints.
    pub fn open(context: &'ctx Context, unit: u32) -> Result<Self, Error> {
        let name = BytePath::new(b"printer.device")?;
        Ok(Self {
            device: Device::open(context, &name, unit, 0)?,
        })
    }

    fn send(&self, command: u16, data: &[u8]) -> Result<(), Error> {
        let mut request = Request::new(&self.device, RequestKind::Standard, data.len().min(PART))?;
        for part in data.chunks(PART) {
            request.write_data(part)?;
            request.prepare(command, 0, part.len(), 0)?;
            checked(request.do_io()?)?;
        }
        Ok(())
    }

    /// Prints text in ISO 8859-1, with `\n` at the end of a line.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Printer`] if the printer fails. A part may have been printed.
    pub fn text(&self, text: &[u8]) -> Result<(), Error> {
        self.send(CMD_WRITE, text)
    }

    /// Sends bytes in the language of the printer, past the driver.
    ///
    /// # Errors
    ///
    /// As for [`text`](Self::text).
    pub fn raw(&self, data: &[u8]) -> Result<(), Error> {
        self.send(PRD_RAWWRITE, data)
    }

    /// Ends the page.
    ///
    /// # Errors
    ///
    /// As for [`text`](Self::text).
    pub fn end_page(&self) -> Result<(), Error> {
        self.text(b"\x0c")
    }
}
