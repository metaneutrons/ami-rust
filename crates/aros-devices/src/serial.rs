//! Serial ports.

use aros::{BytePath, Context, Device, IoOutcome, Request, RequestKind, SerialSettings};

use crate::Error;

const CMD_RESET: u16 = 1;
const CMD_READ: u16 = 2;
const CMD_WRITE: u16 = 3;
const CMD_CLEAR: u16 = 5;
const SDCMD_QUERY: u16 = 9;
const SDCMD_BREAK: u16 = 10;
const SDCMD_SETPARAMS: u16 = 11;
const SERF_7WIRE: u8 = 1 << 2;
const SERF_XDISABLED: u8 = 1 << 7;
/// The largest part of a transfer that one request carries.
const PART: usize = 4096;

/// An error that a serial device reports.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum SerialError {
    /// Another program uses the port.
    Busy,
    /// The port cannot transfer at this rate.
    Rate,
    /// There is no memory for the input buffer.
    Buffer,
    /// The port does not have these settings.
    Settings,
    /// Bytes came faster than they were read.
    Overrun,
    /// The line sent a break.
    Break,
    /// The transfer was ended early, as with [`PendingRead::cancel`].
    Aborted,
    /// Any other `io_Error` value.
    Other(i8),
}

impl SerialError {
    const fn new(code: i8) -> Self {
        match code {
            1 | -6 => Self::Busy,
            2 => Self::Rate,
            4 => Self::Buffer,
            5 => Self::Settings,
            6 | 12 => Self::Overrun,
            15 => Self::Break,
            -2 => Self::Aborted,
            other => Self::Other(other),
        }
    }
}

fn checked(outcome: IoOutcome) -> Result<u32, Error> {
    if outcome.is_ok() {
        Ok(outcome.actual)
    } else {
        Err(Error::Serial(SerialError::new(outcome.device_error)))
    }
}

/// The settings of a [`SerialPort`].
///
/// A new value has eight data bits, one stop bit, no parity and no flow
/// control. Parity is not offered, because `serial.device` ignores it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SerialOptions {
    rate: u32,
    data_bits: u8,
    stop_bits: u8,
    buffer: u32,
    flags: u8,
}

impl SerialOptions {
    /// Takes the rate in bits per second, for example 9600 or 115200.
    pub const fn new(rate: u32) -> Self {
        Self {
            rate,
            data_bits: 8,
            stop_bits: 1,
            buffer: 4096,
            flags: SERF_XDISABLED,
        }
    }

    /// Sets the bits of a character, 5 to 8.
    pub const fn data_bits(mut self, bits: u8) -> Self {
        self.data_bits = bits;
        self
    }

    /// Sets the stop bits after a character, 1 or 2.
    pub const fn stop_bits(mut self, bits: u8) -> Self {
        self.stop_bits = bits;
        self
    }

    /// Sets the size of the buffer for received bytes, 512 to 1,048,576. What does not fit is lost.
    pub const fn buffer(mut self, bytes: u32) -> Self {
        self.buffer = bytes;
        self
    }

    /// Asks for flow control with the lines RTS and CTS. Not every device does it.
    pub const fn hardware_flow_control(mut self) -> Self {
        self.flags |= SERF_7WIRE;
        self
    }

    /// Asks for flow control with the characters XON and XOFF. Not every device does it.
    pub const fn software_flow_control(mut self) -> Self {
        self.flags &= !SERF_XDISABLED;
        self
    }

    /// `serial.device` of AROS returns from a rate that it does not have without allowing
    /// interrupts again, which stops the computer. So only values that it has reach it.
    fn settings(&self, device: &[u8]) -> Result<SerialSettings, Error> {
        let highest = if device.eq_ignore_ascii_case(b"serial.device") {
            115_200
        } else {
            12_000_000
        };
        if !(50..=highest).contains(&self.rate)
            || !(5..=8).contains(&self.data_bits)
            || !(1..=2).contains(&self.stop_bits)
            || !(512..=1 << 20).contains(&self.buffer)
        {
            return Err(Error::Invalid);
        }
        Ok(SerialSettings {
            buffer: self.buffer,
            baud: self.rate,
            break_time: 250_000,
            data_bits: self.data_bits,
            stop_bits: self.stop_bits,
            flags: self.flags,
        })
    }
}

/// What a port says about its line; see [`SerialPort::status`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SerialStatus {
    /// The number of bytes that were received and not read.
    pub available: u32,
    /// The status bits of the device (`io_Status`).
    pub bits: u16,
}

/// A serial port.
///
/// [`write`](Self::write) waits until everything is sent, [`read`](Self::read) takes what has
/// arrived, and [`start_read`](Self::start_read) waits for more, alone or together with other
/// sources of signals. Dropping the port closes it.
pub struct SerialPort<'ctx> {
    device: Device<'ctx>,
    options: SerialOptions,
    builtin: bool,
}

impl<'ctx> SerialPort<'ctx> {
    /// Opens a port. `device` is `serial.device` for the ports of the computer, and for an adapter
    /// at the USB port the name in its settings, for example `usbmodem.device`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Aros`] if there is no such port or another program uses it,
    /// [`Error::Invalid`] for settings out of range, and [`Error::Serial`] if the port refuses
    /// them.
    pub fn open(
        context: &'ctx Context,
        device: &[u8],
        unit: u32,
        options: &SerialOptions,
    ) -> Result<Self, Error> {
        options.settings(device)?;
        let name = BytePath::new(device)?;
        let port = Self {
            device: Device::open(context, &name, unit, 0)?,
            options: *options,
            builtin: device.eq_ignore_ascii_case(b"serial.device"),
        };
        port.apply(options)?;
        Ok(port)
    }

    fn apply(&self, options: &SerialOptions) -> Result<(), Error> {
        let name: &[u8] = if self.builtin { b"serial.device" } else { b"" };
        let settings = options.settings(name)?;
        let mut request = self.request(0)?;
        request.prepare(SDCMD_SETPARAMS, 0, 0, 0)?;
        request.set_serial(&settings)?;
        checked(request.do_io()?).map(drop)
    }

    /// Changes the settings. No read may be pending, which the borrow rules see to.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Invalid`] for settings out of range and [`Error::Serial`] if the port
    /// refuses them.
    pub fn set_options(&mut self, options: &SerialOptions) -> Result<(), Error> {
        self.apply(options)?;
        self.options = *options;
        Ok(())
    }

    /// Returns the settings in use.
    pub const fn options(&self) -> SerialOptions {
        self.options
    }

    fn request(&self, capacity: usize) -> Result<Request<'_, 'ctx>, Error> {
        Ok(Request::new(&self.device, RequestKind::Serial, capacity)?)
    }

    fn command(&self, command: u16) -> Result<(), Error> {
        let mut request = self.request(0)?;
        request.prepare(command, 0, 0, 0)?;
        checked(request.do_io()?).map(drop)
    }

    /// Sends all bytes and waits until the device has taken them.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Serial`] if the device fails. Some of the bytes may have been sent.
    pub fn write(&self, data: &[u8]) -> Result<(), Error> {
        let mut request = self.request(data.len().min(PART))?;
        for part in data.chunks(PART) {
            request.write_data(part)?;
            request.prepare(CMD_WRITE, 0, part.len(), 0)?;
            checked(request.do_io()?)?;
        }
        Ok(())
    }

    /// Takes the bytes that have arrived, as many as fit, and returns their number. It does not
    /// wait, so the number may be 0.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Serial`] if the device fails.
    pub fn read(&self, out: &mut [u8]) -> Result<usize, Error> {
        let available = usize::try_from(self.status()?.available).unwrap_or(usize::MAX);
        let length = available.min(out.len()).min(PART);
        if length == 0 {
            return Ok(0);
        }
        let mut request = self.request(length)?;
        request.prepare(CMD_READ, 0, length, 0)?;
        checked(request.do_io()?)?;
        Ok(request.read_data(&mut out[..length])?)
    }

    /// Starts to read exactly `length` bytes, 1 to 4096, and returns at once.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Invalid`] for another length.
    pub fn start_read(&self, length: usize) -> Result<PendingRead<'_, 'ctx>, Error> {
        if !(1..=PART).contains(&length) {
            return Err(Error::Invalid);
        }
        let mut request = self.request(length)?;
        request.prepare(CMD_READ, 0, length, 0)?;
        request.send()?;
        Ok(PendingRead { request })
    }

    /// Returns the signal that comes when a [`PendingRead`] ends, for [`aros::wait_signals`]. Call
    /// [`PendingRead::is_done`] afterwards, because the signal may have another reason.
    pub fn signal_mask(&self) -> u32 {
        self.device.signal_mask()
    }

    /// Asks for the state of the line and the number of bytes that wait.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Serial`] if the device fails.
    pub fn status(&self) -> Result<SerialStatus, Error> {
        let mut request = self.request(0)?;
        request.prepare(SDCMD_QUERY, 0, 0, 0)?;
        let available = checked(request.do_io()?)?;
        Ok(SerialStatus {
            available,
            bits: request.serial_status()?,
        })
    }

    /// Sends a break, a quarter of a second long.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Serial`] if the device fails or cannot send one.
    pub fn send_break(&self) -> Result<(), Error> {
        self.command(SDCMD_BREAK)
    }

    /// Throws away the bytes that have arrived.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Serial`] if the device fails.
    pub fn clear(&self) -> Result<(), Error> {
        self.command(CMD_CLEAR)
    }

    /// Puts the device back into its first state and applies the settings again.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Serial`] if the device fails.
    pub fn reset(&mut self) -> Result<(), Error> {
        self.command(CMD_RESET)?;
        self.apply(&self.options)
    }
}

/// A read that waits for bytes, from [`SerialPort::start_read`]. Dropping it ends it.
pub struct PendingRead<'p, 'ctx> {
    request: Request<'p, 'ctx>,
}

impl PendingRead<'_, '_> {
    /// Returns whether all bytes have arrived or the read has failed.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Aros`] if the bridge no longer knows the request.
    pub fn is_done(&self) -> Result<bool, Error> {
        Ok(self.request.check()?)
    }

    /// Waits for the end of the read and copies the bytes. Returns their number.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Serial`] if the device fails.
    pub fn finish(mut self, out: &mut [u8]) -> Result<usize, Error> {
        checked(self.request.wait()?)?;
        Ok(self.request.read_data(out)?)
    }

    /// Ends the read before all bytes have arrived.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Aros`] if the bridge no longer knows the request.
    pub fn cancel(mut self) -> Result<(), Error> {
        if !self.request.check()? {
            self.request.abort()?;
        }
        self.request.wait()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_wrong_settings_from_the_device() {
        let wrong = |options: SerialOptions| options.settings(b"Serial.device").is_err();
        assert!(!wrong(SerialOptions::new(115_200)));
        assert!(wrong(SerialOptions::new(115_201)));
        assert!(wrong(SerialOptions::new(49)));
        assert!(wrong(SerialOptions::new(9600).data_bits(9)));
        assert!(wrong(SerialOptions::new(9600).stop_bits(0)));
        assert!(wrong(SerialOptions::new(9600).buffer(511)));
        let fast = SerialOptions::new(921_600).settings(b"usbmodem.device");
        assert_eq!(fast.unwrap().baud, 921_600);
    }

    #[test]
    fn sets_the_flags() {
        let flags = |options: SerialOptions| options.settings(b"").unwrap().flags;
        assert_eq!(flags(SerialOptions::new(9600)), 0x80);
        let both = SerialOptions::new(9600)
            .hardware_flow_control()
            .software_flow_control();
        assert_eq!(flags(both), 0x04);
    }
}
