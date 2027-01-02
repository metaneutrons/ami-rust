//! MIDI on `camd.library`.

use alloc::vec::Vec;
use core::marker::PhantomData;

use aros::{BytePath, Context, Error as ArosError, ErrorKind, Library, Operation};
use aros_sys as sys;

use crate::{Error, base, no_error, refusal};

/// The most bytes of a system exclusive message that a port receives.
pub const MAX_SYSEX: usize = 65_536;
const MAX_CLUSTERS: usize = 1024;

/// A MIDI message of one to three bytes.
///
/// The first byte has its top bit set and says what the message is; the data bytes are below 128.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MidiMessage {
    /// The first byte: the kind of the message and for most kinds the channel, 0 to 15.
    pub status: u8,
    /// The data bytes. Those that the message does not have are 0.
    pub data: [u8; 2],
}

impl MidiMessage {
    /// Plays a note: `key` 60 is the middle C, and `velocity` is how hard it is struck.
    pub const fn note_on(channel: u8, key: u8, velocity: u8) -> Self {
        Self::on_channel(0x90, channel, key, velocity)
    }

    /// Ends a note.
    pub const fn note_off(channel: u8, key: u8) -> Self {
        Self::on_channel(0x80, channel, key, 64)
    }

    /// Sets a controller, for example 7 for the volume.
    pub const fn controller(channel: u8, controller: u8, value: u8) -> Self {
        Self::on_channel(0xb0, channel, controller, value)
    }

    /// Chooses an instrument.
    pub const fn program(channel: u8, program: u8) -> Self {
        Self::on_channel(0xc0, channel, program, 0)
    }

    const fn on_channel(kind: u8, channel: u8, first: u8, second: u8) -> Self {
        Self {
            status: kind | (channel & 0x0f),
            data: [first & 0x7f, second & 0x7f],
        }
    }

    /// The channel, 0 to 15, for the messages that have one.
    pub const fn channel(self) -> Option<u8> {
        if self.status < 0xf0 {
            Some(self.status & 0x0f)
        } else {
            None
        }
    }

    const fn from_raw(raw: u32) -> Self {
        let [status, first, second, _] = raw.to_be_bytes();
        Self {
            status,
            data: [first, second],
        }
    }

    fn raw(self) -> Result<u32, Error> {
        let Self {
            status,
            data: [first, second],
        } = self;
        if status < 0x80 || matches!(status, 0xf0 | 0xf7) || (first | second) & 0x80 != 0 {
            return Err(Error::Invalid);
        }
        Ok(u32::from_be_bytes([status, first, second, 0]))
    }
}

/// Something that a [`MidiPort`] received.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MidiEvent {
    /// A message of one to three bytes.
    Message(MidiMessage),
    /// A system exclusive message, with its first byte 0xF0 and its last byte 0xF7.
    SysEx(Vec<u8>),
}

/// The MIDI system.
///
/// Programs and drivers meet at *clusters*, which have names: what one sends to a cluster reaches
/// all that receive from it. A driver has clusters such as `out.0` and `in.0` for the sockets of
/// its interface. A name that does not exist yet makes a new cluster, so programs can also talk to
/// each other.
pub struct Midi<'ctx> {
    context: &'ctx Context,
    library: Library<'ctx>,
}

impl<'ctx> Midi<'ctx> {
    /// Opens `camd.library`, which loads the MIDI drivers.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Aros`] if the system does not have it, and [`Error::Outdated`] for a version
    /// before 41.2. Those give clusters random names on 64-bit computers, so nothing can be
    /// connected.
    pub fn open(context: &'ctx Context) -> Result<Self, Error> {
        let name = BytePath::new(b"camd.library")?;
        let library = Library::open(context, &name, 37)?;
        // SAFETY: the library is open, so its base is valid to read.
        let version = unsafe {
            let base = base(&library)?;
            ((*base).version, (*base).revision)
        };
        if version < (41, 2) {
            return Err(Error::Outdated);
        }
        Ok(Self { context, library })
    }

    /// Lists the names of the clusters that exist now.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Aros`] if there is not enough memory.
    pub fn clusters(&self) -> Result<Vec<Vec<u8>>, Error> {
        let library = base(&self.library)?;
        let mut names = Vec::new();
        for index in 0..MAX_CLUSTERS {
            let mut name = [0u8; 128];
            // SAFETY: the library is open and the buffer has the stated size.
            let length = unsafe {
                sys::sdk_midi_cluster(
                    self.context.key(),
                    library.cast(),
                    index,
                    name.as_mut_ptr(),
                    name.len(),
                )
            };
            let Ok(length) = usize::try_from(length) else {
                break;
            };
            let mut copy = Vec::new();
            copy.try_reserve_exact(length.min(name.len()))
                .and_then(|()| names.try_reserve(1))
                .map_err(|_| no_memory())?;
            copy.extend_from_slice(&name[..length.min(name.len())]);
            names.push(copy);
        }
        Ok(names)
    }

    /// Creates a port for this program. Other programs see its `name`, 1 to 63 bytes.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Invalid`] for another name.
    pub fn port(&self, name: &[u8]) -> Result<MidiPort<'_>, Error> {
        let library = base(&self.library)?;
        let mut error = no_error();
        // SAFETY: the library is open and the name is valid through the call.
        let token = unsafe {
            sys::sdk_midi_new(
                self.context.key(),
                library.cast(),
                name.as_ptr(),
                name.len(),
                1024,
                MAX_SYSEX as u32,
                &mut error,
            )
        };
        if token == 0 {
            return Err(refusal(error));
        }
        Ok(MidiPort {
            key: self.context.key(),
            token,
            _midi: PhantomData,
        })
    }
}

fn no_memory() -> Error {
    Error::Aros(ArosError {
        kind: ErrorKind::Native,
        native: 103,
        operation: Operation::LibraryOpen,
    })
}

/// A port of this program, from [`Midi::port`].
///
/// It receives from one cluster and sends to one. Dropping it ends both connections.
pub struct MidiPort<'m> {
    key: u64,
    token: u64,
    _midi: PhantomData<(&'m (), *mut ())>,
}

impl MidiPort<'_> {
    fn link(&self, sends: i32, cluster: &[u8]) -> Result<(), Error> {
        let mut error = no_error();
        // SAFETY: the name is valid through the call; the bridge checks the token.
        let done = unsafe {
            sys::sdk_midi_link(
                self.key,
                self.token,
                sends,
                cluster.as_ptr(),
                cluster.len(),
                &mut error,
            )
        };
        if done == 0 {
            Ok(())
        } else {
            Err(refusal(error))
        }
    }

    /// Receives from the cluster with this name, in place of the one before. An empty name only
    /// ends the connection.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Invalid`] for a name of more than 63 bytes.
    pub fn receive_from(&self, cluster: &[u8]) -> Result<(), Error> {
        self.link(0, cluster)
    }

    /// Sends to the cluster with this name, in place of the one before. An empty name only ends the
    /// connection.
    ///
    /// # Errors
    ///
    /// As for [`receive_from`](Self::receive_from).
    pub fn send_to(&self, cluster: &[u8]) -> Result<(), Error> {
        self.link(1, cluster)
    }

    /// Returns the signal that comes when something was received, for [`aros::wait_signals`].
    /// Afterwards take everything with [`next`](Self::next).
    pub fn signal_mask(&self) -> u32 {
        // SAFETY: the bridge checks the token.
        unsafe { sys::sdk_midi_mask(self.key, self.token) }
    }

    /// Takes what was received next, or `None` if nothing waits.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Aros`] if there is not enough memory for a system exclusive message.
    pub fn next(&self) -> Result<Option<MidiEvent>, Error> {
        let mut raw = 0u32;
        let mut error = no_error();
        // SAFETY: the message is writable; the bridge checks the token.
        match unsafe { sys::sdk_midi_next(self.key, self.token, &mut raw, &mut error) } {
            0 => return Ok(None),
            1 => {}
            _ => return Err(refusal(error)),
        }
        let message = MidiMessage::from_raw(raw);
        if message.status != 0xf0 {
            return Ok(Some(MidiEvent::Message(message)));
        }
        let mut data = Vec::new();
        data.try_reserve_exact(MAX_SYSEX).map_err(|_| no_memory())?;
        data.resize(MAX_SYSEX, 0u8);
        // SAFETY: the buffer has the stated size; the bridge checks the token.
        let length = unsafe {
            sys::sdk_midi_sysex_read(
                self.key,
                self.token,
                data.as_mut_ptr(),
                data.len(),
                &mut error,
            )
        };
        let length = usize::try_from(length).map_err(|_| refusal(error))?;
        data.truncate(length);
        Ok(Some(MidiEvent::SysEx(data)))
    }

    /// Sends a message.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Invalid`] for bytes that are no message and [`Error::Aros`] if the port is
    /// not connected to a cluster with [`send_to`](Self::send_to).
    pub fn send(&self, message: MidiMessage) -> Result<(), Error> {
        let raw = message.raw()?;
        let mut error = no_error();
        // SAFETY: the bridge checks the token.
        if unsafe { sys::sdk_midi_send(self.key, self.token, raw, &mut error) } == 0 {
            Ok(())
        } else {
            Err(refusal(error))
        }
    }

    /// Sends a system exclusive message: 0xF0, bytes below 128, and 0xF7.
    ///
    /// # Errors
    ///
    /// As for [`send`](Self::send).
    pub fn send_sysex(&self, data: &[u8]) -> Result<(), Error> {
        let mut error = no_error();
        // SAFETY: the data is valid through the call; the bridge checks the token.
        let sent = unsafe {
            sys::sdk_midi_sysex_send(self.key, self.token, data.as_ptr(), data.len(), &mut error)
        };
        if sent == 0 {
            Ok(())
        } else {
            Err(refusal(error))
        }
    }
}

impl Drop for MidiPort<'_> {
    fn drop(&mut self) {
        let mut error = no_error();
        // SAFETY: the bridge checks the token and closes the port once.
        unsafe { sys::sdk_midi_drop(self.key, self.token, &mut error) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packs_messages() {
        let note = MidiMessage::note_on(3, 60, 100);
        assert_eq!(note.raw(), Ok(0x933c_6400));
        assert_eq!(MidiMessage::from_raw(0x933c_6400), note);
        assert_eq!(note.channel(), Some(3));
        assert_eq!(MidiMessage::program(15, 5).raw(), Ok(0xcf05_0000));
        for status in [0, 0x7f, 0xf0, 0xf7] {
            let message = MidiMessage {
                status,
                data: [0; 2],
            };
            assert_eq!(message.raw(), Err(Error::Invalid));
        }
        let clock = MidiMessage {
            status: 0xf8,
            data: [0; 2],
        };
        assert_eq!((clock.channel(), clock.raw()), (None, Ok(0xf800_0000)));
    }
}
