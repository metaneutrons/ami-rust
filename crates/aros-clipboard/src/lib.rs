#![cfg_attr(not(test), no_std)]
//! Task-affine access to the AROS clipboard, on `clipboard.device`.
//!
//! [`Clipboard`] opens a unit of the device through [`aros::Device`] and owns
//! it. [`write_text`](Clipboard::write_text) and
//! [`read_text`](Clipboard::read_text) exchange text with every program that
//! follows the Amiga convention: a clip is an IFF form, and text is a `FTXT`
//! form with `CHRS` chunks. [`write`](Clipboard::write) and
//! [`read`](Clipboard::read) move a whole clip of any type; the [`iff`] module
//! reads and builds such forms in memory.
//!
//! ```ignore
//! # use aros_clipboard::Clipboard;
//! let clipboard = Clipboard::open(context)?;
//! clipboard.write_text(b"copied from Rust")?;
//! if let Some(text) = clipboard.read_text()? {
//!     context.diagnostic(b"clipboard bytes", text.len() as u64);
//! }
//! ```
//!
//! # Whole transfers
//!
//! The device keeps a unit locked from the first to the last access of a
//! transfer. Every method here runs a transfer to its end before it returns,
//! also after an error, so a program cannot leave the clipboard locked for
//! others. A call can still wait: another program may be in the middle of its
//! own transfer, or may have announced a clip that it delivers only when
//! somebody reads it.
//!
//! # Character set
//!
//! Clipboard text is a sequence of bytes in the character set of the system,
//! which is not UTF-8 on a usual installation. The crate passes the bytes on
//! unchanged.
//!
//! # Limits
//!
//! [`read`](Clipboard::read) and [`read_text`](Clipboard::read_text) refuse a
//! clip of more than [`MAX_CLIP_BYTES`] bytes. Use
//! [`read_up_to`](Clipboard::read_up_to) to set another limit.

extern crate alloc;

pub mod iff;

use alloc::vec::Vec;

use aros::{BytePath, Context, Device, MAX_REQUEST_DATA_BYTES, Request, RequestKind};

use iff::{CHRS, Chunk, FTXT};

const DEVICE_NAME: &[u8] = b"clipboard.device";
const CMD_READ: u16 = 2;
const CMD_WRITE: u16 = 3;
const CMD_UPDATE: u16 = 4;
const CBD_CURRENTWRITEID: u16 = 11;
/// The data area of a request, at most what `aros` allows.
const TRANSFER: usize = if MAX_REQUEST_DATA_BYTES < 32 * 1024 {
    MAX_REQUEST_DATA_BYTES
} else {
    32 * 1024
};

/// The largest clip [`Clipboard::read`] and [`Clipboard::read_text`] accept,
/// in bytes (64 MiB).
pub const MAX_CLIP_BYTES: usize = 64 * 1024 * 1024;

/// Why a clipboard operation failed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// The SDK refused the operation; see the [`aros::Error`].
    Aros(aros::Error),
    /// The device reported this `io_Error` value.
    Device(i8),
    /// The device could not store or read all bytes of the clip, for example
    /// because the volume that holds the clips is full.
    Incomplete,
    /// The clip is larger than the limit, or larger than an IFF form can be.
    TooLarge,
    /// There is not enough memory for the clip.
    OutOfMemory,
}

impl From<aros::Error> for Error {
    fn from(error: aros::Error) -> Self {
        Self::Aros(error)
    }
}

/// An open unit of `clipboard.device`.
///
/// The handle is task-affine and borrows its [`Context`]. It uses one signal
/// bit while it is open.
pub struct Clipboard<'ctx> {
    device: Device<'ctx>,
}

impl<'ctx> Clipboard<'ctx> {
    /// Opens the primary clipboard, unit 0. This is the one that programs use
    /// for copy and paste.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Aros`] if the device cannot be opened.
    pub fn open(context: &'ctx Context) -> Result<Self, Error> {
        Self::open_unit(context, 0)
    }

    /// Opens one of the 256 independent clipboard units.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Aros`] if the device cannot be opened.
    pub fn open_unit(context: &'ctx Context, unit: u8) -> Result<Self, Error> {
        let name = BytePath::new(DEVICE_NAME)?;
        Ok(Self {
            device: Device::open(context, &name, u32::from(unit), 0)?,
        })
    }

    /// Replaces the clip with `clip` and returns its write identifier.
    ///
    /// The bytes are stored as they are. Other programs expect an IFF form;
    /// use [`iff::build`] to make one.
    ///
    /// # Errors
    ///
    /// Returns [`Error::TooLarge`] for a clip of 2 GiB or more,
    /// [`Error::Device`] or [`Error::Incomplete`] if the device cannot store
    /// the clip, and [`Error::Aros`] if a request cannot be made. After an
    /// error the clipboard can hold a part of the clip.
    pub fn write(&self, clip: &[u8]) -> Result<i32, Error> {
        if i32::try_from(clip.len()).is_err() {
            return Err(Error::TooLarge);
        }
        let mut request = Request::new(&self.device, RequestKind::Clipboard, TRANSFER)?;
        let mut offset = 0;
        // An empty clip still needs one write, which starts the transfer.
        loop {
            let part = &clip[offset..clip.len().min(offset + TRANSFER)];
            request.write_data(part)?;
            request.prepare(CMD_WRITE, 0, part.len(), offset as u32)?;
            let outcome = request.do_io()?;
            if !outcome.is_ok() {
                // The device ends the transfer itself when a write fails.
                return Err(Error::Device(outcome.device_error));
            }
            if outcome.actual as usize != part.len() {
                update(&mut request)?;
                return Err(Error::Incomplete);
            }
            offset += part.len();
            if offset == clip.len() {
                break;
            }
        }
        let id = request.clip_id()?;
        update(&mut request)?;
        Ok(id)
    }

    /// Returns the whole clip, which is empty if nothing was ever written.
    ///
    /// # Errors
    ///
    /// Returns [`Error::TooLarge`] for a clip of more than
    /// [`MAX_CLIP_BYTES`], [`Error::OutOfMemory`] if there is no room for it,
    /// [`Error::Device`] if the device fails and [`Error::Aros`] if the
    /// request cannot be made.
    pub fn read(&self) -> Result<Vec<u8>, Error> {
        self.read_up_to(MAX_CLIP_BYTES)
    }

    /// Returns the whole clip if it has at most `limit` bytes.
    ///
    /// # Errors
    ///
    /// As for [`read`](Self::read), with `limit` as the bound.
    pub fn read_up_to(&self, limit: usize) -> Result<Vec<u8>, Error> {
        let mut request = Request::new(&self.device, RequestKind::Clipboard, TRANSFER)?;
        let mut clip = Vec::new();
        let mut failure = None;
        let mut offset = 0u32;
        // The device unlocks the unit only when a read finds the end, so the
        // loop goes on after a failure and discards the rest.
        loop {
            request.prepare(CMD_READ, 0, TRANSFER, offset)?;
            let outcome = request.do_io()?;
            if !outcome.is_ok() {
                return Err(Error::Device(outcome.device_error));
            }
            let count = outcome.actual as usize;
            if count == 0 {
                break;
            }
            if count > TRANSFER {
                // The device could not read its file. A read past the end
                // makes it unlock the unit.
                failure = Some(Error::Incomplete);
                offset = u32::MAX;
                continue;
            }
            offset = offset.saturating_add(outcome.actual);
            if failure.is_some() {
                continue;
            }
            let start = clip.len();
            if count > limit - start {
                failure = Some(Error::TooLarge);
            } else if clip.try_reserve(count).is_err() {
                failure = Some(Error::OutOfMemory);
            } else {
                clip.resize(start + count, 0);
                request.read_data(&mut clip[start..])?;
            }
        }
        failure.map_or(Ok(clip), Err)
    }

    /// Replaces the clip with text and returns its write identifier.
    ///
    /// The text is stored as an IFF `FTXT` form with one `CHRS` chunk.
    ///
    /// # Errors
    ///
    /// As for [`write`](Self::write), and [`Error::OutOfMemory`] if the form
    /// cannot be built.
    pub fn write_text(&self, text: &[u8]) -> Result<i32, Error> {
        self.write(&iff::build(
            FTXT,
            &[Chunk {
                name: CHRS,
                data: text,
            }],
        )?)
    }

    /// Returns the text of the clip, or `None` if the clip is empty or is not
    /// text.
    ///
    /// Several `CHRS` chunks are joined without a separator.
    ///
    /// # Errors
    ///
    /// As for [`read`](Self::read).
    pub fn read_text(&self) -> Result<Option<Vec<u8>>, Error> {
        iff::text(&self.read()?)
    }

    /// Returns the identifier of the newest write.
    ///
    /// The number grows with every write by any program. Compare it with the
    /// one that [`write`](Self::write) returned, or with an earlier one, to
    /// find out whether the clip has changed.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Device`] if the device fails and [`Error::Aros`] if
    /// the request cannot be made.
    pub fn write_id(&self) -> Result<i32, Error> {
        let mut request = Request::new(&self.device, RequestKind::Clipboard, 0)?;
        request.prepare(CBD_CURRENTWRITEID, 0, 0, 0)?;
        let outcome = request.do_io()?;
        if !outcome.is_ok() {
            return Err(Error::Device(outcome.device_error));
        }
        Ok(request.clip_id()?)
    }
}

/// Ends a write.
fn update(request: &mut Request<'_, '_>) -> Result<(), Error> {
    request.prepare(CMD_UPDATE, 0, 0, 0)?;
    let outcome = request.do_io()?;
    if outcome.is_ok() {
        Ok(())
    } else {
        Err(Error::Device(outcome.device_error))
    }
}
