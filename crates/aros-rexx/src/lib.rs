#![cfg_attr(not(test), no_std)]
//! Task-affine ARexx ports, commands and scripts, on `rexxsyslib.library`.
//!
//! [`Rexx`] owns the library. [`Rexx::host`] opens a public port under which
//! scripts and other programs reach this one, and [`Host::next`] returns the
//! commands they send. [`Rexx::send`] sends a command to the port of another
//! program. [`Rexx::script`] and [`Rexx::program`] send a script to the ARexx
//! interpreter.
//!
//! ```ignore
//! # use aros_rexx::Rexx;
//! let rexx = Rexx::open(context)?;
//! let mut host = rexx.host(b"EDITOR")?;
//! loop {
//!     aros::wait_signals(context, host.signal_mask())?;
//!     while let Some(command) = host.next()? {
//!         match command.split() {
//!             (b"VERSION", _) => command.reply_with(b"1.0")?,
//!             (b"QUIT", _) => return command.reply(),
//!             _ => command.fail(aros_rexx::ERROR, 0)?,
//!         }
//!     }
//! }
//! ```
//!
//! # Every command gets an answer
//!
//! The sender of a command waits until it is answered. A [`Command`] that is
//! dropped without an answer therefore fails with [`FAIL`], and so do the
//! commands that still wait in the port when the [`Host`] is dropped.
//!
//! # Character set
//!
//! Commands and results are bytes in the character set of the system. The
//! crate passes them on unchanged.

extern crate alloc;

use alloc::vec::Vec;
use core::{marker::PhantomData, mem, slice};

use aros::{BytePath, Context, Library};
use aros_sys::{self as sys, SdkError, SdkRexxAnswer, SdkRexxCommand};

const LIBRARY_NAME: &[u8] = b"rexxsyslib.library";
const INTERPRETER: &[u8] = b"REXX";

/// The longest port name, in bytes.
pub const MAX_NAME_BYTES: usize = sys::REXX_NAME_MAX;
/// The longest command, argument or result, in bytes.
pub const MAX_STRING_BYTES: usize = sys::REXX_STRING_MAX;

/// The return code of a command that worked but has something to say.
pub const WARN: i32 = 5;
/// The return code of a command that did not work.
pub const ERROR: i32 = 10;
/// The return code of a command that could not be carried out at all.
pub const FAIL: i32 = 20;

/// Why an ARexx operation failed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// The SDK refused the operation; see the [`aros::Error`].
    Aros(aros::Error),
    /// Another program already has a port of this name.
    NameTaken,
    /// There is no port of this name. For a script this means that the ARexx
    /// interpreter is not running.
    NoHost,
    /// A name or a string is empty, too long or contains a NUL byte.
    Invalid,
    /// There is not enough memory.
    OutOfMemory,
}

impl From<aros::Error> for Error {
    fn from(error: aros::Error) -> Self {
        Self::Aros(error)
    }
}

fn no_error() -> SdkError {
    SdkError { kind: 0, native: 0 }
}

fn refusal(error: SdkError, operation: aros::Operation) -> Error {
    match (error.kind, error.native) {
        (1, 103) => Error::OutOfMemory,
        (1, 203) => Error::NameTaken,
        (1, 205) => Error::NoHost,
        (2, _) => Error::Invalid,
        (kind, native) => Error::Aros(aros::Error {
            kind: match kind {
                1 => aros::ErrorKind::Native,
                3 => aros::ErrorKind::Limit,
                4 => aros::ErrorKind::Owner,
                _ => aros::ErrorKind::State,
            },
            native,
            operation,
        }),
    }
}

/// A port name with a NUL at its end.
struct Name {
    bytes: [u8; MAX_NAME_BYTES + 1],
    length: usize,
}

impl Name {
    fn new(name: &[u8]) -> Result<Self, Error> {
        if name.is_empty() || name.len() > MAX_NAME_BYTES || name.contains(&0) {
            return Err(Error::Invalid);
        }
        let mut bytes = [0; MAX_NAME_BYTES + 1];
        bytes[..name.len()].copy_from_slice(name);
        Ok(Self {
            bytes,
            length: name.len(),
        })
    }

    fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.length]
    }
}

/// An open `rexxsyslib.library`.
///
/// The handle is task-affine and borrows its [`Context`].
pub struct Rexx<'ctx> {
    context: &'ctx Context,
    library: Library<'ctx>,
}

impl<'ctx> Rexx<'ctx> {
    /// Opens `rexxsyslib.library`.
    ///
    /// The library is a part of AROS. The interpreter that runs scripts is a
    /// separate program; ports and commands work without it.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Aros`] if the library cannot be opened.
    pub fn open(context: &'ctx Context) -> Result<Self, Error> {
        let name = BytePath::new(LIBRARY_NAME)?;
        Ok(Self {
            context,
            library: Library::open(context, &name, 0)?,
        })
    }

    fn base(&self) -> Result<*mut core::ffi::c_void, Error> {
        // SAFETY: the base goes to the bridge at once, which uses it for calls
        // of this library only.
        unsafe { self.library.raw_base() }.ok_or(Error::Invalid)
    }

    /// Opens a public port, under which others reach this program.
    ///
    /// ARexx turns an unquoted name into capitals, so letters from `a` to `z`
    /// are converted here too. Port names are system-wide; a program that can
    /// run more than once usually tries `NAME.1`, `NAME.2` and so on.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NameTaken`] if the name is in use, [`Error::Invalid`]
    /// for an empty name, one of more than [`MAX_NAME_BYTES`] bytes or one
    /// with a NUL, and [`Error::OutOfMemory`] or [`Error::Aros`] if the port
    /// cannot be created.
    pub fn host(&self, name: &[u8]) -> Result<Host<'ctx>, Error> {
        let mut name = Name::new(name)?;
        name.bytes.make_ascii_uppercase();
        let base = self.base()?;
        let key = self.context.key();
        let mut error = no_error();
        // SAFETY: valid key, open library, name of the stated length.
        let token = unsafe {
            sys::sdk_rexx_host_new(key, base, name.bytes.as_ptr(), name.length, &mut error)
        };
        if token == 0 {
            return Err(refusal(error, aros::Operation::PortNew));
        }
        Ok(Host {
            context: self.context,
            token,
            // SAFETY: the port was just created.
            signal_mask: unsafe { sys::sdk_rexx_host_mask(key, token) },
            name,
            _task_affine: PhantomData,
        })
    }

    /// Sends a command to the port `host` of another program.
    ///
    /// Capitals matter in `host`. The method returns as soon as the command
    /// is on its way; the [`Call`] has the answer.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NoHost`] if there is no such port, [`Error::Invalid`]
    /// for a wrong name or a command of more than [`MAX_STRING_BYTES`] bytes,
    /// and [`Error::OutOfMemory`] or [`Error::Aros`] if the message cannot be
    /// made.
    pub fn send(&self, host: &[u8], command: &[u8]) -> Result<Call<'ctx>, Error> {
        self.start(host, command, None, 0)
    }

    /// Runs a script file. `command_line` is its name, followed by arguments.
    ///
    /// With `address`, the commands in the script go to this host unless the
    /// script says otherwise. The script then waits for the program to answer
    /// them, so serve the [`Host`] while the [`Call`] is running.
    ///
    /// # Errors
    ///
    /// As for [`send`](Self::send). [`Error::NoHost`] means that the ARexx
    /// interpreter is not running.
    pub fn script(
        &self,
        command_line: &[u8],
        address: Option<&Host<'_>>,
    ) -> Result<Call<'ctx>, Error> {
        self.start(INTERPRETER, command_line, address, 0)
    }

    /// Runs `source`, a script in memory.
    ///
    /// # Errors
    ///
    /// As for [`script`](Self::script).
    pub fn program(&self, source: &[u8], address: Option<&Host<'_>>) -> Result<Call<'ctx>, Error> {
        self.start(INTERPRETER, source, address, sys::REXX_PROGRAM_TEXT)
    }

    fn start(
        &self,
        host: &[u8],
        text: &[u8],
        address: Option<&Host<'_>>,
        flags: u32,
    ) -> Result<Call<'ctx>, Error> {
        let host = Name::new(host)?;
        if text.is_empty() {
            return Err(Error::Invalid);
        }
        let (address, address_length) = address.map_or((core::ptr::null(), 0), |address| {
            (address.name.bytes.as_ptr(), address.name.length)
        });
        let base = self.base()?;
        let key = self.context.key();
        let mut error = no_error();
        // SAFETY: valid key, open library, a terminated name and buffers of
        // the stated lengths, all of which the bridge copies.
        let token = unsafe {
            sys::sdk_rexx_call_start(
                key,
                base,
                host.bytes.as_ptr(),
                text.as_ptr(),
                text.len(),
                address,
                address_length,
                flags,
                &mut error,
            )
        };
        if token == 0 {
            return Err(refusal(error, aros::Operation::PortSend));
        }
        Ok(Call {
            context: self.context,
            token,
            // SAFETY: the call was just created.
            signal_mask: unsafe { sys::sdk_rexx_call_mask(key, token) },
            _task_affine: PhantomData,
        })
    }
}

/// A public ARexx port of this program.
///
/// The handle is task-affine and borrows its [`Context`]. It uses one signal
/// bit. Dropping it removes the port.
pub struct Host<'ctx> {
    context: &'ctx Context,
    token: u64,
    signal_mask: u32,
    name: Name,
    _task_affine: PhantomData<*mut ()>,
}

impl<'ctx> Host<'ctx> {
    /// Returns the name of the port, in capitals.
    pub fn name(&self) -> &[u8] {
        self.name.as_bytes()
    }

    /// Returns the signal set of the port, for [`aros::wait_signals`] alone or
    /// together with other sources.
    pub const fn signal_mask(&self) -> u32 {
        self.signal_mask
    }

    /// Returns the next waiting command, or `None` if there is none.
    ///
    /// One command is handled at a time: answer or drop it before the next
    /// call. After a signal, repeat the call until it returns `None`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Aros`] if the bridge no longer knows the port.
    pub fn next(&mut self) -> Result<Option<Command<'_, 'ctx>>, Error> {
        let mut raw = SdkRexxCommand {
            function: 0,
            wants_result: 0,
            count: 0,
            reserved: 0,
            arguments: [core::ptr::null(); sys::REXX_ARGUMENTS],
            lengths: [0; sys::REXX_ARGUMENTS],
        };
        let mut error = no_error();
        // SAFETY: valid key, token and writable record.
        match unsafe {
            sys::sdk_rexx_host_next(self.context.key(), self.token, &mut raw, &mut error)
        } {
            1 => Ok(Some(Command {
                host: self,
                raw,
                answered: false,
            })),
            0 => Ok(None),
            _ => Err(refusal(error, aros::Operation::PortReceive)),
        }
    }
}

impl Drop for Host<'_> {
    fn drop(&mut self) {
        let token = mem::replace(&mut self.token, 0);
        // SAFETY: valid key; the bridge checks the token.
        let _ = unsafe { sys::sdk_rexx_host_drop(self.context.key(), token, &mut no_error()) };
    }
}

/// A command that waits for an answer.
///
/// Answer it with [`reply`](Self::reply), [`reply_with`](Self::reply_with) or
/// [`fail`](Self::fail). If it is dropped, it fails with [`FAIL`].
pub struct Command<'h, 'ctx> {
    host: &'h mut Host<'ctx>,
    raw: SdkRexxCommand,
    answered: bool,
}

impl Command<'_, '_> {
    fn string(&self, index: usize) -> Option<&[u8]> {
        let pointer = self.raw.arguments[index];
        if pointer.is_null() {
            return None;
        }
        // SAFETY: the string belongs to a message that stays with this port
        // until it is answered, which needs or ends this borrow.
        Some(unsafe { slice::from_raw_parts(pointer, self.raw.lengths[index]) })
    }

    /// Returns the command line, or the name of the function.
    pub fn text(&self) -> &[u8] {
        self.string(0).unwrap_or_default()
    }

    /// Splits [`text`](Self::text) at the first blanks into the first word and
    /// the rest.
    pub fn split(&self) -> (&[u8], &[u8]) {
        split(self.text())
    }

    /// Returns whether this is a function call. A script can call functions of
    /// a host that was announced to the interpreter with `ADDLIB`.
    pub const fn is_function(&self) -> bool {
        self.raw.function != 0
    }

    /// Returns the arguments of a function call. An argument that the script
    /// left out is `None`. A command has none; its arguments are in the text.
    pub fn arguments(&self) -> impl Iterator<Item = Option<&[u8]>> {
        (1..(self.raw.count as usize).clamp(1, sys::REXX_ARGUMENTS)).map(|index| self.string(index))
    }

    /// Returns whether the sender wants a result string. In a script this is
    /// so after `OPTIONS RESULTS`, and for every function call.
    pub const fn wants_result(&self) -> bool {
        self.raw.wants_result != 0
    }

    /// Answers that the command worked.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Aros`] if the bridge no longer knows the port.
    pub fn reply(self) -> Result<(), Error> {
        self.answer(0, 0, None)
    }

    /// Answers that the command worked, with a result.
    ///
    /// The result is left out if the sender does not want one.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Invalid`] for a result of more than
    /// [`MAX_STRING_BYTES`] bytes and [`Error::OutOfMemory`] if it cannot be
    /// stored. The command has then failed with [`FAIL`].
    pub fn reply_with(self, result: &[u8]) -> Result<(), Error> {
        self.answer(0, 0, Some(result))
    }

    /// Answers with an error.
    ///
    /// `code` is what the script finds in `RC`: usually [`WARN`], [`ERROR`] or
    /// [`FAIL`]. A script stops at a code from its `FAILAT` level on.
    /// `secondary` tells more, for example a DOS error code; use 0 if there is
    /// nothing to tell.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Invalid`] if `code` is 0, which would mean success;
    /// the command then fails with [`FAIL`]. Returns [`Error::Aros`] if the
    /// bridge no longer knows the port.
    pub fn fail(self, code: i32, secondary: i32) -> Result<(), Error> {
        if code == 0 {
            return Err(Error::Invalid);
        }
        self.answer(code, i64::from(secondary), None)
    }

    fn answer(mut self, code: i32, secondary: i64, result: Option<&[u8]>) -> Result<(), Error> {
        self.answered = true;
        self.send(code, secondary, result)
    }

    fn send(&mut self, code: i32, secondary: i64, result: Option<&[u8]>) -> Result<(), Error> {
        let (pointer, length) = result.map_or((core::ptr::null(), 0), |result| {
            (result.as_ptr(), result.len())
        });
        let mut error = no_error();
        // SAFETY: valid key and token, and a buffer of the stated length that
        // the bridge copies.
        let status = unsafe {
            sys::sdk_rexx_host_reply(
                self.host.context.key(),
                self.host.token,
                code,
                secondary,
                pointer,
                length,
                &mut error,
            )
        };
        if status == 0 {
            Ok(())
        } else {
            Err(refusal(error, aros::Operation::MessageReply))
        }
    }
}

impl Drop for Command<'_, '_> {
    fn drop(&mut self) {
        if !self.answered {
            let _ = self.send(FAIL, 0, None);
        }
    }
}

fn split(text: &[u8]) -> (&[u8], &[u8]) {
    let text = text.trim_ascii();
    let end = text
        .iter()
        .position(u8::is_ascii_whitespace)
        .unwrap_or(text.len());
    let (word, rest) = text.split_at(end);
    (word, rest.trim_ascii_start())
}

/// A command or script that was sent, with its answer to come.
///
/// The handle is task-affine and borrows its [`Context`]. It uses one signal
/// bit.
///
/// A command cannot be taken back. If a call is dropped before the answer is
/// there, the program goes on without it: the other side keeps the message,
/// and a few hundred bytes stay in use until the system is restarted.
pub struct Call<'ctx> {
    context: &'ctx Context,
    token: u64,
    signal_mask: u32,
    _task_affine: PhantomData<*mut ()>,
}

impl Call<'_> {
    /// Returns the signal set of the answer, for [`aros::wait_signals`] alone
    /// or together with other sources.
    pub const fn signal_mask(&self) -> u32 {
        self.signal_mask
    }

    /// Returns the answer if it is there. Later calls return it again.
    ///
    /// # Errors
    ///
    /// Returns [`Error::OutOfMemory`] if there is no room for the result and
    /// [`Error::Aros`] if the bridge no longer knows the call.
    pub fn answer(&mut self) -> Result<Option<Answer>, Error> {
        let mut raw = SdkRexxAnswer {
            code: 0,
            reserved: 0,
            secondary: 0,
            result: core::ptr::null(),
            length: 0,
        };
        let mut error = no_error();
        // SAFETY: valid key, token and writable record.
        match unsafe {
            sys::sdk_rexx_call_poll(self.context.key(), self.token, &mut raw, &mut error)
        } {
            1 => {}
            0 => return Ok(None),
            _ => return Err(refusal(error, aros::Operation::PortReceive)),
        }
        let result = if raw.result.is_null() {
            None
        } else {
            // SAFETY: the bridge keeps the string until the call is dropped.
            let bytes = unsafe { slice::from_raw_parts(raw.result, raw.length) };
            let mut result = Vec::new();
            result
                .try_reserve_exact(bytes.len())
                .map_err(|_| Error::OutOfMemory)?;
            result.extend_from_slice(bytes);
            Some(result)
        };
        Ok(Some(Answer {
            code: raw.code,
            secondary: raw.secondary,
            result,
        }))
    }

    /// Waits for the answer.
    ///
    /// The program does nothing else in the meantime. If the other side sends
    /// commands to a [`Host`] of this program before it answers, as a script
    /// usually does, wait with [`aros::wait_signals`] for both instead.
    ///
    /// # Errors
    ///
    /// As for [`answer`](Self::answer).
    pub fn wait(mut self) -> Result<Answer, Error> {
        loop {
            if let Some(answer) = self.answer()? {
                return Ok(answer);
            }
            aros::wait_signals(self.context, self.signal_mask)?;
        }
    }
}

impl Drop for Call<'_> {
    fn drop(&mut self) {
        let token = mem::replace(&mut self.token, 0);
        // SAFETY: valid key; the bridge checks the token.
        let _ = unsafe { sys::sdk_rexx_call_drop(self.context.key(), token, &mut no_error()) };
    }
}

/// What a host or a script answered.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Answer {
    /// The return code: 0 for success, else usually [`WARN`], [`ERROR`] or
    /// [`FAIL`].
    pub code: i32,
    /// More about the error if `code` is not 0, else 0.
    pub secondary: i64,
    /// The result, if there is one.
    pub result: Option<Vec<u8>>,
}

impl Answer {
    /// Returns whether the return code is 0.
    pub const fn is_ok(&self) -> bool {
        self.code == 0
    }
}

#[cfg(test)]
mod tests {
    use super::{Error, Name, split};

    #[test]
    fn splits_the_first_word() {
        assert_eq!(split(b"OPEN  a b "), (&b"OPEN"[..], &b"a b"[..]));
        assert_eq!(split(b" QUIT"), (&b"QUIT"[..], &b""[..]));
        assert_eq!(split(b""), (&b""[..], &b""[..]));
    }

    #[test]
    fn checks_names() {
        assert_eq!(Name::new(b"").err(), Some(Error::Invalid));
        assert_eq!(Name::new(b"A\0B").err(), Some(Error::Invalid));
        assert_eq!(Name::new(&[b'A'; 64]).err(), Some(Error::Invalid));
        assert_eq!(Name::new(&[b'A'; 63]).map(|name| name.length), Ok(63));
    }
}
