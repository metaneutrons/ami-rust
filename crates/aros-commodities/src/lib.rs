#![cfg_attr(not(test), no_std)]
//! Task-affine Commodities brokers and hotkeys, on `commodities.library`.
//!
//! A commodity is a program that works in the background and reacts to input
//! in any window. Its [`Broker`] makes it known to Exchange, the program that
//! lists commodities and switches them on and off. [`Broker::hotkey`] adds a
//! key combination, and [`Broker::next`] returns what happened.
//!
//! ```ignore
//! # use aros_commodities::{BrokerBuilder, Commodities, Event};
//! let commodities = Commodities::open(context)?;
//! let broker = BrokerBuilder::new(b"Notes", b"Notes 1.0", b"Opens a note")
//!     .open(&commodities)?;
//! let _hotkey = broker.hotkey(b"ctrl alt n", 1)?;
//! broker.set_active(true)?;
//! loop {
//!     aros::wait_signals(context, broker.signal_mask())?;
//!     while let Some(event) = broker.next()? {
//!         match event {
//!             Event::Hotkey(1) => { /* open a note */ }
//!             Event::Enable => broker.set_active(true)?,
//!             Event::Disable => broker.set_active(false)?,
//!             Event::Kill => return Ok(()),
//!             _ => {}
//!         }
//!     }
//! }
//! ```
//!
//! # One program per name
//!
//! Only one running program can have a broker of a given name. A second one
//! gets [`Error::AlreadyRunning`], and the first one [`Event::Unique`], so it
//! can come to the front.

use core::{cell::Cell, ffi::c_void, marker::PhantomData, mem};

use aros::{BytePath, Context, Library};
use aros_sys::{self as sys, SdkError};

const LIBRARY_NAME: &[u8] = b"commodities.library";
const MINIMUM_VERSION: u16 = 37;

const CXM_IEVENT: u32 = 1 << 5;

/// The longest name of a broker, in bytes.
pub const MAX_NAME_BYTES: usize = 23;
/// The longest title and the longest description of a broker, in bytes.
pub const MAX_TITLE_BYTES: usize = 39;
/// The longest description of a key, in bytes.
pub const MAX_KEY_BYTES: usize = 127;

/// Why a Commodities operation failed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// The SDK refused the operation; see the [`aros::Error`].
    Aros(aros::Error),
    /// A broker of this name exists. Its program was told about the attempt.
    AlreadyRunning,
    /// There is no broker of this name, or it takes no commands.
    NoBroker,
    /// A text is empty, too long or contains a NUL byte, or the library does
    /// not understand the description of a key.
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

/// `text` with a NUL at its end, if it has 1 to `N - 1` bytes.
fn terminated<const N: usize>(text: &[u8]) -> Result<[u8; N], Error> {
    if text.is_empty() || text.len() >= N || text.contains(&0) {
        return Err(Error::Invalid);
    }
    let mut bytes = [0; N];
    bytes[..text.len()].copy_from_slice(text);
    Ok(bytes)
}

/// An open `commodities.library`.
///
/// The handle is task-affine and borrows its [`Context`].
pub struct Commodities<'ctx> {
    context: &'ctx Context,
    library: Library<'ctx>,
}

impl<'ctx> Commodities<'ctx> {
    /// Opens `commodities.library` (version 37 or newer).
    ///
    /// # Errors
    ///
    /// Returns [`Error::Aros`] if the library cannot be opened.
    pub fn open(context: &'ctx Context) -> Result<Self, Error> {
        let name = BytePath::new(LIBRARY_NAME)?;
        Ok(Self {
            context,
            library: Library::open(context, &name, MINIMUM_VERSION)?,
        })
    }

    fn base(&self) -> Result<*mut c_void, Error> {
        // SAFETY: the base goes to the bridge at once, which uses it for calls
        // of this library only.
        unsafe { self.library.raw_base() }.ok_or(Error::Invalid)
    }

    /// Sends a command to the broker `name` of any program, as Exchange does.
    ///
    /// The method does not wait until the program has reacted.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NoBroker`] if there is no such broker or it takes no
    /// commands, [`Error::Invalid`] for a wrong name and
    /// [`Error::OutOfMemory`] if the message cannot be made.
    pub fn send(&self, name: &[u8], command: Command) -> Result<(), Error> {
        let name: [u8; MAX_NAME_BYTES + 1] = terminated(name)?;
        let mut error = no_error();
        // SAFETY: valid key, open library and a terminated name.
        let status = unsafe {
            sys::sdk_cx_command(
                self.context.key(),
                self.base()?,
                name.as_ptr(),
                command.code(),
                &mut error,
            )
        };
        match status {
            _ if error.kind != 0 => Err(refusal(error, aros::Operation::PortSend)),
            0 => Ok(()),
            -3 => Err(Error::OutOfMemory),
            _ => Err(Error::NoBroker),
        }
    }
}

/// A command for a commodity, as Exchange sends it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Command {
    /// Stop reacting to input.
    Disable,
    /// React to input again.
    Enable,
    /// Show the window.
    Appear,
    /// Hide the window.
    Disappear,
    /// Quit.
    Kill,
}

impl Command {
    const fn code(self) -> u32 {
        match self {
            Self::Disable => 15,
            Self::Enable => 17,
            Self::Appear => 19,
            Self::Disappear => 21,
            Self::Kill => 23,
        }
    }
}

/// What a [`Broker`] reports.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Event {
    /// The hotkey with this number was pressed.
    Hotkey(i32),
    /// Stop reacting to input: call [`Broker::set_active`] with `false`.
    Disable,
    /// React to input again: call [`Broker::set_active`] with `true`.
    Enable,
    /// Show the window.
    Appear,
    /// Hide the window.
    Disappear,
    /// Quit.
    Kill,
    /// Somebody tried to start the program again.
    Unique,
    /// Another command, with its number.
    Other(i32),
}

impl Event {
    const fn new(kind: u32, id: i32) -> Self {
        if kind == CXM_IEVENT {
            return Self::Hotkey(id);
        }
        match id {
            15 => Self::Disable,
            17 => Self::Enable,
            19 => Self::Appear,
            21 => Self::Disappear,
            23 => Self::Kill,
            25 => Self::Unique,
            _ => Self::Other(id),
        }
    }
}

/// Describes a [`Broker`] before it is created.
#[derive(Clone, Copy, Debug)]
pub struct BrokerBuilder<'a> {
    name: &'a [u8],
    title: &'a [u8],
    description: &'a [u8],
    priority: i8,
    window: bool,
}

impl<'a> BrokerBuilder<'a> {
    /// Starts with the texts that Exchange shows.
    ///
    /// `name` has at most [`MAX_NAME_BYTES`] bytes and identifies the program;
    /// `title`, usually with the version, and `description` have at most
    /// [`MAX_TITLE_BYTES`].
    pub const fn new(name: &'a [u8], title: &'a [u8], description: &'a [u8]) -> Self {
        Self {
            name,
            title,
            description,
            priority: 0,
            window: false,
        }
    }

    /// Sets the priority. Brokers of higher priority see an event first. Users
    /// expect to set it with the tool type `CX_PRIORITY`.
    pub const fn priority(mut self, priority: i8) -> Self {
        self.priority = priority;
        self
    }

    /// Tells Exchange whether the program has a window that it can show and
    /// hide. Without it, Exchange does not offer [`Event::Appear`] and
    /// [`Event::Disappear`].
    pub const fn window(mut self, window: bool) -> Self {
        self.window = window;
        self
    }

    /// Creates the broker. It reacts to no input until
    /// [`Broker::set_active`] switches it on.
    ///
    /// # Errors
    ///
    /// Returns [`Error::AlreadyRunning`] if a broker of this name exists,
    /// [`Error::Invalid`] for a text of the wrong length or with a NUL,
    /// [`Error::OutOfMemory`] if the library cannot make the broker and
    /// [`Error::Aros`] if the bridge refuses.
    pub fn open<'ctx>(self, commodities: &Commodities<'ctx>) -> Result<Broker<'ctx>, Error> {
        let name: [u8; MAX_NAME_BYTES + 1] = terminated(self.name)?;
        let title: [u8; MAX_TITLE_BYTES + 1] = terminated(self.title)?;
        let description: [u8; MAX_TITLE_BYTES + 1] = terminated(self.description)?;
        let context = commodities.context;
        let key = context.key();
        let mut reason = 0;
        let mut error = no_error();
        // SAFETY: valid key, open library and terminated texts, which the
        // library copies.
        let token = unsafe {
            sys::sdk_cx_broker_new(
                key,
                commodities.base()?,
                name.as_ptr(),
                title.as_ptr(),
                description.as_ptr(),
                i32::from(self.priority),
                if self.window { sys::CX_SHOW_HIDE } else { 0 },
                &mut reason,
                &mut error,
            )
        };
        if token == 0 {
            return Err(match reason {
                0 => refusal(error, aros::Operation::PortNew),
                2 => Error::AlreadyRunning,
                _ => Error::OutOfMemory,
            });
        }
        Ok(Broker {
            context,
            token,
            // SAFETY: the broker was just created.
            signal_mask: unsafe { sys::sdk_cx_broker_mask(key, token) },
            active: Cell::new(false),
            _task_affine: PhantomData,
        })
    }
}

/// The entry of this program in the list of commodities.
///
/// The handle is task-affine and borrows its [`Context`]. It uses one signal
/// bit. Dropping it removes the broker with its hotkeys.
pub struct Broker<'ctx> {
    context: &'ctx Context,
    token: u64,
    signal_mask: u32,
    active: Cell<bool>,
    _task_affine: PhantomData<*mut ()>,
}

impl<'ctx> Broker<'ctx> {
    /// Returns the signal set of the broker, for [`aros::wait_signals`] alone
    /// or together with other sources.
    pub const fn signal_mask(&self) -> u32 {
        self.signal_mask
    }

    /// Returns whether the broker reacts to input.
    pub fn is_active(&self) -> bool {
        self.active.get()
    }

    /// Switches the reaction to input on or off. Commands from Exchange arrive
    /// in both cases.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Aros`] if the bridge no longer knows the broker.
    pub fn set_active(&self, active: bool) -> Result<(), Error> {
        let mut error = no_error();
        // SAFETY: valid key and token.
        let status = unsafe {
            sys::sdk_cx_broker_activate(
                self.context.key(),
                self.token,
                i32::from(active),
                &mut error,
            )
        };
        if status != 0 {
            return Err(refusal(error, aros::Operation::PortSend));
        }
        self.active.set(active);
        Ok(())
    }

    /// Adds a hotkey. [`next`](Self::next) reports it as
    /// [`Event::Hotkey`] with `id`, and no other program sees the key.
    ///
    /// `description` names the key in the form of the Commodities tool types,
    /// for example `ctrl alt n`, `lcommand shift f1` or `rawkey numericpad
    /// enter`. Take it from the tool type `CX_POPKEY` or a setting, so users
    /// can change it.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Invalid`] for a description with something after the
    /// key or with more than [`MAX_KEY_BYTES`] bytes, and
    /// [`Error::OutOfMemory`] if the hotkey cannot be made. The library takes
    /// an unknown word for its first letter, so not every typing error is
    /// found.
    pub fn hotkey(&self, description: &[u8], id: i32) -> Result<Hotkey<'_, 'ctx>, Error> {
        self.add(description, id, true)
    }

    /// Adds a key that is reported like a [`hotkey`](Self::hotkey) and still
    /// reaches the other programs.
    ///
    /// # Errors
    ///
    /// As for [`hotkey`](Self::hotkey).
    pub fn watch(&self, description: &[u8], id: i32) -> Result<Hotkey<'_, 'ctx>, Error> {
        self.add(description, id, false)
    }

    fn add(&self, description: &[u8], id: i32, swallow: bool) -> Result<Hotkey<'_, 'ctx>, Error> {
        let description: [u8; MAX_KEY_BYTES + 1] = terminated(description)?;
        let mut error = no_error();
        // SAFETY: valid key and token, and a terminated text that the library
        // reads at once.
        let object = unsafe {
            sys::sdk_cx_hotkey_new(
                self.context.key(),
                self.token,
                description.as_ptr(),
                id,
                i32::from(swallow),
                &mut error,
            )
        };
        if object.is_null() {
            return Err(refusal(error, aros::Operation::MessageNew));
        }
        Ok(Hotkey {
            broker: self,
            object,
        })
    }

    /// Returns the next event, or `None` if there is none. After a signal,
    /// repeat the call until it returns `None`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Aros`] if the bridge no longer knows the broker.
    pub fn next(&self) -> Result<Option<Event>, Error> {
        let (mut kind, mut id) = (0, 0);
        let mut error = no_error();
        // SAFETY: valid key, token and writable values.
        match unsafe {
            sys::sdk_cx_broker_next(
                self.context.key(),
                self.token,
                &mut kind,
                &mut id,
                &mut error,
            )
        } {
            1 => Ok(Some(Event::new(kind, id))),
            0 => Ok(None),
            _ => Err(refusal(error, aros::Operation::PortReceive)),
        }
    }

    /// Acts as if the user pressed and released a key.
    ///
    /// The key first goes through all brokers, this one included, and then to
    /// the active window. The keys for ctrl, alt and so on are set in the
    /// event and are not pressed themselves.
    /// The method returns before that happens: the system handles the key with
    /// its next input event, a moment later.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Invalid`] if the library does not understand the
    /// description, or if it does not name a key.
    pub fn post_key(&self, description: &[u8]) -> Result<(), Error> {
        let description: [u8; MAX_KEY_BYTES + 1] = terminated(description)?;
        let mut error = no_error();
        // SAFETY: valid key and token, and a terminated text.
        let status = unsafe {
            sys::sdk_cx_post_key(
                self.context.key(),
                self.token,
                description.as_ptr(),
                &mut error,
            )
        };
        if status == 0 {
            Ok(())
        } else {
            Err(refusal(error, aros::Operation::PortSend))
        }
    }
}

impl Drop for Broker<'_> {
    fn drop(&mut self) {
        let token = mem::replace(&mut self.token, 0);
        // SAFETY: valid key; the bridge checks the token.
        let _ = unsafe { sys::sdk_cx_broker_drop(self.context.key(), token, &mut no_error()) };
    }
}

/// A hotkey of a [`Broker`]. Dropping it removes the hotkey, so keep it as
/// long as the key should work.
#[must_use = "the hotkey works only as long as this value exists"]
pub struct Hotkey<'b, 'ctx> {
    broker: &'b Broker<'ctx>,
    object: *mut c_void,
}

impl Drop for Hotkey<'_, '_> {
    fn drop(&mut self) {
        // SAFETY: the object is a hotkey of this broker, which still exists,
        // and it is removed only here.
        let _ = unsafe {
            sys::sdk_cx_hotkey_drop(
                self.broker.context.key(),
                self.broker.token,
                self.object,
                &mut no_error(),
            )
        };
    }
}

#[cfg(test)]
mod tests {
    use super::{Error, Event, terminated};

    #[test]
    fn terminates_texts() {
        assert_eq!(terminated::<4>(b"abc"), Ok(*b"abc\0"));
        assert_eq!(terminated::<4>(b"abcd"), Err(Error::Invalid));
        assert_eq!(terminated::<4>(b""), Err(Error::Invalid));
        assert_eq!(terminated::<4>(b"a\0"), Err(Error::Invalid));
    }

    #[test]
    fn tells_hotkeys_from_commands() {
        assert_eq!(Event::new(1 << 5, 23), Event::Hotkey(23));
        assert_eq!(Event::new(1 << 6, 23), Event::Kill);
        assert_eq!(Event::new(1 << 6, 99), Event::Other(99));
    }
}
