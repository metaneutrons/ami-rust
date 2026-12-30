//! Notification when a file or directory changes.

use core::{marker::PhantomData, mem};

use super::{BytePath, Error, Operation, fresh_sys_error};
use crate::Context;
use aros_sys as sys;

/// Watches one file or directory and tells when it changes.
///
/// The file system sets a signal of the program when the object at the path is
/// written, created, renamed or deleted. For a directory, it does so when an
/// entry is added or removed. The object need not exist yet.
///
/// Several changes in a row can arrive as one, so read the whole object again
/// after each. A file that is being written is best read when its writer has
/// closed it; most file systems notify at that moment.
///
/// The handle is task-affine and borrows its creating [`Context`]. It uses one
/// signal bit. Dropping it ends the notification.
///
/// # Examples
///
/// ```ignore
/// # use aros::{BytePath, Watch};
/// let settings = Watch::new(context, &BytePath::new(b"ENV:Example.prefs")?)?;
/// loop {
///     settings.wait()?;
///     // Load the settings again.
/// }
/// ```
pub struct Watch<'ctx> {
    context: &'ctx Context,
    token: u64,
    signal_mask: u32,
    _task_affine: PhantomData<*mut ()>,
}

impl<'ctx> Watch<'ctx> {
    /// Starts to watch `path`.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::Native`](crate::ErrorKind::Native) when the volume
    /// is not there, when its file system has no notification
    /// (`ERROR_ACTION_NOT_KNOWN`, 209) or when Exec has no free signal bit.
    pub fn new(context: &'ctx Context, path: &BytePath) -> Result<Self, Error> {
        let mut native_error = fresh_sys_error();
        let mut signal_mask = 0;
        // SAFETY: the context is live, and the path and both results are valid
        // through the call.
        let token = unsafe {
            sys::sdk_watch_new(
                context.key(),
                path.as_ptr(),
                &mut signal_mask,
                &mut native_error,
            )
        };
        if token == 0 {
            return Err(Error::native(Operation::WatchNew, native_error));
        }
        Ok(Self {
            context,
            token,
            signal_mask,
            _task_affine: PhantomData,
        })
    }

    /// Waits until the object changes.
    ///
    /// Returns at once if it has changed since the last call of `wait` or
    /// [`changed`](Self::changed).
    ///
    /// # Errors
    ///
    /// Returns an ownership error if the bridge refuses the operation.
    pub fn wait(&self) -> Result<(), Error> {
        super::wait_signals(self.context, self.signal_mask).map(drop)
    }

    /// Tells whether the object has changed since the last call, without
    /// waiting.
    ///
    /// # Errors
    ///
    /// Returns an ownership error if the bridge refuses the operation.
    pub fn changed(&self) -> Result<bool, Error> {
        let mut native_error = fresh_sys_error();
        // SAFETY: the context is live; the bridge checks the token.
        let result =
            unsafe { sys::sdk_watch_changed(self.context.key(), self.token, &mut native_error) };
        if result < 0 {
            Err(Error::native(Operation::WatchCheck, native_error))
        } else {
            Ok(result != 0)
        }
    }

    /// The signal that a change sets, for [`wait_signals`](crate::wait_signals)
    /// together with others.
    ///
    /// A wait that returns this signal has taken the change:
    /// [`changed`](Self::changed) then only tells of later ones.
    pub const fn signal_mask(&self) -> u32 {
        self.signal_mask
    }
}

impl Drop for Watch<'_> {
    fn drop(&mut self) {
        let token = mem::replace(&mut self.token, 0);
        let mut native_error = fresh_sys_error();
        // SAFETY: the context is live; the bridge checks the token.
        let _ = unsafe { sys::sdk_watch_end(self.context.key(), token, &mut native_error) };
    }
}
