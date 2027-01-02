//! Patterns of DOS, such as `#?.txt`, for names and for searches.

use core::{marker::PhantomData, mem};

use super::{BytePath, Entry, Error, Operation, fresh_sys_error};
use crate::Context;
use aros_sys::{self as sys, SdkEntry};

/// Longest pattern of a [`Pattern`] in bytes.
pub const MAX_PATTERN_BYTES: usize = 127;

/// Longest name that is compared with a [`Pattern`] in bytes.
pub const MAX_PATTERN_NAME_BYTES: usize = 255;

// DOS asks for two bytes for each one of the pattern and two more.
const PARSED_BYTES: usize = 2 * (MAX_PATTERN_BYTES + 1) + 2;

/// Longest path that a [`PatternSearch`] can return in bytes.
pub const MAX_MATCH_PATH_BYTES: usize = 511;

/// A pattern as the Shell knows it, for comparing names.
///
/// `?` is any one character, `#x` is any number of `x`, so `#?` is anything, `(a|b)` is
/// one of two, `~x` is everything but `x`, `[a-z]` is one of a range, `%` is nothing and
/// `'` takes the special meaning from the character after it. Upper and lower case are the
/// same, as they are for file names.
///
/// ```ignore
/// # use aros::Pattern;
/// let pictures = Pattern::new(context, b"#?.(png|iff)")?;
/// assert!(pictures.matches(context, b"Holiday.PNG")?);
/// ```
///
/// Use [`PatternSearch`] to go through the files that match.
#[derive(Clone, Copy, Debug)]
pub struct Pattern {
    // The form that `ParsePatternNoCase` makes, with its NUL byte.
    parsed: [u8; PARSED_BYTES],
    wild: bool,
}

impl Pattern {
    /// Parses `pattern`.
    ///
    /// # Errors
    ///
    /// Returns an input error for a NUL byte, a limit error for more than
    /// [`MAX_PATTERN_BYTES`] and the DOS code for a pattern that is not well formed, for
    /// example with a parenthesis that is not closed.
    pub fn new(context: &Context, pattern: &[u8]) -> Result<Self, Error> {
        let text: [u8; MAX_PATTERN_BYTES + 1] = terminated(pattern)?;
        let mut parsed = [0; PARSED_BYTES];
        let mut native_error = fresh_sys_error();
        // SAFETY: `text` ends with a NUL byte and `parsed` is writable for its length.
        let result = unsafe {
            sys::sdk_pattern_parse(
                context.key(),
                text.as_ptr(),
                parsed.as_mut_ptr(),
                parsed.len(),
                &mut native_error,
            )
        };
        if result < 0 {
            return Err(Error::native(Operation::Pattern, native_error));
        }
        Ok(Self {
            parsed,
            wild: result == 1,
        })
    }

    /// Whether the pattern has wildcards. One without them matches only its own text.
    pub const fn is_wild(&self) -> bool {
        self.wild
    }

    /// Compares the whole of `name` with the pattern.
    ///
    /// # Errors
    ///
    /// Returns an input error for a NUL byte and a limit error for a name of more than
    /// [`MAX_PATTERN_NAME_BYTES`].
    pub fn matches(&self, context: &Context, name: &[u8]) -> Result<bool, Error> {
        let name: [u8; MAX_PATTERN_NAME_BYTES + 1] = terminated(name)?;
        let mut native_error = fresh_sys_error();
        // SAFETY: both texts end with their NUL byte.
        let result = unsafe {
            sys::sdk_pattern_match(
                context.key(),
                self.parsed.as_ptr(),
                name.as_ptr(),
                &mut native_error,
            )
        };
        match result {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(Error::native(Operation::Pattern, native_error)),
        }
    }
}

fn terminated<const SIZE: usize>(text: &[u8]) -> Result<[u8; SIZE], Error> {
    if text.len() >= SIZE {
        return Err(Error::limit(Operation::Pattern));
    }
    if text.contains(&0) {
        return Err(Error::input(Operation::Pattern));
    }
    let mut buffer = [0; SIZE];
    buffer[..text.len()].copy_from_slice(text);
    Ok(buffer)
}

/// A file or directory that a [`PatternSearch`] found.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Match {
    path: [u8; MAX_MATCH_PATH_BYTES + 1],
    length: usize,
    entry: Entry,
}

impl Match {
    /// The path, as the pattern named its directory: `RAM:a.txt` for `RAM:#?.txt`.
    pub fn path(&self) -> &[u8] {
        &self.path[..self.length]
    }

    /// Name, size, date and the rest of what the directory says about it.
    pub const fn entry(&self) -> &Entry {
        &self.entry
    }
}

/// Goes through the files and directories that match a path with wildcards.
///
/// Any part of the path may have them: `Work:#?/src/#?.c`. A path without wildcards
/// returns the one object it names.
///
/// ```ignore
/// # use aros::{BytePath, PatternSearch};
/// for found in PatternSearch::new(context, &BytePath::new(b"RAM:#?.txt")?)? {
///     let found = found?;
///     // found.path() is "RAM:notes.txt", found.entry().size() its size.
/// }
/// ```
///
/// Nothing is entered by itself. [`enter`](Self::enter) goes into the directory that was
/// returned last, and everything in it follows, whether it matches or not.
///
/// The directories on the way stay locked until the search ends or is dropped.
pub struct PatternSearch<'ctx> {
    context: &'ctx Context,
    token: u64,
    _task_affine: PhantomData<*mut ()>,
}

impl<'ctx> PatternSearch<'ctx> {
    /// Prepares a search. The directories are read step by step.
    ///
    /// # Errors
    ///
    /// Returns an error if there is no memory for it.
    pub fn new(context: &'ctx Context, pattern: &BytePath) -> Result<Self, Error> {
        let mut native_error = fresh_sys_error();
        // SAFETY: the path ends with its NUL byte.
        let token =
            unsafe { sys::sdk_match_open(context.key(), pattern.as_ptr(), &mut native_error) };
        if token == 0 {
            return Err(Error::native(Operation::PatternSearch, native_error));
        }
        Ok(Self {
            context,
            token,
            _task_affine: PhantomData,
        })
    }

    /// Returns the next match, or `None` after the last one.
    ///
    /// # Errors
    ///
    /// Returns the DOS code, for example `ERROR_OBJECT_NOT_FOUND` (205) when a directory of
    /// the path, or the object a path without wildcards names, does not exist; the search is
    /// at its end then. A path of more than [`MAX_MATCH_PATH_BYTES`] is a limit error, and
    /// the search can go on.
    pub fn next_match(&mut self) -> Result<Option<Match>, Error> {
        let mut raw = SdkEntry::default();
        let mut path = [0u8; MAX_MATCH_PATH_BYTES + 1];
        let mut native_error = fresh_sys_error();
        // SAFETY: valid key and token, a writable entry and a writable buffer.
        let result = unsafe {
            sys::sdk_match_next(
                self.context.key(),
                self.token,
                &mut raw,
                path.as_mut_ptr(),
                path.len(),
                &mut native_error,
            )
        };
        match result {
            0 => Ok(None),
            1 => {
                let length = path.iter().position(|byte| *byte == 0).unwrap_or(0);
                Ok(Some(Match {
                    path,
                    length,
                    entry: Entry::from_raw(raw),
                }))
            }
            _ => Err(Error::native(Operation::PatternSearch, native_error)),
        }
    }

    /// Makes the search go on inside the directory that was returned last.
    ///
    /// # Errors
    ///
    /// Returns a state error if the last match was not a directory.
    pub fn enter(&mut self) -> Result<(), Error> {
        let mut native_error = fresh_sys_error();
        // SAFETY: valid key and token.
        let result =
            unsafe { sys::sdk_match_enter(self.context.key(), self.token, &mut native_error) };
        if result == 0 {
            Ok(())
        } else {
            Err(Error::native(Operation::PatternSearch, native_error))
        }
    }
}

impl Iterator for PatternSearch<'_> {
    type Item = Result<Match, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        self.next_match().transpose()
    }
}

impl Drop for PatternSearch<'_> {
    fn drop(&mut self) {
        let token = mem::replace(&mut self.token, 0);
        let mut native_error = fresh_sys_error();
        // SAFETY: the record is ours and is released once.
        let _ = unsafe { sys::sdk_match_close(self.context.key(), token, &mut native_error) };
    }
}
