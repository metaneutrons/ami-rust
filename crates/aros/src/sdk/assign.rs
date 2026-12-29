//! Assigns: names such as `LIBS:` that stand for directories.

use super::{BytePath, Error, Operation, fresh_sys_error};
use crate::Context;
use aros_sys::{self as sys, SdkAssign};

/// Longest assign name in bytes (without the colon).
///
/// DOS stores longer names, but does not find them in a path.
pub const MAX_ASSIGN_NAME_BYTES: usize = 30;

/// How an assign finds its directory.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AssignKind {
    /// The assign holds one or more directories.
    Directory,
    /// The assign holds a path that is looked up when it is first used, and
    /// becomes [`Directory`](Self::Directory) then.
    Late,
    /// The assign holds a path that is looked up at each use.
    Path,
}

/// One assign of the system, from [`Assigns`].
#[derive(Clone, Copy, Debug)]
pub struct Assign {
    raw: SdkAssign,
}

impl Assign {
    /// The name without the colon.
    pub fn name(&self) -> &[u8] {
        let length = (self.raw.name_length as usize).min(self.raw.name.len());
        &self.raw.name[..length]
    }

    /// How the assign finds its directory.
    pub const fn kind(&self) -> AssignKind {
        match self.raw.kind {
            sys::ASSIGN_LATE => AssignKind::Late,
            sys::ASSIGN_PATH => AssignKind::Path,
            _ => AssignKind::Directory,
        }
    }
}

/// Iterates over the assigns of the system.
///
/// Each step looks at the list anew. If another program changes the assigns
/// meanwhile, one can be missing or come twice.
///
/// # Examples
///
/// ```ignore
/// # use aros::{Assigns, assign_target};
/// for assign in Assigns::new(context) {
///     let assign = assign?;
///     let mut target = [0; 256];
///     if let Some(length) = assign_target(context, assign.name(), 0, &mut target)? {
///         context.diagnostic(&target[..length], 0);
///     }
/// }
/// ```
pub struct Assigns<'ctx> {
    context: &'ctx Context,
    index: usize,
}

impl<'ctx> Assigns<'ctx> {
    /// Starts at the first assign.
    pub const fn new(context: &'ctx Context) -> Self {
        Self { context, index: 0 }
    }
}

impl Iterator for Assigns<'_> {
    type Item = Result<Assign, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        let mut raw = SdkAssign::default();
        let mut native_error = fresh_sys_error();
        // SAFETY: the context is live and both results are valid for writes.
        let found = unsafe {
            sys::sdk_assign_at(self.context.key(), self.index, &mut raw, &mut native_error)
        };
        match found {
            0 => None,
            1 => {
                self.index += 1;
                Some(Ok(Assign { raw }))
            }
            _ => Some(Err(Error::native(Operation::AssignGet, native_error))),
        }
    }
}

/// The name with a NUL and without the colon that it may end with.
fn name_of(name: &[u8], operation: Operation) -> Result<BytePath, Error> {
    let name = name.strip_suffix(b":").unwrap_or(name);
    if name.is_empty() || name.iter().any(|byte| matches!(byte, b':' | b'/')) {
        return Err(Error::input(operation));
    }
    if name.len() > MAX_ASSIGN_NAME_BYTES {
        return Err(Error::limit(operation));
    }
    BytePath::new(name)
}

fn change(
    context: &Context,
    name: &[u8],
    action: i32,
    target: Option<&BytePath>,
    operation: Operation,
) -> Result<(), Error> {
    let name = name_of(name, operation)?;
    let mut native_error = fresh_sys_error();
    // SAFETY: the context is live, and the strings are NUL-terminated and valid
    // through the call.
    let result = unsafe {
        sys::sdk_assign_change(
            context.key(),
            action,
            name.as_ptr(),
            target.map_or(core::ptr::null(), BytePath::as_ptr),
            &mut native_error,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(Error::native(operation, native_error))
    }
}

/// Makes `name` stand for a directory or file, and replaces an assign of this
/// name.
///
/// Assigns belong to the whole system. They stay when the program ends.
///
/// `name` may end with the colon. It has at most [`MAX_ASSIGN_NAME_BYTES`]
/// bytes.
///
/// # Examples
///
/// ```ignore
/// # use aros::{BytePath, assign, remove_assign};
/// assign(context, b"Example:", &BytePath::new(b"PROGDIR:Data")?)?;
/// // `Example:logo.png` is now `PROGDIR:Data/logo.png` for every program.
/// remove_assign(context, b"Example:")?;
/// ```
///
/// # Errors
///
/// Returns a native error if there is no such directory, or if a device or
/// volume has the name (`ERROR_OBJECT_EXISTS`, 203).
pub fn assign(context: &Context, name: &[u8], target: &BytePath) -> Result<(), Error> {
    let operation = Operation::AssignSet;
    change(context, name, sys::ASSIGN_SET, Some(target), operation)
}

/// Makes `name` stand for `path`, which is looked up when the assign is first
/// used.
///
/// The path need not exist yet. Apart from that, this is [`assign`].
///
/// # Errors
///
/// Returns a native error if a device or volume has the name.
pub fn assign_late(context: &Context, name: &[u8], path: &BytePath) -> Result<(), Error> {
    let operation = Operation::AssignSet;
    change(context, name, sys::ASSIGN_LATE, Some(path), operation)
}

/// Makes `name` stand for `path`, which is looked up at each use.
///
/// Such an assign keeps no lock, so that the volume can be removed, and finds
/// the directory again on another disk with the same name. Apart from that,
/// this is [`assign`].
///
/// # Errors
///
/// Returns a native error if a device or volume has the name.
pub fn assign_path(context: &Context, name: &[u8], path: &BytePath) -> Result<(), Error> {
    let operation = Operation::AssignSet;
    change(context, name, sys::ASSIGN_PATH, Some(path), operation)
}

/// Adds a directory to an assign.
///
/// DOS looks for a file in the directories in the order in which they were
/// added.
///
/// # Errors
///
/// Returns a native error if there is no such directory, or no assign of this
/// name and the kind [`AssignKind::Directory`] (`ERROR_OBJECT_WRONG_TYPE`, 212).
pub fn add_to_assign(context: &Context, name: &[u8], target: &BytePath) -> Result<(), Error> {
    let operation = Operation::AssignSet;
    change(context, name, sys::ASSIGN_ADD, Some(target), operation)
}

/// Removes an assign with all its directories.
///
/// # Errors
///
/// Returns a native error if there is no such assign
/// (`ERROR_OBJECT_NOT_FOUND`, 205).
pub fn remove_assign(context: &Context, name: &[u8]) -> Result<(), Error> {
    let operation = Operation::AssignRemove;
    change(context, name, sys::ASSIGN_REMOVE, None, operation)
}

/// Removes one directory from an assign, and with the last one the assign.
///
/// # Errors
///
/// Returns a native error if there is no such directory, or if it is not in an
/// assign of this name (`ERROR_OBJECT_NOT_FOUND`, 205).
pub fn remove_from_assign(context: &Context, name: &[u8], target: &BytePath) -> Result<(), Error> {
    let operation = Operation::AssignRemove;
    change(
        context,
        name,
        sys::ASSIGN_REMOVE_ONE,
        Some(target),
        operation,
    )
}

/// Copies one directory of an assign into `out` and returns the length.
///
/// `index` counts the directories of the assign from 0. The result is `None`
/// after the last one. For [`AssignKind::Late`] and [`AssignKind::Path`], number
/// 0 is the path as it was given, and there is no other.
///
/// # Errors
///
/// Returns a native error if there is no such assign
/// (`ERROR_OBJECT_NOT_FOUND`, 205) or if `out` has no room for the path and a
/// NUL byte (`ERROR_LINE_TOO_LONG`, 120).
pub fn assign_target(
    context: &Context,
    name: &[u8],
    index: usize,
    out: &mut [u8],
) -> Result<Option<usize>, Error> {
    let name = name_of(name, Operation::AssignGet)?;
    let mut native_error = fresh_sys_error();
    // SAFETY: the context is live, the name is NUL-terminated and `out` is
    // valid for writes of its length.
    let length = unsafe {
        sys::sdk_assign_target(
            context.key(),
            name.as_ptr(),
            index,
            out.as_mut_ptr(),
            out.len(),
            &mut native_error,
        )
    };
    match length {
        -1 => Err(Error::native(Operation::AssignGet, native_error)),
        0 => Ok(None),
        length => Ok(Some(length as usize)),
    }
}
