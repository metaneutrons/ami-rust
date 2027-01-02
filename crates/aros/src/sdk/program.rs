//! This program's file, other programs, and the restart of the machine.

use core::ptr;

#[cfg(doc)]
use super::ErrorKind;
use super::{BytePath, Error, Operation, fresh_sys_error};
use crate::Context;
use aros_sys as sys;

/// Longest argument string of a [`Program`] in bytes.
pub const MAX_PROGRAM_ARGUMENT_BYTES: usize = sys::MAX_PROGRAM_ARGUMENT_BYTES;

/// A program that this one starts and waits for.
///
/// The program gets the current directory and the variables of this one, and a
/// stack of 128 KiB. It reads the input of this program and writes to the same
/// output, unless [`input`](Self::input), [`output`](Self::output) or
/// [`error_output`](Self::error_output) names a file.
///
/// No shell is involved: the path leads to the program itself, for example
/// `C:List`. DOS does not look for it in the command path, and a redirection or
/// pattern in the arguments is given to the program as it is. A script needs a
/// shell and does not run this way, not even with `C:Execute`.
///
/// # Examples
///
/// ```ignore
/// # use aros::{BytePath, Program};
/// let path = BytePath::new(b"C:AddDataTypes")?;
/// let nil = BytePath::new(b"NIL:")?;
/// let code = Program::new(&path).arguments(b"REFRESH").output(&nil).run(context)?;
/// if code >= 10 {
///     context.diagnostic(b"the datatypes were not read again", code as u64);
/// }
/// ```
#[derive(Clone, Copy, Debug)]
pub struct Program<'a> {
    path: &'a BytePath,
    arguments: &'a [u8],
    input: Option<&'a BytePath>,
    output: Option<&'a BytePath>,
    error_output: Option<&'a BytePath>,
}

impl<'a> Program<'a> {
    /// Names the file of the program.
    pub const fn new(path: &'a BytePath) -> Self {
        Self {
            path,
            arguments: b"",
            input: None,
            output: None,
            error_output: None,
        }
    }

    /// Sets the argument string, as it would follow the command in a shell.
    ///
    /// An argument with a space needs quotes: `"Work:My Files"`. Within quotes
    /// `*"` is a quote and `**` an asterisk.
    #[must_use]
    pub const fn arguments(mut self, arguments: &'a [u8]) -> Self {
        self.arguments = arguments;
        self
    }

    /// Lets the program read from a file, or nothing from `NIL:`.
    #[must_use]
    pub const fn input(mut self, file: &'a BytePath) -> Self {
        self.input = Some(file);
        self
    }

    /// Lets the program write to a file, which is created or replaced, or to
    /// `NIL:`.
    #[must_use]
    pub const fn output(mut self, file: &'a BytePath) -> Self {
        self.output = Some(file);
        self
    }

    /// Lets the program write its errors to a file, which is created or
    /// replaced, or to `NIL:`. The file can be the one of
    /// [`output`](Self::output).
    #[must_use]
    pub const fn error_output(mut self, file: &'a BytePath) -> Self {
        self.error_output = Some(file);
        self
    }

    /// Runs the program, waits for its end and returns its return code.
    ///
    /// By convention 0 is success, 5 a warning, 10 an error and 20 a failure.
    /// Ctrl-C does not end the wait.
    ///
    /// # Errors
    ///
    /// Returns a native error with the code of DOS if the program could not
    /// run, for example `ERROR_OBJECT_NOT_FOUND` (205) or, for a file that is no
    /// program, `ERROR_NOT_EXECUTABLE` (305). The same holds for a stream whose
    /// file could not be opened. Returns [`ErrorKind::Input`] for an empty path and for
    /// arguments with a NUL or a line feed, and [`ErrorKind::Limit`] for more
    /// than [`MAX_PROGRAM_ARGUMENT_BYTES`] of them.
    pub fn run(&self, context: &Context) -> Result<i32, Error> {
        let name = |file: Option<&BytePath>| file.map_or(ptr::null(), BytePath::as_ptr);
        let mut return_code = 0;
        let mut native_error = fresh_sys_error();
        // SAFETY: the context is live, the names are NUL-terminated, and all
        // pointers stay valid through the call, which waits for the program.
        let result = unsafe {
            sys::sdk_program_run(
                context.key(),
                self.path.as_ptr(),
                self.arguments.as_ptr(),
                self.arguments.len(),
                name(self.input),
                name(self.output),
                name(self.error_output),
                &mut return_code,
                &mut native_error,
            )
        };
        if result == 0 {
            Ok(return_code)
        } else {
            Err(Error::native(Operation::ProgramRun, native_error))
        }
    }
}

/// Restarts the machine at once.
///
/// Returns only if the system cannot restart. Nothing is saved before: other
/// programs lose what they have not written, and so can a file system. Write
/// its memory to the disk first with [`flush_volume`](super::flush_volume).
///
/// # Examples
///
/// ```ignore
/// # use aros::{BytePath, flush_volume, restart_machine};
/// flush_volume(context, &BytePath::new(b"SYS:")?)?;
/// let error = restart_machine(context);
/// context.diagnostic(b"no restart", error.native as u64);
/// ```
pub fn restart_machine(context: &Context) -> Error {
    let mut native_error = fresh_sys_error();
    // SAFETY: the context is live and the error is valid for a write.
    unsafe { sys::sdk_restart(context.key(), &mut native_error) };
    Error::native(Operation::Restart, native_error)
}

/// Writes the full path of the file that this program was loaded from to `out`
/// and returns its length.
///
/// The icon of the program has the same path, so its tool types can be read
/// with `aros-icon`. A program in the resident list of the shell has no file,
/// which is the native error 205. A path that does not fit gives the native
/// error 120. Since 0.7.0.
///
/// # Examples
///
/// ```ignore
/// # use aros::program_path;
/// let mut buffer = [0; 512];
/// let length = program_path(context, &mut buffer)?;
/// let path = &buffer[..length];
/// assert!(!path.is_empty());
/// ```
pub fn program_path(_context: &Context, out: &mut [u8]) -> Result<usize, Error> {
    // SAFETY: a context exists only in a running program, and `out` is valid for
    // writes of its length.
    let code = unsafe { sys::sdk_program_path(out.as_mut_ptr().cast(), out.len()) };
    if code != 0 {
        return Err(Error {
            kind: super::ErrorKind::Native,
            operation: Operation::ProgramPath,
            native: code as _,
        });
    }
    Ok(out.iter().position(|&byte| byte == 0).unwrap_or(out.len()))
}
