//! The C interface of AROS under its C names: the structures, the constants and the functions of
//! the libraries (since 0.7.0, with the feature `ndk`).
//!
//! C code for AROS can be taken over line by line. The names, the order of the fields and the
//! values are those of the SDK headers, whose documentation applies, and everything is as unsafe as
//! in C. A program should prefer the safe crates where they have what it needs.
//!
//! Structures and constants are in this module. The functions of each library are in a module of
//! its own, and take the library base as an additional first argument, because there are no global
//! variables with the bases:
//!
//! ```ignore
//! # use aros_sys::ndk;
//! # fn example(context: &aros::Context) -> Option<()> {
//! let name = aros::BytePath::new(b"graphics.library").ok()?;
//! let library = aros::Library::open(context, &name, 39).ok()?;
//! unsafe {
//!     let base = library.raw_base()?.cast::<ndk::Library>();
//!     let none = core::ptr::null_mut();
//!     let bitmap = ndk::graphics::AllocBitMap(base, 320, 200, 8, ndk::BMF_CLEAR, none);
//!     ndk::graphics::FreeBitMap(base, bitmap);
//! }
//! # Some(())
//! # }
//! ```
//!
//! # What is not here
//!
//! - Macros with arguments, and constants whose value is not a number or a string.
//! - Functions that take a `double` or a `va_list`, which are only in the mathematical libraries
//!   and among the formatting functions of Exec and DOS.
//! - Functions that the headers of one ABI lack are missing on that ABI, and so are its
//!   structures and constants.
//!
//! # Safety
//!
//! Every function needs the base of the open library that the module is named after, of at least
//! the version in its documentation, and arguments as its AROS documentation asks for. Most
//! libraries may be used by several tasks, but a base of `bsdsocket.library` only by the task that
//! opened it.

#![allow(
    missing_docs,
    non_camel_case_types,
    non_snake_case,
    non_upper_case_globals,
    unsafe_op_in_unsafe_fn,
    clippy::all
)]
#![allow(unused_imports, reason = "the generated files share one import")]

mod call;
mod common;
mod functions;

#[cfg(not(target_abi = "abi11"))]
mod abi1;
#[cfg(target_abi = "abi11")]
mod abi11;
#[cfg(all(not(target_abi = "abi11"), target_arch = "aarch64", target_os = "aros"))]
#[path = "abi1_aarch64.rs"]
mod machine;
#[cfg(all(
    not(target_abi = "abi11"),
    not(all(target_arch = "aarch64", target_os = "aros"))
))]
#[path = "abi1_x86_64.rs"]
mod machine;

#[cfg(target_abi = "abi11")]
pub use self::abi11::*;
#[cfg(not(target_abi = "abi11"))]
pub use self::{abi1::*, machine::*};
pub use self::{common::*, functions::*};

use core::ffi::{c_char, c_int, c_long, c_uint, c_ulong, c_void};
