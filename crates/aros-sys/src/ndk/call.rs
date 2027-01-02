//! The calls of library functions, for both ways to pass the library base.

use core::{ffi::c_void, mem};

use super::Library;

/// Declares library functions: the vector, the version of the library that has it, and the
/// prototype.
macro_rules! library_calls {
    ($($(#[$attribute:meta])* $vector:literal $version:literal
       $name:ident($($argument:ident: $kind:ty),*) $(-> $result:ty)?;)*) => {$(
        $(#[$attribute])*
        #[doc = concat!("Vector ", $vector, ", needs version ", $version, ".")]
        #[inline]
        pub unsafe fn $name(base: *mut Library, $($argument: $kind),*) $(-> $result)? {
            // SAFETY: the caller guarantees what the AROS function asks for. The vector and the
            // types were read from the headers of the SDKs.
            #[cfg(not(target_abi = "abi11"))]
            unsafe {
                let function: unsafe extern "C" fn($($kind,)* *mut Library) $(-> $result)? =
                    core::mem::transmute(super::call::function(base, $vector));
                function($($argument,)* base)
            }
            // SAFETY: as above.
            #[cfg(target_abi = "abi11")]
            unsafe {
                super::call::from_word(super::call::call(
                    base,
                    $vector,
                    [$(super::call::to_word($argument)),*],
                ))
            }
        }
    )*};
}
pub(crate) use library_calls;

/// Reads the entry of a vector.
///
/// # Safety
/// `base` must be the base of an open library that has the vector.
#[inline]
pub(crate) unsafe fn function(base: *mut Library, vector: usize) -> *const c_void {
    const { assert!(mem::size_of::<*const c_void>() == 8) };
    // SAFETY: the pointers to the functions lie before the library base.
    unsafe { base.cast::<*const c_void>().sub(vector).read() }
}

/// The value of an argument in a register or stack slot.
#[cfg(target_abi = "abi11")]
#[inline]
pub(crate) fn to_word<T: Copy>(value: T) -> usize {
    const { assert!(mem::size_of::<T>() <= mem::size_of::<usize>()) };
    let mut word = 0usize;
    // SAFETY: the value fits. On this little-endian system its bytes are the low ones.
    unsafe { (&raw mut word).cast::<T>().write(value) };
    word
}

/// The result of type `T` in the result register.
///
/// # Safety
/// The low bytes of `word` must be a value of the type.
#[cfg(target_abi = "abi11")]
#[inline]
pub(crate) unsafe fn from_word<T: Copy>(word: usize) -> T {
    const { assert!(mem::size_of::<T>() <= mem::size_of::<usize>()) };
    // SAFETY: the size was checked, and the caller guarantees the value.
    unsafe { mem::transmute_copy(&word) }
}

/// Calls a vector with the base in `r12`, six arguments in registers and up to six on the stack.
///
/// # Safety
/// The caller guarantees what the function asks for.
#[cfg(target_abi = "abi11")]
#[inline]
pub(crate) unsafe fn call<const COUNT: usize>(
    base: *mut Library,
    vector: usize,
    arguments: [usize; COUNT],
) -> usize {
    use core::arch::asm;

    const { assert!(COUNT <= 12) };
    let mut words = [0usize; 12];
    let mut index = 0;
    while index < COUNT {
        words[index] = arguments[index];
        index += 1;
    }
    // SAFETY: the caller guarantees an open library with this vector.
    let function = unsafe { function(base, vector) };
    let result: usize;
    if COUNT <= 6 {
        // SAFETY: this is the SysV call with the base in r12. The caller guarantees the rest.
        unsafe {
            asm!(
                "call {function}",
                function = in(reg) function,
                in("r12") base,
                in("rdi") words[0],
                in("rsi") words[1],
                in("rdx") words[2],
                in("rcx") words[3],
                in("r8") words[4],
                in("r9") words[5],
                lateout("rax") result,
                clobber_abi("C"),
            );
        }
    } else {
        // SAFETY: as above. All six stack slots are filled, and a function with fewer arguments
        // does not look at the others. 48 bytes keep the stack aligned.
        unsafe {
            asm!(
                "push [{stack} + 40]",
                "push [{stack} + 32]",
                "push [{stack} + 24]",
                "push [{stack} + 16]",
                "push [{stack} + 8]",
                "push [{stack}]",
                "call {function}",
                "add rsp, 48",
                function = in(reg) function,
                stack = in(reg) words.as_ptr().add(6),
                in("r12") base,
                in("rdi") words[0],
                in("rsi") words[1],
                in("rdx") words[2],
                in("rcx") words[3],
                in("r8") words[4],
                in("r9") words[5],
                lateout("rax") result,
                clobber_abi("C"),
            );
        }
    }
    result
}
