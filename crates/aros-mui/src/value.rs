use crate::{Arena, Class, Error, Object};
use alloc::{ffi::CString, vec::Vec};
use core::{ffi::CStr, marker::PhantomData, ptr::NonNull};

/// Closed or validated numeric value used by a generated MUI enum.
///
/// The generated enum wrappers implement this conversion so typed attributes
/// can encode native constants and reject unknown values when decoding them.
pub trait MuiEnum: Copy + 'static {
    /// Encodes this variant as its native pointer-sized integer value.
    fn into_raw(self) -> isize;

    /// Decodes a native value, returning `None` when it is not a known variant.
    fn from_raw(raw: isize) -> Option<Self>;
}

/// Explicit expert boundary for a foreign pointer retained by MUI.
///
/// The lifetime represents the caller's guarantee that the pointee remains
/// valid for the complete MUI scope.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ForeignPtr<'scope, T> {
    pointer: NonNull<T>,
    _lifetime: PhantomData<&'scope mut T>,
}

/// Scope-owned, NULL-terminated array of C string pointers.
#[derive(Clone, Copy, Debug)]
pub struct StringArray<'scope> {
    pub(crate) pointer: NonNull<*const core::ffi::c_char>,
    pub(crate) scope: *const Arena,
    pub(crate) _lifetime: PhantomData<&'scope Arena>,
}

impl<'scope, T> ForeignPtr<'scope, T> {
    /// Wraps a foreign pointer for a typed pointer-valued MUI attribute.
    ///
    /// # Safety
    ///
    /// `pointer` must satisfy the native attribute's alignment, provenance,
    /// mutability, and retention contract for the full `'scope` lifetime.
    pub unsafe fn from_raw(pointer: *mut T) -> Option<Self> {
        NonNull::new(pointer).map(|pointer| Self {
            pointer,
            _lifetime: PhantomData,
        })
    }

    pub(crate) fn address(self) -> usize {
        self.pointer.as_ptr().addr()
    }
}

/// Memory that a native object refers to.
#[doc(hidden)]
pub struct Kept {
    _string: CString,
}

/// A native tag word and the memory it points to.
#[doc(hidden)]
pub struct Encoded {
    pub(crate) word: usize,
    pub(crate) kept: Option<Kept>,
}

impl Encoded {
    pub(crate) fn word(word: usize) -> Self {
        Self { word, kept: None }
    }

    fn string(string: CString) -> Result<Self, Error> {
        Ok(Self {
            word: string.as_ptr().addr(),
            kept: Some(Kept { _string: string }),
        })
    }
}

pub(crate) fn copy_string(source: &CStr) -> Result<CString, Error> {
    let bytes = source.to_bytes_with_nul();
    let mut owned = Vec::new();
    owned
        .try_reserve_exact(bytes.len())
        .map_err(|_| Error::Allocation)?;
    owned.extend_from_slice(bytes);
    CString::from_vec_with_nul(owned).map_err(|_| Error::NativeOperation)
}

/// Value representation selected by a generated attribute.
///
/// The associated input and output types describe the safe Rust side of the
/// attribute. Scope-bound representations use the lifetime to prevent a
/// borrowed object, string array, or foreign pointer from outliving its native
/// storage.
pub trait ValueKind: 'static {
    /// Rust value accepted when building, setting, or triggering the attribute.
    type Input<'scope>;
    /// Rust value returned when reading the attribute.
    type Output<'scope>;

    /// Encodes a Rust input as the native tag word used for this value kind.
    #[doc(hidden)]
    fn encode<'scope>(scope: &'scope Arena, value: Self::Input<'scope>) -> Result<Encoded, Error>;
}

#[doc(hidden)]
pub trait DecodeValueKind: ValueKind {
    /// Decodes a native attribute word into this value kind's Rust output.
    fn decode<'scope>(scope: &'scope Arena, raw: usize) -> Result<Self::Output<'scope>, Error>;
}

/// Built-in safe value representations used by generated attributes.
pub mod value {
    use core::marker::PhantomData;

    /// Boolean attribute represented by MUI's zero/nonzero convention.
    #[derive(Clone, Copy, Debug)]
    pub struct Boolean;
    /// Unsigned 32-bit native integer attribute.
    #[derive(Clone, Copy, Debug)]
    pub struct Unsigned;
    /// Signed 32-bit native integer attribute.
    #[derive(Clone, Copy, Debug)]
    pub struct Signed;
    /// Signed 16-bit native integer attribute.
    #[derive(Clone, Copy, Debug)]
    pub struct Short;
    /// Unsigned 8-bit native integer attribute.
    #[derive(Clone, Copy, Debug)]
    pub struct Byte;
    /// Pointer-sized unsigned integer attribute.
    #[derive(Clone, Copy, Debug)]
    pub struct PointerSizedUnsigned;
    /// Pointer-sized signed integer attribute.
    #[derive(Clone, Copy, Debug)]
    pub struct PointerSizedSigned;
    /// NUL-terminated C string attribute, copied on input and on read.
    #[derive(Clone, Copy, Debug)]
    pub struct String;
    /// Scope-owned NULL-terminated array of C string pointers.
    #[derive(Clone, Copy, Debug)]
    pub struct StringArray;
    /// Generated enum attribute backed by `E: MuiEnum`.
    #[derive(Clone, Copy, Debug)]
    pub struct Enumeration<E>(pub(crate) PhantomData<E>);
    /// Typed native object-pointer attribute for class `C`.
    #[derive(Clone, Copy, Debug)]
    pub struct Object<C>(pub(crate) PhantomData<C>);
    /// Foreign pointer attribute whose validity is guaranteed by `ForeignPtr`.
    #[derive(Clone, Copy, Debug)]
    pub struct Foreign<T>(pub(crate) PhantomData<T>);
}

impl ValueKind for value::Boolean {
    type Input<'scope> = bool;
    type Output<'scope> = bool;

    fn encode(_: &Arena, value: bool) -> Result<Encoded, Error> {
        Ok(Encoded::word(usize::from(value)))
    }
}

impl DecodeValueKind for value::Boolean {
    fn decode(_: &Arena, raw: usize) -> Result<bool, Error> {
        Ok(raw != 0)
    }
}

impl ValueKind for value::Unsigned {
    type Input<'scope> = u32;
    type Output<'scope> = u32;

    fn encode(_: &Arena, value: u32) -> Result<Encoded, Error> {
        Ok(Encoded::word(value as usize))
    }
}

impl DecodeValueKind for value::Unsigned {
    fn decode(_: &Arena, raw: usize) -> Result<u32, Error> {
        u32::try_from(raw).map_err(|_| Error::ValueOutOfRange)
    }
}

impl ValueKind for value::Signed {
    type Input<'scope> = i32;
    type Output<'scope> = i32;

    fn encode(_: &Arena, value: i32) -> Result<Encoded, Error> {
        Ok(Encoded::word(value as isize as usize))
    }
}

impl DecodeValueKind for value::Signed {
    fn decode(_: &Arena, raw: usize) -> Result<i32, Error> {
        i32::try_from(raw as isize).map_err(|_| Error::ValueOutOfRange)
    }
}

impl ValueKind for value::Short {
    type Input<'scope> = i16;
    type Output<'scope> = i16;

    fn encode(_: &Arena, value: i16) -> Result<Encoded, Error> {
        Ok(Encoded::word(value as isize as usize))
    }
}

impl DecodeValueKind for value::Short {
    fn decode(_: &Arena, raw: usize) -> Result<i16, Error> {
        i16::try_from(raw as isize).map_err(|_| Error::ValueOutOfRange)
    }
}

impl ValueKind for value::Byte {
    type Input<'scope> = u8;
    type Output<'scope> = u8;

    fn encode(_: &Arena, value: u8) -> Result<Encoded, Error> {
        Ok(Encoded::word(value as usize))
    }
}

impl DecodeValueKind for value::Byte {
    fn decode(_: &Arena, raw: usize) -> Result<u8, Error> {
        u8::try_from(raw).map_err(|_| Error::ValueOutOfRange)
    }
}

impl ValueKind for value::PointerSizedUnsigned {
    type Input<'scope> = usize;
    type Output<'scope> = usize;

    fn encode(_: &Arena, value: usize) -> Result<Encoded, Error> {
        Ok(Encoded::word(value))
    }
}

impl DecodeValueKind for value::PointerSizedUnsigned {
    fn decode(_: &Arena, raw: usize) -> Result<usize, Error> {
        Ok(raw)
    }
}

impl ValueKind for value::PointerSizedSigned {
    type Input<'scope> = isize;
    type Output<'scope> = isize;

    fn encode(_: &Arena, value: isize) -> Result<Encoded, Error> {
        Ok(Encoded::word(value as usize))
    }
}

impl DecodeValueKind for value::PointerSizedSigned {
    fn decode(_: &Arena, raw: usize) -> Result<isize, Error> {
        Ok(raw as isize)
    }
}

impl ValueKind for value::String {
    type Input<'scope> = &'scope CStr;
    type Output<'scope> = CString;

    fn encode(_: &Arena, value: &CStr) -> Result<Encoded, Error> {
        // MUI copies some strings and keeps only the pointer of others, so it gets a copy that
        // lives as long as the object uses it.
        Encoded::string(copy_string(value)?)
    }
}

impl DecodeValueKind for value::String {
    fn decode(_: &Arena, raw: usize) -> Result<CString, Error> {
        let pointer = NonNull::new(raw as *mut core::ffi::c_char).ok_or(Error::NullValue)?;
        // SAFETY: readable STRPTR attributes are specified by MUI as live,
        // NUL-terminated strings for the duration of this synchronous copy.
        copy_string(unsafe { CStr::from_ptr(pointer.as_ptr()) })
    }
}

impl ValueKind for value::StringArray {
    type Input<'scope> = StringArray<'scope>;
    type Output<'scope> = StringArray<'scope>;

    fn encode<'scope>(scope: &'scope Arena, value: StringArray<'scope>) -> Result<Encoded, Error> {
        if !core::ptr::eq(scope, value.scope) {
            return Err(Error::WrongScope);
        }
        Ok(Encoded::word(value.pointer.as_ptr().addr()))
    }
}

impl<E: MuiEnum> ValueKind for value::Enumeration<E> {
    type Input<'scope> = E;
    type Output<'scope> = E;

    fn encode(_: &Arena, value: E) -> Result<Encoded, Error> {
        Ok(Encoded::word(value.into_raw() as usize))
    }
}

impl<E: MuiEnum> DecodeValueKind for value::Enumeration<E> {
    fn decode(_: &Arena, raw: usize) -> Result<E, Error> {
        E::from_raw(raw as isize).ok_or(Error::UnknownEnumValue)
    }
}

impl<C: Class> ValueKind for value::Object<C> {
    type Input<'scope> = Object<'scope, C>;
    type Output<'scope> = Object<'scope, C>;

    fn encode<'scope>(scope: &'scope Arena, value: Object<'scope, C>) -> Result<Encoded, Error> {
        if !core::ptr::eq(scope, value.scope()) {
            return Err(Error::WrongScope);
        }
        Ok(Encoded::word(value.raw().as_ptr().addr()))
    }
}

impl<T: 'static> ValueKind for value::Foreign<T> {
    type Input<'scope> = ForeignPtr<'scope, T>;
    type Output<'scope> = ForeignPtr<'scope, T>;

    fn encode<'scope>(_: &'scope Arena, value: ForeignPtr<'scope, T>) -> Result<Encoded, Error> {
        Ok(Encoded::word(value.address()))
    }
}
