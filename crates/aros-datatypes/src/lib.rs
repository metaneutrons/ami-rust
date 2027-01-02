#![cfg_attr(not(test), no_std)]
//! Loads files of any format that the system knows, on `datatypes.library`.
//!
//! AROS has a datatype for each file format, and the user can install more. A
//! program that loads its pictures and sounds with [`DataTypes`] reads all of
//! them without a decoder of its own.
//!
//! ```ignore
//! # use aros_datatypes::{DataTypes, PixelFormat};
//! let datatypes = DataTypes::open(context)?;
//! let logo = datatypes.picture(b"PROGDIR:Images/logo.png", PixelFormat::Rgba)?;
//! assert_eq!(logo.pixels.len(), usize::from(logo.width) * usize::from(logo.height) * 4);
//! ```
//!
//! Every method opens the file, copies its content and closes it again. The
//! results are ordinary values.

extern crate alloc;

use alloc::vec::Vec;
use core::{
    ffi::{CStr, c_char, c_void},
    mem, slice,
};

use aros::{BytePath, Context, Library};
use aros_sys::{self as sys, SdkError, TagItem};

const DATATYPES_NAME: &[u8] = b"datatypes.library";
const DATATYPES_VERSION: u16 = 45;
const DOS_NAME: &[u8] = b"dos.library";
const DOS_VERSION: u16 = 36;

const ACCESS_READ: i32 = -2;
const DTST_RAM: u32 = 1;
const DTST_FILE: u32 = 2;
const DTWM_RAW: u32 = 1;

const DTA_DUMMY: u32 = sys::TAG_USER + 0x1000;
const DTA_BASE_NAME: u32 = DTA_DUMMY + 30;
const DTA_GROUP_ID: u32 = DTA_DUMMY + 31;
const DTA_SOURCE_TYPE: u32 = DTA_DUMMY + 101;
const PDTA_BIT_MAP_HEADER: u32 = DTA_DUMMY + 201;
const PDTA_REMAP: u32 = DTA_DUMMY + 211;
const PDTA_DEST_MODE: u32 = DTA_DUMMY + 251;
const TDTA_BUFFER: u32 = DTA_DUMMY + 300;
const TDTA_BUFFER_LEN: u32 = DTA_DUMMY + 301;
const SDTA_DUMMY: u32 = DTA_DUMMY + 500;
const SDTA_SAMPLE: u32 = SDTA_DUMMY + 2;
const SDTA_SAMPLE_LENGTH: u32 = SDTA_DUMMY + 3;
const SDTA_SAMPLES_PER_SEC: u32 = SDTA_DUMMY + 11;
const SDTA_LEFT_SAMPLE: u32 = SDTA_DUMMY + 13;
const SDTA_RIGHT_SAMPLE: u32 = SDTA_DUMMY + 14;
const SDTA_SAMPLE_TYPE: u32 = SDTA_DUMMY + 30;

const PMODE_V43: usize = 1;
const PDTM_WRITEPIXELARRAY: usize = 0x600 + 0x60;
const PDTM_READPIXELARRAY: usize = PDTM_WRITEPIXELARRAY + 1;

/// Why a file could not be loaded.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// The SDK refused the operation; see the [`aros::Error`].
    Aros(aros::Error),
    /// The path is empty or contains a NUL byte.
    Invalid,
    /// The file does not exist.
    NotFound,
    /// The file is of another group, for example a sound instead of a picture.
    WrongGroup,
    /// The datatype could not read the file. The number is the DOS or datatypes
    /// error, or 0 if the datatype gave none.
    Unreadable(i32),
    /// The datatype read the file, but does not hand out its content in a form
    /// that this crate knows.
    Unsupported,
    /// There is not enough memory.
    OutOfMemory,
}

impl From<aros::Error> for Error {
    fn from(error: aros::Error) -> Self {
        Self::Aros(error)
    }
}

impl Error {
    const fn from_code(code: i32) -> Self {
        match code {
            103 => Self::OutOfMemory,
            // No such file, directory or volume; the library turns the first
            // into DTERROR_COULDNT_OPEN.
            204 | 205 | 218 | 2002 => Self::NotFound,
            212 => Self::WrongGroup,
            _ => Self::Unreadable(code),
        }
    }
}

/// What kind of content a file has.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Group {
    /// A program, a font, a directory or other data.
    System,
    /// Text.
    Text,
    /// Text with formatting or pictures.
    Document,
    /// A sound.
    Sound,
    /// A musical instrument.
    Instrument,
    /// A piece of music.
    Music,
    /// A picture.
    Picture,
    /// An animation.
    Animation,
    /// An animation with sound.
    Movie,
    /// Another group, with its four letters.
    Other([u8; 4]),
}

impl Group {
    const fn new(letters: [u8; 4]) -> Self {
        match &letters {
            b"syst" => Self::System,
            b"text" => Self::Text,
            b"docu" => Self::Document,
            b"soun" => Self::Sound,
            b"inst" => Self::Instrument,
            b"musi" => Self::Music,
            b"pict" => Self::Picture,
            b"anim" => Self::Animation,
            b"movi" => Self::Movie,
            _ => Self::Other(letters),
        }
    }
}

/// What a file is, from [`DataTypes::identify`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FileType {
    /// The kind of content.
    pub group: Group,
    /// The four letters by which the system knows the format, for example
    /// `ilbm`.
    pub id: [u8; 4],
    /// The name of the format as the user knows it, for example `PNG`.
    pub name: Vec<u8>,
    /// The name of the datatype that reads the format, for example `png`.
    pub datatype: Vec<u8>,
}

/// Order of the bytes of one pixel in memory.
///
/// The formats are those of the crate `aros-cybergraphics`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PixelFormat {
    /// Three bytes: red, green, blue.
    Rgb,
    /// Four bytes: red, green, blue, alpha.
    Rgba,
    /// Four bytes: alpha, red, green, blue.
    Argb,
}

impl PixelFormat {
    /// Bytes of one pixel.
    pub const fn bytes_per_pixel(self) -> usize {
        match self {
            Self::Rgb => 3,
            Self::Rgba | Self::Argb => 4,
        }
    }
}

/// A picture.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Picture {
    /// Pixels in a row.
    pub width: u16,
    /// Number of rows.
    pub height: u16,
    /// The pixels, row after row from the top without gaps.
    pub pixels: Vec<u8>,
}

/// A sound.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Sound {
    /// Frames per second. A frame is one sample for each channel.
    pub frequency: u32,
    /// Whether each frame has two samples, the left one first, or one.
    pub stereo: bool,
    /// The samples. Those of an 8-bit sound are scaled to 16 bits.
    pub samples: Vec<i16>,
}

/// An empty vector with room for `capacity` elements.
/// A file format for [`DataTypes::save_picture`]. Available since 0.7.0.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum PictureFile {
    /// PNG: exact colours, and alpha values if the picture has them.
    Png,
    /// JPEG: small files for photos, with slightly changed colours.
    Jpeg,
    /// BMP: exact colours in large files.
    Bmp,
}

impl PictureFile {
    const fn datatype(self) -> &'static CStr {
        match self {
            Self::Png => c"png",
            Self::Jpeg => c"jpeg",
            Self::Bmp => c"bmp",
        }
    }
}

/// Brings pixels into the order red, green, blue, or with `alpha` into alpha, red, green, blue.
fn convert(pixels: &[u8], format: PixelFormat, alpha: bool) -> Result<Vec<u8>, Error> {
    let bytes = format.bytes_per_pixel();
    let mut converted = vector(pixels.len() / bytes * if alpha { 4 } else { 3 })?;
    for pixel in pixels.chunks_exact(bytes) {
        let (opacity, colour) = match format {
            PixelFormat::Rgb => (255, pixel),
            PixelFormat::Rgba => (pixel[3], &pixel[..3]),
            PixelFormat::Argb => (pixel[0], &pixel[1..]),
        };
        if alpha {
            converted.push(opacity);
        }
        converted.extend_from_slice(colour);
    }
    Ok(converted)
}

fn vector<T>(capacity: usize) -> Result<Vec<T>, Error> {
    let mut vector = Vec::new();
    vector
        .try_reserve_exact(capacity)
        .map_err(|_| Error::OutOfMemory)?;
    Ok(vector)
}

/// The path with a NUL at its end.
fn terminated(path: &[u8]) -> Result<Vec<u8>, Error> {
    if path.is_empty() || path.contains(&0) {
        return Err(Error::Invalid);
    }
    let mut bytes = vector(path.len() + 1)?;
    bytes.extend_from_slice(path);
    bytes.push(0);
    Ok(bytes)
}

/// Copies one or two planes of samples into frames.
///
/// # Safety
///
/// The planes must have `frames` samples each.
unsafe fn interleave<T: Copy>(
    planes: [*const T; 2],
    frames: usize,
    scale: impl Fn(T) -> i16,
) -> Result<Vec<i16>, Error> {
    let count = if planes[1].is_null() { 1 } else { 2 };
    let mut samples = vector(frames.checked_mul(count).ok_or(Error::OutOfMemory)?)?;
    for frame in 0..frames {
        for plane in &planes[..count] {
            // SAFETY: the plane has `frames` samples. A file may put them at an
            // odd address.
            samples.push(scale(unsafe { plane.add(frame).read_unaligned() }));
        }
    }
    Ok(samples)
}

/// The start of `struct BitMapHeader`.
#[repr(C)]
struct BitMapHeader {
    width: u16,
    height: u16,
    left: i16,
    top: i16,
    depth: u8,
    masking: u8,
    compression: u8,
    pad: u8,
    transparent: u16,
    aspect: [u8; 2],
    page_width: u16,
    page_height: u16,
}

/// The picture has alpha values (`mskHasAlpha`).
const MASKING_ALPHA: u8 = 4;

/// The start of `struct DataType`: two nodes and then the header.
#[repr(C)]
struct DataType {
    nodes: [[usize; 4]; 2],
    header: *const DataTypeHeader,
}

/// The start of `struct DataTypeHeader`.
#[repr(C)]
struct DataTypeHeader {
    name: *const c_char,
    base_name: *const c_char,
    pattern: *const c_char,
    mask: *const i16,
    group: u32,
    id: u32,
}

/// Copies a string of the library.
///
/// # Safety
///
/// `text` must be null or point to a NUL-terminated string.
unsafe fn copy(text: *const c_char) -> Result<Vec<u8>, Error> {
    if text.is_null() {
        return Ok(Vec::new());
    }
    // SAFETY: guaranteed by the caller.
    let bytes = unsafe { CStr::from_ptr(text) }.to_bytes();
    let mut copy = vector(bytes.len())?;
    copy.extend_from_slice(bytes);
    Ok(copy)
}

/// The open `datatypes.library`.
///
/// The handle is task-affine and borrows its [`Context`].
pub struct DataTypes<'ctx> {
    context: &'ctx Context,
    library: Library<'ctx>,
    dos: Library<'ctx>,
}

fn base(library: &Library<'_>) -> Result<*mut sys::Library, Error> {
    // SAFETY: the pointer is this open library's base, used immediately by the
    // owner task for its own library API.
    match unsafe { library.raw_base() } {
        Some(base) => Ok(base.cast()),
        None => Err(Error::Unsupported),
    }
}

impl<'ctx> DataTypes<'ctx> {
    /// Opens `datatypes.library` (version 45 or newer).
    ///
    /// # Errors
    ///
    /// Returns [`Error::Aros`] if the library cannot be opened.
    pub fn open(context: &'ctx Context) -> Result<Self, Error> {
        Ok(Self {
            context,
            library: Library::open(context, &BytePath::new(DATATYPES_NAME)?, DATATYPES_VERSION)?,
            dos: Library::open(context, &BytePath::new(DOS_NAME)?, DOS_VERSION)?,
        })
    }

    fn last_error(&self) -> Result<Error, Error> {
        let dos = base(&self.dos)?;
        // SAFETY: the library is open.
        Ok(Error::from_code(unsafe { sys::dos::io_err(dos) } as i32))
    }

    /// Tells what a file is, without loading it.
    ///
    /// The system decides from the first bytes and the name of the file. A file
    /// of no known format is a text or, in the group [`Group::System`], binary
    /// data. A directory is in that group, too.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotFound`] if there is no such file,
    /// [`Error::Unreadable`] if it cannot be read and [`Error::Invalid`] for an
    /// empty path or one with a NUL byte.
    pub fn identify(&self, path: &[u8]) -> Result<FileType, Error> {
        let path = terminated(path)?;
        let library = base(&self.library)?;
        let dos = base(&self.dos)?;
        // SAFETY: the library is open and the path is NUL-terminated.
        let lock = unsafe { sys::dos::lock(dos, path.as_ptr().cast(), ACCESS_READ) };
        if lock.is_null() {
            return Err(self.last_error()?);
        }
        // SAFETY: the lock is ours through the call.
        let data_type = unsafe {
            sys::datatypes::obtain_data_type_a(library, DTST_FILE, lock, core::ptr::null())
        };
        let error = self.last_error();
        // SAFETY: the lock is ours and used no more.
        unsafe { sys::dos::unlock(dos, lock) };
        if data_type.is_null() {
            return Err(error?);
        }
        // SAFETY: the description stays valid until it is released, and its
        // strings are NUL-terminated.
        let result = unsafe {
            let header = &*(*data_type.cast::<DataType>()).header;
            copy(header.name).and_then(|name| {
                Ok(FileType {
                    group: Group::new(header.group.to_be_bytes()),
                    id: header.id.to_be_bytes(),
                    name,
                    datatype: copy(header.base_name)?,
                })
            })
        };
        // SAFETY: obtained above and used no more.
        unsafe { sys::datatypes::release_data_type(library, data_type) };
        result
    }

    /// Loads a picture.
    ///
    /// Pictures with a palette get the colors of their palette. Their
    /// transparent color, if they have one, is not marked: without an alpha
    /// channel in the file, all pixels are opaque.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotFound`] if there is no such file,
    /// [`Error::WrongGroup`] if it is no picture, [`Error::Unreadable`] if it is
    /// damaged, [`Error::Unsupported`] if the datatype does not hand out pixels
    /// and [`Error::OutOfMemory`] if there is no room for them. An empty path or
    /// one with a NUL byte is [`Error::Invalid`].
    pub fn picture(&self, path: &[u8], format: PixelFormat) -> Result<Picture, Error> {
        let object = self.load(
            path,
            *b"pict",
            &[(PDTA_REMAP, 0), (PDTA_DEST_MODE, PMODE_V43)],
        )?;
        let header = object
            .attribute(PDTA_BIT_MAP_HEADER)?
            .ok_or(Error::Unsupported)? as *const BitMapHeader;
        if header.is_null() {
            return Err(Error::Unsupported);
        }
        // SAFETY: the header belongs to the object.
        let BitMapHeader { width, height, .. } = unsafe { header.read_unaligned() };
        if width == 0 || height == 0 {
            return Err(Error::Unsupported);
        }
        let row = usize::from(width) * format.bytes_per_pixel();
        let bytes = row * usize::from(height);
        let mut pixels = vector(bytes)?;
        pixels.resize(bytes, 0u8);
        // `struct pdtBlitPixelArray`, whose fields have eight bytes each.
        let mut message = [
            PDTM_READPIXELARRAY,
            pixels.as_mut_ptr() as usize,
            match format {
                PixelFormat::Rgb => 0,
                PixelFormat::Rgba => 1,
                PixelFormat::Argb => 2,
            },
            row,
            0,
            0,
            usize::from(width),
            usize::from(height),
        ];
        // SAFETY: the object is a picture, and the buffer has room for all rows
        // of it.
        let done =
            unsafe { sys::do_method_a(object.object.cast(), message.as_mut_ptr().cast()) } as u32;
        if done == 0 {
            return Err(Error::Unsupported);
        }
        Ok(Picture {
            width,
            height,
            pixels,
        })
    }

    /// Loads a sound.
    ///
    /// The samples are signed 16-bit numbers, as the crate `aros-audio` plays
    /// them. Many datatypes reduce a sound to 8 bits when they load it, so the
    /// lower byte is often 0.
    ///
    /// # Errors
    ///
    /// As for [`picture`](Self::picture).
    pub fn sound(&self, path: &[u8]) -> Result<Sound, Error> {
        let object = self.load(path, *b"soun", &[])?;
        let frames = object
            .attribute(SDTA_SAMPLE_LENGTH)?
            .ok_or(Error::Unsupported)? as u32 as usize;
        let frequency = object
            .attribute(SDTA_SAMPLES_PER_SEC)?
            .ok_or(Error::Unsupported)? as u32;
        let pointer = |tag| Ok::<_, Error>(object.attribute(tag)?.unwrap_or(0));
        let sample = pointer(SDTA_SAMPLE)?;
        let left = pointer(SDTA_LEFT_SAMPLE)?;
        let right = pointer(SDTA_RIGHT_SAMPLE)?;
        // Mono sounds of some datatypes are in only one of the three places.
        let (first, second) = match (sample, left, right) {
            (0, 0, only) | (0, only, 0) => (only, 0),
            (0, left, right) => (left, right),
            (sample, ..) => (sample, 0),
        };
        if first == 0 || frames == 0 || frequency == 0 {
            return Err(Error::Unsupported);
        }
        let kind = object.attribute(SDTA_SAMPLE_TYPE)?.unwrap_or(0) as u32;
        let wide = |sample: i8| i16::from(sample) << 8;
        let planes = [first, second];
        // SAFETY: the object owns the samples; `frames` counts frames in each
        // layout.
        let (stereo, samples) = unsafe {
            match (kind, second) {
                (0, _) => (
                    second != 0,
                    interleave(planes.map(|plane| plane as *const i8), frames, wide)?,
                ),
                (2, _) => (
                    second != 0,
                    interleave(planes.map(|plane| plane as *const i16), frames, |x| x)?,
                ),
                (1, 0) => (
                    true,
                    interleave([first as *const i8, core::ptr::null()], frames * 2, wide)?,
                ),
                (3, 0) => (
                    true,
                    interleave([first as *const i16, core::ptr::null()], frames * 2, |x| x)?,
                ),
                _ => return Err(Error::Unsupported),
            }
        };
        Ok(Sound {
            frequency,
            stereo,
            samples,
        })
    }

    /// Loads a text.
    ///
    /// The bytes are the characters of the text in the encoding of the file,
    /// usually ISO 8859-1, with the lines ended as in the file. For an IFF text
    /// they are its characters without the IFF structure.
    ///
    /// # Errors
    ///
    /// As for [`picture`](Self::picture). An empty file may be
    /// [`Error::Unreadable`].
    pub fn text(&self, path: &[u8]) -> Result<Vec<u8>, Error> {
        let object = self.load(path, *b"text", &[])?;
        let buffer = object.attribute(TDTA_BUFFER)?.ok_or(Error::Unsupported)? as *const u8;
        let length = object
            .attribute(TDTA_BUFFER_LEN)?
            .ok_or(Error::Unsupported)? as u32 as usize;
        if buffer.is_null() {
            return Err(Error::Unsupported);
        }
        let mut text = vector(length)?;
        // SAFETY: the object owns a buffer of this length.
        text.extend_from_slice(unsafe { slice::from_raw_parts(buffer, length) });
        Ok(text)
    }

    /// Saves a picture, in place of the file at `path`. `format` says how `picture` stores its
    /// pixels.
    ///
    /// The datatype for the file format does the work, so it must be installed, as it is in every
    /// AROS. PNG keeps the alpha values of a picture that has some; the other formats drop them.
    /// Available since 0.7.0.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Invalid`] if the number of pixels does not match the size,
    /// [`Error::Unsupported`] if the datatype is not installed, and [`Error::Unreadable`] with the
    /// code of `dos.library` if the file cannot be written. No incomplete file remains.
    pub fn save_picture(
        &self,
        path: &[u8],
        picture: &Picture,
        format: PixelFormat,
        file: PictureFile,
    ) -> Result<(), Error> {
        let path = terminated(path)?;
        let (width, height) = (usize::from(picture.width), usize::from(picture.height));
        if width == 0
            || height == 0
            || picture.pixels.len() != width * height * format.bytes_per_pixel()
        {
            return Err(Error::Invalid);
        }
        let alpha = file == PictureFile::Png && format != PixelFormat::Rgb;
        let pixels = convert(&picture.pixels, format, alpha)?;
        let library = base(&self.library)?;
        let tags = [
            (DTA_SOURCE_TYPE, DTST_RAM as usize),
            (DTA_BASE_NAME, file.datatype().as_ptr() as usize),
            (PDTA_DEST_MODE, PMODE_V43),
            (sys::TAG_DONE, 0),
        ]
        .map(|(tag, data)| TagItem { tag, data });
        // SAFETY: the library is open, and the closed tag list lives through the call.
        let object = unsafe {
            sys::datatypes::new_dt_object_a(library, core::ptr::null_mut(), tags.as_ptr())
        };
        if object.is_null() {
            return Err(match self.last_error()? {
                Error::OutOfMemory => Error::OutOfMemory,
                _ => Error::Unsupported,
            });
        }
        let object = self.register(object)?;
        let header = object
            .attribute(PDTA_BIT_MAP_HEADER)?
            .ok_or(Error::Unsupported)? as *mut BitMapHeader;
        if header.is_null() {
            return Err(Error::Unsupported);
        }
        let depth = if alpha { 32 } else { 24 };
        // SAFETY: the header belongs to the object, which takes the size from it.
        unsafe {
            (&raw mut (*header).width).write(picture.width);
            (&raw mut (*header).height).write(picture.height);
            (&raw mut (*header).page_width).write(picture.width);
            (&raw mut (*header).page_height).write(picture.height);
            (&raw mut (*header).depth).write(depth);
            if alpha {
                (&raw mut (*header).masking).write(MASKING_ALPHA);
            }
        }
        // `struct pdtBlitPixelArray`, as in `picture`.
        let mut message = [
            PDTM_WRITEPIXELARRAY,
            pixels.as_ptr() as usize,
            if alpha { 2 } else { 0 },
            width * if alpha { 4 } else { 3 },
            0,
            0,
            width,
            height,
        ];
        // SAFETY: the object is a picture, and the buffer has all rows of it.
        let taken =
            unsafe { sys::do_method_a(object.object.cast(), message.as_mut_ptr().cast()) } as u32;
        if taken == 0 {
            return Err(Error::OutOfMemory);
        }
        // SAFETY: the library and the object are open, and the path is NUL-terminated.
        let saved = unsafe {
            sys::datatypes::save_dt_object_a(
                library,
                object.object,
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                path.as_ptr().cast_mut().cast(),
                DTWM_RAW,
                0,
                core::ptr::null_mut(),
            )
        };
        if saved == 0 {
            return Err(self.last_error()?);
        }
        Ok(())
    }

    /// Makes an object from a file of the given group.
    fn load(
        &self,
        path: &[u8],
        group: [u8; 4],
        attributes: &[(u32, usize)],
    ) -> Result<Object<'_, 'ctx>, Error> {
        let name = terminated(path)?;
        let library = base(&self.library)?;
        let mut tags = [TagItem {
            tag: sys::TAG_DONE,
            data: 0,
        }; 5];
        let start = [
            (DTA_SOURCE_TYPE, DTST_FILE as usize),
            (DTA_GROUP_ID, u32::from_be_bytes(group) as usize),
        ];
        for (tag, (id, data)) in tags.iter_mut().zip(start.iter().chain(attributes)) {
            *tag = TagItem {
                tag: *id,
                data: *data,
            };
        }
        // SAFETY: the library is open; the path and the closed tag list live
        // through the call.
        let object = unsafe {
            sys::datatypes::new_dt_object_a(
                library,
                name.as_ptr().cast_mut().cast::<c_void>(),
                tags.as_ptr(),
            )
        };
        if object.is_null() {
            let error = self.last_error()?;
            // ABI-v1 gives no error for a file of another group.
            if error == Error::Unreadable(0) && self.identify(path)?.group != Group::new(group) {
                return Err(Error::WrongGroup);
            }
            return Err(error);
        }
        self.register(object)
    }

    /// Takes care of a new object.
    fn register(&self, object: *mut c_void) -> Result<Object<'_, 'ctx>, Error> {
        let library = base(&self.library)?;
        let mut error = SdkError { kind: 0, native: 0 };
        // SAFETY: the object is new and ours, and the library disposes of it.
        let token = unsafe {
            sys::sdk_object_register(
                self.context.key(),
                sys::OBJECT_DATATYPE,
                library.cast(),
                object,
                &mut error,
            )
        };
        if token == 0 {
            // SAFETY: the object was just made and nothing refers to it.
            unsafe { sys::datatypes::dispose_dt_object(library, object) };
            return Err(Error::OutOfMemory);
        }
        Ok(Object {
            datatypes: self,
            object,
            token,
        })
    }
}

/// A datatype object, which exists only within one method.
struct Object<'d, 'ctx> {
    datatypes: &'d DataTypes<'ctx>,
    object: *mut c_void,
    token: u64,
}

impl Object<'_, '_> {
    /// Reads an attribute, or `None` if the class does not have it.
    fn attribute(&self, tag: u32) -> Result<Option<usize>, Error> {
        let mut value = 0usize;
        let tags = [
            TagItem {
                tag,
                data: (&raw mut value) as usize,
            },
            TagItem {
                tag: sys::TAG_DONE,
                data: 0,
            },
        ];
        // SAFETY: the object is alive, and every attribute is stored as an
        // `IPTR`.
        let count = unsafe {
            sys::datatypes::get_dt_attrs_a(
                base(&self.datatypes.library)?,
                self.object,
                tags.as_ptr(),
            )
        };
        // SAFETY: the library wrote the value through the pointer in the tag.
        let value = unsafe { (&raw const value).read_volatile() };
        Ok((count != 0).then_some(value))
    }
}

impl Drop for Object<'_, '_> {
    fn drop(&mut self) {
        let token = mem::replace(&mut self.token, 0);
        let mut error = SdkError { kind: 0, native: 0 };
        // SAFETY: valid key; the bridge checks the token.
        let released =
            unsafe { sys::sdk_object_release(self.datatypes.context.key(), token, &mut error) };
        if released == 0
            && let Ok(library) = base(&self.datatypes.library)
        {
            // SAFETY: the object is ours alone.
            unsafe { sys::datatypes::dispose_dt_object(library, self.object) };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        BitMapHeader, DataType, DataTypeHeader, Error, Group, PixelFormat, convert, interleave,
    };
    use core::mem::offset_of;

    #[test]
    fn puts_channels_side_by_side() {
        let left = [1i8, 2, 3];
        let right = [-1i8, -2, -3];
        let wide = |sample: i8| i16::from(sample) << 8;
        // SAFETY: both planes have three samples.
        let stereo = unsafe { interleave([left.as_ptr(), right.as_ptr()], 3, wide) };
        assert_eq!(stereo.unwrap(), [256, -256, 512, -512, 768, -768]);
        // SAFETY: the plane has three samples.
        let mono = unsafe { interleave([left.as_ptr(), core::ptr::null()], 3, wide) };
        assert_eq!(mono.unwrap(), [256, 512, 768]);
    }

    #[test]
    fn converts_pixels() {
        let rgba = [1, 2, 3, 4, 5, 6, 7, 8];
        let argb = [4, 1, 2, 3, 8, 5, 6, 7];
        let rgb = [1, 2, 3, 5, 6, 7];
        assert_eq!(convert(&rgba, PixelFormat::Rgba, true).unwrap(), argb);
        assert_eq!(convert(&argb, PixelFormat::Argb, true).unwrap(), argb);
        assert_eq!(convert(&argb, PixelFormat::Argb, false).unwrap(), rgb);
        assert_eq!(convert(&rgba, PixelFormat::Rgba, false).unwrap(), rgb);
        assert_eq!(convert(&rgb, PixelFormat::Rgb, false).unwrap(), rgb);
    }

    #[test]
    fn knows_groups_and_errors() {
        assert_eq!(Group::new(*b"pict"), Group::Picture);
        assert_eq!(Group::new(*b"abcd"), Group::Other(*b"abcd"));
        assert_eq!(Error::from_code(2002), Error::NotFound);
        assert_eq!(Error::from_code(212), Error::WrongGroup);
        assert_eq!(Error::from_code(0), Error::Unreadable(0));
    }

    #[test]
    fn matches_the_library_structures() {
        assert_eq!(offset_of!(BitMapHeader, depth), 8);
        assert_eq!(offset_of!(BitMapHeader, page_width), 16);
        assert_eq!(offset_of!(DataType, header), 64);
        assert_eq!(offset_of!(DataTypeHeader, group), 32);
        assert_eq!(offset_of!(DataTypeHeader, id), 36);
    }
}
