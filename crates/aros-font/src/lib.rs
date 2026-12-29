#![no_std]
//! Fonts for AROS, on `diskfont.library` and `graphics.library`.
//!
//! [`Fonts::open_font`] loads a [`Font`] from memory or from `FONTS:`,
//! [`Fonts::available`] lists what is installed, and [`Font::draw`] draws text
//! with it on anything [`aros_graphics::Canvas`] draws on.
//!
//! ```ignore
//! # use aros_font::{Fonts, Style};
//! # use aros_graphics::{Canvas, Graphics};
//! # let graphics = Graphics::open(context).map_err(aros_font::Error::from)?;
//! # let mut bitmap = graphics.bitmap(200, 40, 4)?;
//! # let mut rastport = bitmap.rastport()?;
//! let fonts = Fonts::open(context)?;
//! let topaz = fonts.open_font(b"topaz", 8)?;
//! let width = topaz.draw(&mut rastport, Style::BOLD, |canvas| {
//!     canvas.set_pen(1)?;
//!     canvas.move_to(4, 4 + topaz.baseline() as i16)?;
//!     canvas.text(b"Hello")?;
//!     canvas.text_length(b"Hello")
//! })??;
//! # let _ = width;
//! ```
//!
//! A canvas keeps a pointer to its font. [`Font::draw`] therefore lends the canvas
//! to a closure and puts the former font back afterwards, so a canvas never points
//! to a font that is closed. A font that the program forgets is closed when the
//! program ends.

extern crate alloc;

use alloc::vec::Vec;
use core::{
    ffi::{CStr, c_char, c_void},
    marker::PhantomData,
    mem,
    ops::BitOr,
};

use aros::{BytePath, Context, Library};
use aros_graphics::Canvas;
use aros_sys::{self as sys, SdkError};

const GRAPHICS_NAME: &[u8] = b"graphics.library";
const GRAPHICS_VERSION: u16 = 39;
const DISKFONT_NAME: &[u8] = b"diskfont.library";
const DISKFONT_VERSION: u16 = 39;
const ENDING: &[u8] = b".font";

const FPF_PROPORTIONAL: u8 = 1 << 5;
const AFF_MEMORY: i32 = 1;
const AFF_DISK: i32 = 2;
const STYLE_MASK: u32 = 7;

/// Longest font name that can be opened, with the `.font` ending.
pub const MAX_NAME_BYTES: usize = 255;

/// Errors of this crate.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Opening a library or recording a font failed; see the [`aros::Error`].
    Aros(aros::Error),
    /// Preparing the canvas failed; see the [`aros_graphics::Error`].
    Graphics(aros_graphics::Error),
    /// A name that is empty, too long or has a NUL byte, or a height of zero.
    Invalid,
    /// There is no font of this name.
    NotFound,
    /// There was no memory for the list of fonts.
    OutOfMemory,
}

impl From<aros::Error> for Error {
    fn from(error: aros::Error) -> Self {
        Self::Aros(error)
    }
}

impl From<aros_graphics::Error> for Error {
    fn from(error: aros_graphics::Error) -> Self {
        Self::Graphics(error)
    }
}

/// How text is drawn, or what a font already looks like. Combine with `|`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Style(u8);

impl Style {
    /// The font as it is.
    pub const PLAIN: Self = Self(0);
    /// Underlined.
    pub const UNDERLINED: Self = Self(1);
    /// Bold.
    pub const BOLD: Self = Self(2);
    /// Italic.
    pub const ITALIC: Self = Self(4);

    /// Whether every style in `other` is part of this one.
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }
}

impl BitOr for Style {
    type Output = Self;

    fn bitor(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

/// `struct TextAttr`.
#[repr(C)]
#[derive(Clone, Copy)]
struct TextAttr {
    name: *const c_char,
    height: u16,
    style: u8,
    flags: u8,
}

/// `struct AvailFonts`. The entries follow a 16-bit count, so they are not aligned.
#[repr(C)]
#[derive(Clone, Copy)]
struct AvailFonts {
    kind: u16,
    attr: TextAttr,
}

const _: () = assert!(size_of::<TextAttr>() == 16 && size_of::<AvailFonts>() == 24);

/// The installed fonts, from [`Fonts::available`].
pub struct FontList {
    // What `AvailFonts` wrote: a count, the entries and the names they point to.
    buffer: Vec<u8>,
}

impl FontList {
    const HEADER: usize = 2;

    /// Number of entries.
    pub fn len(&self) -> usize {
        match self.buffer.get(..Self::HEADER) {
            Some(count) => usize::from(u16::from_ne_bytes([count[0], count[1]])),
            None => 0,
        }
    }

    /// Whether there is no entry.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Goes through the entries in the order of the library.
    pub fn iter(&self) -> impl Iterator<Item = FontEntry<'_>> {
        self.buffer
            .get(Self::HEADER..)
            .unwrap_or_default()
            .chunks_exact(size_of::<AvailFonts>())
            .take(self.len())
            .filter_map(|bytes| self.entry(bytes))
    }

    fn entry(&self, bytes: &[u8]) -> Option<FontEntry<'_>> {
        // SAFETY: the bytes are a whole entry; every bit pattern is a valid one.
        let entry = unsafe { bytes.as_ptr().cast::<AvailFonts>().read_unaligned() };
        let offset = (entry.attr.name as usize).checked_sub(self.buffer.as_ptr() as usize)?;
        Some(FontEntry {
            name: CStr::from_bytes_until_nul(self.buffer.get(offset..)?)
                .ok()?
                .to_bytes(),
            height: entry.attr.height,
            style: Style(entry.attr.style & STYLE_MASK as u8),
            flags: entry.attr.flags,
            kind: entry.kind,
        })
    }
}

/// One size of an installed font.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FontEntry<'l> {
    name: &'l [u8],
    height: u16,
    style: Style,
    flags: u8,
    kind: u16,
}

impl<'l> FontEntry<'l> {
    /// Name with the `.font` ending, as [`Fonts::open_font`] takes it.
    pub const fn name(&self) -> &'l [u8] {
        self.name
    }

    /// Height in pixels.
    pub const fn height(&self) -> u16 {
        self.height
    }

    /// Styles the font is designed in.
    pub const fn style(&self) -> Style {
        self.style
    }

    /// Whether the characters differ in width.
    pub const fn is_proportional(&self) -> bool {
        self.flags & FPF_PROPORTIONAL != 0
    }

    /// Whether the entry is a font in memory and not a file in `FONTS:`. A font can
    /// be listed as both.
    pub const fn is_in_memory(&self) -> bool {
        self.kind & AFF_MEMORY as u16 != 0
    }
}

/// The open font libraries.
#[must_use]
pub struct Fonts<'ctx> {
    context: &'ctx Context,
    graphics: Library<'ctx>,
    diskfont: Library<'ctx>,
}

fn base(library: &Library<'_>) -> Result<*mut sys::Library, Error> {
    // SAFETY: the pointer is this open library's base, used immediately by the
    // owner task for its own library API.
    match unsafe { library.raw_base() } {
        Some(base) => Ok(base.cast()),
        None => Err(Error::Invalid),
    }
}

impl<'ctx> Fonts<'ctx> {
    /// Opens `diskfont.library` and `graphics.library`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Aros`] if one of them could not be opened.
    pub fn open(context: &'ctx Context) -> Result<Self, Error> {
        let graphics = Library::open(context, &BytePath::new(GRAPHICS_NAME)?, GRAPHICS_VERSION)?;
        let diskfont = Library::open(context, &BytePath::new(DISKFONT_NAME)?, DISKFONT_VERSION)?;
        Ok(Self {
            context,
            graphics,
            diskfont,
        })
    }

    /// Opens the font `name` that comes closest to `height` pixels.
    ///
    /// The `.font` ending may be left out. The font can have another height, or be
    /// scaled, if there is none of that size; see [`Font::height`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotFound`] if there is no such font and [`Error::Invalid`]
    /// for a height of zero or a name that is empty, longer than
    /// [`MAX_NAME_BYTES`] or has a NUL byte.
    pub fn open_font(&self, name: &[u8], height: u16) -> Result<Font<'_, 'ctx>, Error> {
        let buffer = font_name(name)?;
        if height == 0 {
            return Err(Error::Invalid);
        }
        let mut attr = TextAttr {
            name: buffer.as_ptr().cast(),
            height,
            style: 0,
            flags: 0,
        };
        let diskfont = base(&self.diskfont)?;
        let graphics = base(&self.graphics)?;
        // SAFETY: the library is open; `attr` and the NUL-terminated name live
        // through the call, which writes only the name pointer.
        let font =
            unsafe { sys::diskfont::open_disk_font(diskfont, (&raw mut attr).cast::<c_void>()) };
        if font.is_null() {
            return Err(Error::NotFound);
        }
        let mut native_error = SdkError { kind: 0, native: 0 };
        // SAFETY: the font is open and ours, and `self` keeps the library open that
        // closes it.
        let token = unsafe {
            sys::sdk_object_register(
                self.context.key(),
                sys::OBJECT_FONT,
                graphics.cast(),
                font,
                &mut native_error,
            )
        };
        if token == 0 {
            // SAFETY: the font was just opened and nothing refers to it.
            unsafe { sys::graphics::close_font(graphics, font) };
            return Err(Error::Aros(aros::Error {
                kind: aros::ErrorKind::Native,
                native: native_error.native,
                operation: aros::Operation::LibraryOpen,
            }));
        }
        let mut info = mem::MaybeUninit::<sys::SdkFontInfo>::uninit();
        // SAFETY: the font is open; a font that is not null fills the record.
        let info = unsafe {
            sys::sdk_gfx_font_info(font, info.as_mut_ptr());
            info.assume_init()
        };
        Ok(Font {
            fonts: self,
            font,
            token,
            info,
            _task_affine: PhantomData,
        })
    }

    /// Lists the fonts in memory and in `FONTS:`, one entry for each size.
    ///
    /// The library reads the font directories, which takes a moment the first time.
    ///
    /// # Errors
    ///
    /// Returns [`Error::OutOfMemory`] if there is no memory for the list.
    pub fn available(&self) -> Result<FontList, Error> {
        let library = base(&self.diskfont)?;
        let mut size = 4096usize;
        let mut buffer = Vec::new();
        // Another program can add a font between two calls, so ask again a few times.
        for _ in 0..8 {
            buffer.clear();
            buffer
                .try_reserve_exact(size)
                .map_err(|_| Error::OutOfMemory)?;
            buffer.resize(size, 0u8);
            let bytes = i32::try_from(size).map_err(|_| Error::OutOfMemory)?;
            // SAFETY: the buffer has `bytes` writable bytes.
            let missing = unsafe {
                sys::diskfont::avail_fonts(
                    library,
                    buffer.as_mut_ptr().cast(),
                    bytes,
                    AFF_MEMORY | AFF_DISK,
                )
            };
            match usize::try_from(missing) {
                Ok(0) => return Ok(FontList { buffer }),
                Ok(missing) => size += missing,
                Err(_) => return Err(Error::OutOfMemory),
            }
        }
        Err(Error::OutOfMemory)
    }
}

/// `name` with its ending and a NUL byte.
fn font_name(name: &[u8]) -> Result<[u8; MAX_NAME_BYTES + 1], Error> {
    let ending: &[u8] = if name.len() >= ENDING.len()
        && name[name.len() - ENDING.len()..].eq_ignore_ascii_case(ENDING)
    {
        b""
    } else {
        ENDING
    };
    let length = name.len() + ending.len();
    if name.is_empty() || length > MAX_NAME_BYTES || name.contains(&0) {
        return Err(Error::Invalid);
    }
    let mut buffer = [0; MAX_NAME_BYTES + 1];
    buffer[..name.len()].copy_from_slice(name);
    buffer[name.len()..length].copy_from_slice(ending);
    Ok(buffer)
}

/// An open font. Dropping it closes the font.
#[must_use]
pub struct Font<'f, 'ctx> {
    fonts: &'f Fonts<'ctx>,
    font: *mut c_void,
    token: u64,
    info: sys::SdkFontInfo,
    _task_affine: PhantomData<*mut ()>,
}

impl Font<'_, '_> {
    /// Name of the font with the `.font` ending.
    pub fn name(&self) -> &[u8] {
        if self.info.name.is_null() {
            return b"";
        }
        // SAFETY: the name belongs to the open font.
        unsafe { CStr::from_ptr(self.info.name) }.to_bytes()
    }

    /// Height of a line in pixels.
    pub const fn height(&self) -> u32 {
        self.info.height
    }

    /// Width of a character in pixels, a rough value if the font is proportional.
    /// [`Canvas::text_length`] measures a text.
    pub const fn width(&self) -> u32 {
        self.info.width
    }

    /// Distance in pixels from the top of a character to the line it stands on.
    /// [`Canvas::text`] draws at this line.
    pub const fn baseline(&self) -> u32 {
        self.info.baseline
    }

    /// Whether the characters differ in width.
    pub const fn is_proportional(&self) -> bool {
        self.info.flags & FPF_PROPORTIONAL != 0
    }

    /// Styles the font is designed in.
    pub const fn style(&self) -> Style {
        Style(self.info.style & STYLE_MASK as u8)
    }

    /// Lends `canvas` to `draw` with this font and `style`, and gives it its former
    /// font and style back afterwards.
    ///
    /// The library draws bold, italic and underlined text from the plain font. A
    /// style the font is designed in is not applied a second time.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Graphics`] if the canvas cannot be used and
    /// [`Error::Invalid`] if it has no font. What `draw` returns is the inner value.
    pub fn draw<R>(
        &self,
        canvas: &mut dyn Canvas,
        style: Style,
        draw: impl FnOnce(&mut dyn Canvas) -> R,
    ) -> Result<R, Error> {
        let (library, rastport) = canvas.parts()?;
        // SAFETY: the canvas lends a live rastport.
        let (font, former) = unsafe {
            (
                sys::sdk_gfx_rastport_font(rastport),
                sys::sdk_gfx_rastport_style(rastport),
            )
        };
        if font.is_null() {
            return Err(Error::Invalid);
        }
        // SAFETY: the font stays open while `self` is borrowed, and the canvas has its
        // former font again before this method returns.
        unsafe {
            sys::graphics::set_font(library, rastport, self.font);
            sys::graphics::set_soft_style(library, rastport, u32::from(style.0), STYLE_MASK);
        }
        let result = draw(canvas);
        // SAFETY: the former font was set on this canvas, so it is still open: its
        // owner is the system or an outer `draw`.
        unsafe {
            sys::graphics::set_font(library, rastport, font);
            sys::graphics::set_soft_style(library, rastport, former, STYLE_MASK);
        }
        Ok(result)
    }
}

impl Drop for Font<'_, '_> {
    fn drop(&mut self) {
        let token = mem::replace(&mut self.token, 0);
        let mut native_error = SdkError { kind: 0, native: 0 };
        // SAFETY: the bridge forgets the font first so it is closed once.
        let released =
            unsafe { sys::sdk_object_release(self.fonts.context.key(), token, &mut native_error) };
        if released == 0
            && let Ok(library) = base(&self.fonts.graphics)
        {
            // SAFETY: the library is open and the font is ours alone.
            unsafe { sys::graphics::close_font(library, self.font) };
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::*;

    #[test]
    fn a_name_gets_its_ending_once() {
        let text = |name: &[u8]| {
            let buffer = font_name(name).unwrap();
            let length = buffer.iter().position(|byte| *byte == 0).unwrap();
            buffer[..length].to_vec()
        };
        assert_eq!(text(b"topaz"), b"topaz.font");
        assert_eq!(text(b"Topaz.Font"), b"Topaz.Font");
        assert_eq!(text(&[b'x'; 250]).len(), 255);
        assert!(font_name(&[b'x'; 251]).is_err());
        assert!(font_name(b"").is_err());
        assert!(font_name(b"a\0b").is_err());
    }

    #[test]
    fn a_list_is_read_with_its_names() {
        let mut buffer = vec![0u8; 80];
        buffer[70..80].copy_from_slice(b"one.font\0\0");
        let entry = |offset: usize, height| AvailFonts {
            kind: 1,
            attr: TextAttr {
                name: buffer.as_ptr().wrapping_add(offset).cast(),
                height,
                style: 0x82,
                flags: FPF_PROPORTIONAL,
            },
        };
        let entries_in = [entry(70, 8), entry(4000, 9)];
        buffer[0] = 2;
        for (index, entry) in entries_in.iter().enumerate() {
            // SAFETY: the bytes of a value of 24 bytes.
            unsafe {
                buffer
                    .as_mut_ptr()
                    .add(2 + index * 24)
                    .cast::<AvailFonts>()
                    .write_unaligned(*entry);
            }
        }
        let list = FontList { buffer };
        assert_eq!(list.len(), 2);
        // The second name points outside the buffer.
        let list: Vec<_> = list.iter().collect();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].name(), b"one.font");
        assert_eq!(list[0].height(), 8);
        assert_eq!(list[0].style(), Style::BOLD);
        assert!(list[0].is_proportional() && list[0].is_in_memory());
    }
}
