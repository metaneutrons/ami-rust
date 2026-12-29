#![no_std]
//! Pixel buffers and direct colors for AROS, on `cybergraphics.library`.
//!
//! [`CyberGraphics`] moves whole rectangles of RGB pixels between the memory of
//! the program and anything [`aros_graphics::Canvas`] draws on, a window or a
//! bitmap from [`Graphics::rgb_bitmap`](aros_graphics::Graphics::rgb_bitmap):
//!
//! - [`write`](CyberGraphics::write), [`scale`](CyberGraphics::scale) and
//!   [`blend`](CyberGraphics::blend) draw an [`Image`];
//! - [`read`](CyberGraphics::read) and [`read_into`](CyberGraphics::read_into)
//!   copy pixels back;
//! - [`fill`](CyberGraphics::fill) fills a rectangle with a color, and
//!   [`set_colors`](CyberGraphics::set_colors) lets lines, shapes and text use
//!   colors in place of pens.
//!
//! ```ignore
//! # use aros_cybergraphics::{CyberGraphics, Image, PixelFormat};
//! # use aros_graphics::{Canvas, Graphics};
//! let graphics = Graphics::open(context).map_err(aros_cybergraphics::Error::from)?;
//! let cyber = CyberGraphics::open(context)?;
//! let mut bitmap = graphics.rgb_bitmap(64, 48)?;
//! let mut rastport = bitmap.rastport()?;
//!
//! let red_and_blue = [255, 0, 0, 0, 0, 255];
//! let image = Image::new(&red_and_blue, 2, 1, PixelFormat::Rgb)?;
//! cyber.write(&mut rastport, &image, 10, 10)?;
//! assert_eq!(cyber.read(&rastport, 10, 10, 2, 1, PixelFormat::Rgb)?, red_and_blue);
//! ```
//!
//! # Which canvas works
//!
//! The library draws on bitmaps of the graphics drivers: windows, screens and
//! [`rgb_bitmap`](aros_graphics::Graphics::rgb_bitmap). A bitmap from
//! [`Graphics::bitmap`](aros_graphics::Graphics::bitmap) holds pen numbers in
//! planes, and every call on it returns [`Error::Unsupported`].
//!
//! # Clipping
//!
//! Drawing on a window is clipped to its visible part, and the number that a call
//! returns counts the pixels that were drawn. On a bitmap the rectangle must lie
//! inside, otherwise the call returns [`Error::Invalid`] and draws nothing.

extern crate alloc;

use alloc::vec::Vec;
use core::ffi::c_void;

use aros::{BytePath, Context, Library};
use aros_graphics::Canvas;
use aros_sys as sys;

const LIBRARY_NAME: &[u8] = b"cybergraphics.library";
const MINIMUM_VERSION: u16 = 41;

const CYBRMATTR_BPPIX: usize = 0x8000_0002;
const CYBRMATTR_WIDTH: usize = 0x8000_0005;
const CYBRMATTR_HEIGHT: usize = 0x8000_0006;
const CYBRMATTR_DEPTH: usize = 0x8000_0007;
const CYBRMATTR_ISCYBERGFX: usize = 0x8000_0008;

const RPTAG_PEN_MODE: u32 = 0x8000_0080;
const RPTAG_FG_COLOR: u32 = 0x8000_0081;
const RPTAG_BG_COLOR: u32 = 0x8000_0082;

/// Largest coordinate the library can address, plus one.
const COORDINATE_LIMIT: u32 = 32_768;

/// Errors of this crate.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Opening the library or its handle failed; see the [`aros::Error`].
    Aros(aros::Error),
    /// Preparing the canvas failed; see the [`aros_graphics::Error`].
    Graphics(aros_graphics::Error),
    /// A size, position or buffer length that does not fit.
    Invalid,
    /// The canvas draws into a bitmap of pens that no graphics driver owns.
    Unsupported,
    /// There was no memory for the pixels.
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

/// Order of the bytes of one pixel in memory.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum PixelFormat {
    /// Three bytes: red, green, blue.
    Rgb = 0,
    /// Four bytes: red, green, blue, alpha.
    Rgba = 1,
    /// Four bytes: alpha, red, green, blue.
    Argb = 2,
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

/// A rectangle of pixels in the memory of the program.
#[derive(Clone, Copy, Debug)]
pub struct Image<'a> {
    pixels: &'a [u8],
    width: u16,
    height: u16,
    stride: u16,
    format: PixelFormat,
}

impl<'a> Image<'a> {
    /// Describes `width` by `height` pixels whose rows follow each other without a gap.
    ///
    /// # Errors
    ///
    /// As for [`with_stride`](Self::with_stride).
    pub fn new(
        pixels: &'a [u8],
        width: u16,
        height: u16,
        format: PixelFormat,
    ) -> Result<Self, Error> {
        let stride = usize::from(width) * format.bytes_per_pixel();
        Self::with_stride(pixels, width, height, stride, format)
    }

    /// Describes pixels whose rows start `stride` bytes apart.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Invalid`] if a side is zero, `stride` is smaller than a
    /// row or larger than 65,535, or `pixels` is too short for the last row.
    pub fn with_stride(
        pixels: &'a [u8],
        width: u16,
        height: u16,
        stride: usize,
        format: PixelFormat,
    ) -> Result<Self, Error> {
        let needed = needed_bytes(width, height, stride, format)?;
        if pixels.len() < needed {
            return Err(Error::Invalid);
        }
        Ok(Self {
            pixels,
            width,
            height,
            stride: stride as u16,
            format,
        })
    }

    /// The part of the image that starts at `x`, `y`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Invalid`] if the part is empty or not inside the image.
    pub fn crop(&self, x: u16, y: u16, width: u16, height: u16) -> Result<Self, Error> {
        if u32::from(x) + u32::from(width) > u32::from(self.width)
            || u32::from(y) + u32::from(height) > u32::from(self.height)
            || width == 0
            || height == 0
        {
            return Err(Error::Invalid);
        }
        let start = usize::from(y) * usize::from(self.stride)
            + usize::from(x) * self.format.bytes_per_pixel();
        Self::with_stride(
            &self.pixels[start..],
            width,
            height,
            usize::from(self.stride),
            self.format,
        )
    }

    /// Width in pixels.
    pub const fn width(&self) -> u16 {
        self.width
    }

    /// Height in pixels.
    pub const fn height(&self) -> u16 {
        self.height
    }

    /// Order of the bytes of a pixel.
    pub const fn format(&self) -> PixelFormat {
        self.format
    }

    fn pointer(&self) -> *mut c_void {
        self.pixels.as_ptr().cast_mut().cast()
    }
}

/// Bytes from the first to the last pixel of a rectangle.
fn needed_bytes(
    width: u16,
    height: u16,
    stride: usize,
    format: PixelFormat,
) -> Result<usize, Error> {
    let row = usize::from(width) * format.bytes_per_pixel();
    if width == 0 || height == 0 || stride < row || stride > usize::from(u16::MAX) {
        return Err(Error::Invalid);
    }
    Ok((usize::from(height) - 1) * stride + row)
}

/// What a canvas draws into, from [`CyberGraphics::attributes`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Attributes {
    /// Width of the bitmap in pixels. For a window this is the bitmap of its screen.
    pub width: usize,
    /// Height of the bitmap in pixels.
    pub height: usize,
    /// Bits of color per pixel.
    pub depth: usize,
    /// Bytes a pixel takes in the bitmap.
    pub bytes_per_pixel: usize,
}

/// The open `cybergraphics.library`.
#[must_use]
pub struct CyberGraphics<'ctx> {
    library: Library<'ctx>,
}

/// A canvas that was checked, with a rectangle inside it.
struct Target {
    library: *mut sys::Library,
    rastport: *mut c_void,
}

impl<'ctx> CyberGraphics<'ctx> {
    /// Opens `cybergraphics.library` version 41 or newer.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Aros`] if the library could not be opened.
    pub fn open(context: &'ctx Context) -> Result<Self, Error> {
        let name = BytePath::new(LIBRARY_NAME)?;
        let library = Library::open(context, &name, MINIMUM_VERSION)?;
        Ok(Self { library })
    }

    fn base(&self) -> Result<*mut sys::Library, Error> {
        // SAFETY: the pointer is this open library's base, used immediately by the
        // owner task for its own library API.
        match unsafe { self.library.raw_base() } {
            Some(base) => Ok(base.cast()),
            None => Err(Error::Invalid),
        }
    }

    fn attribute(&self, bitmap: *mut c_void, attribute: usize) -> Result<usize, Error> {
        let library = self.base()?;
        // SAFETY: `library` is the open library and `bitmap` a live bitmap.
        Ok(unsafe { sys::cybergraphics::get_cyber_map_attr(library, bitmap, attribute) })
    }

    fn bitmap(&self, canvas: &dyn Canvas) -> Result<*mut c_void, Error> {
        let (_, rastport) = canvas.parts()?;
        // SAFETY: the canvas lends a live rastport.
        let bitmap = unsafe { sys::sdk_gfx_rastport_bitmap(rastport) };
        if bitmap.is_null() || self.attribute(bitmap, CYBRMATTR_ISCYBERGFX)? == 0 {
            return Err(Error::Unsupported);
        }
        Ok(bitmap)
    }

    fn target(
        &self,
        canvas: &dyn Canvas,
        x: u16,
        y: u16,
        width: u16,
        height: u16,
    ) -> Result<Target, Error> {
        let right = u32::from(x) + u32::from(width);
        let bottom = u32::from(y) + u32::from(height);
        let (max_right, max_bottom) = match canvas.limits() {
            Some((width, height)) => (u32::from(width), u32::from(height)),
            None => (COORDINATE_LIMIT, COORDINATE_LIMIT),
        };
        if width == 0 || height == 0 || right > max_right || bottom > max_bottom {
            return Err(Error::Invalid);
        }
        self.bitmap(canvas)?;
        Ok(Target {
            library: self.base()?,
            rastport: canvas.parts()?.1,
        })
    }

    /// Tells the size and the depth of the bitmap that `canvas` draws into.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Unsupported`] for a bitmap of pens.
    pub fn attributes(&self, canvas: &dyn Canvas) -> Result<Attributes, Error> {
        let bitmap = self.bitmap(canvas)?;
        Ok(Attributes {
            width: self.attribute(bitmap, CYBRMATTR_WIDTH)?,
            height: self.attribute(bitmap, CYBRMATTR_HEIGHT)?,
            depth: self.attribute(bitmap, CYBRMATTR_DEPTH)?,
            bytes_per_pixel: self.attribute(bitmap, CYBRMATTR_BPPIX)?,
        })
    }

    /// Draws `image` with its top left corner at `x`, `y` and returns how many
    /// pixels were drawn. Alpha is not used; see [`blend`](Self::blend).
    ///
    /// # Errors
    ///
    /// Returns [`Error::Invalid`] if the image does not fit into the bitmap and
    /// [`Error::Unsupported`] for a bitmap of pens.
    pub fn write(
        &self,
        canvas: &mut dyn Canvas,
        image: &Image<'_>,
        x: u16,
        y: u16,
    ) -> Result<u32, Error> {
        let target = self.target(canvas, x, y, image.width, image.height)?;
        // SAFETY: the image has `height` rows of `width` pixels `stride` bytes apart,
        // which the call only reads. The rectangle is inside the bitmap or clipped.
        Ok(unsafe {
            sys::cybergraphics::write_pixel_array(
                target.library,
                image.pointer(),
                0,
                0,
                image.stride,
                target.rastport,
                x,
                y,
                image.width,
                image.height,
                image.format as u8,
            )
        })
    }

    /// Draws `image` over what is there, weighted by the alpha of each pixel: 255
    /// replaces a pixel and 0 leaves it. Returns how many pixels were drawn.
    ///
    /// # Errors
    ///
    /// As for [`write`](Self::write), and [`Error::Invalid`] if the image is not
    /// [`PixelFormat::Argb`], the only format the library blends.
    pub fn blend(
        &self,
        canvas: &mut dyn Canvas,
        image: &Image<'_>,
        x: u16,
        y: u16,
    ) -> Result<u32, Error> {
        if image.format != PixelFormat::Argb {
            return Err(Error::Invalid);
        }
        let target = self.target(canvas, x, y, image.width, image.height)?;
        // SAFETY: as in `write`, with four bytes per pixel.
        Ok(unsafe {
            sys::cybergraphics::write_pixel_array_alpha(
                target.library,
                image.pointer(),
                0,
                0,
                image.stride,
                target.rastport,
                x,
                y,
                image.width,
                image.height,
                u32::MAX,
            )
        })
    }

    /// Draws `image` scaled to `width` by `height` pixels and returns how many
    /// pixels were drawn. The library repeats or skips pixels; it does not smooth.
    ///
    /// # Errors
    ///
    /// As for [`write`](Self::write), for the scaled size.
    pub fn scale(
        &self,
        canvas: &mut dyn Canvas,
        image: &Image<'_>,
        x: u16,
        y: u16,
        width: u16,
        height: u16,
    ) -> Result<u32, Error> {
        let target = self.target(canvas, x, y, width, height)?;
        // SAFETY: as in `write`; the destination rectangle was checked.
        let drawn = unsafe {
            sys::cybergraphics::scale_pixel_array(
                target.library,
                image.pointer(),
                image.width,
                image.height,
                image.stride,
                target.rastport,
                x,
                y,
                width,
                height,
                image.format as u8,
            )
        };
        Ok(u32::try_from(drawn).unwrap_or(0))
    }

    /// Fills a rectangle with `color`, given as `0xAARRGGBB`, and returns how many
    /// pixels were drawn.
    ///
    /// # Errors
    ///
    /// As for [`write`](Self::write).
    pub fn fill(
        &self,
        canvas: &mut dyn Canvas,
        x: u16,
        y: u16,
        width: u16,
        height: u16,
        color: u32,
    ) -> Result<u32, Error> {
        let target = self.target(canvas, x, y, width, height)?;
        // SAFETY: the rectangle is inside the bitmap or clipped.
        Ok(unsafe {
            sys::cybergraphics::fill_pixel_array(
                target.library,
                target.rastport,
                x,
                y,
                width,
                height,
                color,
            )
        })
    }

    /// Copies a rectangle of the canvas into `pixels`, row after row without a gap,
    /// and returns how many pixels were copied.
    ///
    /// Pixels of a window that lie outside its visible part are left as they are.
    ///
    /// # Errors
    ///
    /// As for [`write`](Self::write), and [`Error::Invalid`] if `pixels` is too
    /// short or a row is longer than 65,535 bytes.
    #[allow(clippy::too_many_arguments)]
    pub fn read_into(
        &self,
        canvas: &dyn Canvas,
        x: u16,
        y: u16,
        width: u16,
        height: u16,
        format: PixelFormat,
        pixels: &mut [u8],
    ) -> Result<u32, Error> {
        let stride = usize::from(width) * format.bytes_per_pixel();
        if pixels.len() < needed_bytes(width, height, stride, format)? {
            return Err(Error::Invalid);
        }
        let target = self.target(canvas, x, y, width, height)?;
        // SAFETY: `pixels` has room for `height` rows of `stride` bytes and the
        // rectangle is inside the bitmap or clipped.
        Ok(unsafe {
            sys::cybergraphics::read_pixel_array(
                target.library,
                pixels.as_mut_ptr().cast(),
                0,
                0,
                stride as u16,
                target.rastport,
                x,
                y,
                width,
                height,
                format as u8,
            )
        })
    }

    /// Returns a rectangle of the canvas as a new buffer, row after row without a gap.
    ///
    /// Pixels of a window that lie outside its visible part are zero.
    ///
    /// # Errors
    ///
    /// As for [`read_into`](Self::read_into), and [`Error::OutOfMemory`] if there is
    /// no memory for the buffer.
    pub fn read(
        &self,
        canvas: &dyn Canvas,
        x: u16,
        y: u16,
        width: u16,
        height: u16,
        format: PixelFormat,
    ) -> Result<Vec<u8>, Error> {
        let stride = usize::from(width) * format.bytes_per_pixel();
        let length = needed_bytes(width, height, stride, format)?;
        let mut pixels = Vec::new();
        pixels
            .try_reserve_exact(length)
            .map_err(|_| Error::OutOfMemory)?;
        pixels.resize(length, 0);
        self.read_into(canvas, x, y, width, height, format, &mut pixels)?;
        Ok(pixels)
    }

    /// Lets the drawing methods of `canvas` use these colors, given as
    /// `0xAARRGGBB`, in place of the foreground and background pen.
    ///
    /// This holds until [`Canvas::set_pen`] or [`Canvas::set_background_pen`] is
    /// called; then both are pens again.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Unsupported`] for a bitmap of pens.
    pub fn set_colors(
        &self,
        canvas: &mut dyn Canvas,
        foreground: u32,
        background: u32,
    ) -> Result<(), Error> {
        self.bitmap(canvas)?;
        let (graphics, rastport) = canvas.parts()?;
        let tag = |tag, data: u32| sys::TagItem {
            tag,
            data: data as usize,
        };
        let tags = [
            tag(RPTAG_PEN_MODE, 0),
            tag(RPTAG_FG_COLOR, foreground),
            tag(RPTAG_BG_COLOR, background),
            tag(0, 0),
        ];
        // SAFETY: a live rastport on a driver bitmap and a tag list that ends with
        // TAG_DONE; the call copies the values.
        unsafe { sys::graphics::set_rp_attrs_a(graphics, rastport, tags.as_ptr()) };
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn image_needs_every_row_but_no_gap_after_the_last() {
        let pixels = [0u8; 20];
        assert!(Image::with_stride(&pixels, 2, 3, 7, PixelFormat::Rgb).is_ok());
        assert!(Image::with_stride(&pixels[..19], 2, 3, 7, PixelFormat::Rgb).is_err());
        assert!(Image::with_stride(&pixels, 2, 3, 5, PixelFormat::Rgb).is_err());
        assert!(Image::new(&pixels, 0, 3, PixelFormat::Rgb).is_err());
        assert!(Image::new(&pixels, 2, 0, PixelFormat::Rgb).is_err());
        assert!(needed_bytes(16_384, 1, 65_536, PixelFormat::Argb).is_err());
    }

    #[test]
    fn crop_points_at_the_first_pixel_and_stays_inside() {
        let pixels: Vec<u8> = (0..4 * 3 * 4).collect();
        let image = Image::new(&pixels, 4, 3, PixelFormat::Rgba).unwrap();
        let part = image.crop(1, 1, 3, 2).unwrap();
        assert_eq!(part.pixels[0], 16 + 4);
        assert_eq!((part.width(), part.height(), part.stride), (3, 2, 16));
        assert!(image.crop(2, 0, 3, 1).is_err());
        assert!(image.crop(0, 3, 1, 1).is_err());
        assert!(image.crop(u16::MAX, 0, u16::MAX, 1).is_err());
    }
}
