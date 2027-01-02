//! The mouse pointer over a window.

use core::ptr;

use aros_sys as sys;

use crate::{Error, Window, no_error, refusal};

/// Largest width and height of a [`PointerImage`] in points.
pub const MAX_POINTER_SIZE: u8 = 64;

/// An image for the mouse pointer.
///
/// ```ignore
/// # use aros_intuition::{Intuition, Pointer, PointerImage, WindowBuilder};
/// # let intuition = Intuition::open(context).unwrap();
/// # let mut window = WindowBuilder::new().open(&intuition, None).unwrap();
/// let cross = PointerImage::new(5, 5, &[
///     0, 0, 1, 0, 0,
///     0, 0, 1, 0, 0,
///     1, 1, 0, 1, 1,
///     0, 0, 1, 0, 0,
///     0, 0, 1, 0, 0,
/// ]).hot_spot(2, 2);
/// window.set_pointer(Pointer::Image(cross)).unwrap();
/// ```
#[derive(Clone, Copy, Debug)]
pub struct PointerImage<'a> {
    width: u8,
    height: u8,
    points: &'a [u8],
    x: u8,
    y: u8,
}

impl<'a> PointerImage<'a> {
    /// Takes `width` times `height` points row by row. 0 is transparent, 1 to 3 are the colours
    /// that the user has chosen for the pointer.
    pub const fn new(width: u8, height: u8, points: &'a [u8]) -> Self {
        Self {
            width,
            height,
            points,
            x: 0,
            y: 0,
        }
    }

    /// The point that counts as the position of the pointer, by default the upper left one.
    #[must_use]
    pub const fn hot_spot(mut self, x: u8, y: u8) -> Self {
        self.x = x;
        self.y = y;
        self
    }
}

/// What the mouse pointer looks like while the window is active.
#[derive(Clone, Copy, Debug)]
pub enum Pointer<'a> {
    /// The pointer that the user has chosen.
    Default,
    /// The pointer for a program that is busy.
    Busy,
    /// An image of the program.
    Image(PointerImage<'a>),
}

impl Window<'_, '_> {
    /// Changes the mouse pointer for this window. An image is copied.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Invalid`] if the points do not fit the size, one is larger than 3, the
    /// image is empty or larger than [`MAX_POINTER_SIZE`], or the hot spot is outside, and a native
    /// error if Intuition cannot make the pointer. The pointer stays as it was then.
    pub fn set_pointer(&mut self, pointer: Pointer<'_>) -> Result<(), Error> {
        let (what, image) = match pointer {
            Pointer::Default => (0, PointerImage::new(0, 0, b"")),
            Pointer::Busy => (1, PointerImage::new(0, 0, b"")),
            Pointer::Image(image) => {
                let size = usize::from(image.width) * usize::from(image.height);
                if size == 0
                    || image.width > MAX_POINTER_SIZE
                    || image.height > MAX_POINTER_SIZE
                    || image.points.len() != size
                    || image.points.iter().any(|point| *point > 3)
                    || image.x >= image.width
                    || image.y >= image.height
                {
                    return Err(Error::Invalid);
                }
                (2, image)
            }
        };
        let points = if image.points.is_empty() {
            ptr::null()
        } else {
            image.points.as_ptr()
        };
        let mut native_error = no_error();
        // SAFETY: valid key and token; the image has a byte for each point and is copied.
        let set = unsafe {
            sys::sdk_intui_window_pointer(
                self.key(),
                self.token,
                what,
                points,
                i32::from(image.width),
                i32::from(image.height),
                i32::from(image.x),
                i32::from(image.y),
                &mut native_error,
            )
        };
        if set == 0 {
            Ok(())
        } else {
            Err(refusal(native_error))
        }
    }
}
