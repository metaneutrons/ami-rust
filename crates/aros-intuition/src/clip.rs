//! Drawing in a part of a window.

use core::{
    ops::{Deref, DerefMut},
    ptr,
};

use aros::{BytePath, Library};
use aros_graphics::{Graphics, RastPortRef};
use aros_sys as sys;

use crate::{Error, Window, no_error, refusal};

/// A rectangle of points, with both corners inside.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(C)]
pub struct Rect {
    /// Left edge.
    pub left: i16,
    /// Top edge.
    pub top: i16,
    /// Right edge.
    pub right: i16,
    /// Bottom edge.
    pub bottom: i16,
}

impl Rect {
    /// Takes the corners as [`Canvas::fill_rect`](aros_graphics::Canvas::fill_rect) does.
    pub const fn new(left: i16, top: i16, right: i16, bottom: i16) -> Self {
        Self {
            left,
            top,
            right,
            bottom,
        }
    }
}

/// The rastport of a window with drawing limited to some rectangles, from [`Window::clipped`].
/// Dropping it takes the limit away.
pub struct ClippedRastPort<'a, 'ctx> {
    rastport: RastPortRef<'a, 'ctx>,
    key: u64,
    window: u64,
}

impl<'a, 'ctx> Deref for ClippedRastPort<'a, 'ctx> {
    type Target = RastPortRef<'a, 'ctx>;

    fn deref(&self) -> &Self::Target {
        &self.rastport
    }
}

impl DerefMut for ClippedRastPort<'_, '_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.rastport
    }
}

impl Drop for ClippedRastPort<'_, '_> {
    fn drop(&mut self) {
        // SAFETY: no rectangles are read and the library bases are not used.
        unsafe {
            sys::sdk_intui_window_clip(
                self.key,
                self.window,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null(),
                0,
                ptr::null_mut(),
            )
        };
    }
}

impl<'ctx> Window<'_, 'ctx> {
    /// Returns the rastport of the window with drawing limited to the rectangles; without any,
    /// nothing is drawn. This keeps what the program draws inside the borders, for example.
    ///
    /// It borrows the window mutably, so it has to go before the next event is read and no other
    /// drawing of the window is limited by mistake.
    ///
    /// # Errors
    ///
    /// Returns a native error if there is no memory.
    pub fn clipped<'a>(
        &'a mut self,
        graphics: &'a Graphics<'ctx>,
        rectangles: &[Rect],
    ) -> Result<ClippedRastPort<'a, 'ctx>, Error> {
        let name = BytePath::new(b"layers.library")?;
        let layers = Library::open(self.intuition.context, &name, 39)?;
        // SAFETY: the base is used for this one call; the bridge holds the library itself.
        let Some(layers_base) = (unsafe { layers.raw_base() }) else {
            return Err(Error::Invalid);
        };
        let mut native_error = no_error();
        // SAFETY: the libraries are open, and `Rect` is four 16-bit values.
        let set = unsafe {
            sys::sdk_intui_window_clip(
                self.key(),
                self.token,
                graphics.raw_base()?.cast(),
                layers_base.cast(),
                // An empty slice has a pointer that is not null, which makes an empty region.
                rectangles.as_ptr().cast(),
                rectangles.len(),
                &mut native_error,
            )
        };
        if set != 0 {
            return Err(refusal(native_error));
        }
        let (key, window) = (self.key(), self.token);
        let window_ref: &'a Self = self;
        Ok(ClippedRastPort {
            rastport: window_ref.rastport(graphics),
            key,
            window,
        })
    }
}
