//! Two bitmaps for a screen.

use core::ptr;

use aros_graphics::{BitMap, Graphics, RastPortRef};
use aros_sys as sys;

use crate::{Error, PubScreen, Screen, no_error, refusal};

/// A second bitmap for a [`Screen`], from [`Screen::double_buffer`]: one is shown while the program
/// draws in the other. Dropping it shows the first bitmap again.
pub struct DoubleBuffer<'a, 'ctx> {
    graphics: &'a Graphics<'ctx>,
    screen: &'a Screen<'a, 'ctx>,
}

impl<'ctx> DoubleBuffer<'_, 'ctx> {
    /// The rastport of the bitmap that is not shown. After a [`swap`](Self::swap) it holds the
    /// picture before the last one, so draw everything anew.
    pub fn canvas<'b>(&'b mut self) -> RastPortRef<'b, 'ctx> {
        // SAFETY: valid key and token.
        let rastport = unsafe {
            sys::sdk_intui_screen_back(self.screen.intuition().context.key(), self.screen.token())
        };
        // SAFETY: the rastport lives as long as this value.
        unsafe { RastPortRef::borrow(self.graphics, rastport, &*self) }
    }

    /// Shows what was drawn and waits until the other bitmap is free.
    ///
    /// # Errors
    ///
    /// Returns a native error if Intuition cannot change the bitmap at the moment; the picture
    /// stays and `swap` may be called again.
    pub fn swap(&mut self) -> Result<(), Error> {
        let mut native_error = no_error();
        // SAFETY: valid key and token.
        let swapped = unsafe {
            sys::sdk_intui_screen_swap(
                self.screen.intuition().context.key(),
                self.screen.token(),
                &mut native_error,
            )
        };
        if swapped == 0 {
            Ok(())
        } else {
            Err(refusal(native_error))
        }
    }
}

impl Drop for DoubleBuffer<'_, '_> {
    fn drop(&mut self) {
        // SAFETY: a null base takes the bitmap away; no rastport of it is borrowed any more.
        unsafe {
            sys::sdk_intui_screen_buffers(
                self.screen.intuition().context.key(),
                self.screen.token(),
                ptr::null_mut(),
                ptr::null_mut(),
            )
        };
    }
}

impl<'ctx> Screen<'_, 'ctx> {
    /// Gives the screen a second bitmap, for pictures that change without flicker.
    ///
    /// It is for a program that draws on the whole screen. Windows draw in the bitmap that is
    /// shown at the moment, so use a borderless window without content for the events only. To
    /// draw in a window without flicker, draw in a bitmap from
    /// [`Screen::bitmap`] and copy it.
    ///
    /// # Errors
    ///
    /// Returns a state error if the screen has one already and a native error without memory.
    pub fn double_buffer<'a>(
        &'a self,
        graphics: &'a Graphics<'ctx>,
    ) -> Result<DoubleBuffer<'a, 'ctx>, Error> {
        let mut native_error = no_error();
        // SAFETY: valid key and token; the library is open.
        let made = unsafe {
            sys::sdk_intui_screen_buffers(
                self.intuition().context.key(),
                self.token(),
                graphics.raw_base()?.cast(),
                &mut native_error,
            )
        };
        if made == 0 {
            Ok(DoubleBuffer {
                graphics,
                screen: self,
            })
        } else {
            Err(refusal(native_error))
        }
    }
}

macro_rules! bitmaps {
    ($type:ident, $self:ident => $screen:expr) => {
        /// Bitmaps for the screen.
        impl<'ctx> $type<'_, 'ctx> {
            /// Allocates an off-screen bitmap in the format of the screen, filled with pen 0.
            ///
            /// Pens have the same numbers and colours in both. Draw a picture in it, copy it to a
            /// window with [`Canvas::blit_from`](aros_graphics::Canvas::blit_from), and the user
            /// never sees it half done.
            ///
            /// # Errors
            ///
            /// Returns [`Error::Invalid`] for a size that is zero or too large and
            /// [`Error::Graphics`] without memory.
            pub fn bitmap<'a>(
                &'a $self,
                graphics: &'a Graphics<'ctx>,
                width: u16,
                height: u16,
            ) -> Result<BitMap<'a, 'ctx>, Error> {
                // SAFETY: the screen is open, with its palette, for the whole lifetime `'a`.
                unsafe {
                    let friend = sys::sdk_intui_screen_bitmap($screen);
                    graphics
                        .friend_bitmap(friend, width, height)
                        .map_err(Error::from)
                }
            }
        }
    };
}

bitmaps!(Screen, self => self.as_raw());
bitmaps!(PubScreen, self => self.screen);
