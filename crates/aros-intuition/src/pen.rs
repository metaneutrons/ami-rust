//! Pens by colour.

use core::{marker::PhantomData, mem, ptr};

use aros::Context;
use aros_graphics::Graphics;
use aros_sys as sys;

use crate::{Error, PubScreen, Screen, Window, no_error, refusal};

/// A colour with 8 bits for each part.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Rgb {
    /// Red.
    pub red: u8,
    /// Green.
    pub green: u8,
    /// Blue.
    pub blue: u8,
}

impl Rgb {
    /// Puts a colour together.
    pub const fn new(red: u8, green: u8, blue: u8) -> Self {
        Self { red, green, blue }
    }

    const fn packed(self) -> u32 {
        (self.red as u32) << 16 | (self.green as u32) << 8 | self.blue as u32
    }
}

/// A pen of a screen that the program uses. Dropping it gives it back.
///
/// Get one with `pen` or `exclusive_pen` of [`Window`], [`Screen`] or [`PubScreen`], and pass
/// [`number`](Self::number) to [`Canvas::set_pen`](aros_graphics::Canvas::set_pen). It borrows
/// what it came from, so the screen stays open.
pub struct Pen<'a> {
    context: &'a Context,
    token: u64,
    number: u32,
    _screen: PhantomData<(&'a (), *mut ())>,
}

impl<'a> Pen<'a> {
    fn obtain(
        context: &'a Context,
        graphics: &'a Graphics<'_>,
        screen: *mut core::ffi::c_void,
        colour: Rgb,
        exclusive: bool,
    ) -> Result<Self, Error> {
        let library = graphics.raw_base()?;
        let mut number = 0;
        let mut native_error = no_error();
        // SAFETY: the library is open, and the screen stays open for `'a`.
        let token = unsafe {
            sys::sdk_gfx_pen_obtain(
                context.key(),
                library.cast(),
                screen,
                colour.packed(),
                i32::from(exclusive),
                &mut number,
                &mut native_error,
            )
        };
        if token == 0 {
            return Err(refusal(native_error));
        }
        Ok(Self {
            context,
            token,
            number,
            _screen: PhantomData,
        })
    }

    /// The number of the pen.
    pub const fn number(&self) -> u32 {
        self.number
    }

    /// Changes the colour of a pen from `exclusive_pen`. On a screen with a palette, everything
    /// that was drawn with it changes too; on one with direct colours, only what is drawn from now
    /// on has the new colour.
    ///
    /// # Errors
    ///
    /// Returns a state error for a pen from `pen`, which others may use too.
    pub fn set_color(&mut self, colour: Rgb) -> Result<(), Error> {
        let mut native_error = no_error();
        // SAFETY: the screen is open for as long as this value exists.
        let set = unsafe {
            sys::sdk_gfx_pen_color(
                self.context.key(),
                self.token,
                colour.packed(),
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

impl Drop for Pen<'_> {
    fn drop(&mut self) {
        let token = mem::take(&mut self.token);
        // SAFETY: the screen is open for as long as this value exists.
        unsafe { sys::sdk_gfx_pen_release(self.context.key(), token, ptr::null_mut()) };
    }
}

fn color_of(
    context: &Context,
    graphics: &Graphics<'_>,
    screen: *mut core::ffi::c_void,
    pen: u32,
) -> Result<Rgb, Error> {
    let library = graphics.raw_base()?;
    let mut rgb = 0;
    let mut native_error = no_error();
    // SAFETY: the library and the screen are open.
    let read = unsafe {
        sys::sdk_gfx_color(
            context.key(),
            library.cast(),
            screen,
            pen,
            &mut rgb,
            &mut native_error,
        )
    };
    if read == 0 {
        let [_, red, green, blue] = rgb.to_be_bytes();
        Ok(Rgb { red, green, blue })
    } else {
        Err(refusal(native_error))
    }
}

macro_rules! pens {
    ($type:ident, $self:ident => $screen:expr) => {
        /// Pens by colour.
        impl $type<'_, '_> {
            /// Obtains a pen whose colour comes close to `colour`. Other programs may use the same
            /// one, so its colour stays as it is.
            ///
            /// # Errors
            ///
            /// Returns a native error if the screen has no pens to give.
            pub fn pen<'a>(
                &'a $self,
                graphics: &'a Graphics<'_>,
                colour: Rgb,
            ) -> Result<Pen<'a>, Error> {
                Pen::obtain($self.intuition.context, graphics, $screen, colour, false)
            }

            /// Obtains a pen that only this program uses, with the colour `colour`. Change it with
            /// [`Pen::set_color`].
            ///
            /// # Errors
            ///
            /// Returns a native error if no pen is free.
            pub fn exclusive_pen<'a>(
                &'a $self,
                graphics: &'a Graphics<'_>,
                colour: Rgb,
            ) -> Result<Pen<'a>, Error> {
                Pen::obtain($self.intuition.context, graphics, $screen, colour, true)
            }

            /// Returns the colour of the pen with this number.
            ///
            /// # Errors
            ///
            /// Returns an input error if the screen has no such pen.
            pub fn pen_color(&$self, graphics: &Graphics<'_>, pen: u32) -> Result<Rgb, Error> {
                color_of($self.intuition.context, graphics, $screen, pen)
            }
        }
    };
}

// SAFETY: the window is open.
pens!(Window, self => unsafe { sys::sdk_intui_window_screen(self.as_raw()) });
pens!(Screen, self => self.as_raw());
pens!(PubScreen, self => self.screen);
