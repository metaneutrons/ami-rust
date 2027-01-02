//! Screens of the program.

use core::{ffi::c_void, marker::PhantomData, mem, ptr};

use aros_sys::{self as sys, SdkScreen, SdkScreenInfo};

use crate::{
    Error, Intuition, MAX_SCREEN_NAME_BYTES, MAX_TITLE_BYTES, gadget::raw_text, no_error, refusal,
};

const MODE_OF_WORKBENCH: u32 = 0xffff_ffff;
const BEHIND: u32 = 1;
const QUIET: u32 = 2;
const AUTO_SCROLL: u32 = 4;

/// The pens that a screen has for the parts of its windows, as numbers for
/// [`Canvas::set_pen`](aros_graphics::Canvas::set_pen).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DrawPens {
    /// Details, such as the text of the title bar.
    pub detail: u32,
    /// Blocks, such as the title bar.
    pub block: u32,
    /// Text on the background.
    pub text: u32,
    /// The light edge of a raised box.
    pub shine: u32,
    /// Its dark edge.
    pub shadow: u32,
    /// The fill of something chosen or active.
    pub fill: u32,
    /// Text on that fill.
    pub fill_text: u32,
    /// The background.
    pub background: u32,
    /// Text that stands out on the background.
    pub highlight_text: u32,
}

/// What there is to know about a screen.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ScreenInfo {
    /// Width in pixels.
    pub width: u16,
    /// Height in pixels.
    pub height: u16,
    /// Bits per pixel: up to 8 for a screen with a palette, more for one with direct colours.
    pub depth: u8,
    /// Height of the title bar.
    pub bar_height: u16,
    /// Height of the font of the screen.
    pub font_height: u16,
    /// Horizontal position of the pointer.
    pub mouse_x: i16,
    /// Vertical position of the pointer.
    pub mouse_y: i16,
    /// The pens for drawing in the style of the system.
    pub pens: DrawPens,
}

impl ScreenInfo {
    pub(crate) fn from_raw(raw: &SdkScreenInfo) -> Self {
        let unsigned = |value: i32| value.clamp(0, i32::from(u16::MAX)) as u16;
        let signed = |value: i32| value.clamp(i32::from(i16::MIN), i32::from(i16::MAX)) as i16;
        let [
            detail,
            block,
            text,
            shine,
            shadow,
            fill,
            fill_text,
            background,
            highlight_text,
        ] = raw.pens.map(u32::from);
        Self {
            width: unsigned(raw.width),
            height: unsigned(raw.height),
            depth: raw.depth.clamp(0, 255) as u8,
            bar_height: unsigned(raw.bar_height),
            font_height: unsigned(raw.font_height),
            mouse_x: signed(raw.mouse_x),
            mouse_y: signed(raw.mouse_y),
            pens: DrawPens {
                detail,
                block,
                text,
                shine,
                shadow,
                fill,
                fill_text,
                background,
                highlight_text,
            },
        }
    }
}

/// Describes a screen to open. What is not set is as on the Workbench screen.
///
/// ```ignore
/// # use aros_intuition::{Intuition, ScreenBuilder, WindowBuilder};
/// # let intuition = Intuition::open(context).unwrap();
/// let screen = ScreenBuilder::new().title(b"Viewer").open(&intuition).unwrap();
/// let info = screen.info().unwrap();
/// let window = WindowBuilder::new()
///     .borderless(true)
///     .drag_bar(false)
///     .depth_gadget(false)
///     .close_gadget(false)
///     .position(0, info.bar_height as i16)
///     .inner_size(info.width, info.height - info.bar_height)
///     .open_on(&screen)
///     .unwrap();
/// ```
#[derive(Clone, Copy, Debug)]
pub struct ScreenBuilder<'t> {
    title: &'t [u8],
    name: &'t [u8],
    size: (u16, u16),
    depth: u8,
    mode: u32,
    flags: u32,
}

impl Default for ScreenBuilder<'_> {
    fn default() -> Self {
        Self::new()
    }
}

impl<'t> ScreenBuilder<'t> {
    /// Starts with a screen like that of Workbench.
    pub const fn new() -> Self {
        Self {
            title: b"",
            name: b"",
            size: (0, 0),
            depth: 0,
            mode: MODE_OF_WORKBENCH,
            flags: 0,
        }
    }

    /// The title, at most 127 bytes.
    #[must_use]
    pub const fn title(mut self, title: &'t [u8]) -> Self {
        self.title = title;
        self
    }

    /// Makes the screen public under this name of at most 63 bytes, so that other programs can
    /// open windows on it.
    #[must_use]
    pub const fn public_name(mut self, name: &'t [u8]) -> Self {
        self.name = name;
        self
    }

    /// The size in pixels. A larger one than the display shows scrolls with the mouse, see
    /// [`auto_scroll`](Self::auto_scroll).
    #[must_use]
    pub const fn size(mut self, width: u16, height: u16) -> Self {
        self.size = (width, height);
        self
    }

    /// The bits per pixel.
    #[must_use]
    pub const fn depth(mut self, depth: u8) -> Self {
        self.depth = depth;
        self
    }

    /// The display mode, a number from [`Graphics::display_modes`](aros_graphics::Graphics::display_modes). If the system does not have it, the
    /// screen gets that of Workbench.
    #[must_use]
    pub const fn mode(mut self, mode: u32) -> Self {
        self.mode = mode;
        self
    }

    /// Opens the screen behind the others.
    #[must_use]
    pub const fn behind(mut self) -> Self {
        self.flags |= BEHIND;
        self
    }

    /// Leaves the title bar out.
    #[must_use]
    pub const fn quiet(mut self) -> Self {
        self.flags |= QUIET;
        self
    }

    /// Lets the screen scroll when the pointer comes to the edge of the display.
    #[must_use]
    pub const fn auto_scroll(mut self) -> Self {
        self.flags |= AUTO_SCROLL;
        self
    }

    /// Opens the screen.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Invalid`] for a text that is too long or has a NUL byte, and a native error
    /// with the code of Intuition: 1 no such display, 2 no such chips, 3 and 4 no memory, 5 the
    /// public name is taken.
    pub fn open<'i, 'ctx>(
        &self,
        intuition: &'i Intuition<'ctx>,
    ) -> Result<Screen<'i, 'ctx>, Error> {
        if self.title.len() > MAX_TITLE_BYTES
            || self.title.contains(&0)
            || self.name.len() > MAX_SCREEN_NAME_BYTES
            || self.name.contains(&0)
        {
            return Err(Error::Invalid);
        }
        let description = SdkScreen {
            width: i32::from(self.size.0),
            height: i32::from(self.size.1),
            depth: i32::from(self.depth),
            mode: self.mode,
            flags: self.flags,
            title: raw_text(self.title),
            name: raw_text(self.name),
        };
        let mut screen = ptr::null_mut();
        let mut native_error = no_error();
        let library = intuition.base()?;
        // SAFETY: the library is open, and the texts live through the call, which copies them.
        let token = unsafe {
            sys::sdk_intui_own_screen_open(
                intuition.context.key(),
                library.cast(),
                &description,
                &mut screen,
                &mut native_error,
            )
        };
        if token == 0 {
            return Err(refusal(native_error));
        }
        Ok(Screen {
            intuition,
            token,
            screen,
            _task_affine: PhantomData,
        })
    }
}

/// A screen of this program. Dropping it closes it.
///
/// Open windows on it with [`WindowBuilder::open_on`](crate::WindowBuilder::open_on); they borrow
/// it, so they close first. A public screen cannot close while another program has a window on
/// it. When such a screen is dropped, it stays until the end of the program, which waits for
/// those windows. Use [`try_close`](Self::try_close) to tell the user.
pub struct Screen<'i, 'ctx> {
    pub(crate) intuition: &'i Intuition<'ctx>,
    token: u64,
    screen: *mut c_void,
    _task_affine: PhantomData<*mut ()>,
}

impl<'i, 'ctx> Screen<'i, 'ctx> {
    pub(crate) const fn intuition(&self) -> &'i Intuition<'ctx> {
        self.intuition
    }

    pub(crate) const fn token(&self) -> u64 {
        self.token
    }

    /// Returns the native `struct Screen *`, for other safe wrappers. It is valid while the
    /// screen is open.
    pub const fn as_raw(&self) -> *mut c_void {
        self.screen
    }

    /// Returns what there is to know about the screen.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Aros`] if the bridge no longer knows the screen.
    pub fn info(&self) -> Result<ScreenInfo, Error> {
        let mut raw = SdkScreenInfo::default();
        let mut native_error = no_error();
        // SAFETY: valid key, token and writable record.
        let read = unsafe {
            sys::sdk_intui_own_screen_info(
                self.intuition.context.key(),
                self.token,
                &mut raw,
                &mut native_error,
            )
        };
        if read == 0 {
            Ok(ScreenInfo::from_raw(&raw))
        } else {
            Err(refusal(native_error))
        }
    }

    /// Brings the screen in front of the others.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Invalid`] if the library is no longer valid.
    pub fn to_front(&self) -> Result<(), Error> {
        // SAFETY: valid library base and screen.
        unsafe { sys::intuition::screen_to_front(self.intuition.base()?, self.screen) };
        Ok(())
    }

    /// Puts the screen behind the others.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Invalid`] if the library is no longer valid.
    pub fn to_back(&self) -> Result<(), Error> {
        // SAFETY: valid library base and screen.
        unsafe { sys::intuition::screen_to_back(self.intuition.base()?, self.screen) };
        Ok(())
    }

    /// Closes the screen, or gives it back if a window is still open on it.
    ///
    /// # Errors
    ///
    /// Returns the screen, still open.
    pub fn try_close(mut self) -> Result<(), Self> {
        if self.close_now() { Ok(()) } else { Err(self) }
    }

    fn close_now(&mut self) -> bool {
        if self.token == 0 {
            return true;
        }
        let mut native_error = no_error();
        // SAFETY: the bridge closes the screen it recorded, or keeps it.
        let closed = unsafe {
            sys::sdk_intui_own_screen_close(
                self.intuition.context.key(),
                self.token,
                &mut native_error,
            )
        };
        if closed == 0 {
            self.token = 0;
        }
        closed == 0
    }
}

impl Drop for Screen<'_, '_> {
    fn drop(&mut self) {
        if !self.close_now() {
            // The bridge closes it at the end of the program.
            mem::take(&mut self.token);
        }
    }
}

mod sealed {
    pub trait Sealed {}
}

/// A screen of this program or a locked public screen, for functions that take both.
///
/// The trait is sealed.
pub trait AnyScreen: sealed::Sealed {
    #[doc(hidden)]
    fn pointer(&self) -> *mut c_void;
}

impl sealed::Sealed for Screen<'_, '_> {}

impl AnyScreen for Screen<'_, '_> {
    fn pointer(&self) -> *mut c_void {
        self.screen
    }
}

impl sealed::Sealed for crate::PubScreen<'_, '_> {}

impl AnyScreen for crate::PubScreen<'_, '_> {
    fn pointer(&self) -> *mut c_void {
        self.screen
    }
}
