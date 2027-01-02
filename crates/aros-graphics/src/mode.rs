//! Display modes.

use aros_sys::{self as sys, SdkDisplayMode, SdkError};

use crate::{Error, Graphics};

const NO_MODE: u32 = 0xffff_ffff;

/// A display mode of the system.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DisplayMode {
    /// The number, for `ScreenBuilder::mode` of `aros-intuition`.
    pub id: u32,
    /// Usual width in pixels.
    pub width: u16,
    /// Usual height in pixels.
    pub height: u16,
    /// Largest number of bits per pixel.
    pub depth: u8,
    name: [u8; 36],
}

impl DisplayMode {
    /// The name that the user sees; empty if the mode has none.
    pub fn name(&self) -> &[u8] {
        let end = self.name.iter().position(|byte| *byte == 0);
        &self.name[..end.unwrap_or(self.name.len())]
    }
}

/// The display modes, from [`Graphics::display_modes`].
pub struct DisplayModes<'g, 'ctx> {
    graphics: &'g Graphics<'ctx>,
    previous: Option<u32>,
}

impl Iterator for DisplayModes<'_, '_> {
    type Item = DisplayMode;

    fn next(&mut self) -> Option<DisplayMode> {
        let previous = self.previous?;
        let mut raw = SdkDisplayMode {
            id: 0,
            width: 0,
            height: 0,
            depth: 0,
            name: [0; 36],
        };
        let mut native_error = SdkError { kind: 0, native: 0 };
        let library = self.graphics.raw_base().ok()?;
        // SAFETY: the library is open and the record is writable.
        let found = unsafe {
            sys::sdk_gfx_mode_next(
                self.graphics.context.key(),
                library.cast(),
                previous,
                &mut raw,
                &mut native_error,
            )
        };
        self.previous = (found == 1).then_some(raw.id);
        let side = |value: i32| value.clamp(0, i32::from(u16::MAX)) as u16;
        (found == 1).then(|| DisplayMode {
            id: raw.id,
            width: side(raw.width),
            height: side(raw.height),
            depth: raw.depth.clamp(0, 255) as u8,
            name: raw.name,
        })
    }
}

/// Display modes.
impl<'ctx> Graphics<'ctx> {
    /// Goes through the display modes that can be used now.
    pub fn display_modes(&self) -> DisplayModes<'_, 'ctx> {
        DisplayModes {
            graphics: self,
            previous: Some(NO_MODE),
        }
    }

    /// Returns the number of the mode that comes closest to this size and depth, if there is one.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Invalid`] if the library is no longer valid.
    pub fn best_mode(&self, width: u16, height: u16, depth: u8) -> Result<Option<u32>, Error> {
        let library = self.raw_base()?;
        // SAFETY: the library is open.
        let id = unsafe {
            sys::sdk_gfx_mode_best(library.cast(), width.into(), height.into(), depth.into())
        };
        Ok((id != NO_MODE).then_some(id))
    }
}
