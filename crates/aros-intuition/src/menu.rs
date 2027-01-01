//! Menus of a window.

use core::{marker::PhantomData, ptr};

use aros_sys::{self as sys, SdkMenuLine};

use crate::{Error, Window, gadget::raw_text, no_error, refusal};

const DISABLED: u8 = 1;
const CHECKABLE: u8 = 2;
const CHECKED: u8 = 4;
const BAR: u8 = 8;

/// A line of the menus for [`Window::set_menus`].
///
/// The lines follow each other as they are seen: a menu, then its entries, each with the entries
/// of its submenu, then the next menu.
///
/// ```ignore
/// # use aros_intuition::{Event, Intuition, MenuLine, WindowBuilder};
/// # let intuition = Intuition::open(context).unwrap();
/// # let mut window = WindowBuilder::new().open(&intuition, None).unwrap();
/// const OPEN: u32 = 1;
/// const GRID: u32 = 2;
/// const QUIT: u32 = 3;
/// window.set_menus(&[
///     MenuLine::menu(0, b"Project"),
///     MenuLine::item(OPEN, b"Open...").key(b'O'),
///     MenuLine::item(GRID, b"Show grid").checked(true),
///     MenuLine::bar(),
///     MenuLine::item(QUIT, b"Quit").key(b'Q'),
/// ]).unwrap();
/// while window.wait_event().unwrap() != (Event::Menu { id: QUIT, checked: false }) {}
/// ```
#[repr(transparent)]
#[derive(Clone, Copy, Debug)]
pub struct MenuLine<'t> {
    raw: SdkMenuLine,
    _text: PhantomData<&'t [u8]>,
}

impl<'t> MenuLine<'t> {
    const fn new(kind: u8, id: u32, text: &'t [u8]) -> Self {
        Self {
            raw: SdkMenuLine {
                kind,
                flags: 0,
                key: 0,
                id,
                exclude: 0,
                text: raw_text(text),
            },
            _text: PhantomData,
        }
    }

    /// Starts a menu with this title. The number is for [`Window::set_menu_enabled`] only.
    pub const fn menu(id: u32, title: &'t [u8]) -> Self {
        Self::new(1, id, title)
    }

    /// An entry of the menu. [`Event::Menu`](crate::Event::Menu) reports the number.
    pub const fn item(id: u32, text: &'t [u8]) -> Self {
        Self::new(2, id, text)
    }

    /// An entry of the submenu of the last [`item`](Self::item). The item itself can no longer
    /// be chosen then.
    pub const fn sub_item(id: u32, text: &'t [u8]) -> Self {
        Self::new(3, id, text)
    }

    /// A line between entries.
    pub const fn bar() -> Self {
        let mut line = Self::new(2, 0, b"");
        line.raw.flags = BAR;
        line
    }

    /// The character that chooses the entry together with the right Amiga key.
    #[must_use]
    pub const fn key(mut self, character: u8) -> Self {
        self.raw.key = character;
        self
    }

    /// Gives the entry a check mark that each choice turns on or off. This is its state at the
    /// start.
    #[must_use]
    pub const fn checked(mut self, on: bool) -> Self {
        self.raw.flags |= CHECKABLE | if on { CHECKED } else { 0 };
        self
    }

    /// Makes the entry one of a group of which one has the check mark. Bit 0 of `others` is the
    /// first entry of the same menu or submenu, bars included; the entries named there lose the
    /// mark when this one is chosen. Use it with [`checked`](Self::checked) for each of them.
    #[must_use]
    pub const fn excludes(mut self, others: u32) -> Self {
        self.raw.exclude = others;
        self
    }

    /// Shows the menu or entry greyed out, so that it cannot be chosen.
    #[must_use]
    pub const fn disabled(mut self) -> Self {
        self.raw.flags |= DISABLED;
        self
    }
}

/// Menus. They are made by `gadtools.library` and belong to the window.
impl Window<'_, '_> {
    /// Gives the window menus, instead of those it has.
    ///
    /// The user opens them with the right mouse button. Choosing an entry gives an
    /// [`Event::Menu`](crate::Event::Menu), whatever event classes the window asked for. While
    /// there are menus, the right button is no [`Event::MouseButton`](crate::Event::MouseButton).
    /// All texts are copied.
    ///
    /// # Errors
    ///
    /// Returns an input error if the first line is no menu or a text has a NUL byte, and a native
    /// error if GadTools cannot make the menus. The window keeps its old menus then.
    pub fn set_menus(&mut self, lines: &[MenuLine<'_>]) -> Result<(), Error> {
        if lines.is_empty() {
            return self.clear_menus();
        }
        let mut native_error = no_error();
        let set = self.with_gadtools(|base| {
            // SAFETY: `MenuLine` has the layout of the native record, and its text lives through the
            // call, which copies it.
            unsafe {
                sys::sdk_intui_window_menus(
                    self.key(),
                    self.token,
                    base,
                    lines.as_ptr().cast(),
                    lines.len(),
                    &mut native_error,
                )
            }
        })?;
        if set == 0 {
            Ok(())
        } else {
            Err(refusal(native_error))
        }
    }

    /// Takes the menus away.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Aros`] if the bridge no longer knows the window.
    pub fn clear_menus(&mut self) -> Result<(), Error> {
        let mut native_error = no_error();
        // SAFETY: no lines are read, and the base is not used.
        let set = unsafe {
            sys::sdk_intui_window_menus(
                self.key(),
                self.token,
                ptr::null_mut(),
                ptr::null(),
                0,
                &mut native_error,
            )
        };
        if set == 0 {
            Ok(())
        } else {
            Err(refusal(native_error))
        }
    }

    fn change_menu(&self, id: u32, what: i32, on: bool) -> Result<bool, Error> {
        let mut native_error = no_error();
        // SAFETY: valid key and token.
        let before = unsafe {
            sys::sdk_intui_menu_change(
                self.key(),
                self.token,
                id,
                what,
                i32::from(on),
                &mut native_error,
            )
        };
        if before < 0 {
            Err(refusal(native_error))
        } else {
            Ok(before == 1)
        }
    }

    /// Lets a menu or an entry be chosen, or greys it out.
    ///
    /// # Errors
    ///
    /// Returns an input error if nothing has this number and a state error without menus.
    pub fn set_menu_enabled(&mut self, id: u32, enabled: bool) -> Result<(), Error> {
        self.change_menu(id, 0, enabled).map(|_| ())
    }

    /// Sets or removes the check mark of an entry.
    ///
    /// # Errors
    ///
    /// Returns an input error if no entry with a check mark has this number.
    pub fn set_menu_checked(&mut self, id: u32, checked: bool) -> Result<(), Error> {
        self.change_menu(id, 1, checked).map(|_| ())
    }

    /// Whether the entry has its check mark.
    ///
    /// # Errors
    ///
    /// Returns an input error if no entry with a check mark has this number.
    pub fn is_menu_checked(&self, id: u32) -> Result<bool, Error> {
        self.change_menu(id, 2, false)
    }
}
