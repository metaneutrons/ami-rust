//! Gadgets of GadTools in a window.

use core::{marker::PhantomData, ptr};

use aros::{BytePath, Library};
use aros_sys::{self as sys, SdkGadget, SdkText};

use crate::{Error, Window, no_error, refusal};

/// Longest content of a string gadget in bytes.
pub const MAX_STRING_BYTES: u16 = 4095;

const BUTTON: i32 = 0;
const CHECK_BOX: i32 = 1;
const CYCLE: i32 = 2;
const RADIO: i32 = 3;
const LIST: i32 = 4;
const STRING: i32 = 5;
const INTEGER: i32 = 6;
const SLIDER: i32 = 7;
const SCROLLER: i32 = 8;
const TEXT: i32 = 9;

const DISABLED: u32 = 1;
const READ_ONLY: u32 = 2;
const VERTICAL: u32 = 4;
const PLACE_SHIFT: u32 = 4;

const VALUE: i32 = 0;
const ENABLED: i32 = 1;
const CONTENT: i32 = 2;
const ITEMS: i32 = 3;
const TYPING: i32 = 4;
const RANGE: i32 = 5;

pub(crate) const fn raw_text(text: &[u8]) -> SdkText {
    SdkText {
        text: text.as_ptr(),
        length: text.len(),
    }
}

/// A choice of a cycle, radio or list gadget.
#[repr(transparent)]
#[derive(Clone, Copy, Debug)]
pub struct Text<'t> {
    raw: SdkText,
    _text: PhantomData<&'t [u8]>,
}

impl<'t> Text<'t> {
    /// Takes the text, at most 4096 bytes without a NUL byte.
    pub const fn new(text: &'t [u8]) -> Self {
        Self {
            raw: raw_text(text),
            _text: PhantomData,
        }
    }
}

/// Where the label of a gadget is.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LabelPlace {
    /// Left of the gadget; the usual place for most kinds.
    Left,
    /// Right of it.
    Right,
    /// Above it; the usual place for a list.
    Above,
    /// Below it.
    Below,
}

/// Describes a gadget for [`Window::set_gadgets`].
///
/// The position counts from the inside of the borders of the window, so it is the same on every
/// system. The label of a gadget is outside of its box, except for a button. Everything is in the
/// font of the screen.
#[repr(transparent)]
#[derive(Clone, Copy, Debug)]
pub struct Gadget<'t> {
    raw: SdkGadget,
    _texts: PhantomData<&'t [u8]>,
}

impl<'t> Gadget<'t> {
    const fn new(kind: i32, id: u32, label: &'t [u8]) -> Self {
        Self {
            raw: SdkGadget {
                kind,
                left: 0,
                top: 0,
                width: 0,
                height: 0,
                id,
                flags: 0,
                value: 0,
                minimum: 0,
                maximum: 0,
                visible: 0,
                label: raw_text(label),
                text: raw_text(b""),
                items: ptr::null(),
                item_count: 0,
            },
            _texts: PhantomData,
        }
    }

    const fn with_items(mut self, items: &'t [Text<'t>]) -> Self {
        // `Text` has the layout of the native record.
        self.raw.items = items.as_ptr().cast();
        self.raw.item_count = items.len();
        self
    }

    /// A button with the label on it.
    pub const fn button(id: u32, label: &'t [u8]) -> Self {
        Self::new(BUTTON, id, label)
    }

    /// A box that is checked or not.
    pub const fn check_box(id: u32, label: &'t [u8], checked: bool) -> Self {
        Self::new(CHECK_BOX, id, label).with_value(checked as i32)
    }

    /// A button that shows one of the choices and goes to the next one with each click.
    pub const fn cycle(id: u32, label: &'t [u8], choices: &'t [Text<'t>], active: u16) -> Self {
        Self::new(CYCLE, id, label)
            .with_items(choices)
            .with_value(active as i32)
    }

    /// One round button for each choice, of which one is chosen. The height of the box is that of
    /// one button; the others follow below.
    pub const fn radio(id: u32, label: &'t [u8], choices: &'t [Text<'t>], active: u16) -> Self {
        Self::new(RADIO, id, label)
            .with_items(choices)
            .with_value(active as i32)
    }

    /// A list with a scroller, in which one line can be chosen.
    pub const fn list(
        id: u32,
        label: &'t [u8],
        lines: &'t [Text<'t>],
        selected: Option<u16>,
    ) -> Self {
        Self::new(LIST, id, label)
            .with_items(lines)
            .with_value(match selected {
                Some(line) => line as i32,
                None => -1,
            })
    }

    /// A field for a line of text of at most `limit` bytes, up to [`MAX_STRING_BYTES`]. It reports
    /// the end of typing (the Return key); read the text with [`Window::gadget_text`].
    pub const fn string(id: u32, label: &'t [u8], content: &'t [u8], limit: u16) -> Self {
        let mut gadget = Self::new(STRING, id, label);
        gadget.raw.text = raw_text(content);
        gadget.raw.maximum = limit as i32;
        gadget
    }

    /// A field for a whole number. It reports the end of typing.
    pub const fn integer(id: u32, label: &'t [u8], number: i32) -> Self {
        Self::new(INTEGER, id, label).with_value(number)
    }

    /// A knob for a number from `minimum` to `maximum`. It reports each change.
    pub const fn slider(id: u32, label: &'t [u8], minimum: i16, maximum: i16, value: i16) -> Self {
        let mut gadget = Self::new(SLIDER, id, label).with_value(value as i32);
        gadget.raw.minimum = minimum as i32;
        gadget.raw.maximum = maximum as i32;
        gadget
    }

    /// A bar with arrows for a part of something longer: `total` lines, of which `visible` are
    /// seen, from line `top` on. It reports each change of `top`.
    pub const fn scroller(id: u32, label: &'t [u8], total: u16, visible: u16, top: u16) -> Self {
        let mut gadget = Self::new(SCROLLER, id, label).with_value(top as i32);
        gadget.raw.maximum = total as i32;
        gadget.raw.visible = visible as i32;
        gadget
    }

    /// A framed text that only the program changes, with [`Window::set_gadget_text`].
    pub const fn text(id: u32, label: &'t [u8], content: &'t [u8]) -> Self {
        let mut gadget = Self::new(TEXT, id, label);
        gadget.raw.text = raw_text(content);
        gadget
    }

    const fn with_value(mut self, value: i32) -> Self {
        self.raw.value = value;
        self
    }

    /// The place inside the borders of the window and the size. Every gadget needs one.
    #[must_use]
    pub const fn area(mut self, left: i16, top: i16, width: u16, height: u16) -> Self {
        self.raw.left = left as i32;
        self.raw.top = top as i32;
        self.raw.width = width as i32;
        self.raw.height = height as i32;
        self
    }

    /// The place of the label.
    #[must_use]
    pub const fn label_place(mut self, place: LabelPlace) -> Self {
        let place = match place {
            LabelPlace::Left => 1,
            LabelPlace::Right => 2,
            LabelPlace::Above => 3,
            LabelPlace::Below => 4,
        };
        self.raw.flags = self.raw.flags & !(7 << PLACE_SHIFT) | place << PLACE_SHIFT;
        self
    }

    /// Shows the gadget greyed out, so that it cannot be used.
    #[must_use]
    pub const fn disabled(mut self) -> Self {
        self.raw.flags |= DISABLED;
        self
    }

    /// Makes a list in which nothing can be chosen.
    #[must_use]
    pub const fn read_only(mut self) -> Self {
        self.raw.flags |= READ_ONLY;
        self
    }

    /// Makes a slider or scroller stand upright.
    #[must_use]
    pub const fn vertical(mut self) -> Self {
        self.raw.flags |= VERTICAL;
        self
    }
}

/// Gadgets. They are those of `gadtools.library` and belong to the window.
impl Window<'_, '_> {
    /// Opens the library for one call; the bridge holds it for as long as it is needed.
    pub(crate) fn with_gadtools(
        &self,
        call: impl FnOnce(*mut core::ffi::c_void) -> core::ffi::c_int,
    ) -> Result<core::ffi::c_int, Error> {
        let name = BytePath::new(b"gadtools.library")?;
        let library = Library::open(self.intuition.context, &name, 39)?;
        // SAFETY: the base is used for this one call, while the library is open.
        match unsafe { library.raw_base() } {
            Some(base) => Ok(call(base.cast())),
            None => Err(Error::Invalid),
        }
    }

    /// Gives the window gadgets, instead of those it has, and draws them.
    ///
    /// Using one gives an [`Event::Gadget`](crate::Event::Gadget) with its number, whatever
    /// event classes the window asked for. What the old gadgets drew stays until the program
    /// draws over it. All texts are copied.
    ///
    /// # Errors
    ///
    /// Returns an input error for a gadget without an area, a text with a NUL byte or of more
    /// than 4096 bytes, or a value outside of its range; its native code is the place of the gadget
    /// in the slice. Returns a native error if GadTools cannot make them. The window keeps its
    /// old gadgets then.
    pub fn set_gadgets(&mut self, gadgets: &[Gadget<'_>]) -> Result<(), Error> {
        if gadgets.is_empty() {
            return self.clear_gadgets();
        }
        let mut native_error = no_error();
        let set = self.with_gadtools(|base| {
            // SAFETY: `Gadget` has the layout of the native record, and its texts live through the
            // call, which copies them.
            unsafe {
                sys::sdk_intui_window_gadgets(
                    self.key(),
                    self.token,
                    base,
                    gadgets.as_ptr().cast(),
                    gadgets.len(),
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

    /// Takes the gadgets away. What they drew stays until the program draws over it.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Aros`] if the bridge no longer knows the window.
    pub fn clear_gadgets(&mut self) -> Result<(), Error> {
        let mut native_error = no_error();
        // SAFETY: no gadgets are read, and the base is not used.
        let set = unsafe {
            sys::sdk_intui_window_gadgets(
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

    /// The value of the gadget, as [`Event::Gadget`](crate::Event::Gadget) has it. A list
    /// without a choice has -1.
    ///
    /// # Errors
    ///
    /// Returns an input error if there is no gadget with this number.
    pub fn gadget_value(&self, id: u32) -> Result<i32, Error> {
        let mut value = 0;
        let mut native_error = no_error();
        // SAFETY: valid key and token, writable value.
        let read = unsafe {
            sys::sdk_intui_gadget_value(self.key(), self.token, id, &mut value, &mut native_error)
        };
        if read == 0 {
            Ok(value)
        } else {
            Err(refusal(native_error))
        }
    }

    /// Copies the content of a string gadget and returns its length. This is what the user sees,
    /// also before the end of typing.
    ///
    /// # Errors
    ///
    /// Returns an input error for another kind of gadget, and a limit error with the length if
    /// the content does not fit.
    pub fn gadget_text(&self, id: u32, text: &mut [u8]) -> Result<usize, Error> {
        let mut length = 0;
        let mut native_error = no_error();
        // SAFETY: valid key and token, a writable buffer and length.
        let read = unsafe {
            sys::sdk_intui_gadget_text(
                self.key(),
                self.token,
                id,
                text.as_mut_ptr(),
                text.len(),
                &mut length,
                &mut native_error,
            )
        };
        if read == 0 {
            Ok(length)
        } else {
            Err(refusal(native_error))
        }
    }

    fn change_gadget(&mut self, id: u32, what: i32, change: &Gadget<'_>) -> Result<(), Error> {
        let mut native_error = no_error();
        // SAFETY: valid key and token; the texts of `change` live through the call, which copies
        // them.
        let set = unsafe {
            sys::sdk_intui_gadget_set(
                self.key(),
                self.token,
                id,
                what,
                &change.raw,
                &mut native_error,
            )
        };
        if set == 0 {
            Ok(())
        } else {
            Err(refusal(native_error))
        }
    }

    /// Changes the value of a gadget. No event comes of it. -1 takes the choice of a list away.
    ///
    /// # Errors
    ///
    /// Returns an input error for a gadget without a value and for a value outside of its range.
    pub fn set_gadget_value(&mut self, id: u32, value: i32) -> Result<(), Error> {
        self.change_gadget(id, VALUE, &Gadget::new(0, 0, b"").with_value(value))
    }

    /// Lets the gadget be used, or greys it out.
    ///
    /// # Errors
    ///
    /// Returns an input error if there is no gadget with this number.
    pub fn set_gadget_enabled(&mut self, id: u32, enabled: bool) -> Result<(), Error> {
        self.change_gadget(
            id,
            ENABLED,
            &Gadget::new(0, 0, b"").with_value(i32::from(enabled)),
        )
    }

    /// Changes the content of a string or text gadget.
    ///
    /// # Errors
    ///
    /// Returns an input error for another kind of gadget or a NUL byte, and a limit error if a
    /// string gadget has no room for it.
    pub fn set_gadget_text(&mut self, id: u32, text: &[u8]) -> Result<(), Error> {
        self.change_gadget(id, CONTENT, &Gadget::text(0, b"", text))
    }

    /// Changes the lines of a list and the choice.
    ///
    /// # Errors
    ///
    /// Returns an input error for another kind of gadget or a text with a NUL byte.
    pub fn set_gadget_lines(
        &mut self,
        id: u32,
        lines: &[Text<'_>],
        selected: Option<u16>,
    ) -> Result<(), Error> {
        self.change_gadget(id, ITEMS, &Gadget::list(0, b"", lines, selected))
    }

    /// Changes the range and value of a slider.
    ///
    /// # Errors
    ///
    /// Returns an input error for another kind of gadget or a value outside of the range.
    pub fn set_slider_range(
        &mut self,
        id: u32,
        minimum: i16,
        maximum: i16,
        value: i16,
    ) -> Result<(), Error> {
        self.change_gadget(id, RANGE, &Gadget::slider(0, b"", minimum, maximum, value))
    }

    /// Changes what a scroller stands for.
    ///
    /// # Errors
    ///
    /// Returns an input error for another kind of gadget or if nothing is visible.
    pub fn set_scroller_range(
        &mut self,
        id: u32,
        total: u16,
        visible: u16,
        top: u16,
    ) -> Result<(), Error> {
        self.change_gadget(id, RANGE, &Gadget::scroller(0, b"", total, visible, top))
    }

    /// Puts the cursor into a string or integer gadget, as a click does. The window must be
    /// active.
    ///
    /// # Errors
    ///
    /// Returns an input error for another kind of gadget and a native error if Intuition refuses.
    pub fn activate_gadget(&mut self, id: u32) -> Result<(), Error> {
        self.change_gadget(id, TYPING, &Gadget::new(0, 0, b""))
    }
}
