//! Simple requesters: a text and a row of buttons.

use core::{
    ffi::{c_char, c_void},
    ptr,
};

use aros_sys as sys;

use super::{Error, Intuition, Window};

/// Longest text of a [`Requester`] in bytes. A `%` counts twice.
pub const MAX_REQUESTER_TEXT_BYTES: usize = 1023;
/// Longest row of buttons of a [`Requester`] in bytes, with one byte between two buttons. A `%`
/// counts twice.
pub const MAX_REQUESTER_BUTTON_BYTES: usize = 255;
const MAX_REQUESTER_TITLE_BYTES: usize = 127;

/// `struct EasyStruct`.
#[repr(C)]
struct EasyStruct {
    size: u32,
    flags: u32,
    title: *const c_char,
    text: *const c_char,
    gadgets: *const c_char,
}

/// A small window with a text and buttons, which waits until one of them is chosen.
///
/// ```ignore
/// # use aros_intuition::{Intuition, Requester, WindowBuilder};
/// # let intuition = Intuition::open(context).unwrap();
/// # let window = WindowBuilder::new().open(&intuition, None).unwrap();
/// let answer = Requester::new(b"The text has changed.\nSave it?")
///     .title(b"Editor")
///     .buttons(&[b"Save", b"Discard", b"Cancel"])
///     .show(&intuition, Some(&window))
///     .unwrap();
/// if answer == 0 { /* Save */ }
/// ```
///
/// A line feed in the text starts a new line. Left Amiga with V chooses the first button and
/// Left Amiga with B the last one, as everywhere in the system.
#[derive(Clone, Copy, Debug)]
pub struct Requester<'t> {
    title: Option<&'t [u8]>,
    text: &'t [u8],
    buttons: &'t [&'t [u8]],
}

impl<'t> Requester<'t> {
    /// A requester with `text` and one button, `OK`.
    pub const fn new(text: &'t [u8]) -> Self {
        Self {
            title: None,
            text,
            buttons: &[b"OK"],
        }
    }

    /// The title, at most 127 bytes. Without one the requester has the title of the window it
    /// belongs to, or that of the system.
    #[must_use]
    pub const fn title(mut self, title: &'t [u8]) -> Self {
        self.title = Some(title);
        self
    }

    /// The buttons from left to right. By convention the first one agrees and the last one
    /// cancels.
    #[must_use]
    pub const fn buttons(mut self, buttons: &'t [&'t [u8]]) -> Self {
        self.buttons = buttons;
        self
    }

    /// Opens the requester, waits for the choice and returns the place of the button, 0 for the
    /// leftmost one.
    ///
    /// It opens on the screen of `window`, or on the default public screen. The program does
    /// nothing else until then: the events of its windows wait, and Ctrl-C does not end it.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Invalid`] if there is no button, a button is empty or has a `|`, a text
    /// has a NUL byte or is longer than [`MAX_REQUESTER_TEXT_BYTES`] and
    /// [`MAX_REQUESTER_BUTTON_BYTES`] allow, and [`Error::OpenFailed`] if the requester could
    /// not be opened, for example because it does not fit on the screen.
    pub fn show(
        &self,
        intuition: &Intuition<'_>,
        window: Option<&Window<'_, '_>>,
    ) -> Result<usize, Error> {
        let mut title = [0; MAX_REQUESTER_TITLE_BYTES + 1];
        let title = match self.title {
            None => ptr::null(),
            Some(text) => {
                // Only the text and the buttons are format strings.
                if text.len() > MAX_REQUESTER_TITLE_BYTES || text.contains(&0) {
                    return Err(Error::Invalid);
                }
                title[..text.len()].copy_from_slice(text);
                title.as_ptr().cast()
            }
        };
        let mut text = [0; MAX_REQUESTER_TEXT_BYTES + 1];
        append_literal(&mut text, 0, self.text)?;
        let mut gadgets = [0; MAX_REQUESTER_BUTTON_BYTES + 1];
        button_row(&mut gadgets, self.buttons)?;
        let description = EasyStruct {
            size: size_of::<EasyStruct>() as u32,
            flags: 0,
            title,
            text: text.as_ptr().cast(),
            gadgets: gadgets.as_ptr().cast(),
        };
        let library = intuition.base()?;
        let parent = window.map_or(ptr::null_mut(), Window::as_raw);
        // SAFETY: the library is open, the window is null or open, and the texts end with a NUL
        // byte and live until the requester is freed. Neither text has a format directive, so the
        // missing arguments are never read.
        let request = unsafe {
            sys::intuition::build_easy_request_args(
                library,
                parent.cast(),
                (&raw const description).cast_mut().cast::<c_void>(),
                0,
                ptr::null_mut(),
            )
        };
        // 0 is a failure; 1 stands for an alert shown in place of the requester.
        if request as usize <= 1 {
            return Err(Error::OpenFailed);
        }
        let answer = loop {
            // SAFETY: the requester is open; no IDCMP flags are asked for.
            let answer =
                unsafe { sys::intuition::sys_req_handler(library, request, ptr::null_mut(), 1) };
            if answer >= 0 {
                break answer as usize;
            }
        };
        // SAFETY: the requester is ours and is freed once.
        unsafe { sys::intuition::free_sys_request(library, request) };
        Ok(button_index(answer, self.buttons.len()))
    }
}

/// Intuition counts from 1, and the last button is 0.
fn button_index(answer: usize, buttons: usize) -> usize {
    if answer == 0 || answer > buttons {
        buttons - 1
    } else {
        answer - 1
    }
}

/// Writes `text` at `offset` so that the formatter of the library leaves it as it is, and returns
/// the offset after it. The byte after the text stays 0.
fn append_literal(buffer: &mut [u8], mut offset: usize, text: &[u8]) -> Result<usize, Error> {
    for byte in text {
        let count = match byte {
            0 => return Err(Error::Invalid),
            b'%' => 2,
            _ => 1,
        };
        if offset + count >= buffer.len() {
            return Err(Error::Invalid);
        }
        buffer[offset..offset + count].fill(*byte);
        offset += count;
    }
    Ok(offset)
}

fn button_row(buffer: &mut [u8], buttons: &[&[u8]]) -> Result<(), Error> {
    let mut offset = 0;
    for (index, button) in buttons.iter().enumerate() {
        if button.is_empty() || button.contains(&b'|') {
            return Err(Error::Invalid);
        }
        if index > 0 {
            offset = append_literal(buffer, offset, b"|")?;
        }
        offset = append_literal(buffer, offset, button)?;
    }
    if offset == 0 {
        return Err(Error::Invalid);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn texts_are_not_format_strings() {
        let mut buffer = [0; 16];
        assert_eq!(append_literal(&mut buffer, 0, b"50% off"), Ok(8));
        assert_eq!(&buffer[..9], b"50%% off\0");
        let mut buffer = [0; 4];
        assert_eq!(append_literal(&mut buffer, 0, b"abc"), Ok(3));
        assert_eq!(append_literal(&mut buffer, 0, b"abcd"), Err(Error::Invalid));
        assert_eq!(append_literal(&mut buffer, 0, b"ab%"), Err(Error::Invalid));
        assert_eq!(append_literal(&mut buffer, 0, b"a\0"), Err(Error::Invalid));
    }

    #[test]
    fn buttons_are_one_row() {
        let mut buffer = [0; 16];
        assert_eq!(button_row(&mut buffer, &[b"Yes", b"No"]), Ok(()));
        assert_eq!(&buffer[..7], b"Yes|No\0");
        for wrong in [&[][..], &[b"".as_slice()], &[b"a|b"], &[b"Yes", b""]] {
            assert_eq!(button_row(&mut buffer, wrong), Err(Error::Invalid));
        }
    }

    #[test]
    fn the_last_button_is_zero() {
        assert_eq!(button_index(1, 3), 0);
        assert_eq!(button_index(2, 3), 1);
        assert_eq!(button_index(0, 3), 2);
        assert_eq!(button_index(1, 1), 0);
        assert_eq!(button_index(0, 1), 0);
    }
}
