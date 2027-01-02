//! Classes that are not part of MUI itself but come with AROS, in `SYS:Classes/Zune` (since
//! 0.7.0).
//!
//! An object of these classes is created like any other. [`Error::ObjectCreation`] says that the
//! class is not installed.
use crate::{
    Attribute, BuildAttribute, Class, Error, GetAttribute, IsA, Object, SetAttribute, attribute,
    class::{
        self, ApplicationParent, Attachment, GroupParent, NoParent, ParentSupport, WindowParent,
    },
    classes::{Area, Balance, Group, Notify, String, Window},
    value,
};
use alloc::vec::Vec;
use aros::{BytePath, Library};
use core::ffi::{CStr, c_char};

macro_rules! class {
    ($(#[$doc:meta])* $name:ident, $id:literal, $role:ty, [$($parent:ty),*]) => {
        $(#[$doc])*
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        pub struct $name;
        impl class::sealed::Class for $name {}
        impl Class for $name {
            const ID: &'static CStr = $id;
            type ParentRole = $role;
        }
        $(impl IsA<$parent> for $name {})*
    };
}

macro_rules! child {
    ($($name:ident),*) => {
        $(impl ParentSupport<$name> for GroupParent {
            const ATTACHMENT: Attachment = Attachment::GroupChild;
        }
        impl ParentSupport<$name> for WindowParent {
            const ATTACHMENT: Attachment = Attachment::WindowRoot;
        })*
    };
}
child!(
    NList,
    NListview,
    TextEditor,
    BetterString,
    Busy,
    Lamp,
    HotkeyString,
    NBalance,
    Calendar
);
impl ParentSupport<Aboutbox> for ApplicationParent {
    const ATTACHMENT: Attachment = Attachment::ApplicationWindow;
}

macro_rules! attribute {
    ($(#[$doc:meta])* $name:ident, $class:ty, $id:literal, $value:ty, $($capability:ident)*) => {
        $(#[$doc])*
        #[derive(Clone, Copy, Debug)]
        pub struct $name;
        impl<C: Class + IsA<$class>> attribute::sealed::Attribute<C> for $name {}
        impl<C: Class + IsA<$class>> Attribute<C> for $name {
            type Value = $value;
            const ID: u32 = $id;
        }
        $(attribute!(@$capability $name, $class);)*
    };
    (@build $name:ident, $class:ty) => {
        impl<C: Class + IsA<$class>> attribute::sealed::Build<C> for $name {}
        impl<C: Class + IsA<$class>> BuildAttribute<C> for $name {}
    };
    (@set $name:ident, $class:ty) => {
        impl<C: Class + IsA<$class>> attribute::sealed::Set<C> for $name {}
        impl<C: Class + IsA<$class>> SetAttribute<C> for $name {}
    };
    (@get $name:ident, $class:ty) => {
        impl<C: Class + IsA<$class>> attribute::sealed::Get<C> for $name {}
        impl<C: Class + IsA<$class>> GetAttribute<C> for $name {}
    };
}

class!(
    /// The list of NList without a scroll bar. [`Scope::nlist`](crate::Scope::nlist) creates a
    /// list with typed lines.
    NList, c"NList.mcc", NoParent, [Area, Notify]
);
class!(
    /// The frame and scroll bars around an [`NList`].
    NListview, c"NListview.mcc", NoParent, [Group, Area, Notify]
);
class!(
    /// An editor for text with several lines.
    TextEditor, c"TextEditor.mcc", NoParent, [Area, Notify]
);
class!(
    /// A text field like [`String`] in which text can be marked, copied and undone.
    BetterString, c"BetterString.mcc", NoParent, [String, Area, Notify]
);
class!(
    /// A moving bar that shows that the program works.
    Busy, c"Busy.mcc", NoParent, [Area, Notify]
);
class!(
    /// A small colored light for a state.
    Lamp, c"Lamp.mcc", NoParent, [Area, Notify]
);
class!(
    /// A text field that takes a key combination in the notation of Commodities.
    HotkeyString, c"HotkeyString.mcc", NoParent, [String, Area, Notify]
);
class!(
    /// A [`Balance`] with a mouse pointer that shows the direction.
    NBalance, c"NBalance.mcc", NoParent, [Balance, Area, Notify]
);
class!(
    /// A window with the name, version and authors of the program, which it takes from the
    /// application.
    Aboutbox, c"Aboutbox.mcc", NoParent, [Window, Notify]
);
class!(
    /// A group with a month from which the user chooses a day.
    Calendar, c"Calendar.mcc", GroupParent, [Group, Area, Notify]
);

attribute!(
    /// The text of a [`TextEditor`]. [`Object::text`] reads it.
    TextEditorContents, TextEditor, 0xad000002, value::String, build set
);
attribute!(
    /// The column of the cursor, from 0.
    TextEditorCursorX, TextEditor, 0xad000004, value::Signed, build set get
);
attribute!(
    /// The line of the cursor, from 0.
    TextEditorCursorY, TextEditor, 0xad000005, value::Signed, build set get
);
attribute!(
    /// Whether the editor uses a font with characters of the same width.
    TextEditorFixedFont, TextEditor, 0xad00000a, value::Boolean, build
);
attribute!(
    /// Whether the user has changed the text. A program sets it to false after saving.
    TextEditorHasChanged, TextEditor, 0xad00000c, value::Boolean, build set get
);
attribute!(
    /// Whether the user can only read and copy the text.
    TextEditorReadOnly, TextEditor, 0xad000019, value::Boolean, build set get
);
attribute!(
    /// Whether there is something to undo.
    TextEditorUndoAvailable, TextEditor, 0xad000012, value::Boolean, get
);
attribute!(
    /// Whether there is something to do again.
    TextEditorRedoAvailable, TextEditor, 0xad000013, value::Boolean, get
);
attribute!(
    /// Whether text is marked.
    TextEditorAreaMarked, TextEditor, 0xad000014, value::Boolean, get
);
attribute!(
    /// The scroll bar of the editor. Both must be in the same window.
    TextEditorSlider, TextEditor, 0xad00001a, value::Object<crate::classes::Scrollbar>, set
);
attribute!(
    /// The gray text that an empty [`BetterString`] shows while it is not active.
    BetterStringInactiveContents, BetterString, 0xad00100a, value::String, build set
);
attribute!(
    /// Whether the user can only read and copy the text.
    BetterStringNoInput, BetterString, 0xad001007, value::Boolean, build set get
);
attribute!(
    /// The time between two steps in milliseconds, 0 to stop and -1 for the setting of the user.
    BusySpeed, Busy, 0x80020049, value::Signed, build set get
);
attribute!(
    /// What the [`Lamp`] shows: 0 is off, 1 fine, 2 a warning, 3 an error, 4 a fatal error and 5
    /// work in progress.
    LampColor, Lamp, 0x85b90002, value::Unsigned, build set
);
attribute!(
    /// The size of the [`Lamp`] from 0 (tiny) to 4 (huge).
    LampType, Lamp, 0x85b90001, value::Unsigned, build set get
);
attribute!(
    /// Further people that the [`Aboutbox`] names.
    AboutboxCredits, Aboutbox, 0xfed10001, value::String, build
);

const MUIM_TEXT_EDITOR_AREXX_CMD: u32 = 0xad000023;
const MUIM_TEXT_EDITOR_CLEAR_TEXT: u32 = 0xad000024;
const MUIM_TEXT_EDITOR_EXPORT_TEXT: u32 = 0xad000025;
const MUIM_TEXT_EDITOR_INSERT_TEXT: u32 = 0xad000026;
const MUIM_TEXT_EDITOR_MARK_TEXT: u32 = 0xad00002c;

/// Where [`Object::insert_text`] puts new text.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TextPosition {
    /// At the cursor.
    Cursor = 0,
    /// Before the text.
    Top = 1,
    /// Behind the text.
    Bottom = 2,
}

/// A command for [`Object::edit`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EditCommand {
    /// Takes back the last change.
    Undo,
    /// Does it again.
    Redo,
    /// Copies the marked text to the clipboard and removes it.
    Cut,
    /// Copies the marked text to the clipboard.
    Copy,
    /// Inserts the text of the clipboard.
    Paste,
    /// Removes the marked text.
    Erase,
}

impl Object<'_, TextEditor> {
    /// Returns the text in the character set of AROS.
    ///
    /// # Errors
    ///
    /// [`Error::Allocation`] without enough memory.
    pub fn text(self) -> Result<Vec<u8>, Error> {
        let exec = Library::open(self.scope().context(), &BytePath::new(b"exec.library")?, 36)?;
        // SAFETY: the library is open.
        let base = unsafe { exec.raw_base() }.ok_or(Error::LibraryBaseUnavailable)?;
        // SAFETY: the message has only the method.
        let text = unsafe { self.send([MUIM_TEXT_EDITOR_EXPORT_TEXT as usize])? } as *mut c_char;
        if text.is_null() {
            return Err(Error::Allocation);
        }
        // SAFETY: the editor returns a string with an end.
        let bytes = unsafe { CStr::from_ptr(text) }.to_bytes();
        let mut copy = Vec::new();
        let result = copy.try_reserve_exact(bytes.len());
        if result.is_ok() {
            copy.extend_from_slice(bytes);
        }
        // SAFETY: the string comes from AllocVec and belongs to the caller.
        unsafe { aros_sys::exec::free_vec(base.cast(), text.cast()) };
        exec.close()?;
        result.map_err(|_| Error::Allocation)?;
        Ok(copy)
    }

    /// Inserts text in the character set of AROS.
    pub fn insert_text(self, text: &CStr, position: TextPosition) -> Result<(), Error> {
        // SAFETY: the editor copies the text during the call.
        unsafe {
            self.send([
                MUIM_TEXT_EDITOR_INSERT_TEXT as usize,
                text.as_ptr().addr(),
                position as usize,
            ])?;
        }
        Ok(())
    }

    /// Removes all text.
    pub fn clear_text(self) -> Result<(), Error> {
        // SAFETY: the message has only the method.
        unsafe { self.send([MUIM_TEXT_EDITOR_CLEAR_TEXT as usize])? };
        Ok(())
    }

    /// Marks the text from the first position to the second, each with its column and line.
    pub fn mark_text(self, from: (u16, u16), to: (u16, u16)) -> Result<(), Error> {
        // SAFETY: the editor takes four positions and limits them to the text.
        unsafe {
            self.send([
                MUIM_TEXT_EDITOR_MARK_TEXT as usize,
                from.0.into(),
                from.1.into(),
                to.0.into(),
                to.1.into(),
            ])?;
        }
        Ok(())
    }

    /// Runs one of the commands that an Edit menu has.
    pub fn edit(self, command: EditCommand) -> Result<(), Error> {
        let command = match command {
            EditCommand::Undo => c"UNDO",
            EditCommand::Redo => c"REDO",
            EditCommand::Cut => c"CUT",
            EditCommand::Copy => c"COPY",
            EditCommand::Paste => c"PASTE",
            EditCommand::Erase => c"ERASE",
        };
        // SAFETY: the editor reads the command during the call, and these return no string.
        unsafe {
            self.send([MUIM_TEXT_EDITOR_AREXX_CMD as usize, command.as_ptr().addr()])?;
        }
        Ok(())
    }
}
