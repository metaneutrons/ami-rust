//! Lists whose lines are values of a Rust type.
use crate::{
    Arena, Error, Notification, Object, Scope, Trigger,
    allocation::try_box,
    attributes::{ListActive, ListviewDoubleClick, ListviewSelectChange},
    classes::{Area, List, Listview},
    external::{NList, NListview},
    object::Retired,
};
use alloc::{ffi::CString, rc::Rc, vec::Vec};
use aros_mui_sys::{
    MUIA_List_Active, MUIA_List_CompareHook, MUIA_List_ConstructHook, MUIA_List_DestructHook,
    MUIA_List_DisplayHook, MUIA_List_Entries, MUIA_List_Format, MUIA_List_Quiet, MUIA_List_Title,
    MUIA_Listview_Input, MUIA_Listview_List, MUIA_Listview_MultiSelect, MUIM_List_Clear,
    MUIM_List_GetEntry, MUIM_List_InsertSingle, MUIM_List_Jump, MUIM_List_NextSelected,
    MUIM_List_Redraw, MUIM_List_Remove, MUIM_List_Sort, MUIV_List_Insert_Active,
    MUIV_List_Insert_Bottom, MUIV_List_Insert_Sorted, MUIV_List_Insert_Top,
    MUIV_List_NextSelected_End, MUIV_List_NextSelected_Start, MUIV_List_Redraw_All,
    MUIV_Listview_MultiSelect_Default, TagItem,
};
use aros_sys::{Hook as RawHook, MinNode};
use core::{
    cell::{Cell, RefCell},
    cmp::Ordering,
    ffi::{CStr, c_char, c_void},
    fmt,
    marker::PhantomData,
    ptr::NonNull,
};

/// One line of a [`RowList`] (since 0.7.0).
///
/// # Examples
///
/// ```ignore
/// use core::{cmp::Ordering, fmt::Write};
/// use aros_mui::{Mui, list::{CellText, Column, Position, Row}};
///
/// struct File {
///     name: &'static str,
///     size: u32,
/// }
///
/// impl Row for File {
///     const COLUMNS: &'static [Column] = &[
///         Column::new().title(c"Name"),
///         Column::new().title(c"Size").right(),
///     ];
///
///     fn cell(&self, column: usize, text: &mut CellText) {
///         let _ = match column {
///             0 => text.write_str(self.name),
///             _ => write!(text, "{}", self.size),
///         };
///     }
///
///     fn compare(&self, other: &Self) -> Ordering {
///         self.name.cmp(other.name)
///     }
/// }
///
/// let mui = Mui::open(context)?;
/// mui.scope(|scope| {
///     let files = scope.list::<File>().build()?;
///     files.insert(File { name: "Startup-Sequence", size: 2048 }, Position::Sorted)?;
///     // `files.view()` goes into a group, and this is called when another line becomes active.
///     files.on_active()?;
///     if let Some(index) = files.active()? {
///         files.update(index, |file| file.size += 1)?;
///     }
///     Ok::<(), aros_mui::Error>(())
/// })?;
/// ```
pub trait Row {
    /// The columns of the list. There must be at least one and no more than 32.
    const COLUMNS: &'static [Column] = &[Column::new()];

    /// Writes the text of a column. MUI understands its control sequences in it, for example
    /// `\x1bb` for bold text.
    fn cell(&self, column: usize, text: &mut CellText);

    /// Returns the order of two lines for [`Position::Sorted`] and [`RowList::sort`].
    fn compare(&self, other: &Self) -> Ordering {
        let _ = other;
        Ordering::Equal
    }
}

/// How a column of a list looks.
#[derive(Clone, Copy, Debug)]
pub struct Column {
    title: Option<&'static CStr>,
    align: u8,
    bar: bool,
    weight: Option<u16>,
}

impl Default for Column {
    fn default() -> Self {
        Self::new()
    }
}

impl Column {
    /// A column with its text at the left and without a title.
    pub const fn new() -> Self {
        Self {
            title: None,
            align: b'l',
            bar: false,
            weight: None,
        }
    }

    /// Gives the column a title. The list has a title line if any of its columns has one.
    pub const fn title(mut self, title: &'static CStr) -> Self {
        self.title = Some(title);
        self
    }

    /// Centers the text.
    pub const fn center(mut self) -> Self {
        self.align = b'c';
        self
    }

    /// Puts the text at the right, which suits numbers.
    pub const fn right(mut self) -> Self {
        self.align = b'r';
        self
    }

    /// Draws a line between this column and the next one.
    pub const fn bar(mut self) -> Self {
        self.bar = true;
        self
    }

    /// Sets the share of the width that the column gets, 100 by default.
    pub const fn weight(mut self, weight: u16) -> Self {
        self.weight = Some(weight);
        self
    }
}

/// The text of one cell.
///
/// Text from `write!` is converted to Latin-1, in which AROS shows it, and characters that do not
/// exist there become question marks. [`push_bytes`](Self::push_bytes) takes text that is in the
/// character set of AROS already.
#[derive(Default)]
pub struct CellText {
    bytes: Vec<u8>,
}

impl CellText {
    /// Appends text in the character set of AROS. Zero bytes are left out.
    pub fn push_bytes(&mut self, text: &[u8]) {
        if self.bytes.try_reserve(text.len() + 1).is_ok() {
            self.bytes
                .extend(text.iter().copied().filter(|byte| *byte != 0));
        }
    }

    fn finish(self) -> CString {
        // There are no zero bytes, and `push_bytes` has made room for the last one.
        CString::new(self.bytes).unwrap_or_default()
    }
}

impl fmt::Write for CellText {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        for character in text.chars() {
            self.push_bytes(&[u8::try_from(u32::from(character)).unwrap_or(b'?')]);
        }
        Ok(())
    }
}

/// Where a new line goes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Position {
    /// Before all others.
    Top,
    /// Behind all others.
    Bottom,
    /// Before the active line.
    BeforeActive,
    /// Where [`Row::compare`] puts it. This sorts the whole list.
    Sorted,
    /// Before the line with this index.
    At(usize),
}

/// Collects the properties of a [`RowList`].
pub struct RowListBuilder<'scope, T> {
    scope: &'scope Arena,
    nlist: bool,
    input: bool,
    multi_select: bool,
    _row: PhantomData<fn(T) -> T>,
}

/// A list in a scope whose lines are values of the type `T` (since 0.7.0).
pub struct RowList<'scope, T> {
    list: Object<'scope, List>,
    view: Object<'scope, Area>,
    shared: NonNull<Shared>,
    _row: PhantomData<fn(T) -> T>,
}

impl<T> Copy for RowList<'_, T> {}

impl<T> Clone for RowList<'_, T> {
    fn clone(&self) -> Self {
        *self
    }
}

/// A line in the list. MUI has one strong reference to it.
struct Entry<T> {
    accepted: Cell<bool>,
    changed: Cell<bool>,
    row: RefCell<T>,
    texts: RefCell<Vec<CString>>,
}

/// What the hooks of a list share. It lives in the arena until the objects are gone.
pub(crate) struct Shared {
    construct: RawHook,
    destruct: RawHook,
    display: RawHook,
    compare: RawHook,
    arena: NonNull<Arena>,
    // The list must not change while MUI walks through it and calls the methods of `Row`.
    walking: Cell<u32>,
}

struct Walk<'a>(&'a Cell<u32>);

impl<'a> Walk<'a> {
    fn new(shared: &'a Shared) -> Self {
        shared.walking.set(shared.walking.get() + 1);
        Self(&shared.walking)
    }
}

impl Drop for Walk<'_> {
    fn drop(&mut self) {
        self.0.set(self.0.get() - 1);
    }
}

impl<'scope> Scope<'scope, '_> {
    /// Starts a list of the standard class of MUI with lines of the type `T` (since 0.7.0).
    ///
    /// The lines may borrow what is declared outside of the scope, like a [hook](Self::hook).
    pub fn list<T: Row + 'scope>(&'scope self) -> RowListBuilder<'scope, T> {
        RowListBuilder {
            scope: self.arena(),
            nlist: false,
            input: true,
            multi_select: false,
            _row: PhantomData,
        }
    }

    /// Starts a list of the class NList (since 0.7.0). It scrolls horizontally, lets the user
    /// change the width of columns and copy text, and it is faster with many lines.
    pub fn nlist<T: Row + 'scope>(&'scope self) -> RowListBuilder<'scope, T> {
        RowListBuilder {
            nlist: true,
            ..self.list()
        }
    }
}

impl<'scope, T: Row> RowListBuilder<'scope, T> {
    /// Whether the user can choose a line, which is the default.
    pub const fn input(mut self, input: bool) -> Self {
        self.input = input;
        self
    }

    /// Whether the user can select more than one line.
    pub const fn multi_select(mut self, multi_select: bool) -> Self {
        self.multi_select = multi_select;
        self
    }

    /// Creates the empty list with its scroll bar.
    ///
    /// # Errors
    ///
    /// [`Error::ValueOutOfRange`] if `T` has no columns or too many, and
    /// [`Error::ObjectCreation`] if MUI cannot create the list. For NList that is the case when the
    /// class is not installed in `MUI:` or `SYS:Classes/Zune`.
    pub fn build(self) -> Result<RowList<'scope, T>, Error> {
        if T::COLUMNS.is_empty() || T::COLUMNS.len() > 32 {
            return Err(Error::ValueOutOfRange);
        }
        let arena = self.scope;
        arena.open()?;
        let hook = |entry: *mut c_void| RawHook {
            min_node: MinNode {
                successor: core::ptr::null_mut(),
                predecessor: core::ptr::null_mut(),
            },
            entry,
            sub_entry: core::ptr::null_mut(),
            data: core::ptr::null_mut(),
        };
        let mut shared = try_box(Shared {
            construct: hook(construct::<T> as *mut c_void),
            destruct: hook(destruct::<T> as *mut c_void),
            display: hook(display::<T> as *mut c_void),
            compare: hook(compare::<T> as *mut c_void),
            arena: NonNull::from(arena),
            walking: Cell::new(0),
        })?;
        let data = NonNull::from(&mut *shared);
        // SAFETY: the box is unique here.
        unsafe {
            let shared = data.as_ptr();
            (*shared).construct.data = shared.cast();
            (*shared).destruct.data = shared.cast();
            (*shared).display.data = shared.cast();
            (*shared).compare.data = shared.cast();
        }
        let mut format = Vec::new();
        for (index, column) in T::COLUMNS.iter().enumerate() {
            format.try_reserve(40).map_err(|_| Error::Allocation)?;
            if index > 0 {
                format.push(b',');
            }
            if column.bar {
                format.extend_from_slice(b"BAR ");
            }
            if let Some(weight) = column.weight {
                let mut text = CellText::default();
                let _ = fmt::Write::write_fmt(&mut text, format_args!("WEIGHT={weight} "));
                format.extend_from_slice(&text.bytes);
            }
            format.extend_from_slice(b"PREPARSE=\x1b");
            format.push(column.align);
        }
        let format = CString::new(format).map_err(|_| Error::Allocation)?;
        let title = T::COLUMNS.iter().any(|column| column.title.is_some());
        let tag = |id, hook: *const RawHook| TagItem::new(id, hook.addr());
        let pointer = data.as_ptr();
        // SAFETY: only the addresses are taken.
        let tags = unsafe {
            [
                tag(MUIA_List_ConstructHook, &raw const (*pointer).construct),
                tag(MUIA_List_DestructHook, &raw const (*pointer).destruct),
                tag(MUIA_List_DisplayHook, &raw const (*pointer).display),
                tag(MUIA_List_CompareHook, &raw const (*pointer).compare),
                TagItem::new(MUIA_List_Format, format.as_ptr().addr()),
                TagItem::new(MUIA_List_Title, title.into()),
            ]
        };
        let mut list_tags = Vec::new();
        list_tags
            .try_reserve(tags.len() + 1)
            .map_err(|_| Error::Allocation)?;
        list_tags.extend_from_slice(&tags);
        arena.retain_list(shared, format)?;
        let list = if self.nlist {
            arena.create::<NList>(list_tags, Vec::new())?.reinterpret()
        } else {
            arena.create::<List>(list_tags, Vec::new())?
        };
        let mut view_tags = Vec::new();
        view_tags.try_reserve(4).map_err(|_| Error::Allocation)?;
        view_tags.push(TagItem::new(MUIA_Listview_List, list.raw().as_ptr().addr()));
        view_tags.push(TagItem::new(MUIA_Listview_Input, self.input.into()));
        if self.multi_select {
            let value = MUIV_Listview_MultiSelect_Default as isize as usize;
            view_tags.push(TagItem::new(MUIA_Listview_MultiSelect, value));
        }
        // The view owns the list from the call on, also if it fails.
        arena.give_away(list)?;
        let view = if self.nlist {
            arena
                .create::<NListview>(view_tags, Vec::new())?
                .upcast::<Area>()
        } else {
            arena
                .create::<Listview>(view_tags, Vec::new())?
                .upcast::<Area>()
        };
        Ok(RowList {
            list,
            view,
            shared: data,
            _row: PhantomData,
        })
    }
}

impl<'scope, T: Row> RowList<'scope, T> {
    /// The object with the list and its scroll bar, to put it into a group.
    pub fn view(self) -> Object<'scope, Area> {
        self.view
    }

    /// Checks that the list may change.
    fn change(&self) -> Result<(), Error> {
        self.list.scope().open()?;
        // SAFETY: the arena keeps the shared part until it is closed.
        if unsafe { self.shared.as_ref() }.walking.get() == 0 {
            Ok(())
        } else {
            Err(Error::Busy)
        }
    }

    fn call<const N: usize>(&self, message: [usize; N]) -> Result<usize, Error> {
        // SAFETY: the callers build the messages of the list class, and the arena is open.
        unsafe { self.list.send(message) }
    }

    fn index(index: usize) -> Result<usize, Error> {
        match i32::try_from(index) {
            Ok(_) => Ok(index),
            Err(_) => Err(Error::ValueOutOfRange),
        }
    }

    /// Inserts a line.
    ///
    /// # Errors
    ///
    /// [`Error::Allocation`] without enough memory, and [`Error::Busy`] from within a method of
    /// [`Row`].
    pub fn insert(self, row: T, position: Position) -> Result<(), Error> {
        self.change()?;
        let position = match position {
            Position::Top => MUIV_List_Insert_Top as isize as usize,
            Position::Bottom => MUIV_List_Insert_Bottom as isize as usize,
            Position::BeforeActive => MUIV_List_Insert_Active as isize as usize,
            Position::Sorted => MUIV_List_Insert_Sorted as isize as usize,
            Position::At(index) => Self::index(index)?,
        };
        let entry = Rc::new(Entry {
            accepted: Cell::new(false),
            changed: Cell::new(true),
            row: RefCell::new(row),
            texts: RefCell::new(Vec::new()),
        });
        let pointer = Rc::into_raw(entry.clone());
        // NList looks for the entry behind the last one and stops at any word that is not null.
        let result = self.call([
            MUIM_List_InsertSingle as usize,
            pointer.addr(),
            position,
            usize::MAX,
        ]);
        if entry.accepted.get() {
            result.map(|_| ())
        } else {
            // SAFETY: MUI did not take the reference.
            drop(unsafe { Rc::from_raw(pointer) });
            result.and(Err(Error::Allocation))
        }
    }

    /// Removes a line.
    ///
    /// # Errors
    ///
    /// [`Error::ValueOutOfRange`] if there is no such line, and [`Error::Busy`] as for
    /// [`insert`](Self::insert).
    pub fn remove(self, index: usize) -> Result<(), Error> {
        self.change()?;
        if index >= self.len()? {
            return Err(Error::ValueOutOfRange);
        }
        self.call([MUIM_List_Remove as usize, index]).map(|_| ())
    }

    /// Removes all lines.
    ///
    /// # Errors
    ///
    /// [`Error::Busy`] as for [`insert`](Self::insert).
    pub fn clear(self) -> Result<(), Error> {
        self.change()?;
        self.call([MUIM_List_Clear as usize]).map(|_| ())
    }

    /// Sorts the lines with [`Row::compare`].
    ///
    /// # Errors
    ///
    /// [`Error::Busy`] as for [`insert`](Self::insert).
    pub fn sort(self) -> Result<(), Error> {
        self.change()?;
        self.call([MUIM_List_Sort as usize]).map(|_| ())
    }

    /// Returns the number of lines.
    pub fn len(self) -> Result<usize, Error> {
        let entries = self.list.read_word(MUIA_List_Entries)? as i32;
        Ok(usize::try_from(entries).unwrap_or(0))
    }

    /// Whether the list has no lines.
    pub fn is_empty(self) -> Result<bool, Error> {
        Ok(self.len()? == 0)
    }

    fn entry(&self, index: usize) -> Result<Rc<Entry<T>>, Error> {
        if index >= self.len()? {
            return Err(Error::ValueOutOfRange);
        }
        let mut entry = core::ptr::null::<Entry<T>>();
        self.call([MUIM_List_GetEntry as usize, index, (&raw mut entry).addr()])?;
        if entry.is_null() {
            return Err(Error::ValueOutOfRange);
        }
        // SAFETY: all entries come from `insert`, and MUI has a reference to each in the list.
        unsafe {
            Rc::increment_strong_count(entry);
            Ok(Rc::from_raw(entry))
        }
    }

    /// Gives `read` a line.
    ///
    /// # Errors
    ///
    /// [`Error::ValueOutOfRange`] if there is no such line, and [`Error::Busy`] if it is being
    /// changed.
    pub fn read<R>(self, index: usize, read: impl FnOnce(&T) -> R) -> Result<R, Error> {
        let entry = self.entry(index)?;
        let row = entry.row.try_borrow().map_err(|_| Error::Busy)?;
        Ok(read(&row))
    }

    /// Lets `change` change a line and shows the new text.
    ///
    /// # Errors
    ///
    /// [`Error::ValueOutOfRange`] if there is no such line, and [`Error::Busy`] if it is in use or
    /// as for [`insert`](Self::insert).
    pub fn update<R>(self, index: usize, change: impl FnOnce(&mut T) -> R) -> Result<R, Error> {
        self.change()?;
        let entry = self.entry(index)?;
        let result = {
            let mut row = entry.row.try_borrow_mut().map_err(|_| Error::Busy)?;
            change(&mut row)
        };
        entry.changed.set(true);
        // `change` can have moved the line, so all lines are drawn.
        self.redraw()?;
        Ok(result)
    }

    /// Draws all lines again.
    pub fn redraw(self) -> Result<(), Error> {
        self.change()?;
        self.call([
            MUIM_List_Redraw as usize,
            MUIV_List_Redraw_All as isize as usize,
        ])
        .map(|_| ())
    }

    /// Returns the index of the active line.
    pub fn active(self) -> Result<Option<usize>, Error> {
        let active = self.list.read_word(MUIA_List_Active)? as i32;
        Ok(usize::try_from(active).ok())
    }

    /// Makes a line the active one and shows it, or makes none active.
    ///
    /// # Errors
    ///
    /// [`Error::ValueOutOfRange`] if there is no such line.
    pub fn set_active(self, index: Option<usize>) -> Result<(), Error> {
        self.change()?;
        let value = match index {
            Some(index) if index < self.len()? => Self::index(index)?,
            Some(_) => return Err(Error::ValueOutOfRange),
            None => -1isize as usize,
        };
        // SAFETY: the attribute takes an index or -1.
        unsafe { self.list.write_word(MUIA_List_Active, value) }
    }

    /// Scrolls so that a line is visible.
    ///
    /// # Errors
    ///
    /// [`Error::ValueOutOfRange`] if there is no such line.
    pub fn show(self, index: usize) -> Result<(), Error> {
        self.change()?;
        if index >= self.len()? {
            return Err(Error::ValueOutOfRange);
        }
        self.call([MUIM_List_Jump as usize, index]).map(|_| ())
    }

    /// Returns the indexes of the selected lines. Without a selection that is the active line.
    pub fn selected(self) -> Result<Vec<usize>, Error> {
        let mut selected = Vec::new();
        let mut position = MUIV_List_NextSelected_Start;
        let lines = self.len()?;
        while selected.len() < lines {
            self.call([MUIM_List_NextSelected as usize, (&raw mut position).addr()])?;
            if position == MUIV_List_NextSelected_End {
                break;
            }
            let index = usize::try_from(position).map_err(|_| Error::NativeOperation)?;
            selected.try_reserve(1).map_err(|_| Error::Allocation)?;
            selected.push(index);
        }
        Ok(selected)
    }

    /// Runs `change` without drawing the list in between, which is much faster for many lines.
    ///
    /// # Errors
    ///
    /// The error of `change`, or [`Error::Busy`] as for [`insert`](Self::insert).
    pub fn batch<R>(self, change: impl FnOnce(Self) -> Result<R, Error>) -> Result<R, Error> {
        self.change()?;
        // SAFETY: the attribute takes a boolean.
        unsafe { self.list.write_word(MUIA_List_Quiet, 1)? };
        let result = change(self);
        // SAFETY: as above.
        unsafe { self.list.write_word(MUIA_List_Quiet, 0)? };
        self.redraw()?;
        result
    }

    /// Starts a notification for when another line becomes active.
    pub fn on_active(self) -> Result<Notification<'scope, List>, Error> {
        self.list.notify::<ListActive>(Trigger::EveryTime)
    }

    /// Starts a notification for a double click on a line, which is then the active one.
    pub fn on_double_click(self) -> Result<Notification<'scope, Listview>, Error> {
        self.view
            .reinterpret::<Listview>()
            .notify::<ListviewDoubleClick>(Trigger::EveryTime)
    }

    /// Starts a notification for a change of the selection.
    pub fn on_select(self) -> Result<Notification<'scope, Listview>, Error> {
        self.view
            .reinterpret::<Listview>()
            .notify::<ListviewSelectChange>(Trigger::EveryTime)
    }
}

/// # Safety
///
/// `hook` must be one of the hooks of a live [`Shared`].
unsafe fn shared<'a>(hook: *mut RawHook) -> &'a Shared {
    // SAFETY: `build` has stored the address, and the arena keeps the box.
    unsafe { &*(*hook).data.cast::<Shared>() }
}

unsafe extern "C" fn construct<T>(
    _hook: *mut RawHook,
    _pool: *mut c_void,
    entry: *mut c_void,
) -> usize {
    // SAFETY: only `insert` inserts lines.
    if let Some(entry) = unsafe { entry.cast::<Entry<T>>().as_ref() } {
        entry.accepted.set(true);
    }
    entry.addr()
}

unsafe extern "C" fn destruct<T>(
    hook: *mut RawHook,
    _pool: *mut c_void,
    entry: *mut c_void,
) -> usize {
    if entry.is_null() {
        return 0;
    }
    // SAFETY: MUI gives back the reference from `insert`. The line goes away when the call into
    // MUI has returned, because its drop may use the list again.
    unsafe {
        let shared = shared(hook);
        let retired = Retired::shared(Rc::from_raw(entry.cast::<Entry<T>>().cast_const()));
        shared.arena.as_ref().retire(retired);
    }
    0
}

unsafe extern "C" fn display<T: Row>(
    hook: *mut RawHook,
    array: *mut *const c_char,
    entry: *mut c_void,
) -> usize {
    if array.is_null() {
        return 0;
    }
    // SAFETY: the array has an element for each column of the format, and the hook is live.
    let (shared, cells) = unsafe {
        (
            shared(hook),
            core::slice::from_raw_parts_mut(array, T::COLUMNS.len()),
        )
    };
    // SAFETY: as in `construct`.
    let Some(entry) = (unsafe { entry.cast::<Entry<T>>().as_ref() }) else {
        for (cell, column) in cells.iter_mut().zip(T::COLUMNS) {
            *cell = column.title.unwrap_or(c"").as_ptr();
        }
        return 0;
    };
    let _walk = Walk::new(shared);
    if let (true, Ok(row)) = (entry.changed.get(), entry.row.try_borrow()) {
        let mut texts = Vec::new();
        if texts.try_reserve(cells.len()).is_ok() {
            for column in 0..cells.len() {
                let mut text = CellText::default();
                row.cell(column, &mut text);
                texts.push(text.finish());
            }
            if let Ok(mut current) = entry.texts.try_borrow_mut() {
                let old = core::mem::replace(&mut *current, texts);
                entry.changed.set(false);
                // SAFETY: the arena outlives its objects.
                unsafe { shared.arena.as_ref() }.retire(Retired::Texts(old));
            }
        }
    }
    let texts = entry.texts.try_borrow();
    for (index, cell) in cells.iter_mut().enumerate() {
        let text = texts.as_ref().ok().and_then(|texts| texts.get(index));
        *cell = text.map_or(c"".as_ptr(), |text| text.as_ptr());
    }
    0
}

unsafe extern "C" fn compare<T: Row>(
    hook: *mut RawHook,
    second: *mut c_void,
    first: *mut c_void,
) -> usize {
    // SAFETY: as in `construct`.
    let (shared, first, second) = unsafe {
        (
            shared(hook),
            first.cast::<Entry<T>>().as_ref(),
            second.cast::<Entry<T>>().as_ref(),
        )
    };
    let _walk = Walk::new(shared);
    let order = match (first, second) {
        (Some(first), Some(second)) => match (first.row.try_borrow(), second.row.try_borrow()) {
            (Ok(first), Ok(second)) => first.compare(&second),
            _ => Ordering::Equal,
        },
        _ => Ordering::Equal,
    };
    order as isize as usize
}
