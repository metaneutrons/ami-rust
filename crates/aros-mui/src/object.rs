use crate::{
    BuildAttribute, Class, DecodeValueKind, Encoded, GetAttribute, Kept, ParentOf,
    RawBuildAttribute, RawGetAttribute, RawMethod, RawSetAttribute, SetAttribute, StringArray,
    ValueKind, callback::RetainedHook, class::Attachment, custom::RetainedCustomClass,
    list::Shared, method::Method, value_kind::copy_string,
};
use alloc::{boxed::Box, ffi::CString, rc::Rc, vec::Vec};
use aros::{BytePath, Context, Library};
use aros_mui_sys::{Stacked, TagItem, mui_dispose_object, mui_new_object_a};
use core::{
    cell::{Cell, RefCell},
    ffi::CStr,
    marker::PhantomData,
    mem,
    ptr::{self, NonNull},
};

const MUI_LIBRARY_NAME: &[u8] = b"muimaster.library";
const INTUITION_LIBRARY_NAME: &[u8] = b"intuition.library";
const INTUITION_MINIMUM_VERSION: u16 = 36;
const OM_ADDMEMBER: u32 = 0x0109;
const OM_REMOVE_MEMBER: u32 = 0x010a;

/// Failure of a safe MUI operation.
///
/// Every fallible `aros-mui` call returns `Result<_, Error>`. Variants are
/// allocation-free and `Copy`. Failures of the underlying AROS runtime arrive
/// unchanged as [`Error::Aros`], so the `aros::ErrorKind` that caused them is
/// still available; ownership and scope violations are detected before any
/// native call is made.
///
/// # Examples
///
/// ```ignore
/// # use aros_mui::{Error, Mui, classes::Window};
/// let mui = Mui::open(context)?;
/// let outcome = mui.scope(|scope| {
///     scope.builder::<Window>().build()?;
///     Ok::<(), Error>(())
/// });
/// match outcome {
///     Ok(()) => {}
///     Err(Error::ObjectCreation) => { /* MUI refused to create the window */ }
///     Err(other) => return Err(other),
/// }
/// mui.close()?;
/// ```
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// An underlying AROS library or runtime operation failed.
    Aros(aros::Error),
    /// A required Rust-side allocation could not be made.
    Allocation,
    /// MUI reported that an attribute has no readable value.
    AttributeUnavailable,
    /// An internal scope borrow was already active, usually during reentrant use.
    Busy,
    /// A required native library base could not be obtained.
    LibraryBaseUnavailable,
    /// A native MUI operation returned failure.
    NativeOperation,
    /// MUI could not create the requested object.
    ObjectCreation,
    /// A native value that must be non-null was null.
    NullValue,
    /// A requester format string used a conversion requiring variadic data.
    InvalidFormat,
    /// A custom method identifier was outside the supported user-method range.
    InvalidCustomMethod,
    /// MUI could not create the custom class registration.
    CustomClassCreation,
    /// The child already has a native owner in this scope.
    AlreadyOwned,
    /// Attaching the child would create a native ownership cycle.
    OwnershipCycle,
    /// The parent already has an attached window root.
    ParentOccupied,
    /// A native enum value was not represented by the generated Rust enum.
    UnknownEnumValue,
    /// A native integer value did not fit its Rust representation.
    ValueOutOfRange,
    /// An object, hook, or scope-bound value belongs to a different scope.
    WrongScope,
}

impl From<aros::Error> for Error {
    fn from(value: aros::Error) -> Self {
        Self::Aros(value)
    }
}

/// Open MUI and Intuition libraries bound to one AROS application task.
///
/// This handle is task affine. Use [`scope`](Self::scope) to create objects;
/// it keeps the libraries and their bases alive while native values exist.
///
/// # Examples
///
/// ```ignore
/// # use aros_mui::{Mui, attributes::TextContents, classes::Text};
/// let mui = Mui::open(context)?;
/// let result = mui.scope(|scope| {
///     let label = scope
///         .builder::<Text>()
///         .with::<TextContents>(c"Hello")?
///         .build()?;
///     let _ = label; // every object is disposed when the scope returns
///     Ok::<(), aros_mui::Error>(())
/// });
/// mui.close()?; // close the libraries before reporting the scope's result
/// result?;
/// ```
pub struct Mui<'ctx> {
    context: &'ctx Context,
    mui_library: Library<'ctx>,
    intuition_library: Library<'ctx>,
    mui_base: NonNull<aros_sys::Library>,
    intuition_base: NonNull<aros_sys::Library>,
    _task_affine: PhantomData<*mut ()>,
}

impl<'ctx> Mui<'ctx> {
    /// Opens `muimaster.library` and `intuition.library` on `context`.
    ///
    /// Keep this value alive for every scope and object created from it.
    pub fn open(context: &'ctx Context) -> Result<Self, Error> {
        let mui_name = BytePath::new(MUI_LIBRARY_NAME)?;
        let mui_library = Library::open(context, &mui_name, aros_mui_sys::MUI_API_VERSION)?;
        let intuition_name = BytePath::new(INTUITION_LIBRARY_NAME)?;
        let intuition_library = Library::open(context, &intuition_name, INTUITION_MINIMUM_VERSION)?;

        // SAFETY: each pointer is retained only while its matching owned
        // library handle remains in this task-affine value.
        let mui_base = unsafe { mui_library.raw_base() }
            .and_then(|base| NonNull::new(base.cast()))
            .ok_or(Error::LibraryBaseUnavailable)?;
        // SAFETY: same owned-library contract as above.
        let intuition_base = unsafe { intuition_library.raw_base() }
            .and_then(|base| NonNull::new(base.cast()))
            .ok_or(Error::LibraryBaseUnavailable)?;

        Ok(Self {
            context,
            mui_library,
            intuition_library,
            mui_base,
            intuition_base,
            _task_affine: PhantomData,
        })
    }

    /// Runs one non-escaping object scope and disposes every native root when
    /// the closure returns, including on an ordinary `Result::Err` path.
    ///
    /// The closure receives a fresh [`Scope`]. Objects, callbacks, custom
    /// classes, and string arrays created from it are valid only for this
    /// invocation. Native children attached with [`Object::adopt`] are
    /// disposed by their parent; remaining roots are disposed by the scope.
    pub fn scope<'env, R>(
        &self,
        run: impl for<'scope> FnOnce(&'scope Scope<'scope, 'env>) -> R,
    ) -> R {
        let scope = Scope {
            arena: Arena {
                context: NonNull::from(self.context),
                mui_base: self.mui_base,
                intuition_base: self.intuition_base,
                entries: RefCell::new(Vec::new()),
                string_arrays: RefCell::new(Vec::new()),
                kept: RefCell::new(Vec::new()),
                replaced: RefCell::new(Vec::new()),
                calls: Cell::new(0),
                closed: Cell::new(false),
                hooks: RefCell::new(Vec::new()),
                custom_classes: RefCell::new(Vec::new()),
                lists: RefCell::new(Vec::new()),
                _task_affine: PhantomData,
            },
            _lifetimes: PhantomData,
        };
        let result = run(&scope);
        scope.arena.finish();
        result
    }

    /// Returns the current MUI error value for this task.
    pub fn last_error(&self) -> i32 {
        // SAFETY: this value owns the live muimaster library reference.
        unsafe { aros_mui_sys::mui_error(self.mui_base.as_ptr()) }
    }

    /// Sets the current MUI error value and returns the value reported by MUI.
    pub fn set_error(&self, error: i32) -> i32 {
        // SAFETY: this value owns the live muimaster library reference.
        unsafe { aros_mui_sys::mui_set_error(self.mui_base.as_ptr(), error) }
    }

    /// Closes both native libraries, consuming this handle.
    ///
    /// All scopes borrowed from this value must have ended before it can be
    /// consumed.
    pub fn close(self) -> Result<(), Error> {
        let Self {
            mui_library,
            intuition_library,
            ..
        } = self;
        let intuition = intuition_library.close().map_err(Error::Aros);
        let mui = mui_library.close().map_err(Error::Aros);
        intuition.and(mui)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Ownership {
    Root,
    /// An object that was given to its parent during construction.
    Foreign,
    Attaching {
        parent: usize,
    },
    Parent {
        parent: usize,
    },
}

impl Ownership {
    fn parent(self) -> Option<usize> {
        match self {
            Self::Root | Self::Foreign => None,
            Self::Attaching { parent } | Self::Parent { parent } => Some(parent),
        }
    }
}

#[derive(Debug)]
struct Entry {
    raw: NonNull<aros_mui_sys::Object>,
    ownership: Ownership,
}

/// Everything that belongs to one [`Mui::scope`] invocation.
///
/// A scope is task affine. It retains native roots, strings, callbacks, and
/// custom class registrations. Handles and registrations borrowed from it
/// cannot outlive it. During teardown, native roots are disposed before
/// retained callbacks and custom classes are released.
///
/// `'scope` is the lifetime of the scope and `'env` that of everything callbacks may borrow. A
/// function that only creates objects can take a plain `&Scope<'_, '_>`; one that creates hooks
/// needs `&'scope Scope<'scope, '_>`.
pub struct Scope<'scope, 'env: 'scope> {
    arena: Arena,
    // Both lifetimes are invariant. Otherwise a callback could borrow something that is gone
    // before the scope ends.
    _lifetimes: PhantomData<(&'scope mut &'scope (), &'env mut &'env ())>,
}

impl Scope<'_, '_> {
    pub(crate) fn arena(&self) -> &Arena {
        &self.arena
    }

    /// Starts a typed builder for native class `C`.
    ///
    /// Add construction attributes with [`Builder::with`], then call
    /// [`Builder::build`] to create a scope-owned root object.
    pub fn builder<C: Class>(&self) -> Builder<'_, C> {
        Builder {
            scope: &self.arena,
            tags: Vec::new(),
            kept: Vec::new(),
            _class: PhantomData,
        }
    }

    /// Creates a NULL-terminated native string array retained for this scope.
    ///
    /// The strings are copied. The returned handle can only be used with
    /// objects from this same scope.
    pub fn string_array(&self, strings: &[&CStr]) -> Result<StringArray<'_>, Error> {
        self.arena.string_array(strings)
    }
}

/// The strings of an array and the array with their addresses.
struct KeptArray {
    _strings: Vec<CString>,
    pointers: Box<[*const core::ffi::c_char]>,
}

/// The storage behind a [`Scope`].
#[doc(hidden)]
pub struct Arena {
    context: NonNull<Context>,
    mui_base: NonNull<aros_sys::Library>,
    intuition_base: NonNull<aros_sys::Library>,
    entries: RefCell<Vec<Entry>>,
    string_arrays: RefCell<Vec<KeptArray>>,
    // What an attribute of an object points to, by the address of the object and the attribute.
    kept: RefCell<Vec<(usize, u32, Kept)>>,
    // What an attribute pointed to before. MUI may still use it until the outermost call returns.
    replaced: RefCell<Vec<Retired>>,
    calls: Cell<u32>,
    closed: Cell<bool>,
    pub(crate) hooks: RefCell<Vec<RetainedHook>>,
    pub(crate) custom_classes: RefCell<Vec<RetainedCustomClass>>,
    lists: RefCell<Vec<(Box<Shared>, CString)>>,
    _task_affine: PhantomData<*mut ()>,
}

/// Something that MUI may still use until the outermost call into it returns.
pub(crate) enum Retired {
    Kept(#[allow(dead_code, reason = "only dropped")] Kept),
    Texts(#[allow(dead_code, reason = "only dropped")] Vec<CString>),
    Shared(#[allow(dead_code, reason = "only dropped")] ErasedRc),
}

/// An `Rc` of any type.
pub(crate) struct ErasedRc {
    pointer: *const (),
    release: unsafe fn(*const ()),
}

impl Retired {
    /// The scope drops this before anything that the value can borrow.
    pub(crate) fn shared<T>(value: Rc<T>) -> Self {
        unsafe fn release<T>(pointer: *const ()) {
            // SAFETY: the pointer comes from `into_raw` of the same type.
            drop(unsafe { Rc::from_raw(pointer.cast::<T>()) });
        }
        Self::Shared(ErasedRc {
            pointer: Rc::into_raw(value).cast(),
            release: release::<T>,
        })
    }
}

impl Drop for ErasedRc {
    fn drop(&mut self) {
        // SAFETY: this is the only owner of the reference.
        unsafe { (self.release)(self.pointer) };
    }
}

/// A call into MUI. Replaced strings are freed when the outermost one ends.
pub(crate) struct NativeCall<'a>(&'a Arena);

impl Drop for NativeCall<'_> {
    fn drop(&mut self) {
        let calls = self.0.calls.get() - 1;
        self.0.calls.set(calls);
        if calls == 0 {
            drop(self.0.replaced.take());
        }
    }
}

impl Arena {
    pub(crate) fn context(&self) -> &Context {
        // SAFETY: Mui owns this Context borrow for longer than every scope it
        // creates, and neither type is Send or Sync.
        unsafe { self.context.as_ref() }
    }

    pub(crate) fn intuition_base(&self) -> NonNull<aros_sys::Library> {
        self.intuition_base
    }

    pub(crate) fn mui_base(&self) -> NonNull<aros_sys::Library> {
        self.mui_base
    }

    /// Refuses new objects and callbacks while the scope is taken down.
    pub(crate) fn open(&self) -> Result<(), Error> {
        if self.closed.get() {
            Err(Error::WrongScope)
        } else {
            Ok(())
        }
    }

    pub(crate) fn enter(&self) -> NativeCall<'_> {
        self.calls.set(self.calls.get() + 1);
        NativeCall(self)
    }

    /// Keeps what `value` points to until the attribute of the object gets another value.
    ///
    /// The result is the word for MUI and a guard that must live until MUI has it.
    pub(crate) fn keep(
        &self,
        object: NonNull<aros_mui_sys::Object>,
        attribute: u32,
        value: Encoded,
    ) -> Result<(usize, NativeCall<'_>), Error> {
        if let Some(new) = value.kept {
            let object = object.as_ptr().addr();
            let mut kept = self.kept.try_borrow_mut().map_err(|_| Error::Busy)?;
            let mut replaced = self.replaced.try_borrow_mut().map_err(|_| Error::Busy)?;
            kept.try_reserve(1).map_err(|_| Error::Allocation)?;
            replaced.try_reserve(1).map_err(|_| Error::Allocation)?;
            match kept
                .iter_mut()
                .find(|(owner, id, _)| (*owner, *id) == (object, attribute))
            {
                Some((_, _, old)) => replaced.push(Retired::Kept(mem::replace(old, new))),
                None => kept.push((object, attribute, new)),
            }
        }
        Ok((value.word, self.enter()))
    }

    /// Keeps what `value` points to until the scope ends.
    pub(crate) fn keep_forever(&self, value: Encoded) -> Result<usize, Error> {
        if let Some(new) = value.kept {
            let mut kept = self.kept.try_borrow_mut().map_err(|_| Error::Busy)?;
            kept.try_reserve(1).map_err(|_| Error::Allocation)?;
            kept.push((0, 0, new));
        }
        Ok(value.word)
    }

    fn string_array(&self, strings: &[&CStr]) -> Result<StringArray<'_>, Error> {
        self.open()?;
        let length = strings.len().checked_add(1).ok_or(Error::Allocation)?;
        let mut copies = Vec::new();
        copies
            .try_reserve_exact(strings.len())
            .map_err(|_| Error::Allocation)?;
        for string in strings {
            copies.push(copy_string(string)?);
        }
        let mut pointers = Vec::new();
        pointers
            .try_reserve_exact(length)
            .map_err(|_| Error::Allocation)?;
        pointers.extend(copies.iter().map(|string| string.as_ptr()));
        pointers.push(core::ptr::null());
        let mut array = KeptArray {
            _strings: copies,
            pointers: pointers.into_boxed_slice(),
        };
        let pointer = NonNull::new(array.pointers.as_mut_ptr()).ok_or(Error::Allocation)?;
        let mut retained = self
            .string_arrays
            .try_borrow_mut()
            .map_err(|_| Error::Busy)?;
        retained.try_reserve(1).map_err(|_| Error::Allocation)?;
        retained.push(array);
        Ok(StringArray {
            pointer,
            scope: self,
            _lifetime: PhantomData,
        })
    }

    /// Disposes of the objects, then of the callbacks and classes, and refuses everything that a
    /// callback tries meanwhile.
    fn finish(&self) {
        self.closed.set(true);
        let entries = self.entries.take();
        for entry in entries.into_iter().rev() {
            if entry.ownership == Ownership::Root {
                // SAFETY: roots are uniquely owned by this scope. Native
                // parents recursively dispose their transferred descendants.
                unsafe { mui_dispose_object(self.mui_base.as_ptr(), entry.raw.as_ptr()) };
            }
        }
        drop(self.replaced.take());
        drop(self.hooks.take());
        drop(self.custom_classes.take());
    }

    /// Keeps the hooks and the format of a list.
    pub(crate) fn retain_list(&self, shared: Box<Shared>, format: CString) -> Result<(), Error> {
        let mut lists = self.lists.try_borrow_mut().map_err(|_| Error::Busy)?;
        lists.try_reserve(1).map_err(|_| Error::Allocation)?;
        lists.push((shared, format));
        Ok(())
    }

    /// Drops a value when the outermost call into MUI returns.
    pub(crate) fn retire(&self, value: Retired) {
        if let Ok(mut replaced) = self.replaced.try_borrow_mut()
            && replaced.try_reserve(1).is_ok()
        {
            replaced.push(value);
        } else {
            // Without memory for the list the value stays, because MUI may still use it.
            mem::forget(value);
        }
    }

    /// Marks an object as owned by one that the scope does not know yet.
    pub(crate) fn give_away<C: Class>(&self, object: Object<'_, C>) -> Result<(), Error> {
        self.validate(object)?;
        let mut entries = self.entries.try_borrow_mut().map_err(|_| Error::Busy)?;
        let entry = &mut entries[object.index];
        if entry.ownership != Ownership::Root {
            return Err(Error::AlreadyOwned);
        }
        entry.ownership = Ownership::Foreign;
        Ok(())
    }

    /// Takes a child from its parent.
    pub(crate) fn detach<P: Class, C: Class>(
        &self,
        parent: Object<'_, P>,
        child: Object<'_, C>,
    ) -> Result<(), Error> {
        self.validate(parent)?;
        self.validate(child)?;
        let owned = Ownership::Parent {
            parent: parent.index,
        };
        {
            let mut entries = self.entries.try_borrow_mut().map_err(|_| Error::Busy)?;
            let entry = &mut entries[child.index];
            if entry.ownership != owned {
                return Err(Error::WrongScope);
            }
            entry.ownership = Ownership::Attaching {
                parent: parent.index,
            };
        }
        // SAFETY: the child is a member of the parent.
        unsafe { parent.send([OM_REMOVE_MEMBER as usize, child.raw.as_ptr().addr()])? };
        let mut entries = self.entries.try_borrow_mut().map_err(|_| Error::Busy)?;
        entries[child.index].ownership = Ownership::Root;
        Ok(())
    }

    /// Adds a new native object to the scope.
    fn register<C: Class>(
        &self,
        raw: NonNull<aros_mui_sys::Object>,
        strings: Vec<(u32, Kept)>,
    ) -> Result<Object<'_, C>, Error> {
        let mut entries = self.entries.try_borrow_mut().map_err(|_| Error::Busy)?;
        let index = entries.len();
        entries.push(Entry {
            raw,
            ownership: Ownership::Root,
        });
        let mut kept = self.kept.try_borrow_mut().map_err(|_| Error::Busy)?;
        kept.extend(
            strings
                .into_iter()
                .map(|(attribute, kept)| (raw.as_ptr().addr(), attribute, kept)),
        );
        Ok(Object {
            scope: self,
            index,
            raw,
            _class: PhantomData,
        })
    }

    /// Makes room for one object with `strings` strings, so that nothing fails once it exists.
    fn reserve(&self, strings: usize) -> Result<(), Error> {
        self.open()?;
        let mut entries = self.entries.try_borrow_mut().map_err(|_| Error::Busy)?;
        entries.try_reserve(1).map_err(|_| Error::Allocation)?;
        let mut kept = self.kept.try_borrow_mut().map_err(|_| Error::Busy)?;
        kept.try_reserve(strings).map_err(|_| Error::Allocation)
    }

    pub(crate) fn create<C: Class>(
        &self,
        mut tags: Vec<TagItem>,
        kept: Vec<(u32, Kept)>,
    ) -> Result<Object<'_, C>, Error> {
        tags.try_reserve(1).map_err(|_| Error::Allocation)?;
        tags.push(TagItem::done());

        self.reserve(kept.len())?;
        let _call = self.enter();

        // SAFETY: the class marker is sealed and NUL terminated. Every tag was
        // produced by a typed attribute and the final TAG_DONE is live for the
        // complete synchronous call.
        let raw =
            unsafe { mui_new_object_a(self.mui_base.as_ptr(), C::ID.as_ptr(), tags.as_mut_ptr()) };
        let raw = NonNull::new(raw).ok_or(Error::ObjectCreation)?;

        self.register(raw, kept)
    }

    pub(crate) fn create_from_class<C: Class>(
        &self,
        class: NonNull<aros_sys::IClass>,
        mut tags: Vec<TagItem>,
        kept: Vec<(u32, Kept)>,
    ) -> Result<Object<'_, C>, Error> {
        tags.try_reserve(1).map_err(|_| Error::Allocation)?;
        tags.push(TagItem::done());
        self.reserve(kept.len())?;
        let _call = self.enter();
        // SAFETY: the retained custom class and terminated typed tag list are
        // live for the complete synchronous construction call.
        let raw = unsafe {
            aros_sys::intuition::new_object_a(
                self.intuition_base.as_ptr(),
                class.as_ptr(),
                core::ptr::null_mut(),
                tags.as_mut_ptr(),
            )
        };
        let raw = NonNull::new(raw.cast::<aros_mui_sys::Object>()).ok_or(Error::ObjectCreation)?;
        self.register(raw, kept)
    }

    fn set<'scope, C, A>(
        &'scope self,
        object: Object<'_, C>,
        value: <A::Value as ValueKind>::Input<'scope>,
    ) -> Result<(), Error>
    where
        C: Class,
        A: SetAttribute<C>,
    {
        self.validate(object)?;
        let encoded = <A::Value as ValueKind>::encode(self, value)?;
        let (word, _call) = self.keep(object.raw, A::ID, encoded)?;
        let mut tags = [TagItem::new(A::ID, word), TagItem::done()];
        // SAFETY: both bases and the typed object are live in this scope; the
        // stack tag list is terminated and retained only for this call.
        unsafe {
            aros_sys::intuition::set_attrs_a(
                self.intuition_base.as_ptr(),
                object.raw.as_ptr(),
                tags.as_mut_ptr(),
            )
        };
        Ok(())
    }

    fn get<'scope, C, A>(
        &'scope self,
        object: Object<'scope, C>,
    ) -> Result<<A::Value as ValueKind>::Output<'scope>, Error>
    where
        C: Class,
        A: GetAttribute<C>,
        A::Value: DecodeValueKind,
    {
        self.validate(object)?;
        let mut raw = 0usize;
        // SAFETY: the object and storage are live for this synchronous typed
        // query and the generated attribute is readable for this class.
        let found = unsafe {
            aros_sys::intuition::get_attr(
                self.intuition_base.as_ptr(),
                A::ID,
                object.raw.as_ptr(),
                &mut raw,
            )
        };
        if found == 0 {
            return Err(Error::AttributeUnavailable);
        }
        <A::Value as DecodeValueKind>::decode(self, raw)
    }

    unsafe fn set_raw<C, A>(&self, object: Object<'_, C>, value: usize) -> Result<(), Error>
    where
        C: Class,
        A: RawSetAttribute<C>,
    {
        self.validate(object)?;
        let mut tags = [TagItem::new(A::ID, value), TagItem::done()];
        // SAFETY: the caller owns the complete native value contract.
        unsafe {
            aros_sys::intuition::set_attrs_a(
                self.intuition_base.as_ptr(),
                object.raw.as_ptr(),
                tags.as_mut_ptr(),
            )
        };
        Ok(())
    }

    unsafe fn get_raw<C, A>(&self, object: Object<'_, C>) -> Result<usize, Error>
    where
        C: Class,
        A: RawGetAttribute<C>,
    {
        self.validate(object)?;
        let mut value = 0usize;
        // SAFETY: the caller interprets the returned native value.
        let found = unsafe {
            aros_sys::intuition::get_attr(
                self.intuition_base.as_ptr(),
                A::ID,
                object.raw.as_ptr(),
                &mut value,
            )
        };
        if found == 0 {
            Err(Error::AttributeUnavailable)
        } else {
            Ok(value)
        }
    }

    fn validate<C: Class>(&self, object: Object<'_, C>) -> Result<(), Error> {
        if !ptr::eq(self, object.scope) {
            return Err(Error::WrongScope);
        }
        let entries = self.entries.try_borrow().map_err(|_| Error::Busy)?;
        if entries
            .get(object.index)
            .is_some_and(|entry| entry.raw == object.raw)
        {
            Ok(())
        } else {
            Err(Error::WrongScope)
        }
    }

    fn attach<P, C>(
        &self,
        parent: Object<'_, P>,
        child: Object<'_, C>,
        attachment: Attachment,
    ) -> Result<(), Error>
    where
        P: Class,
        C: Class,
    {
        self.validate(parent)?;
        self.validate(child)?;
        if parent.index == child.index {
            return Err(Error::OwnershipCycle);
        }

        {
            let mut entries = self.entries.try_borrow_mut().map_err(|_| Error::Busy)?;
            if entries[child.index].ownership != Ownership::Root {
                return Err(Error::AlreadyOwned);
            }
            let mut ancestor = Some(parent.index);
            while let Some(index) = ancestor {
                if index == child.index {
                    return Err(Error::OwnershipCycle);
                }
                ancestor = entries[index].ownership.parent();
            }
            if attachment == Attachment::WindowRoot
                && entries
                    .iter()
                    .any(|entry| entry.ownership.parent() == Some(parent.index))
            {
                return Err(Error::ParentOccupied);
            }
            entries[child.index].ownership = Ownership::Attaching {
                parent: parent.index,
            };
        }

        let _call = self.enter();
        let attached = match attachment {
            Attachment::ApplicationWindow | Attachment::FamilyChild | Attachment::GroupChild => {
                self.add_member(parent.raw, child.raw)
            }
            Attachment::ApplicationMenustrip => {
                self.set_application_menustrip(parent.raw, child.raw);
                true
            }
            Attachment::WindowRoot => {
                self.set_window_root(parent.raw, child.raw);
                true
            }
        };

        let mut entries = self.entries.try_borrow_mut().map_err(|_| Error::Busy)?;
        entries[child.index].ownership = if attached {
            Ownership::Parent {
                parent: parent.index,
            }
        } else {
            Ownership::Root
        };
        if attached {
            Ok(())
        } else {
            Err(Error::NativeOperation)
        }
    }

    fn add_member(
        &self,
        parent: NonNull<aros_mui_sys::Object>,
        child: NonNull<aros_mui_sys::Object>,
    ) -> bool {
        #[repr(C)]
        struct OpMember {
            method_id: Stacked<u32>,
            object: Stacked<*mut aros_mui_sys::Object>,
        }
        let mut message = OpMember {
            method_id: Stacked::new(OM_ADDMEMBER),
            object: Stacked::new(child.as_ptr()),
        };
        // SAFETY: both typed objects are live and the message exactly follows
        // `struct opMember`; the generated parent relation limits this call to
        // native classes whose ownership contract is OM_ADDMEMBER.
        unsafe {
            aros_sys::do_method_a(parent.as_ptr().cast(), ptr::addr_of_mut!(message).cast());
        }
        // The supported implementations have no native refusal path
        // after receiving two live objects. Its return value is not part of
        // the ownership contract.
        true
    }

    fn set_application_menustrip(
        &self,
        parent: NonNull<aros_mui_sys::Object>,
        child: NonNull<aros_mui_sys::Object>,
    ) {
        let mut tags = [
            TagItem::new(
                aros_mui_sys::MUIA_Application_Menustrip,
                child.as_ptr().addr(),
            ),
            TagItem::done(),
        ];
        // SAFETY: the generated relation permits only Menustrip here and both
        // native objects remain owned by this scope.
        unsafe {
            aros_sys::intuition::set_attrs_a(
                self.intuition_base.as_ptr(),
                parent.as_ptr(),
                tags.as_mut_ptr(),
            )
        };
    }

    fn set_window_root(
        &self,
        parent: NonNull<aros_mui_sys::Object>,
        child: NonNull<aros_mui_sys::Object>,
    ) {
        let mut tags = [
            TagItem::new(aros_mui_sys::MUIA_Window_RootObject, child.as_ptr().addr()),
            TagItem::done(),
        ];
        // SAFETY: a typed Window owns at most one typed Area root in the
        // ledger; the synchronous tag list is complete and terminated.
        unsafe {
            aros_sys::intuition::set_attrs_a(
                self.intuition_base.as_ptr(),
                parent.as_ptr(),
                tags.as_mut_ptr(),
            )
        };
    }
}

/// Copyable typed handle to native storage owned by its [`Scope`].
///
/// Copying this handle copies only the Rust reference; it does not duplicate
/// or dispose the native object. The handle is task affine and remains valid
/// until its scope ends, whether the object is a root or has been adopted by a
/// parent.
pub struct Object<'scope, C: Class> {
    scope: &'scope Arena,
    index: usize,
    raw: NonNull<aros_mui_sys::Object>,
    _class: PhantomData<C>,
}

impl<C: Class> Copy for Object<'_, C> {}

impl<C: Class> Clone for Object<'_, C> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<'scope, C: Class> Object<'scope, C> {
    /// Treats the object as one of another class that understands the same messages.
    pub(crate) fn reinterpret<Target: Class>(self) -> Object<'scope, Target> {
        Object {
            scope: self.scope,
            index: self.index,
            raw: self.raw,
            _class: PhantomData,
        }
    }

    /// Sends a message whose fields all take a stack slot.
    ///
    /// # Safety
    ///
    /// The message must be complete and valid for the class.
    pub(crate) unsafe fn send<const N: usize>(
        self,
        mut message: [usize; N],
    ) -> Result<usize, Error> {
        self.scope.validate(self)?;
        let _call = self.scope.enter();
        // SAFETY: the object is live, and a slot has the size of a pointer. The targets are little
        // endian, so a smaller field is at the beginning of its slot.
        Ok(unsafe { aros_sys::do_method_a(self.raw.as_ptr().cast(), message.as_mut_ptr().cast()) })
    }

    /// Reads an attribute without knowing its type.
    pub(crate) fn read_word(self, attribute: u32) -> Result<usize, Error> {
        self.scope.validate(self)?;
        let mut word = 0;
        // SAFETY: the object is live.
        let found = unsafe {
            aros_sys::intuition::get_attr(
                self.scope.intuition_base.as_ptr(),
                attribute,
                self.raw.as_ptr(),
                &mut word,
            )
        };
        if found == 0 {
            Err(Error::AttributeUnavailable)
        } else {
            Ok(word)
        }
    }

    /// Sets an attribute.
    ///
    /// # Safety
    ///
    /// The value must be valid for the attribute.
    pub(crate) unsafe fn write_word(self, attribute: u32, word: usize) -> Result<(), Error> {
        self.scope.validate(self)?;
        let _call = self.scope.enter();
        let mut tags = [TagItem::new(attribute, word), TagItem::done()];
        // SAFETY: the object is live and the list complete.
        unsafe {
            aros_sys::intuition::set_attrs_a(
                self.scope.intuition_base.as_ptr(),
                self.raw.as_ptr(),
                tags.as_mut_ptr(),
            );
        }
        Ok(())
    }

    /// Views this object through a supported native superclass type.
    ///
    /// This changes only the compile-time class view. It does not alter native
    /// ownership or the object's lifetime.
    pub fn upcast<Target: Class>(self) -> Object<'scope, Target>
    where
        C: crate::IsA<Target>,
    {
        Object {
            scope: self.scope,
            index: self.index,
            raw: self.raw,
            _class: PhantomData,
        }
    }

    /// Transfers native child ownership to this class-checked parent.
    ///
    /// Both handles must belong to the same scope. The child starts as a root;
    /// after a successful adoption, the native parent owns its disposal. A
    /// child already attached elsewhere, an ownership cycle, or an occupied
    /// window root is rejected.
    ///
    /// # Examples
    ///
    /// ```ignore
    /// # use aros_mui::{
    /// #     Mui,
    /// #     attributes::{GroupHoriz, TextContents, WindowTitle},
    /// #     classes::{Group, Text, Window},
    /// # };
    /// let mui = Mui::open(context)?;
    /// mui.scope(|scope| {
    ///     let label = scope.builder::<Text>().with::<TextContents>(c"Name")?.build()?;
    ///     let row = scope.builder::<Group>().with::<GroupHoriz>(true)?.build()?;
    ///     row.adopt(label)?; // the group now owns the label
    ///     let window = scope.builder::<Window>().with::<WindowTitle>(c"Form")?.build()?;
    ///     window.adopt(row)?; // the window owns the group, and through it the label
    ///     Ok::<(), aros_mui::Error>(())
    /// })?;
    /// mui.close()?;
    /// ```
    pub fn adopt<Child: Class>(self, child: Object<'scope, Child>) -> Result<(), Error>
    where
        C: ParentOf<Child>,
    {
        self.scope.attach(self, child, C::ATTACHMENT)
    }

    /// Sets a generated, typed attribute supported for this object's class.
    ///
    /// The descriptor's value type determines the Rust input. Scope-bound
    /// inputs, such as object handles and string arrays, must come from this
    /// same scope.
    ///
    /// # Examples
    ///
    /// ```ignore
    /// # use aros_mui::{Mui, attributes::{TextContents, WindowOpen}, classes::{Text, Window}};
    /// let mui = Mui::open(context)?;
    /// mui.scope(|scope| {
    ///     let label = scope.builder::<Text>().with::<TextContents>(c"Before")?.build()?;
    ///     label.set::<TextContents>(c"After")?;
    ///
    ///     let window = scope.builder::<Window>().build()?;
    ///     window.set::<WindowOpen>(false)?;
    ///     let open: bool = window.get::<WindowOpen>()?;
    ///     assert!(!open);
    ///     Ok::<(), aros_mui::Error>(())
    /// })?;
    /// mui.close()?;
    /// ```
    pub fn set<A>(self, value: <A::Value as ValueKind>::Input<'scope>) -> Result<(), Error>
    where
        A: SetAttribute<C>,
    {
        self.scope.set::<C, A>(self, value)
    }

    /// Reads a generated, typed attribute supported for this object's class.
    ///
    /// The output is decoded into its Rust value type. An unsupported or
    /// unavailable native value is returned as an [`Error`].
    pub fn get<A>(self) -> Result<<A::Value as ValueKind>::Output<'scope>, Error>
    where
        A: GetAttribute<C>,
        A::Value: DecodeValueKind,
    {
        self.scope.get::<C, A>(self)
    }

    /// Calls a safe generated method for this object's class.
    ///
    /// The method descriptor controls argument encoding and output typing.
    /// Borrowed arguments must remain valid for the current object scope.
    pub fn call<M: Method<C>>(self, arguments: M::Arguments<'scope>) -> M::Output {
        // SAFETY: Method is sealed; its implementation receives the same live
        // typed object and scope used to validate all arguments.
        unsafe { M::invoke(self.scope, self, arguments) }
    }

    /// Dispatches a generated native message whose field contracts remain an
    /// explicit expert boundary.
    ///
    /// # Safety
    ///
    /// Every pointer, lifetime, message ID, and retained resource in
    /// `message` must satisfy the native MUI method contract.
    pub unsafe fn call_raw<M: RawMethod<C>>(self, message: &mut M::Message) -> usize {
        let _call = self.scope.enter();
        // SAFETY: delegated to the caller as documented above.
        unsafe {
            aros_sys::do_method_a(
                self.raw.as_ptr().cast(),
                core::ptr::from_mut(message).cast(),
            )
        }
    }

    /// Writes an attribute through its generated raw descriptor.
    ///
    /// # Safety
    ///
    /// `value` must satisfy the native type and retention contract reported by
    /// `A::C_TYPE`.
    pub unsafe fn set_raw<A: RawSetAttribute<C>>(self, value: usize) -> Result<(), Error> {
        // SAFETY: delegated to the caller as documented above.
        unsafe { self.scope.set_raw::<C, A>(self, value) }
    }

    /// Reads a native attribute without interpreting its value.
    ///
    /// # Safety
    ///
    /// The caller must interpret and retain the returned word according to
    /// `A::C_TYPE`.
    pub unsafe fn get_raw<A: RawGetAttribute<C>>(self) -> Result<usize, Error> {
        // SAFETY: delegated to the caller as documented above.
        unsafe { self.scope.get_raw::<C, A>(self) }
    }

    pub(crate) fn scope(self) -> &'scope Arena {
        self.scope
    }

    pub(crate) fn raw(self) -> NonNull<aros_mui_sys::Object> {
        self.raw
    }
}

/// Typed construction-tag builder for one generated native class.
///
/// Builders do not own native objects. Dropping a builder discards its tags;
/// [`build`](Self::build) creates a root object registered with its scope.
pub struct Builder<'scope, C: Class> {
    scope: &'scope Arena,
    tags: Vec<TagItem>,
    kept: Vec<(u32, Kept)>,
    _class: PhantomData<C>,
}

impl<'scope, C: Class> Builder<'scope, C> {
    pub(crate) fn has_tag(&self, id: u32) -> bool {
        self.tags.iter().any(|tag| tag.tag == id)
    }

    /// Adds a tag that gives the new object the ownership of `child`.
    pub(crate) fn own<Child: Class>(
        &mut self,
        child: Object<'scope, Child>,
        tag: TagItem,
    ) -> Result<(), Error> {
        self.tags.try_reserve(1).map_err(|_| Error::Allocation)?;
        self.scope.give_away(child)?;
        self.tags.push(tag);
        Ok(())
    }

    /// Adds a typed construction attribute supported by class `C`.
    ///
    /// Values are encoded according to the generated attribute descriptor.
    /// Any scope-bound input must belong to this builder's scope.
    pub fn with<'v, A>(mut self, value: <A::Value as ValueKind>::Input<'v>) -> Result<Self, Error>
    where
        A: BuildAttribute<C>,
        'scope: 'v,
    {
        let encoded = <A::Value as ValueKind>::encode(self.scope, value)?;
        self.tags.try_reserve(1).map_err(|_| Error::Allocation)?;
        self.tags.push(TagItem::new(A::ID, encoded.word));
        if let Some(kept) = encoded.kept {
            self.kept.try_reserve(1).map_err(|_| Error::Allocation)?;
            self.kept.push((A::ID, kept));
        }
        Ok(self)
    }

    /// Creates a native root object from the accumulated attributes.
    ///
    /// The returned handle remains valid until its scope ends. It may then be
    /// attached to an allowed parent with [`Object::adopt`].
    pub fn build(self) -> Result<Object<'scope, C>, Error> {
        self.scope.create::<C>(self.tags, self.kept)
    }

    /// Adds a generated raw construction attribute.
    ///
    /// # Safety
    ///
    /// `value` must satisfy the native type and retention contract reported by
    /// `A::C_TYPE` for the complete scope lifetime. Prefer [`Self::with`] when
    /// the attribute has a safe typed descriptor.
    pub unsafe fn with_raw<A: RawBuildAttribute<C>>(mut self, value: usize) -> Result<Self, Error> {
        self.tags.try_reserve(1).map_err(|_| Error::Allocation)?;
        self.tags.push(TagItem::new(A::ID, value));
        Ok(self)
    }
}

#[cfg(test)]
mod tests {
    use super::Ownership;

    #[test]
    fn ownership_state_exposes_only_native_roots_for_disposal() {
        assert_eq!(Ownership::Root.parent(), None);
        assert_eq!(Ownership::Attaching { parent: 2 }.parent(), Some(2));
        assert_eq!(Ownership::Parent { parent: 3 }.parent(), Some(3));
    }
}
