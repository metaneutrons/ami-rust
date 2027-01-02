//! Safe methods of the standard classes that need more than an attribute.
use crate::{
    Attribute, Builder, Class, Error, GetAttribute, Notification, Object, ParentOf, Trigger,
    attribute,
    classes::{Application, Family, Group, Menuitem, Menustrip, Window},
    value,
};
use aros_mui_sys::{
    MUIA_Menuitem_Trigger, MUIA_Window_Menustrip, MUIM_Application_Load, MUIM_Application_Save,
    MUIM_Group_ExitChange, MUIM_Group_InitChange, MUIV_Application_Load_ENV,
    MUIV_Application_Load_ENVARC, TagItem,
};

/// The attribute that MUI sets when the user chooses a menu item.
#[derive(Clone, Copy, Debug)]
struct Chosen;

impl attribute::sealed::Attribute<Menuitem> for Chosen {}
impl Attribute<Menuitem> for Chosen {
    type Value = value::PointerSizedUnsigned;
    const ID: u32 = MUIA_Menuitem_Trigger;
}
impl attribute::sealed::Get<Menuitem> for Chosen {}
impl GetAttribute<Menuitem> for Chosen {}

/// Where the settings of the objects are kept (since 0.7.0).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Settings {
    /// Until the computer is switched off (`ENV:`). This is for a "Use" button.
    Session,
    /// For good (`ENVARC:`). This is for a "Save" button.
    Permanent,
}

impl Settings {
    const fn word(self) -> usize {
        match self {
            Self::Session => MUIV_Application_Load_ENV,
            Self::Permanent => MUIV_Application_Load_ENVARC,
        }
    }
}

impl<'scope> Object<'scope, Menuitem> {
    /// Starts a notification for when the user chooses this item (since 0.7.0).
    pub fn on_select(self) -> Result<Notification<'scope, Menuitem>, Error> {
        self.notify::<Chosen>(Trigger::EveryTime)
    }
}

impl<'scope> Builder<'scope, Window> {
    /// Gives the window its own menus instead of those of the application (since 0.7.0).
    ///
    /// The window owns the menu strip from then on.
    ///
    /// # Errors
    ///
    /// [`Error::AlreadyOwned`] if the menu strip belongs to something else, and
    /// [`Error::ParentOccupied`] if the window has a menu strip already.
    pub fn menus(mut self, menus: Object<'scope, Menustrip>) -> Result<Self, Error> {
        if self.has_tag(MUIA_Window_Menustrip) {
            return Err(Error::ParentOccupied);
        }
        let tag = TagItem::new(MUIA_Window_Menustrip, menus.raw().as_ptr().addr());
        self.own(menus, tag)?;
        Ok(self)
    }
}

impl Object<'_, Application> {
    /// Gives all objects with an [`ObjectID`](crate::attributes::ObjectID) the contents that were
    /// saved before (since 0.7.0).
    pub fn load_settings(self, settings: Settings) -> Result<(), Error> {
        // SAFETY: the method takes one of the two places.
        unsafe { self.send([MUIM_Application_Load as usize, settings.word()])? };
        Ok(())
    }

    /// Saves the contents of all objects with an [`ObjectID`](crate::attributes::ObjectID) under
    /// the [`ApplicationBase`](crate::attributes::ApplicationBase) of the program (since 0.7.0).
    ///
    /// [`Settings::Permanent`] is for good only. A "Save" button therefore saves both.
    pub fn save_settings(self, settings: Settings) -> Result<(), Error> {
        // SAFETY: the method takes one of the two places.
        unsafe { self.send([MUIM_Application_Save as usize, settings.word()])? };
        Ok(())
    }
}

impl<'scope, C: Class + crate::IsA<Group>> Object<'scope, C> {
    /// Changes the children of a group in an open window (since 0.7.0).
    ///
    /// `change` adopts and removes children, and then MUI arranges the window anew.
    ///
    /// # Errors
    ///
    /// The error of `change`.
    pub fn change_children<R>(self, change: impl FnOnce() -> Result<R, Error>) -> Result<R, Error> {
        // SAFETY: the message has only the method.
        unsafe { self.send([MUIM_Group_InitChange as usize])? };
        let result = change();
        // SAFETY: as above.
        unsafe { self.send([MUIM_Group_ExitChange as usize])? };
        result
    }
}

/// Parents that can give a child back.
#[doc(hidden)]
pub trait Releases: Class {}

macro_rules! releases {
    ($($class:ty),*) => { $(impl Releases for $class {})* };
}
releases!(Application, Group, Family, Menustrip, crate::classes::Menu);

impl<'scope, C: Releases> Object<'scope, C> {
    /// Takes a child out of its parent (since 0.7.0).
    ///
    /// The child belongs to the scope again and can be adopted by another parent. A group in an
    /// open window needs [`change_children`](Self::change_children) around it. A window must be
    /// closed before.
    ///
    /// # Errors
    ///
    /// [`Error::WrongScope`] if it is not a child of this object.
    pub fn release<Child: Class>(self, child: Object<'scope, Child>) -> Result<(), Error>
    where
        C: ParentOf<Child>,
    {
        self.scope().detach(self, child)
    }
}
