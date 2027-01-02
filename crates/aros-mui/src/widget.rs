//! Own widgets: classes below Area that draw themselves and handle input.
#![allow(
    non_upper_case_globals,
    reason = "the method names of MUI are patterns"
)]
use crate::{
    Arena, BuildAttribute, Error, Kept, Object, ReturnId, Scope, ValueKind,
    allocation::try_box,
    classes::Area,
    custom::RetainedCustomClass,
    native::{AreaData, EventHandler, IntuiMessage, MinMax},
};
use alloc::{boxed::Box, vec::Vec};
use aros_graphics::{Graphics, RastPortRef};
use aros_mui_sys::{
    MUIA_Window_ActiveObject, MUIM_Application_ReturnID, MUIM_AskMinMax, MUIM_Cleanup, MUIM_Draw,
    MUIM_HandleEvent, MUIM_Setup, MUIM_Window_AddEventHandler, MUIM_Window_RemEventHandler,
    MUIP_AskMinMax, MUIP_Draw, MUIP_HandleEvent, MUIP_Window_AddEventHandler, Stacked, TagItem,
};
use core::{
    cell::{Cell, RefCell, UnsafeCell},
    ffi::c_void,
    marker::PhantomData,
    ptr::NonNull,
};

const OM_NEW: u32 = 0x0101;
const OM_DISPOSE: u32 = 0x0102;

/// The largest size that MUI knows, which stands for no limit.
const UNLIMITED: i16 = 10_000;
const DRAW_OBJECT: u32 = 1;
const DRAW_UPDATE: u32 = 2;
const EVENT_EATEN: usize = 1;

const IDCMP_MOUSEBUTTONS: u32 = 0x8;
const IDCMP_MOUSEMOVE: u32 = 0x10;
const IDCMP_RAWKEY: u32 = 0x400;
const KEY_UP: u16 = 0x80;

/// A widget of your own (since 0.7.0): what it shows, how large it is and how it reacts.
///
/// The type that implements this trait is the state of one widget. MUI calls its methods while
/// the window is open. [`Scope::widget`] makes an object of it, which goes into a group like any
/// other.
///
/// # Examples
///
/// A field that changes its color on a click and tells the program about it:
///
/// ```ignore
/// use aros_graphics::{Canvas, Graphics};
/// use aros_mui::{
///     Mui, ReturnId,
///     attributes::{Frame},
///     values::FrameValue,
///     widget::{EventContext, Painter, Pen, Response, Size, SizeContext, Widget, WidgetEvent},
/// };
///
/// struct Lamp {
///     on: bool,
/// }
///
/// impl Widget for Lamp {
///     const POINTER: bool = true;
///
///     fn size(&self, context: &SizeContext) -> Size {
///         let height = context.font_height();
///         Size::at_least(2 * height, height)
///     }
///
///     fn draw(&mut self, painter: &mut Painter<'_>) -> Result<(), aros_graphics::Error> {
///         let pen = painter.pen(if self.on { Pen::Mark } else { Pen::Shadow });
///         let area = painter.area();
///         let mut canvas = painter.canvas();
///         canvas.set_pen(pen)?;
///         canvas.fill_rect(area.left, area.top, area.right(), area.bottom())
///     }
///
///     fn event(&mut self, event: WidgetEvent, _context: &EventContext) -> Response {
///         match event {
///             WidgetEvent::PointerDown { .. } => {
///                 self.on = !self.on;
///                 Response::HANDLED.redraw().return_id(ReturnId::new(1).unwrap())
///             }
///             _ => Response::IGNORED,
///         }
///     }
/// }
///
/// # fn example(context: &aros::Context) -> Result<(), aros_mui::Error> {
/// let graphics = Graphics::open(context).map_err(|_| aros_mui::Error::LibraryBaseUnavailable)?;
/// let mui = Mui::open(context)?;
/// mui.scope(|scope| {
///     let class = scope.widget::<Lamp>(&graphics)?;
///     let lamp = class.builder(Lamp { on: false }).build()?;
///     // `lamp.object()` goes into a group or a window with `adopt`.
///     lamp.update(|lamp| lamp.on = true)?; // and draws it again
///     Ok(())
/// })
/// # }
/// ```
pub trait Widget {
    /// Whether the widget gets mouse clicks, movements and the mouse wheel.
    const POINTER: bool = false;
    /// Whether the widget gets keys.
    const KEYS: bool = false;

    /// Returns how large the widget can be, without its frame.
    fn size(&self, context: &SizeContext) -> Size;

    /// Draws the widget. MUI has drawn the frame and the background before.
    ///
    /// What is drawn outside of [`Painter::area`] is cut off. An error ends the drawing and has no
    /// other effect.
    fn draw(&mut self, painter: &mut Painter<'_>) -> Result<(), aros_graphics::Error>;

    /// Reacts to input. Only widgets with [`POINTER`](Self::POINTER) or [`KEYS`](Self::KEYS) get
    /// any.
    fn event(&mut self, event: WidgetEvent, context: &EventContext) -> Response {
        let _ = (event, context);
        Response::IGNORED
    }
}

/// How large a [`Widget`] can be, in pixels and without its frame.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Size {
    /// The smallest width and height.
    pub min: (u16, u16),
    /// The width and height when the window opens for the first time.
    pub default: (u16, u16),
    /// The largest width and height.
    pub max: (u16, u16),
}

impl Size {
    /// Exactly this size.
    pub const fn fixed(width: u16, height: u16) -> Self {
        let size = (width, height);
        Self {
            min: size,
            default: size,
            max: size,
        }
    }

    /// This size at first, and larger when the window is made larger.
    pub const fn at_least(width: u16, height: u16) -> Self {
        Self {
            min: (width, height),
            default: (width, height),
            max: (UNLIMITED as u16, UNLIMITED as u16),
        }
    }
}

/// What [`Widget::size`] can base the size on.
#[derive(Clone, Copy, Debug)]
pub struct SizeContext {
    font: (u16, u16),
}

impl SizeContext {
    /// The height of a line of text in the font of the widget.
    pub const fn font_height(&self) -> u16 {
        self.font.1
    }

    /// The nominal width of a character in the font of the widget.
    pub const fn font_width(&self) -> u16 {
        self.font.0
    }
}

/// The rectangle of a widget in the coordinates of its window, without the frame.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WidgetArea {
    /// The leftmost column.
    pub left: i16,
    /// The topmost line.
    pub top: i16,
    /// The width in pixels.
    pub width: i16,
    /// The height in pixels.
    pub height: i16,
}

impl WidgetArea {
    /// The rightmost column.
    pub const fn right(&self) -> i16 {
        self.left.saturating_add(self.width).saturating_sub(1)
    }

    /// The bottommost line.
    pub const fn bottom(&self) -> i16 {
        self.top.saturating_add(self.height).saturating_sub(1)
    }

    /// Whether a position relative to the widget is inside of it.
    pub const fn contains(&self, x: i16, y: i16) -> bool {
        x >= 0 && y >= 0 && x < self.width && y < self.height
    }
}

/// The colors of the user interface, as the user has chosen them.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Pen {
    /// The bright side of a raised frame.
    Shine,
    /// Between the bright side and the background.
    HalfShine,
    /// The background of a window.
    Background,
    /// Between the background and the dark side.
    HalfShadow,
    /// The dark side of a raised frame.
    Shadow,
    /// Text.
    Text,
    /// Filled parts, such as the title bar of the active window.
    Fill,
    /// Marked parts.
    Mark,
}

/// Draws into the area of a widget.
pub struct Painter<'a> {
    graphics: &'a Graphics<'a>,
    rastport: NonNull<c_void>,
    pens: [u16; 8],
    area: WidgetArea,
    font: (u16, u16),
    baseline: u16,
}

impl Painter<'_> {
    /// The area of the widget. Drawing needs its position, because the canvas is that of the
    /// whole window.
    pub const fn area(&self) -> WidgetArea {
        self.area
    }

    /// The number of a color of the user interface, for
    /// [`Canvas::set_pen`](aros_graphics::Canvas::set_pen).
    pub const fn pen(&self, pen: Pen) -> u32 {
        self.pens[pen as usize] as u32
    }

    /// The height of a line of text in the font of the widget, which the canvas uses.
    pub const fn font_height(&self) -> u16 {
        self.font.1
    }

    /// The distance from the top of a line of text to its baseline. Text is drawn at the baseline.
    pub const fn font_baseline(&self) -> u16 {
        self.baseline
    }

    /// The canvas with all drawing functions of [`aros_graphics::Canvas`]. The functions of
    /// `aros-cybergraphics` for true color use it as well.
    pub fn canvas(&mut self) -> RastPortRef<'_, '_> {
        // SAFETY: MUI lends the rastport of the window for the time of the drawing, and the
        // painter does not live longer.
        unsafe { RastPortRef::borrow(self.graphics, self.rastport.as_ptr(), self) }
    }
}

/// A mouse button.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PointerButton {
    /// The left button.
    Left,
    /// The right button. It opens the menus unless the window gives it to its widgets.
    Right,
    /// The middle button.
    Middle,
}

/// Input for a [`Widget`]. Positions are relative to the widget.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum WidgetEvent {
    /// A mouse button was pressed on the widget.
    PointerDown {
        /// The button.
        button: PointerButton,
        /// The column.
        x: i16,
        /// The line.
        y: i16,
    },
    /// A mouse button that was pressed on the widget was released, wherever the pointer is now.
    PointerUp {
        /// The button.
        button: PointerButton,
        /// The column, which can be outside of the widget.
        x: i16,
        /// The line, which can be outside of the widget.
        y: i16,
    },
    /// The mouse was moved, wherever the pointer is.
    PointerMove {
        /// The column, which can be outside of the widget.
        x: i16,
        /// The line, which can be outside of the widget.
        y: i16,
    },
    /// The mouse wheel was turned on the widget.
    Wheel {
        /// Columns, positive to the right.
        columns: i8,
        /// Lines, positive downwards.
        lines: i8,
    },
    /// A key was pressed or released. Use [`EventContext::is_active`] to ignore keys that are
    /// meant for another widget.
    Key {
        /// The position of the key on the keyboard (the raw key code without the release bit).
        code: u16,
        /// Shift, Alt, Control and Amiga keys, as in `devices/inputevent.h`.
        qualifiers: u16,
        /// Whether the key was pressed.
        pressed: bool,
    },
    /// A key with a fixed meaning such as an arrow key or Return, as the user has set them in the
    /// preferences of MUI. The number is one of the `MUIKEY_*` constants.
    Command(i32),
}

/// The surroundings of an event.
#[derive(Clone, Copy, Debug)]
pub struct EventContext {
    area: WidgetArea,
    active: bool,
}

impl EventContext {
    /// The area of the widget in its window.
    pub const fn area(&self) -> WidgetArea {
        self.area
    }

    /// Whether the widget is the active one of its window, which gets the keys.
    pub const fn is_active(&self) -> bool {
        self.active
    }
}

/// What a [`Widget`] wants after an event.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use]
pub struct Response {
    handled: bool,
    redraw: bool,
    activate: bool,
    id: Option<ReturnId>,
}

impl Response {
    /// The event was not for this widget, and others get it.
    pub const IGNORED: Self = Self {
        handled: false,
        redraw: false,
        activate: false,
        id: None,
    };
    /// The event is done, and no other widget gets it.
    pub const HANDLED: Self = Self {
        handled: true,
        ..Self::IGNORED
    };

    /// Also draws the widget again.
    pub const fn redraw(mut self) -> Self {
        self.redraw = true;
        self
    }

    /// Also makes the widget the active one of its window, so that it gets the keys.
    pub const fn activate(mut self) -> Self {
        self.activate = true;
        self
    }

    /// Also sends this ID to the event loop of the application.
    pub const fn return_id(mut self, id: ReturnId) -> Self {
        self.id = Some(id);
        self
    }
}

/// A class of widgets with the state `W`, registered in a scope.
pub struct WidgetClass<'scope, W: Widget> {
    class: NonNull<aros_sys::IClass>,
    scope: &'scope Arena,
    graphics: &'scope Graphics<'scope>,
    _widget: PhantomData<fn(W) -> W>,
}

impl<W: Widget> Copy for WidgetClass<'_, W> {}

impl<W: Widget> Clone for WidgetClass<'_, W> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<'scope, W: Widget> WidgetClass<'scope, W> {
    /// Starts a widget with this state.
    pub fn builder(self, state: W) -> WidgetBuilder<'scope, W> {
        WidgetBuilder {
            class: self,
            state,
            tags: Vec::new(),
            kept: Vec::new(),
        }
    }
}

/// Collects the attributes of a widget, such as its frame.
pub struct WidgetBuilder<'scope, W: Widget> {
    class: WidgetClass<'scope, W>,
    state: W,
    tags: Vec<TagItem>,
    kept: Vec<(u32, Kept)>,
}

impl<'scope, W: Widget> WidgetBuilder<'scope, W> {
    /// Sets an attribute of [`Area`].
    ///
    /// # Errors
    ///
    /// As [`Builder::with`](crate::Builder::with).
    pub fn with<'v, A>(mut self, value: <A::Value as ValueKind>::Input<'v>) -> Result<Self, Error>
    where
        A: BuildAttribute<Area>,
        'scope: 'v,
    {
        let encoded = <A::Value as ValueKind>::encode(self.class.scope, value)?;
        self.tags.try_reserve(1).map_err(|_| Error::Allocation)?;
        self.tags.push(TagItem::new(A::ID, encoded.word));
        if let Some(kept) = encoded.kept {
            self.kept.try_reserve(1).map_err(|_| Error::Allocation)?;
            self.kept.push((A::ID, kept));
        }
        Ok(self)
    }

    /// Creates the widget. It lives until the scope ends, like every object.
    ///
    /// # Errors
    ///
    /// [`Error::ObjectCreation`] or [`Error::Allocation`] without enough memory.
    pub fn build(self) -> Result<WidgetObject<'scope, W>, Error> {
        let WidgetClass {
            class,
            scope,
            graphics,
            ..
        } = self.class;
        let instance = try_box(Instance {
            state: RefCell::new(self.state),
            graphics: NonNull::from(graphics).cast(),
            mui_base: scope.mui_base(),
            intuition_base: scope.intuition_base(),
            // SAFETY: the class was made by MUI as a subclass of Area.
            area_offset: unsafe { (*class.as_ref().super_class).instance_offset.into() },
            missed: Cell::new(false),
            held: Cell::new(0),
            handler: UnsafeCell::new(EventHandler {
                node: [core::ptr::null_mut(); 2],
                reserved: 0,
                priority: 0,
                flags: 0,
                object: core::ptr::null_mut(),
                class: class.as_ptr().cast(),
                events: if W::POINTER {
                    IDCMP_MOUSEBUTTONS | IDCMP_MOUSEMOVE
                } else {
                    0
                } | if W::KEYS || W::POINTER {
                    // The mouse wheel sends keys.
                    IDCMP_RAWKEY
                } else {
                    0
                },
            }),
        })?;
        let object = scope.create_from_class::<Area>(class, self.tags, self.kept)?;
        let instance = NonNull::from(Box::leak(instance));
        // SAFETY: the dispatcher has set the slot of the new object to null, and it is not in a
        // window yet. The box belongs to the object from here on, which frees it with OM_DISPOSE.
        unsafe {
            (*instance.as_ref().handler.get()).object = object.raw().as_ptr().cast();
            slot::<W>(class, object.raw()).write(instance.as_ptr());
        }
        Ok(WidgetObject {
            object,
            instance,
            _widget: PhantomData,
        })
    }
}

/// A widget in a scope.
pub struct WidgetObject<'scope, W: Widget> {
    object: Object<'scope, Area>,
    instance: NonNull<Instance<W>>,
    _widget: PhantomData<fn(W) -> W>,
}

impl<W: Widget> Copy for WidgetObject<'_, W> {}

impl<W: Widget> Clone for WidgetObject<'_, W> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<'scope, W: Widget> WidgetObject<'scope, W> {
    /// The MUI object, to put it into a group, set its attributes and connect notifications.
    pub fn object(self) -> Object<'scope, Area> {
        self.object
    }

    /// Gives `read` the state of the widget.
    ///
    /// # Errors
    ///
    /// [`Error::Busy`] if the state is in use, which is the case while one of its own methods
    /// runs.
    pub fn read<R>(self, read: impl FnOnce(&W) -> R) -> Result<R, Error> {
        self.object.scope().open()?;
        // SAFETY: the object frees the instance only when the scope ends, and then `open` fails.
        let instance = unsafe { self.instance.as_ref() };
        let result = read(&*instance.state.try_borrow().map_err(|_| Error::Busy)?);
        self.draw_missed(instance);
        Ok(result)
    }

    /// Lets `change` change the state of the widget and draws it again if it is visible.
    ///
    /// # Errors
    ///
    /// As [`read`](Self::read).
    pub fn update<R>(self, change: impl FnOnce(&mut W) -> R) -> Result<R, Error> {
        self.object.scope().open()?;
        // SAFETY: as in `read`.
        let instance = unsafe { self.instance.as_ref() };
        let result = change(&mut *instance.state.try_borrow_mut().map_err(|_| Error::Busy)?);
        instance.missed.set(true);
        self.draw_missed(instance);
        Ok(result)
    }

    fn draw_missed(self, instance: &Instance<W>) {
        let _call = self.object.scope().enter();
        // SAFETY: the object is live.
        unsafe { instance.draw_missed(self.object.raw()) };
    }
}

impl<'scope> Scope<'scope, '_> {
    /// Registers the class for widgets of the type `W` (since 0.7.0).
    ///
    /// The state may borrow what is declared outside of the scope, like a [hook](Self::hook).
    ///
    /// # Errors
    ///
    /// [`Error::CustomClassCreation`] if MUI cannot make the class.
    pub fn widget<W>(
        &'scope self,
        graphics: &'scope Graphics<'_>,
    ) -> Result<WidgetClass<'scope, W>, Error>
    where
        W: Widget + 'scope,
    {
        let arena = self.arena();
        let class = RetainedCustomClass::create(
            arena,
            <Area as crate::Class>::ID,
            core::mem::size_of::<*mut Instance<W>>() as u32,
            dispatch::<W> as *mut c_void,
        )?;
        Ok(WidgetClass {
            class,
            scope: arena,
            graphics,
            _widget: PhantomData,
        })
    }
}

struct Instance<W> {
    state: RefCell<W>,
    graphics: NonNull<Graphics<'static>>,
    mui_base: NonNull<aros_sys::Library>,
    intuition_base: NonNull<aros_sys::Library>,
    // Where the data of the class Area is in the object. It is aligned on some systems only.
    area_offset: usize,
    // Drawing was asked for while the state was in use.
    missed: Cell<bool>,
    // The mouse buttons that were pressed on the widget.
    held: Cell<u8>,
    handler: UnsafeCell<EventHandler>,
}

impl<W> Instance<W> {
    /// # Safety
    ///
    /// `object` must be the live object of this instance, and nothing may change the data while
    /// it is borrowed.
    unsafe fn area_data<'a>(&self, object: NonNull<aros_mui_sys::Object>) -> &'a AreaData {
        // SAFETY: every object of a class below Area has the data there.
        unsafe { &*object.as_ptr().cast::<u8>().add(self.area_offset).cast() }
    }
}

impl<W: Widget> Instance<W> {
    /// # Safety
    ///
    /// `object` must be the live object of this instance.
    unsafe fn draw_missed(&self, object: NonNull<aros_mui_sys::Object>) {
        if self.missed.replace(false) {
            // SAFETY: as above. MUI does nothing if the object is not visible.
            unsafe {
                aros_mui_sys::mui_redraw(self.mui_base.as_ptr(), object.as_ptr(), DRAW_OBJECT);
            }
        }
    }

    /// # Safety
    ///
    /// `object` must be the live object of this instance, between setup and cleanup.
    unsafe fn draw(&self, object: NonNull<aros_mui_sys::Object>) {
        let Ok(mut state) = self.state.try_borrow_mut() else {
            self.missed.set(true);
            return;
        };
        // SAFETY: MUI draws only after setup, when the render info and its contents are valid.
        unsafe {
            let data = self.area_data(object);
            let Some(info) = NonNull::new(data.render_info) else {
                return;
            };
            let info = info.as_ref();
            let area = area(data);
            let Some(rastport) = NonNull::new(info.rastport) else {
                return;
            };
            if area.width <= 0 || area.height <= 0 || info.pens.is_null() {
                return;
            }
            let graphics = self.graphics.as_ref();
            let (font, baseline) = match NonNull::new(data.font) {
                Some(font) => {
                    if let Ok(base) = graphics.raw_base() {
                        aros_sys::graphics::set_font(base, rastport.as_ptr(), font.as_ptr().cast());
                    }
                    let font = font.as_ref();
                    ((font.width, font.height), font.baseline)
                }
                None => ((8, 8), 6),
            };
            let mut painter = Painter {
                graphics,
                rastport,
                pens: info.pens.cast::<[u16; 8]>().read(),
                area,
                font,
                baseline,
            };
            let base = self.mui_base.as_ptr();
            let info = data.render_info.cast();
            let clip = aros_mui_sys::mui_add_clipping(
                base,
                info,
                area.left,
                area.top,
                area.width,
                area.height,
            );
            let _ = state.draw(&mut painter);
            aros_mui_sys::mui_remove_clipping(base, info, clip);
        }
    }

    /// # Safety
    ///
    /// As [`draw`](Self::draw), and `message` must be null or a live message.
    unsafe fn event(
        &self,
        object: NonNull<aros_mui_sys::Object>,
        message: *const IntuiMessage,
        command: i32,
    ) -> usize {
        // SAFETY: the object is set up, because its handler is registered only then.
        let data = unsafe { self.area_data(object) };
        let area = area(data);
        // SAFETY: as documented above.
        let Some(event) = decode::<W>(unsafe { message.as_ref() }, command, area, &self.held)
        else {
            return 0;
        };
        let Some(info) = NonNull::new(data.render_info) else {
            return 0;
        };
        // SAFETY: the render info is valid between setup and cleanup.
        let window = unsafe { info.as_ref().window_object };
        let mut active = 0usize;
        // SAFETY: the window object is live, and the attribute is readable.
        unsafe {
            aros_sys::intuition::get_attr(
                self.intuition_base.as_ptr(),
                MUIA_Window_ActiveObject,
                window.cast(),
                &mut active,
            );
        }
        let context = EventContext {
            area,
            active: active == object.as_ptr().addr(),
        };
        let response = match self.state.try_borrow_mut() {
            Ok(mut state) => state.event(event, &context),
            Err(_) => return 0,
        };
        if response.activate && !context.active {
            let mut tags = [
                TagItem::new(MUIA_Window_ActiveObject, object.as_ptr().addr()),
                TagItem::done(),
            ];
            // SAFETY: the object is in this window.
            unsafe {
                aros_sys::intuition::set_attrs_a(
                    self.intuition_base.as_ptr(),
                    window.cast(),
                    tags.as_mut_ptr(),
                );
            }
        }
        if response.redraw {
            self.missed.set(true);
        }
        // SAFETY: the object is live.
        unsafe { self.draw_missed(object) };
        if let Some(id) = response.id {
            // SAFETY: the object is live and in the window of an application.
            unsafe { send_return_id(self.intuition_base, object, id) };
        }
        if response.handled { EVENT_EATEN } else { 0 }
    }
}

/// # Safety
///
/// `object` must be a live MUI object.
unsafe fn send_return_id(
    intuition: NonNull<aros_sys::Library>,
    object: NonNull<aros_mui_sys::Object>,
    id: ReturnId,
) {
    let mut application = 0usize;
    // SAFETY: the attribute is readable for all objects and gives the application or null.
    unsafe {
        aros_sys::intuition::get_attr(
            intuition.as_ptr(),
            aros_mui_sys::MUIA_ApplicationObject,
            object.as_ptr(),
            &mut application,
        );
    }
    if let Some(application) = NonNull::new(application as *mut c_void) {
        let mut message = [
            Stacked::new(MUIM_Application_ReturnID as usize),
            Stacked::new(id.get() as usize),
        ];
        // SAFETY: the message has the two words of the method.
        unsafe {
            aros_sys::do_method_a(application.as_ptr().cast(), message.as_mut_ptr().cast());
        }
    }
}

fn area(data: &AreaData) -> WidgetArea {
    WidgetArea {
        left: data.left.saturating_add(data.add_left.into()),
        top: data.top.saturating_add(data.add_top.into()),
        width: data.width.saturating_sub(data.sub_width.into()),
        height: data.height.saturating_sub(data.sub_height.into()),
    }
}

/// Translates an event, or returns `None` if it is not for the widget.
fn decode<W: Widget>(
    message: Option<&IntuiMessage>,
    command: i32,
    area: WidgetArea,
    held: &Cell<u8>,
) -> Option<WidgetEvent> {
    if command >= 0 {
        return W::KEYS.then_some(WidgetEvent::Command(command));
    }
    let message = message?;
    let x = message.mouse_x.saturating_sub(area.left);
    let y = message.mouse_y.saturating_sub(area.top);
    let inside = area.contains(x, y);
    let pressed = message.code & KEY_UP == 0;
    let code = message.code & !KEY_UP;
    match message.class {
        IDCMP_MOUSEMOVE if W::POINTER => Some(WidgetEvent::PointerMove { x, y }),
        IDCMP_MOUSEBUTTONS if W::POINTER => {
            let button = match code {
                0x68 => PointerButton::Left,
                0x69 => PointerButton::Right,
                0x6a => PointerButton::Middle,
                _ => return None,
            };
            let bit = 1 << (code - 0x68);
            if pressed && inside {
                held.set(held.get() | bit);
                Some(WidgetEvent::PointerDown { button, x, y })
            } else if !pressed && held.get() & bit != 0 {
                held.set(held.get() & !bit);
                Some(WidgetEvent::PointerUp { button, x, y })
            } else {
                None
            }
        }
        IDCMP_RAWKEY => {
            let (columns, lines) = match code {
                0x7a => (0, -1),
                0x7b => (0, 1),
                0x7c => (-1, 0),
                0x7d => (1, 0),
                _ => {
                    return W::KEYS.then_some(WidgetEvent::Key {
                        code,
                        qualifiers: message.qualifier,
                        pressed,
                    });
                }
            };
            (W::POINTER && inside && pressed).then_some(WidgetEvent::Wheel { columns, lines })
        }
        _ => None,
    }
}

unsafe extern "C" fn dispatch<W: Widget>(
    class: *mut aros_sys::IClass,
    object: *mut aros_sys::Object,
    message: aros_sys::Msg,
) -> usize {
    let (Some(class), Some(message)) = (NonNull::new(class), NonNull::new(message)) else {
        return 0;
    };
    let parent = || {
        // SAFETY: the unchanged message goes to the superclass.
        unsafe { aros_sys::do_super_method_a(class.as_ptr(), object, message.as_ptr()) }
    };
    // SAFETY: every message begins with the method, a u32 in a stack slot.
    let method = unsafe { message.cast::<u32>().read() };
    if method == OM_NEW {
        let created = parent();
        if let Some(created) = NonNull::new(created as *mut aros_mui_sys::Object) {
            // SAFETY: the new object has the instance data of this class. `build` fills the slot.
            unsafe { slot::<W>(class, created).write(core::ptr::null_mut()) };
        }
        return created;
    }
    let Some(object) = NonNull::new(object.cast::<aros_mui_sys::Object>()) else {
        return 0;
    };
    // SAFETY: the object is one of this class, so it has the slot.
    let slot = unsafe { slot::<W>(class, object) };
    // SAFETY: as above.
    let Some(pointer) = NonNull::new(unsafe { slot.read() }) else {
        return parent();
    };
    if method == OM_DISPOSE {
        // The superclass may still send methods, which must not find the state any more.
        // SAFETY: the object owns the instance.
        unsafe { slot.write(core::ptr::null_mut()) };
        let result = parent();
        // SAFETY: nothing refers to the instance any more.
        unsafe { drop(Box::from_raw(pointer.as_ptr())) };
        return result;
    }
    // SAFETY: the object frees its instance only with OM_DISPOSE.
    let instance = unsafe { pointer.as_ref() };
    match method {
        MUIM_AskMinMax => {
            let result = parent();
            // SAFETY: MUI passes a structure that the superclass has filled in, and the font is
            // set between setup and cleanup.
            unsafe {
                let info = message.cast::<MUIP_AskMinMax>().as_ref().MinMaxInfo.0;
                let font = instance.area_data(object).font.as_ref();
                let font = font.map_or((8, 8), |font| (font.width, font.height));
                if let (Some(info), Ok(state)) =
                    (info.cast::<MinMax>().as_mut(), instance.state.try_borrow())
                {
                    add_size(info, state.size(&SizeContext { font }));
                }
            }
            result
        }
        MUIM_Setup => {
            let result = parent();
            if result != 0 {
                // SAFETY: the object is set up.
                unsafe { send_handler(instance, object, MUIM_Window_AddEventHandler) };
            }
            result
        }
        MUIM_Cleanup => {
            instance.held.set(0);
            // SAFETY: the object is still set up.
            unsafe { send_handler(instance, object, MUIM_Window_RemEventHandler) };
            parent()
        }
        MUIM_Draw => {
            let result = parent();
            // SAFETY: the message is that of the method, and MUI draws only after setup. The class Area
            // has put the flags of the object into it.
            unsafe {
                let flags = message.cast::<MUIP_Draw>().as_ref().flags.0;
                if flags & (DRAW_OBJECT | DRAW_UPDATE) != 0 {
                    instance.draw(object);
                }
            }
            result
        }
        // The superclass has its own handler and does not need the events of this one.
        // SAFETY: the message is that of the method.
        MUIM_HandleEvent => unsafe {
            let message = message.cast::<MUIP_HandleEvent>().as_ref();
            instance.event(object, message.imsg.0.cast(), message.muikey.0)
        },
        _ => parent(),
    }
}

/// Adds or removes the event handler of the widget.
///
/// # Safety
///
/// The object must be set up, and every handler that is added must be removed before cleanup.
unsafe fn send_handler<W>(
    instance: &Instance<W>,
    object: NonNull<aros_mui_sys::Object>,
    method: u32,
) {
    // SAFETY: as documented above. The handler lives in the box of the instance.
    unsafe {
        if (*instance.handler.get()).events == 0 {
            return;
        }
        let Some(info) = NonNull::new(instance.area_data(object).render_info) else {
            return;
        };
        let mut message = MUIP_Window_AddEventHandler {
            MethodID: Stacked::new(method),
            ehnode: Stacked::new(instance.handler.get().cast()),
        };
        aros_sys::do_method_a(
            info.as_ref().window_object.cast(),
            core::ptr::addr_of_mut!(message).cast(),
        );
    }
}

/// Adds the size of the contents to that of the frame.
fn add_size(info: &mut MinMax, size: Size) {
    let limit = |value: u16| value.min(UNLIMITED as u16) as i16;
    let add = |to: &mut i16, value: u16| *to = to.saturating_add(limit(value)).min(UNLIMITED);
    let default = (
        size.default.0.max(size.min.0),
        size.default.1.max(size.min.1),
    );
    let max = (size.max.0.max(default.0), size.max.1.max(default.1));
    add(&mut info.min_width, size.min.0);
    add(&mut info.min_height, size.min.1);
    add(&mut info.default_width, default.0);
    add(&mut info.default_height, default.1);
    add(&mut info.max_width, max.0);
    add(&mut info.max_height, max.1);
}

/// # Safety
///
/// `object` must be an object of `class`.
unsafe fn slot<W>(
    class: NonNull<aros_sys::IClass>,
    object: NonNull<aros_mui_sys::Object>,
) -> *mut *mut Instance<W> {
    // SAFETY: the class was made with room for one pointer.
    unsafe {
        let offset = class.as_ref().instance_offset as usize;
        object.as_ptr().cast::<u8>().add(offset).cast()
    }
}
