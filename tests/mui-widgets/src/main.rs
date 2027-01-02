//! Tests own widgets, typed lists, the event loop, menus and the external classes of MUI with
//! input that the program sends to itself through input.device.
#![no_main]
#![no_std]

extern crate alloc;

use alloc::{ffi::CString, format, rc::Rc, string::String, vec, vec::Vec};
use aros::{AppStatus, BytePath, Context, Library, Stdout};
use aros_graphics::{Canvas, Graphics};
use aros_mui::{
    Error, LoopControl, LoopEvent, LoopExit, Mui, Object, ReturnId, Settings,
    attributes::{
        ApplicationBase, Frame, GroupActivePage, MenuTitle, MenuitemTitle, ObjectID,
        StringContents, WindowID, WindowOpen, WindowTitle, WindowWindow,
    },
    classes::{self, Application, Group, Menu, Menuitem, Menustrip, Rectangle, Window},
    external::{
        BetterString, Busy, BusySpeed, EditCommand, HotkeyString, Lamp, LampColor, NBalance,
        TextEditor, TextEditorContents, TextEditorHasChanged, TextPosition,
    },
    list::{CellText, Column, Position, Row, RowList},
    values::FrameValue,
    widget::{
        EventContext, Painter, Pen, PointerButton, Response, Size, SizeContext, Widget, WidgetArea,
        WidgetEvent,
    },
};
use aros_sys::ndk;
use aros_timer::Timer;
use core::{
    cell::{Cell, RefCell},
    cmp::Ordering,
    fmt::Write,
    mem,
    ptr::null_mut,
    time::Duration,
};

/// Notes the line of a check that fails.
macro_rules! check {
    ($context:expr, $good:ident, $check:expr) => {
        if !$check {
            $good = false;
            $context.diagnostic(b"check failed in line", line!().into());
        }
    };
}

/// Sends input as if it came from mouse and keyboard.
struct Input<'a> {
    base: *mut ndk::Library,
    port: *mut ndk::MsgPort,
    request: *mut ndk::IOStdReq,
    _exec: Library<'a>,
}

impl<'a> Input<'a> {
    fn open(context: &'a Context) -> Option<Self> {
        let exec = Library::open(context, &BytePath::new(b"exec.library").ok()?, 36).ok()?;
        // SAFETY: the base is used only while the library is open, and the request is complete.
        unsafe {
            let base: *mut ndk::Library = exec.raw_base()?.cast();
            let port = ndk::exec::CreateMsgPort(base);
            let size = mem::size_of::<ndk::IOStdReq>() as u32;
            let request: *mut ndk::IOStdReq = ndk::exec::CreateIORequest(base, port, size).cast();
            let name = c"input.device".as_ptr().cast();
            if request.is_null() || ndk::exec::OpenDevice(base, name, 0, request.cast(), 0) != 0 {
                return None;
            }
            Some(Self {
                base,
                port,
                request,
                _exec: exec,
            })
        }
    }

    fn send(&self, class: u8, code: u16, x: i16, y: i16) {
        // SAFETY: the device copies the event during the call.
        unsafe {
            let mut event: ndk::InputEvent = mem::zeroed();
            event.ie_Class = class;
            event.ie_Code = code;
            event.ie_position.ie_xy.ie_x = x;
            event.ie_position.ie_xy.ie_y = y;
            (*self.request).io_Command = ndk::IND_WRITEEVENT as u16;
            (*self.request).io_Data = (&raw mut event).cast();
            (*self.request).io_Length = mem::size_of::<ndk::InputEvent>() as _;
            ndk::exec::DoIO(self.base, self.request.cast());
        }
    }

    fn pointer(&self, x: i16, y: i16) {
        self.send(ndk::IECLASS_POINTERPOS as u8, 0, x, y);
    }

    fn button(&self, pressed: bool) {
        let code = 0x68 | if pressed { 0 } else { 0x80 };
        self.send(ndk::IECLASS_RAWMOUSE as u8, code, 0, 0);
    }

    fn key(&self, code: u16) {
        self.send(ndk::IECLASS_RAWKEY as u8, code, 0, 0);
        self.send(ndk::IECLASS_RAWKEY as u8, code | 0x80, 0, 0);
    }
}

impl Drop for Input<'_> {
    fn drop(&mut self) {
        // SAFETY: the device is open and idle.
        unsafe {
            ndk::exec::CloseDevice(self.base, self.request.cast());
            ndk::exec::DeleteIORequest(self.base, self.request.cast());
            ndk::exec::DeleteMsgPort(self.base, self.port);
        }
    }
}

/// Runs the event loop for a while and returns the IDs that arrived.
fn wait(app: Object<'_, Application>, timer: &Timer<'_>, time: u64) -> Result<Vec<u32>, Error> {
    let mut ids = Vec::new();
    let alarm = timer
        .start(Duration::from_millis(time))
        .map_err(|_| Error::NativeOperation)?;
    let end = app.run_with_signals(timer.signal_mask(), |event| match event {
        LoopEvent::ReturnId(id) => {
            ids.push(id);
            LoopControl::Continue
        }
        LoopEvent::Signals(_) if alarm.is_finished().unwrap_or(true) => LoopControl::Exit,
        LoopEvent::Signals(_) => LoopControl::Continue,
    })?;
    if end == LoopExit::Signals(timer.signal_mask()) {
        Ok(ids)
    } else {
        Err(Error::NativeOperation)
    }
}

/// The left and top edge of an open window.
fn edges(window: Object<'_, Window>) -> Option<(i16, i16)> {
    // SAFETY: MUI returns the window or null.
    unsafe {
        let window = window.get_raw::<WindowWindow>().ok()? as *const ndk::Window;
        window
            .as_ref()
            .map(|window| (window.LeftEdge, window.TopEdge))
    }
}

struct Pad<'a> {
    draws: u32,
    color: Option<u32>,
    area: Option<WidgetArea>,
    events: Vec<WidgetEvent>,
    active: bool,
    alive: &'a Cell<u32>,
}

impl<'a> Pad<'a> {
    fn new(alive: &'a Cell<u32>) -> Self {
        alive.set(alive.get() + 1);
        Self {
            draws: 0,
            color: None,
            area: None,
            events: Vec::new(),
            active: false,
            alive,
        }
    }
}

impl Drop for Pad<'_> {
    fn drop(&mut self) {
        self.alive.set(self.alive.get() - 1);
    }
}

impl Widget for Pad<'_> {
    const POINTER: bool = true;
    const KEYS: bool = true;

    fn size(&self, context: &SizeContext) -> Size {
        Size::fixed(80, 2 * context.font_height())
    }

    fn draw(&mut self, painter: &mut Painter<'_>) -> Result<(), aros_graphics::Error> {
        self.draws += 1;
        let area = painter.area();
        self.area = Some(area);
        let (fill, text) = (painter.pen(Pen::Fill), painter.pen(Pen::Text));
        let baseline = area.top + painter.font_baseline() as i16;
        let mut canvas = painter.canvas();
        canvas.set_pen(fill)?;
        // This is larger than the widget and must not touch its surroundings.
        canvas.fill_rect(
            area.left - 3,
            area.top - 3,
            area.right() + 3,
            area.bottom() + 3,
        )?;
        self.color = canvas.read_pixel(area.right(), area.bottom())?;
        canvas.set_pen(text)?;
        canvas.move_to(area.left, baseline)?;
        canvas.text(b"Pad")
    }

    fn event(&mut self, event: WidgetEvent, context: &EventContext) -> Response {
        self.active = context.is_active();
        match event {
            WidgetEvent::PointerMove { .. } => return Response::IGNORED,
            WidgetEvent::PointerDown { .. } => {
                self.events.push(event);
                Response::HANDLED
                    .redraw()
                    .activate()
                    .return_id(ReturnId::new(77).expect("not zero"))
            }
            _ => {
                self.events.push(event);
                Response::HANDLED
            }
        }
    }
}

fn widgets(context: &Context, mui: &Mui<'_>, timer: &Timer<'_>) -> Result<bool, Error> {
    let mut good = true;
    let alive = Cell::new(0);
    let graphics = Graphics::open(context).map_err(|_| Error::LibraryBaseUnavailable)?;
    let input = Input::open(context).ok_or(Error::NativeOperation)?;
    mui.scope(|scope| {
        let class = scope.widget::<Pad>(&graphics)?;
        let pad = class
            .builder(Pad::new(&alive))
            .with::<Frame>(FrameValue::Button)?
            .build()?;
        let second = class.builder(Pad::new(&alive)).build()?;
        let group = scope.builder::<Group>().build()?;
        group.adopt(pad.object())?;
        group.adopt(second.object())?;
        let window = scope
            .builder::<Window>()
            .with::<WindowTitle>(c"Widgets")?
            .build()?;
        window.adopt(group)?;
        let app = scope
            .builder::<Application>()
            .with::<ApplicationBase>(c"AMIRUSTWIDGETS")?
            .build()?;
        app.adopt(window)?;
        check!(context, good, alive.get() == 2);
        check!(context, good, pad.read(|pad| pad.draws)? == 0);
        window.set::<WindowOpen>(true)?;
        wait(app, timer, 300)?;
        let draws = pad.read(|pad| pad.draws)?;
        check!(context, good, draws >= 1);
        check!(context, good, pad.read(|pad| pad.color)?.is_some());
        let area = pad.read(|pad| pad.area)?.ok_or(Error::NativeOperation)?;
        check!(context, good, area.width == 80 && area.height > 10);

        pad.update(|_| ())?;
        check!(context, good, pad.read(|pad| pad.draws)? == draws + 1);
        // Nothing can use the state while it is being changed.
        check!(
            context,
            good,
            pad.update(|_| pad.read(|_| ()))? == Err(Error::Busy)
        );

        let (left, top) = edges(window).ok_or(Error::NativeOperation)?;
        input.pointer(left + area.left + 5, top + area.top + 7);
        input.button(true);
        input.button(false);
        let ids = wait(app, timer, 400)?;
        check!(context, good, ids == [77]);
        let events = pad.update(|pad| mem::take(&mut pad.events))?;
        check!(
            context,
            good,
            events
                == [
                    WidgetEvent::PointerDown {
                        button: PointerButton::Left,
                        x: 5,
                        y: 7
                    },
                    WidgetEvent::PointerUp {
                        button: PointerButton::Left,
                        x: 5,
                        y: 7
                    },
                ]
        );
        // The click has made the widget the active one.
        input.key(0x20);
        input.send(ndk::IECLASS_RAWKEY as u8, 0x7b, 0, 0);
        wait(app, timer, 400)?;
        let events = pad.update(|pad| mem::take(&mut pad.events))?;
        check!(context, good, pad.read(|pad| pad.active)?);
        check!(
            context,
            good,
            events.iter().any(|event| matches!(
                event,
                WidgetEvent::Key {
                    code: 0x20,
                    pressed: true,
                    ..
                }
            ))
        );
        check!(
            context,
            good,
            events.contains(&WidgetEvent::Wheel {
                columns: 0,
                lines: 1
            })
        );
        check!(context, good, second.read(|pad| pad.events.is_empty())?);

        // A hidden widget is set up again when the window opens.
        window.set::<WindowOpen>(false)?;
        pad.update(|_| ())?;
        window.set::<WindowOpen>(true)?;
        wait(app, timer, 200)?;
        window.set::<WindowOpen>(false)?;
        Ok::<(), Error>(())
    })?;
    check!(context, good, alive.get() == 0);
    Ok(good)
}

fn events(context: &Context, mui: &Mui<'_>, timer: &Timer<'_>) -> Result<bool, Error> {
    let mut good = true;
    let input = Input::open(context).ok_or(Error::NativeOperation)?;
    mui.scope(|scope| {
        let app = scope
            .builder::<Application>()
            .with::<ApplicationBase>(c"AMIRUSTLOOP")?
            .build()?;
        // The signal ends the loop, and it is not lost if it arrives before the loop starts.
        check!(context, good, wait(app, timer, 50)?.is_empty());
        let alarm = timer
            .start(Duration::from_millis(20))
            .map_err(|_| Error::NativeOperation)?;
        // SAFETY: the base belongs to the open library.
        unsafe {
            ndk::exec::Signal(
                input.base,
                ndk::exec::FindTask(input.base, core::ptr::null()),
                1 << 12,
            )
        };
        check!(
            context,
            good,
            app.run(|_| LoopControl::Continue)? == LoopExit::Quit
        );
        drop(alarm);

        // Strings belong to the scope, also those that MUI keeps as pointers.
        let window = {
            let title = CString::new("a title that is gone soon").map_err(|_| Error::Allocation)?;
            scope
                .builder::<Window>()
                .with::<WindowTitle>(&title)?
                .build()?
        };
        let noise = vec![0x55u8; 26];
        check!(
            context,
            good,
            window.get::<WindowTitle>()?.as_c_str() == c"a title that is gone soon"
        );
        for number in 0..50 {
            let title = CString::new(format!("title {number}")).map_err(|_| Error::Allocation)?;
            window.set::<WindowTitle>(&title)?;
        }
        check!(
            context,
            good,
            window.get::<WindowTitle>()?.as_c_str() == c"title 49"
        );
        drop(noise);
        Ok::<(), Error>(())
    })?;
    Ok(good)
}

struct File {
    name: String,
    size: u32,
    alive: Rc<()>,
}

impl Row for File {
    const COLUMNS: &'static [Column] = &[
        Column::new().title(c"Name").bar(),
        Column::new().title(c"Size").right().weight(20),
    ];

    fn cell(&self, column: usize, text: &mut CellText) {
        let _ = match column {
            0 => text.write_str(&self.name),
            _ => write!(text, "{}", self.size),
        };
    }

    fn compare(&self, other: &Self) -> Ordering {
        self.name.cmp(&other.name)
    }
}

fn names(list: RowList<'_, File>) -> Result<Vec<String>, Error> {
    (0..list.len()?)
        .map(|index| list.read(index, |file| file.name.clone()))
        .collect()
}

fn list_test(
    context: &Context,
    mui: &Mui<'_>,
    timer: &Timer<'_>,
    nlist: bool,
) -> Result<bool, Error> {
    let mut good = true;
    let alive = Rc::new(());
    let seen = RefCell::new(Vec::new());
    let changed = Cell::new(0);
    let input = Input::open(context).ok_or(Error::NativeOperation)?;
    let file = |name: &str, size| File {
        name: name.into(),
        size,
        alive: alive.clone(),
    };
    mui.scope(|scope| {
        let builder = if nlist {
            scope.nlist::<File>()
        } else {
            scope.list::<File>()
        };
        let list = builder.multi_select(true).build()?;
        let hook = scope.hook(|_| {
            changed.set(changed.get() + 1);
            0
        })?;
        check!(context, good, list.is_empty()?);
        check!(context, good, list.active()?.is_none());
        list.insert(file("pear", 1), Position::Bottom)?;
        list.insert(file("apple", 2), Position::Top)?;
        list.insert(file("fig", 3), Position::At(1))?;
        check!(context, good, names(list)? == ["apple", "fig", "pear"]);
        list.insert(file("banana", 4), Position::Sorted)?;
        check!(
            context,
            good,
            names(list)? == ["apple", "banana", "fig", "pear"]
        );
        list.update(3, |file| file.name = "aaa".into())?;
        list.sort()?;
        check!(
            context,
            good,
            names(list)? == ["aaa", "apple", "banana", "fig"]
        );
        list.remove(1)?;
        check!(context, good, names(list)? == ["aaa", "banana", "fig"]);
        check!(context, good, list.remove(3) == Err(Error::ValueOutOfRange));
        check!(
            context,
            good,
            list.read(3, |_| ()) == Err(Error::ValueOutOfRange)
        );
        check!(context, good, Rc::strong_count(&alive) == 4);

        let group = scope.builder::<Group>().build()?;
        group.adopt(list.view())?;
        let window = scope
            .builder::<Window>()
            .with::<WindowTitle>(c"Lists")?
            .build()?;
        window.adopt(group)?;
        let app = scope
            .builder::<Application>()
            .with::<ApplicationBase>(c"AMIRUSTLISTS")?
            .build()?;
        app.adopt(window)?;
        list.on_active()?.call(app, &hook)?;
        list.on_double_click()?
            .return_id(app, ReturnId::new(5).expect("not zero"))?;
        window.set::<WindowOpen>(true)?;
        wait(app, timer, 300)?;
        list.set_active(Some(1))?;
        check!(
            context,
            good,
            list.active()? == Some(1) && changed.get() == 1
        );
        check!(context, good, list.selected()? == [1]);
        check!(
            context,
            good,
            list.set_active(Some(9)) == Err(Error::ValueOutOfRange)
        );

        // A line can go while it is being read, and it is dropped afterwards.
        let name = list.read(1, |file| {
            let _ = list.remove(1);
            file.name.clone()
        })?;
        check!(context, good, name == "banana" && list.len()? == 2);
        check!(context, good, Rc::strong_count(&alive) == 3);
        list.batch(|list| {
            for number in 0..500 {
                list.insert(file(&format!("file {number}"), number), Position::Bottom)?;
            }
            Ok(())
        })?;
        check!(context, good, list.len()? == 502);
        list.show(501)?;
        wait(app, timer, 200)?;
        list.show(0)?;
        wait(app, timer, 200)?;

        // A double click in the upper half of the list.
        // SAFETY: MUI returns the window.
        let (left, top, width, height) = unsafe {
            let window = &*(window.get_raw::<WindowWindow>()? as *const ndk::Window);
            (window.LeftEdge, window.TopEdge, window.Width, window.Height)
        };
        input.pointer(left + width / 3, top + height / 2);
        for pressed in [true, false, true, false] {
            input.button(pressed);
        }
        let ids = wait(app, timer, 400)?;
        check!(context, good, ids == [5]);
        check!(context, good, list.active()?.is_some());
        seen.borrow_mut().push(list.len()?);
        window.set::<WindowOpen>(false)?;
        list.clear()?;
        check!(
            context,
            good,
            list.is_empty()? && Rc::strong_count(&alive) == 1
        );
        list.insert(file("last", 0), Position::Bottom)?;
        Ok::<(), Error>(())
    })?;
    check!(context, good, Rc::strong_count(&alive) == 1);
    check!(context, good, *seen.borrow() == [502]);
    Ok(good)
}

fn lists(context: &Context, mui: &Mui<'_>, timer: &Timer<'_>) -> Result<bool, Error> {
    list_test(context, mui, timer, false)
}

fn nlists(context: &Context, mui: &Mui<'_>, timer: &Timer<'_>) -> Result<bool, Error> {
    list_test(context, mui, timer, true)
}

fn external(context: &Context, mui: &Mui<'_>, timer: &Timer<'_>) -> Result<bool, Error> {
    let mut good = true;
    mui.scope(|scope| {
        let editor = scope
            .builder::<TextEditor>()
            .with::<TextEditorContents>(c"first\nsecond")?
            .build()?;
        let string = scope
            .builder::<BetterString>()
            .with::<StringContents>(c"field")?
            .build()?;
        let group = scope.builder::<Group>().build()?;
        group.adopt(editor)?;
        group.adopt(string)?;
        group.adopt(scope.builder::<Busy>().with::<BusySpeed>(20)?.build()?)?;
        group.adopt(scope.builder::<NBalance>().build()?)?;
        group.adopt(scope.builder::<Lamp>().with::<LampColor>(2)?.build()?)?;
        group.adopt(scope.builder::<HotkeyString>().build()?)?;
        let window = scope.builder::<Window>().build()?;
        window.adopt(group)?;
        let app = scope
            .builder::<Application>()
            .with::<ApplicationBase>(c"AMIRUSTEXTERNAL")?
            .build()?;
        app.adopt(window)?;
        window.set::<WindowOpen>(true)?;
        wait(app, timer, 400)?;
        check!(context, good, editor.text()? == b"first\nsecond");
        editor.insert_text(c"zero\n", TextPosition::Top)?;
        check!(context, good, editor.text()? == b"zero\nfirst\nsecond");
        check!(context, good, editor.get::<TextEditorHasChanged>()?);
        editor.edit(EditCommand::Undo)?;
        check!(context, good, editor.text()? == b"first\nsecond");
        editor.mark_text((0, 0), (0, 1))?;
        editor.edit(EditCommand::Erase)?;
        check!(context, good, editor.text()? == b"second");
        editor.clear_text()?;
        check!(context, good, editor.text()?.is_empty());
        check!(
            context,
            good,
            string.get::<StringContents>()?.as_c_str() == c"field"
        );
        window.set::<WindowOpen>(false)?;
        Ok::<(), Error>(())
    })?;
    Ok(good)
}

fn operations(context: &Context, mui: &Mui<'_>, timer: &Timer<'_>) -> Result<bool, Error> {
    let mut good = true;
    let input = Input::open(context).ok_or(Error::NativeOperation)?;
    mui.scope(|scope| {
        let item = scope
            .builder::<Menuitem>()
            .with::<MenuitemTitle>(c"Choose")?
            .with::<aros_mui::attributes::MenuitemShortcut>(c"K")?
            .build()?;
        let menu = scope
            .builder::<Menu>()
            .with::<MenuTitle>(c"Test")?
            .build()?;
        menu.adopt(item)?;
        let menus = scope.builder::<Menustrip>().build()?;
        menus.adopt(menu)?;
        let group = scope.builder::<Group>().build()?;
        let first = scope.builder::<Rectangle>().build()?;
        let second = scope
            .builder::<classes::String>()
            .with::<ObjectID>(1)?
            .with::<StringContents>(c"saved")?
            .build()?;
        group.adopt(first)?;
        group.adopt(second)?;
        let window = scope
            .builder::<Window>()
            .with::<WindowID>(1)?
            .menus(menus)?
            .build()?;
        check!(
            context,
            good,
            scope.builder::<Window>().menus(menus).err() == Some(Error::AlreadyOwned)
        );
        window.adopt(group)?;
        let app = scope
            .builder::<Application>()
            .with::<ApplicationBase>(c"AMIRUSTOPS")?
            .build()?;
        app.adopt(window)?;
        item.on_select()?
            .return_id(app, ReturnId::new(9).expect("not zero"))?;
        window.set::<WindowOpen>(true)?;
        wait(app, timer, 300)?;

        // Right Amiga and K.
        input.send(ndk::IECLASS_RAWKEY as u8, 0x67, 0, 0);
        // SAFETY: as in `Input::send`, with the qualifier of the key.
        unsafe {
            let mut event: ndk::InputEvent = mem::zeroed();
            event.ie_Class = ndk::IECLASS_RAWKEY as u8;
            event.ie_Code = 0x27;
            event.ie_Qualifier = 0x80;
            (*input.request).io_Command = ndk::IND_WRITEEVENT as u16;
            (*input.request).io_Data = (&raw mut event).cast();
            (*input.request).io_Length = mem::size_of::<ndk::InputEvent>() as _;
            ndk::exec::DoIO(input.base, input.request.cast());
        }
        input.send(ndk::IECLASS_RAWKEY as u8, 0x67 | 0x80, 0, 0);
        check!(context, good, wait(app, timer, 400)? == [9]);

        app.save_settings(Settings::Session)?;
        second.set::<StringContents>(c"changed")?;
        app.load_settings(Settings::Session)?;
        check!(
            context,
            good,
            second.get::<StringContents>()?.as_c_str() == c"saved"
        );

        // Children come and go while the window is open.
        let other = scope.builder::<Rectangle>().build()?;
        group.change_children(|| {
            group.release(first)?;
            group.adopt(other)
        })?;
        check!(
            context,
            good,
            group.release(first) == Err(Error::WrongScope)
        );
        wait(app, timer, 100)?;
        group.change_children(|| group.adopt(first))?;
        wait(app, timer, 100)?;
        window.set::<WindowOpen>(false)?;
        app.release(window)?;
        app.adopt(window)?;
        let _ = group.get::<GroupActivePage>();
        Ok::<(), Error>(())
    })?;
    Ok(good)
}

type Test = fn(&Context, &Mui<'_>, &Timer<'_>) -> Result<bool, Error>;

fn application(context: &Context) -> AppStatus {
    let tests: [(&str, Test); 6] = [
        ("events", events),
        ("widgets", widgets),
        ("lists", lists),
        ("nlists", nlists),
        ("external", external),
        ("operations", operations),
    ];
    let mut status = AppStatus::Success;
    let (Ok(mui), Ok(timer)) = (Mui::open(context), Timer::open(context)) else {
        return AppStatus::Fatal;
    };
    for (name, test) in tests {
        let line = match test(context, &mui, &timer) {
            Ok(true) => format!("RESULT {name}: ok\n"),
            Ok(false) => format!("RESULT {name}: FAIL\n"),
            Err(error) => format!("RESULT {name}: FAIL, {error:?}\n"),
        };
        if !line.ends_with(": ok\n") {
            status = AppStatus::Error;
        }
        if Stdout::new(context)
            .and_then(|mut out| out.write_all(line.as_bytes()))
            .is_err()
        {
            return AppStatus::Fatal;
        }
    }
    let _: *mut () = null_mut();
    drop(timer);
    if mui.close().is_err() {
        return AppStatus::Error;
    }
    status
}

aros::entry!(application, alloc);
