//! Menus, gadgets, the mouse pointer and screens of `aros-intuition`.
//!
//! The events come from `input.device`, as in the window cases.

use core::{mem, time::Duration};

use aros::Context;
use aros_cybergraphics::{CyberGraphics, PixelFormat};
use aros_graphics::{Canvas, Graphics};
use aros_intuition::{
    Error, Event, Gadget, Idcmp, Intuition, LabelPlace, MenuLine, Pointer, PointerImage, PubScreen,
    Rect, Rgb, ScreenBuilder, Text, Window, WindowBuilder,
};
use aros_timer::Timer;

use super::{
    m6::{await_event, button, key, pointer_to},
    m7, same_resources,
};

const LEFT: u32 = 0x68;
const RIGHT: u32 = 0x69;
const UP: u32 = 0x80;
const RETURN: u32 = 0x44;
const RIGHT_AMIGA: u32 = 0x67;
const RIGHT_AMIGA_DOWN: u32 = 1 << 7;

/// The number of the step that failed.
struct Failed(u64);

struct Desk<'a, 'ctx> {
    context: &'ctx Context,
    graphics: &'a Graphics<'ctx>,
    intuition: &'a Intuition<'ctx>,
    timer: &'a Timer<'ctx>,
}

macro_rules! check {
    ($condition:expr) => {
        if !$condition {
            return Err(Failed(line!().into()));
        }
    };
}

macro_rules! must {
    ($result:expr) => {
        match $result {
            Ok(value) => value,
            Err(_) => return Err(Failed(line!().into())),
        }
    };
}

fn run(context: &Context, name: &[u8], case: impl Fn(&Desk<'_, '_>) -> Result<(), Failed>) -> bool {
    let before = context.statistics();
    let result = (|| {
        let graphics = must!(Graphics::open(context));
        let intuition = must!(Intuition::open(context));
        let timer = must!(Timer::open(context));
        m7::open_input();
        let result = case(&Desk {
            context,
            graphics: &graphics,
            intuition: &intuition,
            timer: &timer,
        });
        m7::close_input();
        result
    })();
    if let Err(Failed(line)) = result {
        context.diagnostic(name, line);
        return false;
    }
    if !same_resources(before, context.statistics()) {
        context.diagnostic(name, 1);
        return false;
    }
    true
}

impl Desk<'_, '_> {
    fn wait(&self, window: &mut Window<'_, '_>, wanted: impl Fn(Event) -> bool) -> bool {
        await_event(self.context, window, self.timer, 3000, wanted).is_some()
    }

    fn quiet(&self, window: &mut Window<'_, '_>, milliseconds: u64) {
        let _ = await_event(self.context, window, self.timer, milliseconds, |_| false);
    }

    /// Clicks inside the borders of the window.
    fn click(&self, window: &mut Window<'_, '_>, x: i32, y: i32) -> bool {
        let Ok(info) = window.info() else {
            return false;
        };
        let moved = pointer_to(
            i32::from(info.left) + i32::from(info.border_left) + x,
            i32::from(info.top) + i32::from(info.border_top) + y,
        );
        let _ = self.timer.sleep(Duration::from_millis(60));
        let pressed = moved && button(LEFT);
        let _ = self.timer.sleep(Duration::from_millis(60));
        pressed && button(LEFT | UP)
    }
}

/// A key together with the right Amiga key.
fn shortcut(code: u32) -> bool {
    m7::send(RIGHT_AMIGA, RIGHT_AMIGA_DOWN)
        && m7::send(code, RIGHT_AMIGA_DOWN)
        && m7::send(code | UP, RIGHT_AMIGA_DOWN)
        && m7::send(RIGHT_AMIGA | UP, 0)
}

const KEY_O: u32 = 0x18;
const KEY_G: u32 = 0x24;
const KEY_1: u32 = 0x01;
const KEY_2: u32 = 0x02;
const KEY_S: u32 = 0x21;

const OPEN: u32 = 1;
const GRID: u32 = 2;
const SMALL: u32 = 3;
const LARGE: u32 = 4;
const SAVE_AS: u32 = 5;
const PROJECT: u32 = 100;

const MENUS: &[MenuLine<'static>] = &[
    MenuLine::menu(PROJECT, b"Project"),
    MenuLine::item(OPEN, b"Open...").key(b'O'),
    MenuLine::item(50, b"Save"),
    MenuLine::sub_item(SAVE_AS, b"As text").key(b'S'),
    MenuLine::bar(),
    MenuLine::item(51, b"Quit"),
    MenuLine::menu(101, b"View"),
    MenuLine::item(GRID, b"Grid").key(b'G').checked(true),
    MenuLine::item(SMALL, b"Small")
        .key(b'1')
        .checked(true)
        .excludes(4),
    MenuLine::item(LARGE, b"Large")
        .key(b'2')
        .checked(false)
        .excludes(2),
];

pub fn menus(context: &Context) -> bool {
    run(context, b"menus failed in line", |desk| {
        let chosen = |id: u32, checked: bool| move |event| event == Event::Menu { id, checked };
        let mut window = must!(
            WindowBuilder::new()
                .title(b"ami-rust M17 menus")
                .position(40, 60)
                .inner_size(260, 60)
                .open(desk.intuition, None)
        );
        check!(window.set_menus(&[MenuLine::item(1, b"no menu")]).is_err());
        check!(window.set_menus(&[MenuLine::menu(1, b"a\0b")]).is_err());
        check!(window.set_menu_enabled(OPEN, false).is_err());
        must!(window.set_menus(MENUS));
        desk.quiet(&mut window, 300);

        check!(shortcut(KEY_O));
        check!(desk.wait(&mut window, chosen(OPEN, false)));
        check!(shortcut(KEY_S));
        check!(desk.wait(&mut window, chosen(SAVE_AS, false)));
        check!(window.is_menu_checked(GRID) == Ok(true));
        check!(shortcut(KEY_G));
        check!(desk.wait(&mut window, chosen(GRID, false)));
        check!(window.is_menu_checked(GRID) == Ok(false));
        // One of a group: the other one loses its mark, and choosing it again changes nothing.
        check!(shortcut(KEY_2));
        check!(desk.wait(&mut window, chosen(LARGE, true)));
        check!(window.is_menu_checked(SMALL) == Ok(false));
        check!(shortcut(KEY_2));
        check!(desk.wait(&mut window, chosen(LARGE, true)));
        check!(shortcut(KEY_1));
        check!(desk.wait(&mut window, chosen(SMALL, true)));
        check!(window.is_menu_checked(LARGE) == Ok(false));

        must!(window.set_menu_checked(GRID, true));
        check!(window.is_menu_checked(GRID) == Ok(true));
        check!(window.is_menu_checked(OPEN).is_err());
        check!(window.set_menu_checked(99, true).is_err());

        // What is greyed out cannot be chosen.
        must!(window.set_menu_enabled(OPEN, false));
        check!(shortcut(KEY_O) && shortcut(KEY_G));
        let mut opened = false;
        check!(desk.wait(&mut window, |event| event
            == Event::Menu {
                id: GRID,
                checked: false
            }
            || event
                == Event::Menu {
                    id: OPEN,
                    checked: false
                }));
        opened |= window.is_menu_checked(GRID) != Ok(false);
        check!(!opened);
        must!(window.set_menu_enabled(OPEN, true));
        must!(window.set_menu_enabled(PROJECT, false));
        must!(window.set_menu_enabled(PROJECT, true));
        check!(shortcut(KEY_O));
        check!(desk.wait(&mut window, chosen(OPEN, false)));

        // With the mouse: the title is at the left of the title bar, the first entry below it.
        let bar = must!(must!(PubScreen::lock(desk.intuition, None)).info()).bar_height;
        check!(pointer_to(20, i32::from(bar) / 2) && button(RIGHT));
        desk.quiet(&mut window, 300);
        check!(pointer_to(22, i32::from(bar) + 8));
        desk.quiet(&mut window, 300);
        check!(button(RIGHT | UP));
        check!(desk.wait(&mut window, chosen(OPEN, false)));

        // Other menus, and none.
        must!(window.set_menus(&[
            MenuLine::menu(0, b"Other"),
            MenuLine::item(7, b"Seven").key(b'S'),
        ]));
        check!(shortcut(KEY_S));
        check!(desk.wait(&mut window, chosen(7, false)));
        must!(window.clear_menus());
        check!(shortcut(KEY_S));
        check!(
            await_event(
                desk.context,
                &mut window,
                desk.timer,
                300,
                |event| matches!(event, Event::Menu { .. })
            )
            .is_none()
        );
        for _ in 0..20 {
            must!(window.set_menus(MENUS));
        }
        Ok(())
    })
}

const COLOURS: &[Text<'static>] = &[Text::new(b"Red"), Text::new(b"Green"), Text::new(b"Blue")];

const BUTTON: u32 = 11;
const CHECK: u32 = 12;
const CYCLE: u32 = 13;
const RADIO: u32 = 14;
const LIST: u32 = 15;
const NAME: u32 = 16;
const NUMBER: u32 = 17;
const SLIDER: u32 = 18;
const SCROLLER: u32 = 19;
const NOTE: u32 = 20;

fn all_gadgets() -> [Gadget<'static>; 10] {
    [
        Gadget::button(BUTTON, b"Start").area(10, 10, 80, 20),
        Gadget::check_box(CHECK, b"Loud", false)
            .area(110, 10, 26, 20)
            .label_place(LabelPlace::Right),
        Gadget::cycle(CYCLE, b"", COLOURS, 1).area(200, 10, 100, 20),
        Gadget::radio(RADIO, b"", COLOURS, 0)
            .area(10, 40, 17, 14)
            .label_place(LabelPlace::Right),
        Gadget::list(LIST, b"", COLOURS, None).area(110, 40, 120, 70),
        Gadget::string(NAME, b"", b"abc", 20).area(10, 120, 140, 22),
        Gadget::integer(NUMBER, b"", 42).area(160, 120, 80, 22),
        Gadget::slider(SLIDER, b"", -5, 5, 0).area(10, 150, 200, 16),
        Gadget::scroller(SCROLLER, b"", 100, 10, 0).area(10, 175, 200, 16),
        Gadget::text(NOTE, b"", b"Ready").area(240, 150, 100, 20),
    ]
}

fn gadget_window<'i, 'ctx>(desk: &Desk<'i, 'ctx>) -> Result<Window<'i, 'ctx>, Error> {
    WindowBuilder::new()
        .title(b"ami-rust M17 gadgets")
        .position(40, 60)
        .inner_size(360, 200)
        .open(desk.intuition, None)
}

pub fn gadgets(context: &Context) -> bool {
    run(context, b"gadgets failed in line", |desk| {
        let used = |id: u32, value: i32| move |event| event == Event::Gadget { id, value };
        let mut window = must!(gadget_window(desk));
        let long = [b'x'; 30];
        for wrong in [
            Gadget::button(1, b"no area"),
            Gadget::button(1, b"a\0b").area(0, 0, 10, 10),
            Gadget::cycle(1, b"", &[], 0).area(0, 0, 10, 10),
            Gadget::cycle(1, b"", COLOURS, 3).area(0, 0, 10, 10),
            Gadget::slider(1, b"", 5, 5, 5).area(0, 0, 10, 10),
            Gadget::slider(1, b"", 0, 5, 6).area(0, 0, 10, 10),
            Gadget::string(1, b"", &long, 29).area(0, 0, 10, 10),
            Gadget::string(1, b"", b"", 0).area(0, 0, 10, 10),
            Gadget::scroller(1, b"", 5, 0, 0).area(0, 0, 10, 10),
        ] {
            check!(window.set_gadgets(&[wrong]).is_err());
        }
        must!(window.set_gadgets(&all_gadgets()));
        desk.quiet(&mut window, 300);

        check!(desk.click(&mut window, 50, 20));
        check!(desk.wait(&mut window, used(BUTTON, 0)));
        check!(desk.click(&mut window, 120, 20));
        check!(desk.wait(&mut window, used(CHECK, 1)));
        check!(window.gadget_value(CHECK) == Ok(1));
        check!(desk.click(&mut window, 120, 20));
        check!(desk.wait(&mut window, used(CHECK, 0)));
        check!(desk.click(&mut window, 210, 20));
        check!(desk.wait(&mut window, used(CYCLE, 2)));
        check!(desk.click(&mut window, 210, 20));
        check!(desk.wait(&mut window, used(CYCLE, 0)));
        check!(desk.click(&mut window, 160, 50));
        check!(desk.wait(&mut window, used(LIST, 0)));
        check!(window.gadget_value(LIST) == Ok(0));
        check!(window.gadget_value(SLIDER) == Ok(0));
        // A click beside the knob goes that way.
        check!(desk.click(&mut window, 200, 158));
        check!(desk.wait(
            &mut window,
            |event| matches!(event, Event::Gadget { id: SLIDER, value } if value > 0)
        ));
        check!(desk.click(&mut window, 150, 183));
        check!(desk.wait(
            &mut window,
            |event| matches!(event, Event::Gadget { id: SCROLLER, value } if value > 0)
        ));

        // Typing. The cursor is where the click was, so it starts from an empty field.
        let mut text = [0; 20];
        check!(window.gadget_text(NAME, &mut text) == Ok(3) && &text[..3] == b"abc");
        check!(window.gadget_text(NAME, &mut text[..2]).is_err());
        check!(window.gadget_text(BUTTON, &mut text).is_err());
        must!(window.set_gadget_text(NAME, b""));
        must!(window.activate_gadget(NAME));
        desk.quiet(&mut window, 100);
        for code in [0x21, 0x12, RETURN] {
            check!(key(code) && key(code | UP));
        }
        check!(desk.wait(&mut window, used(NAME, 0)));
        check!(window.gadget_text(NAME, &mut text) == Ok(2) && &text[..2] == b"se");
        must!(window.set_gadget_value(NUMBER, 0));
        must!(window.activate_gadget(NUMBER));
        desk.quiet(&mut window, 100);
        // Shift and delete empties the field.
        for code in [0x46, 0x46, 0x41, 0x01, 0x07, RETURN] {
            check!(key(code) && key(code | UP));
        }
        check!(desk.wait(&mut window, used(NUMBER, 17)));

        // Changes by the program give no events.
        must!(window.set_gadget_value(CHECK, 1));
        must!(window.set_gadget_value(CYCLE, 1));
        must!(window.set_gadget_value(RADIO, 2));
        must!(window.set_gadget_value(LIST, 2));
        must!(window.set_gadget_value(NUMBER, -7));
        must!(window.set_gadget_value(SLIDER, -4));
        must!(window.set_gadget_value(SCROLLER, 30));
        for (id, value) in [
            (CHECK, 1),
            (CYCLE, 1),
            (RADIO, 2),
            (LIST, 2),
            (NUMBER, -7),
            (SLIDER, -4),
            (SCROLLER, 30),
        ] {
            if window.gadget_value(id) != Ok(value) {
                desk.context
                    .diagnostic(b"gadget has another value", id.into());
                check!(false);
            }
        }
        check!(window.set_gadget_value(CYCLE, 3).is_err());
        check!(window.set_gadget_value(SLIDER, 6).is_err());
        check!(window.set_gadget_value(BUTTON, 1).is_err());
        check!(window.set_gadget_value(99, 1).is_err());
        must!(window.set_slider_range(SLIDER, 0, 1000, 600));
        check!(window.gadget_value(SLIDER) == Ok(600));
        must!(window.set_scroller_range(SCROLLER, 500, 20, 400));
        check!(window.gadget_value(SCROLLER) == Ok(400));
        must!(window.set_gadget_text(NOTE, b"Done"));
        check!(window.set_gadget_text(NAME, &long).is_err());
        must!(window.set_gadget_lines(LIST, &[Text::new(b"Only one")], Some(0)));
        check!(window.gadget_value(LIST) == Ok(0));
        must!(window.set_gadget_lines(LIST, COLOURS, None));
        check!(window.gadget_value(LIST) == Ok(-1));
        check!(
            await_event(
                desk.context,
                &mut window,
                desk.timer,
                300,
                |event| matches!(event, Event::Gadget { .. })
            )
            .is_none()
        );

        check!(desk.click(&mut window, 17, 64));
        check!(desk.wait(&mut window, |event| matches!(
            event,
            Event::Gadget { id: RADIO, .. }
        )));

        // A gadget that is greyed out does nothing.
        must!(window.set_gadget_enabled(BUTTON, false));
        check!(desk.click(&mut window, 50, 20) && desk.click(&mut window, 120, 20));
        check!(desk.wait(&mut window, |event| matches!(event, Event::Gadget { .. })));
        check!(window.gadget_value(CHECK) == Ok(0));
        must!(window.set_gadget_enabled(BUTTON, true));
        check!(desk.click(&mut window, 50, 20));
        check!(desk.wait(&mut window, used(BUTTON, 0)));

        // Removed while an event about one still waits.
        check!(desk.click(&mut window, 50, 20));
        must!(desk.timer.sleep(Duration::from_millis(200)));
        must!(window.set_gadgets(&[Gadget::button(77, b"New").area(10, 10, 80, 20)]));
        desk.quiet(&mut window, 200);
        check!(desk.click(&mut window, 50, 20));
        check!(desk.wait(&mut window, used(77, 0)));
        must!(window.clear_gadgets());
        for _ in 0..10 {
            must!(window.set_gadgets(&all_gadgets()));
        }
        Ok(())
    })
}

pub fn screens(context: &Context) -> bool {
    run(context, b"screens failed in line", |desk| {
        let long = [b'x'; 128];
        check!(
            ScreenBuilder::new().title(&long).open(desk.intuition).err() == Some(Error::Invalid)
        );
        check!(
            ScreenBuilder::new()
                .public_name(b"a\0")
                .open(desk.intuition)
                .err()
                == Some(Error::Invalid)
        );
        let workbench = must!(must!(PubScreen::lock(desk.intuition, None)).info());
        check!(workbench.width > 0 && workbench.depth > 0 && workbench.bar_height > 1);
        check!(workbench.pens.text != workbench.pens.background);
        check!(workbench.pens.shine != workbench.pens.shadow);

        let screen = must!(
            ScreenBuilder::new()
                .title(b"ami-rust M17 screen")
                .public_name(b"AMIRUST.1")
                .open(desk.intuition)
        );
        let info = must!(screen.info());
        check!(info.width == workbench.width && info.height == workbench.height);
        check!(info.depth == workbench.depth);
        // The name is taken now, and others find the screen by it.
        check!(
            ScreenBuilder::new()
                .public_name(b"AMIRUST.1")
                .open(desk.intuition)
                .is_err()
        );
        let visitor = must!(PubScreen::lock(desk.intuition, Some(b"AMIRUST.1")));
        check!(visitor.width() == info.width);
        let Err(screen) = screen.try_close() else {
            return Err(Failed(line!().into()));
        };
        drop(visitor);
        {
            let mut window = must!(
                WindowBuilder::new()
                    .title(b"ami-rust M17 on screen")
                    .position(30, 60)
                    .inner_size(200, 100)
                    .open_on(&screen)
            );
            must!(window.set_gadgets(&[Gadget::button(5, b"Here").area(10, 10, 80, 20)]));
            must!(window.set_menus(MENUS));
            desk.quiet(&mut window, 300);
            check!(desk.click(&mut window, 50, 20));
            check!(desk.wait(&mut window, |event| event
                == Event::Gadget { id: 5, value: 0 }));
            check!(shortcut(KEY_O));
            check!(desk.wait(&mut window, |event| event
                == Event::Menu {
                    id: OPEN,
                    checked: false
                }));
            let at = must!(window.info());
            let (x, y) = (at.border_left as i16 + 150, at.border_top as i16 + 80);
            let mut canvas = window.rastport(desk.graphics);
            must!(canvas.set_pen(info.pens.fill));
            must!(canvas.fill_rect(x, y, x + 5, y + 5));
            let filled = canvas.read_pixel(x, y).ok().flatten();
            check!(filled.is_some() && filled != canvas.read_pixel(x + 8, y).ok().flatten());
        }
        must!(screen.to_back());
        must!(screen.to_front());
        check!(screen.try_close().is_ok());
        check!(
            PubScreen::lock(desk.intuition, Some(b"AMIRUST.1")).err() == Some(Error::NoSuchScreen)
        );
        drop(must!(
            ScreenBuilder::new().quiet().behind().open(desk.intuition)
        ));
        // A mode that does not exist is that of Workbench.
        let other = must!(ScreenBuilder::new().mode(0x7fff_0001).open(desk.intuition));
        check!(must!(other.info()).width == workbench.width);
        drop(other);

        // The pointer.
        let mut window = must!(gadget_window(desk));
        let points = [1, 2, 3, 0, 1, 2];
        for wrong in [
            PointerImage::new(3, 3, &points),
            PointerImage::new(0, 0, &[]),
            PointerImage::new(3, 2, &points).hot_spot(3, 0),
            PointerImage::new(3, 2, &[4; 6]),
            PointerImage::new(65, 1, &[1; 65]),
        ] {
            check!(window.set_pointer(Pointer::Image(wrong)).err() == Some(Error::Invalid));
        }
        must!(window.set_pointer(Pointer::Busy));
        must!(window.set_pointer(Pointer::Image(PointerImage::new(3, 2, &points))));
        let large = [3; 64 * 64];
        must!(window.set_pointer(Pointer::Image(
            PointerImage::new(64, 64, &large).hot_spot(32, 32)
        )));
        must!(desk.timer.sleep(Duration::from_millis(100)));
        must!(window.set_pointer(Pointer::Default));
        must!(window.set_pointer(Pointer::Image(PointerImage::new(3, 2, &points))));
        Ok(())
    })
}

/// Leaves everything open; the end of the program closes it.
pub fn forgotten(context: &Context) -> bool {
    let (Ok(intuition), Ok(timer)) = (Intuition::open(context), Timer::open(context)) else {
        return false;
    };
    let Ok(screen) = ScreenBuilder::new()
        .public_name(b"AMIRUST.FORGOTTEN")
        .open(&intuition)
    else {
        return false;
    };
    for _ in 0..2 {
        let Ok(mut window) = WindowBuilder::new()
            .inner_size(360, 200)
            .idcmp(Idcmp::DEFAULT)
            .open_on(&screen)
        else {
            return false;
        };
        let image = PointerImage::new(1, 1, &[1]);
        if window.set_menus(MENUS).is_err()
            || window.set_gadgets(&all_gadgets()).is_err()
            || window.set_pointer(Pointer::Image(image)).is_err()
        {
            return false;
        }
        mem::forget(window);
    }
    let _ = timer.sleep(Duration::from_millis(100));
    mem::forget(screen);
    mem::forget(intuition);
    true
}

/// The colour that a point really has on the screen.
fn seen(cyber: &CyberGraphics<'_>, canvas: &dyn Canvas, x: i16, y: i16) -> Option<Rgb> {
    let mut point = [0; 3];
    cyber
        .read_into(
            canvas,
            x as u16,
            y as u16,
            1,
            1,
            PixelFormat::Rgb,
            &mut point,
        )
        .ok()?;
    Some(Rgb::new(point[0], point[1], point[2]))
}

/// Colours that differ by little count as equal: a screen with 16 bits rounds them.
fn close(a: Rgb, b: Rgb) -> bool {
    let near = |a: u8, b: u8| a.abs_diff(b) <= 8;
    near(a.red, b.red) && near(a.green, b.green) && near(a.blue, b.blue)
}

pub fn painting(context: &Context) -> bool {
    run(context, b"painting failed in line", |desk| {
        let graphics = desk.graphics;
        let cyber = must!(CyberGraphics::open(desk.context));
        // Modes.
        let modes = graphics.display_modes().count();
        check!(modes > 0);
        for mode in graphics.display_modes() {
            check!(mode.width > 0 && mode.height > 0 && mode.depth > 0);
        }
        let Some(first) = graphics
            .display_modes()
            .find(|mode| !mode.name().is_empty())
        else {
            return Err(Failed(line!().into()));
        };
        let best = must!(graphics.best_mode(first.width, first.height, first.depth));
        check!(
            graphics
                .display_modes()
                .any(|mode| Some(mode.id) == best && mode.width == first.width)
        );
        {
            let screen = must!(ScreenBuilder::new().mode(first.id).open(desk.intuition));
            let info = must!(screen.info());
            check!(info.width >= first.width && info.height >= first.height);
        }

        let mut window = must!(gadget_window(desk));
        let info = must!(window.info());
        let (x, y) = (info.border_left as i16, info.border_top as i16);

        // Pens.
        let orange = Rgb::new(255, 128, 0);
        {
            let shared = must!(window.pen(graphics, orange));
            check!(close(
                must!(window.pen_color(graphics, shared.number())),
                orange
            ));
            let again = must!(window.pen(graphics, orange));
            check!(again.number() == shared.number());
            check!(window.pen_color(graphics, 70_000).is_err());
            let mut own = must!(window.exclusive_pen(graphics, orange));
            check!(own.number() != shared.number());
            must!(own.set_color(Rgb::new(0, 64, 255)));
            check!(close(
                must!(window.pen_color(graphics, own.number())),
                Rgb::new(0, 64, 255)
            ));
            let mut shared = shared;
            check!(shared.set_color(orange).is_err());
            let mut canvas = window.rastport(graphics);
            must!(canvas.set_pen(shared.number()));
            must!(canvas.fill_rect(x + 1, y + 1, x + 9, y + 9));
            must!(canvas.set_pen(own.number()));
            must!(canvas.fill_rect(x + 11, y + 1, x + 19, y + 9));
            check!(canvas.read_pixel(x + 5, y + 5) != canvas.read_pixel(x + 15, y + 5));
            for (px, colour) in [(5, orange), (15, Rgb::new(0, 64, 255))] {
                let Some(shown) = seen(&cyber, &canvas, x + px, y + 5) else {
                    return Err(Failed(line!().into()));
                };
                check!(close(shown, colour));
            }
            check!(canvas.read_pixel(x + 5, y + 5) != canvas.read_pixel(x + 25, y + 5));
        }
        for _ in 0..600 {
            drop(must!(window.exclusive_pen(graphics, orange)));
        }

        // Drawing in a part.
        let blank = window.rastport(graphics).read_pixel(x + 100, y + 100);
        {
            let mut part = must!(window.clipped(
                graphics,
                &[
                    Rect::new(x + 30, y + 30, x + 39, y + 39),
                    Rect::new(x + 50, y + 30, x + 59, y + 39),
                    Rect::new(9, 9, 1, 1),
                ]
            ));
            must!(part.set_pen(1));
            must!(part.fill_rect(x + 20, y + 20, x + 80, y + 80));
        }
        {
            let mut canvas = window.rastport(graphics);
            for (px, py, drawn) in [
                (30, 30, true),
                (39, 39, true),
                (50, 39, true),
                (59, 30, true),
                (29, 30, false),
                (40, 35, false),
                (49, 35, false),
                (60, 35, false),
                (35, 40, false),
                (35, 29, false),
            ] {
                check!((canvas.read_pixel(x + px, y + py) != blank) == drawn);
            }
            must!(canvas.set_pen(1));
            must!(canvas.fill_rect(x + 70, y + 30, x + 79, y + 39));
            check!(canvas.read_pixel(x + 75, y + 35) != blank);
        }
        {
            let mut nothing = must!(window.clipped(graphics, &[]));
            must!(nothing.set_pen(1));
            must!(nothing.fill_rect(x + 90, y + 90, x + 110, y + 110));
        }
        check!(window.rastport(graphics).read_pixel(x + 100, y + 100) == blank);
        let part = must!(window.clipped(graphics, &[Rect::new(0, 0, 5, 5)]));
        mem::forget(part);
        drop(must!(window.clipped(graphics, &[Rect::new(0, 0, 5, 5)])));

        // A picture drawn beside the window and copied.
        {
            let pen = must!(window.pen(graphics, orange));
            let mut canvas = window.rastport(graphics);
            let screen = must!(PubScreen::lock(desk.intuition, None));
            let mut picture = must!(screen.bitmap(graphics, 40, 30));
            {
                let mut beside = must!(picture.rastport());
                must!(beside.set_pen(pen.number()));
                must!(beside.fill_rect(0, 0, 19, 29));
            }
            must!(canvas.set_pen(pen.number()));
            must!(canvas.fill_rect(x + 200, y + 100, x + 209, y + 109));
            must!(canvas.blit_from(&picture, 0, 0, x + 120, y + 100, 40, 30));
            let copied = canvas.read_pixel(x + 130, y + 110);
            check!(copied == canvas.read_pixel(x + 205, y + 105));
            check!(copied != canvas.read_pixel(x + 150, y + 110));
            check!(screen.bitmap(graphics, 0, 5).is_err());
        }

        // Text.
        {
            let canvas = window.rastport(graphics);
            let text = b"The quick brown fox";
            let whole = must!(canvas.text_length(text));
            check!(canvas.text_fit(text, whole as u16) == Ok(text.len()));
            check!(canvas.text_fit(text, 0) == Ok(0));
            let some = must!(canvas.text_fit(text, whole as u16 / 2));
            check!(some > 0 && some < text.len());
            check!(must!(canvas.text_length(&text[..some])) <= whole / 2);
            check!(must!(canvas.text_length(&text[..some + 1])) > whole / 2);
            let extent = must!(canvas.text_extent(text));
            check!(extent.width == whole as u16 && extent.height > 4);
            check!(extent.top < 0 && extent.bottom >= 0 && extent.right > extent.left);
        }
        must!(graphics.wait_frame());

        // Two bitmaps of a screen.
        let screen = must!(ScreenBuilder::new().quiet().open(desk.intuition));
        {
            let red = must!(screen.exclusive_pen(graphics, Rgb::new(255, 0, 0)));
            let green = must!(screen.exclusive_pen(graphics, Rgb::new(0, 255, 0)));
            let mut buffer = must!(screen.double_buffer(graphics));
            check!(screen.double_buffer(graphics).is_err());
            for round in 0..20 {
                let pen = if round % 2 == 0 { &red } else { &green };
                must!(buffer.canvas().set_pen(pen.number()));
                must!(buffer.canvas().fill_rect(0, 0, 99, 99));
                must!(buffer.swap());
            }
            // The one behind is the last but one, which was red.
            let mut canvas = buffer.canvas();
            let Some(shown) = seen(&cyber, &canvas, 50, 50) else {
                return Err(Failed(line!().into()));
            };
            check!(close(shown, Rgb::new(255, 0, 0)));
        }
        for _ in 0..10 {
            let mut buffer = must!(screen.double_buffer(graphics));
            must!(buffer.swap());
        }
        Ok(())
    })
}

/// Leaves pens, a limited window and a second bitmap; the end of the program takes them back.
pub fn painting_forgotten(context: &Context) -> bool {
    let (Ok(graphics), Ok(intuition)) = (Graphics::open(context), Intuition::open(context)) else {
        return false;
    };
    let Ok(screen) = ScreenBuilder::new().open(&intuition) else {
        return false;
    };
    let Ok(mut window) = WindowBuilder::new().open_on(&screen) else {
        return false;
    };
    let Ok(pen) = window.exclusive_pen(&graphics, Rgb::new(1, 2, 3)) else {
        return false;
    };
    mem::forget(pen);
    let Ok(part) = window.clipped(&graphics, &[Rect::new(0, 0, 5, 5)]) else {
        return false;
    };
    mem::forget(part);
    mem::forget(window);
    let Ok(mut buffer) = screen.double_buffer(&graphics) else {
        return false;
    };
    let swapped = buffer.swap().is_ok();
    mem::forget(buffer);
    mem::forget(screen);
    mem::forget((intuition, graphics));
    swapped
}
