---
title: "aros-intuition: windows and events"
description: "Windows on a public screen with typed IDCMP events and drawing into the window's rastport."
---

`aros-intuition` opens windows through `intuition.library` for an active `aros::Context` and reads their events. `Intuition::open` owns the library, `PubScreen::lock` locks a public screen, and `WindowBuilder::open` creates a `Window`. It is `no_std`, allocates nothing on the Rust heap and is the same on ABI-v1 and ABI-v11. The rules shared by every handle are in the [programming model](/api/); every item is listed in the [reference](/reference/aros_intuition/). It is available since 0.2.0. Drawing is done with [`aros-graphics`](/api/aros-graphics/).

| Item | Use |
| --- | --- |
| `Intuition::open(context)` | Opens `intuition.library` (version 39 or newer) and owns the reference. |
| `PubScreen::lock(&intuition, name)` | Locks the default public screen (`None`) or one by name; `width()` and `height()`. Unlocks when dropped. |
| `WindowBuilder` | Title, position, inner size, size limits, gadgets, refresh mode, mouse reporting and the `Idcmp` set. A tag list on the stack; `open(&intuition, Some(&screen))`. |
| `Window::next_event()`, `wait_event()` | Typed `Event`s: `CloseWindow`, `NewSize`, `Refresh`, `MouseButton`, `MouseMove`, `RawKey`, `Key`, `Activated`, `Deactivated`, `Menu`, `Gadget`, `Other`. |
| `Window::set_menus(&[…])` | Menus with shortcuts, check marks and submenus, see [Menus](#menus). |
| `Window::set_gadgets(&[…])` | Buttons, lists, text fields and more, see [Gadgets](#gadgets). |
| `Window::set_pointer(…)` | The busy pointer or an image of the program. |
| `ScreenBuilder` → `Screen` | A screen of the program, see [Screens](#screens). |
| `Window::signal_mask()` | The signal set of the window's port, for `aros::wait_signals` together with timers and other sources. |
| `Window::info()` | Position, outer size, borders and inner size, pointer position and screen size. |
| `Window::rastport(&graphics)` | The window's rastport as an `aros-graphics` `RastPortRef` tied to the window. |
| `set_title`, `activate`, `to_front`, `to_back`, `move_by`, `resize_by`, `set_box` | Window control. `move_by`, `resize_by` and `set_box` take effect when Intuition processes them. |
| `begin_refresh()` → `Refresh` | Redraws the damaged part after `Event::Refresh`; dropping the guard completes the refresh. |

```rust
use aros::{Context, Error};
use aros_graphics::{Canvas, Graphics};
use aros_intuition::{Event, Intuition, WindowBuilder};

fn hello_window(context: &Context) -> Result<(), aros_intuition::Error> {
    let graphics = Graphics::open(context)?;
    let intuition = Intuition::open(context)?;
    let mut window = WindowBuilder::new()
        .title(b"Hello")
        .inner_size(200, 100)
        .open(&intuition, None)?;
    let info = window.info()?;
    {
        let mut canvas = window.rastport(&graphics);
        canvas.set_pen(1)?;
        // Window coordinates start at the outer corner, so draw inside the borders.
        let (x, y) = (info.border_left as i16 + 10, info.border_top as i16 + 10);
        canvas.fill_rect(x, y, x + 80, y + 40)?;
    }
    while window.wait_event()? != Event::CloseWindow {}
    Ok(())
}
```

## Questions and notices

A `Requester` is a small window with a text and a row of buttons. It is available since 0.7.0.

```rust
use aros_intuition::{Error, Intuition, Requester, Window};

fn may_overwrite(intuition: &Intuition<'_>, window: &Window<'_, '_>) -> Result<bool, Error> {
    let answer = Requester::new(b"The file exists.\nReplace it?")
        .title(b"Example")
        .buttons(&[b"Replace", b"Cancel"])
        .show(intuition, Some(window))?;
    Ok(answer == 0)
}
```

`show` waits for the choice and returns the place of the button, counted from 0 at the left. Without `buttons` there is one, `OK`, which makes a notice. Left Amiga with V stands for the first button and with B for the last one, unless the user has chosen other keys. Put the button that cancels last. The requester opens on the screen of the window, or on the default public screen with `None`. The program does nothing else until the choice is made, and its window events wait.

The text can have several lines and at most 1023 bytes, the row of buttons at most 255, a title 127. They are shown as they are: a `%` is a percent sign. A button cannot contain `|`. If the requester does not fit on the screen, the result is an error and never an answer.

`Intuition::beep` flashes the screens and plays the alert sound of the user.

## Menus

`Window::set_menus` takes the lines of all menus in the order in which they are seen: a menu, its entries, each followed by the entries of its submenu, then the next menu. Choosing an entry gives an `Event::Menu` with its number, with the mouse as well as with the right Amiga key. If the user chooses several entries while the menu is open, each one gives an event. Available since 0.7.0.

```rust
use aros_intuition::{Error, Event, MenuLine, Window};

const OPEN: u32 = 1;
const GRID: u32 = 2;
const QUIT: u32 = 3;

fn run(window: &mut Window<'_, '_>) -> Result<(), Error> {
    window.set_menus(&[
        MenuLine::menu(0, b"Project"),
        MenuLine::item(OPEN, b"Open...").key(b'O'),
        MenuLine::bar(),
        MenuLine::item(QUIT, b"Quit").key(b'Q'),
        MenuLine::menu(0, b"View"),
        MenuLine::item(GRID, b"Grid").checked(true),
    ])?;
    loop {
        match window.wait_event()? {
            Event::Menu { id: GRID, checked } => window.set_title(if checked { b"Grid" } else { b"No grid" })?,
            Event::Menu { id: QUIT, .. } | Event::CloseWindow => return Ok(()),
            _ => {}
        }
    }
}
```

`set_menu_enabled` greys a menu or an entry out, `set_menu_checked` and `is_menu_checked` are for the check mark. `excludes` makes a group of which one entry has the mark. All texts are copied, so they may be temporary.

## Gadgets

`Window::set_gadgets` gives the window gadgets of `gadtools.library` and draws them. A gadget has a number, a label and a place that counts from the inside of the borders. Using it gives an `Event::Gadget` with its number and its value. Available since 0.7.0.

| Gadget | Value of the event |
| --- | --- |
| `button` | 0 |
| `check_box` | 1 or 0 |
| `cycle`, `radio` | Place of the choice, from 0 |
| `list` | Line that was chosen; -1 from `gadget_value` if there is none |
| `string` | 0 at the end of typing; read it with `gadget_text` |
| `integer` | The number, at the end of typing |
| `slider`, `scroller` | The new value, with each change |
| `text` | No event; the program changes it with `set_gadget_text` |

```rust
use aros_intuition::{Error, Event, Gadget, Text, Window};

const NAME: u32 = 1;
const SIZE: u32 = 2;
const DONE: u32 = 3;

fn ask(window: &mut Window<'_, '_>, name: &mut [u8]) -> Result<(usize, i32), Error> {
    let sizes = [Text::new(b"Small"), Text::new(b"Large")];
    window.set_gadgets(&[
        Gadget::string(NAME, b"Name", b"", 30).area(60, 10, 160, 20),
        Gadget::cycle(SIZE, b"Size", &sizes, 0).area(60, 36, 160, 20),
        Gadget::button(DONE, b"Done").area(60, 62, 160, 20),
    ])?;
    while !matches!(window.wait_event()?, Event::Gadget { id: DONE, .. }) {}
    let answer = (window.gadget_text(NAME, name)?, window.gadget_value(SIZE)?);
    window.clear_gadgets()?;
    Ok(answer)
}
```

The program decides the places itself and has to leave room for the labels; `Screen::info` and `PubScreen::info` have the height of the font. For windows that arrange themselves and follow the settings of the user, use [`aros-mui`](/api/aros-mui/).

## Screens

`ScreenBuilder` opens a screen of the program. What is not set is as on the Workbench screen. A window opened with `open_on` borrows the screen, so the compiler sees to it that the window closes first. With `public_name` other programs can open windows on it too; then it may be that it cannot close, see `Screen::try_close`. Available since 0.7.0.

```rust
use aros_intuition::{Error, Event, Intuition, ScreenBuilder, WindowBuilder};

fn own_screen(intuition: &Intuition<'_>) -> Result<(), Error> {
    let screen = ScreenBuilder::new().title(b"Viewer").open(intuition)?;
    let info = screen.info()?;
    let mut window = WindowBuilder::new()
        .borderless(true)
        .drag_bar(false)
        .depth_gadget(false)
        .position(0, info.bar_height as i16)
        .inner_size(info.width, info.height - info.bar_height)
        .open_on(&screen)?;
    while window.wait_event()? != Event::CloseWindow {}
    Ok(())
}
```

`info().pens` has the pens that the system uses for text, edges and fills on this screen. A program that draws with them looks right with any settings of the user.

## Colours

A program asks for a pen by colour and gives its number to the drawing methods of `aros-graphics`. `pen` shares a pen with other programs that comes close to the colour; `exclusive_pen` is for this program alone, which may change it with `set_color`. `Window`, `Screen` and `PubScreen` have both. Dropping the pen gives it back. Available since 0.7.0.

```rust
use aros_graphics::{Canvas, Graphics};
use aros_intuition::{Error, Rect, Rgb, Window};

fn paint<'ctx>(graphics: &Graphics<'ctx>, window: &mut Window<'_, 'ctx>) -> Result<(), Error> {
    let info = window.info()?;
    let (left, top) = (info.border_left as i16, info.border_top as i16);
    let inside = Rect::new(left, top, left + info.inner_width as i16 - 1, top + info.inner_height as i16 - 1);
    let orange = window.pen(graphics, Rgb::new(255, 128, 0))?.number();
    let mut canvas = window.clipped(graphics, &[inside])?;
    canvas.set_pen(orange)?;
    canvas.fill_rect(0, 0, 200, 100)?;
    Ok(())
}
```

`Window::clipped` limits drawing to some rectangles until its result is dropped. Here it keeps the drawing off the borders.

## Pictures without flicker

`Screen::bitmap` and `PubScreen::bitmap` allocate a bitmap in the format of the screen. Draw the whole picture in it and copy it to the window with `Canvas::blit_from`. A program that fills its own screen can use `Screen::double_buffer` instead, which shows one bitmap while the program draws in the other. Available since 0.7.0.

```rust
use aros_graphics::{Canvas, Graphics};
use aros_intuition::{Error, Rgb, Screen};

fn move_a_box<'ctx>(graphics: &Graphics<'ctx>, screen: &Screen<'_, 'ctx>) -> Result<(), Error> {
    let red = screen.pen(graphics, Rgb::new(255, 0, 0))?;
    let mut buffer = screen.double_buffer(graphics)?;
    for x in 0..200 {
        let mut canvas = buffer.canvas();
        canvas.clear(0)?;
        canvas.set_pen(red.number())?;
        canvas.fill_rect(x, 50, x + 40, 90)?;
        buffer.swap()?;
        graphics.wait_frame()?;
    }
    Ok(())
}
```

## Waiting for a window and a timer together

`Window::signal_mask` is the signal set of the window's port. Combine it with the mask of an `aros-timer` alarm and wait for both in one call, then read events until none is left:

```rust
use aros::wait_signals;
use aros_intuition::{Event, Window};
use aros_timer::Timer;
use core::time::Duration;

fn wait_for_event_or_timeout(
    context: &aros::Context,
    window: &mut Window<'_, '_>,
    timer: &Timer<'_>,
) -> Result<Option<Event>, aros::Error> {
    let mut alarm = timer.start(Duration::from_secs(2))?;
    let result = loop {
        if let Ok(Some(event)) = window.next_event() {
            break Some(event);
        }
        if alarm.is_finished()? {
            break None;
        }
        wait_signals(context, window.signal_mask() | timer.signal_mask())?;
    };
    alarm.abort()?;
    Ok(result)
}
```

## Coordinates and drawing

A window rastport starts at the window's outer top left corner, so drawing inside the borders means adding `border_left` and `border_top` from `Window::info`. Pointer positions in events are relative to the same corner. Intuition clips drawing to the window. Pen numbers are the screen's palette entries and the palettes differ between the two ABIs, so compare pixels with each other, as the qualification test does, not with fixed colours. After a resize the window gets `Event::NewSize` and, for a simple-refresh window, `Event::Refresh`; call `begin_refresh`, redraw and drop the guard.

## Ownership and cleanup

A `Window` borrows its `Intuition` and a `PubScreen` borrows it too, so the library stays open while either exists; a `compile_fail` example in the crate checks that a window cannot outlive the library. The window title is kept by the native bridge, not in the value, so a `Window` can be moved. A `RastPortRef` from `Window::rastport` carries the lifetime of the window and of the `Graphics` it was made with. Dropping a window closes it and Intuition returns the messages that are still queued. A window or a screen lock that the program forgets is closed or unlocked when the program finishes, before the libraries are closed.

## Limits

A title is at most 127 bytes and a public screen name at most 63 bytes; neither may contain a NUL byte. The builder sets at most 24 tags. Coordinates are 16-bit. An image for the pointer is at most 64 by 64 points. `BOOPSI` images and classes of the program are not wrapped.

## Tested on AROS

The qualification fixture opens a window on the Workbench screen of the pinned ABI-v1 and ABI-v11 images and drives it with input it injects through `input.device`: an absolute pointer move, a click, a key, a resize and a click on the close gadget. It chooses menu entries with keys and with the mouse, uses each kind of gadget, opens screens and draws on them with pens, in parts of a window and in a second bitmap. Every event comes back as the typed value, with the pointer position in window coordinates matching the injected one exactly on both ABIs; a pixel drawn at the click position reads back as the pen drawn at a known spot; a wait on the window and a timer returns only the timer's signal when there is no input; events left unread when the window is dropped are discarded; and the ledgers return to zero. These are observations of that profile, not guarantees on another system. Differences between the profiles that a program can see: the window borders are 4 by 15 pixels (left, top) on ABI-v1 and 10 by 25 on ABI-v11, and the Workbench screen is 800 by 600 and 1024 by 768.

## Using it with aros-mui

The two crates are independent: both can be open in one program, because each opens its own libraries and neither shares objects with the other. Their event loops are not combined. `aros_mui::Object<Application>::run` blocks the task in its own wait on the signal mask MUI reports, so the port of an `aros-intuition` window is not read while that loop runs, and events queue until it ends; `Window::signal_mask` cannot be added to MUI's wait. Use MUI for a program built from widgets, and `aros-intuition` for a program that draws its own canvas, rather than mixing both loops in one task. A MUI window's own rastport is not reachable through `aros-intuition`. This coexistence was not run natively: a MUI requester or loop waits for user input.
