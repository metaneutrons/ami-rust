---
title: "aros-commodities: hotkeys and Exchange"
description: "Makes a program a commodity: hotkeys that work in every window, and the commands enable, disable, show, hide and quit from Exchange, on commodities.library."
---

`aros-commodities` is for programs that work in the background. A `Broker` makes the program known to Exchange, and its hotkeys work in every window. The crate is `no_std` and is the same on ABI-v1 and ABI-v11. The rules shared by every handle are in the [programming model](/api/); every item is listed in the [reference](/reference/aros_commodities/). It is available since 0.5.0.

A program with a MUI application does not need this crate for Exchange: MUI creates its own broker.

| Item | Use |
| --- | --- |
| `Commodities::open(context)` | Opens `commodities.library`. |
| `BrokerBuilder::new(name, title, description)`, `priority`, `window`, `open` | Describes and creates the broker. |
| `Broker::set_active(bool)` | Switches the reaction to input on and off. A new broker is off. |
| `Broker::hotkey(description, id)` → `Hotkey` | A key that only this program sees. |
| `Broker::watch(description, id)` → `Hotkey` | A key that is reported and still reaches the other programs. |
| `Broker::next()` → `Event` | The next hotkey or command. |
| `Broker::post_key(description)` | Acts as if the key was pressed. |
| `Commodities::send(name, command)` | Sends a command to another commodity, as Exchange does. |

```rust
use aros::Context;
use aros_commodities::{BrokerBuilder, Commodities, Error, Event};

fn run(context: &Context) -> Result<(), Error> {
    let commodities = Commodities::open(context)?;
    let broker = BrokerBuilder::new(b"Example", b"Example 1.0", b"Counts a hotkey")
        .open(&commodities)?;
    let _hotkey = broker.hotkey(b"ctrl alt e", 1)?;
    broker.set_active(true)?;
    let mut count = 0;
    loop {
        aros::wait_signals(context, broker.signal_mask())?;
        while let Some(event) = broker.next()? {
            match event {
                Event::Hotkey(_) => count += 1,
                Event::Enable => broker.set_active(true)?,
                Event::Disable => broker.set_active(false)?,
                Event::Kill => {
                    context.diagnostic(b"pressed", count);
                    return Ok(());
                }
                _ => {}
            }
        }
    }
}
```

## Hotkeys

A description names qualifiers and then a key: `ctrl alt n`, `lcommand shift f1`, `numericpad enter`. Users expect to change it, usually with the tool type `CX_POPKEY`, which [`aros-icon`](/api/aros-icon/) can read. A description with something after the key gives `Error::Invalid`. The library is lenient otherwise: it takes an unknown word for its first letter.

A `Hotkey` works as long as its value exists. Keep it in a variable; `let _ = broker.hotkey(...)` removes it at once.

`post_key` returns before the key has been handled. The system passes it through all brokers with its next input event, a moment later.

## One program per name

The name of a broker is unique. If the user starts the program a second time, `open` returns `Error::AlreadyRunning`, and the running program gets `Event::Unique`. The second one should then quit, and the first one can show its window.

## Commands

`Event::Enable` and `Event::Disable` are requests: the broker changes its state only when the program calls `set_active`. Exchange offers showing and hiding only for a broker that was created with `window(true)`.
