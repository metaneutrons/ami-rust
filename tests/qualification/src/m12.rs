//! ARexx and Commodities cases. The images have no ARexx interpreter, so the
//! program talks to its own port, which a script would reach the same way.

use alloc::vec;
use core::mem;

use aros::Context;
use aros_commodities::{BrokerBuilder, Command, Commodities, Error as CommodityError, Event};
use aros_rexx::{Error, FAIL, Rexx, WARN};
use aros_sys as sys;

use super::same_resources;

const NAME: &[u8] = b"AMIRUST.TEST";
const BROKER: &[u8] = b"ami-rust test";

fn failed(context: &Context, label: &[u8], step: u64) -> bool {
    context.diagnostic(label, step);
    false
}

fn objects() -> usize {
    // SAFETY: called on the main task, the owner of the SDK state.
    unsafe { sys::sdk_object_count() }
}

pub fn rexx(context: &Context) -> bool {
    let before = context.statistics();
    let mut step = 0;
    let ok = match rexx_steps(context, &mut step) {
        Ok(true) => true,
        Ok(false) => failed(context, b"rexx step failed", step),
        Err(error) => {
            if let Error::Aros(error) = error {
                super::report_error(context, error);
            }
            failed(context, b"rexx step error", step)
        }
    };
    ok && objects() == 0 && same_resources(before, context.statistics())
}

fn rexx_steps(context: &Context, step: &mut u64) -> Result<bool, Error> {
    let rexx = Rexx::open(context)?;

    *step = 1;
    if rexx.send(NAME, b"X").err() != Some(Error::NoHost)
        || rexx.host(b"").err() != Some(Error::Invalid)
    {
        return Ok(false);
    }
    let mut host = rexx.host(b"amirust.test")?;
    if host.name() != NAME || rexx.host(NAME).err() != Some(Error::NameTaken) {
        return Ok(false);
    }

    // A command with a result, seen by both sides.
    *step = 2;
    let mut call = rexx.send(NAME, b"GET  volume 1")?;
    if call.answer()?.is_some() {
        return Ok(false);
    }
    aros::wait_signals(context, host.signal_mask())?;
    let Some(command) = host.next()? else {
        return Ok(false);
    };
    if command.split() != (b"GET", b"volume 1")
        || command.text() != b"GET  volume 1"
        || command.is_function()
        || !command.wants_result()
        || command.arguments().count() != 0
    {
        return Ok(false);
    }
    command.reply_with(b"seven \0 7")?;
    aros::wait_signals(context, call.signal_mask())?;
    let Some(answer) = call.answer()? else {
        return Ok(false);
    };
    if !answer.is_ok()
        || answer.result.as_deref() != Some(b"seven \0 7".as_slice())
        || call.answer()?.as_ref() != Some(&answer)
        || host.next()?.is_some()
    {
        return Ok(false);
    }

    // No result, an empty one, an error, and no answer at all.
    *step = 3;
    let call = rexx.send(NAME, b"A")?;
    host.next()?.ok_or(Error::NoHost)?.reply()?;
    let answer = call.wait()?;
    if answer.code != 0 || answer.result.is_some() {
        return Ok(false);
    }
    let call = rexx.send(NAME, b"B")?;
    host.next()?.ok_or(Error::NoHost)?.reply_with(b"")?;
    if call.wait()?.result.as_deref() != Some(b"".as_slice()) {
        return Ok(false);
    }
    *step = 4;
    let call = rexx.send(NAME, b"C")?;
    host.next()?.ok_or(Error::NoHost)?.fail(WARN, 205)?;
    let answer = call.wait()?;
    if (answer.code, answer.secondary) != (WARN, 205) || answer.result.is_some() {
        return Ok(false);
    }
    let call = rexx.send(NAME, b"D")?;
    drop(host.next()?);
    if call.wait()?.code != FAIL {
        return Ok(false);
    }
    let call = rexx.send(NAME, b"E")?;
    if host.next()?.ok_or(Error::NoHost)?.fail(0, 0).err() != Some(Error::Invalid)
        || call.wait()?.code != FAIL
    {
        return Ok(false);
    }

    // The order of several commands, and one that was forgotten.
    *step = 5;
    let first = rexx.send(NAME, b"1")?;
    let second = rexx.send(NAME, b"2")?;
    mem::forget(host.next()?);
    let Some(command) = host.next()? else {
        return Ok(false);
    };
    if command.text() != b"2" {
        return Ok(false);
    }
    command.reply()?;
    if first.wait()?.code != FAIL || second.wait()?.code != 0 {
        return Ok(false);
    }

    // The longest command, and one byte more.
    *step = 6;
    let long = vec![b'x'; aros_rexx::MAX_STRING_BYTES + 1];
    if rexx.send(NAME, &long).err() != Some(Error::Invalid) {
        return Ok(false);
    }
    let call = rexx.send(NAME, &long[1..])?;
    let command = host.next()?.ok_or(Error::NoHost)?;
    if command.text() != &long[1..] {
        return Ok(false);
    }
    command.reply_with(&long[1..])?;
    if call.wait()?.result.as_deref() != Some(&long[1..]) {
        return Ok(false);
    }

    // A port that goes away answers what still waits in it. The library may
    // be closed before the port.
    *step = 7;
    let call = rexx.send(NAME, b"late")?;
    drop(rexx);
    drop(host);
    if call.wait()?.code != FAIL {
        return Ok(false);
    }

    // A script needs the interpreter, which the image does not have.
    *step = 8;
    let rexx = Rexx::open(context)?;
    Ok(rexx.program(b"EXIT 0", None).err() == Some(Error::NoHost))
}

/// Leaves a port with a command and a call without an answer to the bridge.
pub fn rexx_forgotten(context: &Context) -> bool {
    let run = || -> Result<(), Error> {
        let rexx = Rexx::open(context)?;
        let mut host = rexx.host(NAME)?;
        let taken = rexx.send(NAME, b"TAKEN")?;
        let waiting = rexx.send(NAME, b"WAITING")?;
        mem::forget(host.next()?);
        mem::forget((host, taken, waiting));
        Ok(())
    };
    run().is_ok() && objects() == 3
}

pub fn commodities(context: &Context) -> bool {
    let before = context.statistics();
    let mut step = 0;
    let ok = match commodity_steps(context, &mut step) {
        Ok(true) => true,
        Ok(false) => failed(context, b"commodities step failed", step),
        Err(error) => {
            if let CommodityError::Aros(error) = error {
                super::report_error(context, error);
            }
            failed(context, b"commodities step error", step)
        }
    };
    ok && objects() == 0 && same_resources(before, context.statistics())
}

fn commodity_steps(context: &Context, step: &mut u64) -> Result<bool, CommodityError> {
    let commodities = Commodities::open(context)?;
    let builder = BrokerBuilder::new(BROKER, b"ami-rust 1.0", b"Test of a broker").window(true);

    *step = 1;
    if commodities.send(BROKER, Command::Kill).err() != Some(CommodityError::NoBroker)
        || BrokerBuilder::new(&[b'n'; 24], b"t", b"d")
            .open(&commodities)
            .err()
            != Some(CommodityError::Invalid)
    {
        return Ok(false);
    }
    let broker = builder.open(&commodities)?;
    if broker.is_active() || broker.next()?.is_some() {
        return Ok(false);
    }

    *step = 2;
    if builder.open(&commodities).err() != Some(CommodityError::AlreadyRunning) {
        return Ok(false);
    }
    aros::wait_signals(context, broker.signal_mask())?;
    if broker.next()? != Some(Event::Unique) || broker.next()?.is_some() {
        return Ok(false);
    }

    *step = 3;
    for (command, event) in [
        (Command::Disable, Event::Disable),
        (Command::Enable, Event::Enable),
        (Command::Appear, Event::Appear),
        (Command::Disappear, Event::Disappear),
        (Command::Kill, Event::Kill),
    ] {
        commodities.send(BROKER, command)?;
        if broker.next()? != Some(event) {
            return Ok(false);
        }
    }

    *step = 4;
    if broker.hotkey(b"ctrl a b", 1).err() != Some(CommodityError::Invalid)
        || broker.hotkey(b"", 1).err() != Some(CommodityError::Invalid)
    {
        return Ok(false);
    }
    let hotkey = broker.hotkey(b"ctrl alt f7", 7)?;
    let other = broker.watch(b"ctrl alt f8", -8)?;

    // Keys arrive a moment later, so a second broker marks the point where
    // the first one has seen everything.
    let marker = BrokerBuilder::new(b"ami-rust marker", b"marker", b"Marks a point")
        .priority(-5)
        .open(&commodities)?;
    let _mark = marker.watch(b"ctrl alt f10", 10)?;
    marker.set_active(true)?;
    let press = |keys: &[&[u8]]| -> Result<(), CommodityError> {
        for key in keys {
            marker.post_key(key)?;
        }
        marker.post_key(b"ctrl alt f10")?;
        while marker.next()?.is_none() {
            aros::wait_signals(context, marker.signal_mask())?;
        }
        Ok(())
    };

    // Off, on, another key, the key of the other hotkey.
    *step = 5;
    press(&[b"ctrl alt f7"])?;
    if broker.next()?.is_some() {
        return Ok(false);
    }
    *step = 6;
    broker.set_active(true)?;
    press(&[b"ctrl alt f7", b"ctrl f7", b"f7"])?;
    if broker.next()? != Some(Event::Hotkey(7)) || broker.next()?.is_some() {
        return Ok(false);
    }

    // A hotkey is not passed on, a watched key is.
    *step = 7;
    let _low_hotkey = marker.watch(b"ctrl alt f7", 70)?;
    let _low_watch = marker.watch(b"ctrl alt f8", 80)?;
    broker.post_key(b"ctrl alt f7")?;
    broker.post_key(b"ctrl alt f8")?;
    let first = loop {
        if let Some(event) = marker.next()? {
            break event;
        }
        aros::wait_signals(context, marker.signal_mask())?;
    };
    if first != Event::Hotkey(80)
        || broker.next()? != Some(Event::Hotkey(7))
        || broker.next()? != Some(Event::Hotkey(-8))
        || broker.next()?.is_some()
    {
        return Ok(false);
    }

    // A hotkey that was dropped is gone, the other one still works.
    *step = 8;
    drop(hotkey);
    broker.post_key(b"ctrl alt f7")?;
    broker.post_key(b"ctrl alt f8")?;
    let first = loop {
        if let Some(event) = broker.next()? {
            break event;
        }
        aros::wait_signals(context, broker.signal_mask())?;
    };
    if first != Event::Hotkey(-8) {
        return Ok(false);
    }
    drop(other);
    if broker.post_key(b"ctrl a b").err() != Some(CommodityError::Invalid) {
        return Ok(false);
    }

    // The name is free again after the broker, and the library may be closed
    // before the broker.
    *step = 9;
    drop(broker);
    let broker = builder.priority(5).open(&commodities)?;
    broker.set_active(true)?;
    drop(commodities);
    let _hotkey = broker.hotkey(b"ctrl alt f9", 9)?;
    broker.post_key(b"ctrl alt f9")?;
    aros::wait_signals(context, broker.signal_mask())?;
    Ok(broker.next()? == Some(Event::Hotkey(9)))
}

/// Leaves an active broker with a hotkey and a message to the bridge.
pub fn commodities_forgotten(context: &Context) -> bool {
    let run = || -> Result<(), CommodityError> {
        let commodities = Commodities::open(context)?;
        let broker = mem::ManuallyDrop::new(
            BrokerBuilder::new(BROKER, b"ami-rust 1.0", b"Forgotten").open(&commodities)?,
        );
        mem::forget(broker.hotkey(b"ctrl alt f7", 7)?);
        broker.set_active(true)?;
        broker.post_key(b"ctrl alt f7")
    };
    run().is_ok() && objects() == 1
}
