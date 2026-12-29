//! Clipboard cases: exact stored bytes, whole clips, units, limits, cleanup.

use alloc::{vec, vec::Vec};
use core::mem;

use aros::{BytePath, Context, Device, ErrorKind, Request, RequestKind};
use aros_clipboard::{
    Clipboard, Error,
    iff::{self, CHRS, Chunk, FTXT, Form},
};

use super::same_resources;

/// Units that no other program uses.
const UNIT: u8 = 77;
const OTHER_UNIT: u8 = 78;

fn report(context: &Context, error: Error) {
    if let Error::Aros(error) = error {
        super::report_error(context, error);
    }
    if let Error::Device(code) = error {
        context.diagnostic(b"clipboard device error", u64::from(code as u8));
    }
}

fn step(context: &Context, number: u64, result: Result<bool, Error>) -> bool {
    match result {
        Ok(true) => true,
        Ok(false) => {
            context.diagnostic(b"clipboard step failed", number);
            false
        }
        Err(error) => {
            context.diagnostic(b"clipboard step error", number);
            report(context, error);
            false
        }
    }
}

/// Text in the exact form other programs read, and back.
fn text(clipboard: &Clipboard<'_>) -> Result<bool, Error> {
    clipboard.write_text(b"Caf\xe9")?;
    if clipboard.read()? != b"FORM\0\0\0\x10FTXTCHRS\0\0\0\x04Caf\xe9"
        || clipboard.read_text()?.as_deref() != Some(b"Caf\xe9")
    {
        return Ok(false);
    }
    // A longer clip is replaced completely by a shorter one with padding.
    clipboard.write_text(b"abc")?;
    Ok(
        clipboard.read()? == b"FORM\0\0\0\x10FTXTCHRS\0\0\0\x03abc\0"
            && clipboard.read_text()?.as_deref() == Some(b"abc"),
    )
}

/// A clip of several device transfers, and one of exactly one transfer.
fn large(clipboard: &Clipboard<'_>) -> Result<bool, Error> {
    for length in [32 * 1024, 32 * 1024 + 1, 200_001] {
        let data: Vec<u8> = (0..length)
            .map(|i: usize| (i * 7 + i / 251) as u8)
            .collect();
        clipboard.write(&data)?;
        if clipboard.read()? != data {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Two units are independent, and unit 0 is another one again.
fn units(context: &Context, clipboard: &Clipboard<'_>) -> Result<bool, Error> {
    let other = Clipboard::open_unit(context, OTHER_UNIT)?;
    clipboard.write_text(b"first")?;
    other.write_text(b"second")?;
    let primary = Clipboard::open(context)?;
    primary.write_text(b"primary")?;
    Ok(clipboard.read_text()?.as_deref() == Some(b"first")
        && other.read_text()?.as_deref() == Some(b"second")
        && primary.read_text()?.as_deref() == Some(b"primary"))
}

/// The write identifier grows with each write and stays the same on reads.
fn identifiers(clipboard: &Clipboard<'_>) -> Result<bool, Error> {
    let first = clipboard.write_text(b"one")?;
    let seen = clipboard.write_id()?;
    let _ = clipboard.read()?;
    let after_read = clipboard.write_id()?;
    let second = clipboard.write_text(b"two")?;
    Ok(first == seen && after_read == seen && second > first && clipboard.write_id()? == second)
}

/// A clip over the limit is refused, and the unit is free again afterwards.
fn limits(clipboard: &Clipboard<'_>) -> Result<bool, Error> {
    let data = vec![0x55u8; 100_000];
    clipboard.write(&data)?;
    if clipboard.read_up_to(99_999) != Err(Error::TooLarge)
        || clipboard.read_up_to(0) != Err(Error::TooLarge)
    {
        return Ok(false);
    }
    Ok(clipboard.read_up_to(100_000)? == data)
}

/// Clips that are not text, and an empty one.
fn other_types(clipboard: &Clipboard<'_>) -> Result<bool, Error> {
    let chunks = [Chunk {
        name: *b"DATA",
        data: b"12345",
    }];
    clipboard.write(&iff::build(*b"TEST", &chunks)?)?;
    let clip = clipboard.read()?;
    let same =
        Form::parse(&clip).is_some_and(|form| form.kind() == *b"TEST" && form.chunks().eq(chunks));
    if !same || clipboard.read_text()?.is_some() {
        return Ok(false);
    }
    let split = [&b"left "[..], b"right"].map(|data| Chunk { name: CHRS, data });
    clipboard.write(&iff::build(FTXT, &split)?)?;
    if clipboard.read_text()?.as_deref() != Some(b"left right") {
        return Ok(false);
    }
    clipboard.write(b"")?;
    Ok(clipboard.read()?.is_empty() && clipboard.read_text()?.is_none())
}

/// Only an idle clipboard request has a clip identifier.
fn kinds(context: &Context) -> Result<bool, Error> {
    let name = BytePath::new(b"clipboard.device")?;
    let device = Device::open(context, &name, u32::from(UNIT), 0)?;
    let standard = Request::new(&device, RequestKind::Standard, 16)?;
    let clip = Request::new(&device, RequestKind::Clipboard, 16)?;
    Ok(
        matches!(standard.clip_id(), Err(error) if error.kind == ErrorKind::State)
            && clip.clip_id()? == 0,
    )
}

pub fn cases(context: &Context) -> bool {
    let before = context.statistics();
    let ok = {
        let Ok(clipboard) = Clipboard::open_unit(context, UNIT) else {
            return false;
        };
        step(context, 1, text(&clipboard))
            && step(context, 2, large(&clipboard))
            && step(context, 3, units(context, &clipboard))
            && step(context, 4, identifiers(&clipboard))
            && step(context, 5, limits(&clipboard))
            && step(context, 6, other_types(&clipboard))
            && step(context, 7, kinds(context))
    };
    ok && same_resources(before, context.statistics())
}

/// A forgotten clipboard and request are released when the program ends.
pub fn forgotten(context: &Context) -> bool {
    let before = context.statistics();
    let Ok(clipboard) = Clipboard::open_unit(context, UNIT) else {
        return false;
    };
    let ok = clipboard.write_text(b"kept").is_ok();
    mem::forget(clipboard);
    ok && context.statistics().devices == before.devices + 1
}
