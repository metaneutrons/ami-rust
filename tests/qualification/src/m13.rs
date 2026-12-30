//! Sound cases. They check order, timing and clean-up; whether the right sound
//! comes out is checked outside, from the recording of the emulated hardware.

use alloc::vec::Vec;
use core::mem;

use aros::{BytePath, Context, Device, Request, RequestKind};
use aros_audio::{Channels, Error, FULL_VOLUME, LEFT, Output, OutputBuilder, RIGHT};
use aros_sys as sys;

use super::same_resources;

const RATE: u32 = 44_100;

fn failed(context: &Context, label: &[u8], step: u64) -> bool {
    context.diagnostic(label, step);
    false
}

fn objects() -> usize {
    // SAFETY: called on the main task, the owner of the SDK state.
    unsafe { sys::sdk_object_count() }
}

/// A triangle wave with `period` frames.
fn triangle(frame: usize, period: usize) -> i16 {
    let place = (frame % period * 4 * 8000 / period) as i32;
    let value = match place {
        ..8000 => place,
        ..24000 => 16000 - place,
        _ => place - 32000,
    };
    value as i16
}

/// `frames` frames of 441 Hz on the left and 882 Hz on the right.
fn stereo(frames: usize) -> Vec<i16> {
    (0..frames)
        .flat_map(|frame| [triangle(frame, 100), triangle(frame, 50)])
        .collect()
}

pub fn audio(context: &Context) -> bool {
    let before = context.statistics();
    let mut step = 0;
    let ok = match steps(context, &mut step) {
        Ok(true) => true,
        Ok(false) => failed(context, b"audio step failed", step),
        Err(error) => {
            match error {
                Error::Aros(error) => super::report_error(context, error),
                Error::Unavailable(code) => context.diagnostic(b"unavailable", code as u64),
                Error::Playback(code) => context.diagnostic(b"playback", code as u64),
                _ => {}
            }
            failed(context, b"audio step error", step)
        }
    };
    ok && objects() == 0 && same_resources(before, context.statistics())
}

/// The system time in milliseconds.
fn now(context: &Context) -> Result<u64, aros::Error> {
    const TR_GETSYSTIME: u16 = 10;
    let device = Device::open(context, &BytePath::new(b"timer.device")?, 0, 0)?;
    let mut request = Request::new(&device, RequestKind::Timer, 0)?;
    request.prepare(TR_GETSYSTIME, 0, 0, 0)?;
    request.do_io()?;
    let (seconds, micros) = request.time()?;
    Ok(u64::from(seconds) * 1000 + u64::from(micros) / 1000)
}

fn steps(context: &Context, step: &mut u64) -> Result<bool, Error> {
    *step = 1;
    let builder = OutputBuilder::new(RATE, Channels::Stereo);
    let wrong = [
        OutputBuilder::new(0, Channels::Mono),
        builder.unit(4),
        builder.frames(0),
        builder.frames(16_385),
    ];
    if wrong
        .iter()
        .any(|builder| builder.open(context).err() != Some(Error::Invalid))
    {
        return Ok(false);
    }

    // One second without a gap. It takes a second, unless the driver is one
    // without hardware that drops the sound at once, as on ABI-v11.
    *step = 2;
    let mut output = builder.open(context)?;
    if objects() != 1 || output.pending()? != 0 || output.play(&[1i16]) != Err(Error::Invalid) {
        return Ok(false);
    }
    let sound = stereo(RATE as usize);
    let start = now(context)?;
    output.play(&sound)?;
    let playing = output.pending()? != 0;
    output.drain()?;
    let length = now(context)? - start;
    context.diagnostic(b"milliseconds for a second", length);
    let in_time = length >= 500;
    if output.pending()? != 0 || (in_time && (!playing || !(900..4000).contains(&length))) {
        return Ok(false);
    }

    // Without waiting: both buffers are taken, and then none.
    *step = 3;
    if output.write(&sound)? != 16_384
        || output.write(&sound)? != 16_384
        || (in_time && output.write(&sound)? != 0)
    {
        return Ok(false);
    }

    // Stopping does not wait for the end, and the output still works.
    *step = 4;
    output.stop()?;
    if output.pending()? != 0 {
        return Ok(false);
    }
    output.play(&sound[..8820])?;
    output.drain()?;

    // Two outputs at once, 8-bit mono, one on each side.
    *step = 5;
    let mut left = tone(context, LEFT, 100)?;
    let mut right = tone(context, RIGHT, 50)?;
    if left.set_volume(FULL_VOLUME + 1) != Err(Error::Invalid)
        || left.set_position(RIGHT + 1) != Err(Error::Invalid)
    {
        return Ok(false);
    }
    left.drain()?;
    right.drain()?;

    // An output that still plays ends with its value.
    *step = 6;
    output.play(&sound)?;
    drop(output);
    Ok(objects() == 2)
}

/// An output that plays half a second on one side.
fn tone(context: &Context, position: u32, period: usize) -> Result<Output<'_>, Error> {
    let sound: Vec<i8> = (0..RATE as usize / 2)
        .map(|frame| (triangle(frame, period) >> 7) as i8)
        .collect();
    let mut output = OutputBuilder::new(RATE, Channels::Mono)
        .frames(16_384)
        .open(context)?;
    output.set_position(position)?;
    output.set_volume(FULL_VOLUME / 2)?;
    output.play(&sound)?;
    Ok(output)
}

pub fn audio_forgotten(context: &Context) -> bool {
    let run = || -> Result<(), Error> {
        let mut output = OutputBuilder::new(RATE, Channels::Stereo).open(context)?;
        output.play(&stereo(RATE as usize))?;
        mem::forget(output);
        Ok(())
    };
    run().is_ok() && objects() == 1
}
