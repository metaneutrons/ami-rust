//! Sound cases. They check order, timing and clean-up; whether the right sound
//! comes out is checked outside, from the recording of the emulated hardware.

use alloc::vec::Vec;
use core::mem;

use aros::{BytePath, Context, Device, Request, RequestKind};
use aros_audio::{Channels, Error, FULL_VOLUME, InputBuilder, LEFT, Output, OutputBuilder, RIGHT};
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

/// Records. Without hardware that has an input the device must say so. With the argument `signal` the
/// input has a test signal: the left channel counts up from 0 to 32767 again and again, the right
/// one down.
pub fn record(context: &Context) -> bool {
    let before = context.statistics();
    let signal = context.args().nth(2) == Some(&b"signal"[..]);
    let mut step = 0;
    let result = if signal {
        recorded_signal(context, &mut step)
    } else {
        no_input(context, &mut step)
    };
    match result {
        Ok(true) => {}
        Ok(false) => return failed(context, b"record step failed", step),
        Err(Error::Recording(code)) => {
            context.diagnostic(b"recording", u64::from(code.unsigned_abs()));
            return failed(context, b"record step error", step);
        }
        Err(_) => return failed(context, b"record step error", step),
    }
    objects() == 0 && same_resources(before, context.statistics())
}

fn no_input(context: &Context, step: &mut u64) -> Result<bool, Error> {
    *step = 1;
    let builder = InputBuilder::new(RATE, Channels::Stereo);
    let wrong = [
        InputBuilder::new(999, Channels::Mono),
        InputBuilder::new(192_001, Channels::Mono),
        builder.unit(4),
        builder.frames(255),
        builder.frames(16_385),
    ];
    if wrong
        .iter()
        .any(|builder| builder.open(context).err() != Some(Error::Invalid))
    {
        return Ok(false);
    }
    *step = 2;
    let mut input = builder.open(context)?;
    if input.read(&mut [0; 3]) != Err(Error::Invalid) || objects() != 1 {
        return Ok(false);
    }
    *step = 3;
    let mut samples = [0; 64];
    for _ in 0..3 {
        if !matches!(input.record(&mut samples), Err(Error::Recording(_))) {
            return Ok(false);
        }
    }
    *step = 4;
    input.clear()?;
    Ok(input.lost() == 0)
}

/// Whether the left channel goes up by `low` to `high` from each frame to the next.
fn counts(samples: &[i16], channels: Channels, low: i32, high: i32) -> bool {
    let size = channels.count();
    samples
        .chunks(size)
        .zip(samples[size..].chunks(size))
        .all(|(a, b)| {
            let up = (i32::from(b[0]) - i32::from(a[0])).rem_euclid(32_768);
            (low..=high).contains(&up) && b.get(1).is_none_or(|right| *right == 32_767 - b[0])
        })
}

/// Records until the signal is without a gap, at most four times. The driver has only two buffers and
/// takes the next one without looking, so an emulator on a busy computer can be ahead of it.
fn steady(
    context: &Context,
    builder: InputBuilder,
    channels: Channels,
    steps: (i32, i32),
    samples: &mut [i16],
) -> Result<bool, Error> {
    for attempt in 0..4 {
        let mut input = builder.open(context)?;
        for piece in samples.chunks_mut(7_002) {
            input.record(piece)?;
        }
        if input.lost() == 0 && counts(samples, channels, steps.0, steps.1) {
            return Ok(true);
        }
        context.diagnostic(b"not steady", attempt);
        let size = channels.count();
        let jump = (size..samples.len()).step_by(size).find(|at| {
            let up = i32::from(samples[*at]) - i32::from(samples[*at - size]);
            !(steps.0..=steps.1).contains(&up.rem_euclid(32_768))
        });
        if let Some(at) = jump {
            context.diagnostic(b"jump at frame", (at / size) as u64);
            context.diagnostic(b"from", u64::from(samples[at - size].unsigned_abs()));
            context.diagnostic(b"to", u64::from(samples[at].unsigned_abs()));
        }
    }
    Ok(false)
}

fn late(context: &Context, builder: InputBuilder, samples: &mut [i16]) -> Result<bool, Error> {
    let mut input = builder.open(context)?;
    input.record(&mut samples[..2_048])?;
    input.clear()?;
    let timer = aros_timer::Timer::open(context).map_err(|_| Error::Unavailable(0))?;
    timer
        .sleep(core::time::Duration::from_secs(1))
        .map_err(|_| Error::Unavailable(1))?;
    let mut kept = Vec::new();
    kept.resize(5 * 2048 * 2, 0i16);
    let mut done = 0;
    while done < kept.len() {
        done += input.read(&mut kept[done..])?;
    }
    input.record(&mut samples[..8_192])?;
    let lost = input.lost();
    context.diagnostic(b"lost frames", lost);
    let gap = i32::from(samples[0]) - i32::from(kept[kept.len() - 2]) - 1;
    if lost == 0
        || gap.rem_euclid(32_768) != (lost % 32_768) as i32
        || !counts(&kept, Channels::Stereo, 1, 1)
        || !counts(&samples[..8_192], Channels::Stereo, 1, 1)
    {
        context.diagnostic(b"gap", gap.rem_euclid(32_768) as u64);
        return Ok(false);
    }
    Ok(true)
}

fn recorded_signal(context: &Context, step: &mut u64) -> Result<bool, Error> {
    // The frequency of the hardware is the one where every frame is the next one.
    *step = 11;
    let mut native = 0;
    let mut samples = Vec::new();
    samples.resize(8_192, 0i16);
    for rate in [44_100, 48_000] {
        let mut input = InputBuilder::new(rate, Channels::Stereo).open(context)?;
        input.record(&mut samples)?;
        if counts(&samples, Channels::Stereo, 1, 1) {
            native = rate;
        }
    }
    context.diagnostic(b"input frequency", u64::from(native));
    if native == 0 {
        return Ok(false);
    }

    // Five seconds without a gap, in pieces of an odd size.
    *step = 12;
    let builder = InputBuilder::new(native, Channels::Stereo);
    samples.resize(native as usize * 10, 0);
    let start = now(context)?;
    if !steady(context, builder, Channels::Stereo, (1, 1), &mut samples)? {
        return Ok(false);
    }
    context.diagnostic(b"milliseconds for five seconds", now(context)? - start);

    // A program that is late: the five buffers are kept, and the gap is as long as the device says. The
    // driver can lose more on a busy computer, as in `steady`.
    *step = 13;
    let mut attempts = 0;
    while !late(context, builder, &mut samples)? {
        attempts += 1;
        if attempts == 4 {
            return Ok(false);
        }
    }

    // While a sound plays.
    *step = 14;
    let mut output = OutputBuilder::new(native, Channels::Mono).open(context)?;
    output.write(&stereo(4_096))?;
    let part = &mut samples[..32_768];
    if !steady(context, builder, Channels::Stereo, (1, 1), part)? {
        return Ok(false);
    }
    drop(output);

    // Other frequencies, mono, and the smallest buffers. Up to one sample is missing where a buffer of the
    // device ends.
    *step = 15;
    for (rate, steps) in [
        (native / 2, (1, 3)),
        (8_000, (5, 12)),
        (1_000, (44, 97)),
        (96_000, (0, 2)),
    ] {
        *step += 1;
        for frames in [256, 2048] {
            let builder = InputBuilder::new(rate, Channels::Mono).frames(frames);
            let part = &mut samples[..rate as usize / 2];
            if !steady(context, builder, Channels::Mono, steps, part)? {
                return Ok(false);
            }
        }
    }
    Ok(true)
}

/// Leaves an input open that records; the program's end closes it.
pub fn record_forgotten(context: &Context) -> bool {
    let Ok(mut input) = InputBuilder::new(RATE, Channels::Mono).open(context) else {
        return failed(context, b"no audio device", 1);
    };
    let _ = input.record(&mut [0; 4_096]);
    mem::forget(input);
    objects() == 1
}
