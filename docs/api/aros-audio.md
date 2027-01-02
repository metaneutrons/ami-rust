---
title: "aros-audio: sound output and recording"
description: "Plays and records samples through ahi.device: buffers without gaps, volume and position, waiting or not, next to the sound of other programs."
---

`aros-audio` plays sound that the program computes or reads, and records from a microphone or line input. It uses `ahi.device`, which mixes the sound of all programs and converts it for the hardware. The crate is `no_std` and is the same on ABI-v1 and ABI-v11. The rules shared by every handle are in the [programming model](/api/); every item is listed in the [reference](/reference/aros_audio/). It is available since 0.5.0, and recording since 0.7.0.

| Item | Use |
| --- | --- |
| `OutputBuilder::new(frequency, channels)`, `unit`, `frames`, `open` | Describes and opens the output. |
| `Output::play(samples)` | Gives all samples to the device and waits for free buffers. |
| `Output::write(samples)` | Gives one buffer to the device without waiting, and returns how many samples it took. |
| `Output::drain()`, `stop()` | Waits for the end, or stops at once. |
| `Output::pending()` | The number of buffers that are playing or waiting. |
| `Output::set_volume`, `set_position` | Volume and stereo position of the next samples. |
| `InputBuilder::new(frequency, channels)`, `unit`, `frames`, `open` | Describes the input and starts to record. |
| `Input::record(samples)` | Fills all samples and waits for the sound. |
| `Input::read(samples)` | Takes what has been recorded without waiting, and returns how many samples it is. |
| `Input::lost()`, `clear()` | The frames lost because the program was late, and a new start. |

```rust
use aros::Context;
use aros_audio::{Channels, Error, OutputBuilder};

fn beep(context: &Context) -> Result<(), Error> {
    let mut output = OutputBuilder::new(8_000, Channels::Mono).open(context)?;
    // 16 samples up and down at 8000 per second: a tone of 500 Hz.
    let mut wave = [0i16; 800];
    for (index, sample) in wave.iter_mut().enumerate() {
        *sample = if index % 16 < 8 { 6_000 } else { -6_000 };
    }
    for _ in 0..5 {
        output.play(&wave)?;
    }
    output.drain()
}
```

## Samples

Samples are `i8` or `i16`, and 0 is silence. A stereo sound has two samples for each moment, the left one first. A slice with half a frame gives `Error::Invalid`.

## Without waiting

A program with a window uses `write` instead of `play`. `Output::signal_mask` is the signal that arrives when a buffer is free again; combine it with the other signals of the program in `aros::wait_signals`, and then call `write` until it returns 0.

The sound has a gap if the program does not fill the next buffer in time. An output has two buffers: while one plays, the program fills the other. The default of 8192 frames gives it about 190 ms at 44100 frames per second. `OutputBuilder::frames` changes that. A call of `write` with few samples uses up a whole buffer, so collect the samples first.

## Recording

```rust
use aros::Context;
use aros_audio::{Channels, Error, InputBuilder};

fn loudest(context: &Context) -> Result<u16, Error> {
    let mut input = InputBuilder::new(44_100, Channels::Mono).open(context)?;
    let mut samples = [0i16; 4_410];
    input.record(&mut samples)?;
    Ok(samples.iter().map(|sample| sample.unsigned_abs()).max().unwrap_or(0))
}
```

An input records from the moment it is opened, in the background. The user chooses the microphone or line input and its level in the AHI preferences. Samples are `i16`. The first tenth of a second is left out, because the device starts with what it still has from an earlier recording.

Calls of `record` continue where the last one ended. The buffers of the input hold at least a fifth of a second. If the program is later than that, frames are lost, and `lost` tells how many. `Input::signal_mask` is the signal that arrives when a buffer is full.

The device converts to another frequency without a filter, and where a buffer of the hardware ends, up to one sample is missing. For good quality record with the frequency that is set for the unit in the AHI preferences. Mono is the left channel.

Not all drivers can record: the one for HD Audio can, those for AC97 and the Raspberry Pi cannot. `open` still works, and `record` and `read` return `Error::Recording`. Some hardware cannot play and record at the same time.

## Without sound hardware

`open` returns `Error::Unavailable` if `ahi.device` cannot be opened. If the system has an audio mode that needs no hardware, the output works and nobody hears it. Such a mode may drop the sound at once, so do not use the sound as a clock.

Dropping an output stops the sound at once, and dropping an input ends the recording. Call `drain` first to hear the end.
