#![cfg_attr(not(test), no_std)]
//! Task-affine sound output and recording, on `ahi.device`.
//!
//! An [`Output`] plays samples through the unit of `ahi.device` that the user
//! has set up. The device mixes the outputs of all programs.
//! [`Output::play`] waits until all samples are with the device, and
//! [`Output::write`] takes only what fits, so a program can do other things in
//! the meantime.
//!
//! ```ignore
//! # use aros_audio::{Channels, OutputBuilder};
//! let mut output = OutputBuilder::new(44_100, Channels::Stereo).open(context)?;
//! // Two samples for each moment: left, right, left, right.
//! let silence = [0i16; 2 * 4_410];
//! output.play(&silence)?;
//! output.drain()?;
//! ```
//!
//! # Buffers
//!
//! An output has two buffers of 8192 frames, unless
//! [`OutputBuilder::frames`] says otherwise. A frame is one sample for each
//! channel. While the device plays one buffer, the program fills the other,
//! and the sound goes on without a gap. More frames give the program more
//! time, fewer let it react sooner.
//!
//! # Recording
//!
//! An [`Input`] records from the microphone or line input that the user has
//! chosen. It records from the moment it is opened, also while the program does
//! something else.
//!
//! ```ignore
//! # use aros_audio::{Channels, InputBuilder};
//! let mut input = InputBuilder::new(44_100, Channels::Mono).open(context)?;
//! let mut second = [0i16; 44_100];
//! input.record(&mut second)?;
//! ```

use core::{ffi::c_void, marker::PhantomData, mem};

use aros::Context;
use aros_sys::{self as sys, SdkError};

/// The largest size of a buffer, in frames.
pub const MAX_FRAMES: usize = 16_384;
/// The volume of a sound that is played as it is.
pub const FULL_VOLUME: u32 = 0x1_0000;
/// The position of a sound on the left.
pub const LEFT: u32 = 0;
/// The position of a sound in the middle.
pub const CENTER: u32 = 0x8000;
/// The position of a sound on the right.
pub const RIGHT: u32 = 0x1_0000;

/// Why a sound operation failed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// The SDK refused the operation; see the [`aros::Error`].
    Aros(aros::Error),
    /// `ahi.device` or its unit cannot be opened, for example because no audio
    /// mode is set up. The number is the error of the device.
    Unavailable(i32),
    /// The device could not play a buffer. The number is one of the `AHIE_*`
    /// codes.
    Playback(i32),
    /// The device could not record, for example because the hardware has no
    /// input. The number is one of the `AHIE_*` codes.
    Recording(i32),
    /// A value is out of range, or the samples do not make whole frames.
    Invalid,
    /// There is not enough memory.
    OutOfMemory,
}

impl From<aros::Error> for Error {
    fn from(error: aros::Error) -> Self {
        Self::Aros(error)
    }
}

fn no_error() -> SdkError {
    SdkError { kind: 0, native: 0 }
}

fn refusal(error: SdkError, operation: aros::Operation) -> Error {
    match (error.kind, error.native) {
        (1, 103) => Error::OutOfMemory,
        (2, _) => Error::Invalid,
        (kind, native) => Error::Aros(aros::Error {
            kind: match kind {
                1 => aros::ErrorKind::Native,
                3 => aros::ErrorKind::Limit,
                4 => aros::ErrorKind::Owner,
                _ => aros::ErrorKind::State,
            },
            native,
            operation,
        }),
    }
}

/// How many samples make a frame.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Channels {
    /// One sample for each frame.
    Mono,
    /// Two samples for each frame, the left one first.
    Stereo,
}

impl Channels {
    /// The number of samples in a frame.
    pub const fn count(self) -> usize {
        match self {
            Self::Mono => 1,
            Self::Stereo => 2,
        }
    }
}

mod sealed {
    pub trait Sealed {}
    impl Sealed for i8 {}
    impl Sealed for i16 {}
}

/// A type of samples: [`i8`] or [`i16`], where 0 is silence.
pub trait Sample: sealed::Sealed + Copy {
    #[doc(hidden)]
    const MONO: u32;
}

impl Sample for i8 {
    const MONO: u32 = 0;
}

impl Sample for i16 {
    const MONO: u32 = 1;
}

/// The `AHIST_*` number of a sample type.
const fn sample_kind<S: Sample>(channels: Channels) -> u32 {
    match channels {
        Channels::Mono => S::MONO,
        Channels::Stereo => S::MONO + 2,
    }
}

/// How many of `length` samples fit in a buffer of `frames`.
fn portion(length: usize, frames: usize, channels: Channels) -> Result<usize, Error> {
    if !length.is_multiple_of(channels.count()) {
        return Err(Error::Invalid);
    }
    Ok(length.min(frames * channels.count()))
}

/// Describes an [`Output`] before it is opened.
#[derive(Clone, Copy, Debug)]
pub struct OutputBuilder {
    frequency: u32,
    channels: Channels,
    unit: u32,
    frames: usize,
}

impl OutputBuilder {
    /// Starts with the number of frames per second and the channels.
    ///
    /// The device converts the frequency if the sound hardware uses another
    /// one.
    pub const fn new(frequency: u32, channels: Channels) -> Self {
        Self {
            frequency,
            channels,
            unit: 0,
            frames: 8192,
        }
    }

    /// Sets the unit of `ahi.device`, 0 to 3. The user assigns an audio mode to
    /// each unit in the AHI preferences; 0 is the usual one for programs.
    pub const fn unit(mut self, unit: u32) -> Self {
        self.unit = unit;
        self
    }

    /// Sets the size of each of the two buffers, 1 to [`MAX_FRAMES`].
    pub const fn frames(mut self, frames: usize) -> Self {
        self.frames = frames;
        self
    }

    /// Opens the device.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Invalid`] for a frequency of 0 or a value out of range,
    /// [`Error::Unavailable`] if the device cannot be opened,
    /// [`Error::OutOfMemory`] if there is no memory for the buffers and
    /// [`Error::Aros`] if the bridge refuses.
    pub fn open(self, context: &Context) -> Result<Output<'_>, Error> {
        if self.frequency == 0 || self.unit > 3 || !(1..=MAX_FRAMES).contains(&self.frames) {
            return Err(Error::Invalid);
        }
        let key = context.key();
        let bytes = self.frames * self.channels.count() * mem::size_of::<i16>();
        let mut error = no_error();
        // SAFETY: valid key; the bridge checks the values.
        let token = unsafe { sys::sdk_audio_open(key, self.unit, bytes, &mut error) };
        if token == 0 {
            return Err(match (error.kind, error.native) {
                (1, 103) => Error::OutOfMemory,
                (1, native) => Error::Unavailable(native as i32),
                _ => refusal(error, aros::Operation::DeviceOpen),
            });
        }
        Ok(Output {
            context,
            token,
            // SAFETY: the stream was just created.
            signal_mask: unsafe { sys::sdk_audio_mask(key, token) },
            frequency: self.frequency,
            channels: self.channels,
            frames: self.frames,
            volume: FULL_VOLUME,
            position: CENTER,
            _task_affine: PhantomData,
        })
    }
}

/// A sound output.
///
/// The handle is task-affine and borrows its [`Context`]. It uses one signal
/// bit. Dropping it stops the sound at once; call [`drain`](Self::drain) first
/// to hear the end.
pub struct Output<'ctx> {
    context: &'ctx Context,
    token: u64,
    signal_mask: u32,
    frequency: u32,
    channels: Channels,
    frames: usize,
    volume: u32,
    position: u32,
    _task_affine: PhantomData<*mut ()>,
}

impl Output<'_> {
    /// Returns the signal of the output, for [`aros::wait_signals`] alone or
    /// together with other sources. It arrives when the device is done with a
    /// buffer.
    pub const fn signal_mask(&self) -> u32 {
        self.signal_mask
    }

    /// Sets the volume of the samples written from now on, 0 to
    /// [`FULL_VOLUME`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::Invalid`] for a larger value.
    pub fn set_volume(&mut self, volume: u32) -> Result<(), Error> {
        if volume > FULL_VOLUME {
            return Err(Error::Invalid);
        }
        self.volume = volume;
        Ok(())
    }

    /// Sets the position of the samples written from now on, [`LEFT`] to
    /// [`RIGHT`]. It is meant for mono sound: a stereo sound should stay at
    /// [`CENTER`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::Invalid`] for a larger value.
    pub fn set_position(&mut self, position: u32) -> Result<(), Error> {
        if position > RIGHT {
            return Err(Error::Invalid);
        }
        self.position = position;
        Ok(())
    }

    /// Gives samples to the device, as many as fit in one buffer, and returns
    /// their number. It is 0 if both buffers are in use.
    ///
    /// The method does not wait. Each call uses a buffer of its own, so hand
    /// over many samples at a time.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Invalid`] if the samples do not make whole frames and
    /// [`Error::Playback`] if the device could not play an earlier buffer.
    pub fn write<S: Sample>(&mut self, samples: &[S]) -> Result<usize, Error> {
        let count = portion(samples.len(), self.frames, self.channels)?;
        self.pending()?;
        if count == 0 {
            return Ok(0);
        }
        let format = sys::SdkAudioFormat {
            kind: sample_kind::<S>(self.channels),
            frequency: self.frequency,
            volume: self.volume as i32,
            position: self.position as i32,
        };
        let mut error = no_error();
        // SAFETY: the samples are valid for `count` elements, which the bridge
        // copies.
        let status = unsafe {
            sys::sdk_audio_write(
                self.context.key(),
                self.token,
                samples.as_ptr().cast::<c_void>(),
                count * mem::size_of::<S>(),
                &format,
                &mut error,
            )
        };
        match status {
            1 => Ok(count),
            0 => Ok(0),
            _ => Err(refusal(error, aros::Operation::RequestSend)),
        }
    }

    /// Gives all samples to the device and waits for free buffers as needed.
    ///
    /// It returns while the last buffers are still playing, so the next call
    /// continues without a gap.
    ///
    /// # Errors
    ///
    /// As for [`write`](Self::write).
    pub fn play<S: Sample>(&mut self, mut samples: &[S]) -> Result<(), Error> {
        if !samples.len().is_multiple_of(self.channels.count()) {
            return Err(Error::Invalid);
        }
        while !samples.is_empty() {
            let count = self.write(samples)?;
            if count == 0 {
                aros::wait_signals(self.context, self.signal_mask)?;
            }
            samples = &samples[count..];
        }
        Ok(())
    }

    /// Returns how many buffers are playing or waiting to be played.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Playback`] if the device could not play a buffer. Each
    /// error is reported once.
    pub fn pending(&mut self) -> Result<usize, Error> {
        let mut device = 0;
        let mut error = no_error();
        // SAFETY: valid key and token, and outputs of the right type.
        let status = unsafe {
            sys::sdk_audio_pending(self.context.key(), self.token, &mut device, &mut error)
        };
        match (status, device) {
            (..0, _) => Err(refusal(error, aros::Operation::RequestCheck)),
            (_, 0) => Ok(status as usize),
            _ => Err(Error::Playback(device)),
        }
    }

    /// Waits until everything has been played.
    ///
    /// # Errors
    ///
    /// As for [`pending`](Self::pending).
    pub fn drain(&mut self) -> Result<(), Error> {
        while self.pending()? != 0 {
            aros::wait_signals(self.context, self.signal_mask)?;
        }
        Ok(())
    }

    /// Stops at once and drops what has not been played. The output can be
    /// used again.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Aros`] if the bridge no longer knows the output.
    pub fn stop(&mut self) -> Result<(), Error> {
        let mut error = no_error();
        // SAFETY: valid key and token.
        let status = unsafe { sys::sdk_audio_stop(self.context.key(), self.token, &mut error) };
        if status != 0 {
            return Err(refusal(error, aros::Operation::RequestAbort));
        }
        Ok(())
    }
}

impl Drop for Output<'_> {
    fn drop(&mut self) {
        // SAFETY: valid key; the bridge checks the token.
        let _ = unsafe { sys::sdk_audio_close(self.context.key(), self.token, &mut no_error()) };
    }
}

/// Describes an [`Input`] before it is opened.
///
/// Available since 0.7.0.
#[derive(Clone, Copy, Debug)]
pub struct InputBuilder {
    frequency: u32,
    channels: Channels,
    unit: u32,
    frames: usize,
}

impl InputBuilder {
    /// Starts with the number of frames per second, 1000 to 192,000, and the
    /// channels.
    ///
    /// The device converts the sound if the hardware records it in another way.
    /// In mono it takes the left channel.
    /// It does so without a filter, so the best sound has the frequency that the
    /// user has set for the unit.
    pub const fn new(frequency: u32, channels: Channels) -> Self {
        Self {
            frequency,
            channels,
            unit: 0,
            frames: 2048,
        }
    }

    /// Sets the unit of `ahi.device`, 0 to 3; see [`OutputBuilder::unit`].
    pub const fn unit(mut self, unit: u32) -> Self {
        self.unit = unit;
        self
    }

    /// Sets the size of each buffer, 256 to [`MAX_FRAMES`]. The program gets the
    /// sound one buffer at a time. The input has at least four of them, and more
    /// small ones, so that they hold at least a fifth of a second. The default
    /// is 2048.
    pub const fn frames(mut self, frames: usize) -> Self {
        self.frames = frames;
        self
    }

    /// Opens the device and starts to record.
    ///
    /// The sound begins about a tenth of a second later, because the device
    /// first gives out what it may still have from an earlier recording.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Invalid`] for a value out of range,
    /// [`Error::Unavailable`] if the device cannot be opened,
    /// [`Error::OutOfMemory`] if there is no memory for the buffers and
    /// [`Error::Aros`] if the bridge refuses. Hardware without an input is found
    /// later: [`Input::read`] and [`Input::record`] return
    /// [`Error::Recording`].
    pub fn open(self, context: &Context) -> Result<Input<'_>, Error> {
        if !(1000..=192_000).contains(&self.frequency)
            || self.unit > 3
            || !(256..=MAX_FRAMES).contains(&self.frames)
        {
            return Err(Error::Invalid);
        }
        let key = context.key();
        let mut error = no_error();
        // SAFETY: valid key; the bridge checks the values.
        let token = unsafe {
            sys::sdk_capture_open(
                key,
                self.unit,
                self.frequency,
                self.channels.count() as u32,
                self.frames,
                &mut error,
            )
        };
        if token == 0 {
            return Err(match (error.kind, error.native) {
                (1, 103) => Error::OutOfMemory,
                (1, native) => Error::Unavailable(native as i32),
                _ => refusal(error, aros::Operation::DeviceOpen),
            });
        }
        Ok(Input {
            context,
            token,
            // SAFETY: the recording was just created.
            signal_mask: unsafe { sys::sdk_capture_mask(key, token) },
            channels: self.channels,
            _task_affine: PhantomData,
        })
    }
}

/// A sound input.
///
/// The handle is task-affine and borrows its [`Context`]. It uses one signal
/// bit. Dropping it ends the recording.
///
/// Available since 0.7.0.
pub struct Input<'ctx> {
    context: &'ctx Context,
    token: u64,
    signal_mask: u32,
    channels: Channels,
    _task_affine: PhantomData<*mut ()>,
}

impl Input<'_> {
    /// Returns the signal of the input, for [`aros::wait_signals`] alone or
    /// together with other sources. It arrives when a buffer is full, and when
    /// the device stops with an error.
    pub const fn signal_mask(&self) -> u32 {
        self.signal_mask
    }

    /// Takes the samples that have been recorded, as many as fit, and returns
    /// their number. It is 0 if no buffer is full yet. In stereo the left sample
    /// comes before the right one.
    ///
    /// The method does not wait.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Invalid`] if `samples` does not make whole frames and
    /// [`Error::Recording`] if the device has stopped. The next call then starts
    /// it again.
    pub fn read(&mut self, samples: &mut [i16]) -> Result<usize, Error> {
        if !samples.len().is_multiple_of(self.channels.count()) {
            return Err(Error::Invalid);
        }
        let mut device = 0;
        let mut error = no_error();
        // SAFETY: the samples are valid for writes of their size.
        let bytes = unsafe {
            sys::sdk_capture_read(
                self.context.key(),
                self.token,
                samples.as_mut_ptr().cast::<c_void>(),
                mem::size_of_val(samples),
                &mut device,
                &mut error,
            )
        };
        match (usize::try_from(bytes), device) {
            (Err(_), _) => Err(refusal(error, aros::Operation::RequestCheck)),
            (Ok(bytes), 0) => Ok(bytes / mem::size_of::<i16>()),
            _ => Err(Error::Recording(device)),
        }
    }

    /// Fills all of `samples` and waits for the sound as needed.
    ///
    /// The next call continues where this one ended, without a gap, as long as
    /// the program is not late; see [`lost`](Self::lost).
    ///
    /// # Errors
    ///
    /// As for [`read`](Self::read).
    pub fn record(&mut self, samples: &mut [i16]) -> Result<(), Error> {
        let mut done = 0;
        loop {
            done += self.read(&mut samples[done..])?;
            if done == samples.len() {
                return Ok(());
            }
            aros::wait_signals(self.context, self.signal_mask)?;
        }
    }

    /// Returns how many frames were lost since the last call, because all
    /// buffers were full. The gap is after the sound that was in the buffers at
    /// that time.
    pub fn lost(&mut self) -> u64 {
        // SAFETY: valid key; the bridge checks the token.
        unsafe { sys::sdk_capture_lost(self.context.key(), self.token) }
    }

    /// Forgets what has been recorded and not read, so that the next samples are
    /// new. Lost frames are forgotten as well.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Aros`] if the bridge no longer knows the input.
    pub fn clear(&mut self) -> Result<(), Error> {
        let mut error = no_error();
        // SAFETY: valid key and token.
        let status = unsafe { sys::sdk_capture_clear(self.context.key(), self.token, &mut error) };
        if status != 0 {
            return Err(refusal(error, aros::Operation::RequestCheck));
        }
        Ok(())
    }
}

impl Drop for Input<'_> {
    fn drop(&mut self) {
        // SAFETY: valid key; the bridge checks the token.
        let _ = unsafe { sys::sdk_capture_close(self.context.key(), self.token, &mut no_error()) };
    }
}

#[cfg(test)]
mod tests {
    use super::{Channels, Error, portion, sample_kind};

    #[test]
    fn numbers_the_sample_types() {
        assert_eq!(sample_kind::<i8>(Channels::Mono), 0);
        assert_eq!(sample_kind::<i16>(Channels::Mono), 1);
        assert_eq!(sample_kind::<i8>(Channels::Stereo), 2);
        assert_eq!(sample_kind::<i16>(Channels::Stereo), 3);
    }

    #[test]
    fn takes_whole_frames() {
        assert_eq!(portion(6, 100, Channels::Stereo), Ok(6));
        assert_eq!(portion(600, 100, Channels::Stereo), Ok(200));
        assert_eq!(portion(600, 100, Channels::Mono), Ok(100));
        assert_eq!(portion(7, 100, Channels::Stereo), Err(Error::Invalid));
        assert_eq!(portion(0, 100, Channels::Stereo), Ok(0));
    }
}
