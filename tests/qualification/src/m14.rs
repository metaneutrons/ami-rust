//! Datatypes cases. The program writes small files whose content is known to
//! the last pixel and sample, and loads them.

use alloc::vec::Vec;
use core::mem;

use aros::{BytePath, Context, File, FileMode, delete};
use aros_datatypes::{DataTypes, Error, Group, PixelFormat};
use aros_sys as sys;

use super::same_resources;

const PICTURE: &[u8] = b"RAM:ami-rust-m14.bmp";
const PALETTE: &[u8] = b"RAM:ami-rust-m14.ilbm";
const STEREO: &[u8] = b"RAM:ami-rust-m14.wav";
const MONO: &[u8] = b"RAM:ami-rust-m14.8svx";
const TEXT: &[u8] = b"RAM:ami-rust-m14.txt";
const BROKEN: &[u8] = b"RAM:ami-rust-m14-broken.bmp";
const FRAMES: usize = 400;

fn failed(context: &Context, label: &[u8], step: u64) -> bool {
    context.diagnostic(label, step);
    false
}

fn objects() -> usize {
    // SAFETY: called on the main task, the owner of the SDK state.
    unsafe { sys::sdk_object_count() }
}

fn store(context: &Context, path: &[u8], bytes: &[u8]) -> Result<(), aros::Error> {
    let mut file = File::open(context, &BytePath::new(path)?, FileMode::CreateTruncate)?;
    file.write_all(bytes)?;
    file.close()
}

/// A BMP file with 24 bits, 3 pixels in 2 rows.
fn bmp() -> Vec<u8> {
    let mut file = b"BM".to_vec();
    for value in [54u32 + 24, 0, 54, 40, 3, 2] {
        file.extend_from_slice(&value.to_le_bytes());
    }
    for value in [1u16, 24] {
        file.extend_from_slice(&value.to_le_bytes());
    }
    for value in [0u32, 24, 2835, 2835, 0, 0] {
        file.extend_from_slice(&value.to_le_bytes());
    }
    // From the bottom row to the top row, each pixel as blue, green, red.
    file.extend_from_slice(&[40, 50, 60, 70, 80, 90, 100, 110, 120, 0, 0, 0]);
    file.extend_from_slice(&[0, 0, 255, 0, 255, 0, 255, 0, 0, 0, 0, 0]);
    file
}

/// The pixels of [`bmp`] as red, green, blue.
const PIXELS: [[u8; 3]; 6] = [
    [255, 0, 0],
    [0, 255, 0],
    [0, 0, 255],
    [60, 50, 40],
    [90, 80, 70],
    [120, 110, 100],
];

fn chunk(file: &mut Vec<u8>, id: &[u8; 4], data: &[u8]) {
    file.extend_from_slice(id);
    file.extend_from_slice(&(data.len() as u32).to_be_bytes());
    file.extend_from_slice(data);
    if data.len() % 2 == 1 {
        file.push(0);
    }
}

fn form(id: &[u8; 4], chunks: &[(&[u8; 4], &[u8])]) -> Vec<u8> {
    let mut body = id.to_vec();
    for (id, data) in chunks {
        chunk(&mut body, id, data);
    }
    let mut file = Vec::new();
    chunk(&mut file, b"FORM", &body);
    file
}

/// An ILBM file of 16 by 2 pixels with four colors, in two planes.
fn ilbm() -> Vec<u8> {
    let header = [0, 16, 0, 2, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 1, 1, 0, 16, 0, 2];
    let colors = [0, 0, 0, 255, 0, 0, 0, 255, 0, 16, 32, 48];
    // Row 0: 0 1 2 3 and so on; row 1: 3 everywhere.
    let body = [0x55, 0x55, 0x33, 0x33, 0xff, 0xff, 0xff, 0xff];
    form(
        b"ILBM",
        &[(b"BMHD", &header), (b"CMAP", &colors), (b"BODY", &body)],
    )
}

fn ramp(frame: usize) -> i8 {
    (frame % 200) as i32 as u8 as i8
}

/// A WAV file with 16 bits, stereo, 8000 frames per second.
fn wav() -> Vec<u8> {
    let bytes = FRAMES as u32 * 4;
    let mut file = b"RIFF".to_vec();
    file.extend_from_slice(&(36 + bytes).to_le_bytes());
    file.extend_from_slice(b"WAVEfmt ");
    file.extend_from_slice(&16u32.to_le_bytes());
    for value in [1u16, 2] {
        file.extend_from_slice(&value.to_le_bytes());
    }
    for value in [8000u32, 32_000] {
        file.extend_from_slice(&value.to_le_bytes());
    }
    for value in [4u16, 16] {
        file.extend_from_slice(&value.to_le_bytes());
    }
    file.extend_from_slice(b"data");
    file.extend_from_slice(&bytes.to_le_bytes());
    for frame in 0..FRAMES {
        file.extend_from_slice(&(i16::from(ramp(frame)) << 8).to_le_bytes());
        file.extend_from_slice(&(i16::from(ramp(frame + 7)) << 8).to_le_bytes());
    }
    file
}

/// An 8SVX file, 8000 samples per second.
fn svx() -> Vec<u8> {
    let mut header = (FRAMES as u32).to_be_bytes().to_vec();
    header.extend_from_slice(&[0; 8]);
    header.extend_from_slice(&8000u16.to_be_bytes());
    header.extend_from_slice(&[1, 0, 0, 1, 0, 0]);
    let body: Vec<u8> = (0..FRAMES).map(|frame| ramp(frame) as u8).collect();
    form(b"8SVX", &[(b"VHDR", &header), (b"BODY", &body)])
}

pub fn datatypes(context: &Context) -> bool {
    let before = context.statistics();
    let mut step = 0;
    let result = steps(context, &mut step);
    for path in [PICTURE, PALETTE, STEREO, MONO, TEXT, BROKEN] {
        if let Ok(path) = BytePath::new(path) {
            let _ = delete(context, &path);
        }
    }
    let ok = match result {
        Ok(true) => true,
        Ok(false) => failed(context, b"datatypes step failed", step),
        Err(error) => {
            match error {
                Error::Aros(error) => super::report_error(context, error),
                Error::NotFound => context.diagnostic(b"not found", 0),
                Error::WrongGroup => context.diagnostic(b"wrong group", 0),
                Error::Unreadable(code) => context.diagnostic(b"unreadable", code as u64),
                Error::Unsupported => context.diagnostic(b"unsupported", 0),
                Error::Invalid => context.diagnostic(b"invalid", 0),
                Error::OutOfMemory => context.diagnostic(b"memory", 0),
            }
            failed(context, b"datatypes step error", step)
        }
    };
    ok && objects() == 0 && same_resources(before, context.statistics())
}

fn steps(context: &Context, step: &mut u64) -> Result<bool, Error> {
    let datatypes = DataTypes::open(context)?;
    let text = b"One line\nand \xe4 second\n";
    let bmp = bmp();
    store(context, PICTURE, &bmp)?;
    store(context, PALETTE, &ilbm())?;
    store(context, STEREO, &wav())?;
    store(context, MONO, &svx())?;
    store(context, TEXT, text)?;
    store(context, BROKEN, &bmp[..40])?;

    *step = 1;
    for (path, group, id) in [
        (PICTURE, Group::Picture, None),
        (PALETTE, Group::Picture, Some(*b"ilbm")),
        (STEREO, Group::Sound, None),
        (MONO, Group::Sound, Some(*b"8svx")),
        (TEXT, Group::Text, None),
        (b"RAM:", Group::System, None),
    ] {
        let kind = datatypes.identify(path)?;
        if kind.group != group || kind.name.is_empty() || id.is_some_and(|id| id != kind.id) {
            context.diagnostic(&kind.name, u64::from(u32::from_be_bytes(kind.id)));
            return Ok(false);
        }
    }

    // Every pixel, in the three formats.
    *step = 2;
    for format in [PixelFormat::Rgb, PixelFormat::Rgba, PixelFormat::Argb] {
        let loaded = datatypes.picture(PICTURE, format)?;
        let expected: Vec<u8> = PIXELS
            .iter()
            .flat_map(|&[red, green, blue]| {
                let all = [255, red, green, blue, 255];
                let range = match format {
                    PixelFormat::Rgb => 1..4,
                    PixelFormat::Rgba => 1..5,
                    PixelFormat::Argb => 0..4,
                };
                all[range].to_vec()
            })
            .collect();
        if (loaded.width, loaded.height) != (3, 2) || loaded.pixels != expected {
            for part in loaded.pixels.chunks(4) {
                let mut bytes = [0; 4];
                bytes[..part.len()].copy_from_slice(part);
                context.diagnostic(b"pixels", u64::from(u32::from_be_bytes(bytes)));
            }
            return Ok(false);
        }
    }

    // A palette picture gets its colors.
    *step = 3;
    let loaded = datatypes.picture(PALETTE, PixelFormat::Rgb)?;
    let colors = [[0u8, 0, 0], [255, 0, 0], [0, 255, 0], [16, 32, 48]];
    let right = loaded
        .pixels
        .chunks(3)
        .enumerate()
        .all(|(index, pixel)| pixel == colors[if index < 16 { index % 4 } else { 3 }]);
    if (loaded.width, loaded.height) != (16, 2) || !right {
        return Ok(false);
    }

    *step = 4;
    let sound = datatypes.sound(STEREO)?;
    let right = sound.samples.chunks(2).enumerate().all(|(frame, pair)| {
        pair == [i16::from(ramp(frame)) << 8, i16::from(ramp(frame + 7)) << 8]
    });
    if sound.frequency != 8000 || !sound.stereo || sound.samples.len() != 2 * FRAMES || !right {
        context.diagnostic(b"frequency", sound.frequency.into());
        context.diagnostic(b"samples", sound.samples.len() as u64);
        return Ok(false);
    }

    // The 8SVX datatype keeps a period instead of the frequency, which rounds.
    *step = 5;
    let sound = datatypes.sound(MONO)?;
    let right = sound
        .samples
        .iter()
        .enumerate()
        .all(|(frame, sample)| *sample == i16::from(ramp(frame)) << 8);
    if !(7950..8050).contains(&sound.frequency)
        || sound.stereo
        || sound.samples.len() != FRAMES
        || !right
    {
        context.diagnostic(b"frequency", sound.frequency.into());
        context.diagnostic(b"samples", sound.samples.len() as u64);
        return Ok(false);
    }

    *step = 6;
    if datatypes.text(TEXT)? != text {
        return Ok(false);
    }

    // Each failure has its own step.
    let missing = b"RAM:ami-rust-m14-missing";
    *step = 7;
    if datatypes.identify(missing).err() != Some(Error::NotFound) {
        return Ok(false);
    }
    *step = 8;
    if let error @ (None | Some(Error::Unreadable(_))) = datatypes.text(missing).err() {
        if let Some(Error::Unreadable(code)) = error {
            context.diagnostic(b"code", code as u64);
        }
        return Ok(false);
    }
    *step = 9;
    if datatypes.text(b"").err() != Some(Error::Invalid) {
        return Ok(false);
    }
    *step = 10;
    match datatypes.sound(PICTURE) {
        Err(Error::WrongGroup) => {}
        Err(Error::Unreadable(code)) => {
            context.diagnostic(b"code", code as u64);
            return Ok(false);
        }
        _ => return Ok(false),
    }
    *step = 11;
    if let Ok(broken) = datatypes.picture(BROKEN, PixelFormat::Rgb) {
        context.diagnostic(b"width", broken.width.into());
        context.diagnostic(b"height", broken.height.into());
        return Ok(false);
    }
    *step = 12;
    Ok(objects() == 0)
}

/// A program that ends in the middle of loading leaves an object behind.
pub fn datatypes_forgotten(context: &Context) -> bool {
    let run = || -> Result<(), Error> {
        let datatypes = DataTypes::open(context)?;
        store(context, TEXT, b"Forgotten\n")?;
        // SAFETY: the library is open; the path and the tag list live through the call,
        // and the object is registered before anything else happens.
        unsafe {
            let library = aros::Library::open(context, &BytePath::new(b"datatypes.library")?, 45)?;
            let base = library.raw_base().ok_or(Error::Unsupported)?;
            let tags = [sys::TagItem {
                tag: sys::TAG_DONE,
                data: 0,
            }];
            let object = sys::datatypes::new_dt_object_a(
                base.cast(),
                c"RAM:ami-rust-m14.txt".as_ptr().cast_mut().cast(),
                tags.as_ptr(),
            );
            let mut error = sys::SdkError { kind: 0, native: 0 };
            let token = sys::sdk_object_register(
                context.key(),
                sys::OBJECT_DATATYPE,
                base,
                object,
                &mut error,
            );
            if token == 0 {
                return Err(Error::Unsupported);
            }
        }
        mem::forget(datatypes);
        Ok(())
    };
    run().is_ok() && objects() == 1
}
