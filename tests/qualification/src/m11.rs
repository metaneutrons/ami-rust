//! Pixel buffer and font cases: exact pixels, bounds, colors, fonts, cleanup.

use alloc::{vec, vec::Vec};
use core::mem;

use aros::Context;
use aros_cybergraphics::{CyberGraphics, Error, Image, PixelFormat};
use aros_font::{Error as FontError, Fonts, Style};
use aros_graphics::{Canvas, DrawMode, Graphics};
use aros_intuition::{Intuition, WindowBuilder};
use aros_sys as sys;

use super::same_resources;

const WIDTH: u16 = 64;
const HEIGHT: u16 = 48;

fn failed(context: &Context, label: &[u8], step: u64) -> bool {
    context.diagnostic(label, step);
    false
}

fn objects() -> usize {
    // SAFETY: called on the main task, the owner of the SDK state.
    unsafe { sys::sdk_object_count() }
}

pub fn pixels(context: &Context) -> bool {
    let before = context.statistics();
    let mut step = 0;
    let ok = match pixel_steps(context, &mut step) {
        Ok(true) => true,
        Ok(false) => failed(context, b"pixels step failed", step),
        Err(error) => {
            if let Error::Aros(error) | Error::Graphics(aros_graphics::Error::Aros(error)) = error {
                super::report_error(context, error);
            }
            failed(context, b"pixels step error", step)
        }
    };
    ok && same_resources(before, context.statistics())
}

fn pixel_steps(context: &Context, step: &mut u64) -> Result<bool, Error> {
    let graphics = Graphics::open(context)?;
    let cyber = CyberGraphics::open(context)?;
    let mut bitmap = graphics.rgb_bitmap(WIDTH, HEIGHT)?;
    let mut canvas = bitmap.rastport()?;

    *step = 1;
    let attributes = cyber.attributes(&canvas)?;
    if attributes.width < usize::from(WIDTH)
        || attributes.height != usize::from(HEIGHT)
        || attributes.bytes_per_pixel != 4
        || attributes.depth < 24
    {
        return Ok(false);
    }

    // Two rows of three pixels, seven bytes that must not be used between them.
    *step = 2;
    let source: Vec<u8> = (1..=25).collect();
    let image = Image::with_stride(&source, 3, 2, 16, PixelFormat::Rgb)?;
    if cyber.write(&mut canvas, &image, 5, 7)? != 6 {
        return Ok(false);
    }
    let read = cyber.read(&canvas, 4, 6, 5, 4, PixelFormat::Rgb)?;
    let mut expected = vec![0u8; 5 * 4 * 3];
    expected[18..27].copy_from_slice(&source[..9]);
    expected[33..42].copy_from_slice(&source[16..25]);
    if read != expected {
        return Ok(false);
    }

    // The same color in all three formats, at the far corner of the bitmap.
    *step = 3;
    let argb = [255, 10, 20, 30];
    let rgba = [40, 50, 60, 255];
    let corner = (WIDTH - 1, HEIGHT - 1);
    cyber.write(
        &mut canvas,
        &Image::new(&argb, 1, 1, PixelFormat::Argb)?,
        corner.0,
        corner.1,
    )?;
    cyber.write(
        &mut canvas,
        &Image::new(&rgba, 1, 1, PixelFormat::Rgba)?,
        corner.0 - 1,
        corner.1,
    )?;
    if cyber.read(&canvas, corner.0 - 1, corner.1, 2, 1, PixelFormat::Rgb)?
        != [40, 50, 60, 10, 20, 30]
        || cyber.read(&canvas, corner.0, corner.1, 1, 1, PixelFormat::Rgba)?[..3] != [10, 20, 30]
        || cyber.read(&canvas, corner.0, corner.1, 1, 1, PixelFormat::Argb)?[1..] != [10, 20, 30]
    {
        return Ok(false);
    }

    *step = 4;
    if cyber.fill(&mut canvas, 0, 0, WIDTH, HEIGHT, 0xff11_2233)?
        != u32::from(WIDTH) * u32::from(HEIGHT)
        || !cyber
            .read(&canvas, 0, 0, WIDTH, HEIGHT, PixelFormat::Rgb)?
            .chunks_exact(3)
            .all(|pixel| pixel == [0x11, 0x22, 0x33])
    {
        return Ok(false);
    }

    *step = 5;
    let two = [200, 0, 0, 0, 0, 200];
    let two = Image::new(&two, 2, 1, PixelFormat::Rgb)?;
    cyber.scale(&mut canvas, &two, 8, 8, 8, 4)?;
    let scaled = cyber.read(&canvas, 8, 8, 8, 4, PixelFormat::Rgb)?;
    if !scaled
        .chunks_exact(24)
        .all(|row| row[..3] == [200, 0, 0] && row[21..] == [0, 0, 200])
        || cyber.read(&canvas, 16, 8, 1, 1, PixelFormat::Rgb)? != [0x11, 0x22, 0x33]
    {
        return Ok(false);
    }

    *step = 6;
    cyber.fill(&mut canvas, 0, 0, 4, 1, 0xff00_0000)?;
    let ramp = [0, 200, 200, 200, 128, 200, 200, 200, 255, 200, 200, 200];
    cyber.blend(
        &mut canvas,
        &Image::new(&ramp, 3, 1, PixelFormat::Argb)?,
        0,
        0,
    )?;
    let blended = cyber.read(&canvas, 0, 0, 3, 1, PixelFormat::Rgb)?;
    if blended[0] > 1 || !(96..=104).contains(&blended[3]) || blended[6] < 199 {
        context.diagnostic(
            b"blended",
            u64::from_be_bytes([0, 0, 0, 0, 0, blended[0], blended[3], blended[6]]),
        );
        return Ok(false);
    }

    // What does not fit is refused before the library sees it, and so are pens.
    *step = 7;
    let marker = cyber.read(&canvas, 0, 0, WIDTH, HEIGHT, PixelFormat::Rgb)?;
    let mut short = [0u8; 11];
    if cyber.write(&mut canvas, &two, WIDTH - 1, 0) != Err(Error::Invalid)
        || cyber.fill(&mut canvas, 0, HEIGHT, 1, 1, 0) != Err(Error::Invalid)
        || cyber.fill(&mut canvas, u16::MAX, 0, u16::MAX, 1, 0) != Err(Error::Invalid)
        || cyber.scale(&mut canvas, &two, 0, 0, WIDTH + 1, 1) != Err(Error::Invalid)
        || cyber.blend(&mut canvas, &two, 0, 0) != Err(Error::Invalid)
        || cyber.read_into(&canvas, 0, 0, 2, 2, PixelFormat::Rgb, &mut short) != Err(Error::Invalid)
        || cyber.read(&canvas, 0, 0, WIDTH, HEIGHT, PixelFormat::Rgb)? != marker
    {
        return Ok(false);
    }
    let mut pens = graphics.bitmap(WIDTH, HEIGHT, 8)?;
    let mut pens = pens.rastport()?;
    if cyber.write(&mut pens, &two, 0, 0) != Err(Error::Unsupported)
        || cyber.attributes(&pens) != Err(Error::Unsupported)
    {
        return Ok(false);
    }

    *step = 8;
    cyber.set_colors(&mut canvas, 0xffaa_bbcc, 0xff01_0203)?;
    canvas.set_draw_mode(DrawMode::Jam2)?;
    canvas.fill_rect(20, 20, 23, 23)?;
    canvas.move_to(30, 30)?;
    canvas.text(b"M")?;
    let rectangle = cyber.read(&canvas, 20, 20, 4, 4, PixelFormat::Rgb)?;
    let text = cyber.read(&canvas, 30, 24, 8, 8, PixelFormat::Rgb)?;
    let has = |color: [u8; 3]| text.chunks_exact(3).any(|pixel| pixel == color);
    if !rectangle
        .chunks_exact(3)
        .all(|pixel| pixel == [0xaa, 0xbb, 0xcc])
        || !has([0xaa, 0xbb, 0xcc])
        || !has([1, 2, 3])
    {
        return Ok(false);
    }

    // A window clips and does not limit. A screen with a palette rounds the colors.
    *step = 9;
    window_pixels(context, &graphics, &cyber)
}

fn window_pixels(
    context: &Context,
    graphics: &Graphics<'_>,
    cyber: &CyberGraphics<'_>,
) -> Result<bool, Error> {
    let Ok(intuition) = Intuition::open(context) else {
        return Ok(false);
    };
    let Ok(window) = WindowBuilder::new()
        .position(40, 40)
        .inner_size(200, 120)
        .open(&intuition, None)
    else {
        return Ok(false);
    };
    let Ok(info) = window.info() else {
        return Ok(false);
    };
    let (right, bottom) = (info.width as u16 - 8, info.height as u16 - 4);
    let mut canvas = window.rastport(graphics);
    let depth = cyber.attributes(&canvas)?.depth;
    let source: Vec<u8> = (0..16 * 8 * 3).map(|byte| byte as u8).collect();
    let image = Image::new(&source, 16, 8, PixelFormat::Rgb)?;
    let drawn = cyber.write(&mut canvas, &image, 50, 50)?;
    let read = cyber.read(&canvas, 50, 50, 16, 8, PixelFormat::Rgb)?;
    let clipped = cyber.write(&mut canvas, &image, right, bottom)?;
    context.diagnostic(
        b"window depth and pixels drawn",
        (depth as u64) << 32 | u64::from(drawn),
    );
    context.diagnostic(b"window pixels clipped", u64::from(clipped));
    Ok(drawn == 128 && (depth < 24 || read == source) && clipped == 32)
}

pub fn fonts(context: &Context) -> bool {
    let before = context.statistics();
    let registered = objects();
    let mut step = 0;
    let ok = match font_steps(context, &mut step) {
        Ok(true) => true,
        Ok(false) => failed(context, b"fonts step failed", step),
        Err(error) => {
            if let FontError::Aros(error) = error {
                super::report_error(context, error);
            }
            failed(context, b"fonts step error", step)
        }
    };
    ok && objects() == registered && same_resources(before, context.statistics())
}

/// Pixels of "Hi" in pen 1 on a cleared canvas.
fn ink(canvas: &mut dyn Canvas) -> Result<usize, aros_graphics::Error> {
    canvas.clear(0)?;
    canvas.set_pen(1)?;
    canvas.set_draw_mode(DrawMode::Jam1)?;
    canvas.move_to(4, 24)?;
    canvas.text(b"Hi")?;
    let mut count = 0;
    for y in 0..40 {
        for x in 0..60 {
            count += usize::from(canvas.read_pixel(x, y)? == Some(1));
        }
    }
    Ok(count)
}

fn font_steps(context: &Context, step: &mut u64) -> Result<bool, FontError> {
    let graphics = Graphics::open(context)?;
    let fonts = Fonts::open(context)?;
    let mut bitmap = graphics.bitmap(200, 40, 4)?;
    let mut canvas = bitmap.rastport()?;

    *step = 1;
    let registered = objects();
    let topaz = fonts.open_font(b"topaz", 8)?;
    if topaz.name() != b"topaz.font"
        || topaz.height() != 8
        || topaz.width() != 8
        || topaz.is_proportional()
        || !(1..8).contains(&topaz.baseline())
        || objects() != registered + 1
    {
        return Ok(false);
    }

    *step = 2;
    if !matches!(
        fonts.open_font(b"no-such-font-here", 8),
        Err(FontError::NotFound)
    ) || !matches!(fonts.open_font(b"topaz", 0), Err(FontError::Invalid))
        || !matches!(fonts.open_font(b"", 8), Err(FontError::Invalid))
        || !matches!(fonts.open_font(&[b'x'; 300], 8), Err(FontError::Invalid))
        || objects() != registered + 1
    {
        return Ok(false);
    }

    *step = 3;
    let list = fonts.available()?;
    context.diagnostic(b"fonts available", list.len() as u64);
    if list.iter().any(|entry| {
        !entry.name().ends_with(b".font") || entry.height() == 0 || entry.name().len() < 6
    }) || !list
        .iter()
        .any(|entry| entry.name() == b"topaz.font" && entry.height() == 8)
    {
        return Ok(false);
    }
    // Any other font on disk opens by the name and height the list gives.
    let Some(other) = list
        .iter()
        .find(|entry| !entry.is_in_memory() && entry.name() != b"topaz.font")
    else {
        return Ok(false);
    };
    let other = fonts.open_font(other.name(), other.height())?;

    *step = 4;
    let former = canvas.text_length(b"Hello")?;
    let length = topaz.draw(&mut canvas, Style::PLAIN, |canvas| {
        canvas.text_length(b"Hello")
    })??;
    if length != 40 || canvas.text_length(b"Hello")? != former {
        return Ok(false);
    }

    *step = 5;
    let plain = topaz.draw(&mut canvas, Style::PLAIN, ink)??;
    let bold = topaz.draw(&mut canvas, Style::BOLD, ink)??;
    let both = topaz.draw(&mut canvas, Style::BOLD | Style::UNDERLINED, ink)??;
    let again = topaz.draw(&mut canvas, Style::PLAIN, ink)??;
    context.diagnostic(b"ink plain", plain as u64);
    context.diagnostic(b"ink bold", bold as u64);
    context.diagnostic(b"ink underlined", both as u64);
    if plain == 0 || bold <= plain || both <= bold || again != plain {
        return Ok(false);
    }

    // The inner font ends with the inner closure, and the outer style is back.
    *step = 6;
    let nested = topaz.draw(&mut canvas, Style::BOLD, |canvas| {
        other.draw(canvas, Style::PLAIN, |canvas| canvas.text_length(b"i"))??;
        if canvas.text_length(b"i")? != 8 {
            return Ok(0);
        }
        Ok::<_, FontError>(ink(canvas)?)
    })??;
    drop(other);
    drop(topaz);
    Ok(nested == bold && objects() == registered && canvas.text_length(b"Hello")? == former)
}

/// Leaves a font from disk open; the program's end closes it.
pub fn fonts_forgotten(context: &Context) -> bool {
    let Ok(fonts) = Fonts::open(context) else {
        return false;
    };
    let Ok(font) = fonts.open_font(b"topaz", 8) else {
        return false;
    };
    mem::forget(font);
    mem::forget(fonts);
    objects() == 1
}
