//! IFF files, Workbench, drawn icons, saved pictures, and the crate
//! `aros-devices`.

use alloc::vec::Vec;
use core::{mem, time::Duration};

use aros::{BytePath, Context, File, FileMode, delete, metadata};
use aros_cybergraphics::{CyberGraphics, PixelFormat as Pixels};
use aros_datatypes::{DataTypes, Error as DataError, Picture, PictureFile, PixelFormat};
use aros_devices::{
    Error as DeviceError, Joysticks, Midi, MidiEvent, MidiMessage, PortState, Printer,
    SerialOptions, SerialPort,
};
use aros_graphics::{Canvas, Graphics};
use aros_icon::{DiskObject, IconStyle, Icons, Kind};
use aros_iff::{Entry, Group, GroupKind, Writer};
use aros_intuition::{Intuition, PubScreen, WindowBuilder};
use aros_timer::Timer;
use aros_workbench::{Error as WorkbenchError, Workbench};

use super::same_resources;

const ILBM: &[u8] = b"RAM:ami-rust-m18.ilbm";
const PICTURE: &[u8] = b"RAM:ami-rust-m18.picture";
const GUIDE: &[u8] = b"RAM:ami-rust-m18.guide";
const DOOMED: &[u8] = b"RAM:ami-rust-m18 doomed";
const PREFS: &[u8] = b"ENV:SYS/printer.prefs";

const ABI11: bool = cfg!(target_abi = "abi11");

/// The number of the line that failed.
struct Failed(u64);

macro_rules! check {
    ($condition:expr) => {
        if !$condition {
            return Err(Failed(line!().into()));
        }
    };
}

macro_rules! must {
    ($result:expr) => {
        match $result {
            Ok(value) => value,
            Err(_) => return Err(Failed(line!().into())),
        }
    };
}

fn run(
    context: &Context,
    name: &[u8],
    files: &[&[u8]],
    case: fn(&Context) -> Result<(), Failed>,
) -> bool {
    let before = context.statistics();
    let objects = objects();
    let result = case(context);
    for path in files {
        remove(context, path);
    }
    if let Err(Failed(line)) = result {
        context.diagnostic(name, line);
        return false;
    }
    if !same_resources(before, context.statistics()) || self::objects() != objects {
        context.diagnostic(name, 1);
        return false;
    }
    true
}

fn objects() -> usize {
    // SAFETY: no pointer is involved.
    unsafe { aros_sys::sdk_object_count() }
}

fn remove(context: &Context, path: &[u8]) {
    if let Ok(path) = BytePath::new(path) {
        let _ = delete(context, &path);
    }
}

fn store(context: &Context, path: &[u8], data: &[u8]) -> Result<(), aros::Error> {
    let mut file = File::open(context, &BytePath::new(path)?, FileMode::CreateTruncate)?;
    file.write_all(data)?;
    file.close()
}

fn load(context: &Context, path: &[u8]) -> Result<Vec<u8>, aros::Error> {
    let mut file = File::open(context, &BytePath::new(path)?, FileMode::ReadExisting)?;
    let mut data = Vec::new();
    let mut part = [0u8; 512];
    loop {
        match file.read(&mut part)? {
            0 => return Ok(data),
            length => data.extend_from_slice(&part[..length]),
        }
    }
}

/// Writes a picture with `aros-iff`, and the system must read it.
pub fn iff(context: &Context) -> bool {
    run(context, b"iff failed in line", &[ILBM], |context| {
        let mut writer = Writer::new();
        must!(writer.begin(GroupKind::Form, *b"ILBM"));
        // 16 by 2 points, one plane, no compression.
        must!(writer.chunk(
            *b"BMHD",
            &[0, 16, 0, 2, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 1, 1, 0, 16, 0, 2]
        ));
        must!(writer.chunk(*b"ANNO", b"odd"));
        must!(writer.chunk(*b"CMAP", &[16, 32, 48, 255, 128, 0]));
        must!(writer.chunk(*b"BODY", &[0b1010_0000, 0, 0, 1]));
        must!(writer.end());
        let file = must!(writer.finish());
        must!(store(context, ILBM, &file));

        let datatypes = must!(DataTypes::open(context));
        let kind = must!(datatypes.identify(ILBM));
        check!(kind.datatype == b"ilbm");
        let picture = must!(datatypes.picture(ILBM, PixelFormat::Rgb));
        check!((picture.width, picture.height) == (16, 2));
        for (at, pixel) in picture.pixels.chunks(3).enumerate() {
            let set = matches!(at, 0 | 2 | 31);
            check!(pixel == if set { [255, 128, 0] } else { [16, 32, 48] });
        }

        let loaded = must!(load(context, ILBM));
        let form = must!(Group::parse(&loaded));
        check!(form.name() == *b"ILBM" && form.entries().count() == 4);
        check!(form.chunk(*b"ANNO") == Ok(Some(&b"odd"[..])));
        for entry in form.entries() {
            check!(matches!(must!(entry), Entry::Chunk(_)));
        }
        Ok(())
    })
}

/// Saves pictures in each format and reads them again.
pub fn pictures(context: &Context) -> bool {
    run(context, b"pictures failed in line", &[PICTURE], |context| {
        let datatypes = must!(DataTypes::open(context));
        let (width, height) = (33u16, 17u16);
        let mut pixels = Vec::new();
        for y in 0..height {
            for x in 0..width {
                pixels.extend_from_slice(&[(x * 7) as u8, (y * 15) as u8, 90, (x + y) as u8 * 5]);
            }
        }
        let picture = Picture {
            width,
            height,
            pixels,
        };
        for file in [PictureFile::Png, PictureFile::Bmp, PictureFile::Jpeg] {
            for format in [PixelFormat::Rgba, PixelFormat::Rgb] {
                let mut source = picture.clone();
                if format == PixelFormat::Rgb {
                    source.pixels = source
                        .pixels
                        .chunks(4)
                        .flat_map(|pixel| [pixel[0], pixel[1], pixel[2]])
                        .collect();
                }
                if let Err(error) = datatypes.save_picture(PICTURE, &source, format, file) {
                    if let DataError::Unreadable(code) = error {
                        context.diagnostic(b"picture code", code as u64);
                    }
                    return Err(Failed(line!().into()));
                }
                let id = must!(datatypes.identify(PICTURE)).datatype;
                let expected: &[u8] = match file {
                    PictureFile::Png => b"png",
                    PictureFile::Bmp => b"bmp",
                    _ => b"jpeg",
                };
                check!(id == expected);
                let loaded = must!(datatypes.picture(PICTURE, format));
                check!((loaded.width, loaded.height) == (width, height));
                let bytes = format.bytes_per_pixel();
                let slack = if file == PictureFile::Jpeg { 40 } else { 0 };
                for (at, (new, old)) in loaded
                    .pixels
                    .chunks(bytes)
                    .zip(source.pixels.chunks(bytes))
                    .enumerate()
                {
                    let channels = if file == PictureFile::Png { bytes } else { 3 };
                    if (0..channels).any(|channel| new[channel].abs_diff(old[channel]) > slack) {
                        context.diagnostic(b"picture point", at as u64);
                        return Err(Failed(line!().into()));
                    }
                }
            }
        }
        // Another size, a missing directory.
        let mut wrong = picture.clone();
        wrong.height += 1;
        let refused = datatypes.save_picture(PICTURE, &wrong, PixelFormat::Rgba, PictureFile::Png);
        check!(refused == Err(DataError::Invalid));
        let nowhere = b"RAM:ami-rust-no-such-drawer/picture";
        let refused =
            datatypes.save_picture(nowhere, &picture, PixelFormat::Rgba, PictureFile::Png);
        check!(refused.is_err());
        Ok(())
    })
}

/// Draws icons in a window.
pub fn draw_icon(context: &Context) -> bool {
    run(context, b"draw-icon failed in line", &[], |context| {
        let graphics = must!(Graphics::open(context));
        let intuition = must!(Intuition::open(context));
        let cyber = must!(CyberGraphics::open(context));
        let icons = must!(Icons::open(context));
        let screen = must!(PubScreen::lock(&intuition, None));
        let window = must!(
            WindowBuilder::new()
                .title(b"ami-rust M18 icons")
                .position(30, 40)
                .inner_size(300, 160)
                .open(&intuition, None)
        );
        let info = must!(window.info());
        let (x, y) = (info.border_left as i16 + 60, info.border_top as i16 + 20);
        let mut canvas = window.rastport(&graphics);
        let mut icon = must!(DiskObject::default_for(&icons, Kind::Drawer));
        let plain = IconStyle {
            selected: false,
            frame: false,
        };
        let look = |canvas: &dyn Canvas| {
            cyber.read(
                canvas,
                info.border_left as u16,
                info.border_top as u16,
                300,
                160,
                Pixels::Rgb,
            )
        };
        let blank = must!(look(&canvas));
        let drawn = must!(icon.on_screen(&screen, |icon| -> Result<_, Failed> {
            let image = must!(icon.area(&canvas, b"", plain));
            check!(image.left <= 0 && image.right > 8 && image.bottom > 8);
            let label = must!(icon.area(&canvas, b"A long name below", plain));
            check!(label.bottom > image.bottom && label.right >= image.right);
            let frame = must!(icon.area(
                &canvas,
                b"",
                IconStyle {
                    frame: true,
                    ..plain
                }
            ));
            check!(frame.left < image.left || frame.right > image.right);
            must!(icon.draw(&mut canvas, b"", x, y, plain));
            let first = must!(look(&canvas));
            must!(icon.draw(&mut canvas, b"Name", x + 90, y, plain));
            check!(icon.draw(&mut canvas, b"a\0b", x, y, plain).is_err());
            // Only the area is drawn on.
            for (at, (new, old)) in first.chunks(3).zip(blank.chunks(3)).enumerate() {
                let (px, py) = ((at % 300) as i16 - 60, (at / 300) as i16 - 20);
                let inside = (image.left..=image.right + 1).contains(&px)
                    && (image.top..=image.bottom + 1).contains(&py);
                if new != old && !inside {
                    context.diagnostic(b"icon point", at as u64);
                    return Err(Failed(line!().into()));
                }
            }
            check!(first != blank);
            Ok(must!(look(&canvas)) != first)
        }));
        check!(drawn?);
        // The icon can be drawn again, and freed after the screen is gone.
        drop(window);
        check!(icon.on_screen(&screen, |_| 7) == Ok(7));
        drop(screen);
        drop(icon);
        Ok(())
    })
}

/// Starts programs with a file through Workbench.
pub fn open(context: &Context) -> bool {
    run(
        context,
        b"open failed in line",
        &[DOOMED, GUIDE],
        |context| {
            let timer = must!(Timer::open(context));
            let workbench = must!(Workbench::open(context));
            must!(store(context, DOOMED, b"?"));
            must!(store(
            context,
            GUIDE,
            b"@DATABASE ami-rust.guide\n@NODE Main \"Help from Rust\"\nHelp from Rust\n@ENDNODE\n"
        ));
            let missing = workbench.open_with(b"SYS:Utilities/MultiView", b"RAM:ami-rust-none");
            check!(missing == Err(WorkbenchError::NotFound));
            check!(workbench.open_object(b"RAM:ami-rust-none") == Err(WorkbenchError::NotFound));
            check!(workbench.open_object(b"ami-rust-none") == Err(WorkbenchError::NotFound));
            check!(workbench.open_object(b"") == Err(WorkbenchError::Invalid));

            // The command gets the name of the file, which has a space in it.
            must!(workbench.open_with(b"C:Delete", DOOMED));
            let doomed = must!(BytePath::new(DOOMED));
            let mut deleted = false;
            for _ in 0..100 {
                let _ = timer.sleep(Duration::from_millis(100));
                deleted = metadata(context, &doomed).is_err();
                if deleted {
                    break;
                }
            }
            check!(deleted);

            must!(workbench.open_with(b"SYS:Utilities/MultiView", GUIDE));
            must!(workbench.object_changed(GUIDE, Kind::Project));
            // A volume has no directory above it.
            must!(workbench.open_with(b"SYS:Utilities/MultiView", b"RAM:"));
            let _ = workbench.open_object(b"SYS:Utilities");
            let _ = timer.sleep(Duration::from_secs(4));
            Ok(())
        },
    )
}

/// The devices of `aros-devices`.
pub fn devices(context: &Context) -> bool {
    run(context, b"hardware failed in line", &[PREFS], |context| {
        serial(context)?;
        printer(context)?;
        joysticks(context)?;
        midi(context)
    })
}

fn serial(context: &Context) -> Result<(), Failed> {
    const NAME: &[u8] = b"serial.device";
    let options = SerialOptions::new(19200);
    check!(
        SerialPort::open(context, NAME, 0, &SerialOptions::new(3)).err()
            == Some(DeviceError::Invalid)
    );
    check!(SerialPort::open(context, b"ami-rust-no.device", 0, &options).is_err());
    let mut port = match SerialPort::open(context, NAME, 0, &options) {
        Ok(port) => port,
        // The AArch64 image has no such device, and the one of ABI-v11 does not open in QEMU.
        Err(DeviceError::Aros(_)) if cfg!(target_arch = "aarch64") || ABI11 => {
            context.diagnostic(b"no serial.device", 0);
            return Ok(());
        }
        Err(error) => {
            if let DeviceError::Aros(error) = error {
                context.diagnostic(b"serial.device", error.native as u64);
            }
            return Err(Failed(line!().into()));
        }
    };
    check!(SerialPort::open(context, NAME, 0, &options).is_err());
    must!(port.write(b"\nami-rust serial line\n"));
    for rate in [9600, 115_200, 300, 115_200] {
        must!(port.set_options(&SerialOptions::new(rate).data_bits(8).buffer(8192)));
    }
    check!(port.set_options(&SerialOptions::new(230_400)) == Err(DeviceError::Invalid));
    check!(port.options() == SerialOptions::new(115_200).buffer(8192));
    let long: Vec<u8> = b"0123456789abcde\n"
        .iter()
        .copied()
        .cycle()
        .take(5000)
        .collect();
    must!(port.write(&long));
    must!(port.write(b"\nami-rust serial end\n"));
    must!(port.clear());
    check!(must!(port.status()).available == 0);
    check!(port.read(&mut [0; 16]) == Ok(0));
    check!(port.start_read(0).is_err());
    let pending = must!(port.start_read(4));
    check!(pending.is_done() == Ok(false));
    must!(pending.cancel());
    drop(must!(port.start_read(4)));
    drop(port);
    // The device is free again.
    drop(must!(SerialPort::open(context, NAME, 0, &options)));
    Ok(())
}

/// The preferences of a PostScript printer at the parallel port.
fn preferences() -> Result<Vec<u8>, aros_iff::Error> {
    let mut text = [0u8; 64];
    text[16..26].copy_from_slice(b"PostScript");
    for (at, value) in [(48, 1u16), (50, 9), (52, 66), (58, 1), (60, 75)] {
        text[at..at + 2].copy_from_slice(&value.to_be_bytes());
    }
    let mut unit = [0u8; 56];
    unit[24..32].copy_from_slice(b"parallel");
    let mut writer = Writer::new();
    writer.begin(GroupKind::Form, *b"PREF")?;
    writer.chunk(*b"PRHD", &[0; 6])?;
    writer.chunk(*b"PTXT", &text)?;
    writer.chunk(*b"PUNT", &unit)?;
    writer.end()?;
    writer.finish()
}

fn printer(context: &Context) -> Result<(), Failed> {
    // No printer is set up.
    check!(matches!(
        Printer::open(context, 0),
        Err(DeviceError::Aros(_))
    ));
    let prefs = must!(preferences());
    must!(store(context, PREFS, &prefs));
    let printer = match Printer::open(context, 0) {
        Ok(printer) => printer,
        Err(DeviceError::Aros(_)) if cfg!(target_arch = "aarch64") || ABI11 => {
            context.diagnostic(b"no printer port", 0);
            return Ok(());
        }
        Err(_) => return Err(Failed(line!().into())),
    };
    must!(printer.text(b"ami-rust \x1b[1mprints\x1b[0m\n"));
    must!(printer.raw(b"% ami-rust raw\n"));
    must!(printer.end_page());
    Ok(())
}

fn joysticks(context: &Context) -> Result<(), Failed> {
    let joysticks = must!(Joysticks::open(context));
    for port in 0..4 {
        check!(joysticks.read(port) == Ok(PortState::Nothing));
    }
    check!(joysticks.read(4) == Err(DeviceError::Invalid));
    Ok(())
}

fn midi(context: &Context) -> Result<(), Failed> {
    const CLUSTER: &[u8] = b"ami-rust.0";
    let midi = match Midi::open(context) {
        Ok(midi) => midi,
        // `camd.library` 41.1.
        Err(DeviceError::Outdated) if ABI11 => {
            context.diagnostic(b"no usable camd.library", 0);
            return Ok(());
        }
        Err(_) => return Err(Failed(line!().into())),
    };
    let known = must!(midi.clusters()).len();
    context.diagnostic(b"midi clusters", known as u64);
    let sender = must!(midi.port(b"ami-rust sender"));
    let receiver = must!(midi.port(b"ami-rust receiver"));
    check!(midi.port(b"").err() == Some(DeviceError::Invalid));
    let note = MidiMessage::note_on(2, 60, 100);
    check!(sender.send(note).is_err());
    must!(receiver.receive_from(CLUSTER));
    must!(sender.send_to(CLUSTER));
    let clusters = must!(midi.clusters());
    check!(clusters.len() == known + 1 && clusters.iter().any(|name| name == CLUSTER));
    check!(receiver.next() == Ok(None));
    must!(sender.send(note));
    let signals = must!(aros::wait_signals(context, receiver.signal_mask()));
    check!(signals & receiver.signal_mask() != 0);
    check!(receiver.next() == Ok(Some(MidiEvent::Message(note))));
    let sent = [
        MidiMessage::program(2, 5),
        MidiMessage::controller(15, 7, 127),
        MidiMessage::note_off(2, 60),
    ];
    for message in sent {
        must!(sender.send(message));
    }
    let mut exclusive = Vec::from([0xf0, 0x7d]);
    exclusive.extend((0..1000u16).map(|byte| (byte % 128) as u8));
    exclusive.push(0xf7);
    must!(sender.send_sysex(&exclusive));
    must!(sender.send(note));
    for message in sent {
        check!(receiver.next() == Ok(Some(MidiEvent::Message(message))));
    }
    check!(must!(receiver.next()) == Some(MidiEvent::SysEx(exclusive)));
    check!(receiver.next() == Ok(Some(MidiEvent::Message(note))));
    check!(receiver.next() == Ok(None));
    check!(sender.send_sysex(&[0xf0, 0x80, 0xf7]).is_err());
    // A new connection takes the place of the old one.
    must!(receiver.receive_from(b"ami-rust.1"));
    must!(sender.send(note));
    check!(receiver.next() == Ok(None));
    must!(sender.send_to(b""));
    check!(sender.send(note).is_err());
    must!(receiver.receive_from(b""));
    drop((sender, receiver));
    check!(must!(midi.clusters()).len() == known);
    Ok(())
}

/// Leaves ports and a waiting read open; the program's end closes them.
pub fn devices_forgotten(context: &Context) -> bool {
    let midi = match Midi::open(context) {
        Ok(midi) => midi,
        // Without MIDI and serial ports only a library can be left open.
        Err(DeviceError::Outdated) if ABI11 => {
            let joysticks = Joysticks::open(context).map(mem::forget);
            return joysticks.is_ok() && objects() == 0;
        }
        Err(_) => return false,
    };
    let Ok(port) = midi.port(b"ami-rust forgotten") else {
        return false;
    };
    let linked = port.receive_from(b"ami-rust.0").is_ok() && port.send_to(b"ami-rust.0").is_ok();
    let note = port.send(MidiMessage::note_on(0, 60, 1)).is_ok();
    mem::forget(port);
    if let Ok(port) = SerialPort::open(context, b"serial.device", 0, &SerialOptions::new(9600)) {
        let port = mem::ManuallyDrop::new(port);
        if let Ok(read) = port.start_read(10) {
            mem::forget(read);
        }
    }
    mem::forget(midi);
    linked && note && objects() == 1
}
