//! Starts itself as Workbench does after a double click, and checks what the started program gets.
#![no_main]
#![no_std]

use core::time::Duration;

use aros::{
    AppStatus, BytePath, Context, Error, File, FileMode, Stdout, create_dir, current_dir, delete,
    metadata, program_path, rename,
};
use aros_icon::{DiskObject, Icons, Kind};
use aros_timer::Timer;
use aros_workbench::Workbench;

const SELF: &[u8] = b"NATIVERUN:prog";
const DRAWER: &[u8] = b"RAM:Workbench start";
const PROGRAM: &[u8] = b"RAM:Workbench start/Tool";
const PROJECT: &[u8] = b"RAM:Workbench start/A project";
const RESULT: &[u8] = b"RAM:Workbench start/Result";
const UNFINISHED: &[u8] = b"RAM:Workbench start/Unfinished";

fn write(context: &Context, path: &[u8], parts: &[&[u8]]) -> Result<(), Error> {
    let mut file = File::open(context, &BytePath::new(path)?, FileMode::CreateTruncate)?;
    for part in parts {
        file.write_all(part)?;
    }
    file.close()
}

fn copy_program(context: &Context) -> Result<(), Error> {
    let mut from = File::open(context, &BytePath::new(SELF)?, FileMode::ReadExisting)?;
    let mut to = File::open(context, &BytePath::new(PROGRAM)?, FileMode::CreateTruncate)?;
    let mut buffer = [0; 4096];
    loop {
        match from.read(&mut buffer)? {
            0 => return to.close(),
            count => to.write_all(&buffer[..count])?,
        }
    }
}

/// What the program does when Workbench started it: it writes down what it got.
fn started(context: &Context) -> Option<()> {
    let mut path = [0; 256];
    let length = program_path(context, &mut path).ok()?;
    let mut directory = [0; 256];
    let directory_length = current_dir(context, &mut directory).ok()?;
    let icons = Icons::open(context).ok()?;
    let icon = DiskObject::open(&icons, &path[..length]).ok()?;
    let mode = icon.find_tool_type(b"MODE")?;
    let unfinished = BytePath::new(UNFINISHED).ok()?;
    let mut file = File::open(context, &unfinished, FileMode::CreateTruncate).ok()?;
    for part in [
        b"path " as &[u8],
        &path[..length],
        b"\ndirectory ",
        &directory[..directory_length],
        b"\nmode ",
        mode,
        b"\n",
    ] {
        file.write_all(part).ok()?;
    }
    for argument in context.args() {
        file.write_all(b"argument ").ok()?;
        file.write_all(argument).ok()?;
        file.write_all(b"\n").ok()?;
    }
    file.close().ok()?;
    rename(context, &unfinished, &BytePath::new(RESULT).ok()?).ok()
}

/// Waits for the started program and compares what it wrote down.
fn finished(context: &Context, timer: &Timer<'_>, expected: &[&[u8]]) -> Option<bool> {
    let result = BytePath::new(RESULT).ok()?;
    let mut tries = 0;
    while metadata(context, &result).is_err() {
        tries += 1;
        if tries == 150 {
            return Some(false);
        }
        timer.sleep(Duration::from_millis(100)).ok()?;
    }
    let mut buffer = [0; 1024];
    let mut file = File::open(context, &result, FileMode::ReadExisting).ok()?;
    let length = file.read(&mut buffer).ok()?;
    file.close().ok()?;
    let mut rest = &buffer[..length];
    let mut good = true;
    for part in expected {
        match rest.strip_prefix(*part) {
            Some(after) => rest = after,
            None => good = false,
        }
    }
    good &= rest.is_empty();
    if !good {
        Stdout::new(context)
            .ok()?
            .write_all(&buffer[..length])
            .ok()?;
    }
    delete(context, &result).ok()?;
    Some(good)
}

fn report(context: &Context, name: &[u8], good: bool) -> Option<bool> {
    let mut out = Stdout::new(context).ok()?;
    for part in [
        b"RESULT " as &[u8],
        name,
        if good { b": ok\n" } else { b": FAIL\n" },
    ] {
        out.write_all(part).ok()?;
    }
    Some(good)
}

fn start(context: &Context) -> Option<bool> {
    let timer = Timer::open(context).ok()?;
    let _ = create_dir(context, &BytePath::new(DRAWER).ok()?);
    copy_program(context).ok()?;
    write(context, PROJECT, &[b"text\n"]).ok()?;
    let icons = Icons::open(context).ok()?;
    let mut icon = DiskObject::default_for(&icons, Kind::Tool).ok()?;
    icon.set_tool_types(&[b"MODE=quiet"]).ok()?;
    icon.put(PROGRAM).ok()?;
    let workbench = Workbench::open(context).ok()?;
    let common: [&[u8]; 9] = [
        b"path RAM Disk:Workbench start/Tool\n",
        b"directory RAM Disk:Workbench start\n",
        b"mode quiet\n",
        b"argument RAM Disk:Workbench start/Tool\n",
        b"",
        b"",
        b"",
        b"",
        b"",
    ];

    let mut good = report(context, b"shell", !context.from_workbench())?;
    workbench.open_object(PROGRAM).ok()?;
    good &= report(context, b"program", finished(context, &timer, &common)?)?;
    workbench.open_with(PROGRAM, PROJECT).ok()?;
    let mut with_file = common;
    with_file[4] = b"argument RAM Disk:Workbench start/A project\n";
    good &= report(context, b"file", finished(context, &timer, &with_file)?)?;

    // The icon of a file names the program that opens it.
    let mut icon = DiskObject::default_for(&icons, Kind::Project).ok()?;
    icon.set_default_tool(PROGRAM).ok()?;
    icon.put(PROJECT).ok()?;
    workbench.open_object(PROJECT).ok()?;
    good &= report(context, b"project", finished(context, &timer, &with_file)?)?;
    Some(good)
}

fn application(context: &Context) -> AppStatus {
    if context.from_workbench() {
        return match started(context) {
            Some(()) => AppStatus::Success,
            None => AppStatus::Error,
        };
    }
    match start(context) {
        Some(true) => AppStatus::Success,
        Some(false) => AppStatus::Error,
        None => AppStatus::Fatal,
    }
}

aros::entry!(application, alloc);
