//! A `std` program that starts itself as Workbench does after a double click, and checks what the
//! started program gets.

use std::{env, fs, path::Path, process::ExitCode, thread, time::Duration};

use aros::{AppStatus, Context};
use aros_icon::{DiskObject, Icons, Kind};
use aros_workbench::Workbench;

const DRAWER: &str = "RAM:Workbench start std";
const PROGRAM: &str = "RAM:Workbench start std/Tool";
const PROJECT: &str = "RAM:Workbench start std/A project";
const RESULT: &str = "RAM:Workbench start std/Result";

/// What the program does when Workbench started it. Printing opens a console window.
fn started(panic: bool) {
    println!("output");
    eprintln!("errors");
    let text = format!(
        "{:?}\n{}\n{}\n",
        env::args().collect::<Vec<_>>(),
        env::current_exe().unwrap().display(),
        env::current_dir().unwrap().display(),
    );
    let unfinished = Path::new(DRAWER).join("Unfinished");
    fs::write(&unfinished, text).unwrap();
    fs::rename(&unfinished, RESULT).unwrap();
    assert!(!panic, "a panic after a start from Workbench");
}

fn finished(name: &str, arguments: &str) -> bool {
    let mut tries = 0;
    while !Path::new(RESULT).exists() && tries < 150 {
        thread::sleep(Duration::from_millis(100));
        tries += 1;
    }
    let text = fs::read_to_string(RESULT).unwrap_or_default();
    let _ = fs::remove_file(RESULT);
    let good = text
        == format!(
            "[\"RAM Disk:Workbench start std/Tool\"{arguments}]\nRAM Disk:Workbench start std/Tool\nRAM Disk:Workbench start std\n"
        );
    println!("RESULT {name}: {}", if good { "ok" } else { "FAIL" });
    if !good {
        print!("{text}");
    }
    good
}

fn start(context: &Context) -> bool {
    let _ = fs::create_dir(DRAWER);
    fs::copy("NATIVERUN:prog", PROGRAM).unwrap();
    fs::write(PROJECT, "text\n").unwrap();
    let icons = Icons::open(context).unwrap();
    let mut icon = DiskObject::default_for(&icons, Kind::Tool).unwrap();
    // With its own tool types, because the default icon has one that starts programs from a shell.
    icon.set_tool_types(&[b"MODE=quiet"]).unwrap();
    icon.put(PROGRAM.as_bytes()).unwrap();
    let workbench = Workbench::open(context).unwrap();
    workbench.open_object(PROGRAM.as_bytes()).unwrap();
    let mut good = finished("program", "");
    // This start ends with a panic. The next one shows that the system is still well.
    workbench
        .open_with(PROGRAM.as_bytes(), PROJECT.as_bytes())
        .unwrap();
    good &= finished("file", ", \"RAM Disk:Workbench start std/A project\"");
    workbench.open_object(PROGRAM.as_bytes()).unwrap();
    good & finished("after a panic", "")
}

const FROM_WORKBENCH: i32 = AppStatus::Fatal as i32;

fn main() -> ExitCode {
    let status = aros::dispatch(|context| match context.from_workbench() {
        true => AppStatus::Fatal,
        false if start(context) => AppStatus::Success,
        false => AppStatus::Error,
    });
    if status == FROM_WORKBENCH {
        started(env::args().count() > 1);
        return ExitCode::SUCCESS;
    }
    ExitCode::from(status as u8)
}
