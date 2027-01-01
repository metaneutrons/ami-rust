//! One start of QEMU: the files of the run, the emulator and its serial port.

use super::{DEBUG_DEVICE, Run, fat32, fat32::Node, image::Prepared, tool, with_marks};
use ami_rust_core::{Refusal, Result};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::{BufRead, BufReader, Read, Write},
    path::Path,
    process::{Child, ChildStdin, ChildStdout, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

const POLL: Duration = Duration::from_millis(200);
/// Seconds between 1 January 1970 and 1 January 1978, where the clock of AROS starts.
const AROS_EPOCH: i64 = 252_460_800;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum End {
    Finished,
    TimedOut,
    Restarted,
    GuestFault,
}

/// Runs the script on a PC. Program and script are on a second CD.
pub(super) fn pc(run: &Run, prepared: &Prepared) -> Result<End> {
    let medium = run.output.join("medium");
    fs::create_dir_all(medium.join("dos"))?;
    fs::write(medium.join("dos/NRDBG"), DEBUG_DEVICE)?;
    fs::copy(&run.program, medium.join("prog"))?;
    for extra in &run.extras {
        let to = medium.join(&extra.name);
        fs::create_dir_all(to.parent().unwrap_or(&medium))?;
        fs::copy(&extra.file, to)?;
    }
    fs::write(
        medium.join("run.script"),
        format!(
            "FailAt 1000\nIf EXISTS RAM:nr-started\n    EndShell\nEndIf\nEcho \"x\" >RAM:nr-started\nStack 131072\nMount NATIVERUN:dos/NRDBG\nType RAM:nr-tries >NRDBG:\n{}",
            with_marks(&run.lines)
        ),
    )?;
    let disc = run.output.join("medium.iso");
    tool(
        Command::new("xorriso")
            .args(["-as", "mkisofs", "-V", "NATIVERUN", "-R", "-o"])
            .arg(&disc)
            .arg(&medium),
    )?;
    let drive = |file: &Path, index: u8| {
        format!(
            "file={},format=raw,media=cdrom,if=ide,index={index},readonly=on",
            option_path(file)
        )
    };
    let mut command = Command::new("qemu-system-x86_64");
    command
        .args(["-machine", "pc-i440fx-11.1", "-cpu", &run.cpu])
        .args(["-accel", "tcg,thread=single", "-smp", "1", "-m", "512M"])
        .args(["-nodefaults", "-bios", "bios-256k.bin"])
        .args(["-device", "VGA,romfile=vgabios-stdvga.bin", "-drive"])
        .arg(drive(&prepared.image, 2))
        .arg("-drive")
        .arg(drive(&disc, 3))
        .args(["-boot", "order=d,menu=off", "-nic", "none"]);
    if let Some(rtc) = &run.rtc {
        command.args(["-rtc", rtc]);
    }
    let faults = ["core_IRQHandle", "Software Failure", "Guru Meditation"];
    let end = boot(command, run, &faults)?;
    fs::remove_file(disc)?;
    fs::remove_dir_all(medium)?;
    Ok(end)
}

/// Runs the script on a Raspberry Pi 4. Program and script are on a copy of the
/// SD card. They are copied to a volume in memory that is then locked, so the
/// program finds the same read-only `NATIVERUN:` as on the PC.
pub(super) fn raspberry_pi(run: &Run, prepared: &Prepared) -> Result<End> {
    let mut files = BTreeMap::from([
        ("prog".to_owned(), Node::File(run.program.clone())),
        ("start".to_owned(), Node::Text(start_script(run)?)),
        (
            "test".to_owned(),
            Node::Text(format!(
                "FailAt 1000\nCD RAM:\nStack 131072\n{}",
                with_marks(&run.lines)
            )),
        ),
    ]);
    for (index, extra) in run.extras.iter().enumerate() {
        files.insert(format!("add{index}"), Node::File(extra.file.clone()));
    }
    if let (Some(_), Some(program)) = (&run.rtc, &run.clock_program) {
        files.insert("set-clock".to_owned(), Node::File(program.clone()));
    }
    let card = run.output.join("card");
    // A clone where the file system can make one: the card is large and mostly empty.
    let options: &[&str] = if cfg!(target_os = "macos") {
        &["-c"]
    } else {
        &["--reflink=auto", "--sparse=always"]
    };
    tool(
        Command::new("cp")
            .args(options)
            .arg(&prepared.image)
            .arg(&card),
    )?;
    fat32::fill(
        &mut File::options().write(true).open(&card)?,
        prepared.slot,
        &files,
    )?;
    let mut command = Command::new("qemu-system-aarch64");
    command
        .args(["-M", "raspi4b", "-m", "2G", "-smp", "4"])
        .args(["-accel", "tcg,thread=multi", "-kernel"])
        .arg(prepared.system.join("aros-aarch64-raspi.img"))
        .arg("-initrd")
        .arg(prepared.system.join("aros-aarch64-bsp.rom"))
        .arg("-dtb")
        .arg(prepared.system.join("bcm2711-rpi-4-b.dtb"))
        .args(["-append", "", "-drive"])
        .arg(format!("file={},format=raw,if=sd", option_path(&card)))
        // AROS writes to the second serial port.
        .args(["-serial", "null"]);
    let end = boot(command, run, &["Error: 0x", "Guru", "Unhandled"])?;
    fs::remove_file(card)?;
    Ok(end)
}

/// A path in an option of QEMU, where a comma ends the value.
fn option_path(path: &Path) -> String {
    path.display().to_string().replace(',', ",,")
}

/// The script that AROS runs instead of its own `S:Startup-Sequence`.
fn start_script(run: &Run) -> Result<String> {
    let now = tool(
        Command::new("date")
            .env("LC_ALL", "C")
            .args(["-u", "+%d-%b-%y %H:%M:%S"]),
    )?;
    // `Date` sets the clock only when its output goes to a file.
    let mut script = format!(
        "Date {} >RAM:nr-date\n",
        String::from_utf8_lossy(&now).trim()
    );
    script.push_str(
        "MakeDir RAM:ENV RAM:Locale RAM:Clipboards
Assign ENV: RAM:ENV
Assign CLIPS: RAM:Clipboards
Assign LOCALE: RAM:Locale
Assign LIBS: SYS:Classes ADD
Assign FONTS: SYS:Fonts
Assign ENVARC: SYS:Prefs/Env-Archive
Copy ENVARC: ENV: ALL QUIET >NIL:
Assign THEMES: SYS:Prefs/Presets/Themes >NIL:
IPrefs
AddDataTypes REFRESH QUIET
Mount SYS:nr-devices/NRDBG
Mount SYS:nr-devices/NATIVERUN
Relabel NATIVERUN: NATIVERUN
Copy SYS:nr/prog NATIVERUN:prog
",
    );
    let mut drawers = BTreeSet::new();
    for (index, extra) in run.extras.iter().enumerate() {
        for (at, _) in extra.name.match_indices('/') {
            if drawers.insert(&extra.name[..at]) {
                script.push_str(&format!("MakeDir \"NATIVERUN:{}\"\n", &extra.name[..at]));
            }
        }
        script.push_str(&format!(
            "Copy SYS:nr/add{index} \"NATIVERUN:{}\"\n",
            extra.name
        ));
    }
    script.push_str("Lock NATIVERUN: ON >NIL:\n");
    if let Some(rtc) = &run.rtc {
        if run.clock_program.is_none() {
            return Err(Refusal::new(
                "--rtc needs --clock-program on this platform: the machine has no clock that QEMU can set",
            ));
        }
        // `Date` has two digits for the year.
        script.push_str(&format!("SYS:nr/set-clock {}\n", clock_seconds(rtc)?));
    }
    // The test runs in a process of its own. `IPrefs` leaves task switching off in the shell that
    // started it, and a program that is started from that shell inherits this.
    script.push_str("Run >NIL: Execute SYS:nr/test\n");
    Ok(script)
}

/// The start of the clock in an `-rtc` option of QEMU, in seconds of AROS.
fn clock_seconds(rtc: &str) -> Result<u32> {
    let refusal = || Refusal::new(format!("not base=YYYY-MM-DDTHH:MM:SS: {rtc}"));
    let base = rtc
        .split(',')
        .find_map(|part| part.strip_prefix("base="))
        .ok_or_else(refusal)?;
    let numbers = base
        .split(['-', 'T', ':'])
        .map(str::parse::<i64>)
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|_| refusal())?;
    let [year, month, day, hour, minute, second] = numbers[..] else {
        return Err(refusal());
    };
    if !(1978..=2200).contains(&year)
        || !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || !(0..24).contains(&hour)
        || !(0..60).contains(&minute)
        || !(0..60).contains(&second)
    {
        return Err(refusal());
    }
    // The year starts in March here, so that the leap day is its last day.
    let (year, month) = if month > 2 {
        (year, month - 3)
    } else {
        (year - 1, month + 9)
    };
    let days =
        year * 365 + year / 4 - year / 100 + year / 400 + (month * 153 + 2) / 5 + day - 1 - 719_468;
    let seconds = ((days * 24 + hour) * 60 + minute) * 60 + second - AROS_EPOCH;
    u32::try_from(seconds).map_err(|_| refusal())
}

/// The emulator with its control channel on the standard input and output.
struct Emulator {
    child: Child,
    input: ChildStdin,
    output: BufReader<ChildStdout>,
}

impl Emulator {
    fn start(mut command: Command, errors: &Path) -> Result<Self> {
        let name = command.get_program().to_string_lossy().into_owned();
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(File::create(errors)?)
            .spawn()
            .map_err(|error| Refusal::new(format!("could not start {name}: {error}")))?;
        let (Some(input), Some(output)) = (child.stdin.take(), child.stdout.take()) else {
            return Err(Refusal::new("the emulator has no control channel"));
        };
        let mut emulator = Self {
            child,
            input,
            output: BufReader::new(output),
        };
        emulator.call("qmp_capabilities", json!({}))?;
        Ok(emulator)
    }

    fn call(&mut self, name: &str, arguments: Value) -> Result<()> {
        let mut request = json!({"execute": name, "arguments": arguments, "id": name}).to_string();
        request.push('\n');
        self.input.write_all(request.as_bytes())?;
        loop {
            let mut line = String::new();
            if self.output.read_line(&mut line)? == 0 {
                return Err(Refusal::new("the emulator closed its control channel"));
            }
            let answer: Value = serde_json::from_str(&line)
                .map_err(|error| Refusal::new(format!("answer of the emulator: {error}")))?;
            if let Some(error) = answer.get("error") {
                return Err(Refusal::new(format!(
                    "the emulator refused {name}: {error}"
                )));
            }
            if answer.get("id").is_some_and(|id| id == name) {
                return Ok(());
            }
        }
    }
}

impl Drop for Emulator {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn boot(mut command: Command, run: &Run, faults: &[&str]) -> Result<End> {
    let serial = run.output.join("serial.log");
    File::create(&serial)?;
    command
        .arg("-serial")
        .arg(format!("file:{}", option_path(&serial)))
        .args(["-display", "none", "-monitor", "none", "-no-reboot"])
        .args(["-qmp", "stdio"]);
    let arguments = std::iter::once(command.get_program())
        .chain(command.get_args())
        .map(|argument| argument.to_string_lossy())
        .collect::<Vec<_>>();
    fs::write(
        run.output.join("qemu-command.json"),
        format!("{:#}\n", json!(arguments)),
    )?;
    let errors = run.output.join("qemu.stderr.log");
    let start = Instant::now();
    let mut emulator = Emulator::start(command, &errors).map_err(|error| {
        let text = fs::read_to_string(&errors).unwrap_or_default();
        Refusal::new(format!("{error} {}", text.trim()))
    })?;
    let end = loop {
        if let Some(status) = emulator.child.try_wait()? {
            // QEMU ends instead of a restart (`-no-reboot`) and says so first.
            let mut events = String::new();
            emulator.output.read_to_string(&mut events)?;
            if status.success() && restarted(&events) {
                println!("ELAPSED={:.1}", start.elapsed().as_secs_f64());
                return Ok(End::Restarted);
            }
            return Err(Refusal::new(format!(
                "the emulator ended early ({status}), see {}",
                errors.display()
            )));
        }
        if let Some(end) = state(&fs::read(&serial)?, faults) {
            // Time for the last output, or for the requester with the fault.
            thread::sleep(Duration::from_secs(if end == End::Finished {
                1
            } else {
                2
            }));
            break end;
        }
        if start.elapsed() > run.timeout {
            break End::TimedOut;
        }
        thread::sleep(POLL);
    };
    let screen = run.output.join("screen.png");
    emulator.call("screendump", json!({"filename": screen, "format": "png"}))?;
    println!("ELAPSED={:.1}", start.elapsed().as_secs_f64());
    Ok(end)
}

/// Whether the last messages of the emulator name a restart by the guest.
fn restarted(events: &str) -> bool {
    events
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .any(|event| event["event"] == "SHUTDOWN" && event["data"]["reason"] == "guest-reset")
}

fn state(serial: &[u8], faults: &[&str]) -> Option<End> {
    let has = |text: &str| {
        serial
            .windows(text.len())
            .any(|part| part == text.as_bytes())
    };
    if has("NR-END") {
        Some(End::Finished)
    } else if faults.iter().any(|fault| has(fault)) {
        Some(End::GuestFault)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_clock_counts_from_1978() {
        for (base, seconds) in [
            ("1978-01-01T00:00:00", 0),
            ("2000-03-01T00:00:01", 699_408_001),
            ("2040-01-01T00:00:00", 1_956_528_000),
            ("2100-03-01T00:00:00", 3_855_081_600),
        ] {
            let rtc = format!("base={base},clock=vm");
            assert_eq!(clock_seconds(&rtc).unwrap(), seconds, "{base}");
        }
        for rtc in [
            "utc",
            "base=2040-01-01",
            "base=2040-13-01T00:00:00",
            "base=2150-01-01T00:00:00",
        ] {
            assert!(clock_seconds(rtc).is_err(), "{rtc}");
        }
    }

    #[test]
    fn the_end_wins_over_a_fault() {
        let faults = ["Guru"];
        assert_eq!(state(b"boot", &faults), None);
        assert_eq!(state(b"boot Guru", &faults), Some(End::GuestFault));
        assert_eq!(state(b"Guru NR-END", &faults), Some(End::Finished));
    }

    #[test]
    fn a_restart_is_told_from_switching_off() {
        let event = |reason: &str| {
            format!(
                "{{\"event\": \"RESUME\"}}\n{}\n",
                json!({"event": "SHUTDOWN", "data": {"guest": true, "reason": reason}})
            )
        };
        assert!(restarted(&event("guest-reset")));
        assert!(!restarted(&event("guest-shutdown")));
        assert!(!restarted(""));
    }

    #[test]
    fn a_comma_in_a_path_is_doubled() {
        assert_eq!(option_path(Path::new("/a,b")), "/a,,b");
    }
}
