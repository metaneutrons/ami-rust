//! `native-run` starts a program on a pinned AROS image in QEMU.
//!
//! The images are the ones of `tests/programs.json`. An image that is not in the
//! cache is downloaded, its digest is checked, and a copy that runs a script at
//! the start is prepared once. The guest writes to the serial port, which QEMU
//! keeps in `serial.log` of the output directory.
//!
//! The command needs QEMU, `curl`, and for x86-64 `unzip` and `xorriso`.
mod fat32;
mod image;
mod session;

use ami_rust_core::{Refusal, Result};
use std::{
    ffi::OsString,
    fs,
    path::{Path, PathBuf},
    process::Command,
    time::Duration,
};

const USAGE: &str = "usage: native-run --repository DIR --platform NAME --output FRESH_DIR [--cache DIR] [--timeout SECONDS] [--cpu MODEL] [--rtc base=YYYY-MM-DDTHH:MM:SS[,clock=vm]] [--clock-program FILE] [--add FILE=NAME]... [--script FILE] PROGRAM [ARGUMENT]...";
const TIMEOUT: u8 = 124;
const RESTARTED: u8 = 125;
const GUEST_FAULT: u8 = 126;
const DEBUG_DEVICE: &str = "Handler = debug-handler\nPriority = 5\nGlobVec = -1\nStartup = 0\n";

/// A file that is put on the volume `NATIVERUN:` besides the program.
struct Extra {
    file: PathBuf,
    name: String,
}

struct Run {
    platform: image::Platform,
    cache: PathBuf,
    output: PathBuf,
    timeout: Duration,
    /// The processor of the PC.
    cpu: String,
    rtc: Option<String>,
    clock_program: Option<PathBuf>,
    extras: Vec<Extra>,
    program: PathBuf,
    /// The AmigaDOS lines between the two marks.
    lines: String,
    /// Whether the lines come from `--script`.
    scripted: bool,
}

pub(super) fn run(arguments: impl Iterator<Item = OsString>) -> Result<()> {
    let run = parse(arguments)?;
    for file in std::iter::once(&run.program)
        .chain(&run.clock_program)
        .chain(run.extras.iter().map(|extra| &extra.file))
    {
        if !file.is_file() {
            return Err(Refusal::new(format!("no such file: {}", file.display())));
        }
    }
    fs::create_dir(&run.output).map_err(|error| {
        Refusal::new(format!(
            "the output directory must be new: {}: {error}",
            run.output.display()
        ))
    })?;
    let prepared = image::prepare(&run.platform, &run.cache)?;
    println!("IMAGE_SHA256={}", run.platform.sha256);
    println!("OUT={}", run.output.display());
    let end = if run.platform.is_aarch64() {
        session::raspberry_pi(&run, &prepared)?
    } else {
        session::pc(&run, &prepared)?
    };
    let serial = fs::read(run.output.join("serial.log"))?;
    if !run.scripted {
        print!("{}", guest_output(&String::from_utf8_lossy(&serial)));
    }
    match end {
        session::End::Finished => Ok(()),
        session::End::TimedOut => Err(Refusal::new(format!(
            "the script did not finish in {} s",
            run.timeout.as_secs()
        ))
        .with_exit_code(TIMEOUT)),
        session::End::Restarted => {
            Err(Refusal::new("AROS restarted the machine").with_exit_code(RESTARTED))
        }
        session::End::GuestFault => {
            Err(Refusal::new("AROS stopped with a fault").with_exit_code(GUEST_FAULT))
        }
    }
}

fn parse(mut arguments: impl Iterator<Item = OsString>) -> Result<Run> {
    let usage = || Refusal::new(USAGE);
    let (mut repository, mut platform, mut output, mut cache) = (None, None, None, None);
    let (mut rtc, mut clock_program, mut script) = (None, None, None);
    let mut timeout = 300;
    let mut cpu = "qemu64-v1".to_owned();
    let mut extras = Vec::new();
    let program = loop {
        let argument = arguments.next().ok_or_else(usage)?;
        let Some(name) = argument.to_str().filter(|name| name.starts_with("--")) else {
            break PathBuf::from(argument);
        };
        let value = arguments.next().ok_or_else(usage)?;
        let text = || value.to_str().map(str::to_owned).ok_or_else(usage);
        match name {
            "--repository" => repository = Some(PathBuf::from(&value)),
            "--platform" => platform = Some(text()?),
            "--output" => output = Some(PathBuf::from(&value)),
            "--cache" => cache = Some(PathBuf::from(&value)),
            "--cpu" => cpu = text()?,
            "--rtc" => rtc = Some(text()?),
            "--clock-program" => clock_program = Some(PathBuf::from(&value)),
            "--script" => script = Some(PathBuf::from(&value)),
            "--timeout" => timeout = text()?.parse().map_err(|_| usage())?,
            "--add" => extras.push(extra(&text()?)?),
            _ => return Err(usage()),
        }
    };
    let scripted = script.is_some();
    let lines = match script {
        Some(file) => {
            if arguments.next().is_some() {
                return Err(Refusal::new(
                    "arguments of the program belong in the script",
                ));
            }
            fs::read_to_string(file)?
        }
        None => {
            let mut line = "NATIVERUN:prog".to_owned();
            for argument in arguments {
                line.push(' ');
                line.push_str(&quoted(argument.to_str().ok_or_else(usage)?)?);
            }
            format!("{line} >NRDBG:\nEcho \"RC=$RC\" >NRDBG:\n")
        }
    };
    let cache = match cache {
        Some(cache) => cache,
        None => PathBuf::from(
            std::env::var_os("HOME").ok_or_else(|| Refusal::new("name a cache with --cache"))?,
        )
        .join(".cache/ami-rust/native-run"),
    };
    Ok(Run {
        platform: image::Platform::read(
            &repository.ok_or_else(usage)?,
            &platform.ok_or_else(usage)?,
        )?,
        cache: std::path::absolute(cache)?,
        output: std::path::absolute(output.ok_or_else(usage)?)?,
        timeout: Duration::from_secs(timeout),
        cpu,
        rtc,
        clock_program,
        extras,
        program,
        lines,
        scripted,
    })
}

fn extra(text: &str) -> Result<Extra> {
    let (file, name) = text
        .split_once('=')
        .ok_or_else(|| Refusal::new("--add needs FILE=NAME"))?;
    let plain = name.split('/').all(|part| {
        !part.is_empty() && part != "." && part != ".." && !part.contains([':', '"', '*', '\n'])
    });
    if !plain {
        return Err(Refusal::new(format!(
            "not a plain relative name for the volume: {name:?}"
        )));
    }
    Ok(Extra {
        file: PathBuf::from(file),
        name: name.to_owned(),
    })
}

/// An argument as the AROS shell reads it: in quotes, `*` is the escape character.
fn quoted(argument: &str) -> Result<String> {
    if argument.contains(['\n', '\r', '\0']) {
        return Err(Refusal::new("an argument cannot contain a line break"));
    }
    let plain = !argument.is_empty()
        && argument
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_./:,+=@%".contains(c));
    Ok(if plain {
        argument.to_owned()
    } else {
        format!("\"{}\"", argument.replace('*', "**").replace('"', "*\""))
    })
}

fn with_marks(lines: &str) -> String {
    format!(
        "Echo \"NR-BEGIN\" >NRDBG:\n{}\nEcho \"NR-END\" >NRDBG:\n",
        lines.trim_end_matches('\n')
    )
}

/// What the guest wrote between the two marks.
fn guest_output(serial: &str) -> String {
    serial
        .lines()
        .skip_while(|line| !line.contains("NR-BEGIN"))
        .skip(1)
        .take_while(|line| !line.contains("NR-END"))
        .map(|line| format!("{line}\n"))
        .collect()
}

/// Runs a host tool to its end and refuses a failure with the end of its errors.
fn tool(command: &mut Command) -> Result<Vec<u8>> {
    let name = command.get_program().to_string_lossy().into_owned();
    let output = command
        .stdin(std::process::Stdio::null())
        .output()
        .map_err(|error| Refusal::new(format!("could not start {name}: {error}")))?;
    if !output.status.success() {
        let errors = String::from_utf8_lossy(&output.stderr);
        let lines = errors.trim().lines().collect::<Vec<_>>();
        return Err(Refusal::new(format!(
            "{name} failed: {}",
            lines[lines.len().saturating_sub(3)..].join("; ")
        )));
    }
    Ok(output.stdout)
}

fn with_extension(path: &Path, extension: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(extension);
    PathBuf::from(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arguments_are_quoted_for_the_shell() {
        assert_eq!(quoted("RAM:file").unwrap(), "RAM:file");
        assert_eq!(quoted("").unwrap(), "\"\"");
        assert_eq!(quoted("a *b\"").unwrap(), "\"a **b*\"\"");
        assert_eq!(quoted("x;y").unwrap(), "\"x;y\"");
        assert!(quoted("a\nb").is_err());
    }

    #[test]
    fn an_extra_file_needs_a_plain_name() {
        assert_eq!(extra("a/b=Catalogs/x").unwrap().name, "Catalogs/x");
        for text in ["a", "a=", "a=../b", "a=/b", "a=RAM:b", "a=b//c"] {
            assert!(extra(text).is_err(), "{text}");
        }
    }

    #[test]
    fn the_output_is_what_is_between_the_marks() {
        let serial = "boot\nNR-BEGIN\none\ntwo\nNR-END\nafter\n";
        assert_eq!(guest_output(serial), "one\ntwo\n");
        assert_eq!(guest_output("boot\n"), "");
    }
}
