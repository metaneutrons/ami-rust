//! Starts other programs, and restarts the machine.
#![no_main]
#![no_std]

use aros::{
    AppStatus, BytePath, Context, Error, ErrorKind, File, FileMode, MAX_PROGRAM_ARGUMENT_BYTES,
    Program, Stderr, Stdin, Stdout, flush_volume, restart_machine,
};

const SELF: &[u8] = b"NATIVERUN:prog";
const OUTPUT: &[u8] = b"RAM:run-program-output";
const INPUT: &[u8] = b"RAM:run-program-input";
const LINES: &[u8] = b"RAM:run-program-lines";
const NO_PROGRAM: &[u8] = b"RAM:run-program-text";

/// Prints what the checks found, and remembers whether one failed.
struct Report<'ctx> {
    context: &'ctx Context,
    failed: bool,
}

impl Report<'_> {
    fn check(&mut self, name: &[u8], good: bool) -> Result<(), Error> {
        let mut out = Stdout::new(self.context)?;
        out.write_all(b"RESULT ")?;
        out.write_all(name)?;
        out.write_all(if good { b": ok\n" } else { b": FAIL\n" })?;
        self.failed |= !good;
        Ok(())
    }
}

fn write_file(context: &Context, path: &BytePath, bytes: &[u8]) -> Result<(), Error> {
    let mut file = File::open(context, path, FileMode::CreateTruncate)?;
    file.write_all(bytes)?;
    file.close()
}

fn file_is(context: &Context, path: &BytePath, expected: &[u8]) -> Result<bool, Error> {
    let mut buffer = [0; 256];
    Ok(read_file(context, path, &mut buffer)? == expected)
}

fn file_ends(context: &Context, path: &BytePath, expected: &[u8]) -> Result<bool, Error> {
    let mut buffer = [0; 256];
    Ok(read_file(context, path, &mut buffer)?.ends_with(expected))
}

fn read_file<'a>(
    context: &Context,
    path: &BytePath,
    buffer: &'a mut [u8],
) -> Result<&'a [u8], Error> {
    let mut file = File::open(context, path, FileMode::ReadExisting)?;
    let mut length = 0;
    while length < buffer.len() {
        match file.read(&mut buffer[length..])? {
            0 => break,
            count => length += count,
        }
    }
    file.close()?;
    Ok(&buffer[..length])
}

fn parent(context: &Context) -> Result<AppStatus, Error> {
    let this = BytePath::new(SELF)?;
    let output = BytePath::new(OUTPUT)?;
    let input = BytePath::new(INPUT)?;
    let nil = BytePath::new(b"NIL:")?;
    let mut report = Report {
        context,
        failed: false,
    };
    let before = context.statistics();

    let show = Program::new(&this).arguments(b"show one \"two three\" \"say *\"hi*\"\" >x");
    let code = show.output(&output).error_output(&nil).run(context)?;
    let text = b"[one]\n[two three]\n[say \"hi\"]\n[>x]\n";
    report.check(b"arguments", code == 0 && file_is(context, &output, text)?)?;

    let code = Program::new(&this)
        .arguments(b"show a")
        .output(&output)
        .error_output(&output)
        .run(context)?;
    report.check(
        b"output and errors in one file",
        code == 0 && file_is(context, &output, b"[a]\nerrors\n")?,
    )?;

    let code = Program::new(&this)
        .arguments(b"show a")
        .output(&nil)
        .error_output(&output)
        .run(context)?;
    report.check(
        b"errors alone",
        code == 0 && file_is(context, &output, b"errors\n")?,
    )?;

    // With `?` alone a program reads its arguments from the input.
    let list = BytePath::new(b"C:List")?;
    write_file(context, &input, b"RAM:run-program-input LFORMAT %N\n")?;
    let code = Program::new(&list)
        .arguments(b"?")
        .input(&input)
        .output(&output)
        .run(context)?;
    report.check(
        b"input",
        code == 0 && file_ends(context, &output, b"run-program-input\n")?,
    )?;

    // The same input through the standard input of this program, whole and line by line.
    let text = b"first\n\nlong line of 24 bytes...\nlast";
    let lines_path = BytePath::new(LINES)?;
    write_file(context, &lines_path, text)?;
    let read = Program::new(&this).input(&lines_path).output(&output);
    let code = read.arguments(b"cat").run(context)?;
    report.check(
        b"standard input",
        code == 0 && file_is(context, &output, text)?,
    )?;
    let code = read.arguments(b"lines").run(context)?;
    let lines = b"[first]\n[]\n[long line of 24]+\n[ bytes...]\n[last]\nend\n";
    report.check(
        b"standard input by lines",
        code == 0 && file_is(context, &output, lines)?,
    )?;

    for (mode, expected) in [(&b"code 10"[..], 10), (b"code 20", 20)] {
        let code = Program::new(&this).arguments(mode).run(context)?;
        report.check(mode, code == expected)?;
    }

    // The same output as this program, and in the order in which it was written.
    Stdout::new(context)?.write_all(b"RESULT before\n")?;
    let code = Program::new(&this).arguments(b"show RESULT").run(context)?;
    report.check(b"after", code == 0)?;

    let mut many = [b'x'; 4000];
    many[..5].copy_from_slice(b"size ");
    let code = Program::new(&this)
        .arguments(&many)
        .output(&output)
        .run(context)?;
    report.check(b"long argument", code == 0)?;

    let missing = BytePath::new(b"RAM:run-program-missing")?;
    let found = Program::new(&missing).run(context);
    report.check(
        b"no such program",
        found.is_err_and(|error| error.kind == ErrorKind::Native && error.native == 205),
    )?;
    let text = BytePath::new(NO_PROGRAM)?;
    write_file(context, &text, b"Echo no program\n")?;
    let found = Program::new(&text).run(context);
    report.check(
        b"no program",
        found.is_err_and(|error| error.kind == ErrorKind::Native && error.native == 305),
    )?;
    let found = Program::new(&this)
        .arguments(b"show")
        .input(&missing)
        .run(context);
    report.check(
        b"no such input",
        found.is_err_and(|error| error.kind == ErrorKind::Native && error.native == 205),
    )?;

    let refused = |program: Program<'_>, kind| {
        program
            .run(context)
            .is_err_and(|error| error.kind == kind && error.native == 0)
    };
    let program = Program::new(&this);
    let empty = BytePath::new(b"")?;
    let long = [b'x'; MAX_PROGRAM_ARGUMENT_BYTES + 1];
    report.check(
        b"refusals",
        refused(program.arguments(b"show\nshow"), ErrorKind::Input)
            && refused(program.arguments(b"show\0"), ErrorKind::Input)
            && refused(Program::new(&empty), ErrorKind::Input)
            && refused(program.arguments(&long), ErrorKind::Limit),
    )?;

    // Programs of AROS.
    let code = Program::new(&list)
        .arguments(b"RAM:run-program-input LFORMAT \"%N %L\"")
        .output(&output)
        .run(context)?;
    report.check(
        b"C:List",
        code == 0 && file_is(context, &output, b"run-program-input 33\n")?,
    )?;
    let datatypes = BytePath::new(b"C:AddDataTypes")?;
    let code = Program::new(&datatypes)
        .arguments(b"REFRESH")
        .run(context)?;
    report.check(b"C:AddDataTypes REFRESH", code == 0)?;
    let fonts = BytePath::new(b"SYS:System/FixFonts")?;
    let code = Program::new(&fonts).output(&nil).run(context)?;
    // It cannot write to the CD of the nightly build, and says so with 10.
    report.check(b"SYS:System/FixFonts", matches!(code, 0 | 10))?;

    for _ in 0..20 {
        show.output(&nil).error_output(&nil).run(context)?;
    }
    let after = context.statistics();
    report.check(
        b"nothing left",
        before.files == after.files && before.signals == after.signals,
    )?;
    Ok(if report.failed {
        AppStatus::Error
    } else {
        AppStatus::Success
    })
}

/// Prints the arguments, and a line for the errors.
fn show(context: &Context) -> Result<AppStatus, Error> {
    let mut out = Stdout::new(context)?;
    for argument in context.args().skip(2) {
        out.write_all(b"[")?;
        out.write_all(argument)?;
        out.write_all(b"]\n")?;
    }
    Stderr::new(context)?.write_all(b"errors\n")?;
    Ok(AppStatus::Success)
}

/// Copies the input to the output.
fn cat(context: &Context) -> Result<AppStatus, Error> {
    let mut input = Stdin::new(context)?;
    let mut buffer = [0; 7];
    loop {
        let count = input.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        Stdout::new(context)?.write_all(&buffer[..count])?;
    }
    Ok(if input.is_interactive() {
        AppStatus::Error
    } else {
        AppStatus::Success
    })
}

/// Prints the lines of the input in brackets; a `+` stands for a line with more to come.
fn lines(context: &Context) -> Result<AppStatus, Error> {
    let mut input = Stdin::new(context)?;
    let mut out = Stdout::new(context)?;
    let mut line = [0; 15];
    loop {
        let (length, ending): (usize, &[u8]) = match input.read_line(&mut line) {
            Ok(Some(length)) => (length, b"]\n"),
            Ok(None) => break,
            Err(error) if error.kind == ErrorKind::Limit => (line.len(), b"]+\n"),
            Err(error) => return Err(error),
        };
        out.write_all(b"[")?;
        out.write_all(&line[..length])?;
        out.write_all(ending)?;
    }
    out.write_all(b"end\n")?;
    // The end stays the end.
    Ok(match input.read(&mut line)? {
        0 => AppStatus::Success,
        _ => AppStatus::Error,
    })
}

fn restart(context: &Context) -> Result<AppStatus, Error> {
    flush_volume(context, &BytePath::new(b"RAM:")?)?;
    Stdout::new(context)?.write_all(b"RESULT restarting\n")?;
    let error = restart_machine(context);
    Stdout::new(context)?.write_all(b"RESULT restart FAIL: still here\n")?;
    Err(error)
}

fn application(context: &Context) -> AppStatus {
    let mode = context.args().nth(1).unwrap_or(b"");
    let result = match mode {
        b"parent" => parent(context),
        b"show" => show(context),
        b"size" => Ok(match context.args().nth(2) {
            Some(argument) if argument.len() == 3995 => AppStatus::Success,
            _ => AppStatus::Error,
        }),
        b"code" => Ok(match context.args().nth(2) {
            Some(b"10") => AppStatus::Error,
            _ => AppStatus::Fatal,
        }),
        b"cat" => cat(context),
        b"lines" => lines(context),
        b"restart" => restart(context),
        _ => Ok(AppStatus::Fatal),
    };
    result.unwrap_or_else(|error| {
        context.diagnostic(b"RESULT FAIL operation", error.operation as u64);
        context.diagnostic(b"RESULT FAIL native", error.native as u64);
        AppStatus::Fatal
    })
}

aros::entry!(application);
