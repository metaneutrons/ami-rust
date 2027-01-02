---
title: "aros: safe application API"
description: "Entry, context, files, streams, libraries, signals, ports and messages: the safe foundation for AROS applications."
---

`aros` is the `no_std` application crate for the qualified x86-64 AROS ABI-v1
and ABI-v11 targets. Every safe OS handle borrows the active `Context`, remains
on its creating task, and is released when dropped or when the runtime cleans
up after the entry function returns. The rules shared by every handle are in
the [programming model](/api/); every item is listed in the
[reference](/reference/aros/).

```rust
#![no_main]
#![no_std]

use aros::{AppStatus, Context};

fn application(context: &Context) -> AppStatus {
    context.diagnostic(b"started", 0);
    AppStatus::Success
}

aros::entry!(application, alloc);
```

## Context and entry

| Item | Use |
| --- | --- |
| `entry!(application)` | Defines the native entry symbol and a heap-free panic path. Use once in the final application crate. |
| `entry!(application, alloc)` | Also installs `ExecAllocator`; native allocation may still fail. |
| `AppStatus` | Return `Success`, `Error`, or `Fatal` from the entry function. |
| `Context` | Borrowed proof of the active application task. Use it to create every safe SDK handle. |
| `Context::args()` | Iterates the arguments as borrowed bytes. The first is the program name. They need not be UTF-8. When Workbench started the program, they are the full paths of the program and of the files chosen with it. |
| `Context::from_workbench()` | Tells whether Workbench started the program (since 0.7.0). |
| `program_path(context, out)` | The full path of the program's own file, which is also that of its icon (since 0.7.0). |
| `Context::diagnostic(label, code)` | Emits a bounded, allocation-free diagnostic. |
| `Context::statistics()` | Returns an `aros_sys::SdkStats` snapshot without allocating. |
| `ExecAllocator` | Global allocator backed by public Exec allocation. Available with the default `alloc` feature. |

`Context`, its iterator, and all handles derived from it are neither `Send` nor
`Sync`. They cannot escape the entry function or move to another AROS task.

## Errors and bounds

All fallible safe operations return `Result<_, aros::Error>`. `ErrorKind`
distinguishes native failure, invalid input, a documented limit, a wrong task
owner, invalid state, end of file, and zero progress. `Operation` identifies
the operation that failed; `Error::kind_code()` supplies an allocation-free
numeric classification for diagnostics.

The limits are:

- **Files, optional libraries, private ports and owned messages** grow on
  demand, so memory is their practical bound. Each kind also has a token space of
  1,048,575 handles, and reaching it returns `ErrorKind::Limit`. Running out of
  memory while a registry grows returns `ErrorKind::Native`.
- **Signals** are the exception. Exec allocates them from one 32-bit task mask,
  so only the bits Exec leaves free are available. When none is left, the
  result is `ErrorKind::Native`.
- **Sizes.** An owned message carries at most 256 bytes of payload. A path can
  have 127 bytes, not counting its terminating NUL. One file or stream transfer
  moves at most 64 KiB.

Release 0.1.0 had fixed limits of 16 files, 4 libraries, 2 ports, 4 signals and
8 messages. A program written for them keeps working under the new ones.

## File and stream I/O

`BytePath::new(&[u8])` creates a non-UTF-8 path after rejecting embedded NUL
bytes and an overlong payload. `File::open` accepts these modes:

| Mode | Native intent |
| --- | --- |
| `FileMode::ReadExisting` | Open an existing file; fail when it is absent. |
| `FileMode::CreateTruncate` | Create or replace a file. |
| `FileMode::ReadWrite` | Open or create a read/write file. |

`File` provides `read`, `write`, `read_exact`, `write_all`, `seek` (with
`SeekFrom`), `position`, `len` and a consuming `close`. A single read or write
may make only partial progress. The `*_exact` and `*_all` variants continue
until they are complete or fail.

`Stdout` and `Stderr` offer `write` and `write_all` on the process's DOS output
handles. They only borrow those handles and never close them.

`Stdin` reads the standard input: the console, or the file after `<` in a Shell. It is
available since 0.7.0.

| Item | Use |
| --- | --- |
| `read(buffer)` | Reads what is there, at most 64 KiB; 0 is the end of the input. |
| `read_line(line)` | Reads one line without its line feed; `None` is the end of the input. |
| `is_interactive` | Tells whether a person is at the other end. |

```rust
use aros::{Context, Error, Stdin, Stdout};

fn greet(context: &Context) -> Result<(), Error> {
    let mut input = Stdin::new(context)?;
    let mut out = Stdout::new(context)?;
    let mut name = [0; 80];
    out.write_all(b"Name: ")?;
    if let Some(length) = input.read_line(&mut name)? {
        out.write_all(b"Hello ")?;
        out.write_all(&name[..length])?;
        out.write_all(b"\n")?;
    }
    Ok(())
}
```

`Stdin` reads ahead, so make one and keep it. When a line is longer than the buffer,
`read_line` fills the buffer and returns a `Limit` error; the next call goes on with
the rest. For a program that Workbench started, AROS opens a window and waits for input there.

## Libraries, signals and local messages

| Item | Use |
| --- | --- |
| `Library::open(context, name, minimum_version)` | Opens an owned optional-library reference. |
| `Signal::new(context)` | Allocates a task-local signal; use `post` and `wait`. |
| `wait_signals(context, mask)` | Waits for a raw mask in the active task. |
| `Port::new(context)` | Creates a private local message port. |
| `Message::new(context, payload)` | Owns bounded payload and native message storage. |
| `Port::send(message, reply)` | Queues a message and defines its reply route. |
| `Port::receive(message)` | Takes the message you pass off the queue when it is the first one. It returns `Ok(false)` when the queue is empty and an `ErrorKind::State` error when another message is first. |
| `Message::reply()` | Replies to a received local message. |

`aros::call(context, &mut callback, input)` invokes an `FnMut(u64) -> u64`
synchronously. Native code cannot keep its callback frame.

`Library::raw_base` is deliberately `unsafe`, and the pointer it returns is
bound to the library's lifetime. For the API of a library, prefer a focused safe
crate such as [`aros-mui`](/api/aros-mui/).

## Devices and I/O requests

| Item | Use |
| --- | --- |
| `Device::open(context, name, unit, flags)` | Opens an Exec device and owns the reply port its requests share. |
| `Device::signal_mask()` | The signal mask of that reply port, for `wait_signals`. |
| `Request::new(device, kind, data_capacity)` | Creates an idle request owning its `IORequest` and a bounded data area. |
| `Request::prepare`, `write_data`, `set_time` | Set up an idle request (command, flags, length, offset, data, time value). |
| `Request::do_io()` | Runs the request synchronously (`DoIO`). |
| `Request::send()`, `check()`, `wait()`, `abort()` | Run it asynchronously (`SendIO`, `CheckIO`, `WaitIO`, `AbortIO`). |
| `Request::outcome()`, `read_data`, `time` | Read the device error, transferred byte count, data and time value of an idle request. |

A request is idle or pending. Dropping or closing a pending request aborts it
and waits for the device to return it, so no message stays queued. A request or
device that you forget is aborted and closed when the program finishes. A
`Request` borrows its `Device`, so you cannot close a device while a request
uses it.

The `IORequest` layout never leaves the native bridge, including the difference
in `timerequest` between the two ABIs. A request has one of these shapes
(`RequestKind`): standard (`IOStdReq`, with up to 64 KiB of data), timer
(`timerequest`), clipboard, and since 0.7.0 serial (`IOExtSer`). Use
[`aros-clipboard`](/api/aros-clipboard/) and [`aros-devices`](/api/aros-devices/)
for the last two. A device error is reported in the `IoOutcome`, not as an `Err`.

## Directories, variables and arguments

| Item | Use |
| --- | --- |
| `Dir::open(context, path)` | Opens a directory; it is an `Iterator` of `Result<Entry, Error>`, or call `next_entry`. |
| `Entry` | Name (bytes), `is_dir`, `is_file`, `size`, `protection`, `comment`, `modified`, raw `entry_type`. |
| `metadata(context, path)` | The `Entry` of one path. |
| `create_dir`, `delete`, `rename` | Create a directory, delete a file or empty directory, rename or move within a volume. |
| `set_protection`, `set_comment`, `set_modified` | Set the protection bits, the comment (at most 79 bytes) and the date of an entry. |
| `volume_info(context, path)` | A `VolumeInfo`: blocks in total and in use, bytes per block, `free_bytes`, `is_write_protected`. |
| `flush_volume(context, path)` | Asks the file system to write what it holds in memory. |
| `current_dir`, `set_current_dir` | Read or change the task's current directory; the change is undone when the program ends. |
| `var`, `set_var`, `delete_var` with `VarScope` | Local (per process) and global (`ENV:`) variables, `Any` looking at local ones first. |
| `Template::parse(spec)` and `Template::read(args)` | Match the program's arguments against a `ReadArgs` template; see below. |

Names and values are byte strings. The protection bits follow DOS: the low four
(delete, execute, write and read) are set when the action is *denied*. The
`FIBB_HOLD` bit exists only on ABI-v1. `set_protection` replaces all of them.
The comment and the functions that set or flush something or read the volume are
available since 0.6.0.

`flush_volume` reports what the file system answers. How much that covers is up
to the file system, and a drive can have a cache of its own, so it is no
guarantee against a power failure. A file system that lacks an operation
reports the native error 209 (`ERROR_ACTION_NOT_KNOWN`).

The bridge releases every lock it takes, even the lock of a `Dir` that you forget,
and it restores a changed current directory when the program ends. A variable
value is at most 4096 bytes and cannot contain a NUL byte. When a value does not
fit the buffer you give `var`, the result is a native error
(`ERROR_BUFFER_OVERFLOW`, 303), not a truncated string.

### File patterns

`Pattern` compares names with a pattern of DOS, and `PatternSearch` finds the files
that match a path. Both are available since 0.7.0 and need no allocator.

| Item | Use |
| --- | --- |
| `Pattern::new(context, pattern)` | Parses a pattern of at most 127 bytes. |
| `matches(context, name)` | Compares a whole name with it; upper and lower case are the same. |
| `is_wild` | Tells whether the pattern has wildcards at all. |
| `PatternSearch::new(context, path)` | Searches; an `Iterator` of `Result<Match, Error>`, or call `next_match`. |
| `Match` | The `path` and the `Entry` of what was found. |
| `enter` | Goes into the directory that was found last. |

```rust
use aros::{BytePath, Context, Error, PatternSearch};

fn size_of_texts(context: &Context) -> Result<u64, Error> {
    let mut total = 0;
    for found in PatternSearch::new(context, &BytePath::new(b"SYS:#?/#?.txt")?)? {
        total += found?.entry().size();
    }
    Ok(total)
}
```

| Pattern | Meaning |
| --- | --- |
| `?` | any one character |
| `#x` | any number of `x`, so `#?` is anything |
| `(a\|b)` | `a` or `b` |
| `~x` | anything but `x` |
| `[a-z]` | one character of a range |
| `%` | nothing |
| `'x` | the character `x` without a special meaning |

A search goes into a directory only when you call `enter`. Everything in that directory
follows then, whether it matches or not. A path without wildcards finds the one object
it names, or fails with the native error 205 when there is none.

### Watching files

`Watch::new(context, path)` asks the file system to report changes of a file or
directory. It is available since 0.5.0.

| Item | Use |
| --- | --- |
| `Watch::new` | Starts to watch. The object need not exist yet. |
| `wait` | Waits for a change. |
| `changed` | Tells whether there was one, without waiting. |
| `signal_mask` | The signal for `wait_signals`, to wait for other events at the same time. |

```rust
use aros::{BytePath, Context, Error, Watch};

fn follow(context: &Context) -> Result<(), Error> {
    let settings = Watch::new(context, &BytePath::new(b"ENV:Example.prefs")?)?;
    for change in 1..=3 {
        settings.wait()?;
        context.diagnostic(b"settings changed", change);
    }
    Ok(())
}
```

Several changes in a row can arrive as one, so read the whole file again after
each. Not every file system can report changes. On one that cannot,
`Watch::new` fails with `ERROR_ACTION_NOT_KNOWN` (209).

### Assigns

An assign is a name such as `LIBS:` that stands for one or more directories.
Assigns belong to the whole system and stay when the program ends. These
functions are available since 0.5.0.

| Item | Use |
| --- | --- |
| `assign`, `add_to_assign` | Set an assign to a directory, or add one to it. |
| `assign_late`, `assign_path` | Set an assign to a path that is looked up at the first use, or at each use. |
| `remove_assign`, `remove_from_assign` | Remove an assign, or one of its directories. |
| `Assigns::new(context)` | Iterates over all assigns: `Assign` with `name` and `kind`. |
| `assign_target(context, name, index, out)` | The path of one directory of an assign. |

```rust
use aros::{BytePath, Context, Error, assign, assign_target, remove_assign};

fn with_data(context: &Context) -> Result<(), Error> {
    assign(context, b"ExampleData:", &BytePath::new(b"PROGDIR:Data")?)?;
    let mut path = [0; 256];
    if let Some(length) = assign_target(context, b"ExampleData:", 0, &mut path)? {
        context.diagnostic(&path[..length], 0);
    }
    remove_assign(context, b"ExampleData:")
}
```

A name has at most 30 bytes (`MAX_ASSIGN_NAME_BYTES`), because DOS does not find
longer ones in a path. An assign cannot take the name of a device or volume.

### Starting programs

`Program` runs another program and waits for its end. `run` returns the return
code of the program, or an error with the code of DOS if it could not run. These
functions are available since 0.7.0.

| Item | Use |
| --- | --- |
| `Program::new(path)` | Names the file of the program, such as `C:List`. |
| `arguments(bytes)` | The argument string, as it would follow the command in a shell. |
| `input(file)`, `output(file)`, `error_output(file)` | A file or `NIL:` instead of the stream of this program. |
| `run(context)` | Runs the program and returns its return code. |
| `restart_machine(context)` | Restarts the machine. It returns only if the system cannot do it. |

```rust
use aros::{BytePath, Context, Error, Program};

fn refresh_datatypes(context: &Context) -> Result<bool, Error> {
    let program = BytePath::new(b"C:AddDataTypes")?;
    let nil = BytePath::new(b"NIL:")?;
    let code = Program::new(&program)
        .arguments(b"REFRESH")
        .output(&nil)
        .run(context)?;
    Ok(code < 10)
}
```

No shell reads the command: DOS does not search the command path, and `>` or a
pattern in the arguments goes to the program as it is. A script needs a shell and
does not run this way, not even with `C:Execute`.

`restart_machine` saves nothing. Call `flush_volume` for each volume that was
written to before it.

### Argument templates

`Template` follows `ReadArgs`. `FROM/A/M,TO/K,ALL/S,COUNT/N`, for example, has a
required list of values, a value that must follow its keyword, a switch and a
number. The modifiers are:

- `/A`: required.
- `/K`: the value must follow its keyword.
- `/S`: switch.
- `/T`: toggle, parsed like a switch.
- `/N`: number.
- `/M`: any number of values.
- `/F`: the rest of the line. Read it back with `Values::write_line`.

Keywords match regardless of case and may have an alias, as in `QUIET=Q/S`. You
write a keyword as `KEY value` or `KEY=value`, and every `=` separates arguments,
as in `ReadArgs`. A `/M` item leaves the last arguments to the required items
after it, and a keyword before a `/M` item gives it exactly one value.

The parser is checked against the real dos.library `ReadArgs` on both ABIs. The
qualification fixture runs 62 argument lists through both and requires the same
result. The parser differs from `ReadArgs` in three documented ways:

- A `/N` value outside `i32` is an error, where `ReadArgs` wraps it around.
- Quoting is gone once the C start-up has split the arguments, so an argument
  that contains `=` cannot be kept whole. Read it from `Context::args` instead.
- The prompting `?` form is not supported.

## Large files

Sizes and positions are 64-bit in the API, but what the system can deliver
depends on the ABI and the volume.

| Case | Entry size | `File::len`, `position`, `seek` |
| --- | --- | --- |
| ABI-v1 with `dos64.library` (the qualified image has it) | 64-bit; `size_is_exact()` is true | 64-bit. A volume whose handler lacks 64-bit support can still refuse a position above 2 GiB; observed with FAT: `ERROR_OBJECT_TOO_LARGE` (207). |
| ABI-v11 (the pinned Deadwood tree has no `dos64`), or ABI-v1 without the library | The 32-bit value read as unsigned; `size_is_exact()` is false at or above 2 GiB | A size, position or offset that does not fit the 32-bit calls is `ErrorKind::Limit` instead of a wrapped value. |

`Entry::size_is_exact` is conservative. On a FAT volume the pinned handler
reports a 3 GiB file correctly through the 32-bit path (as an unsigned value, up
to 4 GiB minus one), but `size_is_exact` is still false there because the
32-bit path cannot tell a correct large value from a capped one. Observed
on the qualified images, in QEMU, with a FAT32 volume holding a 3 GiB file:

| Call | ABI-v1 | ABI-v11 |
| --- | --- | --- |
| `metadata` size | 3,221,225,472, exact | 3,221,225,472, not exact |
| `File::len` | 3,221,225,472 | `Limit` |
| `seek(End(0))`, `position` | 3,221,225,472 | `Limit` |
| `seek(Start(3 GiB - 4))` | `ERROR_OBJECT_TOO_LARGE` (the handler is 32-bit) | `Limit` |

Writing above 2 GiB needs a volume whose handler is 64-bit. Of the pinned
handlers, that is PFS3. But a PFS3 partition crashes the pinned ABI-v1 image
while it boots. Every RDB image with a PFS3 partition did, formatted or not,
while images with a FAT or an FFS partition did not. The cause is a handler that
calls the C library before its library base is set
([AROS-NX issue 121](https://github.com/metaneutrons/AROS-NX/issues/121)).
Writes above 2 GiB are therefore not verified.

## Examples

The examples below are complete functions. Each takes the `Context` that your entry function receives and reports failure as an `aros::Error`, so `?` works throughout. The repository's example check compiles every one of them for both targets.

### Copy a file to standard output

```rust
use aros::{BytePath, Context, Error, File, FileMode, Stdout};

fn copy_to_stdout(context: &Context, path: &[u8]) -> Result<(), Error> {
    let path = BytePath::new(path)?;
    let mut file = File::open(context, &path, FileMode::ReadExisting)?;
    let mut out = Stdout::new(context)?;
    let mut buffer = [0u8; 4096];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break; // end of file
        }
        out.write_all(&buffer[..read])?;
    }
    file.close()
}
```

`File::read` may return fewer bytes than the buffer holds, so the loop goes on until it returns zero. `write_all` retries short writes. The explicit `close` reports a native close error, which dropping the file would have hidden.

### List a directory

```rust
use aros::{BytePath, Context, Dir, Error, Stdout, Template};

fn decimal(mut number: u64, buffer: &mut [u8; 20]) -> &[u8] {
    let mut at = buffer.len();
    loop {
        at -= 1;
        buffer[at] = b'0' + (number % 10) as u8;
        number /= 10;
        if number == 0 {
            return &buffer[at..];
        }
    }
}

fn list(context: &Context) -> Result<(), Error> {
    // DIR is the directory to list, ALL also prints sizes. This example ends
    // silently on a bad template or argument list; a real program would report it.
    let Ok(template) = Template::parse(b"DIR,ALL/S") else {
        return Ok(());
    };
    // The first argument is the program name.
    let Ok(values) = template.read(context.args().skip(1)) else {
        return Ok(());
    };
    let path = BytePath::new(values.text(0).unwrap_or(b"RAM:"))?;
    let mut out = Stdout::new(context)?;
    for entry in Dir::open(context, &path)? {
        let entry = entry?;
        out.write_all(entry.name())?;
        if entry.is_dir() {
            out.write_all(b"/")?;
        } else if values.switch(1) {
            out.write_all(b" ")?;
            out.write_all(decimal(entry.size(), &mut [0u8; 20]))?;
        }
        out.write_all(b"\n")?;
    }
    Ok(())
}
```

Opening can fail with a native error such as `ERROR_OBJECT_NOT_FOUND` (205) or,
for a file, `ERROR_OBJECT_WRONG_TYPE` (212). The `Dir` handle releases its lock
when it is dropped.

### Classify a failure

```rust
use aros::{BytePath, Context, Error, ErrorKind, File, FileMode};

fn exists(context: &Context, path: &[u8]) -> Result<bool, Error> {
    let path = BytePath::new(path)?;
    match File::open(context, &path, FileMode::ReadExisting) {
        Ok(file) => {
            file.close()?;
            Ok(true)
        }
        // DOS could not open it; `error.native` holds the DOS error code.
        Err(error) if error.kind == ErrorKind::Native => Ok(false),
        Err(other) => Err(other),
    }
}
```

This function treats every native open failure as "does not exist", including a
failure for another reason such as a protected file. Compare `error.native` with
the DOS error code you expect, for example `ERROR_OBJECT_NOT_FOUND` (205), to tell
the causes apart.

### Send a message between private ports

```rust
use aros::{Context, Error, Message, Port};

fn ping(context: &Context) -> Result<(), Error> {
    let port = Port::new(context)?;
    let reply = Port::new(context)?;
    let mut message = Message::new(context, b"ping")?;

    port.send(&mut message, &reply)?;
    assert!(port.receive(&mut message)?);

    let mut payload = [0u8; 4];
    let length = message.copy_to(&mut payload)?;
    assert_eq!(&payload[..length], b"ping");
    message.reply()
}
```

Ports are private to your application. `receive` takes the message you pass off the queue only when it is the first one; it does not search past another message.
