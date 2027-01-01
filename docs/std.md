---
title: Rust std on AROS
description: What the Rust standard library does on AROS, how to build a std program, what is not supported and how it differs from no_std.
---

ami-rust has two ways to write a program. The `no_std` way, with the `aros` crates and `entry!`, is the supported baseline and what the rest of this documentation describes. The `std` way lets you write an ordinary `fn main` with `std::fs`, `std::thread` and the rest of the standard library. It is **experimental**: it works on both ABIs and is tested, but its surface can still change, and the [known issues](#known-issues) below are real.

Release 0.3.0 is the first whose toolchain ships `std`; toolchains up to and including 0.2.0 do not. The toolchain has the compiled standard library for every [target](/targets-and-abis/) in its target library directory, next to `core` and `alloc`, so building a `std` program needs no `-Zbuild-std` and no source of the standard library.

## Which one should I use?

| You want | Use |
| --- | --- |
| The `aros` crates (files, streams, ports, MUI, graphics, ...) with typed errors, and the smallest executable | `no_std` with [`entry!`](/consumer-guide/) |
| `fn main`, `std::fs`, `std::thread`, `HashMap`, `Mutex`, `println!` and crates that need `std` | `std` |
| Both: the `aros` crates inside a `std` program | `std`, and see [using the `aros` crates](#using-the-aros-crates-from-a-std-program) |

A program is one or the other. `aros::entry!` installs a panic handler, `std` already has one, and the two do not compile together (error `E0152`, duplicate lang item `panic_impl`).

## Build a std program

Install the toolchain, 0.4.0 or later, as described under [install and build](/quickstart-toolchain/). Then a `std` program is built like any other ami-rust program, with the same `.cargo/config.toml` (the linker `aros-link` for each target) and the same two-line `build.rs` that calls `aros_native_build::prepare` (see the [build system](/build-system/) page). `Cargo.toml` needs no `aros` dependency unless the program uses one. The only differences are in the source and in the profile:

- the program does not use `#![no_std]` or `#![no_main]`, and has an ordinary `fn main`;
- the release profile sets `panic = "abort"`, because the toolchain does not support unwinding on AROS.

Crates from crates.io that use `std` build without a change to their source, as long as they need only what `std` supports on AROS. Toolchain 0.3.0 required `#![feature(restricted_std)]` in the program and in every such dependency. Later toolchains still accept the attribute, so programs that declare it build as before.

```rust
use std::io::Write;
use std::process::ExitCode;
use std::{env, fs, path::Path};

fn main() -> Result<ExitCode, std::io::Error> {
    let name = env::args().nth(1).unwrap_or_else(|| "AROS".to_string());
    println!("Hello, {name}!");

    let path = Path::new("RAM:").join("hello.txt");
    let mut file = fs::File::create(&path)?;
    writeln!(file, "written by Rust std")?;
    drop(file);
    println!("{} holds {} bytes", path.display(), fs::metadata(&path)?.len());
    fs::remove_file(&path)?;
    Ok(ExitCode::SUCCESS)
}
```

Build it with `cargo build --release --locked --offline --target x86_64-unknown-aros-abi1` (or `-abi11`) and run it as described in [Run on AROS](/run-on-aros/). The program gets a stack of at least 128 KiB, whatever the shell is set to. Programs built with 0.5.0 or earlier need `Stack 131072` in the shell first.

Threads work as in any `std` program:

```rust
use std::sync::{Arc, Mutex};
use std::thread;

fn main() {
    let total = Arc::new(Mutex::new(0u32));
    let workers: Vec<_> = (1..=4)
        .map(|n| {
            let total = Arc::clone(&total);
            thread::spawn(move || {
                *total.lock().unwrap() += n;
            })
        })
        .collect();
    for worker in workers {
        worker.join().unwrap();
    }
    println!("total {}", total.lock().unwrap());
}
```

## How a program starts and ends

The native C `main` of the toolchain stays the owner of the task: it opens the runtime, calls the Rust entry, closes the runtime and returns the status. You never define the entry yourself.

| End of the program | Return code |
| --- | --- |
| `main` returns `()`, `Ok(())` or `ExitCode::SUCCESS` | 0 |
| `main` returns an `Err` | 10 (the error is printed on standard error) |
| A panic, an abort, or an allocation that fails | 20 (a panic and a failed allocation print their message on standard error) |
| `ExitCode::from(n)` returned from `main` | `n`, except that 1 (`ExitCode::FAILURE`) is reported as 10 |
| `process::exit(n)` | `n` |

AROS does not show its "Software Failure" requester for these; the program just ends. A program that has started threads ends only after all of them: they end at their next wait or `std` call, and a thread that sleeps wakes up for it. A program also ends only after every child program it has started.

## Using the `aros` crates from a `std` program

The `aros` crate works as a library from a `fn main` program: `aros::dispatch` hands the program its `Context` once, and everything that takes a `Context` can then be used. `examples/std-runtime` in the repository shows it (the `context` mode). A crate that uses `aros::entry!` is a `no_std` program and does not combine with `std`.

## What is supported

The results are the same on ABI-v1 and ABI-v11 except where a row says otherwise. The experimental [AArch64 target](/targets-and-abis/#aarch64) uses ABI-v1 and passed the same tests as ABI-v1, in QEMU only.

| Area | State |
| --- | --- |
| Arguments and environment | `env::args`, and `env::var`, `set_var` and `remove_var` on the DOS variables of the process. `env::vars` is always empty, because the C library cannot list them. |
| Standard streams | Standard input, output and error. |
| Memory | `Vec`, `String`, `HashMap` and `format!`. A single allocation of more than 64 GiB fails, because the AROS allocator misbehaves for requests of about 127 GiB and more. This limit is part of `std`: C code or a direct call of `malloc` is not protected and can get a block that is too small. |
| Time | `Instant`, `SystemTime` and `thread::sleep`. `SystemTime` is correct until 7 February 2106, where the C library's clock wraps. |
| Files and directories | Open, create, read, write, seek, truncate, duplicate and remove files; file metadata (size, type, one date with a resolution of one second, read-only); `read_dir`, `create_dir`, `create_dir_all`, `remove_dir`, `remove_dir_all`, `copy`, `exists`, `rename` and `canonicalize`; setting the modification date (one date per file, whole seconds, 1978 to 2106). `rename` never loses a file, also where the C library underneath would. DOS requesters are switched off around path calls by default, so a missing volume is an error and not a wait for a person; `std::os::aros::fs::set_requesters(true)` turns them back on at any time (it needs `#![feature(aros_ext)]`). An empty path is an error, as on Unix. Each write of a handle opened with `append` goes to the end of the file, also when several threads have their own handles; two programs that append to one file at the same time can still overwrite each other, unless both lock it. On ABI-v11 a position or a size of 2 GiB and more is an error ("File too large"), and a program can hold about 125 files and directories open. |
| Links | Since 0.7.0: `hard_link`, `read_link`, `symlink_metadata` and `soft_link`, which makes the one kind of soft link that DOS has; `std::os::aros::fs::symlink` is the same without the deprecation warning (it needs `#![feature(aros_ext)]`). A relative target counts from the directory of the link, and `read_link` returns it in DOS form (`../a` is `/a`). A hard link to a directory is refused. Whether links exist is up to the file system: the RAM disk, SFS and PFS3 have them, others return an error. Tested on the RAM disk. |
| File locks | Since 0.7.0: `File::lock`, `lock_shared`, `try_lock`, `try_lock_shared` and `unlock`. They are advisory, as on Unix: they hold between Rust programs on the same machine that ask for them, and another program can still write. No file system of AROS for local disks has locks, so `std` keeps them in a table of its own. The table knows a file by its name, so two hard links are two files, and a file that is renamed while it is locked is a new one. The duplicates of a handle share its lock, which ends with `unlock`, with the last of them or with the program. A program that waits for a lock asks about ten times a second. |
| Paths | `Path` knows AROS paths: the volume (`RAM:`) is the prefix, a path with one is absolute, and `Path::new("RAM:").join("x")` is `RAM:x`. `.` and `..` work in every path call although DOS knows neither; `std` resolves them by the name alone, without looking at the file system. A path that starts with a colon is at the root of the current volume. `env::current_dir` and `set_current_dir`; `current_dir` reports the volume name (`RAM Disk:`), not the assign. `env::temp_dir()` is `T:`, path lists use `;`. `env::current_exe` is the full name of the program file, since 0.7.0; a resident command has none, which is the error `NotFound`. Two slashes in a row are one, as on Unix; DOS reads them as the parent directory. |
| Random numbers | `HashMap` seeds and `std::random`. ABI-v1 uses the system's entropy source. ABI-v11 has none yet: it mixes a weak generator with the CPU's `RDRAND` instruction where there is one, and is weak without it, so `HashMap` there is not hardened against crafted keys. Not suitable for cryptography on either ABI. |
| Threads | `thread::spawn`, `join`, `thread::scope`, `Mutex`, `Condvar`, `RwLock`, `Once`, `OnceLock`, `LazyLock`, `Barrier`, `park`, channels, `thread_local!` and `yield_now`; at least 1000 threads at once with the default 256 KiB stack. A thread is a DOS process, so it has its own current directory and DOS variables. A thread's `process::exit` or panic ends the program at the main task's next `std` call. An error from a failed read or write in a threaded program may carry another thread's code, because the C library keeps one `errno` for all tasks of a program. `available_parallelism` is 1. |
| Child programs | `process::Command`: `new`, `arg`, `args`, `current_dir`, `env`, `env_remove`, `spawn`, `status` and `output`, `Child::wait`, `try_wait`, `wait_with_output` and `id`, and `ExitStatus`. A command is a DOS program, looked for as it is and, when its name has no volume, in `C:`; the command path of the shell is not searched. The arguments go to the program as they are (no shell reads them), so a quote, a semicolon or a `>` in an argument is text. `PROGDIR:` of the child is the directory of its program. A child sees the global variables in `ENV:` too, so `env_remove` hides a variable of the parent only when there is none of that name in `ENV:`. The standard streams are the program's own unless the command says otherwise, also for a child that a thread starts; `Stdio::piped()` is a file in `T:`, so what the child wrote can be read when it has ended (a read waits for that), and what is written to its input is given to it when the input is closed, which is when it starts. A program that has taken `Child::stdin` must drop it before `wait` can return. The exit status is the return code of the program. Each child is a process of its own, and several run at once. `Child::kill` and `env_clear` are `Unsupported` (see below), and so are a `File`, and the input of another child, as a standard stream of a child. |
| Networking | `TcpStream`, `TcpListener` and `UdpSocket` over `bsdsocket.library` (read, write, `peek`, timeouts, non-blocking mode, `connect_timeout`, `shutdown`, `TCP_NODELAY`, the time to live, addresses of both ends, `try_clone`), and name lookup of IPv4 names through the stack. Nothing starts the stack: AROSTCP must be running, and it reads its configuration from a `db` directory next to its `C` directory. The ABI-v1 image carries the program but no `db`; two files of three lines make a loopback-only stack (see `examples/std-net`). Without a running stack, every call that needs one returns `ErrorKind::Unsupported` at once with a message that says so, and nothing waits. On ABI-v1, with an AROSTCP of November 2026 or later, every thread of a program can use every socket. On ABI-v11, and with an older stack, a socket belongs to the thread that made it: another thread gets `Unsupported`, and a socket dropped in another thread is closed at the next socket call of the thread that made it, or when that thread ends. A thread on ABI-v11 can hold 32 sockets; the next one fails with "Too many open files" (error 24). A Ctrl-C ends one waiting call with `ErrorKind::Interrupted`; the next call waits again. Name lookup reads what the stack's `netdb` names (the hosts of its files and its name servers). |

## What is not supported

These return `ErrorKind::Unsupported` (or, for an API that cannot fail, are empty), and they are not a bug:

- in 0.6.0 and earlier, symbolic and hard links, file locks and `env::current_exe`;
- `env::home_dir`, which is always `None`;
- on sockets, `set_linger`, `set_only_v6`, the multicast options, and on ABI-v11 the use of a socket by a thread other than the one that made it;
- `fork`, `exec`, signals, `Child::kill` while the child runs, `Command::env_clear`, and a pipe that parent and child use at the same time (a `Stdio::piped()` stream is a file; see above);
- `std::io::pipe`.

Not tested, so not promised: traffic beyond the loopback interface, IPv6 traffic, name servers, volumes other than `RAM:` and the delivery volume, files above 2 GiB, time zones other than UTC, more than one CPU, and `RDRAND` failure cases on ABI-v11.

## Known issues

- **Programs built with 0.5.0 or earlier have the following defects, which later versions fix.** Build the program again with a later version.
  - Files: on ABI-v11, `set_len` or a write at a position of 4 GiB and more empties or damages the file without an error, `read_dir` with all descriptors in use damages memory, and a soft link is taken for what it points to, so `remove_file` and `remove_dir_all` fail for it. Threads that append to one file through their own handles lose lines on ABI-v11.
  - Threads: a program whose thread ends it with a negative code does not end. When a program ends while threads run, a thread can lose memory that another still uses, a rename can stop half-way (the old content is then in a file named `.ami-rust-rename-N`), and a thread that sleeps keeps the program from ending. A timeout of many years ends at once.
  - Child programs: a child that a thread starts has no output, several children at once that inherit the standard input share the buffer in which DOS hands over the arguments, a `Command` started a second time has no pipes, and a program given with `.` or `..` in its path is not found.
  - Networking: after a Ctrl-C every call that waits returns `ErrorKind::Interrupted` at once. On ABI-v11 a write timeout does not limit a write.
- **Programs built with 0.4.0 or earlier must not hold more than 32 sockets in one thread on ABI-v11.** The network stack gives the 33rd socket the number of the first one, and the first one is lost without an error. Later versions return an error for the 33rd socket. Such programs also do not end while one of their threads waits on a socket, on both ABIs. Build the program again with a later version.
- **Programs built with 0.3.0 lose 272 bytes with every run.** Each run of such a `std` program leaves 272 bytes unreleased until the system restarts, on both ABIs. This is fixed in 0.4.0; build the program again to get the fix. The loss of about 168 KB per run on ABI-v1 that this page described before did not occur on the vanilla AROS images of December 2026. Threads leave no memory behind on either ABI. See [#131](https://github.com/metaneutrons/ami-rust/issues/131).
- **ABI-v1 can crash while Workbench is still starting.** When programs run and `Avail FLUSH` frees unused libraries during the start of Workbench, AROS can fault in `posixc.library`. It happened in 7 of 48 boots in tests, also with C programs, so it is not specific to Rust. The cause is a defect in AROS; a fix is submitted as [AROS #2904](https://github.com/aros-development-team/AROS/pull/2904). After Workbench had started, 30 boots with repeated runs showed no fault. See [#132](https://github.com/metaneutrons/ami-rust/issues/132).
- **ABI-v1 could report an existing program as not found.** On earlier AROS images `Command::spawn` could fail with `ErrorKind::NotFound` for a program that does exist, for about a second after another child process had ended. The cause was not found. On the vanilla AROS images of December 2026 it did not occur in 840 runs of the test. See [#140](https://github.com/metaneutrons/ami-rust/issues/140).
- **Deep recursion in the main task.** The main task has a stack of 128 KiB, or that of the shell when it is larger. A program that needs more should do its work in a thread, where `thread::Builder::stack_size` sets the stack.

## Differences from `no_std`

| Aspect | `no_std` with `entry!` | `std` |
| --- | --- | --- |
| Entry | `aros::entry!` | `fn main` |
| Errors | The typed errors of the `aros` crates | `std::io::Error` and the standard types |
| Large files | 64-bit sizes through `dos64.library` on ABI-v1; the `Limit` error on ABI-v11 beyond the 32-bit calls | 64-bit offsets of the C library on ABI-v1; an error from 2 GiB on ABI-v11; files above 2 GiB were not tested |
| Stability | Supported | Experimental |

See [targets and ABIs](/targets-and-abis/) for what the two ABIs share, [compatibility](/compatibility/) for the boundary, and [troubleshooting](/troubleshooting/) for the build errors that `std` programs meet.
