---
title: Run on AROS
description: Get an ami-rust executable onto an AROS system, start it, and read its result.
---

`cargo build` produces a native AROS executable at `target/<target>/release/<package-name>`. This page covers what the target system must provide, how to start the program, and how to interpret what happens. A build host (macOS or Linux) and the AROS system you run on are separate machines or a host and an emulator.

## What the target system must provide

The native start-up code checks its environment before it runs any Rust code. If a check fails the program returns immediately, with return code 20 (or 10 for too many or too long arguments), and prints nothing. Two refusals do print a line: when the memory for the stack is missing, and when a [resident program](#keep-a-program-in-memory) is still running.

| Requirement | Why |
| --- | --- |
| The AROS ABI that matches the target you built for | `x86_64-unknown-aros-abi1` needs upstream AROS ABI-v1; `x86_64-unknown-aros-abi11` needs [Deadwood's AROS](https://github.com/deadwood2/AROS) ABI-v11. See [targets and ABIs](/targets-and-abis/). |
| `exec.library` version 51 | Checked on both ABIs: the version and the size of the library's vector table. |
| `dos.library` version 50 | The same check, applied to DOS, on both ABIs. |
| 128 KiB of free memory for the stack | The program runs on a stack of at least 128 KiB. When the shell or the icon gives it less, the start-up code allocates one; without the memory it prints `Not enough memory for a stack of 128 KiB` and returns 20. |

Check the library versions with the shell's `Version` command (`Version exec.library`, `Version dos.library`).

## Start a program

1. **Copy the executable to AROS.** Use a shared folder, a network share, or a disk image to place it on an AROS volume. The example below assumes you saved it as `SYS:Work/hello-aros`.
2. **Open a Shell** on the AROS system.
3. **Run the program**, passing arguments as you would for any AROS command:

   ```text
   SYS:Work/hello-aros
   ```

4. **Read the return code.** The shell stores it in `RC`.

You do not have to set a stack size. A program that needs more than 128 KiB in its main task uses the stack of the shell when that is larger, so run `Stack 1000000` first, for example, or do the work in a [thread](/std/) with a stack of its own.

Programs built with 0.5.0 or earlier are different: on ABI-v1 they start only when the stack is exactly 128 KiB, and on ABI-v11 they use the stack of the shell as it is. Run `Stack 131072` before you start one of those.

Arguments reach the program as raw bytes through `Context::args`.

## Start from Workbench

A program with an icon can be started with a double click. Without an icon of its own, the program is shown only when the drawer shows all files. Any tool icon will do: copy one next to the program and name it after it, with `.info` at the end.

- `Context::args` and `std::env::args` then have the full path of the program, followed by the full paths of the files whose icons were chosen with it. A program that takes files as arguments therefore works for both ways of starting.
- When the program prints something or reads its standard input, AROS opens a small console window for it. The window closes when the program ends, so the last lines and the message of a panic are hard to catch. Use a window or a requester of your own for what the user must see. A program that neither prints nor reads gets no such window.
- Settings belong in the tool types of the icon, as the guide to [`aros-icon`](/api/aros-icon/) shows.
- `Context::from_workbench` tells the two ways apart.

Programs built with 0.6.0 or earlier do not start from Workbench. They end with return code 10 before they run.

## Keep a program in memory

`Resident` loads a program once and the shell starts it from memory from then on:

```text
Resident hello SYS:Work/hello-aros PURE ADD
hello
```

`PURE` is needed because the file does not have the `p` protection bit. Do not set the bit: it promises that several shells can run the same copy at the same time, and a program built with ami-rust cannot do that.

- Every start finds all variables of the program, of `std` and of the C library as the file has them. Nothing is left from the run before, also when that run ended with a panic or `process::exit`. The exception is a `static` that you put into a section with a name of your own (`#[link_section]`): it keeps its value.
- Only one run at a time can use the copy. While one is running, another start prints `This program is resident and still running. Start it again when it has ended.` and returns 20. To run a program several times at once, start it by its path: the shell then loads a copy for each run.

Programs built with 0.6.0 or earlier run only once from memory. Every later start returns 20 and prints nothing.

## Return codes

| Code | Meaning |
| --- | --- |
| 0 | The application function returned `AppStatus::Success`. |
| 10 | `AppStatus::Error`. Programs built with 0.6.0 or earlier also return it when Workbench starts them, and for more than 32 arguments or 4096 bytes of them. |
| 20 | `AppStatus::Fatal`, a panic, or a refused start-up (wrong `exec.library` or `dos.library` version, no memory for the stack, or a resident program that is still running). |

A panic never unwinds into AROS. The runtime enters its native fatal path and the program ends with `AppStatus::Fatal`. After the application function returns, the runtime releases every tracked resource, including handles whose Rust owners were forgotten.

## Diagnostics

`Context::diagnostic(label, code)` writes a bounded line through the system's low-level debug output. Where that output appears depends on how the system routes it. On the ABI-v1 image used for qualification it reached the serial port. On the ABI-v11 image used for qualification it did not, so those runs were checked from the screen instead. For user-visible output, write to `Stdout` or `Stderr` instead.

## Graphical programs

MUI programs need a running graphical AROS session. A program such as [MUI hello](/mui-hello/) stays in its event loop until MUI reports `QUIT`, which for that example happens when you close its window. The shell prompt returns only then.

## Running in an emulator

The release was qualified in QEMU with the following profile. The table lists the recorded parameters. It is not a command line.

| Setting | Value |
| --- | --- |
| Machine | `pc-i440fx-11.1` |
| CPU | `qemu64-v1`, one vCPU |
| Acceleration | TCG, single-threaded |
| Memory | 512 MiB |
| Boot media | Read-only IDE CD-ROM at index 2 |
| Disk | Empty disposable IDE disk at index 0 |
| Network | None |
| Firmware | Pinned SeaBIOS and standard VGA ROMs |
| Shell stack | 128 KiB |

Real hardware, other CPUs and other emulators are outside the qualified boundary; see [compatibility](/compatibility/). Use the boot and disk configuration documented by your AROS distribution, then copy and launch the executable as described above. The SDK does not include an AROS system image.

## If nothing happens

The program returns code 20 silently when a start-up check fails. See [Troubleshooting](/troubleshooting/#the-program-returns-code-20-immediately).
