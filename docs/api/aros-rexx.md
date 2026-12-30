---
title: "aros-rexx: ARexx ports and scripts"
description: "Lets scripts and other programs control a program through an ARexx port, sends commands to other programs, and runs scripts, on rexxsyslib.library."
---

`aros-rexx` connects a program to ARexx. A `Host` is a public port under which scripts and other programs send it commands. A `Call` is a command to another program, or a script, whose answer arrives later. The crate is `no_std` with `alloc` and is the same on ABI-v1 and ABI-v11. The rules shared by every handle are in the [programming model](/api/); every item is listed in the [reference](/reference/aros_rexx/). It is available since 0.5.0.

| Item | Use |
| --- | --- |
| `Rexx::open(context)` | Opens `rexxsyslib.library`. |
| `Rexx::host(name)` → `Host` | Opens a public port. The name is turned into capitals. |
| `Host::next()` → `Command` | Takes the next command. |
| `Command::text`, `split`, `arguments`, `is_function` | What was sent. `split` separates the first word. |
| `Command::reply`, `reply_with`, `fail` | Answers it. |
| `Rexx::send(host, command)` → `Call` | Sends a command to another program. |
| `Rexx::script(command_line, address)` → `Call` | Runs a script file. |
| `Rexx::program(source, address)` → `Call` | Runs a script in memory. |
| `Call::answer`, `wait` → `Answer` | The return code, the secondary code and the result. |

```rust
use aros::Context;
use aros_rexx::{ERROR, Error, Rexx};

fn serve(context: &Context) -> Result<(), Error> {
    let rexx = Rexx::open(context)?;
    let mut host = rexx.host(b"EXAMPLE")?;
    let mut value = *b"0";
    loop {
        aros::wait_signals(context, host.signal_mask())?;
        while let Some(command) = host.next()? {
            match command.split() {
                (b"GET", b"") => command.reply_with(&value)?,
                (b"SET", &[digit]) => {
                    value = [digit];
                    command.reply()?;
                }
                (b"QUIT", _) => return command.reply(),
                _ => command.fail(ERROR, 0)?,
            }
        }
    }
}
```

A script reaches this program like this:

```text
/* ARexx */
ADDRESS EXAMPLE
OPTIONS RESULTS
'SET 7'
'GET'
SAY RESULT
'QUIT'
```

## Answers

The sender of a command waits until it is answered, so there is no way to forget one. A `Command` that is dropped without an answer fails with the return code 20, and commands that still wait in the port fail when the `Host` is dropped.

`reply_with` sends the result only if the sender asked for one. In a script that is so after `OPTIONS RESULTS`. For errors use 5 (`WARN`), 10 (`ERROR`) or 20 (`FAIL`).

## Running scripts

`script` and `program` need the ARexx interpreter. It is not part of every AROS installation; without it they return `Error::NoHost`. Ports and commands between programs work without it.

A script usually sends commands back to the program that started it. Pass the `Host` as `address`, and wait for both sides, because `Call::wait` would block the commands of the script:

```rust
use aros::Context;
use aros_rexx::{Answer, Error, Host, Rexx};

fn run_macro(context: &Context, rexx: &Rexx, host: &mut Host) -> Result<Answer, Error> {
    let mut call = rexx.script(b"PROGDIR:Rexx/Sort.rexx", Some(host))?;
    loop {
        if let Some(answer) = call.answer()? {
            return Ok(answer);
        }
        aros::wait_signals(context, host.signal_mask() | call.signal_mask())?;
        while let Some(command) = host.next()? {
            command.reply()?;
        }
    }
}
```

The output of `SAY` in such a script goes nowhere, because the program does not pass its own output on.

A command that was sent cannot be taken back. If a `Call` is dropped before the answer has arrived, the message stays with the other program, and its memory is not freed.
