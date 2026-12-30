# aros-rexx

ARexx for the selected AROS ABI profile, on top of `rexxsyslib.library`.
`Rexx::host` opens a public port, so scripts and other programs can control the
program with commands. `Host::next` takes a command, and `Command::reply`,
`reply_with` or `fail` answers it. `Rexx::send` sends a command to another
program, and `Rexx::script` and `Rexx::program` run an ARexx script. The answer
arrives in a `Call`, which can be waited for together with other signals.

A command that is dropped without an answer fails, so no sender waits forever.

The crate is `no_std` with `alloc` and is the same on ABI-v1 and ABI-v11.
