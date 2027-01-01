# Other programs and the restart

Native test of `aros::Program` and `aros::restart_machine`.

- `parent` starts this program again as `show`, `size` and `code`, and programs of AROS. It checks the arguments, the three streams, the return codes and the errors for a program that cannot run.
- `restart` restarts the machine. The start program for the native tests (`ami-rust-xtask native-run`) reports that the emulated machine did so.

The native matrix (`tools/native-matrix.mjs`) runs it on every platform; the expected output is in `tests/programs.json`.
