# Clock of the guest

Sets the clock of AROS to a number of seconds since 1 January 1978 (`TR_SETSYSTIME` of `timer.device`) and reads it back.

QEMU gives the emulated PC a clock with the start time that a test asks for. The emulated Raspberry Pi has none, and the AROS command `Date` takes a year with two digits only. `tools/native-matrix.mjs` therefore builds this program and hands it to the start program (`--clock-program`), which runs it before a test with an `rtc` entry. It is also an application of its own in `tests/programs.json`.
