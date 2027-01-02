# The C interface of AROS

Native test of `aros_sys::ndk`. It calls functions of 17 libraries and reads structures that AROS fills in, so that a wrong vector, argument, result or offset shows. Among them are functions with nine to eleven arguments, which ABI-v11 passes on the stack.

The native matrix (`tools/native-matrix.mjs`) runs it on every platform; the expected output is in `tests/programs.json`.
