# Resident program

Native test of a program that stays in memory (`Resident`) and is started from there again and again. The shell then uses one copy of its variables for all runs, so the start-up code has to set them back (`tooling/crates/aros-native-build/native/entry.c`).

- `run WORDS…` changes variables of every kind (zero, not zero, with pointers, on the heap, per thread) and says whether they had the values of the file before. It also uses what `std` keeps for the whole run.
- `exit`, `abort` and `panic` end the program in the other ways. The start after them must be as clean as any.
- `hold` runs for four seconds. A start in that time must be refused with a message and must not disturb it.

Like the other `std` programs it is not a workspace member. The native matrix (`tools/native-matrix.mjs`) runs it on every platform; the shell lines and the expected output are in `tests/programs.json`.
