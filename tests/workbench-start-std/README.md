# Start from Workbench, with std

Native test of a program that Workbench starts. The program copies itself to a drawer, gives the copy an icon and opens it through `workbench.library`, as a double click does. The copy writes down its arguments, its path and its current directory, and the first program compares them.

The copy also prints, which opens a console window, and one of the starts ends with a panic.

The native matrix (`tools/native-matrix.mjs`) runs it on every platform; the expected output is in `tests/programs.json`.
