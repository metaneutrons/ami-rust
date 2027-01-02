# Start from Workbench

Native test of a program that Workbench starts. The program copies itself to a drawer, gives the copy an icon and opens it through `workbench.library`, as a double click does. The copy writes down its arguments, its path and its current directory, and the first program compares them.

It covers a program alone, a program with a file, and a file whose icon names the program.

The native matrix (`tools/native-matrix.mjs`) runs it on every platform; the expected output is in `tests/programs.json`.
