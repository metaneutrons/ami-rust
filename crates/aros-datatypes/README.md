# aros-datatypes

Loads files of any format that the system knows, on top of
`datatypes.library`. `DataTypes::picture` returns the pixels of a picture,
`DataTypes::sound` the samples of a sound and `DataTypes::text` the characters
of a text. `DataTypes::identify` tells what a file is, and
`DataTypes::save_picture` writes PNG, JPEG or BMP. The results are ordinary
Rust values and keep nothing open.

The crate is `no_std` with `alloc` and is the same on ABI-v1 and ABI-v11.
