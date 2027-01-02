# aros-iff

Reads and writes IFF files, the container of ILBM pictures, 8SVX sounds and the
preferences files of AROS. `Group::parse` walks through forms, lists, catalogs
and shared properties, and `Writer` builds them.

The crate is `no_std` with `alloc`, works on bytes in memory and calls no system
library, so a build tool on another system can use it too.
