/* One more relocatable link after the collector's. It puts every variable of the program into .data
   and .bss and reserves room for a copy of .data. native/entry.c uses the symbols to set the
   variables back when a resident program starts again. Rust leaves each variable in a section of its
   own, on x86-64 named .ldata.* and .lbss.*. A section with any other name stays as it is: the loader
   reads the kind of memory from some names. .text stays first: AROS starts a program at the beginning
   of its first section. */
SECTIONS
{
  .text 0 : { *(.text) }
  .data 0 : { ami_data_start = .; *(.data .data.* .ldata .ldata.* .gnu.linkonce.d.*) ami_data_end = .; }
  .bss 0 : { ami_bss_start = .; *(.bss .bss.* .lbss .lbss.* .gnu.linkonce.b.* COMMON LARGE_COMMON) ami_bss_end = .; }
  .ami.copy 0 (NOLOAD) : { ami_data_copy = .; . += SIZEOF(.data); }
}
