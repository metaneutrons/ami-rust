/* One more relocatable link after the collector's. It puts every variable of the program into .data
   and .bss and reserves room for a copy of .data. native/entry.c uses the symbols to set the
   variables back when a resident program starts again. Rust leaves each variable in a section of its
   own, on x86-64 named .ldata.* and .lbss.*. A section with any other name stays as it is: the loader
   reads the kind of memory from some names. .text stays first: AROS starts a program at the beginning
   of its first section. The collector defines __eh_frame_start in .eh_frame. It is defined again
   here because the linker drops that section, symbol included, when a program has no frame data. */
SECTIONS
{
  .text 0 : { *(.text) }
  .eh_frame 0 : { __eh_frame_start = .; KEEP(*(.eh_frame)) . = .; }
  .data 0 : { ami_data_start = .; *(.data .data.* .ldata .ldata.* .gnu.linkonce.d.*) ami_data_end = .; }
  .bss 0 : { ami_bss_start = .; *(.bss .bss.* .lbss .lbss.* .gnu.linkonce.b.* COMMON LARGE_COMMON) ami_bss_end = .; }
  .ami.copy 0 (NOLOAD) : { ami_data_copy = .; . += SIZEOF(.data); }
}
