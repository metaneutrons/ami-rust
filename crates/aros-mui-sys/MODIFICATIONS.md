# AROS-derived MUI interface modifications

Original Code: the AROS Development Team's native ABI declarations in
`compiler/include/exec/libraries.h`, `utility/tagitem.h`,
`clib/muimaster_protos.h`, `inline/muimaster.h` and `aros/x86_64/cpu.h` at the
pinned AROS commit `ffe26671f127fddef6e1b47122d8489c082bc54f`.
The generated public MUI surface additionally derives from the public
muimaster header closure rooted at `workbench/libs/muimaster/mui.h` at that
commit and the corresponding Deadwood AROS commit stated below.
Their complete original source and notices are provided in the accompanying
AROS source archive under the AROS Public License 1.1.

2026-10-29: Fabian Schmieder's ami-rust implementation translated the selected
64-bit `TagItem` layout, MUI constants and muimaster library-vector signatures
into Rust declarations. It added explicit unsafe contracts and limited the
initial vector surface to object creation, object disposal and MUI error state.

2026-10-29: The implementation split x86-64 calls into explicit ABI-v1 and
ABI-v11 backends. The ABI-v11 call sequence follows the unmodified
`Development/include/aros/x86_64/libcall.h` delivered by Deadwood's AROS
ABIv11 2026.09 SDK at release commit
`fbc242c1046cffb5e5827a4626ee62bdd45664e9`, which places the library base in
`r12`. At that stage no ABI-v11 runtime qualification was claimed by the source
translation alone.

2026-10-29: the M3 implementation generated the complete public raw MUI class,
identifier, value and message surface for both pins, expanded the reviewed
non-variadic muimaster vector set, preserved x86-64 `STACKED` field alignment,
and added the explicit ABI-v11 seventh-stack-argument adapter. Independent C
layout comparison and native ABI1 and ABI11 execution are recorded in
`docs/m3-qualification.md`.

2026-12-23: the ABI-v1 source moved from AROS-NX commit
`e0d5e367d15cc7da4ebac8f9db17868756c79569` to the upstream AROS commit
`f3d8ad15e59aafa4ded4392f4ce1ee62bb149dea`. The regenerated ABI-v1 surface adds the `Levelmeter` and `Text`
identifiers and `MUIM_BoopsiQuery` of that commit; the ABI-v11 surface is
unchanged.

2026-12-29: the ABI-v1 source moved to the upstream AROS commit named above.
The regenerated ABI-v1 surface adds `MUIA_List_SortColumn`,
`MUIA_List_TitleClick`, `MUIA_String_InactiveContents` and
`MUIA_String_Placeholder`; the ABI-v11 surface is unchanged.

Covered Code and its modifications remain subject to AROS Public License 1.1;
original ami-rust additions also have the owner-selected MIT OR Apache-2.0
grant where that does not relicense or restrict AROS Covered Code.
