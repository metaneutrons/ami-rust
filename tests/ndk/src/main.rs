//! Calls AROS through `aros_sys::ndk` and checks the results and the structures.
#![no_main]
#![no_std]

use core::{
    ffi::{CStr, c_void},
    mem,
    ptr::{null, null_mut},
};

use aros::{AppStatus, BytePath, Context, Library, Stdout};
use aros_sys::ndk::{self, *};

/// Notes the line of a check that fails.
macro_rules! check {
    ($context:expr, $good:ident, $check:expr) => {
        if !$check {
            $good = false;
            $context.diagnostic(b"check failed in line", line!().into());
        }
    };
}

/// A library that is open until the end of the program.
fn open<'a>(context: &'a Context, name: &str) -> Option<(Library<'a>, *mut ndk::Library)> {
    let library = Library::open(context, &BytePath::new(name.as_bytes()).ok()?, 0).ok()?;
    // SAFETY: the base is used only while the library is open.
    let base = unsafe { library.raw_base() }?.cast();
    Some((library, base))
}

fn s(text: &CStr) -> *const UBYTE {
    text.as_ptr().cast()
}

fn zeroed<T>() -> T {
    // SAFETY: used for C structures only, for which all bytes zero is a value.
    unsafe { mem::zeroed() }
}

/// # Safety
/// `text` must be a NUL-terminated string.
unsafe fn same(text: *const UBYTE, expected: &CStr) -> bool {
    !text.is_null() && unsafe { CStr::from_ptr(text.cast()) } == expected
}

fn exec_test(context: &Context) -> Option<bool> {
    let (_library, base) = open(context, "exec.library")?;
    unsafe {
        let task = exec::FindTask(base, null());
        let old = exec::SetTaskPri(base, task, -3);
        let mut good =
            (*task).tc_Node.ln_Pri == -3 && exec::SetTaskPri(base, task, old.into()) == -3;

        let mut list: List = zeroed();
        list.lh_Head = (&raw mut list.lh_Tail).cast();
        list.__bindgen_anon_1.lh_TailPred = (&raw mut list.lh_Head).cast();
        let mut nodes: [Node; 3] = zeroed();
        for (node, priority) in nodes.iter_mut().zip([-5, 7, 1]) {
            node.ln_Pri = priority;
        }
        let first = nodes.as_mut_ptr();
        for index in 0..3 {
            exec::Enqueue(base, &mut list, first.add(index));
        }
        check!(
            context,
            good,
            list.lh_Head == first.add(1) && (*list.lh_Head).ln_Succ == first.add(2)
        );
        check!(context, good, exec::RemTail(base, &mut list) == first);

        let port = exec::CreateMsgPort(base);
        let mut message: Message = zeroed();
        message.mn_Length = size_of::<Message>() as UWORD;
        exec::PutMsg(base, port, &mut message);
        check!(context, good, (*port).mp_SigTask.cast() == task);
        check!(
            context,
            good,
            exec::WaitPort(base, port) == &raw mut message
        );
        check!(
            context,
            good,
            exec::GetMsg(base, port) == &raw mut message && exec::GetMsg(base, port).is_null()
        );
        exec::DeleteMsgPort(base, port);

        let mut semaphore: SignalSemaphore = zeroed();
        exec::InitSemaphore(base, &mut semaphore);
        check!(
            context,
            good,
            exec::AttemptSemaphore(base, &mut semaphore) != 0 && semaphore.ss_NestCount == 1
        );
        exec::ReleaseSemaphore(base, &mut semaphore);

        let memory = exec::AllocVec(base, 4096, MEMF_PUBLIC | MEMF_CLEAR).cast::<u64>();
        check!(
            context,
            good,
            !memory.is_null() && (0..512).all(|index| *memory.add(index) == 0)
        );
        exec::FreeVec(base, memory.cast());
        Some(good)
    }
}

fn dos_test(context: &Context) -> Option<bool> {
    let (_library, base) = open(context, "dos.library")?;
    unsafe {
        // Not in RAM: itself, because Wanderer then writes into the debug output.
        let name = c"T:ndk test";
        let file = dos::Open(base, s(name), MODE_NEWFILE as LONG);
        let mut good = true;
        check!(
            context,
            good,
            dos::Write(base, file, c"12345".as_ptr().cast(), 5) == 5
        );
        check!(context, good, dos::Close(base, file) != 0);

        let info = dos::AllocDosObject(base, DOS_FIB, null_mut()).cast::<FileInfoBlock>();
        let lock = dos::Lock(base, s(name), ACCESS_READ as LONG);
        check!(context, good, dos::Examine(base, lock, info) != 0);
        check!(context, good, (*info).fib_DirEntryType < 0);
        let mut path = [0; 64];
        check!(
            context,
            good,
            dos::NameFromLock(base, lock, path.as_mut_ptr(), 64) != 0
        );
        check!(context, good, same(path.as_ptr(), c"RAM Disk:T/ndk test"));
        let mut disk: InfoData = zeroed();
        check!(
            context,
            good,
            dos::Info(base, lock, &mut disk) != 0 && disk.id_BytesPerBlock > 0
        );
        dos::UnLock(base, lock);
        dos::FreeDosObject(base, DOS_FIB, info.cast());

        let mut anchor: AnchorPath = zeroed();
        check!(
            context,
            good,
            dos::MatchFirst(base, s(c"T:ndk#?"), &mut anchor) == 0
        );
        let found = &raw const anchor.ap_Info.fib_FileName;
        check!(context, good, same(found.cast(), c"ndk test"));
        check!(
            context,
            good,
            dos::MatchNext(base, &mut anchor) == ERROR_NO_MORE_ENTRIES as LONG
        );
        dos::MatchEnd(base, &mut anchor);
        check!(
            context,
            good,
            dos::DeleteFile(base, s(name)) != 0 && dos::DeleteFile(base, s(name)) == 0
        );
        check!(
            context,
            good,
            dos::IoErr(base) == ERROR_OBJECT_NOT_FOUND as SIPTR
        );

        let mut date: DateTime = zeroed();
        let mut text = *b"02-Jan-27\0";
        date.dat_Format = FORMAT_DOS as UBYTE;
        date.dat_StrDate = text.as_mut_ptr();
        check!(
            context,
            good,
            dos::StrToDate(base, &mut date) != 0 && date.dat_Stamp.ds_Days == 17898
        );
        Some(good)
    }
}

fn utility_test(context: &Context) -> Option<bool> {
    unsafe extern "C" fn add(hook: *mut Hook, object: APTR, message: APTR) -> IPTR {
        let data = unsafe { (*hook).h_Data } as IPTR;
        (data + object as usize as IPTR) * message as usize as IPTR
    }
    let (_library, base) = open(context, "utility.library")?;
    unsafe {
        let mut clock: ClockData = zeroed();
        utility::Amiga2Date(base, 86_400 * 59 + 3_661, &mut clock);
        let mut good = true;
        check!(
            context,
            good,
            (clock.year, clock.month, clock.mday) == (1978, 3, 1)
        );
        check!(
            context,
            good,
            (clock.hour, clock.min, clock.sec) == (1, 1, 1)
        );
        check!(
            context,
            good,
            utility::Date2Amiga(base, &mut clock) == 86_400 * 59 + 3_661
        );
        check!(
            context,
            good,
            utility::Stricmp(base, s(c"abc"), s(c"ABX")) < 0
        );
        check!(context, good, utility::SMult32(base, -7, 6) == -42);
        let mut hook: Hook = zeroed();
        hook.h_Entry = add as *const () as APTR;
        hook.h_Data = 40 as APTR;
        check!(
            context,
            good,
            utility::CallHookPkt(base, &mut hook, 2 as APTR, 3 as APTR) == 126
        );
        let tags = [
            (WA_Left, 11),
            (TAG_IGNORE, 0),
            (WA_Width, 222),
            (TAG_DONE, 0),
        ];
        let tags = tags.map(|(ti_Tag, ti_Data)| ndk::TagItem { ti_Tag, ti_Data });
        check!(
            context,
            good,
            utility::GetTagData(base, WA_Width, 5, tags.as_ptr()) == 222
        );
        check!(
            context,
            good,
            utility::GetTagData(base, WA_Height, 5, tags.as_ptr()) == 5
        );
        Some(good)
    }
}

fn graphics_test(context: &Context) -> Option<bool> {
    let (_library, base) = open(context, "graphics.library")?;
    let (_layers, layers_base) = open(context, "layers.library")?;
    unsafe {
        let bitmap = graphics::AllocBitMap(base, 64, 48, 8, BMF_CLEAR, null_mut());
        let other = graphics::AllocBitMap(base, 64, 48, 8, BMF_CLEAR, null_mut());
        let mut good = true;
        check!(context, good, !bitmap.is_null() && !other.is_null());
        check!(
            context,
            good,
            graphics::GetBitMapAttr(base, bitmap, BMA_HEIGHT) == 48
        );
        let mut port: RastPort = zeroed();
        graphics::InitRastPort(base, &mut port);
        port.BitMap = bitmap;
        graphics::SetAPen(base, &mut port, 5);
        check!(context, good, port.FgPen == 5);
        graphics::RectFill(base, &mut port, 10, 11, 20, 21);
        check!(
            context,
            good,
            graphics::ReadPixel(base, &mut port, 10, 21) == 5
        );
        check!(
            context,
            good,
            graphics::ReadPixel(base, &mut port, 9, 21) == 0
        );
        graphics::Move(base, &mut port, 30, 31);
        check!(context, good, (port.cp_x, port.cp_y) == (30, 31));

        // Eleven and nine arguments. Each of the last ones matters for the result.
        check!(
            context,
            good,
            graphics::BltBitMap(
                base,
                bitmap,
                10,
                11,
                other,
                40,
                30,
                5,
                6,
                0xc0,
                0xff,
                null_mut(),
            ) > 0
        );
        let mut target: RastPort = zeroed();
        graphics::InitRastPort(base, &mut target);
        target.BitMap = other;
        check!(
            context,
            good,
            graphics::ReadPixel(base, &mut target, 44, 35) == 5
        );
        check!(
            context,
            good,
            graphics::ReadPixel(base, &mut target, 45, 35) == 0
        );
        graphics::ClipBlit(base, &mut port, 10, 11, &mut target, 1, 2, 3, 4, 0xc0);
        check!(
            context,
            good,
            graphics::ReadPixel(base, &mut target, 3, 5) == 5
        );
        check!(
            context,
            good,
            graphics::ReadPixel(base, &mut target, 4, 5) == 0
        );

        let info = layers::NewLayerInfo(layers_base);
        let flags = LAYERSIMPLE as LONG;
        let layer =
            layers::CreateUpfrontLayer(layers_base, info, other, 4, 5, 33, 24, flags, null_mut());
        check!(
            context,
            good,
            !layer.is_null() && (*layer).bounds.MaxX == 33 && (*layer).Width == 30
        );
        check!(context, good, (*(*layer).rp).BitMap == other);
        check!(
            context,
            good,
            layers::DeleteLayer(layers_base, 0, layer) != 0
        );
        layers::DisposeLayerInfo(layers_base, info);
        graphics::FreeBitMap(base, other);
        graphics::FreeBitMap(base, bitmap);
        Some(good)
    }
}

fn intuition_test(context: &Context) -> Option<bool> {
    let (_library, base) = open(context, "intuition.library")?;
    let (_graphics, graphics_base) = open(context, "graphics.library")?;
    let (_gadtools, gadtools_base) = open(context, "gadtools.library")?;
    let (_cyber, cyber_base) = open(context, "cybergraphics.library")?;
    unsafe {
        let screen = intuition::LockPubScreen(base, null());
        let mut good = true;
        check!(
            context,
            good,
            !screen.is_null() && (*screen).Width >= 640 && (*screen).Height >= 480
        );
        let pens = intuition::GetScreenDrawInfo(base, screen);
        check!(
            context,
            good,
            (*pens).dri_Version >= 2 && !(*pens).dri_Font.is_null()
        );
        intuition::FreeScreenDrawInfo(base, screen, pens);

        let tags = [
            (WA_Left, 50),
            (WA_Top, 60),
            (WA_InnerWidth, 200),
            (WA_InnerHeight, 100),
            (WA_Title, c"ndk".as_ptr() as IPTR),
            (WA_IDCMP, IDCMP_CLOSEWINDOW as IPTR),
            (
                WA_Flags,
                (WFLG_CLOSEGADGET | WFLG_DRAGBAR | WFLG_ACTIVATE) as IPTR,
            ),
            (TAG_DONE, 0),
        ];
        let mut tags = tags.map(|(ti_Tag, ti_Data)| ndk::TagItem { ti_Tag, ti_Data });
        let window = intuition::OpenWindowTagList(base, null_mut(), tags.as_mut_ptr());
        if window.is_null() {
            return None;
        }
        check!(
            context,
            good,
            ((*window).LeftEdge, (*window).TopEdge) == (50, 60)
        );
        let borders = WORD::from((*window).BorderLeft) + WORD::from((*window).BorderRight);
        check!(
            context,
            good,
            (*window).Width - borders == 200 && (*window).WScreen == screen
        );
        check!(context, good, same((*window).Title, c"ndk"));

        let port = (*window).RPort;
        let (x, y) = (
            UWORD::from((*window).BorderLeft as u8) + 5,
            UWORD::from((*window).BorderTop as u8) + 5,
        );
        let pixels = [0xff12_3456u32.to_be(); 64];
        let format = RECTFMT_ARGB as UBYTE;
        // Ten arguments.
        let count = cybergraphics::WritePixelArray(
            cyber_base,
            pixels.as_ptr() as APTR,
            0,
            0,
            32,
            port,
            x,
            y,
            8,
            8,
            format,
        );
        let color = cybergraphics::ReadRGBPixel(cyber_base, port, x + 7, y + 7);
        // A screen of 15 bits keeps five bits of each color.
        check!(context, good, count == 64 && color & 0xf8_f8f8 == 0x10_3050);

        let visual = gadtools::GetVisualInfoA(gadtools_base, screen, null_mut());
        let mut gadgets = null_mut();
        let last = gadtools::CreateContext(gadtools_base, &mut gadgets);
        let mut new: NewGadget = zeroed();
        (new.ng_LeftEdge, new.ng_TopEdge, new.ng_Width, new.ng_Height) = (20, 40, 80, 20);
        new.ng_GadgetText = s(c"Button").cast_mut().cast();
        new.ng_GadgetID = 77;
        new.ng_VisualInfo = visual;
        let gadget =
            gadtools::CreateGadgetA(gadtools_base, BUTTON_KIND, last, &mut new, null_mut());
        check!(
            context,
            good,
            !gadget.is_null() && (*gadget).GadgetID == 77 && (*gadget).Width == 80
        );
        intuition::AddGList(base, window, gadgets, !0, -1, null_mut());
        intuition::RefreshGList(base, gadgets, window, null_mut(), -1);
        gadtools::GT_RefreshWindow(gadtools_base, window, null_mut());
        graphics::WaitTOF(graphics_base);
        intuition::RemoveGList(base, window, gadgets, -1);
        gadtools::FreeGadgets(gadtools_base, gadgets);
        gadtools::FreeVisualInfo(gadtools_base, visual);
        intuition::CloseWindow(base, window);
        intuition::UnlockPubScreen(base, null_mut(), screen);
        Some(good)
    }
}

fn other_test(context: &Context) -> Option<bool> {
    let (_keymap, keymap_base) = open(context, "keymap.library")?;
    let (_commodities, commodities_base) = open(context, "commodities.library")?;
    let (_iffparse, iffparse_base) = open(context, "iffparse.library")?;
    let (_locale, locale_base) = open(context, "locale.library")?;
    let (_rexx, rexx_base) = open(context, "rexxsyslib.library")?;
    let (_icon, icon_base) = open(context, "icon.library")?;
    let (_datatypes, datatypes_base) = open(context, "datatypes.library")?;
    let (_expansion, expansion_base) = open(context, "expansion.library")?;
    let (_mui, mui_base) = open(context, "muimaster.library")?;
    unsafe {
        let mut keys = [0u8; 8];
        let count = keymap::MapANSI(
            keymap_base,
            s(c"A").cast_mut(),
            1,
            keys.as_mut_ptr(),
            4,
            null_mut(),
        );
        let mut good = true;
        check!(context, good, count == 1 && keys[0] == 0x20);

        let mut expression: InputXpression = zeroed();
        expression.ix_Version = IX_VERSION as UBYTE;
        check!(
            context,
            good,
            commodities::ParseIX(commodities_base, s(c"control f1"), &mut expression) == 0
        );
        good &=
            expression.ix_Code == 0x50 && expression.ix_Qualifier == IEQUALIFIER_CONTROL as UWORD;

        let iff = iffparse::AllocIFF(iffparse_base);
        check!(context, good, !iff.is_null() && (*iff).iff_Depth == 0);
        check!(
            context,
            good,
            iffparse::GoodID(iffparse_base, LONG::from_be_bytes(*b"ILBM")) != 0
        );
        check!(
            context,
            good,
            iffparse::GoodID(iffparse_base, LONG::from_be_bytes(*b"\x01\x02\x03\x04")) == 0
        );
        iffparse::FreeIFF(iffparse_base, iff);

        let here = locale::OpenLocale(locale_base, null());
        check!(
            context,
            good,
            !(*here).loc_LanguageName.is_null() && !(*here).loc_DecimalPoint.is_null()
        );
        check!(
            context,
            good,
            locale::ConvToUpper(locale_base, here, b'q'.into()) == b'Q'.into()
        );
        locale::CloseLocale(locale_base, here);

        let text = rexxsyslib::CreateArgstring(rexx_base, s(c"argument"), 8);
        check!(
            context,
            good,
            rexxsyslib::LengthArgstring(rexx_base, text) == 8 && same(text, c"argument")
        );
        rexxsyslib::DeleteArgstring(rexx_base, text);

        let object = icon::GetDefDiskObject(icon_base, WBPROJECT as LONG);
        check!(
            context,
            good,
            !object.is_null() && (*object).do_Type == WBPROJECT as UBYTE
        );
        check!(context, good, (*object).do_Magic == WB_DISKMAGIC as UWORD);
        icon::FreeDiskObject(icon_base, object);

        let lock = {
            let (_dos, dos_base) = open(context, "dos.library")?;
            dos::Lock(dos_base, s(c"S:Startup-Sequence"), ACCESS_READ as LONG)
        };
        let kind = datatypes::ObtainDataTypeA(datatypes_base, DTST_FILE, lock, null_mut());
        check!(
            context,
            good,
            !kind.is_null()
                && (*(*kind).dtn_Header).dth_GroupID == LONG::from_be_bytes(*b"text") as ULONG
        );
        datatypes::ReleaseDataType(datatypes_base, kind);
        {
            let (_dos, dos_base) = open(context, "dos.library")?;
            dos::UnLock(dos_base, lock);
        }

        let configuration = expansion::AllocConfigDev(expansion_base);
        check!(context, good, !configuration.is_null());
        expansion::FreeConfigDev(expansion_base, configuration);

        let text = muimaster::MUI_NewObjectA(mui_base, MUIC_Text.as_ptr(), null_mut());
        check!(context, good, !text.is_null());
        muimaster::MUI_DisposeObject(mui_base, text);
        let _: *const c_void = text.cast();
        Some(good)
    }
}

fn application(context: &Context) -> AppStatus {
    let tests: [(&[u8], fn(&Context) -> Option<bool>); 6] = [
        (b"exec", exec_test),
        (b"dos", dos_test),
        (b"utility", utility_test),
        (b"graphics", graphics_test),
        (b"intuition", intuition_test),
        (b"others", other_test),
    ];
    let mut status = AppStatus::Success;
    for (name, test) in tests {
        let end: &[u8] = match test(context) {
            Some(true) => b": ok\n",
            Some(false) => b": FAIL\n",
            None => b": FAIL, no library\n",
        };
        if end != b": ok\n" {
            status = AppStatus::Error;
        }
        let Ok(mut out) = Stdout::new(context) else {
            return AppStatus::Fatal;
        };
        for part in [b"RESULT ", name, end] {
            if out.write_all(part).is_err() {
                return AppStatus::Fatal;
            }
        }
    }
    status
}

aros::entry!(application, alloc);
