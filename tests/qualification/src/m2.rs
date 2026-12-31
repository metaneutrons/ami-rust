//! Directory, variable, current-directory and argument-template cases.

use alloc::{format, string::String, vec::Vec};
use core::mem;

use aros::{
    ArgsError, BytePath, Context, DateStamp, Dir, ErrorKind, File, FileMode, ItemKind,
    MAX_COMMENT_BYTES, SeekFrom, Template, VarScope, create_dir, current_dir, delete, delete_var,
    flush_volume, metadata, rename, set_comment, set_current_dir, set_modified, set_protection,
    set_var, var, volume_info,
};

use super::{byte_path, expect_error, report_error, same_resources};

const ERROR_OBJECT_NOT_FOUND: i64 = 205;
const ERROR_OBJECT_WRONG_TYPE: i64 = 212;
const ERROR_DIRECTORY_NOT_EMPTY: i64 = 216;

fn expect_native(context: &Context, result: Result<impl Sized, aros::Error>, native: i64) -> bool {
    match result {
        Err(error) => {
            report_error(context, error);
            error.kind == ErrorKind::Native && error.native == native
        }
        Ok(_) => false,
    }
}

fn write_file(context: &Context, path: &BytePath, bytes: &[u8]) -> bool {
    let Ok(mut file) = File::open(context, path, FileMode::CreateTruncate) else {
        return false;
    };
    file.write_all(bytes).is_ok() && file.close().is_ok()
}

fn exists(context: &Context, path: &BytePath) -> bool {
    metadata(context, path).is_ok()
}

fn cleanup_tree(context: &Context) {
    for name in [
        &b"RAM:m2dir/sub/c.txt"[..],
        b"RAM:m2dir/sub",
        b"RAM:m2dir/a.txt",
        b"RAM:m2dir/b.bin",
        b"RAM:m2dir/c.txt",
        // Left by `env_cases`, which ends with its current directory in the tree.
        b"RAM:m2dir/file.txt",
        b"RAM:m2dir",
    ] {
        if let Some(path) = byte_path(name) {
            let _ = delete(context, &path);
        }
    }
    for index in 0..30 {
        let text = format!("RAM:m2many/f{index}");
        if let Some(path) = byte_path(text.as_bytes()) {
            let _ = delete(context, &path);
        }
    }
    if let Some(path) = byte_path(b"RAM:m2many") {
        let _ = delete(context, &path);
    }
}

/// Protection bits, comment and date of an entry, and size, state and flush of a volume.
pub fn attribute_cases(context: &Context) -> bool {
    let baseline = context.statistics();
    let ok = attribute_body(context);
    if let Some(path) = byte_path(b"RAM:m2attr") {
        let _ = delete(context, &path);
    }
    ok && same_resources(baseline, context.statistics())
}

fn attribute_body(context: &Context) -> bool {
    let (Some(file), Some(missing), Some(ram), Some(cd), Some(program)) = (
        byte_path(b"RAM:m2attr"),
        byte_path(b"RAM:m2attr-missing"),
        byte_path(b"RAM:"),
        byte_path(b"NATIVERUN:"),
        byte_path(b"NATIVERUN:prog"),
    ) else {
        return false;
    };
    if !write_file(context, &file, b"hello") {
        return false;
    }
    let step = |number: u64, ok: bool| {
        if !ok {
            context.diagnostic(b"qualification-attribute-failed", number);
        }
        ok
    };

    // All bits are replaced: script and pure set and delete denied, then none.
    let mut ok = true;
    for bits in [0x61u32, 0x40, 0] {
        ok &= step(
            1,
            set_protection(context, &file, bits).is_ok()
                && metadata(context, &file).map(|entry| entry.protection()) == Ok(bits),
        );
    }

    // A comment of every admitted length class, one byte too many, a NUL byte, and none.
    let longest = [b'c'; MAX_COMMENT_BYTES];
    for comment in [&b"nxpk 1.0"[..], b"\xe4\xff", &longest, b""] {
        ok &= step(
            2,
            set_comment(context, &file, comment).is_ok()
                && metadata(context, &file).is_ok_and(|entry| entry.comment() == comment),
        );
    }
    ok &= step(
        3,
        expect_error(
            context,
            set_comment(context, &file, &[b'c'; MAX_COMMENT_BYTES + 1]),
            ErrorKind::Limit,
        ) && expect_error(
            context,
            set_comment(context, &file, b"a\0b"),
            ErrorKind::Input,
        ),
    );

    // The date comes back as it was set; values DOS cannot store are refused.
    let date = |days, minutes, ticks| DateStamp {
        days,
        minutes,
        ticks,
    };
    for value in [
        date(0, 0, 0),
        date(10_000, 754, 1_500),
        date(17_897, 1_439, 2_950),
    ] {
        ok &= step(
            4,
            set_modified(context, &file, value).is_ok()
                && metadata(context, &file).map(|entry| entry.modified()) == Ok(value),
        );
    }
    for value in [
        date(-1, 0, 0),
        date(0, -1, 0),
        date(0, 1_440, 0),
        date(0, 0, -1),
        date(0, 0, 3_000),
    ] {
        ok &= step(
            5,
            expect_error(
                context,
                set_modified(context, &file, value),
                ErrorKind::Input,
            ),
        );
    }
    // None of this touched the content.
    ok &= step(
        6,
        metadata(context, &file).is_ok_and(|entry| entry.size() == 5 && entry.is_file()),
    );

    // The DOS error of a missing entry reaches the caller from each function.
    ok &= step(
        7,
        expect_native(
            context,
            set_protection(context, &missing, 0),
            ERROR_OBJECT_NOT_FOUND,
        ) && expect_native(
            context,
            set_comment(context, &missing, b"x"),
            ERROR_OBJECT_NOT_FOUND,
        ) && expect_native(
            context,
            set_modified(context, &missing, date(1, 1, 1)),
            ERROR_OBJECT_NOT_FOUND,
        ) && expect_native(
            context,
            volume_info(context, &missing),
            ERROR_OBJECT_NOT_FOUND,
        ) && expect_native(
            context,
            flush_volume(context, &missing),
            ERROR_OBJECT_NOT_FOUND,
        ),
    );
    // A CD refuses every change.
    ok &= step(
        8,
        expect_error(
            context,
            set_protection(context, &program, 0),
            ErrorKind::Native,
        ) && expect_error(
            context,
            set_comment(context, &program, b"x"),
            ErrorKind::Native,
        ) && expect_error(
            context,
            set_modified(context, &program, date(1, 1, 1)),
            ErrorKind::Native,
        ),
    );

    // The delivery volume is write-protected, the RAM disk is not. On x86-64 the former is a CD, which is
    // full and has blocks of 2 KiB.
    match (volume_info(context, &cd), volume_info(context, &ram)) {
        (Ok(cd), Ok(ram)) => {
            for (name, volume) in [
                (&b"qualification-volume-cd"[..], cd),
                (b"qualification-volume-ram", ram),
            ] {
                context.diagnostic(name, volume.blocks());
                context.diagnostic(name, volume.blocks_used());
                context.diagnostic(name, u64::from(volume.bytes_per_block()));
                context.diagnostic(name, volume.state() as u64);
                context.diagnostic(name, u64::from(volume.disk_type() as u32));
            }
            ok &= step(
                9,
                cd.is_write_protected()
                    && cd.blocks() > 0
                    && cd.bytes_per_block() > 0
                    && (cfg!(target_arch = "aarch64")
                        || (cd.bytes_per_block() == 2_048 && cd.free_bytes() == 0))
                    && !ram.is_write_protected()
                    && ram.bytes_per_block() > 0,
            );
        }
        _ => ok = step(9, false),
    }
    ok &= step(10, flush_volume(context, &file).is_ok());
    ok
}

/// Directory iteration, entry information, create, delete and rename.
pub fn fs_cases(context: &Context) -> bool {
    cleanup_tree(context);
    let baseline = context.statistics();
    let ok = fs_body(context);
    cleanup_tree(context);
    ok && same_resources(baseline, context.statistics())
}

fn fs_body(context: &Context) -> bool {
    let (Some(dir), Some(sub), Some(a), Some(b), Some(c), Some(sub_c), Some(missing)) = (
        byte_path(b"RAM:m2dir"),
        byte_path(b"RAM:m2dir/sub"),
        byte_path(b"RAM:m2dir/a.txt"),
        byte_path(b"RAM:m2dir/b.bin"),
        byte_path(b"RAM:m2dir/c.txt"),
        byte_path(b"RAM:m2dir/sub/c.txt"),
        byte_path(b"RAM:m2dir/nothing"),
    ) else {
        return false;
    };
    if create_dir(context, &dir).is_err()
        || create_dir(context, &sub).is_err()
        || !write_file(context, &a, b"hello")
        || !write_file(context, &b, b"")
    {
        return false;
    }
    // Creating over an existing entry is refused natively.
    if !expect_error(context, create_dir(context, &dir), ErrorKind::Native) {
        return false;
    }

    // Iteration yields every entry once, with kind and size.
    let mut seen: Vec<(Vec<u8>, bool, u64)> = Vec::new();
    let Ok(listing) = Dir::open(context, &dir) else {
        return false;
    };
    for entry in listing {
        match entry {
            Ok(entry) => seen.push((entry.name().to_vec(), entry.is_dir(), entry.size())),
            Err(error) => {
                report_error(context, error);
                return false;
            }
        }
    }
    seen.sort();
    let expected: [(&[u8], bool, u64); 3] = [
        (b"a.txt", false, 5),
        (b"b.bin", false, 0),
        (b"sub", true, 0),
    ];
    if seen.len() != expected.len()
        || seen
            .iter()
            .zip(expected)
            .any(|((n, d, s), (en, ed, es))| n != en || *d != ed || *s != es)
    {
        context.diagnostic(b"qualification-fs-listing", seen.len() as u64);
        return false;
    }

    // Entry information of a file, a directory and a volume root.
    let Ok(info) = metadata(context, &a) else {
        return false;
    };
    if !info.is_file() || info.is_dir() || info.name() != b"a.txt" || info.size() != 5 {
        return false;
    }
    if info.protection() & 0xf != 0 || info.modified().days <= 0 {
        context.diagnostic(b"qualification-fs-protection", u64::from(info.protection()));
        return false;
    }
    match metadata(context, &sub) {
        Ok(entry) if entry.is_dir() && !entry.is_file() && entry.name() == b"sub" => {}
        _ => return false,
    }
    match byte_path(b"RAM:").map(|root| metadata(context, &root)) {
        Some(Ok(root)) if root.is_dir() => {}
        _ => return false,
    }
    if !expect_native(context, metadata(context, &missing), ERROR_OBJECT_NOT_FOUND)
        || !expect_native(
            context,
            Dir::open(context, &missing),
            ERROR_OBJECT_NOT_FOUND,
        )
        || !expect_native(context, Dir::open(context, &a), ERROR_OBJECT_WRONG_TYPE)
    {
        return false;
    }

    // Rename within a directory and move into another.
    if rename(context, &a, &c).is_err()
        || exists(context, &a)
        || metadata(context, &c).map(|entry| entry.size()) != Ok(5)
        || rename(context, &c, &sub_c).is_err()
        || exists(context, &c)
        || !exists(context, &sub_c)
        || !expect_native(context, rename(context, &a, &c), ERROR_OBJECT_NOT_FOUND)
    {
        return false;
    }

    // Delete: a non-empty directory is refused, then files, then directories.
    if !expect_native(context, delete(context, &sub), ERROR_DIRECTORY_NOT_EMPTY)
        || delete(context, &sub_c).is_err()
        || delete(context, &sub).is_err()
        || delete(context, &b).is_err()
        || delete(context, &dir).is_err()
        || !expect_native(context, delete(context, &dir), ERROR_OBJECT_NOT_FOUND)
    {
        return false;
    }

    // Many entries, and a directory dropped part way releases its lock.
    let Some(many) = byte_path(b"RAM:m2many") else {
        return false;
    };
    if create_dir(context, &many).is_err() {
        return false;
    }
    for index in 0..30 {
        let text = format!("RAM:m2many/f{index}");
        let Some(path) = byte_path(text.as_bytes()) else {
            return false;
        };
        if !write_file(context, &path, &[index as u8]) {
            return false;
        }
    }
    let Ok(listing) = Dir::open(context, &many) else {
        return false;
    };
    let count = listing.filter(|entry| entry.is_ok()).count();
    let before = context.statistics();
    let Ok(mut partial) = Dir::open(context, &many) else {
        return false;
    };
    if context.statistics().directories != before.directories + 1
        || partial.next_entry().ok().flatten().is_none()
    {
        return false;
    }
    drop(partial);
    if context.statistics().directories != before.directories {
        return false;
    }
    count == 30
}

/// Leaves a directory handle and a changed current directory to the native
/// end-of-run cleanup; the exit ledgers and the next program's current
/// directory (`cwd-check`) prove that every lock came back.
pub fn fs_forgotten_cases(context: &Context) -> bool {
    let Some(root) = byte_path(b"RAM:") else {
        return false;
    };
    let Some(dir) = byte_path(b"RAM:m2dir") else {
        return false;
    };
    let _ = create_dir(context, &dir);
    let baseline = context.statistics();
    let Ok(listing) = Dir::open(context, &root) else {
        return false;
    };
    let ok = set_current_dir(context, &dir).is_ok()
        && context.statistics().directories == baseline.directories + 1;
    mem::forget(listing);
    ok
}

/// Passes when the current directory is a volume root, which it is again when
/// the previous program restored what it changed.
pub fn cwd_check(context: &Context) -> bool {
    let mut buffer = [0u8; 256];
    match current_dir(context, &mut buffer) {
        Ok(length) => {
            context.diagnostic(b"qualification-cwd-length", length as u64);
            length > 0 && buffer[length - 1] == b':'
        }
        Err(error) => {
            report_error(context, error);
            false
        }
    }
}

fn name(context: &Context, bytes: &[u8]) -> Option<BytePath> {
    let path = byte_path(bytes);
    if path.is_none() {
        context.diagnostic(b"qualification-bad-name", 0);
    }
    path
}

/// Local and global variables and the current directory.
pub fn env_cases(context: &Context) -> bool {
    let baseline = context.statistics();
    let (Some(local), Some(global), Some(empty)) = (
        name(context, b"ami-m2-local"),
        name(context, b"ami-m2-global"),
        name(context, b"ami-m2-empty"),
    ) else {
        return false;
    };
    let mut buffer = [0u8; 64];

    // Local variable: set, read in both scopes it is visible in, not global.
    if set_var(context, &local, b"value1", VarScope::Local).is_err()
        || var(context, &local, &mut buffer, VarScope::Local) != Ok(6)
        || &buffer[..6] != b"value1"
        || var(context, &local, &mut buffer, VarScope::Any) != Ok(6)
        || !expect_native(
            context,
            var(context, &local, &mut buffer, VarScope::Global),
            ERROR_OBJECT_NOT_FOUND,
        )
    {
        return false;
    }
    // A value that does not fit is an error, not a silent truncation; a value
    // with a newline is kept whole.
    let mut small = [0u8; 3];
    if !expect_native(
        context,
        var(context, &local, &mut small, VarScope::Local),
        303,
    ) || var(context, &local, &mut [0u8; 7], VarScope::Local) != Ok(6)
        || set_var(context, &local, b"line1\nline2", VarScope::Local).is_err()
        || var(context, &local, &mut buffer, VarScope::Local) != Ok(11)
        || &buffer[..11] != b"line1\nline2"
    {
        return false;
    }
    if delete_var(context, &local, VarScope::Local).is_err()
        || !expect_native(
            context,
            var(context, &local, &mut buffer, VarScope::Local),
            ERROR_OBJECT_NOT_FOUND,
        )
    {
        return false;
    }

    // Global variable (ENV:), the empty value, and refusals.
    if set_var(context, &global, b"g", VarScope::Global).is_err()
        || var(context, &global, &mut buffer, VarScope::Global) != Ok(1)
        || var(context, &global, &mut buffer, VarScope::Any) != Ok(1)
        || delete_var(context, &global, VarScope::Global).is_err()
    {
        return false;
    }
    if set_var(context, &empty, b"", VarScope::Local).is_err()
        || var(context, &empty, &mut buffer, VarScope::Local) != Ok(0)
        || delete_var(context, &empty, VarScope::Local).is_err()
    {
        return false;
    }
    if !expect_error(
        context,
        set_var(context, &local, b"a\0b", VarScope::Local),
        ErrorKind::Input,
    ) || !expect_error(
        context,
        set_var(context, &local, &[b'x'; 4097], VarScope::Local),
        ErrorKind::Input,
    ) || !expect_error(
        context,
        var(context, &local, &mut [0u8; 1], VarScope::Any),
        ErrorKind::Input,
    ) {
        return false;
    }

    // Current directory: change, relative access, change again, refuse a file.
    let (Some(dir), Some(sub), Some(file)) = (
        name(context, b"RAM:m2dir"),
        name(context, b"RAM:m2dir/sub"),
        name(context, b"RAM:m2dir/file.txt"),
    ) else {
        return false;
    };
    cleanup_tree(context);
    if create_dir(context, &dir).is_err()
        || create_dir(context, &sub).is_err()
        || !write_file(context, &file, b"x")
    {
        return false;
    }
    let mut original = [0u8; 256];
    let Ok(original_length) = current_dir(context, &mut original) else {
        return false;
    };
    let mut here = [0u8; 256];
    let ok = set_current_dir(context, &dir).is_ok()
        && current_dir(context, &mut here).is_ok_and(|n| here[..n].ends_with(b":m2dir"))
        && byte_path(b"file.txt").is_some_and(|relative| metadata(context, &relative).is_ok())
        && set_current_dir(context, &sub).is_ok()
        && current_dir(context, &mut here).is_ok_and(|n| here[..n].ends_with(b":m2dir/sub"))
        && expect_native(
            context,
            set_current_dir(context, &file),
            ERROR_OBJECT_WRONG_TYPE,
        )
        && current_dir(context, &mut here).is_ok_and(|n| here[..n].ends_with(b":m2dir/sub"))
        && !expect_error(
            context,
            current_dir(context, &mut [0u8; 1]),
            ErrorKind::Native,
        );
    cleanup_tree(context);
    // The directory that was current is gone; leave it for the end-of-run
    // restore and report what the shell had.
    context.diagnostic(b"qualification-cwd-original", original_length as u64);
    ok && context.statistics().files == baseline.files
}

fn kind_code(kind: ItemKind) -> u8 {
    match kind {
        ItemKind::Text => 0,
        ItemKind::Switch => 1,
        ItemKind::Number => 2,
        ItemKind::Multiple => 3,
        ItemKind::MultipleNumber => 4,
        ItemKind::Rest => 5,
    }
}

/// Serialises a parse result in the format of the native oracle.
fn describe(template: &Template<'_>, values: &aros::Values<'_>) -> String {
    let mut text = String::new();
    for item in 0..template.len() {
        if item > 0 {
            text.push('|');
        }
        match template.kind(item) {
            Some(ItemKind::Switch) => text.push(if values.switch(item) { 's' } else { '-' }),
            Some(ItemKind::Number) => match values.number(item) {
                Some(number) => text.push_str(&format!("n={number}")),
                None => text.push('-'),
            },
            Some(ItemKind::Text) => match values.text(item) {
                Some(value) => text.push_str(&format!("t={}", String::from_utf8_lossy(value))),
                None => text.push('-'),
            },
            Some(ItemKind::Rest) => {
                let mut line = [0u8; 256];
                match values.write_line(item, &mut line) {
                    Some(length) => {
                        text.push_str(&format!("t={}", String::from_utf8_lossy(&line[..length])))
                    }
                    None => text.push('-'),
                }
            }
            Some(ItemKind::Multiple) => {
                if values.is_present(item) {
                    let parts: Vec<String> = values
                        .tokens(item)
                        .map(|token| String::from_utf8_lossy(token).into_owned())
                        .collect();
                    text.push_str(&format!("m={}", parts.join(",")));
                } else {
                    text.push('-');
                }
            }
            Some(ItemKind::MultipleNumber) => {
                if values.is_present(item) {
                    let parts: Vec<String> = values
                        .numbers(item)
                        .map(|number| format!("{number}"))
                        .collect();
                    text.push_str(&format!("mn={}", parts.join(",")));
                } else {
                    text.push('-');
                }
            }
            None => {}
        }
    }
    text
}

unsafe extern "C" {
    fn sdk_test_readargs(
        template: *const u8,
        line: *const u8,
        line_length: usize,
        kinds: *const u8,
        count: usize,
        out: *mut u8,
        capacity: usize,
    ) -> i64;
}

const CASES: &[(&str, &[&str])] = &[
    ("FROM/A,TO/K,ALL/S", &["a"]),
    ("FROM/A,TO/K,ALL/S", &["a", "TO", "b"]),
    ("FROM/A,TO/K,ALL/S", &["a", "all"]),
    ("FROM/A,TO/K,ALL/S", &["a", "to=b", "ALL"]),
    ("FROM/A,TO/K,ALL/S", &[]),
    ("FROM/A,TO/K,ALL/S", &["a", "b"]),
    ("FROM/M,TO/K", &["a", "b", "c"]),
    ("FROM/M,TO/K", &["a", "b", "TO", "c"]),
    ("FROM/M,TO/K", &["TO", "c"]),
    ("FROM/M,TO/K", &["a", "TO", "c", "d"]),
    ("NAME/A,TEXT/F", &["n", "hello", "world"]),
    ("NAME/A,TEXT/F", &["n", "hello", "ALL", "world"]),
    ("COUNT/N,NAME", &["5"]),
    ("COUNT/N,NAME", &["-5", "x"]),
    ("COUNT/N,NAME", &["+7"]),
    ("COUNT/N,NAME", &["x"]),
    ("COUNT/N,NAME", &["1x"]),
    ("COUNT/N,NAME", &["2147483648"]),
    ("COUNT/N,NAME", &["-2147483648"]),
    ("A/A/N,B/N/M", &["1", "2", "3"]),
    ("A/A/N,B/N/M", &["1"]),
    ("A/A/N,B/N/M", &["1", "x"]),
    ("QUIET=Q/S,FILE/A", &["q", "f"]),
    ("QUIET=Q/S,FILE/A", &["QUIET", "f"]),
    ("A/K,B/K", &["A", "1", "B", "2"]),
    ("A/K,B/K", &["A", "1", "A", "2"]),
    ("A/K,B/K", &["A"]),
    ("A/K,B/K", &["1"]),
    ("SRC/A/M,DEST/A", &["a", "b", "c"]),
    ("SRC/A/M,DEST/A", &["a", "DEST", "b"]),
    ("A,B,C", &["1", "2", "3"]),
    ("A,B,C", &["1", "2"]),
    ("A,B,C", &["1", "2", "3", "4"]),
    ("T/T", &["T"]),
    ("T/T", &["T", "T"]),
    ("A,B", &["x y", "z"]),
    ("A,B", &["a=b"]),
    ("A,B", &["x", "y=z"]),
    ("FROM/K/A", &["FROM", "x"]),
    ("FROM/K/A", &["x"]),
    ("ALL/S,N/N", &["ALL", "5"]),
    ("ALL/S,N/N", &["5", "ALL"]),
    ("From/A", &["x"]),
    ("ALL/S", &["ALL=1"]),
    (
        "A/A,B/K,C/S,D/N,E/M",
        &["x", "B", "y", "C", "D", "3", "p", "q"],
    ),
    ("A/A,B/K,C/S,D/N,E/M", &["x", "p", "q", "D", "3"]),
    ("A,B,C", &["x=y=z"]),
    ("A,B,C", &["=x"]),
    ("A,B,C", &["x="]),
    ("ALL/S", &["ALL", "ALL"]),
    ("A/K", &["A=1"]),
    ("A/M", &["a=b", "c"]),
    ("A/F", &["x=y", "z"]),
    ("SRC/M,DEST/A", &["a", "b"]),
    ("SRC/M,DEST/A", &["a"]),
    ("SRC/A/M,DEST/A", &["a"]),
    ("A/M,B/A,C/A", &["1", "2", "3", "4"]),
    ("A/M,B/A,C/A", &["1", "2"]),
    ("N/N,M/N", &["1", "2"]),
    ("A/A/M,B/K", &["a", "B", "b", "c"]),
    ("NAME/K,ALL/S", &["NAME", "ALL"]),
    ("TEXT/F,ALL/S", &["ALL", "a", "b"]),
];

/// Cases where the parser deliberately differs from `ReadArgs`: it rejects
/// a `/N` value outside `i32`, where `ReadArgs` wraps it around.
const DIVERGENT: &[(&str, &[&str])] = &[("COUNT/N,NAME", &["2147483648"])];

fn line_for(tokens: &[&str]) -> String {
    let mut line = String::new();
    for (i, token) in tokens.iter().enumerate() {
        if i > 0 {
            line.push(' ');
        }
        if token.contains(' ') || token.contains('"') || token.is_empty() {
            line.push('"');
            line.push_str(token);
            line.push('"');
        } else {
            line.push_str(token);
        }
    }
    line.push('\n');
    line
}

/// Compares the template parser with the real `ReadArgs` on a table of cases.
pub fn args_cases(context: &Context) -> bool {
    let mut mismatches = 0u64;
    for (index, (spec, tokens)) in CASES.iter().enumerate() {
        let Ok(template) = Template::parse(spec.as_bytes()) else {
            context.diagnostic(b"qualification-args-template", index as u64);
            return false;
        };
        let ours: Result<String, ArgsError> = template
            .read(tokens.iter().map(|token| token.as_bytes()))
            .map(|values| describe(&template, &values));
        let mut kinds = [0u8; 32];
        for item in 0..template.len() {
            kinds[item] = template.kind(item).map_or(0, kind_code);
        }
        let mut spec_c = String::from(*spec);
        spec_c.push('\0');
        let line = line_for(tokens);
        let mut out = [0u8; 512];
        let native = unsafe {
            sdk_test_readargs(
                spec_c.as_ptr(),
                line.as_ptr(),
                line.len(),
                kinds.as_ptr(),
                template.len(),
                out.as_mut_ptr(),
                out.len(),
            )
        };
        let theirs =
            (native >= 0).then(|| String::from_utf8_lossy(&out[..native as usize]).into_owned());
        let mut agree = match (&ours, &theirs) {
            (Ok(a), Some(b)) => a == b,
            (Err(_), None) => true,
            _ => false,
        };
        if DIVERGENT
            .iter()
            .any(|(d_spec, d_tokens)| d_spec == spec && d_tokens == tokens)
        {
            // A documented divergence must stay a divergence.
            agree = !agree;
        }
        if !agree {
            mismatches += 1;
            context.diagnostic(b"qualification-args-mismatch", index as u64);
            context.diagnostic(spec.as_bytes(), 0);
            context.diagnostic(line_for(tokens).trim_end().as_bytes(), 0);
            if let Ok(text) = &ours {
                context.diagnostic(text.as_bytes(), 1);
            } else {
                context.diagnostic(b"ours-error", 1);
            }
            match &theirs {
                Some(text) => context.diagnostic(text.as_bytes(), 2),
                None => context.diagnostic(b"readargs-error", 2),
            }
        }
    }
    context.diagnostic(b"qualification-args-cases", CASES.len() as u64);
    mismatches == 0
}

const ABI11: bool = cfg!(target_abi = "abi11");
const THREE_GIB: u64 = 3 << 30;

fn report(context: &Context, label: &[u8], result: Result<u64, aros::Error>) {
    match result {
        Ok(value) => context.diagnostic(label, value),
        Err(error) => {
            context.diagnostic(label, u64::MAX);
            report_error(context, error);
        }
    }
}

/// Positions and sizes of a small file on the RAM disk, and what a seek far
/// beyond the end does there (recorded, not assumed).
pub fn positions(context: &Context) -> bool {
    let baseline = context.statistics();
    let Some(path) = byte_path(b"RAM:m11-small.bin") else {
        return false;
    };
    let Ok(mut file) = File::open(context, &path, FileMode::CreateTruncate) else {
        return false;
    };
    let ok = file.write_all(b"0123456789").is_ok()
        && file.len() == Ok(10)
        && file.position() == Ok(10)
        && file.seek(SeekFrom::Start(3)) == Ok(3)
        && file.position() == Ok(3)
        && file.seek(SeekFrom::Current(2)) == Ok(5)
        && file.seek(SeekFrom::End(-1)) == Ok(9)
        && file.seek(SeekFrom::End(0)) == Ok(10)
        && file.len() == Ok(10)
        && file.position() == Ok(10)
        && expect_error(
            context,
            file.seek(SeekFrom::Start(u64::MAX)),
            ErrorKind::Input,
        )
        && expect_error(
            context,
            file.seek(SeekFrom::Current(-100)),
            ErrorKind::Native,
        )
        && file.position() == Ok(10);
    if !ok {
        return false;
    }
    // Reading back after a seek.
    let mut buffer = [0u8; 4];
    if file.seek(SeekFrom::Start(2)).is_err()
        || file.read_exact(&mut buffer).is_err()
        || &buffer != b"2345"
    {
        return false;
    }
    // A seek far beyond the end: 64-bit on ABI-v1, a Limit error on ABI-v11.
    let far = file.seek(SeekFrom::Start(THREE_GIB));
    match &far {
        Ok(position) => context.diagnostic(b"qualification-ram-far-seek", *position),
        Err(error) => {
            context.diagnostic(b"qualification-ram-far-seek-error", error.native as u64);
            if ABI11 && error.kind != ErrorKind::Limit {
                return false;
            }
        }
    }
    if ABI11 && far.is_ok() {
        return false;
    }
    report(context, b"qualification-ram-len-after-far-seek", file.len());
    drop(file);
    // Entry information for a small file is exact on both paths.
    let exact = metadata(context, &path)
        .is_ok_and(|entry| entry.is_file() && entry.size_is_exact() && entry.size() <= 10);
    let _ = delete(context, &path);
    exact && same_resources(baseline, context.statistics())
}

/// A file above 2 GiB on the volume named by argument 2 (for example `DH1:`):
/// write at an offset beyond 2 GiB, read it back, check size and position, and
/// list the entry. ABI-v11 has no `dos64.library` and must refuse with `Limit`.
pub fn big(context: &Context) -> bool {
    let Some(volume) = context.args().nth(2) else {
        return false;
    };
    let mut text = [0u8; 120];
    if volume.len() > 100 {
        return false;
    }
    text[..volume.len()].copy_from_slice(volume);
    let name = b"ami-big.bin";
    text[volume.len()..volume.len() + name.len()].copy_from_slice(name);
    let Ok(path) = BytePath::new(&text[..volume.len() + name.len()]) else {
        return false;
    };
    let Ok(mut file) = File::open(context, &path, FileMode::CreateTruncate) else {
        return false;
    };
    let Ok(()) = file.write_all(b"head") else {
        return false;
    };
    let far = file.seek(SeekFrom::Start(THREE_GIB));
    if ABI11 {
        let refused = expect_error(context, far, ErrorKind::Limit);
        drop(file);
        let _ = delete(context, &path);
        return refused;
    }
    if far != Ok(THREE_GIB) || file.write_all(b"tail").is_err() {
        report(context, b"qualification-big-seek", far);
        drop(file);
        let _ = delete(context, &path);
        return false;
    }
    report(context, b"qualification-big-len", file.len());
    report(context, b"qualification-big-position", file.position());
    let mut ok = file.len() == Ok(THREE_GIB + 4) && file.position() == Ok(THREE_GIB + 4);
    let mut tail = [0u8; 4];
    ok = ok
        && file.seek(SeekFrom::Start(THREE_GIB)) == Ok(THREE_GIB)
        && file.read_exact(&mut tail).is_ok()
        && &tail == b"tail"
        && file.seek(SeekFrom::End(-4)) == Ok(THREE_GIB)
        && file.seek(SeekFrom::Start(0)) == Ok(0);
    let mut head = [0u8; 4];
    ok = ok && file.read_exact(&mut head).is_ok() && &head == b"head";
    drop(file);
    match metadata(context, &path) {
        Ok(entry) => {
            context.diagnostic(b"qualification-big-entry-size", entry.size());
            context.diagnostic(
                b"qualification-big-entry-exact",
                u64::from(entry.size_is_exact()),
            );
            ok = ok && entry.size() == THREE_GIB + 4 && entry.size_is_exact();
        }
        Err(error) => {
            report_error(context, error);
            ok = false;
        }
    }
    let _ = delete(context, &path);
    ok
}

/// Records what the system reports for the file named by argument 2: the
/// entry information (size and exactness), a directory listing of its parent
/// when given as argument 3, and the size, position and seek results of an open
/// handle. Nothing is asserted; the values are the evidence.
pub fn info(context: &Context) -> bool {
    let Some(name) = context.args().nth(2) else {
        return false;
    };
    let Ok(path) = BytePath::new(name) else {
        return false;
    };
    match metadata(context, &path) {
        Ok(entry) => {
            context.diagnostic(b"qualification-info-entry-size", entry.size());
            context.diagnostic(
                b"qualification-info-entry-exact",
                u64::from(entry.size_is_exact()),
            );
        }
        Err(error) => report_error(context, error),
    }
    if let Some(parent) = context.args().nth(3).and_then(|p| BytePath::new(p).ok())
        && let Ok(listing) = Dir::open(context, &parent)
    {
        for entry in listing.flatten() {
            context.diagnostic(entry.name(), entry.size());
        }
    }
    let Ok(mut file) = File::open(context, &path, FileMode::ReadExisting) else {
        return false;
    };
    report(context, b"qualification-info-len", file.len());
    report(
        context,
        b"qualification-info-seek-end",
        file.seek(SeekFrom::End(0)),
    );
    report(context, b"qualification-info-position", file.position());
    report(
        context,
        b"qualification-info-seek-3gib",
        file.seek(SeekFrom::Start(THREE_GIB - 4)),
    );
    let mut tail = [0u8; 4];
    match file.read(&mut tail) {
        Ok(count) => context.diagnostic(b"qualification-info-read-3gib", count as u64),
        Err(error) => report_error(context, error),
    }
    true
}
