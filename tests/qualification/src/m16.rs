//! Patterns of the crate `aros` and requesters of `aros-intuition`.

use core::mem;

use aros::{
    BytePath, Context, Error, ErrorKind, File, FileMode, MAX_PATTERN_NAME_BYTES, Pattern,
    PatternSearch, create_dir, delete,
};
use aros_intuition::{self as intuition, Intuition, Requester, Window, WindowBuilder};

use super::{
    m7::{self, CLASS_RAWMOUSE, IN_WINDOW, LEFT_BUTTON, NO_BUTTON, RELATIVE_MOUSE, UP},
    report_error, same_resources,
};

const ROOT: &[u8] = b"RAM:ami-rust-m16";
const INNER: &[u8] = b"RAM:ami-rust-m16/inner.dir";
const FILES: [&[u8]; 4] = [
    b"RAM:ami-rust-m16/one.txt",
    b"RAM:ami-rust-m16/Two.TXT",
    b"RAM:ami-rust-m16/three.c",
    b"RAM:ami-rust-m16/inner.dir/four.txt",
];

pub fn patterns(context: &Context) -> bool {
    let before = context.statistics();
    let mut step = 0;
    let result = pattern_steps(context, &mut step);
    for path in FILES.into_iter().chain([INNER, ROOT]) {
        if let Ok(path) = BytePath::new(path) {
            let _ = delete(context, &path);
        }
    }
    match result {
        Ok(true) if same_resources(before, context.statistics()) => return true,
        Err(error) => report_error(context, error),
        _ => {}
    }
    context.diagnostic(b"pattern step failed", step);
    false
}

fn native(error: Error, code: i64) -> bool {
    error.kind == ErrorKind::Native && error.native == code
}

fn pattern_steps(context: &Context, step: &mut u64) -> Result<bool, Error> {
    *step = 1;
    for (pattern, name, expected) in [
        (&b"#?.txt"[..], &b"notes.TXT"[..], true),
        (b"#?.txt", b"notes.txt.bak", false),
        (b"a?c", b"abc", true),
        (b"a?c", b"ac", false),
        (b"(one|two)", b"TWO", true),
        (b"~(#?.info)", b"picture.info", false),
        (b"~(#?.info)", b"picture", true),
        (b"[a-c]#[0-9]", b"b2027", true),
        (b"[a-c]#[0-9]", b"d1", false),
        (b"plain", b"Plain", true),
        (b"'#'?", b"#?", true),
        (b"'#'?", b"ab", false),
        (b"#?", b"", true),
    ] {
        if Pattern::new(context, pattern)?.matches(context, name)? != expected {
            return Ok(false);
        }
        *step += 1;
    }

    *step = 20;
    if !Pattern::new(context, b"#?")?.is_wild() || Pattern::new(context, b"plain")?.is_wild() {
        return Ok(false);
    }
    *step = 21;
    // The longest pattern with the most bytes of its parsed form.
    let longest = [b'?'; 127];
    let any = Pattern::new(context, &longest)?;
    if !any.matches(context, &[b'x'; 127])? || any.matches(context, &[b'x'; 126])? {
        return Ok(false);
    }
    *step = 22;
    let limit =
        |result: Result<Pattern, Error>, kind| result.is_err_and(|error| error.kind == kind);
    if !limit(Pattern::new(context, &[b'x'; 128]), ErrorKind::Limit)
        || !limit(Pattern::new(context, b"a\0"), ErrorKind::Input)
        || !limit(Pattern::new(context, b"(a|b"), ErrorKind::Native)
        || any
            .matches(context, &[b'x'; MAX_PATTERN_NAME_BYTES + 1])
            .is_ok()
        || any.matches(context, b"a\0").is_ok()
    {
        return Ok(false);
    }

    *step = 30;
    for directory in [ROOT, INNER] {
        create_dir(context, &BytePath::new(directory)?)?;
    }
    for path in FILES {
        let mut file = File::open(context, &BytePath::new(path)?, FileMode::CreateTruncate)?;
        file.write_all(&path[..path.len() - 10])?;
        file.close()?;
    }
    *step = 31;
    let (mut found, mut count) = ([false; 4], 0);
    for entry in PatternSearch::new(context, &BytePath::new(b"RAM:ami-rust-m16/#?.txt")?)? {
        let entry = entry?;
        count += 1;
        for (seen, path) in found.iter_mut().zip(FILES) {
            if entry.path() == path && entry.entry().is_file() {
                *seen = entry.entry().size() == path.len() as u64 - 10;
            }
        }
    }
    if count != 2 || found != [true, true, false, false] {
        context.diagnostic(b"found", count);
        return Ok(false);
    }

    // Everything below the directory.
    *step = 32;
    let (mut found, mut directories) = ([false; 4], 0);
    let mut search = PatternSearch::new(context, &BytePath::new(b"RAM:ami-rust-m16/#?")?)?;
    while let Some(entry) = search.next_match()? {
        if entry.entry().is_dir() {
            if entry.path() != INNER {
                return Ok(false);
            }
            directories += 1;
            search.enter()?;
        } else if search.enter().is_ok() {
            return Ok(false);
        }
        for (seen, path) in found.iter_mut().zip(FILES) {
            if entry.path() == path {
                if *seen {
                    return Ok(false);
                }
                *seen = true;
            }
        }
    }
    if directories != 1 || found != [true; 4] {
        context.diagnostic(b"directories", directories);
        return Ok(false);
    }
    *step = 33;
    if search.next_match()?.is_some() || search.enter().is_ok() {
        return Ok(false);
    }
    drop(search);

    // Wildcards in the middle, a plain path, nothing found and a directory that is not there.
    *step = 34;
    let mut count = 0;
    for entry in PatternSearch::new(context, &BytePath::new(b"RAM:ami-rust-m16/#?.dir/f#?")?)? {
        if entry?.path() != FILES[3] {
            return Ok(false);
        }
        count += 1;
    }
    *step = 35;
    for entry in PatternSearch::new(context, &BytePath::new(FILES[2])?)? {
        if entry?.path() != FILES[2] {
            return Ok(false);
        }
        count += 1;
    }
    if count != 2 {
        return Ok(false);
    }
    *step = 36;
    let mut none = PatternSearch::new(context, &BytePath::new(b"RAM:ami-rust-m16/#?.none")?)?;
    if none.next_match()?.is_some() {
        return Ok(false);
    }
    *step = 37;
    let mut missing = PatternSearch::new(context, &BytePath::new(b"RAM:ami-rust-none/#?")?)?;
    if !missing.next_match().is_err_and(|error| native(error, 205))
        || missing.next_match()?.is_some()
    {
        return Ok(false);
    }

    // A search that ends in the middle holds no lock: the cleanup deletes the directories.
    *step = 38;
    let mut early = PatternSearch::new(context, &BytePath::new(b"RAM:ami-rust-m16/#?.dir/#?")?)?;
    Ok(early.next_match()?.is_some())
}

/// A search that the program forgets in the middle is ended when it ends.
pub fn patterns_forgotten(context: &Context) -> bool {
    let Ok(path) = BytePath::new(b"SYS:#?/#?") else {
        return false;
    };
    let Ok(mut search) = PatternSearch::new(context, &path) else {
        return false;
    };
    let found = matches!(search.next_match(), Ok(Some(_)));
    mem::forget(search);
    found
}

const TITLE: &[u8] = b"ami-rust question";
const LEFT_COMMAND: u32 = 0x40;
const LEFT_AMIGA: u32 = 0x66;
const KEY_V: u32 = 0x34;
const KEY_B: u32 = 0x35;
const FROM_MIDDLE: u32 = 0x200;

/// Left Amiga with a key. Intuition remembers the qualifiers of the last key event, so the Amiga
/// key has to go up again: with it a click would drag the screen.
fn command(code: u32) -> bool {
    [
        (LEFT_AMIGA, LEFT_COMMAND),
        (code, LEFT_COMMAND),
        (code | UP, LEFT_COMMAND),
        (LEFT_AMIGA | UP, 0),
    ]
    .into_iter()
    .all(|(code, qualifier)| m7::add(40, m7::CLASS_RAWKEY, code, qualifier, 0, 0))
}

/// Clicks near the lower edge, where the row of buttons is.
fn click(x: i32, from_middle: bool) -> bool {
    let position = IN_WINDOW | if from_middle { FROM_MIDDLE } else { 0 };
    m7::add(60, CLASS_RAWMOUSE | position, NO_BUTTON, 0, x, -23)
        && m7::add(60, CLASS_RAWMOUSE, LEFT_BUTTON, RELATIVE_MOUSE, 0, 0)
        && m7::add(60, CLASS_RAWMOUSE, LEFT_BUTTON | UP, RELATIVE_MOUSE, 0, 0)
}

fn ask(
    intuition: &Intuition<'_>,
    window: &Window<'_, '_>,
    in_window: bool,
    script: impl FnOnce() -> bool,
) -> Result<Option<usize>, intuition::Error> {
    m7::reset();
    if !script() || !m7::start(TITLE, window) {
        return Ok(None);
    }
    let answer = Requester::new(b"100% of the text.\nA second line: %s %ld?")
        .title(TITLE)
        .buttons(&[b"Yes", b"Maybe", b"No"])
        .show(intuition, in_window.then_some(window))?;
    Ok(m7::join().then_some(answer))
}

pub fn requester(context: &Context) -> bool {
    let before = context.statistics();
    let mut step = 0;
    m7::open_input();
    let result = requester_steps(context, &mut step);
    m7::close_input();
    if matches!(result, Ok(true)) && same_resources(before, context.statistics()) {
        return true;
    }
    context.diagnostic(b"requester step failed", step);
    false
}

fn requester_steps(context: &Context, step: &mut u64) -> Result<bool, intuition::Error> {
    *step = 1;
    let intuition = Intuition::open(context)?;
    let window = WindowBuilder::new()
        .title(b"ami-rust M16 parent")
        .position(20, 20)
        .inner_size(260, 80)
        .open(&intuition, None)?;
    let long = [b'x'; 1024];
    let refused = |requester: Requester<'_>| {
        requester.show(&intuition, None) == Err(intuition::Error::Invalid)
    };
    *step = 2;
    if !refused(Requester::new(&long))
        || !refused(Requester::new(b"a\0b"))
        || !refused(Requester::new(b"a").title(&long[..128]))
        || !refused(Requester::new(b"a").buttons(&[]))
        || !refused(Requester::new(b"a").buttons(&[b"Yes", b""]))
        || !refused(Requester::new(b"a").buttons(&[b"Yes|No"]))
    {
        return Ok(false);
    }
    for (index, (in_window, expected)) in [
        (true, 0),
        (true, 2),
        (true, 0),
        (true, 1),
        (true, 2),
        (false, 0),
    ]
    .into_iter()
    .enumerate()
    {
        *step = 3 + index as u64;
        let answer = ask(&intuition, &window, in_window, || match index {
            0 | 5 => command(KEY_V),
            1 => command(KEY_B),
            2 => click(25, false),
            3 => click(0, true),
            _ => click(-25, false),
        })?;
        if answer != Some(expected) {
            context.diagnostic(b"answer", answer.map_or(99, |answer| answer as u64));
            return Ok(false);
        }
    }
    *step = 9;
    intuition.beep()?;
    Ok(true)
}
