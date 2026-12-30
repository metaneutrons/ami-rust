//! File notification and assign cases of the crate `aros`.

use core::mem;

use aros::{
    AssignKind, Assigns, BytePath, Context, Error, ErrorKind, File, FileMode,
    MAX_ASSIGN_NAME_BYTES, Watch, add_to_assign, assign, assign_late, assign_path, assign_target,
    create_dir, delete, metadata, remove_assign, remove_from_assign, wait_signals,
};

use super::{report_error, same_resources};

const WATCHED: &[u8] = b"RAM:ami-rust-m15.txt";
const OTHER: &[u8] = b"RAM:ami-rust-m15-other.txt";
const FIRST: &[u8] = b"RAM:ami-rust-m15-a";
const SECOND: &[u8] = b"RAM:ami-rust-m15-b";
const IN_FIRST: &[u8] = b"RAM:ami-rust-m15-a/one";
const IN_SECOND: &[u8] = b"RAM:ami-rust-m15-b/two";
const NAME: &[u8] = b"AmiRustM15";

fn store(context: &Context, path: &[u8]) -> Result<(), Error> {
    let mut file = File::open(context, &BytePath::new(path)?, FileMode::CreateTruncate)?;
    file.write_all(b"ami-rust")?;
    file.close()
}

fn finish(
    context: &Context,
    label: &[u8],
    before: super::SdkStats,
    step: u64,
    result: Result<bool, Error>,
) -> bool {
    match result {
        Ok(true) if same_resources(before, context.statistics()) => true,
        other => {
            if let Err(error) = other {
                report_error(context, error);
            }
            context.diagnostic(label, step);
            false
        }
    }
}

pub fn watch(context: &Context) -> bool {
    let before = context.statistics();
    let mut step = 0;
    let result = watch_steps(context, &mut step);
    for path in [WATCHED, OTHER] {
        if let Ok(path) = BytePath::new(path) {
            let _ = delete(context, &path);
        }
    }
    finish(context, b"watch step failed", before, step, result)
}

fn watch_steps(context: &Context, step: &mut u64) -> Result<bool, Error> {
    let path = BytePath::new(WATCHED)?;
    let _ = delete(context, &path);

    // The file does not exist yet, and its creation counts.
    *step = 1;
    let watch = Watch::new(context, &path)?;
    if watch.changed()? {
        return Ok(false);
    }
    store(context, WATCHED)?;
    watch.wait()?;

    // Another file does not.
    *step = 2;
    let _ = watch.changed()?;
    store(context, OTHER)?;
    if watch.changed()? {
        return Ok(false);
    }

    *step = 3;
    store(context, WATCHED)?;
    if wait_signals(context, watch.signal_mask())? != watch.signal_mask() {
        return Ok(false);
    }

    *step = 4;
    let _ = watch.changed()?;
    delete(context, &path)?;
    watch.wait()?;

    // Two at once, each with its own signal. The end of one leaves the other.
    *step = 5;
    let second = Watch::new(context, &BytePath::new(OTHER)?)?;
    if second.signal_mask() & watch.signal_mask() != 0 {
        return Ok(false);
    }
    drop(watch);
    store(context, WATCHED)?;
    if second.changed()? {
        return Ok(false);
    }
    store(context, OTHER)?;
    second.wait()?;
    drop(second);

    *step = 6;
    let missing = Watch::new(context, &BytePath::new(b"NIL:")?).err();
    Ok(missing.is_some_and(|error| error.kind == ErrorKind::Native && error.native != 0))
}

/// Ends with a watch that is still active.
pub fn watch_forgotten(context: &Context) -> bool {
    let run = || -> Result<(), Error> {
        let watch = Watch::new(context, &BytePath::new(WATCHED)?)?;
        store(context, WATCHED)?;
        watch.wait()?;
        mem::forget(watch);
        Ok(())
    };
    run().map_err(|error| report_error(context, error)).is_ok()
}

pub fn assigns(context: &Context) -> bool {
    let before = context.statistics();
    let mut step = 0;
    let result = assign_steps(context, &mut step);
    let _ = remove_assign(context, NAME);
    for path in [IN_FIRST, IN_SECOND, FIRST, SECOND] {
        if let Ok(path) = BytePath::new(path) {
            let _ = delete(context, &path);
        }
    }
    finish(context, b"assign step failed", before, step, result)
}

/// The kind of the assign [`NAME`], if there is one.
fn kind(context: &Context) -> Result<Option<AssignKind>, Error> {
    let mut found = None;
    for assign in Assigns::new(context) {
        let assign = assign?;
        if assign.name() == NAME {
            if found.is_some() {
                return Ok(None);
            }
            found = Some(assign.kind());
        }
    }
    Ok(found)
}

/// Whether directory `index` ends with `end`; `None` means that it is absent.
fn target_is(context: &Context, index: usize, end: Option<&[u8]>) -> Result<bool, Error> {
    let mut out = [0; 256];
    let length = assign_target(context, NAME, index, &mut out)?;
    let right = match (length, end) {
        (Some(length), Some(end)) => out[..length].ends_with(end),
        (None, None) => true,
        _ => false,
    };
    if !right {
        context.diagnostic(&out[..length.unwrap_or(0)], index as u64);
    }
    Ok(right)
}

fn refused<T>(result: Result<T, Error>, native: i64) -> bool {
    matches!(result, Err(error) if error.kind == ErrorKind::Native && error.native == native)
}

fn assign_steps(context: &Context, step: &mut u64) -> Result<bool, Error> {
    let first = BytePath::new(FIRST)?;
    let second = BytePath::new(SECOND)?;
    let one = BytePath::new(b"AmiRustM15:one")?;
    let two = BytePath::new(b"AmiRustM15:two")?;
    let _ = remove_assign(context, NAME);
    create_dir(context, &first)?;
    create_dir(context, &second)?;
    store(context, IN_FIRST)?;
    store(context, IN_SECOND)?;

    *step = 1;
    assign(context, b"AmiRustM15:", &first)?;
    if kind(context)? != Some(AssignKind::Directory)
        || !target_is(context, 0, Some(b"ami-rust-m15-a"))?
        || !target_is(context, 1, None)?
        || metadata(context, &one)?.size() != 8
    {
        return Ok(false);
    }

    *step = 2;
    add_to_assign(context, NAME, &second)?;
    if !target_is(context, 0, Some(b"ami-rust-m15-a"))?
        || !target_is(context, 1, Some(b"ami-rust-m15-b"))?
        || !target_is(context, 2, None)?
        || metadata(context, &two)?.size() != 8
    {
        return Ok(false);
    }

    *step = 3;
    remove_from_assign(context, NAME, &first)?;
    if !target_is(context, 0, Some(b"ami-rust-m15-b"))?
        || !target_is(context, 1, None)?
        || !refused(remove_from_assign(context, NAME, &first), 205)
    {
        return Ok(false);
    }

    // A late assign keeps its path until its first use.
    *step = 4;
    assign_late(context, NAME, &first)?;
    if kind(context)? != Some(AssignKind::Late)
        || !target_is(context, 0, Some(FIRST))?
        || !target_is(context, 1, None)?
        || kind(context)? != Some(AssignKind::Late)
        || metadata(context, &one)?.size() != 8
        || kind(context)? != Some(AssignKind::Directory)
    {
        return Ok(false);
    }

    *step = 5;
    assign_path(context, NAME, &second)?;
    if kind(context)? != Some(AssignKind::Path)
        || !target_is(context, 0, Some(SECOND))?
        || metadata(context, &two)?.size() != 8
        || kind(context)? != Some(AssignKind::Path)
        || !refused(add_to_assign(context, NAME, &first), 212)
    {
        return Ok(false);
    }

    *step = 6;
    remove_assign(context, NAME)?;
    let missing = BytePath::new(b"RAM:ami-rust-m15-missing")?;
    let mut small = [0; 4];
    if kind(context)?.is_some()
        || !refused(remove_assign(context, NAME), 205)
        || !refused(assign_target(context, NAME, 0, &mut small), 205)
        || !refused(assign(context, NAME, &missing), 205)
        || !refused(assign(context, b"RAM", &first), 203)
    {
        return Ok(false);
    }

    // The small buffer, and names that DOS could not find again.
    *step = 7;
    assign(context, NAME, &first)?;
    let long = [b'x'; MAX_ASSIGN_NAME_BYTES + 1];
    let limit = assign(context, &long, &first).err();
    let empty = assign(context, b":", &first).err();
    let short = assign_target(context, NAME, 0, &mut small);
    if !refused(short, 120)
        || limit.map(|error| error.kind) != Some(ErrorKind::Limit)
        || empty.map(|error| error.kind) != Some(ErrorKind::Input)
    {
        return Ok(false);
    }
    assign(context, &long[1..], &first)?;
    let mut path = [b'x'; MAX_ASSIGN_NAME_BYTES + 4];
    path[MAX_ASSIGN_NAME_BYTES..].copy_from_slice(b":one");
    let found = metadata(context, &BytePath::new(&path)?).is_ok();
    remove_assign(context, &long[1..])?;
    Ok(found)
}
