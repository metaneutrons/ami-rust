#![cfg_attr(not(test), no_std)]
//! Reads and writes IFF files.
//!
//! IFF is the container of ILBM pictures, 8SVX sounds and the preferences files
//! of AROS. A file is one *group*: a `FORM` with chunks, or a `LIST` or `CAT `
//! with further groups. A chunk has a four-byte name, a 32-bit big-endian size
//! and its data, with a padding byte after an odd number of bytes.
//!
//! ```
//! use aros_iff::{Group, GroupKind, Writer};
//!
//! let mut writer = Writer::new();
//! writer.begin(GroupKind::Form, *b"FTXT")?;
//! writer.chunk(*b"CHRS", b"Hello")?;
//! writer.end()?;
//! let file = writer.finish()?;
//!
//! let form = Group::parse(&file)?;
//! assert_eq!(form.name(), *b"FTXT");
//! assert_eq!(form.chunk(*b"CHRS")?, Some(&b"Hello"[..]));
//! # Ok::<(), aros_iff::Error>(())
//! ```
//!
//! The crate works on bytes in memory and calls no system library.

extern crate alloc;

use alloc::vec::Vec;

const HEADER: usize = 8;
/// How deep groups may be nested.
pub const MAX_DEPTH: usize = 32;

/// Why an IFF file cannot be read or written.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// The bytes do not start with a group, so this is no IFF file.
    NotIff,
    /// The data ends before the size in a header says so.
    Truncated,
    /// The structure is not allowed, for example a chunk directly in a `CAT `, a name with other
    /// characters than printable ASCII, or an end without a beginning.
    Structure,
    /// Groups are nested deeper than [`MAX_DEPTH`].
    TooDeep,
    /// A size does not fit 32 bits.
    TooLarge,
    /// There is not enough memory.
    OutOfMemory,
}

impl core::fmt::Display for Error {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str(match self {
            Self::NotIff => "not an IFF file",
            Self::Truncated => "the IFF file is truncated",
            Self::Structure => "the structure of the IFF file is not valid",
            Self::TooDeep => "the groups of the IFF file are nested too deeply",
            Self::TooLarge => "the IFF file is too large",
            Self::OutOfMemory => "out of memory",
        })
    }
}

impl core::error::Error for Error {}

/// The four kinds of a group.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GroupKind {
    /// `FORM`: one object, for example a picture. It holds chunks and may hold groups.
    Form,
    /// `LIST`: several groups, with properties that they share.
    List,
    /// `CAT `: several groups that are independent of each other.
    Cat,
    /// `PROP`: the chunks that all forms of its type in a list share. It occurs only in a list.
    Prop,
}

impl GroupKind {
    const fn new(name: [u8; 4]) -> Option<Self> {
        match &name {
            b"FORM" => Some(Self::Form),
            b"LIST" => Some(Self::List),
            b"CAT " => Some(Self::Cat),
            b"PROP" => Some(Self::Prop),
            _ => None,
        }
    }

    const fn name(self) -> [u8; 4] {
        match self {
            Self::Form => *b"FORM",
            Self::List => *b"LIST",
            Self::Cat => *b"CAT ",
            Self::Prop => *b"PROP",
        }
    }

    /// Whether a group of this kind may contain `inner`, or a chunk for `None`.
    const fn may_hold(self, inner: Option<Self>) -> bool {
        match self {
            Self::Form => !matches!(inner, Some(Self::Prop)),
            Self::List => inner.is_some(),
            Self::Cat => !matches!(inner, None | Some(Self::Prop)),
            Self::Prop => inner.is_none(),
        }
    }
}

/// A chunk: a name and its data, borrowed from the file.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Chunk<'a> {
    /// The name, for example `BODY`.
    pub name: [u8; 4],
    /// The data without the padding byte.
    pub data: &'a [u8],
}

/// What a group contains.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Entry<'a> {
    /// A chunk with data.
    Chunk(Chunk<'a>),
    /// A group within the group.
    Group(Group<'a>),
}

/// A group of a file, borrowed from its bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Group<'a> {
    kind: GroupKind,
    name: [u8; 4],
    body: &'a [u8],
}

fn valid(name: [u8; 4]) -> bool {
    name.iter().all(|byte| (b' '..=b'~').contains(byte))
}

/// Takes the chunk at the start, and what follows it.
fn split(bytes: &[u8]) -> Result<(Chunk<'_>, &[u8]), Error> {
    let (header, rest) = bytes
        .split_first_chunk::<HEADER>()
        .ok_or(Error::Truncated)?;
    let [a, b, c, d, size @ ..] = *header;
    let name = [a, b, c, d];
    if !valid(name) {
        return Err(Error::Structure);
    }
    let size = usize::try_from(u32::from_be_bytes(size)).map_err(|_| Error::TooLarge)?;
    let (data, rest) = rest.split_at_checked(size).ok_or(Error::Truncated)?;
    // Some programs leave out the padding byte at the end of a file.
    let rest = if size % 2 == 1 {
        rest.get(1..).unwrap_or(&[])
    } else {
        rest
    };
    Ok((Chunk { name, data }, rest))
}

fn group(chunk: Chunk<'_>) -> Result<Option<Group<'_>>, Error> {
    let Some(kind) = GroupKind::new(chunk.name) else {
        return Ok(None);
    };
    let (name, body) = chunk
        .data
        .split_first_chunk::<4>()
        .ok_or(Error::Truncated)?;
    if !valid(*name) {
        return Err(Error::Structure);
    }
    Ok(Some(Group {
        kind,
        name: *name,
        body,
    }))
}

impl<'a> Group<'a> {
    /// Reads the group that a file consists of. Bytes after it are ignored.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotIff`] if the bytes start with no `FORM`, `LIST` or `CAT `, and
    /// [`Error::Truncated`] if the file is shorter than its header says.
    pub fn parse(file: &'a [u8]) -> Result<Self, Error> {
        match file.first_chunk::<4>().copied().and_then(GroupKind::new) {
            None | Some(GroupKind::Prop) => return Err(Error::NotIff),
            Some(_) => {}
        }
        group(split(file)?.0)?.ok_or(Error::NotIff)
    }

    /// The kind of the group.
    pub const fn kind(&self) -> GroupKind {
        self.kind
    }

    /// The type of the group, for example `ILBM`. For a `LIST` or `CAT ` it is the type of the
    /// forms, or four spaces if they differ.
    pub const fn name(&self) -> [u8; 4] {
        self.name
    }

    /// Goes through what the group contains, in the order of the file. After an error the
    /// iteration ends.
    pub const fn entries(&self) -> Entries<'a> {
        Entries {
            kind: self.kind,
            rest: self.body,
        }
    }

    /// Finds the first chunk called `name` directly in this group.
    ///
    /// # Errors
    ///
    /// Returns an error if the file is damaged before the chunk.
    pub fn chunk(&self, name: [u8; 4]) -> Result<Option<&'a [u8]>, Error> {
        for entry in self.entries() {
            if let Entry::Chunk(chunk) = entry?
                && chunk.name == name
            {
                return Ok(Some(chunk.data));
            }
        }
        Ok(None)
    }

    /// Collects every form of the file: this group if it is one, and otherwise the forms in it, at
    /// any depth of lists and catalogs. Forms within a form stay a part of that form.
    ///
    /// # Errors
    ///
    /// Returns an error if the file is damaged or there is not enough memory.
    pub fn forms(&self) -> Result<Vec<Form<'a>>, Error> {
        let mut forms = Vec::new();
        collect(*self, &Vec::new(), &mut forms, 0)?;
        Ok(forms)
    }
}

fn push<T>(vector: &mut Vec<T>, value: T) -> Result<(), Error> {
    vector.try_reserve(1).map_err(|_| Error::OutOfMemory)?;
    vector.push(value);
    Ok(())
}

fn collect<'a>(
    group: Group<'a>,
    properties: &[Group<'a>],
    forms: &mut Vec<Form<'a>>,
    depth: usize,
) -> Result<(), Error> {
    if depth == MAX_DEPTH {
        return Err(Error::TooDeep);
    }
    // The properties of this list come first, because they win over the ones of an outer list.
    let mut known = Vec::new();
    if group.kind == GroupKind::List {
        for entry in group.entries() {
            if let Entry::Group(inner) = entry?
                && inner.kind == GroupKind::Prop
            {
                push(&mut known, inner)?;
            }
        }
    }
    for property in properties {
        push(&mut known, *property)?;
    }
    if group.kind == GroupKind::Form {
        known.retain(|property| property.name == group.name);
        return push(
            forms,
            Form {
                group,
                properties: known,
            },
        );
    }
    for entry in group.entries() {
        if let Entry::Group(inner) = entry?
            && inner.kind != GroupKind::Prop
        {
            collect(inner, &known, forms, depth + 1)?;
        }
    }
    Ok(())
}

/// A form together with the properties that it shares with others; see [`Group::forms`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Form<'a> {
    group: Group<'a>,
    properties: Vec<Group<'a>>,
}

impl<'a> Form<'a> {
    /// The form itself.
    pub const fn group(&self) -> Group<'a> {
        self.group
    }

    /// Finds the first chunk called `name` in the form, and otherwise the one that the lists
    /// around it share with it.
    ///
    /// # Errors
    ///
    /// Returns an error if the file is damaged before the chunk.
    pub fn chunk(&self, name: [u8; 4]) -> Result<Option<&'a [u8]>, Error> {
        for group in core::iter::once(&self.group).chain(&self.properties) {
            if let Some(data) = group.chunk(name)? {
                return Ok(Some(data));
            }
        }
        Ok(None)
    }
}

/// The content of a group; see [`Group::entries`].
#[derive(Clone, Debug)]
pub struct Entries<'a> {
    kind: GroupKind,
    rest: &'a [u8],
}

impl<'a> Iterator for Entries<'a> {
    type Item = Result<Entry<'a>, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.rest.is_empty() {
            return None;
        }
        let entry = split(self.rest).and_then(|(chunk, rest)| {
            self.rest = rest;
            let entry = group(chunk)?;
            if !self.kind.may_hold(entry.map(|group| group.kind)) {
                return Err(Error::Structure);
            }
            Ok(entry.map_or(Entry::Chunk(chunk), Entry::Group))
        });
        if entry.is_err() {
            self.rest = &[];
        }
        Some(entry)
    }
}

/// Builds an IFF file in memory.
///
/// [`begin`](Self::begin) opens a group and [`end`](Self::end) closes it. In between come chunks
/// and further groups. The writer fills in sizes and padding bytes.
#[derive(Clone, Debug, Default)]
pub struct Writer {
    bytes: Vec<u8>,
    /// The kind of each open group and where it starts.
    open: Vec<(GroupKind, usize)>,
}

impl Writer {
    /// Starts an empty file.
    pub const fn new() -> Self {
        Self {
            bytes: Vec::new(),
            open: Vec::new(),
        }
    }

    fn admit(&self, inner: Option<GroupKind>, name: [u8; 4]) -> Result<(), Error> {
        let allowed = match self.open.last() {
            Some((kind, _)) => kind.may_hold(inner),
            // A file is one group.
            None => self.bytes.is_empty() && !matches!(inner, None | Some(GroupKind::Prop)),
        };
        if allowed && valid(name) {
            Ok(())
        } else {
            Err(Error::Structure)
        }
    }

    fn append(&mut self, parts: &[&[u8]]) -> Result<(), Error> {
        let length = parts.iter().map(|part| part.len()).sum();
        self.bytes
            .try_reserve(length)
            .map_err(|_| Error::OutOfMemory)?;
        for part in parts {
            self.bytes.extend_from_slice(part);
        }
        Ok(())
    }

    /// Opens a group of the type `name`, for example a [`GroupKind::Form`] of the type `ILBM`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Structure`] if such a group is not allowed here, and [`Error::TooDeep`] if
    /// too many are open.
    pub fn begin(&mut self, kind: GroupKind, name: [u8; 4]) -> Result<(), Error> {
        self.admit(Some(kind), name)?;
        if self.open.len() == MAX_DEPTH {
            return Err(Error::TooDeep);
        }
        let start = self.bytes.len();
        push(&mut self.open, (kind, start))?;
        let written = self.append(&[&kind.name(), &[0; 4], &name]);
        if written.is_err() {
            self.open.pop();
        }
        written
    }

    /// Adds a chunk to the group opened last.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Structure`] if no group is open, if it takes only groups, or if `name` is
    /// the one of a group, and [`Error::TooLarge`] for more data than a chunk can have.
    pub fn chunk(&mut self, name: [u8; 4], data: &[u8]) -> Result<(), Error> {
        self.admit(None, name)?;
        if GroupKind::new(name).is_some() {
            return Err(Error::Structure);
        }
        let size = u32::try_from(data.len()).map_err(|_| Error::TooLarge)?;
        let padding: &[u8] = if size % 2 == 1 { &[0] } else { &[] };
        self.append(&[&name, &size.to_be_bytes(), data, padding])
    }

    /// Closes the group opened last.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Structure`] if none is open and [`Error::TooLarge`] if it has become too
    /// large.
    pub fn end(&mut self) -> Result<(), Error> {
        let (_, start) = *self.open.last().ok_or(Error::Structure)?;
        let size = u32::try_from(self.bytes.len() - start - HEADER).map_err(|_| Error::TooLarge)?;
        self.bytes[start + 4..start + HEADER].copy_from_slice(&size.to_be_bytes());
        self.open.pop();
        Ok(())
    }

    /// Returns the bytes of the file.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Structure`] if a group is still open or nothing was written.
    pub fn finish(self) -> Result<Vec<u8>, Error> {
        if self.open.is_empty() && !self.bytes.is_empty() {
            Ok(self.bytes)
        } else {
            Err(Error::Structure)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list() -> Vec<u8> {
        let mut writer = Writer::new();
        writer.begin(GroupKind::List, *b"ILBM").unwrap();
        writer.begin(GroupKind::Prop, *b"ILBM").unwrap();
        writer.chunk(*b"CMAP", b"outer").unwrap();
        writer.chunk(*b"CAMG", b"mode").unwrap();
        writer.end().unwrap();
        writer.begin(GroupKind::Form, *b"ILBM").unwrap();
        writer.chunk(*b"BODY", b"1").unwrap();
        writer.end().unwrap();
        writer.begin(GroupKind::List, *b"ILBM").unwrap();
        writer.begin(GroupKind::Prop, *b"ILBM").unwrap();
        writer.chunk(*b"CMAP", b"inner").unwrap();
        writer.end().unwrap();
        writer.begin(GroupKind::Form, *b"ILBM").unwrap();
        writer.chunk(*b"BODY", b"22").unwrap();
        writer.end().unwrap();
        writer.begin(GroupKind::Form, *b"8SVX").unwrap();
        writer.chunk(*b"CMAP", b"own").unwrap();
        writer.end().unwrap();
        writer.end().unwrap();
        writer.end().unwrap();
        writer.finish().unwrap()
    }

    #[test]
    fn writes_sizes_and_padding() {
        let mut writer = Writer::new();
        writer.begin(GroupKind::Form, *b"FTXT").unwrap();
        writer.chunk(*b"CHRS", b"abc").unwrap();
        writer.end().unwrap();
        assert_eq!(
            writer.finish().unwrap(),
            b"FORM\0\0\0\x10FTXTCHRS\0\0\0\x03abc\0"
        );
    }

    #[test]
    fn finds_shared_properties() {
        let file = list();
        let forms = Group::parse(&file).unwrap().forms().unwrap();
        let chunk = |form: usize, name| forms[form].chunk(name).unwrap();
        assert_eq!(forms.len(), 3);
        assert_eq!(chunk(0, *b"CMAP"), Some(&b"outer"[..]));
        assert_eq!(chunk(1, *b"CMAP"), Some(&b"inner"[..]));
        assert_eq!(chunk(1, *b"CAMG"), Some(&b"mode"[..]));
        assert_eq!(chunk(1, *b"BODY"), Some(&b"22"[..]));
        // A form of another type shares nothing.
        assert_eq!(chunk(2, *b"CMAP"), Some(&b"own"[..]));
        assert_eq!(chunk(2, *b"CAMG"), None);
    }

    #[test]
    fn refuses_wrong_structures() {
        let mut writer = Writer::new();
        assert_eq!(writer.chunk(*b"BODY", b""), Err(Error::Structure));
        assert_eq!(writer.end(), Err(Error::Structure));
        assert_eq!(
            writer.begin(GroupKind::Prop, *b"ILBM"),
            Err(Error::Structure)
        );
        writer.begin(GroupKind::Cat, *b"    ").unwrap();
        assert_eq!(writer.chunk(*b"BODY", b""), Err(Error::Structure));
        writer.begin(GroupKind::Form, *b"ILBM").unwrap();
        assert_eq!(writer.chunk(*b"FORM", b""), Err(Error::Structure));
        assert_eq!(writer.chunk(*b"BO\0Y", b""), Err(Error::Structure));
        assert_eq!(writer.clone().finish(), Err(Error::Structure));
        writer.end().unwrap();
        writer.end().unwrap();
        assert_eq!(
            writer.begin(GroupKind::Form, *b"ILBM"),
            Err(Error::Structure)
        );
        assert_eq!(Writer::new().finish(), Err(Error::Structure));
    }

    #[test]
    fn limits_the_depth() {
        let mut writer = Writer::new();
        for _ in 0..MAX_DEPTH {
            writer.begin(GroupKind::Cat, *b"    ").unwrap();
        }
        assert_eq!(writer.begin(GroupKind::Cat, *b"    "), Err(Error::TooDeep));
        for _ in 0..MAX_DEPTH {
            writer.end().unwrap();
        }
        let mut file = writer.finish().unwrap();
        assert_eq!(Group::parse(&file).unwrap().forms(), Ok(Vec::new()));
        // One level more, made by hand.
        let mut deeper = Vec::from(*b"CAT ");
        deeper.extend_from_slice(&(file.len() as u32 + 4).to_be_bytes());
        deeper.extend_from_slice(b"    ");
        deeper.append(&mut file);
        assert_eq!(Group::parse(&deeper).unwrap().forms(), Err(Error::TooDeep));
    }

    #[test]
    fn reports_damaged_files() {
        assert_eq!(Group::parse(b""), Err(Error::NotIff));
        assert_eq!(Group::parse(b"plain text"), Err(Error::NotIff));
        assert_eq!(Group::parse(b"PROP\0\0\0\x04ILBM"), Err(Error::NotIff));
        assert_eq!(Group::parse(b"FORM\0\0\0\x02IL"), Err(Error::Truncated));
        let file = list();
        // No cut and no changed byte makes it do anything worse than report an error.
        for length in 0..file.len() {
            assert!(Group::parse(&file[..length]).is_err());
        }
        for at in 0..file.len() {
            for value in [0, 1, 0x7f, 0xff] {
                let mut damaged = file.clone();
                damaged[at] = value;
                if let Ok(group) = Group::parse(&damaged) {
                    let _ = group.forms();
                }
            }
        }
        // An iteration ends after the error.
        let form = Group::parse(b"FORM\0\0\0\x0eFTXTCHRS\0\0\0\x09ab").unwrap();
        let entries: Vec<_> = form.entries().collect();
        assert_eq!(entries, [Err(Error::Truncated)]);
    }

    #[test]
    fn accepts_a_missing_padding_byte_at_the_end() {
        let form = Group::parse(b"FORM\0\0\0\x0dFTXTCHRS\0\0\0\x01a").unwrap();
        assert_eq!(form.chunk(*b"CHRS"), Ok(Some(&b"a"[..])));
    }
}
