//! The IFF structures that clips use.
//!
//! A clip is one IFF `FORM`: the four bytes `FORM`, a 32-bit big-endian size,
//! a four-byte type such as `FTXT` or `ILBM`, and chunks. A chunk is a
//! four-byte name, a 32-bit big-endian size, the data, and a padding byte if
//! the size is odd. The functions here work on bytes in memory and call no
//! system library.

use alloc::vec::Vec;

use crate::Error;

/// The form type of text, `FTXT`.
pub const FTXT: [u8; 4] = *b"FTXT";
/// The chunk of a `FTXT` form that holds characters, `CHRS`.
pub const CHRS: [u8; 4] = *b"CHRS";

const FORM: [u8; 4] = *b"FORM";
const HEADER: usize = 12;
const CHUNK_HEADER: usize = 8;

/// One chunk of a [`Form`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Chunk<'a> {
    /// The four-byte name, for example `CHRS`.
    pub name: [u8; 4],
    /// The data without the padding byte.
    pub data: &'a [u8],
}

/// An IFF form in memory.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Form<'a> {
    kind: [u8; 4],
    body: &'a [u8],
}

fn word(bytes: &[u8], at: usize) -> Option<[u8; 4]> {
    bytes.get(at..at.checked_add(4)?)?.try_into().ok()
}

impl<'a> Form<'a> {
    /// Reads the header of a form, or returns `None` if `bytes` do not start
    /// with one.
    ///
    /// Bytes after the end of the form are ignored. A form that says it is
    /// longer than `bytes` is accepted with the part that is there.
    pub fn parse(bytes: &'a [u8]) -> Option<Self> {
        if word(bytes, 0)? != FORM {
            return None;
        }
        let size = usize::try_from(u32::from_be_bytes(word(bytes, 4)?)).ok()?;
        let kind = word(bytes, 8)?;
        let end = size.checked_add(8)?.min(bytes.len());
        Some(Self {
            kind,
            body: bytes.get(HEADER..end).unwrap_or(&[]),
        })
    }

    /// Returns the form type, for example [`FTXT`].
    pub const fn kind(&self) -> [u8; 4] {
        self.kind
    }

    /// Iterates over the chunks in order.
    ///
    /// A last chunk that is cut off is returned with the data that is there.
    pub const fn chunks(&self) -> Chunks<'a> {
        Chunks { rest: self.body }
    }
}

/// The chunks of a [`Form`]; see [`Form::chunks`].
#[derive(Clone, Debug)]
pub struct Chunks<'a> {
    rest: &'a [u8],
}

impl<'a> Iterator for Chunks<'a> {
    type Item = Chunk<'a>;

    fn next(&mut self) -> Option<Chunk<'a>> {
        let rest = self.rest;
        let name = word(rest, 0)?;
        let size = usize::try_from(u32::from_be_bytes(word(rest, 4)?)).ok()?;
        let available = &rest[CHUNK_HEADER..];
        let data = &available[..size.min(available.len())];
        let next = size.saturating_add(size & 1).min(available.len());
        self.rest = &available[next..];
        Some(Chunk { name, data })
    }
}

/// Builds a form of type `kind` from chunks.
///
/// # Errors
///
/// Returns [`Error::TooLarge`] if the form would exceed 4 GiB and
/// [`Error::OutOfMemory`] if the buffer cannot be allocated.
pub fn build(kind: [u8; 4], chunks: &[Chunk<'_>]) -> Result<Vec<u8>, Error> {
    let mut total = HEADER;
    for chunk in chunks {
        total = chunk
            .data
            .len()
            .checked_add(CHUNK_HEADER + (chunk.data.len() & 1))
            .and_then(|size| total.checked_add(size))
            .ok_or(Error::TooLarge)?;
    }
    let size = u32::try_from(total - 8).map_err(|_| Error::TooLarge)?;
    let mut out = Vec::new();
    out.try_reserve_exact(total)
        .map_err(|_| Error::OutOfMemory)?;
    out.extend_from_slice(&FORM);
    out.extend_from_slice(&size.to_be_bytes());
    out.extend_from_slice(&kind);
    for chunk in chunks {
        out.extend_from_slice(&chunk.name);
        // The sum above fits 32 bits, so each part does.
        out.extend_from_slice(&(chunk.data.len() as u32).to_be_bytes());
        out.extend_from_slice(chunk.data);
        if chunk.data.len() & 1 == 1 {
            out.push(0);
        }
    }
    Ok(out)
}

/// Joins the `CHRS` chunks of a `FTXT` form, or returns `None` if `clip` is
/// not one.
///
/// # Errors
///
/// Returns [`Error::OutOfMemory`] if the text cannot be allocated.
pub fn text(clip: &[u8]) -> Result<Option<Vec<u8>>, Error> {
    let Some(form) = Form::parse(clip).filter(|form| form.kind() == FTXT) else {
        return Ok(None);
    };
    let mut out = Vec::new();
    for chunk in form.chunks().filter(|chunk| chunk.name == CHRS) {
        out.try_reserve(chunk.data.len())
            .map_err(|_| Error::OutOfMemory)?;
        out.extend_from_slice(chunk.data);
    }
    Ok(Some(out))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_round_trip_and_padding() {
        let clip = build(
            FTXT,
            &[Chunk {
                name: CHRS,
                data: b"abc",
            }],
        )
        .unwrap();
        assert_eq!(clip, b"FORM\0\0\0\x10FTXTCHRS\0\0\0\x03abc\0");
        assert_eq!(text(&clip).unwrap().unwrap(), b"abc");
        let empty = build(
            FTXT,
            &[Chunk {
                name: CHRS,
                data: b"",
            }],
        )
        .unwrap();
        assert_eq!(text(&empty).unwrap().unwrap(), b"");
    }

    #[test]
    fn several_chunks_and_foreign_ones() {
        let parts = [
            Chunk {
                name: CHRS,
                data: b"one ",
            },
            Chunk {
                name: *b"FONS",
                data: b"x",
            },
            Chunk {
                name: CHRS,
                data: b"two",
            },
        ];
        let clip = build(FTXT, &parts).unwrap();
        assert_eq!(text(&clip).unwrap().unwrap(), b"one two");
        assert!(Form::parse(&clip).unwrap().chunks().eq(parts));
    }

    #[test]
    fn other_and_broken_clips() {
        assert_eq!(text(b"").unwrap(), None);
        assert_eq!(text(b"FORM\0\0\0").unwrap(), None);
        assert_eq!(text(b"plain text, no form").unwrap(), None);
        assert_eq!(text(&build(*b"ILBM", &[]).unwrap()).unwrap(), None);
        // Sizes larger than the data, up to the largest one.
        assert_eq!(
            text(b"FORM\xff\xff\xff\xffFTXTCHRS\xff\xff\xff\xffcut")
                .unwrap()
                .unwrap(),
            b"cut"
        );
        // A form size that ends inside the header or before the data.
        for size in 0..12u8 {
            let mut clip = *b"FORM\0\0\0\0FTXTCHRS\0\0\0\x01a\0";
            clip[7] = size;
            assert_eq!(text(&clip).unwrap().unwrap(), b"");
        }
        // Trailing bytes of a chunk header.
        assert_eq!(
            Form::parse(b"FORM\0\0\0\x0aFTXTCHRS\0\0")
                .unwrap()
                .chunks()
                .count(),
            0
        );
    }
}
