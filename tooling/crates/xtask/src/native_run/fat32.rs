//! Writes an SD card image with one FAT32 partition, without an external tool.
//!
//! The image is made for a guest that starts from it. Every file is stored in
//! one piece, every entry has a long name, and the times are fixed, so the same
//! input gives the same image.

use ami_rust_core::{Refusal, Result};
use std::{
    collections::BTreeMap,
    fs::File,
    io::{self, Seek, SeekFrom, Write},
    path::PathBuf,
};

const SECTOR: u64 = 512;
const SECTORS_PER_CLUSTER: u64 = 16;
const CLUSTER: usize = (SECTOR * SECTORS_PER_CLUSTER) as usize;
const RESERVED: u64 = 32;
const CARD_BYTES: u64 = 8 << 30;
const PARTITION_START: u64 = 8192;
const PARTITION_SECTORS: u64 = 8_372_224;
const ROOT: u32 = 2;
const END: u32 = 0x0fff_ffff;
/// 1 January 2026 in the format of a directory entry.
const DATE: u16 = ((2026 - 1980) << 9) | (1 << 5) | 1;

pub(super) enum Node {
    Directory(BTreeMap<String, Node>),
    File(PathBuf),
    Text(String),
}

/// The place where later files go: an empty directory of one cluster, and the
/// first cluster that is free.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Slot {
    pub(super) directory: u32,
    pub(super) free: u32,
}

/// Writes a card with the contents `root`. `slot` names an empty directory of
/// the root that [`fill`] can fill later.
pub(super) fn create(image: &mut File, root: &BTreeMap<String, Node>, slot: &str) -> Result<Slot> {
    image.set_len(CARD_BYTES)?;
    let mut mbr = [0_u8; SECTOR as usize];
    mbr[446] = 0x80;
    mbr[447..450].copy_from_slice(&[0xfe, 0xff, 0xff]);
    mbr[450] = 0x0c;
    mbr[451..454].copy_from_slice(&[0xfe, 0xff, 0xff]);
    mbr[454..458].copy_from_slice(&(PARTITION_START as u32).to_le_bytes());
    mbr[458..462].copy_from_slice(&(PARTITION_SECTORS as u32).to_le_bytes());
    mbr[510..].copy_from_slice(&[0x55, 0xaa]);
    write_at(image, 0, &mbr)?;

    let boot = boot_sector();
    let mut information = [0_u8; SECTOR as usize];
    information[..4].copy_from_slice(b"RRaA");
    information[484..488].copy_from_slice(b"rrAa");
    information[488..496].fill(0xff);
    information[510..].copy_from_slice(&[0x55, 0xaa]);
    for copy in [0, 6] {
        write_at(image, (PARTITION_START + copy) * SECTOR, &boot)?;
        write_at(image, (PARTITION_START + copy + 1) * SECTOR, &information)?;
    }

    let mut volume = Volume { image, free: ROOT };
    volume.entry(0, 0x0fff_fff8)?;
    volume.entry(1, END)?;
    let own = volume.allocate(directory_bytes(root)? as u64)?;
    let directories = volume.directory(root, own, None)?;
    let directory = *directories
        .get(slot)
        .ok_or_else(|| Refusal::new("the card has no directory for the run"))?;
    Ok(Slot {
        directory,
        free: volume.free,
    })
}

/// Puts `files` into the empty directory of a card that [`create`] wrote.
pub(super) fn fill(image: &mut File, slot: Slot, files: &BTreeMap<String, Node>) -> Result<()> {
    if directory_bytes(files)? > CLUSTER {
        return Err(Refusal::new("too many files for one run"));
    }
    let mut volume = Volume {
        image,
        free: slot.free,
    };
    volume.directory(files, slot.directory, Some(0))?;
    Ok(())
}

fn fat_sectors() -> u64 {
    let per_sector = (256 * SECTORS_PER_CLUSTER + 2) / 2;
    (PARTITION_SECTORS - RESERVED).div_ceil(per_sector)
}

fn clusters() -> u64 {
    (PARTITION_SECTORS - RESERVED - 2 * fat_sectors()) / SECTORS_PER_CLUSTER
}

fn boot_sector() -> [u8; SECTOR as usize] {
    let mut boot = [0_u8; SECTOR as usize];
    boot[..3].copy_from_slice(&[0xeb, 0x58, 0x90]);
    boot[3..11].copy_from_slice(b"AMI-RUST");
    boot[11..13].copy_from_slice(&(SECTOR as u16).to_le_bytes());
    boot[13] = SECTORS_PER_CLUSTER as u8;
    boot[14..16].copy_from_slice(&(RESERVED as u16).to_le_bytes());
    boot[16] = 2;
    boot[21] = 0xf8;
    boot[24..26].copy_from_slice(&63_u16.to_le_bytes());
    boot[26..28].copy_from_slice(&255_u16.to_le_bytes());
    boot[28..32].copy_from_slice(&(PARTITION_START as u32).to_le_bytes());
    boot[32..36].copy_from_slice(&(PARTITION_SECTORS as u32).to_le_bytes());
    boot[36..40].copy_from_slice(&(fat_sectors() as u32).to_le_bytes());
    boot[44..48].copy_from_slice(&ROOT.to_le_bytes());
    boot[48..50].copy_from_slice(&1_u16.to_le_bytes());
    boot[50..52].copy_from_slice(&6_u16.to_le_bytes());
    boot[64] = 0x80;
    boot[66] = 0x29;
    boot[67..71].copy_from_slice(&0x0bfd_15f8_u32.to_le_bytes());
    boot[71..82].copy_from_slice(b"AROS       ");
    boot[82..90].copy_from_slice(b"FAT32   ");
    boot[510..].copy_from_slice(&[0x55, 0xaa]);
    boot
}

struct Volume<'a> {
    image: &'a mut File,
    free: u32,
}

impl Volume<'_> {
    fn entry(&mut self, cluster: u32, value: u32) -> Result<()> {
        for copy in 0..2 {
            let fat = (PARTITION_START + RESERVED + copy * fat_sectors()) * SECTOR;
            write_at(
                self.image,
                fat + u64::from(cluster) * 4,
                &value.to_le_bytes(),
            )?;
        }
        Ok(())
    }

    /// Reserves clusters that follow one another and returns the first one.
    fn allocate(&mut self, bytes: u64) -> Result<u32> {
        let count = bytes.div_ceil(CLUSTER as u64);
        if count == 0 {
            return Ok(0);
        }
        let first = self.free;
        if u64::from(first) + count > clusters() + 2 {
            return Err(Refusal::new("the files do not fit the card"));
        }
        self.free += count as u32;
        let mut chain = Vec::with_capacity(count as usize * 4);
        for cluster in first..self.free - 1 {
            chain.extend_from_slice(&(cluster + 1).to_le_bytes());
        }
        chain.extend_from_slice(&END.to_le_bytes());
        for copy in 0..2 {
            let fat = (PARTITION_START + RESERVED + copy * fat_sectors()) * SECTOR;
            write_at(self.image, fat + u64::from(first) * 4, &chain)?;
        }
        Ok(first)
    }

    fn seek(&mut self, cluster: u32) -> Result<()> {
        let data = PARTITION_START + RESERVED + 2 * fat_sectors();
        let sector = data + u64::from(cluster - 2) * SECTORS_PER_CLUSTER;
        self.image.seek(SeekFrom::Start(sector * SECTOR))?;
        Ok(())
    }

    /// Writes a directory whose clusters are reserved and everything below it.
    /// `parent` is none for the root. Returns where its directories are.
    fn directory(
        &mut self,
        entries: &BTreeMap<String, Node>,
        own: u32,
        parent: Option<u32>,
    ) -> Result<BTreeMap<String, u32>> {
        let mut raw = Vec::new();
        let mut directories = BTreeMap::new();
        match parent {
            None => raw.extend_from_slice(&record(*b"AROS       ", 0x08, 0, 0)),
            Some(parent) => {
                raw.extend_from_slice(&record(*b".          ", 0x10, own, 0));
                raw.extend_from_slice(&record(*b"..         ", 0x10, parent, 0));
            }
        }
        for (index, (name, node)) in entries.iter().enumerate() {
            let mut short = *b"           ";
            short[..8].copy_from_slice(format!("{index:08X}").as_bytes());
            let (attributes, cluster, bytes) = match node {
                Node::Directory(children) => {
                    let cluster = self.allocate(directory_bytes(children)? as u64)?;
                    let up = if parent.is_none() { 0 } else { own };
                    self.directory(children, cluster, Some(up))?;
                    directories.insert(name.clone(), cluster);
                    (0x10, cluster, 0)
                }
                Node::Text(text) => {
                    let cluster = self.allocate(text.len() as u64)?;
                    if cluster != 0 {
                        self.seek(cluster)?;
                        self.image.write_all(text.as_bytes())?;
                    }
                    (0x20, cluster, text.len() as u64)
                }
                Node::File(path) => {
                    let mut source = File::open(path)?;
                    let bytes = source.metadata()?.len();
                    let cluster = self.allocate(bytes)?;
                    if cluster != 0 {
                        self.seek(cluster)?;
                        if io::copy(&mut source, self.image)? != bytes {
                            return Err(Refusal::new("a file changed while it was copied"));
                        }
                    }
                    (0x20, cluster, bytes)
                }
            };
            let bytes = u32::try_from(bytes)
                .map_err(|_| Refusal::new("a file is too large for the card"))?;
            raw.extend_from_slice(&long_name(name, &short)?);
            raw.extend_from_slice(&record(short, attributes, cluster, bytes));
        }
        raw.resize(raw.len().next_multiple_of(CLUSTER), 0);
        self.seek(own)?;
        self.image.write_all(&raw)?;
        Ok(directories)
    }
}

/// The size of a directory with its first entries and the empty one that ends it.
fn directory_bytes(entries: &BTreeMap<String, Node>) -> Result<usize> {
    let mut count = 3;
    for name in entries.keys() {
        count += 1 + units(name)?.len().div_ceil(13);
    }
    Ok(count * 32)
}

fn units(name: &str) -> Result<Vec<u16>> {
    let units = name.encode_utf16().collect::<Vec<_>>();
    if units.is_empty() || units.len() > 255 || name.contains(['/', '\\', ':', '\0']) {
        return Err(Refusal::new(format!(
            "not a file name for the card: {name:?}"
        )));
    }
    Ok(units)
}

fn record(name: [u8; 11], attributes: u8, cluster: u32, bytes: u32) -> [u8; 32] {
    let mut raw = [0_u8; 32];
    raw[..11].copy_from_slice(&name);
    raw[11] = attributes;
    for at in [16, 18, 24] {
        raw[at..at + 2].copy_from_slice(&DATE.to_le_bytes());
    }
    raw[20..22].copy_from_slice(&((cluster >> 16) as u16).to_le_bytes());
    raw[26..28].copy_from_slice(&(cluster as u16).to_le_bytes());
    raw[28..].copy_from_slice(&bytes.to_le_bytes());
    raw
}

fn long_name(name: &str, short: &[u8; 11]) -> Result<Vec<u8>> {
    let sum = short
        .iter()
        .fold(0_u8, |sum, byte| sum.rotate_right(1).wrapping_add(*byte));
    let units = units(name)?;
    let count = units.len().div_ceil(13);
    let mut raw = Vec::with_capacity(count * 32);
    for part in (0..count).rev() {
        let mut entry = [0_u8; 32];
        entry[0] = (part + 1) as u8 | if part + 1 == count { 0x40 } else { 0 };
        entry[11] = 0x0f;
        entry[13] = sum;
        for slot in 0..13 {
            let index = part * 13 + slot;
            let unit = match index.cmp(&units.len()) {
                std::cmp::Ordering::Less => units[index],
                std::cmp::Ordering::Equal => 0,
                std::cmp::Ordering::Greater => 0xffff,
            };
            let at = match slot {
                0..5 => 1 + slot * 2,
                5..11 => 14 + (slot - 5) * 2,
                _ => 28 + (slot - 11) * 2,
            };
            entry[at..at + 2].copy_from_slice(&unit.to_le_bytes());
        }
        raw.extend_from_slice(&entry);
    }
    Ok(raw)
}

fn write_at(image: &mut File, at: u64, bytes: &[u8]) -> Result<()> {
    image.seek(SeekFrom::Start(at))?;
    image.write_all(bytes)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::temporary_root;
    use std::io::Read;

    fn read(image: &mut File, at: u64, bytes: usize) -> Vec<u8> {
        let mut raw = vec![0; bytes];
        image.seek(SeekFrom::Start(at)).unwrap();
        image.read_exact(&mut raw).unwrap();
        raw
    }

    fn chain(image: &mut File, mut cluster: u32) -> Vec<u8> {
        let mut raw = Vec::new();
        while (2..0x0fff_fff8).contains(&cluster) {
            let data = PARTITION_START + RESERVED + 2 * fat_sectors();
            let at = (data + u64::from(cluster - 2) * SECTORS_PER_CLUSTER) * SECTOR;
            raw.extend(read(image, at, CLUSTER));
            let fat = (PARTITION_START + RESERVED) * SECTOR + u64::from(cluster) * 4;
            let second = fat + fat_sectors() * SECTOR;
            let next = read(image, fat, 4);
            assert_eq!(next, read(image, second, 4));
            cluster = u32::from_le_bytes(next.try_into().unwrap());
        }
        raw
    }

    /// Lists a directory by its long names: attributes, first cluster, size.
    fn list(image: &mut File, cluster: u32) -> BTreeMap<String, (u8, u32, u32)> {
        let raw = chain(image, cluster);
        let mut found = BTreeMap::new();
        let mut long = Vec::new();
        for entry in raw.chunks(32).take_while(|entry| entry[0] != 0) {
            if entry[11] == 0x0f {
                let mut part = Vec::new();
                for range in [1..11, 14..26, 28..32] {
                    part.extend(
                        entry[range]
                            .chunks(2)
                            .map(|unit| u16::from_le_bytes([unit[0], unit[1]])),
                    );
                }
                part.extend(std::mem::take(&mut long));
                long = part;
                continue;
            }
            let name = if long.is_empty() {
                String::from_utf8(entry[..11].to_vec()).unwrap()
            } else {
                let end = long
                    .iter()
                    .position(|unit| *unit == 0)
                    .unwrap_or(long.len());
                String::from_utf16(&long[..end]).unwrap()
            };
            long.clear();
            let half = |at: usize| u32::from(u16::from_le_bytes([entry[at], entry[at + 1]]));
            let bytes = u32::from_le_bytes(entry[28..32].try_into().unwrap());
            found.insert(name, (entry[11], (half(20) << 16) | half(26), bytes));
        }
        found
    }

    #[test]
    fn files_and_directories_are_read_back() {
        let temporary = temporary_root("native-run-fat32");
        std::fs::create_dir(&temporary).unwrap();
        let large = temporary.join("large");
        let contents = (0..CLUSTER * 3 + 5)
            .map(|index| index as u8)
            .collect::<Vec<_>>();
        std::fs::write(&large, &contents).unwrap();
        let many = (0..300)
            .map(|index| (format!("file number {index}"), Node::Text(String::new())))
            .collect();
        let root = BTreeMap::from([
            (
                "Devs".to_owned(),
                Node::Directory(BTreeMap::from([(
                    "a name of 26 characters ok".to_owned(),
                    Node::File(large),
                )])),
            ),
            ("Many".to_owned(), Node::Directory(many)),
            ("nr".to_owned(), Node::Directory(BTreeMap::new())),
            ("exactly13char".to_owned(), Node::Text("text".to_owned())),
        ]);
        let mut image = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(temporary.join("card"))
            .unwrap();
        let slot = create(&mut image, &root, "nr").unwrap();
        fill(
            &mut image,
            slot,
            &BTreeMap::from([("prog".to_owned(), Node::Text("program".to_owned()))]),
        )
        .unwrap();

        let top = list(&mut image, ROOT);
        assert_eq!(top["AROS       "].0, 0x08);
        assert_eq!(top["exactly13char"].2, 4);
        assert_eq!(top["nr"].1, slot.directory);
        let devs = list(&mut image, top["Devs"].1);
        let (_, cluster, bytes) = devs["a name of 26 characters ok"];
        assert_eq!(bytes as usize, contents.len());
        assert_eq!(chain(&mut image, cluster)[..contents.len()], contents);
        assert_eq!(list(&mut image, top["Many"].1).len(), 302);
        let run = list(&mut image, slot.directory);
        assert_eq!(run["..         "].1, 0);
        assert_eq!(chain(&mut image, run["prog"].1)[..7], *b"program");
        std::fs::remove_dir_all(temporary).unwrap();
    }

    #[test]
    fn a_name_or_a_set_of_files_that_does_not_fit_is_refused() {
        assert!(units("a:b").is_err());
        assert!(units("").is_err());
        assert!(units(&"x".repeat(256)).is_err());
        let files = (0..100)
            .map(|index| {
                (
                    format!("a long file name {index}"),
                    Node::Text(String::new()),
                )
            })
            .collect::<BTreeMap<_, _>>();
        let temporary = temporary_root("native-run-fat32-full");
        std::fs::create_dir(&temporary).unwrap();
        let mut image = File::create_new(temporary.join("card")).unwrap();
        let slot = Slot {
            directory: 3,
            free: 4,
        };
        assert!(fill(&mut image, slot, &files).is_err());
        std::fs::remove_dir_all(temporary).unwrap();
    }
}
