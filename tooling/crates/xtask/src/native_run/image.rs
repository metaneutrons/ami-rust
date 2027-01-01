//! The pinned AROS images: download, digest check and the copy for the runs.

use super::{
    DEBUG_DEVICE,
    fat32::{self, Node},
    tool, with_extension,
};
use ami_rust_core::{Refusal, Result, digest::sha256_file};
use serde::Deserialize;
use std::{
    collections::BTreeMap,
    fs::{self, File},
    path::{Path, PathBuf},
    process::Command,
};

/// Part of the name of a prepared copy. A change of the preparation needs a new one.
const PREPARATION: &str = "2";

/// The desktop appears only after `S:User-Startup`, so the work is done in the background. The
/// second CD can be mounted late, and the guest can lose it once for a moment soon after it was found.
/// The hook therefore waits before it uses the CD, and tries again until the script has made
/// `RAM:nr-started`.
const HOOK_START: &str = "C:Run <NIL: >NIL: C:Execute S:nr-hook\n";
const HOOK_TRY: &str = "If NOT EXISTS RAM:nr-started
    If EXISTS NATIVERUN:run.script
        C:Wait 5
    EndIf
    If EXISTS NATIVERUN:run.script
        Echo \"NR-TRY\" >>RAM:nr-tries
        C:NewShell WINDOW \"CON:0/20/800/530/native-run/CLOSE\" FROM NATIVERUN:run.script STACK 131072
        C:Wait 4
    EndIf
    C:Wait 1
EndIf
";
const HOOK_TRIES: usize = 60;

const MEMORY_DEVICE: &str =
    "Handler = L:ram-handler\nStackSize = 16384\nPriority = 5\nGlobVec = -1\nActivate = 1\n";
/// `Execute` needs `T:` when a script runs another one.
const PI_STARTUP: &str = "FailAt 1000\nMakeDir RAM:T\nAssign T: RAM:T\nExecute SYS:nr/start\n";
/// Drawers that no test needs.
const LEFT_OUT: [&str; 6] = [
    "Demos",
    "Demos.info",
    "Developer",
    "Developer.info",
    "Tools",
    "Locale",
];
/// The drivers for the sound hardware of the Raspberry Pi stop in QEMU.
const PI_SOUND: [&str; 6] = [
    "AHI/rpihdmi.audio",
    "AHI/rpipwm.audio",
    "AHI/rpii2s.audio",
    "AudioModes/RPIHDMI",
    "AudioModes/RPIPWM",
    "AudioModes/RPII2S",
];

#[derive(Deserialize)]
struct Manifest {
    platforms: Vec<Entry>,
}

#[derive(Deserialize)]
struct Entry {
    name: String,
    target: String,
    image: Image,
}

#[derive(Deserialize)]
struct Image {
    sources: Vec<String>,
    file: String,
    sha256: String,
}

pub(super) struct Platform {
    name: String,
    target: String,
    sources: Vec<String>,
    file: String,
    pub(super) sha256: String,
}

impl Platform {
    pub(super) fn read(repository: &Path, name: &str) -> Result<Self> {
        let raw = fs::read(repository.join("tests/programs.json"))?;
        let manifest: Manifest = serde_json::from_slice(&raw)
            .map_err(|error| Refusal::new(format!("tests/programs.json: {error}")))?;
        let entry = manifest
            .platforms
            .into_iter()
            .find(|entry| entry.name == name)
            .ok_or_else(|| Refusal::new(format!("tests/programs.json has no platform {name:?}")))?;
        let platform = Self {
            name: entry.name,
            target: entry.target,
            sources: entry.image.sources,
            file: entry.image.file,
            sha256: entry.image.sha256,
        };
        let plain = |text: &str| {
            !text.is_empty() && !text.starts_with('.') && !text.contains(['/', '*', '?', '['])
        };
        if !plain(&platform.name)
            || !plain(&platform.file)
            || !ami_rust_core::digest::is_sha256_digest(&platform.sha256)
            || platform.sources.is_empty()
            || platform
                .sources
                .iter()
                .any(|source| !source.starts_with("https://"))
        {
            return Err(Refusal::new(format!(
                "tests/programs.json does not describe the image of {name} completely"
            )));
        }
        Ok(platform)
    }

    pub(super) fn is_aarch64(&self) -> bool {
        self.target.starts_with("aarch64-")
    }
}

/// What the preparation leaves for the runs.
pub(super) struct Prepared {
    /// The boot CD, or the SD card.
    pub(super) image: PathBuf,
    /// The unpacked system with the kernel and the device trees (AArch64).
    pub(super) system: PathBuf,
    /// The place for the files of a run on the SD card (AArch64).
    pub(super) slot: fat32::Slot,
}

/// Returns the prepared copy of the image and makes it first when there is none.
/// Runs that start together wait for the one that makes it.
pub(super) fn prepare(platform: &Platform, cache: &Path) -> Result<Prepared> {
    fs::create_dir_all(cache)?;
    let lock = File::create(cache.join(format!("{}.lock", platform.name)))?;
    lock.lock()?;
    let directory = cache.join(format!(
        "{}-{}-{PREPARATION}",
        platform.name,
        &platform.sha256[..16]
    ));
    let slot_file = directory.join("slot");
    if !slot_file.exists() {
        let original = original(platform, cache)?;
        if directory.exists() {
            fs::remove_dir_all(&directory)?;
        }
        fs::create_dir(&directory)?;
        let slot = if platform.is_aarch64() {
            sd_card(&original, &directory)?
        } else {
            boot_cd(platform, &original, &directory)?;
            fat32::Slot {
                directory: 0,
                free: 0,
            }
        };
        fs::write(&slot_file, format!("{} {}", slot.directory, slot.free))?;
    }
    let text = fs::read_to_string(&slot_file)?;
    let (own, free) = text
        .split_once(' ')
        .and_then(|(own, free)| Some((own.parse().ok()?, free.parse().ok()?)))
        .ok_or_else(|| Refusal::new(format!("remove the damaged {}", directory.display())))?;
    Ok(Prepared {
        image: directory.join("image"),
        system: directory.join("system"),
        slot: fat32::Slot {
            directory: own,
            free,
        },
    })
}

/// The unchanged image: from the cache, or else from the first source that has it.
fn original(platform: &Platform, cache: &Path) -> Result<PathBuf> {
    let directory = cache.join("images").join(&platform.sha256);
    let file = directory.join(&platform.file);
    if file.exists() {
        check(&file, &platform.sha256)?;
        return Ok(file);
    }
    fs::create_dir_all(&directory)?;
    let download = directory.join("download");
    let mut failures = Vec::new();
    for source in &platform.sources {
        eprintln!("downloading {source}");
        let fetched = tool(
            Command::new("curl")
                .args(["--fail", "--silent", "--show-error", "--location"])
                .args(["--proto", "=https", "--proto-redir", "=https"])
                .args(["--retry", "2", "--connect-timeout", "30", "--output"])
                .arg(&download)
                .arg(source),
        )
        .and_then(|_| {
            let found = if source.ends_with(".zip") {
                let found = with_extension(&download, ".member");
                let status = Command::new("unzip")
                    .args(["-p", "-q"])
                    .arg(&download)
                    .arg(format!("*/{}", platform.file))
                    .stdout(File::create(&found)?)
                    .status()
                    .map_err(|error| Refusal::new(format!("could not start unzip: {error}")))?;
                if !status.success() {
                    return Err(Refusal::new(format!("no {} in the archive", platform.file)));
                }
                found
            } else {
                download.clone()
            };
            check(&found, &platform.sha256)?;
            fs::rename(found, &file)?;
            Ok(())
        });
        for left in [&download, &with_extension(&download, ".member")] {
            if left.exists() {
                fs::remove_file(left)?;
            }
        }
        match fetched {
            Ok(()) => return Ok(file),
            Err(error) => failures.push(format!("{source}: {error}")),
        }
    }
    Err(Refusal::new(format!(
        "no source has the image of {}; a copy with the SHA-256 {} can be put at {} ({})",
        platform.name,
        platform.sha256,
        file.display(),
        failures.join("; ")
    )))
}

fn check(file: &Path, expected: &str) -> Result<()> {
    let found = sha256_file(&fs::canonicalize(file)?)?;
    if found != expected {
        return Err(Refusal::new(format!(
            "{} has the SHA-256 {found}, the pin is {expected}",
            file.display()
        )));
    }
    Ok(())
}

/// The boot CD with a boot menu that does not wait, debug output on the serial
/// port, and the hook that starts the script.
fn boot_cd(platform: &Platform, original: &Path, directory: &Path) -> Result<()> {
    let menu = directory.join("grub.cfg");
    tool(
        Command::new("xorriso")
            .args(["-osirrox", "on", "-indev"])
            .arg(original)
            .args(["-extract", "/boot/grub/grub.cfg"])
            .arg(&menu),
    )?;
    let changed = boot_menu(
        &fs::read_to_string(&menu)?,
        platform.target.ends_with("-abi11"),
    )?;
    fs::remove_file(&menu)?;
    fs::write(&menu, changed)?;
    let startup = directory.join("user-startup");
    fs::write(&startup, HOOK_START)?;
    let hook = directory.join("nr-hook");
    fs::write(&hook, format!("FailAt 21\n{}", HOOK_TRY.repeat(HOOK_TRIES)))?;
    let image = directory.join("image");
    fs::copy(original, &image)?;
    tool(
        Command::new("xorriso")
            .arg("-dev")
            .arg(&image)
            .args(["-boot_image", "any", "keep", "-update"])
            .arg(&menu)
            .args(["/boot/grub/grub.cfg", "-update"])
            .arg(&startup)
            .args(["/S/User-Startup", "-update"])
            .arg(&hook)
            .arg("/S/nr-hook"),
    )?;
    Ok(())
}

fn boot_menu(menu: &str, abi11: bool) -> Result<String> {
    let changes: &[(&str, &str)] = if abi11 {
        &[
            ("set timeout=5", "set timeout=0"),
            (
                "bootstrap.gz vesa=1024x768 ATA=32bit $bootstrap_flags",
                "bootstrap.gz vesa=1024x768 ATA=32bit debug=serial $bootstrap_flags",
            ),
        ]
    } else {
        // Entry 3 is the one with a VESA screen.
        &[
            ("set default=0", "set default=3"),
            ("set timeout=5", "set timeout=0"),
            (
                "bootstrap.xz vesa=1024x768x8",
                "bootstrap.xz vesa=1024x768x8 debug=serial",
            ),
        ]
    };
    let mut menu = menu.to_owned();
    for (from, to) in changes {
        if !menu.contains(from) {
            return Err(Refusal::new(format!(
                "the boot menu of the image has no {from:?}"
            )));
        }
        menu = menu.replace(from, to);
    }
    Ok(menu)
}

/// The SD card with the system of the archive. Kernel, ROM and device tree go
/// to QEMU directly, so the firmware of the Raspberry Pi is not involved.
fn sd_card(archive: &Path, directory: &Path) -> Result<fat32::Slot> {
    let system = directory.join("system");
    fs::create_dir(&system)?;
    tool(
        Command::new("tar")
            .arg("-xjf")
            .arg(archive)
            .arg("-C")
            .arg(&system)
            .args(["--strip-components", "1"]),
    )?;
    let devices = system.join("Devs");
    for name in PI_SOUND {
        fs::remove_file(devices.join(name))?;
    }
    fs::copy(
        system.join("Storage/AudioModes/VOID"),
        devices.join("AudioModes/VOID"),
    )?;
    let mut root = tree(&system)?;
    root.retain(|name, _| {
        !LEFT_OUT.contains(&name.as_str())
            && ![".dtb", ".elf", ".img", ".rom"]
                .iter()
                .any(|end| name.ends_with(end))
    });
    let Some(Node::Directory(scripts)) = root.get_mut("S") else {
        return Err(Refusal::new("the system has no drawer S"));
    };
    scripts.insert(
        "Startup-Sequence".to_owned(),
        Node::Text(PI_STARTUP.to_owned()),
    );
    let text = |text: &str| Node::Text(text.to_owned());
    root.insert(
        "nr-devices".to_owned(),
        Node::Directory(BTreeMap::from([
            ("NRDBG".to_owned(), text(DEBUG_DEVICE)),
            ("NATIVERUN".to_owned(), text(MEMORY_DEVICE)),
        ])),
    );
    root.insert("nr".to_owned(), Node::Directory(BTreeMap::new()));
    fat32::create(&mut File::create_new(directory.join("image"))?, &root, "nr")
}

fn tree(directory: &Path) -> Result<BTreeMap<String, Node>> {
    let mut nodes = BTreeMap::new();
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| Refusal::new("the system has a file name that is not UTF-8"))?;
        let kind = entry.file_type()?;
        let node = if kind.is_dir() {
            Node::Directory(tree(&entry.path())?)
        } else if kind.is_file() {
            Node::File(entry.path())
        } else {
            return Err(Refusal::new(format!(
                "neither a file nor a directory: {}",
                entry.path().display()
            )));
        };
        nodes.insert(name, node);
    }
    Ok(nodes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::temporary_root;

    #[test]
    fn the_boot_menu_is_changed_or_refused() {
        let menu = "set default=0\nset timeout=5\nmultiboot bootstrap.xz vesa=1024x768x8 x\n";
        assert_eq!(
            boot_menu(menu, false).unwrap(),
            "set default=3\nset timeout=0\nmultiboot bootstrap.xz vesa=1024x768x8 debug=serial x\n"
        );
        assert!(boot_menu(menu, true).is_err());
        assert!(boot_menu("set timeout=5\n", false).is_err());
    }

    #[test]
    fn every_platform_of_the_repository_is_complete() {
        let repository = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
        for name in ["abi1", "abi11", "aarch64-abi1"] {
            Platform::read(&repository, name).unwrap();
        }
        assert!(Platform::read(&repository, "abi2").is_err());
    }

    #[test]
    fn a_cached_image_with_another_digest_is_refused() {
        let cache = temporary_root("native-run-image");
        let platform = |sha256: &str| Platform {
            name: "test".to_owned(),
            target: "x86_64-unknown-aros-abi1".to_owned(),
            sources: vec!["https://invalid.invalid/image".to_owned()],
            file: "image".to_owned(),
            sha256: sha256.to_owned(),
        };
        let digest = ami_rust_core::digest::sha256_bytes(b"image");
        for (sha256, accepted) in [(digest, true), ("0".repeat(64), false)] {
            let directory = cache.join("images").join(&sha256);
            fs::create_dir_all(&directory).unwrap();
            fs::write(directory.join("image"), b"image").unwrap();
            assert_eq!(original(&platform(&sha256), &cache).is_ok(), accepted);
        }
        fs::remove_dir_all(cache).unwrap();
    }
}
