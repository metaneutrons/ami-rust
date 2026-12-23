//! ABI-v1 compiler and C-SDK inputs from an aros-toolchains release.
//!
//! `release/aros-toolchains.json` names the aros-toolchains release whose
//! compilers and `pc-x86_64` SDK ami-rust consumes, and the upstream AROS
//! commit both were built from. ami-rust builds no AROS SDK of its own.
//!
//! The compiler family is GNU (GCC 16.2.0) first, because aros-toolchains
//! releases GNU compilers from upstream AROS before LLVM. LLVM 23.1.0 follows
//! as soon as aros-toolchains releases it; the manifest admits both.
//!
//! The manifest may wait for a release: every asset is then `null` and every
//! production entry point refuses through [`require_pinned`]. A pinned
//! manifest must name every asset; a partly pinned one is refused, so a
//! release can never mix old and new inputs.

use crate::{
    Refusal, Result,
    digest::is_sha256_digest,
    json::{JsonProfile, parse_json_value},
};
use serde_json::{Map, Value};
use std::{collections::BTreeMap, path::Path};

/// Repository-relative path of the manifest.
pub const MANIFEST_PATH: &str = "release/aros-toolchains.json";
const SCHEMA: &str = "ami-rust-aros-toolchains-inputs-v1";
const AWAITING: &str = "AWAITING_AROS_TOOLCHAINS_RELEASE";
const PINNED: &str = "PINNED";
const PRODUCER_REPOSITORY: &str = "metaneutrons/aros-toolchains";
const UPSTREAM_REPOSITORY: &str = "aros-development-team/AROS";
const PROFILE: &str = "pc-x86_64";
const SDK_TARGET: &str = "x86_64-unknown-aros-abi1";
/// Compiler families and the exact version admitted for each.
const COMPILER_FAMILIES: [(CompilerFamily, &str, &str); 2] = [
    (CompilerFamily::Gnu, "gnu", "16.2.0"),
    (CompilerFamily::Llvm, "llvm", "23.1.0"),
];

/// Compiler family of the pinned aros-toolchains release.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CompilerFamily {
    /// GCC with binutils.
    Gnu,
    /// Clang with LLVM tools.
    Llvm,
}

impl CompilerFamily {
    /// The manifest spelling.
    pub fn name(self) -> &'static str {
        match self {
            Self::Gnu => "gnu",
            Self::Llvm => "llvm",
        }
    }
}

/// Hosts that need a compiler archive, sorted.
pub const HOSTS: [&str; 3] = ["linux-aarch64", "linux-x86_64", "macos-aarch64"];

/// One release asset.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Asset {
    pub name: String,
    pub url: String,
    pub bytes: u64,
    pub sha256: String,
    pub archive_root: String,
    /// `tar.xz` or `tar.gz`, taken from the asset name.
    pub format: &'static str,
}

/// A manifest that names every input.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PinnedInputs {
    pub release: String,
    pub upstream_commit: String,
    pub compiler_family: CompilerFamily,
    pub compiler_version: String,
    pub compilers: BTreeMap<String, Asset>,
    pub sdk: Asset,
    pub sources: Asset,
}

/// The manifest as checked: pinned, or waiting with the missing inputs named.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Inputs {
    Pinned(Box<PinnedInputs>),
    Awaiting { missing: Vec<String> },
}

/// A release asset as an input of the production plan.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RemoteInput<'a> {
    pub role: String,
    pub hosts: Vec<&'static str>,
    pub asset: &'a Asset,
}

impl PinnedInputs {
    /// Production-plan inputs: `native-link-tools-{host}` for each compiler,
    /// `abi1-csdk-archive` for the SDK and `aros-toolchains-sources` for the
    /// corresponding source.
    pub fn remote_inputs(&self) -> Vec<RemoteInput<'_>> {
        let mut inputs = self
            .compilers
            .iter()
            .map(|(host, asset)| RemoteInput {
                role: format!("native-link-tools-{host}"),
                hosts: HOSTS
                    .iter()
                    .copied()
                    .filter(|candidate| candidate == host)
                    .collect(),
                asset,
            })
            .collect::<Vec<_>>();
        for (role, asset) in [
            ("abi1-csdk-archive", &self.sdk),
            ("aros-toolchains-sources", &self.sources),
        ] {
            inputs.push(RemoteInput {
                role: role.to_owned(),
                hosts: HOSTS.to_vec(),
                asset,
            });
        }
        inputs
    }
}

impl Inputs {
    /// The pinned inputs, or a refusal that names what is still missing.
    pub fn require_pinned(self) -> Result<PinnedInputs> {
        match self {
            Self::Pinned(inputs) => Ok(*inputs),
            Self::Awaiting { missing } => Err(Refusal::new(format!(
                "{MANIFEST_PATH} waits for an aros-toolchains release; missing: {}",
                missing.join(", ")
            ))),
        }
    }
}

/// Reads and checks the manifest of a repository checkout.
pub fn read(repository_root: &Path) -> Result<Inputs> {
    let bytes = crate::files::read_regular_bounded(
        &repository_root.join(MANIFEST_PATH),
        JsonProfile::SdkComponentManifest.max_bytes(),
    )?;
    parse(&bytes)
}

/// Reads the manifest and refuses unless every input is pinned.
pub fn require_pinned(repository_root: &Path) -> Result<PinnedInputs> {
    read(repository_root)?.require_pinned()
}

/// Checks manifest bytes.
pub fn parse(bytes: &[u8]) -> Result<Inputs> {
    let value = parse_json_value(bytes, JsonProfile::SdkComponentManifest)?;
    let root = object(&value, "manifest")?;
    keys(
        root,
        &[
            "compiler", "producer", "schema", "sdk", "sources", "status", "upstream",
        ],
        "manifest",
    )?;
    if text(root, "schema")? != SCHEMA {
        return Err(refuse("unsupported schema"));
    }
    let status = text(root, "status")?;
    if status != AWAITING && status != PINNED {
        return Err(refuse(format!("unknown status {status:?}")));
    }

    let producer = object(field(root, "producer")?, "producer")?;
    keys(producer, &["release", "repository"], "producer")?;
    if text(producer, "repository")? != PRODUCER_REPOSITORY {
        return Err(refuse("producer is not metaneutrons/aros-toolchains"));
    }
    let release = optional_text(producer, "release")?;
    if let Some(release) = release {
        check_release_tag(release)?;
    }

    let upstream = object(field(root, "upstream")?, "upstream")?;
    keys(upstream, &["commit", "repository"], "upstream")?;
    if text(upstream, "repository")? != UPSTREAM_REPOSITORY {
        return Err(refuse("upstream is not aros-development-team/AROS"));
    }
    let commit = optional_text(upstream, "commit")?;
    if let Some(commit) = commit
        && (commit.len() != 40
            || !commit
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
    {
        return Err(refuse("upstream commit is not a full lowercase commit id"));
    }

    let compiler = object(field(root, "compiler")?, "compiler")?;
    keys(
        compiler,
        &["family", "hosts", "profile", "version"],
        "compiler",
    )?;
    if text(compiler, "profile")? != PROFILE {
        return Err(refuse("compiler is not a pc-x86_64 group"));
    }
    let family_name = text(compiler, "family")?;
    let compiler_version = text(compiler, "version")?;
    let Some((compiler_family, _, _)) = COMPILER_FAMILIES
        .iter()
        .find(|(_, name, version)| *name == family_name && *version == compiler_version)
    else {
        return Err(refuse(format!(
            "compiler {family_name} {compiler_version} is not admitted; admitted are gnu 16.2.0 and llvm 23.1.0"
        )));
    };
    let compiler_family = *compiler_family;
    let hosts = object(field(compiler, "hosts")?, "compiler hosts")?;
    keys(hosts, &HOSTS, "compiler hosts")?;

    let sdk = object(field(root, "sdk")?, "sdk")?;
    keys(sdk, &["archive", "profile", "target"], "sdk")?;
    if text(sdk, "target")? != SDK_TARGET || text(sdk, "profile")? != PROFILE {
        return Err(refuse("sdk is not the ABI-v1 pc-x86_64 SDK"));
    }

    let mut missing = Vec::new();
    if release.is_none() {
        missing.push("producer.release".to_owned());
    }
    if commit.is_none() {
        missing.push("upstream.commit".to_owned());
    }
    let mut compilers = BTreeMap::new();
    for host in HOSTS {
        match asset(
            field(hosts, host)?,
            release,
            &format!("compiler.hosts.{host}"),
        )? {
            Some(asset) => {
                compilers.insert(host.to_owned(), asset);
            }
            None => missing.push(format!("compiler.hosts.{host}")),
        }
    }
    let sdk_asset = asset(field(sdk, "archive")?, release, "sdk.archive")?;
    if sdk_asset.is_none() {
        missing.push("sdk.archive".to_owned());
    }
    let sources = asset(field(root, "sources")?, release, "sources")?;
    if sources.is_none() {
        missing.push("sources".to_owned());
    }

    match (status, missing.is_empty()) {
        (PINNED, true) => Ok(Inputs::Pinned(Box::new(PinnedInputs {
            release: release.unwrap_or_default().to_owned(),
            upstream_commit: commit.unwrap_or_default().to_owned(),
            compiler_family,
            compiler_version: compiler_version.to_owned(),
            compilers,
            sdk: sdk_asset.expect("checked above"),
            sources: sources.expect("checked above"),
        }))),
        (PINNED, false) => Err(refuse(format!(
            "status is PINNED but inputs are missing: {}",
            missing.join(", ")
        ))),
        (_, true) => Err(refuse(
            "every input is pinned but status still waits; set status to PINNED",
        )),
        (_, false) => Ok(Inputs::Awaiting { missing }),
    }
}

fn asset(value: &Value, release: Option<&str>, label: &str) -> Result<Option<Asset>> {
    if value.is_null() {
        return Ok(None);
    }
    let Some(release) = release else {
        return Err(refuse(format!("{label} is pinned before producer.release")));
    };
    let row = object(value, label)?;
    keys(row, &["archive_root", "bytes", "name", "sha256"], label)?;
    let name = text(row, "name")?;
    if name.is_empty()
        || name.starts_with('.')
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'+'))
    {
        return Err(refuse(format!("{label} has an unsafe asset name")));
    }
    let bytes = row
        .get("bytes")
        .and_then(Value::as_u64)
        .filter(|bytes| *bytes > 0)
        .ok_or_else(|| refuse(format!("{label} has no byte count")))?;
    let sha256 = text(row, "sha256")?;
    if !is_sha256_digest(sha256) {
        return Err(refuse(format!("{label} has no lowercase SHA-256 digest")));
    }
    let format = if name.ends_with(".tar.xz") {
        "tar.xz"
    } else if name.ends_with(".tar.gz") {
        "tar.gz"
    } else {
        return Err(refuse(format!("{label} is neither .tar.xz nor .tar.gz")));
    };
    let archive_root = text(row, "archive_root")?;
    if archive_root.is_empty() || archive_root.contains('/') || archive_root.starts_with('.') {
        return Err(refuse(format!("{label} has an unsafe archive root")));
    }
    Ok(Some(Asset {
        name: name.to_owned(),
        url: format!("https://github.com/{PRODUCER_REPOSITORY}/releases/download/{release}/{name}"),
        bytes,
        sha256: sha256.to_owned(),
        archive_root: archive_root.to_owned(),
        format,
    }))
}

fn check_release_tag(tag: &str) -> Result<()> {
    let version = tag
        .strip_prefix('v')
        .ok_or_else(|| refuse("producer.release is not a vMAJOR.MINOR.PATCH tag"))?;
    check_version(version).map_err(|_| refuse("producer.release is not a vMAJOR.MINOR.PATCH tag"))
}

fn check_version(version: &str) -> Result<()> {
    let parts: Vec<&str> = version.split('.').collect();
    if parts.len() == 3
        && parts
            .iter()
            .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
    {
        Ok(())
    } else {
        Err(refuse(format!("{version:?} is not MAJOR.MINOR.PATCH")))
    }
}

fn object<'a>(value: &'a Value, label: &str) -> Result<&'a Map<String, Value>> {
    value
        .as_object()
        .ok_or_else(|| refuse(format!("{label} is not an object")))
}

fn field<'a>(map: &'a Map<String, Value>, key: &str) -> Result<&'a Value> {
    map.get(key)
        .ok_or_else(|| refuse(format!("{key} is missing")))
}

fn text<'a>(map: &'a Map<String, Value>, key: &str) -> Result<&'a str> {
    field(map, key)?
        .as_str()
        .ok_or_else(|| refuse(format!("{key} is not a string")))
}

fn optional_text<'a>(map: &'a Map<String, Value>, key: &str) -> Result<Option<&'a str>> {
    let value = field(map, key)?;
    if value.is_null() {
        return Ok(None);
    }
    value
        .as_str()
        .map(Some)
        .ok_or_else(|| refuse(format!("{key} is neither a string nor null")))
}

fn keys(map: &Map<String, Value>, expected: &[&str], label: &str) -> Result<()> {
    let mut actual: Vec<&str> = map.keys().map(String::as_str).collect();
    actual.sort_unstable();
    let mut wanted = expected.to_vec();
    wanted.sort_unstable();
    if actual == wanted {
        Ok(())
    } else {
        Err(refuse(format!(
            "{label} keys are {actual:?}, expected {wanted:?}"
        )))
    }
}

fn refuse(message: impl std::fmt::Display) -> Refusal {
    Refusal::new(format!("{MANIFEST_PATH}: {message}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn asset_row(name: &str) -> Value {
        json!({
            "name": name,
            "bytes": 4096,
            "sha256": "a".repeat(64),
            "archive_root": "toolchain"
        })
    }

    fn pinned() -> Value {
        json!({
            "schema": SCHEMA,
            "status": PINNED,
            "producer": {"repository": PRODUCER_REPOSITORY, "release": "v0.2.0"},
            "upstream": {"repository": UPSTREAM_REPOSITORY, "commit": "4c877d05537cdaa6e67235884427b771916d8756"},
            "compiler": {
                "family": "gnu",
                "version": "16.2.0",
                "profile": "pc-x86_64",
                "hosts": {
                    "linux-aarch64": asset_row("gnu-linux-aarch64.tar.xz"),
                    "linux-x86_64": asset_row("gnu-linux-x86_64.tar.xz"),
                    "macos-aarch64": asset_row("gnu-macos-aarch64.tar.xz")
                }
            },
            "sdk": {"target": SDK_TARGET, "profile": "pc-x86_64", "archive": asset_row("sdk-pc-x86_64.tar.xz")},
            "sources": asset_row("sources.tar.xz")
        })
    }

    fn check(value: &Value) -> Result<Inputs> {
        parse(&serde_json::to_vec(value).unwrap())
    }

    #[test]
    fn committed_manifest_pins_one_release() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../..")
            .canonicalize()
            .unwrap();
        let inputs = require_pinned(&root).unwrap();
        assert_eq!(inputs.compiler_family, CompilerFamily::Gnu);
        assert_eq!(inputs.compilers.len(), 3);
        let release = "https://github.com/metaneutrons/aros-toolchains/releases/download/v0.2.0/";
        for input in inputs.remote_inputs() {
            assert!(input.asset.url.starts_with(release), "{}", input.asset.url);
        }
    }

    #[test]
    fn a_waiting_manifest_refuses_production() {
        let mut value = pinned();
        value["status"] = json!(AWAITING);
        value["sdk"]["archive"] = Value::Null;
        let inputs = check(&value).unwrap();
        assert!(matches!(&inputs, Inputs::Awaiting { missing } if *missing == ["sdk.archive"]));
        let error = inputs.require_pinned().unwrap_err().to_string();
        assert!(
            error.contains("waits for an aros-toolchains release"),
            "{error}"
        );
    }

    #[test]
    fn accepts_a_fully_pinned_manifest_and_derives_release_urls() {
        let Inputs::Pinned(inputs) = check(&pinned()).unwrap() else {
            panic!("pinned manifest was not admitted");
        };
        assert_eq!(inputs.compilers.len(), 3);
        assert_eq!(inputs.compiler_family, CompilerFamily::Gnu);
        let roles = inputs
            .remote_inputs()
            .into_iter()
            .map(|input| (input.role, input.hosts.len()))
            .collect::<Vec<_>>();
        assert_eq!(
            roles,
            [
                ("native-link-tools-linux-aarch64".to_owned(), 1),
                ("native-link-tools-linux-x86_64".to_owned(), 1),
                ("native-link-tools-macos-aarch64".to_owned(), 1),
                ("abi1-csdk-archive".to_owned(), 3),
                ("aros-toolchains-sources".to_owned(), 3),
            ]
        );
        assert_eq!(
            inputs.sdk.url,
            "https://github.com/metaneutrons/aros-toolchains/releases/download/v0.2.0/sdk-pc-x86_64.tar.xz"
        );
    }

    #[test]
    fn admits_gnu_first_and_llvm_later_only_at_their_versions() {
        let mut value = pinned();
        value["compiler"]["family"] = json!("llvm");
        value["compiler"]["version"] = json!("23.1.0");
        let Inputs::Pinned(inputs) = check(&value).unwrap() else {
            panic!("llvm manifest was not admitted");
        };
        assert_eq!(inputs.compiler_family, CompilerFamily::Llvm);
        for (family, version) in [
            ("gnu", "23.1.0"),
            ("llvm", "16.2.0"),
            ("gnu", "16.1.0"),
            ("llvm", "11.0.0"),
            ("msvc", "16.2.0"),
        ] {
            let mut value = pinned();
            value["compiler"]["family"] = json!(family);
            value["compiler"]["version"] = json!(version);
            assert!(check(&value).is_err(), "{family} {version} was admitted");
        }
    }

    #[test]
    fn refuses_a_pinned_status_with_a_missing_input() {
        let mut value = pinned();
        value["compiler"]["hosts"]["linux-aarch64"] = Value::Null;
        let error = check(&value).unwrap_err().to_string();
        assert!(error.contains("compiler.hosts.linux-aarch64"), "{error}");
    }

    #[test]
    fn refuses_a_complete_manifest_that_still_waits() {
        let mut value = pinned();
        value["status"] = json!(AWAITING);
        assert!(check(&value).is_err());
    }

    #[test]
    fn refuses_assets_without_a_release_and_foreign_sources() {
        let mut value = pinned();
        value["producer"]["release"] = Value::Null;
        value["status"] = json!(AWAITING);
        assert!(
            check(&value)
                .unwrap_err()
                .to_string()
                .contains("before producer.release")
        );

        let mut value = pinned();
        value["upstream"]["repository"] = json!("someone/AROS-fork");
        assert!(check(&value).is_err());

        let mut value = pinned();
        value["producer"]["repository"] = json!("someone/toolchains");
        assert!(check(&value).is_err());
    }

    #[test]
    fn refuses_malformed_assets_and_unknown_keys() {
        for (pointer, replacement) in [
            ("/sdk/archive/sha256", json!("A".repeat(64))),
            ("/sdk/archive/name", json!("../escape.tar.xz")),
            ("/sdk/archive/name", json!("sdk.zip")),
            ("/sdk/archive/archive_root", json!("a/b")),
            ("/sdk/archive/bytes", json!(0)),
            ("/upstream/commit", json!("4c877d0553")),
            ("/producer/release", json!("latest")),
        ] {
            let mut value = pinned();
            *value.pointer_mut(pointer).unwrap() = replacement;
            assert!(check(&value).is_err(), "{pointer} was admitted");
        }
        let mut value = pinned();
        value["compiler"]["hosts"]["macos-x86_64"] = Value::Null;
        assert!(check(&value).is_err());
        let mut value = pinned();
        value["extra"] = json!(1);
        assert!(check(&value).is_err());
    }
}
