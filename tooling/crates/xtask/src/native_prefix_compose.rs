//! Internal maintainer caller for the fixed native-prefix assembler.
//!
//! Source-built linker provenance is verified by the outer workflow and attached
//! to this composition receipt; this command checks the artifact identity only.

use ami_rust_core::{
    Refusal, Result,
    aros_targets::{
        AARCH64_COMPILER_PREFIX, AARCH64_CSDK_PREFIX, ABI11_CSDK_PREFIX, AROS_TARGET_NAMES,
        aros_target,
    },
    component_install::ComponentInstallLimits,
    digest::{is_sha256_digest, sha256_bytes, sha256_file},
    files::read_regular_bounded,
    inventory::{FileIdentity, LinkIdentity},
    json::{JsonProfile, parse_json_value},
    native_prefix::{
        NativePrefixDestinationProfile, NativePrefixFile, NativePrefixProfile, NativePrefixReceipt,
        NativePrefixSpec, NativePrefixTarget, assemble_portable_native_prefix,
    },
    ownership::require_disjoint,
    signals::SigtermGuard,
};
use serde_json::Value;
use std::{
    collections::BTreeSet,
    ffi::{OsStr, OsString},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};

const REQUEST_SCHEMA: &str = "ami-rust-native-prefix-compose-request-v2";
const MAX_REQUEST_BYTES: usize = 2 * 1024 * 1024;
const MAX_SOURCE_PIN_BYTES: usize = 2 * 1024 * 1024;
const MAX_LINKER_BYTES: u64 = 128 * 1024 * 1024;
const MAX_PREFIX_FILE_BYTES: u64 = 4 * 1024 * 1024 * 1024;
const MAX_PREFIX_BYTES: u64 = 12 * 1024 * 1024 * 1024;
const MAX_PREFIX_ENTRIES: usize = 20_000;
const MAX_PATH_BYTES: usize = 4_096;
const MAX_PATH_COMPONENTS: usize = 128;
const MAX_LINK_TARGET_BYTES: usize = 4_096;
const MAX_LINK_RESOLUTION_STEPS: usize = 256;

/// One repository file that this command embeds, with its reviewed digest.
///
/// A change to any of them is refused until the digest here is updated on
/// purpose, in the embedded copy and in the source checkout alike.
struct SourcePin {
    path: &'static str,
    bytes: &'static [u8],
    sha256: &'static str,
}

macro_rules! source_pins {
    ($($path:literal => $sha256:literal,)+) => {
        &[$(SourcePin {
            path: $path,
            bytes: include_bytes!(concat!("../../../../", $path)),
            sha256: $sha256,
        },)+]
    };
}

const SOURCE_PINS: &[SourcePin] = source_pins! {
    "tooling/crates/core/src/aros_targets.rs"
        => "09733b3e840679e24dd80f49d0c3928dc0e2992730ae2d2958c686c2356f8247",
    "tooling/crates/core/src/native_prefix.rs"
        => "ffb1ede17e4768313875a86ad3df376d54ac72aaf74038d3ae96bb052ae15a43",
    "tooling/crates/aros-native-build/src/inputs.rs"
        => "506ae12790ebccabcc85491e72d9675699365e01871907f2dc97a9af370420db",
    "tooling/crates/aros-native-build/src/public_view.rs"
        => "0e7d1654f8ca66bccd8074b5d17c1d213550ed179409381de135ce5ea6ff2f0a",
    "tooling/crates/aros-native-build/pins/public-view-v3.json"
        => "c8f0a979538253f8e3adceff5b611c7073668dbe7b697063867847ff45e27974",
    "tooling/crates/aros-native-build/src/portable_view.rs"
        => "34b553d09b09820d607b517743a5ef85af66cea9c0ffa89ea2770f70690bfe4e",
    "tooling/crates/aros-native-build/pins/portable-view-v3.json"
        => "6e66ae822018cc1c6559175f50050961336e92d8af5504c93de9d0da7a87d134",
    "tooling/crates/aros-native-build/src/build.rs"
        => "873560b42943675245a560f7199cbb38da8ad476dca9c7ecd38b46e8ad9c4dd5",
    "tooling/crates/aros-native-build/src/link.rs"
        => "24e45ef2d11e69bc27f0701e7c1d448e45b68ca31f2b57f66593f829301c0fb7",
    "tooling/crates/aros-native-build/pins/macos-aarch64/rust-runtime-v2.json"
        => "02eecb396c56bd134cb4dc732d30898b03ab9a84ad1143f5d09c0a6b25fc466e",
    "tooling/crates/aros-native-build/pins/macos-aarch64/cargo.json"
        => "7430a2e83d3f10b71beb899bed2d0f0013cc7b078e9831866660e00ac10ffc2c",
    "tooling/crates/aros-native-build/pins/macos-aarch64/toolchain.json"
        => "8a9c31258cf08d8d17fee29b692fe0f56c86d4cd2120b93add2d9eff3f8e07fd",
    "tooling/crates/aros-native-build/pins/macos-aarch64/toolchain-aarch64.json"
        => "90b4788b1671776991a5901bc4be10ea61662634754050a2e4c741ec04d75cb6",
    "tooling/crates/aros-native-build/pins/macos-aarch64/csdk.json"
        => "758274590622a66dc684ffbb1933660236adc747cc9ab2cb556739d286c679a1",
    "tooling/crates/aros-native-build/pins/linux-x86_64/rust.json"
        => "7a88373f28d19d6d61494587240681999adfb2bec964b4c3d74fae9718f097e8",
    "tooling/crates/aros-native-build/pins/linux-x86_64/cargo.json"
        => "14a92260987110a97c6e8413e4af2520d23186ea7d116736f399d624496195b6",
    "tooling/crates/aros-native-build/pins/linux-x86_64/toolchain.json"
        => "9c04dd5fb461d5dde946ca32409e3e941b0ee6d89fe198109ac8064420d5d121",
    "tooling/crates/aros-native-build/pins/linux-x86_64/toolchain-aarch64.json"
        => "4c956dd392f6592fc5625f6d16be1dccb927f7be4c74543d147ac08f7be73e82",
    "tooling/crates/aros-native-build/pins/linux-x86_64/csdk.json"
        => "758274590622a66dc684ffbb1933660236adc747cc9ab2cb556739d286c679a1",
    "tooling/crates/aros-native-build/pins/linux-aarch64/rust.json"
        => "862be6c4c1d29c59fc774e2d38f046672fcd0aa0978a869be9af2752fb4f76ee",
    "tooling/crates/aros-native-build/pins/linux-aarch64/cargo.json"
        => "f588f2aa96bf359a4a609d1d691ae9fa5f765022c0950e76acc9011d06701b5b",
    "tooling/crates/aros-native-build/pins/linux-aarch64/toolchain.json"
        => "e491e007759e334ed641a715b12b3919a8c56693c096a2d618ee7168fe747826",
    "tooling/crates/aros-native-build/pins/linux-aarch64/toolchain-aarch64.json"
        => "50d704e25c4b4586cb407ce12743b89283a9854dbbb4f5d0dcca4cdbfb93689c",
    "tooling/crates/aros-native-build/pins/linux-aarch64/csdk.json"
        => "758274590622a66dc684ffbb1933660236adc747cc9ab2cb556739d286c679a1",
    "tooling/crates/aros-native-build/pins/csdk-aarch64.json"
        => "c84fa2e87a388f9d97437124e1065d03672cb5e6b261f2f17c5a375fc2040bf5",
    "tooling/crates/aros-native-build/pins/x86_64-unknown-aros-abi1.json"
        => "76a48903f4bde78aee187a0e07adc8308239be7f9b8e3716c07ad08b0e97986c",
    "tooling/crates/aros-native-build/pins/x86_64-unknown-aros-abi11.json"
        => "2378eaf9dd34692ded4b15e666135d912da89e1f0d9903f1a3652de4f924da84",
    "tooling/crates/aros-native-build/pins/aarch64-unknown-aros-abi1.json"
        => "e8fa8d094752a82f42f3f7f569d90133ed6a0b96db80a72a36f76a0cc1781a37",
    "tooling/crates/aros-native-build/pins/x86_64-unknown-aros-abi1-libraries.json"
        => "005597a44f528aeb42592153fd2d3d98526472d51a3213e86f48dfa871582478",
    "tooling/crates/aros-native-build/pins/x86_64-unknown-aros-abi11-libraries.json"
        => "4b7c2bb3481dae549e7f4f033ca1d403862b5b18ec81a6485a074ff960f8b10b",
    "tooling/crates/aros-native-build/pins/aarch64-unknown-aros-abi1-libraries.json"
        => "c8f70aaa3b9b514a31df83dec2b60ef83fdd920b3f8b29602345916b310a3b76",
    "tooling/crates/aros-native-build/pins/linux-x86_64/x86_64-unknown-aros-abi1-libraries.json"
        => "732c025ede6242ff207707caaa299c152b97c1a17389d13539710dc9914a8bf6",
    "tooling/crates/aros-native-build/pins/linux-x86_64/x86_64-unknown-aros-abi11-libraries.json"
        => "1ff52e081ddd989a6dba6d84aafd0a54bd520fd80003cc0cb72f702a4bd0d567",
    "tooling/crates/aros-native-build/pins/linux-x86_64/aarch64-unknown-aros-abi1-libraries.json"
        => "7a9f00391fbcf3e5a94f01a6798148735e0aef594ff8a1ccd5dca6f130347348",
    "tooling/crates/aros-native-build/pins/linux-aarch64/x86_64-unknown-aros-abi1-libraries.json"
        => "5a189ff992726f184c255b36b0ac9dfb3027a6bf701743ca1dbaa4d494f64e97",
    "tooling/crates/aros-native-build/pins/linux-aarch64/x86_64-unknown-aros-abi11-libraries.json"
        => "f004a75d3ff78fcd25e9041ee7f9ec8d071e684dece57a0a443b2cc51f334ca7",
    "tooling/crates/aros-native-build/pins/linux-aarch64/aarch64-unknown-aros-abi1-libraries.json"
        => "4f72955fae4e467d423967949321cf454c24df7badad825faea36153f58f950f",
    "targets/x86_64-unknown-aros-abi1.json"
        => "a8f8150a1b6773101ff5690046d9a31a87690d53eb191e8838160d2e1d72c7f5",
    "targets/x86_64-unknown-aros-abi11.json"
        => "3caae3c57bc2aca9857be4193373862be557660f566955b287e4d5af88eff3a3",
    "targets/aarch64-unknown-aros-abi1.json"
        => "3d19c83bd37081a1db0fa03b593e634f8936c0f870246b80c98c34561d1aa495",
    "release/abi11-csdk/profile.json"
        => "032a73355932bad9221bfec55631d4f77eff0ca298ae379341bf7ec42a334850",
};
const ABI11_CSDK_PROFILE_PATH: &str = "release/abi11-csdk/profile.json";
const AARCH64_CSDK_PROFILE_PATH: &str = "tooling/crates/aros-native-build/pins/csdk-aarch64.json";

/// The embedded copy of one file of [`SOURCE_PINS`].
fn source_pin(path: &str) -> Result<&'static SourcePin> {
    SOURCE_PINS
        .iter()
        .find(|pin| pin.path == path)
        .ok_or_else(|| Refusal::new(format!("no embedded source pin for {path}")))
}

fn source_text(path: &str) -> Result<&'static str> {
    std::str::from_utf8(source_pin(path)?.bytes)
        .map_err(|_| Refusal::new(format!("embedded source pin is not UTF-8: {path}")))
}

pub(super) struct ProfileRows {
    pub(super) files: Vec<FileIdentity>,
    pub(super) symlinks: Vec<LinkIdentity>,
}

pub(super) struct HostProfiles {
    pub(super) key: &'static str,
    pub(super) triple: &'static str,
    pub(super) os: &'static str,
    pub(super) arch: &'static str,
    rust_profile: &'static str,
    /// Directory of the target-library pins below the pin directory.
    library_directory: &'static str,
}

impl HostProfiles {
    /// The reviewed profile of one component of this host.
    fn component(&self, file: &str) -> Result<&'static str> {
        source_text(&format!(
            "tooling/crates/aros-native-build/pins/{}/{file}",
            self.key
        ))
    }

    fn target_libraries(&self, target: &str) -> Result<&'static SourcePin> {
        source_pin(&format!(
            "tooling/crates/aros-native-build/pins/{}{target}-libraries.json",
            self.library_directory
        ))
    }
}

pub(super) struct LinkerIdentity {
    pub(super) root: PathBuf,
    pub(super) bytes: u64,
    pub(super) sha256: String,
    pub(super) build_request_sha256: String,
    pub(super) build_record_sha256: String,
}

pub(super) struct TargetProfileInput<'a> {
    pub(super) name: &'a str,
    pub(super) libraries_root: PathBuf,
    pub(super) profile: &'a str,
}

/// Roots of the components that a prefix with every AROS target holds besides
/// the x86-64 compiler and its ABI-v1 C SDK. Their profiles are embedded.
pub(super) struct AdditionalRoots {
    pub(super) abi11_csdk: PathBuf,
    pub(super) aarch64_compiler: PathBuf,
    pub(super) aarch64_csdk: PathBuf,
}

pub(super) struct CandidateComposition {
    pub(super) host: HostProfiles,
    pub(super) linker: FileIdentity,
    pub(super) linker_build_request_sha256: String,
    pub(super) linker_build_record_sha256: String,
    pub(super) receipt: NativePrefixReceipt,
}

pub(super) fn run(mut arguments: impl Iterator<Item = OsString>) -> Result<()> {
    if arguments.next().as_deref() != Some(OsStr::new("--request")) {
        return Err(usage());
    }
    let request_path = PathBuf::from(
        arguments
            .next()
            .ok_or_else(|| Refusal::new("native-prefix request path is missing"))?,
    );
    if arguments.next().is_some() {
        return Err(usage());
    }
    let raw_request = read_regular_bounded(&request_path, MAX_REQUEST_BYTES)?;
    let request_sha256 = sha256_bytes(&raw_request);
    let request = parse_json_value(&raw_request, JsonProfile::PackageMetadataStateSelection)?;
    check_keys(
        &request,
        &[
            "schema",
            "host_key",
            "rust_host_triple",
            "source_root",
            "destination",
            "roots",
            "linker",
        ],
    )?;
    if text(&request, "schema")? != REQUEST_SCHEMA {
        return Err(Refusal::new("native-prefix request schema is unsupported"));
    }
    require_candidate_profile_sources()?;

    let host_key = text(&request, "host_key")?;
    let rust_host_triple = text(&request, "rust_host_triple")?;
    let source_root = existing_directory(text(&request, "source_root")?)?;
    let destination = PathBuf::from(text(&request, "destination")?);

    let roots_value = request
        .get("roots")
        .ok_or_else(|| Refusal::new("native-prefix roots are missing"))?;
    check_keys(
        roots_value,
        &["rust", "cargo", "toolchain", "csdk", "target_libraries"],
    )?;
    let roots = [
        existing_directory(text(roots_value, "rust")?)?,
        existing_directory(text(roots_value, "cargo")?)?,
        existing_directory(text(roots_value, "toolchain")?)?,
        existing_directory(text(roots_value, "csdk")?)?,
        existing_directory(text(roots_value, "target_libraries")?)?,
    ];
    let linker = request
        .get("linker")
        .ok_or_else(|| Refusal::new("source-built linker identity is missing"))?;
    check_keys(
        linker,
        &[
            "root",
            "path",
            "bytes",
            "sha256",
            "build_request_sha256",
            "build_record_sha256",
        ],
    )?;
    let linker_root = existing_directory(text(linker, "root")?)?;
    let linker_path = text(linker, "path")?;
    let linker_bytes = integer(linker, "bytes")?;
    let linker_sha256 = text(linker, "sha256")?;
    let linker_build_request_sha256 = text(linker, "build_request_sha256")?;
    let linker_build_record_sha256 = text(linker, "build_record_sha256")?;
    if linker_path != "aros-link"
        || linker_bytes == 0
        || linker_bytes > MAX_LINKER_BYTES
        || !is_sha256_digest(linker_sha256)
        || !is_sha256_digest(linker_build_request_sha256)
        || !is_sha256_digest(linker_build_record_sha256)
    {
        return Err(Refusal::new(
            "source-built linker identity or provenance references are invalid",
        ));
    }
    let linker_file = linker_root.join(linker_path);
    let linker_metadata = std::fs::symlink_metadata(&linker_file)?;
    if !linker_metadata.file_type().is_file()
        || linker_metadata.len() != linker_bytes
        || linker_metadata.permissions().mode() & 0o111 == 0
        || sha256_file(&linker_file)? != linker_sha256
    {
        return Err(Refusal::new(
            "source-built linker does not match the caller-authenticated executable identity",
        ));
    }
    let linker = LinkerIdentity {
        root: linker_root,
        bytes: linker_bytes,
        sha256: linker_sha256.to_owned(),
        build_request_sha256: linker_build_request_sha256.to_owned(),
        build_record_sha256: linker_build_record_sha256.to_owned(),
    };
    let composition = compose_candidate(
        host_key,
        rust_host_triple,
        &source_root,
        &destination,
        roots,
        linker,
    )?;
    let host = composition.host;
    let linker_identity = composition.linker;
    let linker_build_request_sha256 = composition.linker_build_request_sha256;
    let linker_build_record_sha256 = composition.linker_build_record_sha256;
    let receipt = composition.receipt;
    let mut target_library_profile_sha256 = serde_json::Map::new();
    let mut target_spec_sha256 = serde_json::Map::new();
    for target in AROS_TARGET_NAMES {
        target_library_profile_sha256.insert(
            target.to_owned(),
            host.target_libraries(target)?.sha256.into(),
        );
        target_spec_sha256.insert(
            target.to_owned(),
            source_pin(&format!("targets/{target}.json"))?.sha256.into(),
        );
    }
    println!(
        "{}",
        serde_json::json!({
            "schema":"ami-rust-native-prefix-compose-result-v5",
            "status":"LOCAL_COMPOSED_CANDIDATE_ONLY",
            "request_sha256":request_sha256,
            "source_root":source_root,
            "host_key":receipt.host_key,
            "rust_host_triple":host.triple,
            "source_inputs_rs_sha256":source_pin("tooling/crates/aros-native-build/src/inputs.rs")?.sha256,
            "target_library_profile_sha256":target_library_profile_sha256,
            "target_spec_sha256":target_spec_sha256,
            "linker_artifact":{"path":linker_identity.path,"bytes":linker_identity.bytes,"sha256":linker_identity.sha256},
            "linker_build_request_sha256":linker_build_request_sha256,
            "linker_build_record_sha256":linker_build_record_sha256,
            "replaced_official_cargo":receipt.replaced_official_cargo,
            "unmapped_cargo_rows":receipt.unmapped_cargo_rows,
            "public_view_policy_sha256":receipt.public_view_policy_sha256,
            "excluded_public_files":receipt.excluded_public_files,
            "portable_view_policy_sha256":receipt.portable_view_policy_sha256,
            "materialized_links":receipt.materialized_links,
            "omitted_installer_files":receipt.omitted_installer_files,
            "permission_changes":receipt.permission_changes,
            "measurement":{
                "files":receipt.measurement.files,
                "symlinks":receipt.measurement.symlinks,
                "directories":receipt.measurement.directories,
                "file_bytes":receipt.measurement.file_bytes
            },
            "files":receipt.files,
            "symlinks":receipt.symlinks,
            "claim":"Local fixed-layout composition and checked linker artifact identity only. Build provenance is supplied by the outer workflow. Toolchain::open, ordinary Cargo application proof, SDK publication, host admission and RC4 acceptance remain separate."
        })
    );
    Ok(())
}

/// Compose the fixed prefix from profiles embedded in this compiled source.
/// The caller supplies component roots produced by its already authenticated
/// acquisition flow. This API does not admit a new host or authenticate an
/// artifact source; it applies the same source/profile/host checks as the
/// retained maintainer command.
pub(super) fn compose_candidate(
    host_key: &str,
    rust_host_triple: &str,
    source_root: &Path,
    destination: &Path,
    roots: [PathBuf; 5],
    linker: LinkerIdentity,
) -> Result<CandidateComposition> {
    let [rust, cargo, compiler, csdk, libraries] = roots;
    let host = host_profiles(host_key, rust_host_triple)?;
    compose_candidate_with_target_profile(
        host_key,
        rust_host_triple,
        source_root,
        destination,
        [rust, cargo, compiler, csdk],
        linker,
        libraries,
        source_text(host.target_libraries("x86_64-unknown-aros-abi1")?.path)?,
    )
}

pub(super) fn compose_candidate_with_target_profile(
    host_key: &str,
    rust_host_triple: &str,
    source_root: &Path,
    destination: &Path,
    roots: [PathBuf; 4],
    linker: LinkerIdentity,
    libraries_root: PathBuf,
    target_profile_raw: &str,
) -> Result<CandidateComposition> {
    compose_candidate_with_target_profiles(
        host_key,
        rust_host_triple,
        source_root,
        destination,
        roots,
        linker,
        None,
        &[TargetProfileInput {
            name: "x86_64-unknown-aros-abi1",
            libraries_root,
            profile: target_profile_raw,
        }],
        None,
    )
}

pub(super) fn compose_candidate_with_target_profiles(
    host_key: &str,
    rust_host_triple: &str,
    source_root: &Path,
    destination: &Path,
    roots: [PathBuf; 4],
    linker: LinkerIdentity,
    cargo_profile_raw: Option<&str>,
    target_profiles: &[TargetProfileInput<'_>],
    additional: Option<AdditionalRoots>,
) -> Result<CandidateComposition> {
    let host = verify_candidate_source(host_key, rust_host_triple, source_root)?;
    let source_root = existing_directory(&source_root.to_string_lossy())?;
    let target_spec_root = existing_directory(&source_root.join("targets").to_string_lossy())?;
    let roots = roots
        .into_iter()
        .map(|root| existing_directory(&root.to_string_lossy()))
        .collect::<Result<Vec<_>>>()?;
    let target_roots = target_profiles
        .iter()
        .map(|target| existing_directory(&target.libraries_root.to_string_lossy()))
        .collect::<Result<Vec<_>>>()?;
    let additional = match additional {
        None => Vec::new(),
        Some(additional) => vec![
            (
                ABI11_CSDK_PREFIX,
                additional.abi11_csdk,
                source_text(ABI11_CSDK_PROFILE_PATH)?,
            ),
            (
                AARCH64_COMPILER_PREFIX,
                additional.aarch64_compiler,
                host.component("toolchain-aarch64.json")?,
            ),
            (
                AARCH64_CSDK_PREFIX,
                additional.aarch64_csdk,
                source_text(AARCH64_CSDK_PROFILE_PATH)?,
            ),
        ],
    }
    .into_iter()
    .map(|(prefix, root, raw)| {
        Ok((
            prefix,
            existing_directory(&root.to_string_lossy())?,
            profile(raw, prefix)?,
        ))
    })
    .collect::<Result<Vec<_>>>()?;
    let linker_root = existing_directory(&linker.root.to_string_lossy())?;
    if linker.bytes == 0
        || linker.bytes > MAX_LINKER_BYTES
        || !is_sha256_digest(&linker.sha256)
        || !is_sha256_digest(&linker.build_request_sha256)
        || !is_sha256_digest(&linker.build_record_sha256)
    {
        return Err(Refusal::new(
            "source-built linker identity or provenance references are invalid",
        ));
    }
    let linker_file = linker_root.join("aros-link");
    let linker_metadata = std::fs::symlink_metadata(&linker_file)?;
    if !linker_metadata.file_type().is_file()
        || linker_metadata.len() != linker.bytes
        || linker_metadata.permissions().mode() & 0o111 == 0
        || sha256_file(&linker_file)? != linker.sha256
    {
        return Err(Refusal::new(
            "source-built linker does not match the caller-authenticated executable identity",
        ));
    }
    let linker_identity = FileIdentity {
        path: "aros-link".to_owned(),
        bytes: linker.bytes,
        sha256: linker.sha256,
        mode: Some(0o755),
    };

    require_disjoint(
        &source_root,
        destination,
        "native prefix output overlaps candidate source",
    )?;
    let all_roots = roots
        .iter()
        .chain(target_roots.iter())
        .chain(additional.iter().map(|(_, root, _)| root))
        .collect::<Vec<_>>();
    for left in 0..all_roots.len() {
        require_disjoint(
            &source_root,
            all_roots[left],
            "native prefix component overlaps candidate source",
        )?;
        require_disjoint(
            all_roots[left],
            destination,
            "native prefix output overlaps a component root",
        )?;
        require_disjoint(
            &linker_root,
            all_roots[left],
            "source-built linker overlaps a component root",
        )?;
        for right in left + 1..all_roots.len() {
            require_disjoint(
                all_roots[left],
                all_roots[right],
                "native prefix component roots overlap",
            )?;
        }
    }
    require_disjoint(
        &linker_root,
        &source_root,
        "source-built linker overlaps candidate source",
    )?;
    require_disjoint(
        &linker_root,
        destination,
        "native prefix output overlaps source-built linker",
    )?;

    let rust = profile(host.component(host.rust_profile)?, "Rust")?;
    let cargo = match cargo_profile_raw {
        Some(raw) => profile(raw, "Cargo")?,
        None => profile(host.component("cargo.json")?, "Cargo")?,
    };
    let compiler = profile(host.component("toolchain.json")?, "C compiler")?;
    let csdk = profile(host.component("csdk.json")?, "C SDK")?;
    let mut target_inputs = Vec::new();
    for (index, input) in target_profiles.iter().enumerate() {
        let libraries = profile(input.profile, "target libraries")?;
        let library_pin: Value = serde_json::from_str(input.profile).map_err(|error| {
            Refusal::new(format!("embedded target-library pin is invalid: {error}"))
        })?;
        let declared_target = text(&library_pin, "target")?;
        let transitional_abi1_profile =
            input.name == "x86_64-unknown-aros-abi1" && declared_target == "x86_64-aros";
        if text(&library_pin, "schema")? != "aros-target-library-candidate-v1"
            || (declared_target != input.name && !transitional_abi1_profile)
            || libraries.files.len()
                != 2 * ami_rust_core::native_prefix::TARGET_LIBRARY_CRATES.len()
        {
            return Err(Refusal::new(
                "target-library candidate must contain exactly the reviewed rlib/rmeta pairs of every crate of the target library set for its target",
            ));
        }
        if aros_target(input.name).is_none() {
            return Err(Refusal::new(
                "target-library candidate names an unsupported release target",
            ));
        }
        let pin_raw = source_text(&format!(
            "tooling/crates/aros-native-build/pins/{}.json",
            input.name
        ))?;
        let specification = source_pin(&format!("targets/{}.json", input.name))?;
        let target_pin: Value = serde_json::from_str(pin_raw)
            .map_err(|error| Refusal::new(format!("embedded target pin is invalid: {error}")))?;
        if text(&target_pin, "schema")? != "aros-native-build-target-v1"
            || text(&target_pin, "target")? != input.name
            || text(&target_pin, "status")? != "RELEASE_CANDIDATE_NOT_PUBLISHED"
            || text(&target_pin, "spec_sha256")? != specification.sha256
            || sha256_bytes(specification.bytes) != specification.sha256
        {
            return Err(Refusal::new(
                "target specification does not match the pinned release candidate",
            ));
        }
        target_inputs.push((
            input.name,
            &target_roots[index],
            libraries,
            FileIdentity {
                path: format!("{}.json", input.name),
                bytes: specification.bytes.len() as u64,
                sha256: specification.sha256.to_owned(),
                mode: None,
            },
        ));
    }
    let targets = target_inputs
        .iter()
        .map(
            |(name, root, libraries, specification)| NativePrefixTarget {
                name,
                libraries: NativePrefixProfile {
                    root,
                    files: &libraries.files,
                    symlinks: &libraries.symlinks,
                },
                specification: NativePrefixFile {
                    root: &target_spec_root,
                    identity: specification,
                },
            },
        )
        .collect();
    let additional_components = additional
        .iter()
        .map(|(prefix, root, profile)| NativePrefixDestinationProfile {
            prefix,
            profile: NativePrefixProfile {
                root,
                files: &profile.files,
                symlinks: &profile.symlinks,
            },
        })
        .collect();
    let guard = SigtermGuard::acquire()?;
    let receipt = assemble_portable_native_prefix(
        NativePrefixSpec {
            destination,
            host_key: host.key,
            rust_host_triple: host.triple,
            rust: NativePrefixProfile {
                root: &roots[0],
                files: &rust.files,
                symlinks: &rust.symlinks,
            },
            cargo: NativePrefixProfile {
                root: &roots[1],
                files: &cargo.files,
                symlinks: &cargo.symlinks,
            },
            compiler: NativePrefixProfile {
                root: &roots[2],
                files: &compiler.files,
                symlinks: &compiler.symlinks,
            },
            csdk: NativePrefixProfile {
                root: &roots[3],
                files: &csdk.files,
                symlinks: &csdk.symlinks,
            },
            additional_components,
            targets,
            aros_link: NativePrefixFile {
                root: &linker_root,
                identity: &linker_identity,
            },
            limits: ComponentInstallLimits {
                max_tree_entries: MAX_PREFIX_ENTRIES,
                max_path_bytes: MAX_PATH_BYTES,
                max_path_components: MAX_PATH_COMPONENTS,
                max_file_bytes: MAX_PREFIX_FILE_BYTES,
                max_expanded_bytes: MAX_PREFIX_BYTES,
                current_workspace_bytes: 0,
                max_workspace_bytes: MAX_PREFIX_BYTES,
                max_link_target_bytes: MAX_LINK_TARGET_BYTES,
                max_link_resolution_steps: MAX_LINK_RESOLUTION_STEPS,
            },
        },
        || guard.check(),
    )
    .map_err(|failure| {
        Refusal::new(format!(
            "{failure}; recovery entry: {:?}",
            failure.recovery_entry
        ))
    })?;
    Ok(CandidateComposition {
        host,
        linker: linker_identity,
        linker_build_request_sha256: linker.build_request_sha256,
        linker_build_record_sha256: linker.build_record_sha256,
        receipt,
    })
}

pub(super) fn verify_candidate_source(
    key: &str,
    triple: &str,
    source_root: &Path,
) -> Result<HostProfiles> {
    require_candidate_profile_sources()?;
    let host = host_profiles(key, triple)?;
    if std::env::consts::OS != host.os || std::env::consts::ARCH != host.arch {
        return Err(Refusal::new(
            "native-prefix host profile must match the running native host",
        ));
    }
    let source_root = existing_directory(&source_root.to_string_lossy())?;
    verify_source_profile_files(&source_root)?;
    Ok(host)
}

fn host_profiles(key: &str, triple: &str) -> Result<HostProfiles> {
    let host = match key {
        "macos-aarch64" => HostProfiles {
            key: "macos-aarch64",
            triple: "aarch64-apple-darwin",
            os: "macos",
            arch: "aarch64",
            rust_profile: "rust-runtime-v2.json",
            library_directory: "",
        },
        "linux-x86_64" => HostProfiles {
            key: "linux-x86_64",
            triple: "x86_64-unknown-linux-gnu",
            os: "linux",
            arch: "x86_64",
            rust_profile: "rust.json",
            library_directory: "linux-x86_64/",
        },
        "linux-aarch64" => HostProfiles {
            key: "linux-aarch64",
            triple: "aarch64-unknown-linux-gnu",
            os: "linux",
            arch: "aarch64",
            rust_profile: "rust.json",
            library_directory: "linux-aarch64/",
        },
        _ => {
            return Err(Refusal::new(
                "native-prefix host is not an explicitly pinned candidate",
            ));
        }
    };
    if triple != host.triple {
        return Err(Refusal::new(
            "native-prefix host key and Rust triple disagree",
        ));
    }
    Ok(host)
}

fn verify_source_profile_files(source_root: &Path) -> Result<()> {
    for pin in SOURCE_PINS {
        let path = source_root.join(pin.path);
        let actual = read_regular_bounded(&path, MAX_SOURCE_PIN_BYTES)?;
        if sha256_bytes(&actual) != pin.sha256 || actual.as_slice() != pin.bytes {
            return Err(Refusal::new(format!(
                "native-prefix candidate source pin differs from the compiled profile: {}",
                pin.path
            )));
        }
    }
    Ok(())
}

fn require_candidate_profile_sources() -> Result<()> {
    for pin in SOURCE_PINS {
        if sha256_bytes(pin.bytes) != pin.sha256 {
            return Err(Refusal::new(format!(
                "compiled source is not the reviewed candidate profile: {}",
                pin.path
            )));
        }
    }
    Ok(())
}

fn profile(raw: &str, name: &str) -> Result<ProfileRows> {
    let value: Value = serde_json::from_str(raw)
        .map_err(|error| Refusal::new(format!("embedded {name} profile is invalid: {error}")))?;
    let object = value
        .as_object()
        .ok_or_else(|| Refusal::new(format!("embedded {name} profile is not an object")))?;
    let files = serde_json::from_value::<Vec<FileIdentity>>(
        object
            .get("files")
            .cloned()
            .ok_or_else(|| Refusal::new(format!("embedded {name} profile lacks files")))?,
    )
    .map_err(|error| Refusal::new(format!("embedded {name} file profile is invalid: {error}")))?;
    let symlinks = serde_json::from_value::<Vec<LinkIdentity>>(
        object
            .get("symlinks")
            .cloned()
            .unwrap_or_else(|| Value::Array(Vec::new())),
    )
    .map_err(|error| {
        Refusal::new(format!(
            "embedded {name} symlink profile is invalid: {error}"
        ))
    })?;
    Ok(ProfileRows { files, symlinks })
}

fn existing_directory(value: &str) -> Result<PathBuf> {
    let path = PathBuf::from(value);
    if !path.is_absolute() {
        return Err(Refusal::new("native-prefix input paths must be absolute"));
    }
    let canonical = path.canonicalize()?;
    if !canonical.is_dir() {
        return Err(Refusal::new("native-prefix input root is not a directory"));
    }
    Ok(canonical)
}

fn text<'a>(value: &'a Value, name: &str) -> Result<&'a str> {
    value
        .get(name)
        .and_then(Value::as_str)
        .ok_or_else(|| Refusal::new(format!("native-prefix field {name} is not a string")))
}

fn integer(value: &Value, name: &str) -> Result<u64> {
    value.get(name).and_then(Value::as_u64).ok_or_else(|| {
        Refusal::new(format!(
            "native-prefix field {name} is not an unsigned integer"
        ))
    })
}

fn check_keys(value: &Value, expected: &[&str]) -> Result<()> {
    let object = value
        .as_object()
        .ok_or_else(|| Refusal::new("native-prefix object is invalid"))?;
    let expected = expected.iter().copied().collect::<BTreeSet<_>>();
    let actual = object.keys().map(String::as_str).collect::<BTreeSet<_>>();
    if actual != expected {
        return Err(Refusal::new(
            "native-prefix request has missing or unknown fields",
        ));
    }
    Ok(())
}

fn usage() -> Refusal {
    Refusal::new("usage: ami-rust-xtask native-prefix-compose --request JSON")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    struct SourceCopy(PathBuf);

    impl SourceCopy {
        fn new() -> Self {
            let root = crate::test_support::temporary_root("prefix-source");
            fs::create_dir(&root).expect("fresh source fixture");
            for pin in SOURCE_PINS {
                let path = root.join(pin.path);
                fs::create_dir_all(path.parent().expect("fixture parent"))
                    .expect("create fixture parents");
                fs::write(path, pin.bytes).expect("copy source profile");
            }
            Self(root)
        }
    }

    impl Drop for SourceCopy {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn current_candidate_source_is_admitted() {
        let (host, triple) = match (std::env::consts::OS, std::env::consts::ARCH) {
            ("macos", "aarch64") => ("macos-aarch64", "aarch64-apple-darwin"),
            ("linux", "x86_64") => ("linux-x86_64", "x86_64-unknown-linux-gnu"),
            ("linux", "aarch64") => ("linux-aarch64", "aarch64-unknown-linux-gnu"),
            _ => panic!("test requires a supported native host"),
        };
        let source = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../..")
            .canonicalize()
            .expect("current checkout");
        verify_candidate_source(host, triple, &source)
            .expect("current component pins must compose before any SDK build");
    }

    #[test]
    fn changed_source_and_target_library_profiles_are_refused() {
        let fixture = SourceCopy::new();
        verify_source_profile_files(&fixture.0).expect("unaltered copy passes");
        for pin in SOURCE_PINS {
            let relative = pin.path;
            let path = fixture.0.join(relative);
            let mut bytes = fs::read(&path).expect("fixture profile");
            bytes[0] ^= 1;
            fs::write(&path, bytes).expect("change only isolated profile copy");
            let error = verify_source_profile_files(&fixture.0)
                .expect_err("changed profile must be refused");
            assert!(error.to_string().contains(relative));
            fs::write(path, pin.bytes).expect("restore isolated profile copy");
        }
        verify_source_profile_files(&fixture.0).expect("restored copy passes");
    }

    #[test]
    fn every_host_and_target_has_embedded_profiles() {
        for (key, triple) in [
            ("macos-aarch64", "aarch64-apple-darwin"),
            ("linux-x86_64", "x86_64-unknown-linux-gnu"),
            ("linux-aarch64", "aarch64-unknown-linux-gnu"),
        ] {
            let host = host_profiles(key, triple).unwrap();
            for file in [
                host.rust_profile,
                "cargo.json",
                "toolchain.json",
                "toolchain-aarch64.json",
                "csdk.json",
            ] {
                profile(host.component(file).unwrap(), file).unwrap();
            }
            for target in AROS_TARGET_NAMES {
                let pin = host.target_libraries(target).unwrap();
                let value: Value = serde_json::from_slice(pin.bytes).unwrap();
                assert_eq!(text(&value, "target").unwrap(), target, "{}", pin.path);
            }
            assert!(host.target_libraries("aarch64-unknown-aros-abi11").is_err());
        }
        assert!(host_profiles("macos-aarch64", "x86_64-unknown-linux-gnu").is_err());
    }
}
