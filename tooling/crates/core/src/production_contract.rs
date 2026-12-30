//! M7's dual-ABI production input and output contract.
//!
//! This reader performs no acquisition and writes no output. It validates the
//! complete declarative contract, checks every repository-owned input, and
//! admits the portable C-SDK archive against its exact member inventory.

use crate::{
    Refusal, Result,
    aros_targets::AROS_TARGETS,
    digest::{is_sha256_digest, sha256_file},
    json::{JsonProfile, read_json},
};
use lzma_rust2::XzReader;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::{self, Read},
    path::{Path, PathBuf},
};
use tar::Archive;

const SCHEMA: &str = "ami-rust-production-contract-v2";
const STATUS: &str = "M7_RELEASE_CANDIDATE_CONTRACT_NOT_PUBLISHED";
const HOSTS: [(&str, &str); 3] = [
    ("linux-aarch64", "aarch64-unknown-linux-gnu"),
    ("linux-x86_64", "x86_64-unknown-linux-gnu"),
    ("macos-aarch64", "aarch64-apple-darwin"),
];
const REQUIRED_INPUTS: &[&str] = &[
    "abi11-portable-csdk-archive",
    "abi11-portable-csdk-member-inventory",
    "aros-toolchains-inputs",
    "producer-vendor-archive",
    "producer-vendor-inventory",
    "rust-channel-manifest",
    "rust-src",
    "std-aros-patch",
    "std-aros-source",
    "target-definition-aarch64-abi1",
    "target-definition-abi1",
    "target-definition-abi11",
    "target-specification-abi1",
    "target-specification-abi11",
    "target-vendor-archive",
];
const REQUIRED_OUTPUTS: &[&str] = &[
    "aarch64-csdk-sysroot",
    "abi1-csdk-sysroot",
    "abi11-csdk-sysroot",
    "aros-aarch64-abi1-target-sysroot",
    "aros-abi1-target-sysroot",
    "aros-abi11-target-sysroot",
    "artifact-signature",
    "build-provenance",
    "direct-archive",
    "host-file-inventory",
    "host-sdk-tree",
    "release-checksums",
    "release-inventory",
    "release-notices",
    "release-sbom",
    "release-sources",
    "rustup-cargo-component",
    "rustup-channel-checksum",
    "rustup-channel-manifest",
    "rustup-rust-std-component",
    "rustup-rustc-component",
];
const REQUIRED_LICENSES: &[&str] = &[
    "aros-sdk",
    "producer-vendor",
    "project",
    "project-mit",
    "rust-distribution",
    "target-vendor",
];

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProductionContract {
    schema: String,
    status: String,
    release_epoch: u64,
    product: Product,
    targets: Vec<Target>,
    toolchain: Toolchain,
    hosts: Vec<Host>,
    inputs: Vec<Input>,
    licenses: Vec<License>,
    outputs: Vec<Output>,
    rules: Rules,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Product {
    name: String,
    version_parameter: String,
    publication_authorized: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Target {
    triple: String,
    abi: String,
    baseline: String,
    spec_role: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Toolchain {
    rust_channel: String,
    rust_commit: String,
    rust_llvm: String,
    cargo_version: String,
    cargo_commit: String,
    cargo_patch_required: bool,
    cargo_source_build_in_active_producer: bool,
    cargo_delivery: String,
    rustc_source_build_in_active_producer: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Host {
    key: String,
    rust_triple: String,
    artifact_suffix: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    role: String,
    hosts: Vec<String>,
    source: Source,
    bytes: u64,
    sha256: String,
    license_ref: String,
    #[serde(default)]
    required_for: Vec<String>,
    archive: Option<ArchiveContract>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Source {
    path: Option<String>,
    url: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ArchiveContract {
    format: String,
    root: String,
    member_inventory: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct License {
    id: String,
    path: String,
    bytes: u64,
    sha256: String,
    declaration: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Output {
    role: String,
    kind: String,
    path: String,
    hosts: Vec<String>,
    consumers: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Rules {
    network_authority: String,
    local_paths: String,
    versioning: String,
    single_inventory: String,
    absolute_paths_in_outputs: bool,
    second_rust_bootstrap: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct MemberInventory {
    files: Vec<Member>,
    #[serde(default)]
    symlinks: Vec<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Member {
    path: String,
    bytes: u64,
    sha256: String,
}

#[derive(Debug, Serialize)]
pub struct ProductionContractSummary {
    pub schema: &'static str,
    pub status: &'static str,
    pub manifest_sha256: String,
    pub release_epoch: u64,
    pub hosts: Vec<String>,
    pub inputs: usize,
    pub outputs: usize,
    pub portable_csdk_members: usize,
    /// `PINNED` or `AWAITING_AROS_TOOLCHAINS_RELEASE`; see [`crate::aros_toolchains`].
    pub aros_toolchains: &'static str,
    pub decision: &'static str,
}

/// One admitted host and its upstream Rust triple.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ProductionHost {
    pub key: String,
    pub rust_triple: String,
}

/// One authenticated producer input selected from the frozen RP1 contract.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ProductionInput {
    pub role: String,
    pub repository_path: Option<PathBuf>,
    pub url: Option<String>,
    pub bytes: u64,
    pub sha256: String,
    pub archive_format: Option<String>,
    pub archive_root: Option<String>,
}

/// One output declaration with all contract templates resolved.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ProductionOutput {
    pub role: String,
    pub kind: String,
    pub path: String,
    pub consumers: Vec<String>,
}

/// Typed execution view of the verified RP1 contract for one native host.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ProductionPlan {
    pub manifest_sha256: String,
    pub release_epoch: u64,
    pub host: ProductionHost,
    pub target_triples: Vec<String>,
    pub inputs: Vec<ProductionInput>,
    pub outputs: Vec<ProductionOutput>,
}

/// Verify the repository-owned contract without acquiring inputs or writing
/// production output. `manifest_relative` must be a repository-relative path.
pub fn verify_production_contract(
    repository_root: &Path,
    manifest_relative: &Path,
) -> Result<ProductionContractSummary> {
    let manifest_text = manifest_relative
        .to_str()
        .ok_or_else(|| Refusal::new("production contract path must be UTF-8"))?;
    safe_relative(manifest_text, false, "production contract path")?;
    let manifest_path = repository_root.join(manifest_relative);
    let manifest_sha256 = sha256_file(&manifest_path)?;
    let contract: ProductionContract = read_json(&manifest_path, JsonProfile::ProductionContract)?;
    let portable_csdk_members = verify_contract(repository_root, &contract)?;
    let aros_toolchains = match crate::aros_toolchains::read(repository_root)? {
        crate::aros_toolchains::Inputs::Pinned(_) => "PINNED",
        crate::aros_toolchains::Inputs::Awaiting { .. } => "AWAITING_AROS_TOOLCHAINS_RELEASE",
    };
    let mut hosts = contract
        .hosts
        .iter()
        .map(|host| host.key.clone())
        .collect::<Vec<_>>();
    hosts.sort();
    Ok(ProductionContractSummary {
        schema: SCHEMA,
        status: "VERIFIED_M7_RELEASE_CANDIDATE_CONTRACT",
        manifest_sha256,
        release_epoch: contract.release_epoch,
        hosts,
        inputs: contract.inputs.len(),
        outputs: contract.outputs.len(),
        portable_csdk_members,
        aros_toolchains,
        decision: "candidate contract verification only; production, signing and publication remain separate",
    })
}

/// Verify the complete frozen contract and select the closed execution view for
/// `host_key`. Repository inputs retain repository-relative paths. Remote inputs
/// are declarations only; callers must acquire and authenticate their bytes
/// before invoking production.
pub fn production_plan(
    repository_root: &Path,
    manifest_relative: &Path,
    host_key: &str,
    version: &str,
) -> Result<ProductionPlan> {
    let manifest_text = manifest_relative
        .to_str()
        .ok_or_else(|| Refusal::new("production contract path must be UTF-8"))?;
    safe_relative(manifest_text, false, "production contract path")?;
    validate_version(version)?;
    let manifest_path = repository_root.join(manifest_relative);
    let manifest_sha256 = sha256_file(&manifest_path)?;
    let contract: ProductionContract = read_json(&manifest_path, JsonProfile::ProductionContract)?;
    verify_contract(repository_root, &contract)?;
    // The compilers, the ABI-v1 C SDK and their corresponding source come
    // only from the aros-toolchains release that the manifest pins.
    let aros_toolchains = crate::aros_toolchains::require_pinned(repository_root)?;
    require_verified_compiler(aros_toolchains.compiler_family)?;
    let host = contract
        .hosts
        .iter()
        .find(|host| host.key == host_key)
        .ok_or_else(|| Refusal::new("production host is not declared by the M7 contract"))?;
    let selected = ProductionHost {
        key: host.key.clone(),
        rust_triple: host.rust_triple.clone(),
    };
    let inputs = contract
        .inputs
        .iter()
        .filter(|input| input.hosts.iter().any(|candidate| candidate == host_key))
        .map(|input| ProductionInput {
            role: input.role.clone(),
            repository_path: input.source.path.as_ref().map(PathBuf::from),
            url: input.source.url.clone(),
            bytes: input.bytes,
            sha256: input.sha256.clone(),
            archive_format: input.archive.as_ref().map(|archive| archive.format.clone()),
            archive_root: input.archive.as_ref().map(|archive| archive.root.clone()),
        })
        .chain(
            aros_toolchains
                .remote_inputs()
                .into_iter()
                .filter(|input| input.hosts.contains(&host_key))
                .map(|input| ProductionInput {
                    role: input.role,
                    repository_path: None,
                    url: Some(input.asset.url.clone()),
                    bytes: input.asset.bytes,
                    sha256: input.asset.sha256.clone(),
                    archive_format: Some(input.asset.format.to_owned()),
                    archive_root: Some(input.asset.archive_root.clone()),
                }),
        )
        .collect::<Vec<_>>();
    let outputs = contract
        .outputs
        .iter()
        .filter(|output| {
            output.hosts.is_empty() || output.hosts.iter().any(|host| host == host_key)
        })
        .map(|output| {
            let path = resolve_output_path(&output.path, version, host_key, &host.artifact_suffix)?;
            Ok(ProductionOutput {
                role: output.role.clone(),
                kind: output.kind.clone(),
                path,
                consumers: output.consumers.clone(),
            })
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(ProductionPlan {
        manifest_sha256,
        release_epoch: contract.release_epoch,
        host: selected,
        target_triples: contract
            .targets
            .iter()
            .map(|target| target.triple.clone())
            .collect(),
        inputs,
        outputs,
    })
}

fn validate_version(version: &str) -> Result<()> {
    let mut count = 0_usize;
    for part in version.split('.') {
        count += 1;
        if part.is_empty()
            || (part.len() > 1 && part.starts_with('0'))
            || !part.bytes().all(|byte| byte.is_ascii_digit())
        {
            return Err(Refusal::new(
                "production version must be a numeric x.y.z version",
            ));
        }
    }
    if count != 3 {
        return Err(Refusal::new(
            "production version must be a numeric x.y.z version",
        ));
    }
    Ok(())
}

fn resolve_output_path(
    template: &str,
    version: &str,
    host: &str,
    artifact: &str,
) -> Result<String> {
    let path = template
        .replace("{version}", version)
        .replace("{host}", host)
        .replace("{artifact}", artifact);
    if path.contains('{') || path.contains('}') {
        return Err(Refusal::new(
            "production output retained an unresolved template",
        ));
    }
    safe_relative(&path, false, "resolved production output path")?;
    Ok(path)
}

fn verify_contract(repository_root: &Path, contract: &ProductionContract) -> Result<usize> {
    if contract.schema != SCHEMA || contract.status != STATUS || contract.release_epoch == 0 {
        return Err(Refusal::new(
            "production contract identity is not the M7 candidate schema",
        ));
    }
    if contract.product.name != "ami-rust"
        || contract.product.version_parameter != "version"
        || contract.product.publication_authorized
    {
        return Err(Refusal::new(
            "production contract product boundary is invalid",
        ));
    }
    verify_targets(&contract.targets)?;
    verify_toolchain(&contract.toolchain)?;
    let known_hosts = verify_hosts(&contract.hosts)?;
    let license_ids = verify_licenses(repository_root, &contract.licenses)?;
    let paths = verify_inputs(
        repository_root,
        &contract.inputs,
        &known_hosts,
        &license_ids,
    )?;
    verify_outputs(&contract.outputs, &known_hosts)?;
    verify_rules(&contract.rules)?;

    let mut members = 0_usize;
    // The ABI-v1 C SDK is a release asset (see `crate::aros_toolchains`); only
    // the ABI-v11 selection is a repository archive.
    #[allow(clippy::single_element_loop)]
    for role in ["abi11-portable-csdk-archive"] {
        let input = contract
            .inputs
            .iter()
            .find(|input| input.role == role)
            .ok_or_else(|| Refusal::new(format!("production contract omits {role}")))?;
        let archive = input
            .archive
            .as_ref()
            .ok_or_else(|| Refusal::new(format!("{role} contract is absent")))?;
        if archive.format != "tar.xz" {
            return Err(Refusal::new(format!("{role} format is not tar.xz")));
        }
        let archive_path = input
            .source
            .path
            .as_ref()
            .ok_or_else(|| Refusal::new(format!("{role} must be a repository input")))?;
        let inventory_path = archive
            .member_inventory
            .as_ref()
            .ok_or_else(|| Refusal::new(format!("{role} member inventory is absent")))?;
        if !paths.contains(inventory_path) {
            return Err(Refusal::new(format!(
                "{role} member inventory is not a declared input"
            )));
        }
        members = members
            .checked_add(verify_member_inventory(
                &repository_root.join(archive_path),
                &repository_root.join(inventory_path),
                &archive.root,
            )?)
            .ok_or_else(|| Refusal::new("C-SDK member count overflow"))?;
    }
    Ok(members)
}

fn verify_toolchain(toolchain: &Toolchain) -> Result<()> {
    if toolchain.rust_channel != "nightly-2026-09-18"
        || !git_identity(&toolchain.rust_commit)
        || toolchain.rust_llvm != "23.1.1"
        || toolchain.cargo_version.is_empty()
        || !git_identity(&toolchain.cargo_commit)
        || toolchain.cargo_patch_required
        || toolchain.cargo_source_build_in_active_producer
        || toolchain.rustc_source_build_in_active_producer
        || toolchain.cargo_delivery != "official Cargo component from the pinned Rust distribution"
    {
        return Err(Refusal::new(
            "production toolchain selection is incomplete or inconsistent",
        ));
    }
    Ok(())
}

fn verify_targets(targets: &[Target]) -> Result<()> {
    let actual = targets
        .iter()
        .map(|target| {
            if target.baseline.is_empty() {
                return Err(Refusal::new("production contract target baseline is empty"));
            }
            Ok((
                target.triple.as_str(),
                target.abi.as_str(),
                target.spec_role.as_str(),
            ))
        })
        .collect::<Result<BTreeSet<_>>>()?;
    let expected = AROS_TARGETS
        .iter()
        .map(|target| (target.name, target.abi, target.specification_role))
        .collect::<BTreeSet<_>>();
    if actual != expected || targets.len() != expected.len() {
        return Err(Refusal::new(
            "production contract target matrix differs from M7",
        ));
    }
    Ok(())
}

fn verify_hosts(hosts: &[Host]) -> Result<BTreeSet<String>> {
    let expected = HOSTS
        .iter()
        .map(|(key, triple)| ((*key).to_owned(), (*triple).to_owned()))
        .collect::<BTreeMap<_, _>>();
    let mut actual = BTreeMap::new();
    for host in hosts {
        if host.artifact_suffix != host.key
            || actual
                .insert(host.key.clone(), host.rust_triple.clone())
                .is_some()
        {
            return Err(Refusal::new(
                "production contract has a duplicate or mismatched host",
            ));
        }
    }
    if actual != expected {
        return Err(Refusal::new(
            "production contract host matrix differs from M7",
        ));
    }
    Ok(actual.into_keys().collect())
}

fn verify_licenses(repository_root: &Path, rows: &[License]) -> Result<BTreeSet<String>> {
    let mut ids = BTreeSet::new();
    for row in rows {
        if row.id.is_empty() || !ids.insert(row.id.clone()) || row.declaration.is_empty() {
            return Err(Refusal::new(
                "production contract licence record is invalid",
            ));
        }
        verify_local_file(
            repository_root,
            &row.path,
            row.bytes,
            &row.sha256,
            "licence record",
        )?;
    }
    for id in REQUIRED_LICENSES {
        if !ids.contains(*id) {
            return Err(Refusal::new(format!(
                "production contract omits required licence record {id}"
            )));
        }
    }
    Ok(ids)
}

fn verify_inputs(
    repository_root: &Path,
    inputs: &[Input],
    known_hosts: &BTreeSet<String>,
    license_ids: &BTreeSet<String>,
) -> Result<BTreeSet<String>> {
    let mut roles = BTreeSet::new();
    let mut local_paths = BTreeSet::new();
    for input in inputs {
        if input.role.is_empty()
            || !roles.insert(input.role.clone())
            || input.bytes == 0
            || !is_sha256_digest(&input.sha256)
        {
            return Err(Refusal::new("production input role or identity is invalid"));
        }
        if crate::aros_toolchains::owns_role(&input.role) {
            return Err(Refusal::new(format!(
                "production input {} belongs to release/aros-toolchains.json",
                input.role
            )));
        }
        verify_host_scope(&input.hosts, known_hosts, "production input")?;
        if !license_ids.contains(&input.license_ref) {
            return Err(Refusal::new(
                "production input references an unknown licence record",
            ));
        }
        let location_count =
            input.source.path.is_some() as usize + input.source.url.is_some() as usize;
        if location_count != 1 {
            return Err(Refusal::new(
                "production input must have exactly one path or URL",
            ));
        }
        if let Some(path) = &input.source.path {
            verify_local_file(
                repository_root,
                path,
                input.bytes,
                &input.sha256,
                "production input",
            )?;
            if !local_paths.insert(path.clone()) {
                return Err(Refusal::new(
                    "production input path is declared more than once",
                ));
            }
        }
        if let Some(url) = &input.source.url
            && (!url.starts_with("https://") || url.bytes().any(|byte| byte.is_ascii_whitespace()))
        {
            return Err(Refusal::new("production input URL is not an HTTPS URL"));
        }
        let mut purposes = BTreeSet::new();
        if input
            .required_for
            .iter()
            .any(|purpose| purpose.is_empty() || !purposes.insert(purpose))
        {
            return Err(Refusal::new("production input purpose list is invalid"));
        }
        if let Some(archive) = &input.archive {
            if !["tar.xz", "tar.gz"].contains(&archive.format.as_str()) {
                return Err(Refusal::new(
                    "production input archive format is unsupported",
                ));
            }
            safe_relative(&archive.root, false, "archive root")?;
            if archive.root.contains('/') {
                return Err(Refusal::new(
                    "production input archive root must be one directory",
                ));
            }
            if let Some(path) = &archive.member_inventory {
                safe_relative(path, false, "archive member inventory")?;
            }
        }
    }
    for role in REQUIRED_INPUTS {
        if !roles.contains(*role) {
            return Err(Refusal::new(format!(
                "production contract omits required input role {role}"
            )));
        }
    }
    for host in known_hosts {
        for prefix in ["rustc", "host-rust-std", "upstream-cargo"] {
            let role = format!("{prefix}-{host}");
            if !roles.contains(&role) {
                return Err(Refusal::new(format!(
                    "production contract omits host input role {role}"
                )));
            }
        }
    }
    Ok(local_paths)
}

/// The composed prefix embeds an inventory of the GNU toolchain only. A release
/// built with another compiler family needs its own inventory first.
fn require_verified_compiler(family: crate::aros_toolchains::CompilerFamily) -> Result<()> {
    if family != crate::aros_toolchains::CompilerFamily::Gnu {
        return Err(Refusal::new(format!(
            "the composed prefix has no verified {} compiler inventory; see {}",
            family.name(),
            crate::aros_toolchains::MANIFEST_PATH
        )));
    }
    Ok(())
}

fn verify_outputs(outputs: &[Output], known_hosts: &BTreeSet<String>) -> Result<()> {
    let mut roles = BTreeSet::new();
    let mut paths = BTreeSet::new();
    for output in outputs {
        if output.role.is_empty()
            || output.kind.is_empty()
            || !roles.insert(output.role.clone())
            || !paths.insert(output.path.clone())
            || output.consumers.is_empty()
        {
            return Err(Refusal::new(
                "production output inventory has a duplicate or empty field",
            ));
        }
        safe_relative(&output.path, true, "production output path")?;
        verify_host_scope_allow_global(&output.hosts, known_hosts, "production output")?;
        let mut consumers = BTreeSet::new();
        if output
            .consumers
            .iter()
            .any(|consumer| consumer.is_empty() || !consumers.insert(consumer))
        {
            return Err(Refusal::new("production output consumer list is invalid"));
        }
    }
    for role in REQUIRED_OUTPUTS {
        if !roles.contains(*role) {
            return Err(Refusal::new(format!(
                "production contract omits required output role {role}"
            )));
        }
    }
    Ok(())
}

fn verify_rules(rules: &Rules) -> Result<()> {
    if rules.network_authority != "acquisition only; Rust producer is offline"
        || rules.local_paths != "repository-relative UTF-8 paths only"
        || !rules
            .versioning
            .contains("same-channel mutation prohibited")
        || !rules
            .single_inventory
            .contains("channel-specific reconstruction is prohibited")
        || rules.absolute_paths_in_outputs
        || rules.second_rust_bootstrap
    {
        return Err(Refusal::new(
            "production contract execution rules are invalid",
        ));
    }
    Ok(())
}

fn verify_local_file(
    repository_root: &Path,
    relative: &str,
    expected_bytes: u64,
    expected_sha256: &str,
    label: &str,
) -> Result<()> {
    safe_relative(relative, false, label)?;
    if !is_sha256_digest(expected_sha256) {
        return Err(Refusal::new(format!("{label} SHA-256 is malformed")));
    }
    let path = repository_root.join(relative);
    let metadata = fs::symlink_metadata(&path)?;
    if !metadata.file_type().is_file() || metadata.len() != expected_bytes {
        return Err(Refusal::new(format!(
            "{label} size or type differs from its contract"
        )));
    }
    if sha256_file(&path)? != expected_sha256 {
        return Err(Refusal::new(format!(
            "{label} digest differs from its contract"
        )));
    }
    Ok(())
}

fn verify_host_scope(hosts: &[String], known: &BTreeSet<String>, label: &str) -> Result<()> {
    if hosts.is_empty() {
        return Err(Refusal::new(format!("{label} host scope is empty")));
    }
    verify_host_scope_allow_global(hosts, known, label)
}

fn verify_host_scope_allow_global(
    hosts: &[String],
    known: &BTreeSet<String>,
    label: &str,
) -> Result<()> {
    let mut actual = BTreeSet::new();
    if hosts
        .iter()
        .any(|host| !known.contains(host) || !actual.insert(host))
    {
        return Err(Refusal::new(format!("{label} host scope is invalid")));
    }
    Ok(())
}

fn safe_relative(value: &str, templates: bool, label: &str) -> Result<()> {
    if value.is_empty()
        || value.starts_with('/')
        || value.contains('\\')
        || value.contains('\0')
        || value.contains(':')
    {
        return Err(Refusal::new(format!("{label} is not a safe relative path")));
    }
    for component in value.split('/') {
        if component.is_empty() || component == "." || component == ".." {
            return Err(Refusal::new(format!("{label} is not a safe relative path")));
        }
        if !templates && (component.contains('{') || component.contains('}')) {
            return Err(Refusal::new(format!(
                "{label} unexpectedly contains a template"
            )));
        }
    }
    if templates {
        let mut rest = value;
        loop {
            if let Some(end) = rest.find('}')
                && rest.find('{').is_none_or(|start| end < start)
            {
                return Err(Refusal::new(format!(
                    "{label} has an unmatched template terminator"
                )));
            }
            let Some(start) = rest.find('{') else {
                break;
            };
            let after = &rest[start + 1..];
            let end = after
                .find('}')
                .ok_or_else(|| Refusal::new(format!("{label} has an incomplete template")))?;
            if !["artifact", "host", "version"].contains(&&after[..end]) {
                return Err(Refusal::new(format!("{label} has an unknown template")));
            }
            rest = &after[end + 1..];
        }
    }
    Ok(())
}

fn git_identity(value: &str) -> bool {
    value.len() == 40
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn verify_member_inventory(
    archive_path: &Path,
    inventory_path: &Path,
    root: &str,
) -> Result<usize> {
    let inventory: MemberInventory = read_json(inventory_path, JsonProfile::SdkComponentManifest)?;
    if !inventory.symlinks.is_empty() || inventory.files.is_empty() {
        return Err(Refusal::new(
            "portable C-SDK inventory must contain only regular files",
        ));
    }
    let mut expected = BTreeMap::new();
    for member in inventory.files {
        safe_relative(&member.path, false, "portable C-SDK inventory member")?;
        if member.bytes == 0
            || !is_sha256_digest(&member.sha256)
            || expected
                .insert(member.path, (member.bytes, member.sha256))
                .is_some()
        {
            return Err(Refusal::new(
                "portable C-SDK inventory has an invalid or duplicate member",
            ));
        }
    }
    let expected_count = expected.len();
    let input = File::open(archive_path)?;
    let decoder = XzReader::new_mem_limit(input, true, 64 * 1024);
    let mut archive = Archive::new(decoder);
    let mut directories = BTreeSet::new();
    for entry in archive
        .entries()
        .map_err(|error| Refusal::new(format!("could not read portable C-SDK archive: {error}")))?
    {
        let mut entry = entry.map_err(|error| {
            Refusal::new(format!("could not read portable C-SDK member: {error}"))
        })?;
        let raw = entry.path_bytes();
        let path = std::str::from_utf8(raw.as_ref())
            .map_err(|_| Refusal::new("portable C-SDK member path is not UTF-8"))?;
        let path = path.strip_suffix('/').unwrap_or(path);
        let prefix = format!("{root}/");
        if entry.header().entry_type().is_dir() {
            if entry.header().size()? != 0
                || (path != root && !path.starts_with(&prefix))
                || !directories.insert(path.to_owned())
            {
                return Err(Refusal::new(
                    "portable C-SDK archive has an invalid directory member",
                ));
            }
            if path != root {
                let relative = path.strip_prefix(&prefix).ok_or_else(|| {
                    Refusal::new("portable C-SDK directory escapes its declared root")
                })?;
                safe_relative(relative, false, "portable C-SDK archive directory")?;
            }
            continue;
        }
        if !entry.header().entry_type().is_file() {
            return Err(Refusal::new(
                "portable C-SDK archive has an undeclared non-file member",
            ));
        }
        safe_relative(path, false, "portable C-SDK archive member")?;
        let relative = path
            .strip_prefix(&prefix)
            .ok_or_else(|| Refusal::new("portable C-SDK member escapes its declared root"))?;
        safe_relative(relative, false, "portable C-SDK archive member")?;
        let (bytes, sha256) = expected
            .remove(relative)
            .ok_or_else(|| Refusal::new("portable C-SDK archive contains an undeclared member"))?;
        let mut count = 0_u64;
        let mut digest = Sha256::new();
        let mut buffer = [0_u8; 64 * 1024];
        loop {
            let read = match entry.read(&mut buffer) {
                Ok(read) => read,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error.into()),
            };
            if read == 0 {
                break;
            }
            count = count
                .checked_add(read as u64)
                .ok_or_else(|| Refusal::new("portable C-SDK member size overflow"))?;
            if count > bytes {
                return Err(Refusal::new(
                    "portable C-SDK member exceeds its declared size",
                ));
            }
            digest.update(&buffer[..read]);
        }
        let actual: [u8; 32] = digest.finalize().into();
        if count != bytes || crate::digest::encode_hex(&actual) != sha256 {
            return Err(Refusal::new(
                "portable C-SDK member differs from its inventory",
            ));
        }
    }
    if !expected.is_empty() {
        return Err(Refusal::new(
            "portable C-SDK archive omits declared members",
        ));
    }
    Ok(expected_count)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::digest::sha256_bytes;
    use lzma_rust2::{XzOptions, XzWriter};
    use std::{
        fs,
        io::Write,
        sync::atomic::{AtomicU64, Ordering},
    };
    use tar::{Builder, Header};

    static NEXT: AtomicU64 = AtomicU64::new(0);

    fn repository_root() -> std::path::PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../..")
            .canonicalize()
            .expect("repository root must resolve")
    }

    /// Third-party inputs of the contract as (role, digest): everything that is downloaded, and the
    /// repository files that hold or name third-party code.
    fn third_party_inputs(contract: &serde_json::Value) -> Vec<(String, String)> {
        const IN_REPOSITORY: [&str; 4] = [
            "abi11-portable-csdk-archive",
            "aros-toolchains-inputs",
            "producer-vendor-archive",
            "target-vendor-archive",
        ];
        let mut inputs: Vec<_> = contract["inputs"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|input| {
                input["source"]["url"].is_string()
                    || IN_REPOSITORY.contains(&input["role"].as_str().unwrap())
            })
            .map(role_and_digest)
            .collect();
        inputs.sort();
        inputs
    }

    fn role_and_digest(row: &serde_json::Value) -> (String, String) {
        let text = |key: &str| row[key].as_str().unwrap().to_owned();
        (text("role"), text("sha256"))
    }

    /// The licence decision applies until the composition changes. When this test fails, the
    /// decision in `licence-review.json` has to be made again; do not only update the digests.
    #[test]
    fn licence_decision_covers_the_third_party_inputs_of_the_contract() {
        let read = |path: &str| -> serde_json::Value {
            serde_json::from_slice(&fs::read(repository_root().join(path)).unwrap()).unwrap()
        };
        let review = read("release/bundle-assets/licence-review.json");
        let contract = read("release/rust-production-contract.json");
        assert_eq!(review["status"], "APPROVED");
        let mut covered: Vec<_> = review["composition"]
            .as_array()
            .unwrap()
            .iter()
            .map(role_and_digest)
            .collect();
        covered.sort();
        assert_eq!(covered, third_party_inputs(&contract));

        let changed = |edit: &dyn Fn(&mut Vec<serde_json::Value>)| {
            let mut contract = contract.clone();
            edit(contract["inputs"].as_array_mut().unwrap());
            third_party_inputs(&contract)
        };
        let of = |inputs: &[serde_json::Value], role: &str| {
            inputs
                .iter()
                .position(|input| input["role"] == role)
                .unwrap()
        };
        assert_ne!(
            covered,
            changed(&|inputs| {
                let at = of(inputs, "aros-toolchains-inputs");
                inputs[at]["sha256"] = "0".repeat(64).into();
            })
        );
        assert_ne!(
            covered,
            changed(&|inputs| {
                let at = of(inputs, "rust-src");
                inputs.remove(at);
            })
        );
        assert_ne!(
            covered,
            changed(&|inputs| {
                let mut added = inputs[of(inputs, "rust-src")].clone();
                added["role"] = "another-download".into();
                inputs.push(added);
            })
        );
        assert_eq!(
            covered,
            changed(&|inputs| {
                let at = of(inputs, "std-aros-patch");
                inputs[at]["sha256"] = "0".repeat(64).into();
            })
        );
    }

    #[test]
    #[ignore = "requires the complete M7 repository input closure"]
    fn accepts_the_real_m7_contract() {
        let summary = verify_production_contract(
            &repository_root(),
            Path::new("release/rust-production-contract.json"),
        )
        .expect("real M7 contract must pass");
        assert_eq!(
            summary.manifest_sha256,
            "874d3b3f175f423781111dd2a280c55a19f6a05de841587107f61d8cd9b9ca4d"
        );
        assert_eq!(summary.inputs, 43);
        assert_eq!(summary.outputs, 21);
        assert_eq!(summary.portable_csdk_members, 214);
        assert_eq!(summary.aros_toolchains, "PINNED");
        assert_eq!(summary.hosts.len(), 3);
    }

    #[test]
    #[ignore = "requires the complete M7 repository input closure"]
    fn production_selects_the_pinned_aros_toolchains_release() {
        for host in ["macos-aarch64", "linux-x86_64", "linux-aarch64"] {
            let plan = production_plan(
                &repository_root(),
                Path::new("release/rust-production-contract.json"),
                host,
                "0.3.0",
            )
            .unwrap();
            let compiler = plan
                .inputs
                .iter()
                .find(|input| input.role == format!("native-link-tools-{host}"))
                .expect("the plan contains the compiler of its host");
            let aarch64 = |role: &str| {
                plan.inputs
                    .iter()
                    .find(|input| input.role == role)
                    .expect("the plan contains the AArch64 inputs of its host")
            };
            for input in [
                compiler,
                aarch64(&format!("aarch64-link-tools-{host}")),
                aarch64("aarch64-csdk-archive"),
            ] {
                assert!(
                    input.url.as_deref().is_some_and(
                        |url| url.contains("/aros-toolchains/releases/download/v0.4.0/")
                    ),
                    "{host}: {}",
                    input.role
                );
            }
        }
    }

    #[test]
    fn production_refuses_a_compiler_without_a_verified_inventory() {
        use crate::aros_toolchains::CompilerFamily;
        require_verified_compiler(CompilerFamily::Gnu).unwrap();
        let error = require_verified_compiler(CompilerFamily::Llvm)
            .unwrap_err()
            .to_string();
        assert!(error.contains("no verified llvm compiler"), "{error}");
    }

    #[test]
    #[ignore = "requires the complete M7 repository input closure"]
    fn refuses_a_compiler_declared_outside_the_aros_toolchains_manifest() {
        let root = repository_root();
        let mut contract: ProductionContract = read_json(
            &root.join("release/rust-production-contract.json"),
            JsonProfile::ProductionContract,
        )
        .unwrap();
        assert!(verify_contract(&root, &contract).is_ok());
        let compiler = contract
            .inputs
            .iter()
            .find(|input| input.role == "upstream-cargo-linux-x86_64")
            .unwrap()
            .clone();
        for role in [
            "native-link-tools-linux-x86_64",
            "aarch64-link-tools-linux-x86_64",
            "aarch64-csdk-archive",
        ] {
            let mut compiler = compiler.clone();
            compiler.role = role.to_owned();
            contract.inputs.push(compiler);
            let error = verify_contract(&root, &contract).unwrap_err().to_string();
            assert!(
                error.contains("belongs to release/aros-toolchains.json"),
                "{error}"
            );
            contract.inputs.pop();
        }
    }

    #[test]
    #[ignore = "requires the complete M7 repository input closure"]
    fn refuses_one_altered_repository_digest() {
        let root = repository_root();
        let mut contract: ProductionContract = read_json(
            &root.join("release/rust-production-contract.json"),
            JsonProfile::ProductionContract,
        )
        .unwrap();
        contract
            .inputs
            .iter_mut()
            .find(|input| input.role == "target-specification-abi1")
            .unwrap()
            .sha256 = "0".repeat(64);
        assert!(verify_contract(&root, &contract).is_err());
    }

    #[test]
    fn refuses_an_undeclared_member_and_an_escaping_path() {
        let root = std::env::temp_dir().join(format!(
            "ami-rust-rp1-contract-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&root).unwrap();
        let good = b"declared\n";
        let inventory = serde_json::json!({
            "files":[{"path":"good.txt","bytes":good.len(),"sha256":sha256_bytes(good)}],
            "symlinks":[]
        });
        fs::write(
            root.join("inventory.json"),
            serde_json::to_vec(&inventory).unwrap(),
        )
        .unwrap();

        let undeclared = xz_tar(
            &[
                ("Developer/good.txt", good),
                ("Developer/extra.txt", b"extra\n"),
            ],
            false,
        );
        fs::write(root.join("undeclared.tar.xz"), undeclared).unwrap();
        assert!(
            verify_member_inventory(
                &root.join("undeclared.tar.xz"),
                &root.join("inventory.json"),
                "Developer"
            )
            .is_err()
        );

        let escaping = xz_tar(&[("Developer/good.txt", good)], true);
        fs::write(root.join("escaping.tar.xz"), escaping).unwrap();
        assert!(
            verify_member_inventory(
                &root.join("escaping.tar.xz"),
                &root.join("inventory.json"),
                "Developer"
            )
            .is_err()
        );
        fs::remove_dir_all(root).unwrap();
    }

    fn xz_tar(members: &[(&str, &[u8])], escape: bool) -> Vec<u8> {
        let mut builder = Builder::new(Vec::new());
        for (path, contents) in members {
            let mut header = Header::new_gnu();
            header.set_size(contents.len() as u64);
            header.set_mode(0o644);
            header.set_uid(0);
            header.set_gid(0);
            header.set_mtime(1793095486);
            header.set_cksum();
            builder.append_data(&mut header, path, *contents).unwrap();
        }
        if escape {
            let contents = b"escape\n";
            let mut header = Header::new_gnu();
            header.set_size(contents.len() as u64);
            header.set_mode(0o644);
            header.set_uid(0);
            header.set_gid(0);
            header.set_mtime(1793095486);
            let bytes = header.as_mut_bytes();
            bytes[..100].fill(0);
            bytes[..9].copy_from_slice(b"../escape");
            header.set_cksum();
            builder.append(&header, contents.as_slice()).unwrap();
        }
        let tar = builder.into_inner().unwrap();
        let mut encoder = XzWriter::new(Vec::new(), XzOptions::with_preset(1)).unwrap();
        encoder.write_all(&tar).unwrap();
        encoder.finish().unwrap()
    }
}
