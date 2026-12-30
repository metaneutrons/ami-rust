//! Assemble the fixed local native-build prefix from caller-authenticated component profiles.
//!
//! This verifies inventory consistency and safely composes local inputs. It
//! does not authenticate a publisher, download inputs, or admit a host profile.

use crate::{
    Refusal, Result,
    aros_targets::{
        AARCH64_COMPILER_PREFIX, AARCH64_CSDK_PREFIX, ABI1_CSDK_PREFIX as CSDK_PREFIX,
        ABI11_CSDK_PREFIX, X86_64_COMPILER_PREFIX as COMPILER_PREFIX, aros_target,
    },
    component_install::{
        ComponentInstallLimits, create_symlink, random_stage_name, validate_link_target,
    },
    digest::{encode_hex, is_sha256_digest},
    directory::Directory,
    files::validate_relative_inventory_path,
    inventory::{
        FileIdentity, InventoryLimits, LinkIdentity, Measurement, verify_complete_directory_checked,
    },
    ownership::{entry_exists_at, require_disjoint},
    portable_view::{self, PortableFile, PortableLink, ResolvedLink},
    public_view::PublicViewPolicy,
};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    error::Error,
    ffi::{OsStr, OsString},
    fs::{Metadata, Permissions},
    io::{self, Read, Write},
    os::unix::{
        ffi::OsStrExt,
        fs::{MetadataExt, PermissionsExt},
    },
    path::{Path, PathBuf},
};

const RUST_CARGO_ROW: &str = "bin/cargo";
const CARGO_PATH: &str = "bin/cargo";
const AMI_RUST_NOTICE_PREFIX: &str = "share/doc/ami-rust/";
const SOURCE_TARGET_ALIAS_PATH: &str = "lib/rustlib/x86_64-aros/target.json";
const SOURCE_TARGET_ALIAS: &str = "x86_64-aros.json";
#[cfg(test)]
const ABI1_TARGET_ALIAS_PATH: &str = "lib/rustlib/x86_64-unknown-aros-abi1/target.json";
#[cfg(test)]
const ABI1_TARGET_ALIAS: &str = "x86_64-unknown-aros-abi1.json";
const MACOS_AARCH64_RUST_HOST_TRIPLE: &str = "aarch64-apple-darwin";
const RUST_HOST_LINKER_ALIAS_SUFFIX: &str = "/bin/aros-link";
const RUST_HOST_LINKER_ALIAS_TARGET: &str = "../../../../bin/aros-link";
const RUST_HOST_LLVM_RUNTIME_ALIAS_SUFFIX: &str = "/lib/libLLVM.dylib";
const RUST_HOST_LLVM_RUNTIME_ALIAS_TARGET: &str = "../../../libLLVM.dylib";
/// The programs that the native recipe, the compiler driver and the collector start.
const COMPILER_TOOLS: [&str; 6] = [
    "x86_64-aros-gcc",
    "x86_64-aros/bin/as",
    "x86_64-aros-ld",
    "x86_64-aros-objcopy",
    "x86_64-aros-strip",
    "x86_64-aros-collect-aros",
];
/// The same programs of the compiler for AArch64.
const AARCH64_COMPILER_TOOLS: [&str; 6] = [
    "aarch64-aros-gcc",
    "aarch64-aros/bin/as",
    "aarch64-aros-ld",
    "aarch64-aros-objcopy",
    "aarch64-aros-strip",
    "aarch64-aros-collect-aros",
];

/// A component that a prefix may hold besides the x86-64 compiler and its ABI-v1 C SDK.
struct AdditionalComponent {
    prefix: &'static str,
    /// Component name in the public-view policy, if the policy selects files of it.
    public_view: Option<&'static str>,
    /// Programs that the component must contain.
    tools: &'static [&'static str],
    /// Whether its profile may contain symbolic links.
    links: bool,
}

const ADDITIONAL_COMPONENTS: [AdditionalComponent; 3] = [
    AdditionalComponent {
        prefix: ABI11_CSDK_PREFIX,
        public_view: None,
        tools: &[],
        links: false,
    },
    AdditionalComponent {
        prefix: AARCH64_COMPILER_PREFIX,
        public_view: Some("gnu-aarch64"),
        tools: &AARCH64_COMPILER_TOOLS,
        links: false,
    },
    AdditionalComponent {
        prefix: AARCH64_CSDK_PREFIX,
        public_view: None,
        tools: &[],
        links: true,
    },
];

fn additional_component(prefix: &str) -> Result<&'static AdditionalComponent> {
    ADDITIONAL_COMPONENTS
        .iter()
        .find(|component| component.prefix == prefix)
        .ok_or_else(|| Refusal::new("additional component has an unsupported output prefix"))
}

const COPY_BUFFER_BYTES: usize = 64 * 1024;

/// Caller-authenticated rows for one already-present component root.
///
/// The caller remains responsible for authenticating the profile and selecting
/// the correct host. This function verifies the named bytes and links before
/// publishing the composed prefix.
#[derive(Clone, Copy)]
pub struct NativePrefixProfile<'a> {
    pub root: &'a Path,
    pub files: &'a [FileIdentity],
    pub symlinks: &'a [LinkIdentity],
}

/// One explicitly selected regular file outside a component profile.
#[derive(Clone, Copy)]
pub struct NativePrefixFile<'a> {
    pub root: &'a Path,
    pub identity: &'a FileIdentity,
}

/// One authenticated target specification and its three source-built runtime libraries.
#[derive(Clone, Copy)]
pub struct NativePrefixTarget<'a> {
    pub name: &'a str,
    pub libraries: NativePrefixProfile<'a>,
    pub specification: NativePrefixFile<'a>,
}

/// An authenticated component profile copied below one fixed output prefix.
#[derive(Clone, Copy)]
pub struct NativePrefixDestinationProfile<'a> {
    pub prefix: &'a str,
    pub profile: NativePrefixProfile<'a>,
}

/// Inputs for the one supported fixed native-build prefix layout.
///
/// The host key and Rust host triple are data supplied by the caller's already
/// admitted host profile. Supplying a new key here does not admit that host in
/// a consumer or change any embedded native-build pins.
pub struct NativePrefixSpec<'a> {
    pub destination: &'a Path,
    pub host_key: &'a str,
    pub rust_host_triple: &'a str,
    pub rust: NativePrefixProfile<'a>,
    pub cargo: NativePrefixProfile<'a>,
    pub compiler: NativePrefixProfile<'a>,
    pub csdk: NativePrefixProfile<'a>,
    pub additional_components: Vec<NativePrefixDestinationProfile<'a>>,
    pub targets: Vec<NativePrefixTarget<'a>>,
    pub aros_link: NativePrefixFile<'a>,
    pub limits: ComponentInstallLimits,
}

/// Complete output inventory and measurements for a published prefix.
#[derive(Debug)]
pub struct NativePrefixReceipt {
    pub destination: PathBuf,
    pub host_key: String,
    pub files: Vec<FileIdentity>,
    pub symlinks: Vec<LinkIdentity>,
    /// Cargo-profile files outside the selected `bin/cargo` mapping.
    /// Callers retain these rows for provenance and notice handling.
    pub unmapped_cargo_rows: Vec<FileIdentity>,
    pub replaced_official_cargo: FileIdentity,
    /// Present only for the explicitly selected public component view.
    pub public_view_policy_sha256: Option<String>,
    /// Original verified rows omitted from the public output, with composed paths.
    pub excluded_public_files: Vec<FileIdentity>,
    /// Present only for the separately identified regular-file transport view.
    pub portable_view_policy_sha256: Option<String>,
    /// Original link text and the canonical regular file copied to that path.
    pub materialized_links: Vec<ResolvedLink>,
    /// Exact original rows excluded for rustup-owned installer bookkeeping.
    pub omitted_installer_files: Vec<FileIdentity>,
    /// Observed source/output permissions for every changed output file.
    pub permission_changes: Vec<PortablePermissionChange>,
    pub measurement: Measurement,
}

/// An explicit prospective permission transformation, preserving source facts.
#[derive(Debug, serde::Serialize)]
pub struct PortablePermissionChange {
    pub path: String,
    pub source_mode: u32,
    pub output_mode: u32,
}

/// Failure preserves the primary cause and a bounded recovery name if cleanup
/// of the private stage also fails.
#[derive(Debug)]
pub struct NativePrefixFailure {
    pub reason: Refusal,
    pub recovery_entry: Option<OsString>,
}

impl std::fmt::Display for NativePrefixFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(&self.reason, formatter)
    }
}

impl Error for NativePrefixFailure {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&self.reason)
    }
}

pub type NativePrefixResult<T> = std::result::Result<T, NativePrefixFailure>;

#[derive(Clone, Copy)]
struct SourceRoot {
    root: usize,
}

struct OpenInputs {
    roots: Vec<Directory>,
    profiles: [SourceRoot; 4],
    targets: Vec<(SourceRoot, SourceRoot)>,
    additional_components: Vec<SourceRoot>,
    aros_link: SourceRoot,
}

#[derive(Clone)]
struct MappedFile {
    source_root: usize,
    source_path: String,
    source_mode: Option<u32>,
    output: FileIdentity,
}

#[derive(Clone)]
struct MappedLink {
    source_root: Option<usize>,
    source_path: String,
    output: LinkIdentity,
}

struct PrefixPlan {
    files: Vec<MappedFile>,
    symlinks: Vec<MappedLink>,
    output_files: Vec<FileIdentity>,
    output_symlinks: Vec<LinkIdentity>,
    directories: BTreeSet<String>,
    tree_entries: usize,
    unmapped_cargo_rows: Vec<FileIdentity>,
    replaced_official_cargo: FileIdentity,
    excluded_public_files: Vec<FileIdentity>,
    portable_permissions: bool,
    portable_source_links: Vec<MappedLink>,
    materialized_links: Vec<ResolvedLink>,
    omitted_installer_files: Vec<FileIdentity>,
}

fn is_generated_rust_alias_path(path: &str, rust_host_triple: &str) -> bool {
    path == SOURCE_TARGET_ALIAS_PATH
        || path == format!("lib/rustlib/{rust_host_triple}{RUST_HOST_LINKER_ALIAS_SUFFIX}")
        || (rust_host_triple == MACOS_AARCH64_RUST_HOST_TRIPLE
            && path
                == format!("lib/rustlib/{rust_host_triple}{RUST_HOST_LLVM_RUNTIME_ALIAS_SUFFIX}"))
}

fn validate_generated_rust_aliases(
    rust: NativePrefixProfile<'_>,
    rust_host_triple: &str,
) -> Result<()> {
    let target_alias_count = rust
        .symlinks
        .iter()
        .filter(|link| link.path == SOURCE_TARGET_ALIAS_PATH)
        .count();
    if target_alias_count != 1
        || !rust
            .symlinks
            .iter()
            .any(|link| link.path == SOURCE_TARGET_ALIAS_PATH && link.target == SOURCE_TARGET_ALIAS)
    {
        return Err(Refusal::new(
            "Rust profile lacks the required relative target.json alias",
        ));
    }

    let expected_linker_path =
        format!("lib/rustlib/{rust_host_triple}{RUST_HOST_LINKER_ALIAS_SUFFIX}");
    let linker_aliases = rust
        .symlinks
        .iter()
        .filter(|link| link.path.ends_with(RUST_HOST_LINKER_ALIAS_SUFFIX))
        .collect::<Vec<_>>();
    if linker_aliases.len() != 1
        || linker_aliases[0].path != expected_linker_path
        || linker_aliases[0].target != RUST_HOST_LINKER_ALIAS_TARGET
    {
        return Err(Refusal::new(
            "Rust profile host aros-link alias does not match the selected host",
        ));
    }

    let llvm_runtime_aliases = rust
        .symlinks
        .iter()
        .filter(|link| link.path.ends_with(RUST_HOST_LLVM_RUNTIME_ALIAS_SUFFIX))
        .collect::<Vec<_>>();
    if rust_host_triple == MACOS_AARCH64_RUST_HOST_TRIPLE {
        let expected_path =
            format!("lib/rustlib/{rust_host_triple}{RUST_HOST_LLVM_RUNTIME_ALIAS_SUFFIX}");
        if llvm_runtime_aliases.len() != 1
            || llvm_runtime_aliases[0].path != expected_path
            || llvm_runtime_aliases[0].target != RUST_HOST_LLVM_RUNTIME_ALIAS_TARGET
        {
            return Err(Refusal::new(
                "Rust profile macOS LLVM runtime alias does not match the selected host",
            ));
        }
    } else if !llvm_runtime_aliases.is_empty() {
        return Err(Refusal::new(
            "Rust profile contains an unsupported LLVM runtime alias",
        ));
    }
    Ok(())
}

pub fn assemble_native_prefix(
    spec: NativePrefixSpec<'_>,
    cancellation_check: impl FnMut() -> Result<()>,
) -> NativePrefixResult<NativePrefixReceipt> {
    assemble_native_prefix_inner(spec, cancellation_check, None)
}

/// Compose the public view after checking every original component row.
///
/// This requires all exact policy tuples in the selected parent profiles. It
/// omits only those tuples and preserves the original profiles and source roots.
/// Authentication and admission of the selected host remain the caller's job.
pub fn assemble_public_native_prefix(
    spec: NativePrefixSpec<'_>,
    cancellation_check: impl FnMut() -> Result<()>,
) -> NativePrefixResult<NativePrefixReceipt> {
    let policy = PublicViewPolicy::embedded().map_err(failure)?;
    assemble_native_prefix_inner(spec, cancellation_check, Some(policy))
}

/// Compose the public, all-regular SDK view for Direct/APT/Homebrew/rustup.
/// Original profiles are verified before deriving a new output identity. Links
/// are copied from resolved authenticated regular rows, never dereferenced on disk.
pub fn assemble_portable_native_prefix(
    spec: NativePrefixSpec<'_>,
    cancellation_check: impl FnMut() -> Result<()>,
) -> NativePrefixResult<NativePrefixReceipt> {
    let policy = PublicViewPolicy::embedded().map_err(failure)?;
    assemble_prefix_view_inner(spec, cancellation_check, Some(policy), true)
}

fn assemble_native_prefix_inner(
    spec: NativePrefixSpec<'_>,
    cancellation_check: impl FnMut() -> Result<()>,
    public_view: Option<PublicViewPolicy>,
) -> NativePrefixResult<NativePrefixReceipt> {
    assemble_prefix_view_inner(spec, cancellation_check, public_view, false)
}

fn assemble_prefix_view_inner(
    spec: NativePrefixSpec<'_>,
    mut cancellation_check: impl FnMut() -> Result<()>,
    public_view: Option<PublicViewPolicy>,
    portable: bool,
) -> NativePrefixResult<NativePrefixReceipt> {
    cancellation_check().map_err(failure)?;
    let (destination_parent_path, destination_name) =
        validate_destination(spec.destination).map_err(failure)?;
    validate_host_identity(spec.host_key, spec.rust_host_triple).map_err(failure)?;
    validate_limits(spec.limits).map_err(failure)?;

    for source in [
        spec.rust.root,
        spec.cargo.root,
        spec.compiler.root,
        spec.csdk.root,
        spec.aros_link.root,
    ]
    .into_iter()
    .chain(
        spec.targets
            .iter()
            .flat_map(|target| [target.libraries.root, target.specification.root]),
    )
    .chain(
        spec.additional_components
            .iter()
            .map(|component| component.profile.root),
    ) {
        require_disjoint(
            source,
            spec.destination,
            "native prefix output overlaps an input component root",
        )
        .map_err(failure)?;
    }

    let destination_parent = Directory::open(destination_parent_path).map_err(failure)?;
    require_destination_absent(&destination_parent, destination_name).map_err(failure)?;
    let inputs = open_inputs(&spec).map_err(failure)?;
    let mut plan = preflight(
        &spec,
        &inputs,
        &mut cancellation_check,
        public_view.as_ref(),
    )
    .map_err(failure)?;
    if portable {
        derive_portable_plan(&mut plan, spec.limits).map_err(failure)?;
    }
    let cleanup_bound = plan
        .tree_entries
        .checked_add(1)
        .ok_or_else(|| failure(Refusal::new("native prefix cleanup bound overflow")))?;

    let stage_name = random_stage_name().map_err(failure)?;
    let mut stage_created = false;
    let stage = match destination_parent.mkdir_new_tracked(&stage_name, 0o700, || {
        stage_created = true;
    }) {
        Ok(stage) => stage,
        Err(reason) if stage_created => {
            return Err(cleanup_failure(
                &destination_parent,
                &stage_name,
                cleanup_bound,
                reason,
            ));
        }
        Err(reason) => return Err(failure(reason)),
    };

    let built = build_stage(&stage, &inputs, &plan, spec.limits, &mut cancellation_check);
    let BuiltStage {
        measurement,
        permission_changes,
    } = match built {
        Ok(result) => result,
        Err(reason) => {
            return Err(cleanup_failure(
                &destination_parent,
                &stage_name,
                cleanup_bound,
                reason,
            ));
        }
    };

    // Older component profiles may omit permission modes. Bind each actual
    // staged file mode into the new output receipt before exclusive publication;
    // this observes the derived output and never rewrites a parent profile.
    let observed_modes = (|| -> Result<()> {
        for row in &mut plan.output_files {
            cancellation_check()?;
            let (parent, leaf) = split_inventory_path(&row.path)?;
            let file = stage
                .relative_directory(parent)?
                .regular(OsStr::new(leaf))?;
            row.mode = Some(file.metadata()?.mode() & 0o7777);
        }
        Ok(())
    })();
    if let Err(reason) = observed_modes {
        return Err(cleanup_failure(
            &destination_parent,
            &stage_name,
            cleanup_bound,
            reason,
        ));
    }

    if let Err(reason) = cancellation_check() {
        return Err(cleanup_failure(
            &destination_parent,
            &stage_name,
            cleanup_bound,
            reason,
        ));
    }
    if let Err(reason) =
        destination_parent.rename_no_replace(&stage_name, &destination_parent, destination_name)
    {
        return Err(cleanup_failure(
            &destination_parent,
            &stage_name,
            cleanup_bound,
            reason,
        ));
    }
    destination_parent.sync_best_effort();

    Ok(NativePrefixReceipt {
        destination: spec.destination.to_path_buf(),
        host_key: spec.host_key.to_owned(),
        files: plan.output_files,
        symlinks: plan.output_symlinks,
        unmapped_cargo_rows: plan.unmapped_cargo_rows,
        replaced_official_cargo: plan.replaced_official_cargo,
        public_view_policy_sha256: public_view
            .as_ref()
            .map(|policy| policy.sha256().to_owned()),
        excluded_public_files: plan.excluded_public_files,
        portable_view_policy_sha256: portable
            .then(|| crate::digest::sha256_bytes(portable_view::PORTABLE_VIEW_JSON.as_bytes())),
        materialized_links: plan.materialized_links,
        omitted_installer_files: plan.omitted_installer_files,
        permission_changes,
        measurement,
    })
}

fn require_destination_absent(parent: &Directory, destination_name: &OsStr) -> Result<()> {
    if entry_exists_at(parent, destination_name)? {
        return Err(Refusal::new("native prefix destination already exists"));
    }
    Ok(())
}

fn validate_destination(destination: &Path) -> Result<(&Path, &OsStr)> {
    if !destination.is_absolute() {
        return Err(Refusal::new("native prefix destination must be absolute"));
    }
    let name = destination
        .file_name()
        .filter(|name| !name.is_empty() && *name != OsStr::new(".") && *name != OsStr::new(".."))
        .ok_or_else(|| Refusal::new("native prefix destination must name one new directory"))?;
    let parent = destination
        .parent()
        .ok_or_else(|| Refusal::new("native prefix destination has no parent"))?;
    if parent.as_os_str().as_bytes().contains(&0) || name.as_bytes().contains(&0) {
        return Err(Refusal::new(
            "native prefix destination contains a NUL byte",
        ));
    }
    Ok((parent, name))
}

fn validate_host_identity(host_key: &str, rust_host_triple: &str) -> Result<()> {
    for (value, label) in [
        (host_key, "host key"),
        (rust_host_triple, "Rust host triple"),
    ] {
        if value.is_empty()
            || value.contains('/')
            || value.contains('\\')
            || value.contains(':')
            || value.bytes().any(|byte| byte < 0x21 || byte == 0x7f)
        {
            return Err(Refusal::new(format!("native prefix {label} is invalid")));
        }
    }
    let expected_triple = match host_key {
        "macos-aarch64" => "aarch64-apple-darwin",
        "linux-x86_64" => "x86_64-unknown-linux-gnu",
        "linux-aarch64" => "aarch64-unknown-linux-gnu",
        _ => {
            return Err(Refusal::new(
                "native prefix host key is not a supported host identity",
            ));
        }
    };
    if rust_host_triple != expected_triple {
        return Err(Refusal::new(
            "native prefix host key and Rust host triple disagree",
        ));
    }
    Ok(())
}

fn validate_target_name(target: &str) -> Result<()> {
    if aros_target(target).is_none() {
        return Err(Refusal::new(
            "native prefix target is not an admitted AROS release target",
        ));
    }
    Ok(())
}

fn open_inputs(spec: &NativePrefixSpec<'_>) -> Result<OpenInputs> {
    let paths = [
        spec.rust.root,
        spec.cargo.root,
        spec.compiler.root,
        spec.csdk.root,
        spec.aros_link.root,
    ]
    .into_iter()
    .chain(
        spec.targets
            .iter()
            .flat_map(|target| [target.libraries.root, target.specification.root]),
    )
    .chain(
        spec.additional_components
            .iter()
            .map(|component| component.profile.root),
    )
    .collect::<Vec<_>>();
    let mut roots = Vec::new();
    roots
        .try_reserve_exact(paths.len())
        .map_err(|_| Refusal::new("could not allocate native prefix source roots"))?;
    for path in paths {
        roots.push(Directory::open(path)?);
    }
    let targets = (0..spec.targets.len())
        .map(|index| {
            let root = 5 + index * 2;
            (SourceRoot { root }, SourceRoot { root: root + 1 })
        })
        .collect();
    let additional_components = (0..spec.additional_components.len())
        .map(|index| SourceRoot {
            root: 5 + spec.targets.len() * 2 + index,
        })
        .collect();
    Ok(OpenInputs {
        roots,
        profiles: [
            SourceRoot { root: 0 },
            SourceRoot { root: 1 },
            SourceRoot { root: 2 },
            SourceRoot { root: 3 },
        ],
        targets,
        additional_components,
        aros_link: SourceRoot { root: 4 },
    })
}

fn derive_portable_plan(plan: &mut PrefixPlan, limits: ComponentInstallLimits) -> Result<()> {
    let files = plan
        .output_files
        .iter()
        .map(|row| PortableFile {
            path: row.path.clone(),
            bytes: row.bytes,
            sha256: row.sha256.clone(),
            mode: row.mode,
        })
        .collect::<Vec<_>>();
    let links = plan
        .output_symlinks
        .iter()
        .map(|row| PortableLink {
            path: row.path.clone(),
            target: row.target.clone(),
        })
        .collect::<Vec<_>>();
    let derived = portable_view::derive_portable_inventory(&files, &links)?;
    let source_files = plan
        .files
        .iter()
        .map(|row| (row.output.path.clone(), row.clone()))
        .collect::<BTreeMap<_, _>>();
    let aliases = derived
        .materialized_links
        .iter()
        .map(|row| (row.original.path.as_str(), row.resolved_file.path.as_str()))
        .collect::<BTreeMap<_, _>>();
    let mut mapped = Vec::with_capacity(derived.files.len());
    let mut output_files = Vec::with_capacity(derived.files.len());
    for row in derived.files {
        let original_path = aliases.get(row.path.as_str()).copied().unwrap_or(&row.path);
        let source = source_files
            .get(original_path)
            .ok_or_else(|| Refusal::new("portable copy has no original regular-file source"))?;
        let output = FileIdentity {
            path: row.path,
            bytes: row.bytes,
            sha256: row.sha256,
            mode: row.mode,
        };
        mapped.push(MappedFile {
            source_root: source.source_root,
            source_path: source.source_path.clone(),
            source_mode: source.source_mode,
            output: output.clone(),
        });
        output_files.push(output);
    }
    let (directories, tree_entries, expanded_bytes) =
        validate_output_inventory(&output_files, &[], limits)?;
    if limits
        .current_workspace_bytes
        .checked_add(expanded_bytes)
        .is_none_or(|total| total > limits.max_workspace_bytes)
    {
        return Err(Refusal::new("portable prefix exceeds workspace byte bound"));
    }
    plan.files = mapped;
    plan.output_files = output_files;
    plan.portable_permissions = true;
    plan.portable_source_links = std::mem::take(&mut plan.symlinks);
    plan.output_symlinks.clear();
    plan.directories = directories;
    plan.tree_entries = tree_entries;
    plan.materialized_links = derived.materialized_links;
    plan.omitted_installer_files = derived
        .omitted_files
        .into_iter()
        .map(|row| FileIdentity {
            path: row.path,
            bytes: row.bytes,
            sha256: row.sha256,
            mode: row.mode,
        })
        .collect();
    Ok(())
}

fn preflight(
    spec: &NativePrefixSpec<'_>,
    inputs: &OpenInputs,
    cancellation_check: &mut impl FnMut() -> Result<()>,
    public_view: Option<&PublicViewPolicy>,
) -> Result<PrefixPlan> {
    let profiles = [spec.rust, spec.cargo, spec.compiler, spec.csdk];
    for profile in &profiles {
        cancellation_check()?;
        validate_profile_rows(*profile, spec.limits)?;
    }
    validate_generated_rust_aliases(spec.rust, spec.rust_host_triple)?;

    for (index, profile) in profiles.iter().enumerate() {
        cancellation_check()?;
        let root = &inputs.roots[inputs.profiles[index].root];
        for file in profile.files {
            cancellation_check()?;
            verify_source_file(root, file, spec.limits, cancellation_check)?;
        }
        for link in profile.symlinks {
            cancellation_check()?;
            validate_link_target(&link.target, spec.limits.max_link_target_bytes)?;
            if index == 0 && is_generated_rust_alias_path(&link.path, spec.rust_host_triple) {
                continue;
            }
            verify_source_link(root, link, spec.limits)?;
        }
    }
    if spec.targets.is_empty() {
        return Err(Refusal::new("native prefix requires at least one target"));
    }
    let mut target_names = BTreeSet::new();
    for (index, target) in spec.targets.iter().enumerate() {
        validate_target_name(target.name)?;
        if !target_names.insert(target.name) {
            return Err(Refusal::new("native prefix repeats a target"));
        }
        validate_profile_rows(target.libraries, spec.limits)?;
        if !target.libraries.symlinks.is_empty()
            || target.libraries.files.len() != 2 * TARGET_LIBRARY_CRATES.len()
        {
            return Err(Refusal::new(
                "target-library profile must contain the selected rlib/rmeta pairs of every crate of the target library set",
            ));
        }
        validate_target_library_names(target.libraries.files)?;
        let (libraries_root, specification_root) = &inputs.targets[index];
        for file in target.libraries.files {
            verify_source_file(
                &inputs.roots[libraries_root.root],
                file,
                spec.limits,
                cancellation_check,
            )?;
        }
        validate_external_file(target.specification.identity, spec.limits)?;
        if target.specification.identity.bytes == 0 {
            return Err(Refusal::new("target specification input is empty"));
        }
        verify_source_file(
            &inputs.roots[specification_root.root],
            target.specification.identity,
            spec.limits,
            cancellation_check,
        )?;
    }
    let mut additional_prefixes = BTreeSet::new();
    for (index, component) in spec.additional_components.iter().enumerate() {
        let admitted = additional_component(component.prefix)?;
        if !additional_prefixes.insert(component.prefix) {
            return Err(Refusal::new(
                "native prefix repeats an additional component",
            ));
        }
        validate_profile_rows(component.profile, spec.limits)?;
        if !admitted.links && !component.profile.symlinks.is_empty() {
            return Err(Refusal::new(
                "additional component profile must contain regular files only",
            ));
        }
        for tool in admitted.tools {
            require_profile_file(component.profile, tool)?;
        }
        let root = &inputs.roots[inputs.additional_components[index].root];
        for file in component.profile.files {
            verify_source_file(root, file, spec.limits, cancellation_check)?;
        }
        for link in component.profile.symlinks {
            cancellation_check()?;
            verify_source_link(root, link, spec.limits)?;
        }
    }
    // A target without its compiler or its C SDK could compile but never link.
    for target in &spec.targets {
        let row = aros_target(target.name)
            .ok_or_else(|| Refusal::new("native prefix target has no component row"))?;
        for prefix in [row.compiler_prefix, row.csdk_prefix] {
            if prefix != COMPILER_PREFIX
                && prefix != CSDK_PREFIX
                && !additional_prefixes.contains(prefix)
            {
                return Err(Refusal::new(format!(
                    "native prefix target {} lacks its component {prefix}",
                    target.name
                )));
            }
        }
    }
    validate_external_file(spec.aros_link.identity, spec.limits)?;
    verify_source_file(
        &inputs.roots[inputs.aros_link.root],
        spec.aros_link.identity,
        spec.limits,
        cancellation_check,
    )?;

    let rust = spec.rust;
    let mut official_cargo = None;
    for row in rust.files {
        if row.path == RUST_CARGO_ROW && official_cargo.replace(row.clone()).is_some() {
            return Err(Refusal::new("Rust profile repeats its official Cargo row"));
        }
    }
    let replaced_official_cargo =
        official_cargo.ok_or_else(|| Refusal::new("Rust profile lacks its official Cargo row"))?;
    let unmapped_cargo_rows = spec
        .cargo
        .files
        .iter()
        .filter(|row| row.path != CARGO_PATH && !row.path.starts_with(AMI_RUST_NOTICE_PREFIX))
        .cloned()
        .collect::<Vec<_>>();

    for tool in COMPILER_TOOLS {
        require_profile_file(spec.compiler, tool)?;
    }
    require_profile_file(spec.cargo, CARGO_PATH)?;
    if !spec.cargo.symlinks.is_empty() {
        return Err(Refusal::new(
            "paired Cargo profile must contain regular-file rows only",
        ));
    }
    if spec.aros_link.identity.bytes == 0 {
        return Err(Refusal::new("source-built aros-link input is empty"));
    }

    let mut excluded_public_files = Vec::new();
    if let Some(policy) = public_view {
        for exclusion in policy.exclusions() {
            cancellation_check()?;
            let (profile, prefix) = match exclusion.component.as_str() {
                "rust" => (spec.rust, ""),
                "gnu" => (spec.compiler, COMPILER_PREFIX),
                name => {
                    let admitted = ADDITIONAL_COMPONENTS
                        .iter()
                        .find(|admitted| admitted.public_view == Some(name))
                        .ok_or_else(|| Refusal::new("unsupported public-view component"))?;
                    // A prefix without the component has none of its files.
                    let Some(component) = spec
                        .additional_components
                        .iter()
                        .find(|component| component.prefix == admitted.prefix)
                    else {
                        continue;
                    };
                    (component.profile, component.prefix)
                }
            };
            let row = profile
                .files
                .iter()
                .find(|row| row.path == exclusion.path)
                .ok_or_else(|| {
                    Refusal::new("public-view tuple is missing from its parent profile")
                })?;
            policy.lookup(&exclusion.component, &row.path, row.bytes, &row.sha256)?;
            let mut original = row.clone();
            original.path = join_inventory_prefix(prefix, &row.path)?;
            excluded_public_files.push(original);
        }
    }
    let mut files = Vec::new();
    let mut symlinks = Vec::new();
    files
        .try_reserve_exact(
            rust.files
                .len()
                .checked_add(
                    spec.cargo.files.len()
                        + spec.compiler.files.len()
                        + spec.csdk.files.len()
                        + spec
                            .targets
                            .iter()
                            .map(|target| target.libraries.files.len() + 1)
                            .sum::<usize>()
                        + spec
                            .additional_components
                            .iter()
                            .map(|component| component.profile.files.len())
                            .sum::<usize>()
                        + 2,
                )
                .ok_or_else(|| Refusal::new("native prefix output row count overflow"))?,
        )
        .map_err(|_| Refusal::new("could not allocate native prefix file plan"))?;
    symlinks
        .try_reserve_exact(
            rust.symlinks
                .len()
                .checked_add(spec.compiler.symlinks.len())
                .and_then(|count| count.checked_add(spec.csdk.symlinks.len()))
                .and_then(|count| {
                    count.checked_add(
                        spec.additional_components
                            .iter()
                            .map(|component| component.profile.symlinks.len())
                            .sum(),
                    )
                })
                .and_then(|count| count.checked_add(spec.targets.len()))
                .ok_or_else(|| Refusal::new("native prefix symlink row count overflow"))?,
        )
        .map_err(|_| Refusal::new("could not allocate native prefix symlink plan"))?;

    {
        let mut add_profile_files = |source_root: usize,
                                     component: Option<&str>,
                                     profile: NativePrefixProfile<'_>,
                                     prefix: &str,
                                     excluded: &[&str],
                                     selected_only: Option<&str>|
         -> Result<()> {
            for row in profile.files {
                if excluded.contains(&row.path.as_str())
                    || selected_only.is_some_and(|selected| row.path != selected)
                {
                    continue;
                }
                if let Some(policy) = public_view
                    && let Some(component) = component
                    && policy.lookup(component, &row.path, row.bytes, &row.sha256)?
                {
                    continue;
                }
                let destination = join_inventory_prefix(prefix, &row.path)?;
                files.push(MappedFile {
                    source_root,
                    source_path: row.path.clone(),
                    source_mode: row.mode,
                    output: FileIdentity {
                        path: destination,
                        bytes: row.bytes,
                        sha256: row.sha256.clone(),
                        mode: row.mode,
                    },
                });
            }
            Ok(())
        };
        add_profile_files(0, Some("rust"), spec.rust, "", &[RUST_CARGO_ROW], None)?;
        add_profile_files(1, None, spec.cargo, "", &[], Some(CARGO_PATH))?;
        add_profile_files(2, Some("gnu"), spec.compiler, COMPILER_PREFIX, &[], None)?;
        add_profile_files(3, None, spec.csdk, CSDK_PREFIX, &[], None)?;
        for (index, component) in spec.additional_components.iter().enumerate() {
            add_profile_files(
                inputs.additional_components[index].root,
                additional_component(component.prefix)?.public_view,
                component.profile,
                component.prefix,
                &[],
                None,
            )?;
        }
    }
    for row in spec
        .cargo
        .files
        .iter()
        .filter(|row| row.path.starts_with(AMI_RUST_NOTICE_PREFIX))
    {
        files.push(MappedFile {
            source_root: 1,
            source_path: row.path.clone(),
            source_mode: row.mode,
            output: row.clone(),
        });
    }
    for (index, target) in spec.targets.iter().enumerate() {
        let (libraries_root, specification_root) = &inputs.targets[index];
        let prefix = format!("lib/rustlib/{}/lib", target.name);
        for row in target.libraries.files {
            files.push(MappedFile {
                source_root: libraries_root.root,
                source_path: row.path.clone(),
                source_mode: row.mode,
                output: FileIdentity {
                    path: format!("{prefix}/{}", row.path),
                    bytes: row.bytes,
                    sha256: row.sha256.clone(),
                    mode: row.mode,
                },
            });
        }
        let spec_name = format!("{}.json", target.name);
        files.push(MappedFile {
            source_root: specification_root.root,
            source_path: target.specification.identity.path.clone(),
            source_mode: target.specification.identity.mode,
            output: FileIdentity {
                path: format!("lib/rustlib/{}/{spec_name}", target.name),
                bytes: target.specification.identity.bytes,
                sha256: target.specification.identity.sha256.clone(),
                mode: target.specification.identity.mode,
            },
        });
        symlinks.push(MappedLink {
            source_root: None,
            source_path: String::new(),
            output: LinkIdentity {
                path: format!("lib/rustlib/{}/target.json", target.name),
                target: spec_name,
            },
        });
    }
    files.push(MappedFile {
        source_root: inputs.aros_link.root,
        source_path: spec.aros_link.identity.path.clone(),
        source_mode: spec.aros_link.identity.mode,
        output: FileIdentity {
            path: "bin/aros-link".to_owned(),
            bytes: spec.aros_link.identity.bytes,
            sha256: spec.aros_link.identity.sha256.clone(),
            mode: spec.aros_link.identity.mode,
        },
    });

    for (slot, profile, prefix) in [
        (0, spec.rust, ""),
        (2, spec.compiler, COMPILER_PREFIX),
        (3, spec.csdk, CSDK_PREFIX),
    ]
    .into_iter()
    .chain(
        spec.additional_components
            .iter()
            .zip(&inputs.additional_components)
            .map(|(component, source)| (source.root, component.profile, component.prefix)),
    ) {
        for row in profile.symlinks {
            if slot == 0 && row.path == SOURCE_TARGET_ALIAS_PATH {
                continue;
            }
            let generated =
                slot == 0 && is_generated_rust_alias_path(&row.path, spec.rust_host_triple);
            symlinks.push(MappedLink {
                source_root: (!generated).then_some(slot),
                source_path: if generated {
                    String::new()
                } else {
                    row.path.clone()
                },
                output: LinkIdentity {
                    path: join_inventory_prefix(prefix, &row.path)?,
                    target: row.target.clone(),
                },
            });
        }
    }

    let mut output_files = files
        .iter()
        .map(|row| row.output.clone())
        .collect::<Vec<_>>();
    let mut output_symlinks = symlinks
        .iter()
        .map(|row| row.output.clone())
        .collect::<Vec<_>>();
    output_files.sort_by(|left, right| left.path.cmp(&right.path));
    output_symlinks.sort_by(|left, right| left.path.cmp(&right.path));
    let (directories, tree_entries, expanded_bytes) =
        validate_output_inventory(&output_files, &output_symlinks, spec.limits)?;
    if spec
        .limits
        .current_workspace_bytes
        .checked_add(expanded_bytes)
        .is_none_or(|total| total > spec.limits.max_workspace_bytes)
    {
        return Err(Refusal::new("composed prefix exceeds workspace byte bound"));
    }
    Ok(PrefixPlan {
        files,
        symlinks,
        output_files,
        output_symlinks,
        directories,
        tree_entries,
        unmapped_cargo_rows,
        replaced_official_cargo,
        excluded_public_files,
        portable_permissions: false,
        portable_source_links: Vec::new(),
        materialized_links: Vec::new(),
        omitted_installer_files: Vec::new(),
    })
}

fn validate_profile_rows(
    profile: NativePrefixProfile<'_>,
    limits: ComponentInstallLimits,
) -> Result<()> {
    let rows = profile
        .files
        .len()
        .checked_add(profile.symlinks.len())
        .ok_or_else(|| Refusal::new("native prefix source row count overflow"))?;
    if rows > limits.max_tree_entries {
        return Err(Refusal::new(
            "native prefix source profile exceeds entry bound",
        ));
    }
    let mut paths = BTreeSet::new();
    for file in profile.files {
        validate_input_path(&file.path, limits)?;
        if !is_sha256_digest(&file.sha256)
            || file.mode.is_some_and(|mode| mode & !0o7777 != 0)
            || file.bytes > limits.max_file_bytes
        {
            return Err(Refusal::new(
                "native prefix source file row is invalid or over limit",
            ));
        }
        if !paths.insert(file.path.as_str()) {
            return Err(Refusal::new(
                "native prefix source profile contains duplicate paths",
            ));
        }
    }
    for link in profile.symlinks {
        validate_input_path(&link.path, limits)?;
        validate_link_target(&link.target, limits.max_link_target_bytes)?;
        if !paths.insert(link.path.as_str()) {
            return Err(Refusal::new(
                "native prefix source profile contains duplicate paths",
            ));
        }
    }
    for path in &paths {
        for (offset, _) in path.match_indices('/') {
            if paths.contains(&path[..offset]) {
                return Err(Refusal::new(
                    "native prefix source leaf is a directory ancestor",
                ));
            }
        }
    }
    Ok(())
}

fn validate_input_path(path: &str, limits: ComponentInstallLimits) -> Result<()> {
    validate_relative_inventory_path(path)?;
    if path.len() > limits.max_path_bytes || path.split('/').count() > limits.max_path_components {
        return Err(Refusal::new(
            "native prefix inventory path exceeds path bound",
        ));
    }
    Ok(())
}

fn validate_external_file(identity: &FileIdentity, limits: ComponentInstallLimits) -> Result<()> {
    validate_input_path(&identity.path, limits)?;
    if !is_sha256_digest(&identity.sha256)
        || identity.mode.is_some_and(|mode| mode & !0o7777 != 0)
        || identity.bytes > limits.max_file_bytes
    {
        return Err(Refusal::new(
            "native prefix standalone file identity is invalid",
        ));
    }
    Ok(())
}

fn validate_limits(limits: ComponentInstallLimits) -> Result<()> {
    if limits.max_tree_entries == 0
        || limits.max_path_bytes == 0
        || limits.max_path_components == 0
        || limits.max_file_bytes == 0
        || limits.max_expanded_bytes == 0
        || limits.max_workspace_bytes == 0
        || limits.max_link_target_bytes == 0
        || limits.max_link_resolution_steps == 0
        || limits.current_workspace_bytes > limits.max_workspace_bytes
    {
        return Err(Refusal::new("native prefix limits are invalid"));
    }
    Ok(())
}

fn require_profile_file(profile: NativePrefixProfile<'_>, path: &str) -> Result<()> {
    if profile.files.iter().filter(|row| row.path == path).count() != 1 {
        return Err(Refusal::new(format!(
            "component profile must contain exactly {path}"
        )));
    }
    Ok(())
}

/// The crates of the target library set that every host produces for each target: the
/// three that `no_std` programs need, and `std` with its `panic_abort` and the crates that
/// `std` itself depends on. `proc_macro` is built by the same Cargo invocation and is not
/// shipped, because a proc macro never runs on the target.
pub const TARGET_LIBRARY_CRATES: [&str; 14] = [
    "alloc",
    "cfg_if",
    "compiler_builtins",
    "core",
    "hashbrown",
    "libc",
    "panic_abort",
    "panic_unwind",
    "rustc_demangle",
    "rustc_std_workspace_alloc",
    "rustc_std_workspace_core",
    "std",
    "std_detect",
    "unwind",
];

/// Split a target library leaf such as `libcore-0123456789abcdef.rlib` into its crate name,
/// its hash and its kind (`rlib` or `rmeta`). The crate must be one of
/// [`TARGET_LIBRARY_CRATES`] and the hash lower-case hexadecimal.
pub fn parse_target_library_leaf(path: &str) -> Result<(&'static str, &str, &'static str)> {
    if path.contains('/') || path.contains('\\') {
        return Err(Refusal::new(
            "target library path must be one hash-named rlib or rmeta",
        ));
    }
    let (stem, kind) = if let Some(stem) = path.strip_suffix(".rlib") {
        (stem, "rlib")
    } else if let Some(stem) = path.strip_suffix(".rmeta") {
        (stem, "rmeta")
    } else {
        return Err(Refusal::new(
            "target library path must be one hash-named rlib or rmeta",
        ));
    };
    let stem = stem
        .strip_prefix("lib")
        .ok_or_else(|| Refusal::new("target library filename is invalid"))?;
    let (name, hash) = stem
        .rsplit_once('-')
        .ok_or_else(|| Refusal::new("target library filename lacks a hash"))?;
    let crate_name = TARGET_LIBRARY_CRATES
        .into_iter()
        .find(|candidate| *candidate == name)
        .ok_or_else(|| Refusal::new("target library profile has an unexpected crate"))?;
    if hash.is_empty()
        || !hash
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    {
        return Err(Refusal::new("target library hash name is invalid"));
    }
    Ok((crate_name, hash, kind))
}

fn validate_target_library_names(files: &[FileIdentity]) -> Result<()> {
    let mut artifacts = BTreeSet::new();
    for row in files {
        let (crate_name, _, kind) = parse_target_library_leaf(&row.path)?;
        if !artifacts.insert((crate_name, kind)) {
            return Err(Refusal::new(
                "target library hash name is invalid or duplicated",
            ));
        }
    }
    let expected = TARGET_LIBRARY_CRATES
        .into_iter()
        .flat_map(|crate_name| ["rlib", "rmeta"].map(|kind| (crate_name, kind)))
        .collect();
    if artifacts != expected {
        return Err(Refusal::new(
            "target library profile must contain rlib/rmeta pairs for every crate of the target library set",
        ));
    }
    Ok(())
}

fn verify_source_link(
    root: &Directory,
    link: &LinkIdentity,
    limits: ComponentInstallLimits,
) -> Result<()> {
    let (parent, leaf) = split_inventory_path(&link.path)?;
    validate_link_target(&link.target, limits.max_link_target_bytes)?;
    let target = root
        .relative_directory(parent)?
        .link_target(OsStr::new(leaf), limits.max_link_target_bytes)?;
    if target.as_bytes() != link.target.as_bytes() {
        return Err(Refusal::new(
            "native prefix source symlink differs from profile",
        ));
    }
    Ok(())
}

fn verify_source_file(
    root: &Directory,
    expected: &FileIdentity,
    limits: ComponentInstallLimits,
    cancellation_check: &mut impl FnMut() -> Result<()>,
) -> Result<()> {
    let (parent_path, leaf) = split_inventory_path(&expected.path)?;
    let parent = root.relative_directory(parent_path)?;
    let mut input = parent.regular(OsStr::new(leaf))?;
    let before = input.metadata()?;
    if !before.file_type().is_file()
        || before.len() != expected.bytes
        || expected
            .mode
            .is_some_and(|mode| before.permissions().mode() & 0o7777 != mode)
    {
        return Err(Refusal::new(
            "native prefix source file metadata differs from its inventory",
        ));
    }
    let bound = expected
        .bytes
        .checked_add(1)
        .ok_or_else(|| Refusal::new("native prefix source file size cannot be bounded"))?;
    let mut total = 0_u64;
    let mut digest = Sha256::new();
    let mut buffer = [0_u8; COPY_BUFFER_BYTES];
    loop {
        cancellation_check()?;
        let amount = usize::try_from((bound - total).min(buffer.len() as u64))
            .map_err(|_| Refusal::new("native prefix read bound is not representable"))?;
        match input.read(&mut buffer[..amount]) {
            Ok(0) => break,
            Ok(count) => {
                total = total
                    .checked_add(count as u64)
                    .ok_or_else(|| Refusal::new("native prefix source byte count overflow"))?;
                if total > expected.bytes {
                    return Err(Refusal::new(
                        "native prefix source file grew beyond its inventory",
                    ));
                }
                digest.update(&buffer[..count]);
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => {
                return Err(Refusal::new(format!(
                    "could not read native prefix input: {error}"
                )));
            }
        }
    }
    if total != expected.bytes || encode_hex(&digest.finalize().into()) != expected.sha256 {
        return Err(Refusal::new(
            "native prefix source bytes differ from inventory",
        ));
    }
    let after = input.metadata()?;
    if !same_file_state(&before, &after) {
        return Err(Refusal::new(
            "native prefix source changed during preflight",
        ));
    }
    if total > limits.max_file_bytes {
        return Err(Refusal::new(
            "native prefix source file exceeds its size bound",
        ));
    }
    Ok(())
}

fn copy_file(
    source: &Directory,
    file: &MappedFile,
    destination_parent: &Directory,
    limits: ComponentInstallLimits,
    portable_permissions: bool,
    cancellation_check: &mut impl FnMut() -> Result<()>,
) -> Result<(u32, u32)> {
    let output = &file.output;
    let expected_source_mode = file.source_mode;
    let (source_parent_path, source_leaf) = split_inventory_path(&file.source_path)?;
    let source_parent = source.relative_directory(source_parent_path)?;
    let mut input = source_parent.regular(OsStr::new(source_leaf))?;
    let before = input.metadata()?;
    let source_mode = before.mode() & 0o7777;
    let output_mode = if portable_permissions {
        portable_view::normalize_portable_mode(source_mode)
    } else {
        source_mode
    };
    if !before.file_type().is_file()
        || before.len() != output.bytes
        || expected_source_mode.is_some_and(|mode| source_mode != mode)
        || output.mode.is_some_and(|mode| output_mode != mode)
    {
        return Err(Refusal::new(
            "native prefix source file changed after preflight",
        ));
    }
    let mut destination = destination_parent.create_new_file(
        OsStr::new(
            output
                .path
                .rsplit('/')
                .next()
                .ok_or_else(|| Refusal::new("invalid output path"))?,
        ),
        0o600,
    )?;
    let bound = output
        .bytes
        .checked_add(1)
        .ok_or_else(|| Refusal::new("native prefix file size cannot be bounded"))?;
    let mut total = 0_u64;
    let mut digest = Sha256::new();
    let mut buffer = [0_u8; COPY_BUFFER_BYTES];
    loop {
        cancellation_check()?;
        let amount = usize::try_from((bound - total).min(buffer.len() as u64))
            .map_err(|_| Refusal::new("native prefix copy bound is not representable"))?;
        match input.read(&mut buffer[..amount]) {
            Ok(0) => break,
            Ok(count) => {
                total = total
                    .checked_add(count as u64)
                    .ok_or_else(|| Refusal::new("native prefix copied byte count overflow"))?;
                if total > output.bytes {
                    return Err(Refusal::new("native prefix source grew during copy"));
                }
                digest.update(&buffer[..count]);
                destination.write_all(&buffer[..count])?;
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => {
                return Err(Refusal::new(format!(
                    "could not copy native prefix input: {error}"
                )));
            }
        }
    }
    if total != output.bytes || encode_hex(&digest.finalize().into()) != output.sha256 {
        return Err(Refusal::new(
            "native prefix copied bytes differ from inventory",
        ));
    }
    destination.flush()?;
    destination.set_permissions(Permissions::from_mode(output_mode))?;
    if !same_file_state(&before, &input.metadata()?) {
        return Err(Refusal::new("native prefix source changed while copying"));
    }
    if total > limits.max_file_bytes {
        return Err(Refusal::new("native prefix copy exceeds file size bound"));
    }
    Ok((source_mode, output_mode))
}

fn same_file_state(before: &Metadata, after: &Metadata) -> bool {
    before.dev() == after.dev()
        && before.ino() == after.ino()
        && before.len() == after.len()
        && before.mode() == after.mode()
        && before.uid() == after.uid()
        && before.gid() == after.gid()
        && before.mtime() == after.mtime()
        && before.mtime_nsec() == after.mtime_nsec()
        && before.ctime() == after.ctime()
        && before.ctime_nsec() == after.ctime_nsec()
}

fn recheck_portable_source_links(
    inputs: &OpenInputs,
    plan: &PrefixPlan,
    limits: ComponentInstallLimits,
    cancellation_check: &mut impl FnMut() -> Result<()>,
) -> Result<()> {
    for link in &plan.portable_source_links {
        cancellation_check()?;
        if let Some(source_root) = link.source_root {
            let (parent, leaf) = split_inventory_path(&link.source_path)?;
            let actual = inputs.roots[source_root]
                .relative_directory(parent)?
                .link_target(OsStr::new(leaf), limits.max_link_target_bytes)?;
            if actual.as_bytes() != link.output.target.as_bytes() {
                return Err(Refusal::new(
                    "portable prefix source link changed after preflight",
                ));
            }
        }
    }
    Ok(())
}

struct BuiltStage {
    measurement: Measurement,
    permission_changes: Vec<PortablePermissionChange>,
}

fn build_stage(
    stage: &Directory,
    inputs: &OpenInputs,
    plan: &PrefixPlan,
    limits: ComponentInstallLimits,
    cancellation_check: &mut impl FnMut() -> Result<()>,
) -> Result<BuiltStage> {
    let directories = create_output_directories(stage, &plan.directories, cancellation_check)?;
    recheck_portable_source_links(inputs, plan, limits, cancellation_check)?;
    let mut permission_changes = Vec::new();
    for file in &plan.files {
        cancellation_check()?;
        let (parent_path, _) = split_inventory_path(&file.output.path)?;
        let parent = if parent_path.is_empty() {
            stage
        } else {
            directories
                .get(parent_path)
                .ok_or_else(|| Refusal::new("native prefix output parent was not created"))?
        };
        let (source_mode, output_mode) = copy_file(
            &inputs.roots[file.source_root],
            file,
            parent,
            limits,
            plan.portable_permissions,
            cancellation_check,
        )?;
        if source_mode != output_mode {
            permission_changes.push(PortablePermissionChange {
                path: file.output.path.clone(),
                source_mode,
                output_mode,
            });
        }
    }
    for link in &plan.symlinks {
        cancellation_check()?;
        let (parent_path, leaf) = split_inventory_path(&link.output.path)?;
        let parent = if parent_path.is_empty() {
            stage
        } else {
            directories
                .get(parent_path)
                .ok_or_else(|| Refusal::new("native prefix symlink parent was not created"))?
        };
        if let Some(source_root) = link.source_root {
            let source = &inputs.roots[source_root];
            let (source_parent_path, source_leaf) = split_inventory_path(&link.source_path)?;
            let source_parent = source.relative_directory(source_parent_path)?;
            let actual =
                source_parent.link_target(OsStr::new(source_leaf), limits.max_link_target_bytes)?;
            if actual.as_bytes() != link.output.target.as_bytes() {
                return Err(Refusal::new(
                    "native prefix source symlink changed after preflight",
                ));
            }
        }
        create_symlink(parent, leaf, &link.output.target)?;
    }
    recheck_portable_source_links(inputs, plan, limits, cancellation_check)?;
    let measurement = verify_complete_directory_checked(
        stage,
        &plan.output_files,
        &plan.output_symlinks,
        InventoryLimits {
            max_tree_entries: limits.max_tree_entries,
            max_link_resolution_steps: limits.max_link_resolution_steps,
        },
        &mut *cancellation_check,
    )?;
    stage.set_mode_exact(0o755 as libc::mode_t)?;
    cancellation_check()?;
    Ok(BuiltStage {
        measurement,
        permission_changes,
    })
}

fn create_output_directories(
    stage: &Directory,
    directories: &BTreeSet<String>,
    cancellation_check: &mut impl FnMut() -> Result<()>,
) -> Result<BTreeMap<String, Directory>> {
    let mut paths = directories.iter().collect::<Vec<_>>();
    paths.sort_by(|left, right| {
        left.matches('/')
            .count()
            .cmp(&right.matches('/').count())
            .then_with(|| left.cmp(right))
    });
    let mut output = BTreeMap::new();
    for path in paths {
        cancellation_check()?;
        let (parent_path, leaf) = split_inventory_path(path)?;
        let parent = if parent_path.is_empty() {
            stage
        } else {
            output
                .get(parent_path)
                .ok_or_else(|| Refusal::new("native prefix directory parent was not created"))?
        };
        output.insert(path.clone(), parent.mkdir_new(OsStr::new(leaf), 0o755)?);
    }
    Ok(output)
}

fn validate_output_inventory(
    files: &[FileIdentity],
    symlinks: &[LinkIdentity],
    limits: ComponentInstallLimits,
) -> Result<(BTreeSet<String>, usize, u64)> {
    let mut leaves = BTreeSet::new();
    let mut folded = BTreeMap::<String, String>::new();
    let mut expanded_bytes = 0_u64;
    for file in files {
        validate_input_path(&file.path, limits)?;
        if !is_sha256_digest(&file.sha256) || file.bytes > limits.max_file_bytes {
            return Err(Refusal::new(
                "native prefix output file identity is invalid",
            ));
        }
        record_case_path(&file.path, &mut folded)?;
        if !leaves.insert(file.path.as_str()) {
            return Err(Refusal::new(
                "native prefix output contains duplicate paths",
            ));
        }
        expanded_bytes = expanded_bytes
            .checked_add(file.bytes)
            .ok_or_else(|| Refusal::new("native prefix output byte count overflow"))?;
    }
    for link in symlinks {
        validate_input_path(&link.path, limits)?;
        validate_link_target(&link.target, limits.max_link_target_bytes)?;
        record_case_path(&link.path, &mut folded)?;
        if !leaves.insert(link.path.as_str()) {
            return Err(Refusal::new(
                "native prefix output has conflicting file/link paths",
            ));
        }
    }
    let mut directories = BTreeSet::new();
    for path in &leaves {
        let mut prefix = String::new();
        let mut components = path.split('/').peekable();
        while let Some(component) = components.next() {
            if !prefix.is_empty() {
                prefix.push('/');
            }
            prefix.push_str(component);
            if components.peek().is_some() {
                if leaves.contains(prefix.as_str()) {
                    return Err(Refusal::new(
                        "native prefix output leaf is a directory ancestor",
                    ));
                }
                directories.insert(prefix.clone());
            }
        }
    }
    let tree_entries = leaves
        .len()
        .checked_add(directories.len())
        .ok_or_else(|| Refusal::new("native prefix output tree entry count overflow"))?;
    if tree_entries > limits.max_tree_entries || expanded_bytes > limits.max_expanded_bytes {
        return Err(Refusal::new(
            "native prefix output exceeds tree or expanded-byte bound",
        ));
    }
    Ok((directories, tree_entries, expanded_bytes))
}

fn record_case_path(path: &str, folded: &mut BTreeMap<String, String>) -> Result<()> {
    let mut prefix = String::new();
    for component in path.split('/') {
        if !prefix.is_empty() {
            prefix.push('/');
        }
        prefix.push_str(component);
        let key = prefix.to_lowercase();
        if folded.get(&key).is_some_and(|previous| previous != &prefix) {
            return Err(Refusal::new("native prefix contains case-colliding paths"));
        }
        folded.entry(key).or_insert_with(|| prefix.clone());
    }
    Ok(())
}

fn join_inventory_prefix(prefix: &str, path: &str) -> Result<String> {
    validate_relative_inventory_path(path)?;
    if prefix.is_empty() {
        Ok(path.to_owned())
    } else {
        Ok(format!("{prefix}/{path}"))
    }
}

fn split_inventory_path(path: &str) -> Result<(&str, &str)> {
    validate_relative_inventory_path(path)?;
    Ok(path.rsplit_once('/').unwrap_or(("", path)))
}

fn failure(reason: Refusal) -> NativePrefixFailure {
    NativePrefixFailure {
        reason,
        recovery_entry: None,
    }
}

fn cleanup_failure(
    parent: &Directory,
    stage_name: &OsStr,
    maximum_entries: usize,
    reason: Refusal,
) -> NativePrefixFailure {
    match parent.remove_tree(stage_name, maximum_entries) {
        Ok(()) => NativePrefixFailure {
            reason,
            recovery_entry: None,
        },
        Err(cleanup) => NativePrefixFailure {
            reason: Refusal::new(format!(
                "{reason}; incomplete native prefix stage remains at {} because cleanup failed: {cleanup}",
                stage_name.to_string_lossy()
            )),
            recovery_entry: Some(stage_name.to_os_string()),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{digest::sha256_bytes, inventory::verify_complete};
    use std::{
        fs,
        os::unix::fs::{PermissionsExt, symlink},
        path::PathBuf,
        sync::atomic::{AtomicU64, Ordering},
    };

    static NEXT: AtomicU64 = AtomicU64::new(0);

    struct Fixture {
        root: PathBuf,
        rust: OwnedProfile,
        cargo: OwnedProfile,
        compiler: OwnedProfile,
        csdk: OwnedProfile,
        aarch64_compiler: OwnedProfile,
        aarch64_csdk: OwnedProfile,
        target_libraries: OwnedProfile,
        target_spec_root: PathBuf,
        target_spec: FileIdentity,
        linker_root: PathBuf,
        aros_link: FileIdentity,
    }

    struct OwnedProfile {
        root: PathBuf,
        files: Vec<FileIdentity>,
        symlinks: Vec<LinkIdentity>,
    }

    impl OwnedProfile {
        fn borrowed(&self) -> NativePrefixProfile<'_> {
            NativePrefixProfile {
                root: &self.root,
                files: &self.files,
                symlinks: &self.symlinks,
            }
        }
    }

    impl Fixture {
        fn new() -> Self {
            let root = std::env::current_dir().unwrap().join(format!(
                ".ami-native-prefix-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&root).unwrap();
            let rust = profile(
                &root.join("rust-source"),
                &[
                    ("bin/rustc", b"rustc"),
                    ("bin/rustdoc", b"rustdoc"),
                    ("bin/cargo", b"official cargo"),
                    ("lib/rustlib/components", b"rust components"),
                    ("lib/rustlib/rust-installer-version", b"version"),
                    ("lib/rustlib/uninstall.sh", b"installer"),
                ],
                &[
                    ("lib/rustlib/x86_64-aros/target.json", "x86_64-aros.json"),
                    (
                        "lib/rustlib/x86_64-unknown-linux-gnu/bin/aros-link",
                        "../../../../bin/aros-link",
                    ),
                ],
            );
            let cargo = profile(
                &root.join("cargo-source"),
                &[
                    ("bin/cargo", b"paired cargo"),
                    ("producer.json", b"paired Cargo provenance"),
                ],
                &[],
            );
            let compiler = profile(
                &root.join("compiler-source"),
                &[
                    ("x86_64-aros-gcc", b"driver"),
                    ("x86_64-aros/bin/as", b"assembler"),
                    ("x86_64-aros-ld", b"linker"),
                    ("x86_64-aros-objcopy", b"objcopy"),
                    ("x86_64-aros-strip", b"strip"),
                    ("x86_64-aros-collect-aros", b"collector"),
                    ("toolchain-tools.json", b"tools"),
                ],
                &[],
            );
            let csdk = profile(
                &root.join("csdk-source"),
                &[("include/stdio.h", b"header")],
                &[],
            );
            let aarch64_compiler = profile(
                &root.join("aarch64-compiler-source"),
                &[
                    ("aarch64-aros-gcc", b"driver"),
                    ("aarch64-aros/bin/as", b"assembler"),
                    ("aarch64-aros-ld", b"linker"),
                    ("aarch64-aros-objcopy", b"objcopy"),
                    ("aarch64-aros-strip", b"strip"),
                    ("aarch64-aros-collect-aros", b"collector"),
                ],
                &[],
            );
            let aarch64_csdk = profile(
                &root.join("aarch64-csdk-source"),
                &[("lib/libatomic.a", b"archive")],
                &[("lib/libatomic_asneeded.a", "libatomic.a")],
            );
            let target_libraries = profile(
                &root.join("target-libraries-source"),
                &[
                    ("liballoc-0134567890abcdef.rlib", b"alloc"),
                    ("liballoc-0134567890abcdef.rmeta", b"alloc metadata"),
                    ("libcfg_if-0234567890abcdef.rlib", b"cfg_if"),
                    ("libcfg_if-0234567890abcdef.rmeta", b"cfg_if metadata"),
                    (
                        "libcompiler_builtins-0334567890abcdef.rlib",
                        b"compiler_builtins",
                    ),
                    (
                        "libcompiler_builtins-0334567890abcdef.rmeta",
                        b"compiler_builtins metadata",
                    ),
                    ("libcore-0434567890abcdef.rlib", b"core"),
                    ("libcore-0434567890abcdef.rmeta", b"core metadata"),
                    ("libhashbrown-0534567890abcdef.rlib", b"hashbrown"),
                    ("libhashbrown-0534567890abcdef.rmeta", b"hashbrown metadata"),
                    ("liblibc-0634567890abcdef.rlib", b"libc"),
                    ("liblibc-0634567890abcdef.rmeta", b"libc metadata"),
                    ("libpanic_abort-0734567890abcdef.rlib", b"panic_abort"),
                    (
                        "libpanic_abort-0734567890abcdef.rmeta",
                        b"panic_abort metadata",
                    ),
                    ("libpanic_unwind-0834567890abcdef.rlib", b"panic_unwind"),
                    (
                        "libpanic_unwind-0834567890abcdef.rmeta",
                        b"panic_unwind metadata",
                    ),
                    ("librustc_demangle-0934567890abcdef.rlib", b"rustc_demangle"),
                    (
                        "librustc_demangle-0934567890abcdef.rmeta",
                        b"rustc_demangle metadata",
                    ),
                    (
                        "librustc_std_workspace_alloc-1034567890abcdef.rlib",
                        b"rustc_std_workspace_alloc",
                    ),
                    (
                        "librustc_std_workspace_alloc-1034567890abcdef.rmeta",
                        b"rustc_std_workspace_alloc metadata",
                    ),
                    (
                        "librustc_std_workspace_core-1134567890abcdef.rlib",
                        b"rustc_std_workspace_core",
                    ),
                    (
                        "librustc_std_workspace_core-1134567890abcdef.rmeta",
                        b"rustc_std_workspace_core metadata",
                    ),
                    ("libstd-1234567890abcdef.rlib", b"std"),
                    ("libstd-1234567890abcdef.rmeta", b"std metadata"),
                    ("libstd_detect-1334567890abcdef.rlib", b"std_detect"),
                    (
                        "libstd_detect-1334567890abcdef.rmeta",
                        b"std_detect metadata",
                    ),
                    ("libunwind-1434567890abcdef.rlib", b"unwind"),
                    ("libunwind-1434567890abcdef.rmeta", b"unwind metadata"),
                ],
                &[],
            );
            let target_spec_root = root.join("target-spec-source");
            fs::create_dir(&target_spec_root).unwrap();
            let target_spec = write_identity(&target_spec_root, "spec.json", b"target spec");
            let linker_root = root.join("linker-source");
            fs::create_dir(&linker_root).unwrap();
            let aros_link = write_identity(&linker_root, "aros-link", b"native linker");
            Self {
                root,
                rust,
                cargo,
                compiler,
                csdk,
                aarch64_compiler,
                aarch64_csdk,
                target_libraries,
                target_spec_root,
                target_spec,
                linker_root,
                aros_link,
            }
        }

        fn spec<'a>(&'a self, destination: &'a Path) -> NativePrefixSpec<'a> {
            NativePrefixSpec {
                destination,
                host_key: "linux-x86_64",
                rust_host_triple: "x86_64-unknown-linux-gnu",
                rust: self.rust.borrowed(),
                cargo: self.cargo.borrowed(),
                compiler: self.compiler.borrowed(),
                csdk: self.csdk.borrowed(),
                additional_components: Vec::new(),
                targets: vec![NativePrefixTarget {
                    name: "x86_64-unknown-aros-abi1",
                    libraries: self.target_libraries.borrowed(),
                    specification: NativePrefixFile {
                        root: &self.target_spec_root,
                        identity: &self.target_spec,
                    },
                }],
                aros_link: NativePrefixFile {
                    root: &self.linker_root,
                    identity: &self.aros_link,
                },
                limits: ComponentInstallLimits {
                    max_tree_entries: 4096,
                    max_path_bytes: 4096,
                    max_path_components: 32,
                    max_file_bytes: 1024 * 1024,
                    max_expanded_bytes: 4 * 1024 * 1024,
                    current_workspace_bytes: 0,
                    max_workspace_bytes: 8 * 1024 * 1024,
                    max_link_target_bytes: 1024,
                    max_link_resolution_steps: 64,
                },
            }
        }
    }

    /// A prefix with the AArch64 target and the two components it needs.
    fn aarch64_spec<'a>(fixture: &'a Fixture, destination: &'a Path) -> NativePrefixSpec<'a> {
        let mut spec = fixture.spec(destination);
        let mut target = spec.targets[0];
        target.name = "aarch64-unknown-aros-abi1";
        spec.targets.push(target);
        spec.additional_components = vec![
            NativePrefixDestinationProfile {
                prefix: AARCH64_COMPILER_PREFIX,
                profile: fixture.aarch64_compiler.borrowed(),
            },
            NativePrefixDestinationProfile {
                prefix: AARCH64_CSDK_PREFIX,
                profile: fixture.aarch64_csdk.borrowed(),
            },
        ];
        spec
    }

    fn configure_macos_runtime_alias(fixture: &mut Fixture) {
        let linux_linker_alias =
            format!("lib/rustlib/x86_64-unknown-linux-gnu{RUST_HOST_LINKER_ALIAS_SUFFIX}");
        fs::remove_file(fixture.rust.root.join(&linux_linker_alias)).unwrap();
        fixture
            .rust
            .symlinks
            .retain(|link| link.path != linux_linker_alias);

        fixture.rust.symlinks.push(LinkIdentity {
            path: format!(
                "lib/rustlib/{MACOS_AARCH64_RUST_HOST_TRIPLE}{RUST_HOST_LINKER_ALIAS_SUFFIX}"
            ),
            target: RUST_HOST_LINKER_ALIAS_TARGET.to_owned(),
        });
        fixture.rust.symlinks.push(LinkIdentity {
            path: format!(
                "lib/rustlib/{MACOS_AARCH64_RUST_HOST_TRIPLE}{RUST_HOST_LLVM_RUNTIME_ALIAS_SUFFIX}"
            ),
            target: RUST_HOST_LLVM_RUNTIME_ALIAS_TARGET.to_owned(),
        });
        fixture.rust.files.push(write_identity(
            &fixture.rust.root,
            "lib/libLLVM.dylib",
            b"Mac LLVM runtime",
        ));
    }

    fn macos_spec<'a>(fixture: &'a Fixture, destination: &'a Path) -> NativePrefixSpec<'a> {
        let mut spec = fixture.spec(destination);
        spec.host_key = "macos-aarch64";
        spec.rust_host_triple = MACOS_AARCH64_RUST_HOST_TRIPLE;
        spec
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.root).unwrap();
        }
    }

    fn profile(root: &Path, files: &[(&str, &[u8])], links: &[(&str, &str)]) -> OwnedProfile {
        fs::create_dir_all(root).unwrap();
        let identities = files
            .iter()
            .map(|(path, bytes)| write_identity(root, path, bytes))
            .collect();
        let link_rows = links
            .iter()
            .map(|(path, target)| {
                let destination = root.join(path);
                fs::create_dir_all(destination.parent().unwrap()).unwrap();
                symlink(target, destination).unwrap();
                LinkIdentity {
                    path: (*path).to_owned(),
                    target: (*target).to_owned(),
                }
            })
            .collect();
        OwnedProfile {
            root: root.to_path_buf(),
            files: identities,
            symlinks: link_rows,
        }
    }

    fn write_identity(root: &Path, path: &str, bytes: &[u8]) -> FileIdentity {
        let destination = root.join(path);
        fs::create_dir_all(destination.parent().unwrap()).unwrap();
        fs::write(&destination, bytes).unwrap();
        fs::set_permissions(&destination, fs::Permissions::from_mode(0o755)).unwrap();
        FileIdentity {
            path: path.to_owned(),
            bytes: bytes.len() as u64,
            sha256: sha256_bytes(bytes),
            mode: Some(0o755),
        }
    }

    fn assert_no_stage(parent: &Path) {
        let names = fs::read_dir(parent)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect::<Vec<_>>();
        assert!(
            !names
                .iter()
                .any(|name| name.to_string_lossy().starts_with(".ami-rust-profile-"))
        );
    }

    fn public_fixture() -> (Fixture, PublicViewPolicy) {
        let mut fixture = Fixture::new();
        let content = b"synthetic upstream helper";
        let mut document: serde_json::Value =
            serde_json::from_str(crate::public_view::PUBLIC_VIEW_JSON).unwrap();
        for row in document["exclusions"].as_array_mut().unwrap() {
            row["bytes"] = serde_json::json!(content.len());
            row["sha256"] = serde_json::json!(sha256_bytes(content));
            let path = row["path"].as_str().unwrap();
            let profile = match row["component"].as_str().unwrap() {
                "rust" => &mut fixture.rust,
                "gnu" => &mut fixture.compiler,
                "gnu-aarch64" => &mut fixture.aarch64_compiler,
                _ => unreachable!(),
            };
            profile
                .files
                .push(write_identity(&profile.root, path, content));
        }
        fixture.rust.files.push(write_identity(
            &fixture.rust.root,
            "lib/rustlib/src/rust/source.rs",
            b"inert upstream source",
        ));
        let policy = PublicViewPolicy::parse(&document.to_string()).unwrap();
        (fixture, policy)
    }

    #[test]
    fn public_view_checks_all_parent_bytes_then_omits_only_exact_tuples() {
        let (fixture, policy) = public_fixture();
        let destination = fixture.root.join("public-prefix");
        let policy_sha = policy.sha256().to_owned();
        let receipt =
            assemble_native_prefix_inner(fixture.spec(&destination), || Ok(()), Some(policy))
                .unwrap();
        assert_eq!(
            receipt.public_view_policy_sha256.as_deref(),
            Some(policy_sha.as_str())
        );
        assert_eq!(receipt.excluded_public_files.len(), 16);
        for omitted in &receipt.excluded_public_files {
            assert!(!destination.join(&omitted.path).exists());
            assert!(!receipt.files.iter().any(|file| file.path == omitted.path));
        }
        assert_eq!(
            fs::read(destination.join("lib/rustlib/src/rust/source.rs")).unwrap(),
            b"inert upstream source"
        );
        for profile in [&fixture.rust, &fixture.compiler] {
            for row in &profile.files {
                assert_eq!(
                    sha256_bytes(&fs::read(profile.root.join(&row.path)).unwrap()),
                    row.sha256
                );
            }
        }
    }

    #[test]
    fn public_view_refuses_corrupt_missing_and_drifted_excluded_parent_rows() {
        for case in ["corrupt", "missing", "drift"] {
            let (mut fixture, policy) = public_fixture();
            let row = policy
                .exclusions()
                .iter()
                .find(|row| row.component == "rust")
                .unwrap();
            match case {
                "corrupt" => {
                    fs::write(fixture.rust.root.join(&row.path), b"changed bytes").unwrap()
                }
                "missing" => fixture.rust.files.retain(|file| file.path != row.path),
                "drift" => {
                    let file = fixture
                        .rust
                        .files
                        .iter_mut()
                        .find(|file| file.path == row.path)
                        .unwrap();
                    fs::write(
                        fixture.rust.root.join(&row.path),
                        b"different valid parent bytes",
                    )
                    .unwrap();
                    file.bytes = b"different valid parent bytes".len() as u64;
                    file.sha256 = sha256_bytes(b"different valid parent bytes");
                }
                _ => unreachable!(),
            }
            let destination = fixture.root.join("refused-public-prefix");
            assert!(
                assemble_native_prefix_inner(fixture.spec(&destination), || Ok(()), Some(policy))
                    .is_err(),
                "{case}"
            );
            assert!(!destination.exists());
            assert_no_stage(&fixture.root);
        }
    }

    #[test]
    fn public_view_refuses_a_retained_link_to_an_omitted_helper() {
        let (mut fixture, policy) = public_fixture();
        let selected = policy
            .exclusions()
            .iter()
            .find(|row| row.component == "rust" && row.path.starts_with("bin/"))
            .unwrap();
        symlink(
            selected.path.strip_prefix("bin/").unwrap(),
            fixture.rust.root.join("bin/helper-alias"),
        )
        .unwrap();
        fixture.rust.symlinks.push(LinkIdentity {
            path: "bin/helper-alias".to_owned(),
            target: selected.path.strip_prefix("bin/").unwrap().to_owned(),
        });
        let destination = fixture.root.join("linked-public-prefix");
        assert!(
            assemble_native_prefix_inner(fixture.spec(&destination), || Ok(()), Some(policy))
                .is_err()
        );
        assert!(!destination.exists());
        assert_no_stage(&fixture.root);
    }

    #[test]
    fn accepts_only_the_three_declared_host_triple_pairs() {
        for (host, triple) in [
            ("macos-aarch64", "aarch64-apple-darwin"),
            ("linux-x86_64", "x86_64-unknown-linux-gnu"),
            ("linux-aarch64", "aarch64-unknown-linux-gnu"),
        ] {
            assert!(validate_host_identity(host, triple).is_ok());
        }
        assert!(validate_host_identity("linux-arm", "aarch64-unknown-linux-gnu").is_err());
        assert!(validate_host_identity("linux-aarch64", "x86_64-unknown-linux-gnu").is_err());
    }

    #[test]
    fn output_receipt_binds_observed_modes_when_parent_profiles_omit_them() {
        let mut fixture = Fixture::new();
        for row in &mut fixture.rust.files {
            row.mode = None;
        }
        for row in &mut fixture.cargo.files {
            row.mode = None;
        }
        let destination = fixture.root.join("mode-bound-prefix");
        let receipt = assemble_native_prefix(fixture.spec(&destination), || Ok(())).unwrap();
        for row in &receipt.files {
            let observed = fs::metadata(destination.join(&row.path)).unwrap().mode() & 0o7777;
            assert_eq!(row.mode, Some(observed));
        }
        let cargo = destination.join("bin/cargo");
        fs::set_permissions(&cargo, fs::Permissions::from_mode(0o644)).unwrap();
        let result = verify_complete_directory_checked(
            &Directory::open(&destination).unwrap(),
            &receipt.files,
            &receipt.symlinks,
            InventoryLimits {
                max_tree_entries: 100_000,
                max_link_resolution_steps: 256,
            },
            || Ok(()),
        );
        assert!(
            result.is_err(),
            "changed output mode must fail receipt verification"
        );
        assert!(fixture.rust.files.iter().all(|row| row.mode.is_none()));
        assert!(fixture.cargo.files.iter().all(|row| row.mode.is_none()));
    }

    #[test]
    fn assembles_fixed_prefix_and_preserves_full_authenticated_source_profiles() {
        let mut fixture = Fixture::new();
        fixture.cargo.files.push(write_identity(
            &fixture.cargo.root,
            "share/doc/ami-rust/LICENSE.md",
            b"project licence summary",
        ));
        let parent = fixture.root.join("output parent with spaces");
        fs::create_dir(&parent).unwrap();
        let destination = parent.join("native prefix");
        let receipt = assemble_native_prefix(fixture.spec(&destination), || Ok(())).unwrap();
        assert_eq!(
            fs::read(destination.join("bin/cargo")).unwrap(),
            b"paired cargo"
        );
        assert_eq!(
            receipt.replaced_official_cargo.sha256,
            fixture
                .rust
                .files
                .iter()
                .find(|row| row.path == "bin/cargo")
                .unwrap()
                .sha256
        );
        assert!(
            receipt
                .unmapped_cargo_rows
                .iter()
                .any(|row| row.path == "producer.json")
        );
        assert!(
            receipt
                .unmapped_cargo_rows
                .iter()
                .all(|row| row.path != "share/doc/ami-rust/LICENSE.md")
        );
        assert_eq!(
            fs::read(destination.join("share/doc/ami-rust/LICENSE.md")).unwrap(),
            b"project licence summary"
        );
        for path in [
            "lib/rustlib/components",
            "lib/rustlib/rust-installer-version",
            "lib/rustlib/uninstall.sh",
        ] {
            assert!(receipt.files.iter().any(|row| row.path == path));
            assert!(destination.join(path).is_file());
        }
        assert!(!destination.join("producer.json").exists());
        assert_eq!(
            fs::read_link(destination.join(ABI1_TARGET_ALIAS_PATH)).unwrap(),
            Path::new(ABI1_TARGET_ALIAS)
        );
        assert_eq!(
            fs::read(destination.join("libexec/aros/gnu/x86_64-aros-collect-aros")).unwrap(),
            b"collector"
        );
        verify_complete(
            &destination,
            &receipt.files,
            &receipt.symlinks,
            InventoryLimits {
                max_tree_entries: 4096,
                max_link_resolution_steps: 64,
            },
        )
        .unwrap();
    }

    #[test]
    fn generates_required_rust_aliases_when_pristine_component_omits_them() {
        let fixture = Fixture::new();
        let target_alias = fixture.rust.root.join(SOURCE_TARGET_ALIAS_PATH);
        fs::remove_file(&target_alias).unwrap();
        fs::remove_dir(target_alias.parent().unwrap()).unwrap();
        let linker_alias = fixture.rust.root.join(format!(
            "lib/rustlib/x86_64-unknown-linux-gnu{RUST_HOST_LINKER_ALIAS_SUFFIX}"
        ));
        fs::remove_file(&linker_alias).unwrap();

        let parent = fixture.root.join("generated aliases output");
        fs::create_dir(&parent).unwrap();
        let destination = parent.join("prefix");
        let receipt = assemble_native_prefix(fixture.spec(&destination), || Ok(())).unwrap();

        let linker_path =
            format!("lib/rustlib/x86_64-unknown-linux-gnu{RUST_HOST_LINKER_ALIAS_SUFFIX}");
        assert!(receipt.symlinks.iter().any(|link| {
            link.path == ABI1_TARGET_ALIAS_PATH && link.target == ABI1_TARGET_ALIAS
        }));
        assert!(receipt.symlinks.iter().any(|link| {
            link.path == linker_path && link.target == RUST_HOST_LINKER_ALIAS_TARGET
        }));
        assert_eq!(
            fs::read_link(destination.join(ABI1_TARGET_ALIAS_PATH)).unwrap(),
            Path::new(ABI1_TARGET_ALIAS)
        );
        assert_eq!(
            fs::read_link(destination.join(linker_path)).unwrap(),
            Path::new(RUST_HOST_LINKER_ALIAS_TARGET)
        );
        verify_complete(
            &destination,
            &receipt.files,
            &receipt.symlinks,
            InventoryLimits {
                max_tree_entries: 4096,
                max_link_resolution_steps: 64,
            },
        )
        .unwrap();
    }

    #[test]
    fn generates_exact_macos_llvm_runtime_alias_without_a_source_link() {
        let mut fixture = Fixture::new();
        configure_macos_runtime_alias(&mut fixture);
        let alias_path = format!(
            "lib/rustlib/{MACOS_AARCH64_RUST_HOST_TRIPLE}{RUST_HOST_LLVM_RUNTIME_ALIAS_SUFFIX}"
        );
        assert!(!fixture.rust.root.join(&alias_path).exists());

        let parent = fixture.root.join("Mac runtime alias output");
        fs::create_dir(&parent).unwrap();
        let destination = parent.join("prefix");
        let receipt =
            assemble_native_prefix(macos_spec(&fixture, &destination), || Ok(())).unwrap();

        assert!(receipt.symlinks.iter().any(|link| {
            link.path == alias_path && link.target == RUST_HOST_LLVM_RUNTIME_ALIAS_TARGET
        }));
        assert_eq!(
            fs::read_link(destination.join(alias_path)).unwrap(),
            Path::new(RUST_HOST_LLVM_RUNTIME_ALIAS_TARGET)
        );
        assert_eq!(
            fs::read(destination.join("lib/libLLVM.dylib")).unwrap(),
            b"Mac LLVM runtime"
        );
        verify_complete(
            &destination,
            &receipt.files,
            &receipt.symlinks,
            InventoryLimits {
                max_tree_entries: 4096,
                max_link_resolution_steps: 64,
            },
        )
        .unwrap();
    }

    #[test]
    fn refuses_wrong_macos_llvm_runtime_alias_target_before_opening_source_link() {
        let mut fixture = Fixture::new();
        configure_macos_runtime_alias(&mut fixture);
        let alias_path = format!(
            "lib/rustlib/{MACOS_AARCH64_RUST_HOST_TRIPLE}{RUST_HOST_LLVM_RUNTIME_ALIAS_SUFFIX}"
        );
        fixture
            .rust
            .symlinks
            .iter_mut()
            .find(|link| link.path == alias_path)
            .unwrap()
            .target = "../../../other.dylib".to_owned();

        let parent = fixture.root.join("wrong Mac runtime alias output");
        fs::create_dir(&parent).unwrap();
        let destination = parent.join("prefix");
        let error =
            assemble_native_prefix(macos_spec(&fixture, &destination), || Ok(())).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("Rust profile macOS LLVM runtime alias does not match the selected host")
        );
        assert!(!destination.exists());
        assert_no_stage(&parent);
    }

    #[test]
    fn refuses_conflicting_macos_llvm_runtime_alias_file_and_link_rows() {
        let mut fixture = Fixture::new();
        configure_macos_runtime_alias(&mut fixture);
        let alias_path = format!(
            "lib/rustlib/{MACOS_AARCH64_RUST_HOST_TRIPLE}{RUST_HOST_LLVM_RUNTIME_ALIAS_SUFFIX}"
        );
        fixture.rust.files.push(FileIdentity {
            path: alias_path,
            bytes: 8,
            sha256: sha256_bytes(b"conflict"),
            mode: Some(0o755),
        });

        let parent = fixture.root.join("conflicting Mac runtime alias output");
        fs::create_dir(&parent).unwrap();
        let destination = parent.join("prefix");
        let error =
            assemble_native_prefix(macos_spec(&fixture, &destination), || Ok(())).unwrap_err();
        assert!(error.to_string().contains("duplicate paths"));
        assert!(!destination.exists());
        assert_no_stage(&parent);
    }

    #[test]
    fn refuses_macos_llvm_runtime_alias_for_an_unsupported_host() {
        let mut fixture = Fixture::new();
        fixture.rust.symlinks.push(LinkIdentity {
            path: format!(
                "lib/rustlib/x86_64-unknown-linux-gnu{RUST_HOST_LLVM_RUNTIME_ALIAS_SUFFIX}"
            ),
            target: RUST_HOST_LLVM_RUNTIME_ALIAS_TARGET.to_owned(),
        });

        let parent = fixture.root.join("unsupported runtime alias output");
        fs::create_dir(&parent).unwrap();
        let destination = parent.join("prefix");
        let error = assemble_native_prefix(fixture.spec(&destination), || Ok(())).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("Rust profile contains an unsupported LLVM runtime alias")
        );
        assert!(!destination.exists());
        assert_no_stage(&parent);
    }

    #[test]
    fn refuses_wrong_generated_rust_alias_targets_before_opening_input_links() {
        for (target_path, wrong_target, expected_message, remove_parent) in [
            (
                SOURCE_TARGET_ALIAS_PATH,
                "wrong-target.json",
                "Rust profile lacks the required relative target.json alias",
                true,
            ),
            (
                "lib/rustlib/x86_64-unknown-linux-gnu/bin/aros-link",
                "../../wrong/aros-link",
                "Rust profile host aros-link alias does not match the selected host",
                false,
            ),
        ] {
            let mut fixture = Fixture::new();
            let source_alias = fixture.rust.root.join(target_path);
            fs::remove_file(&source_alias).unwrap();
            if remove_parent {
                fs::remove_dir(source_alias.parent().unwrap()).unwrap();
            }
            fixture
                .rust
                .symlinks
                .iter_mut()
                .find(|link| link.path == target_path)
                .unwrap()
                .target = wrong_target.to_owned();

            let parent = fixture.root.join("wrong alias output");
            fs::create_dir(&parent).unwrap();
            let destination = parent.join("prefix");
            let error = assemble_native_prefix(fixture.spec(&destination), || Ok(())).unwrap_err();
            assert!(error.to_string().contains(expected_message));
            assert!(!destination.exists());
            assert_no_stage(&parent);
        }
    }

    #[test]
    fn refuses_corrupt_or_missing_input_without_publishing() {
        for missing in [false, true] {
            let mut fixture = Fixture::new();
            let parent = fixture.root.join("output");
            fs::create_dir(&parent).unwrap();
            let destination = parent.join("prefix");
            if missing {
                fs::remove_file(fixture.csdk.root.join("include/stdio.h")).unwrap();
            } else {
                let row = &mut fixture.csdk.files[0];
                row.sha256 = sha256_bytes(b"wrong bytes");
            }
            assert!(assemble_native_prefix(fixture.spec(&destination), || Ok(())).is_err());
            assert!(!destination.exists());
            assert_no_stage(&parent);
        }
    }

    #[test]
    fn accepts_output_parent_with_more_entries_than_composed_tree_limit() {
        let fixture = Fixture::new();
        let parent = fixture.root.join("output");
        fs::create_dir(&parent).unwrap();
        for index in 0..161 {
            fs::write(parent.join(format!("unrelated-{index}")), b"unrelated").unwrap();
        }
        assert_eq!(fs::read_dir(&parent).unwrap().count(), 161);

        let destination = parent.join("prefix");
        let mut spec = fixture.spec(&destination);
        spec.limits.max_tree_entries = 160;
        let receipt = assemble_native_prefix(spec, || Ok(())).unwrap();
        assert_eq!(receipt.destination, destination);
        assert!(destination.is_dir());
        assert_eq!(fs::read_dir(&parent).unwrap().count(), 162);
    }

    #[test]
    fn refuses_corrupt_unmapped_cargo_or_compiler_rows_without_publishing() {
        for (cargo_row, selected) in [(true, "producer.json"), (false, "toolchain-tools.json")] {
            let mut fixture = Fixture::new();
            let parent = fixture.root.join("output");
            fs::create_dir(&parent).unwrap();
            let destination = parent.join("prefix");
            let profile = if cargo_row {
                &mut fixture.cargo
            } else {
                &mut fixture.compiler
            };
            let row = profile
                .files
                .iter_mut()
                .find(|row| row.path == selected)
                .unwrap();
            row.sha256 = sha256_bytes(b"altered inventory row");
            assert!(assemble_native_prefix(fixture.spec(&destination), || Ok(())).is_err());
            assert!(!destination.exists());
            assert_no_stage(&parent);
        }
    }

    #[test]
    fn refuses_a_compiler_component_without_one_of_its_tools() {
        for tool in COMPILER_TOOLS {
            let mut fixture = Fixture::new();
            let destination = fixture.root.join("prefix");
            fixture.compiler.files.retain(|row| row.path != tool);
            assert!(
                assemble_native_prefix(fixture.spec(&destination), || Ok(())).is_err(),
                "{tool}"
            );
            assert!(!destination.exists());
        }
    }

    #[test]
    fn the_aarch64_target_has_a_compiler_and_a_csdk_of_its_own() {
        let fixture = Fixture::new();
        let without = fixture.root.join("without");
        let with = fixture.root.join("with");
        let before = assemble_native_prefix(fixture.spec(&without), || Ok(())).unwrap();
        let after = assemble_native_prefix(aarch64_spec(&fixture, &with), || Ok(())).unwrap();
        for path in [
            "libexec/aros/gnu-aarch64/aarch64-aros-gcc",
            "libexec/aros/gnu-aarch64/aarch64-aros-collect-aros",
            "lib/aros/c-sdk-aarch64/lib/libatomic.a",
            "lib/rustlib/aarch64-unknown-aros-abi1/aarch64-unknown-aros-abi1.json",
            "lib/rustlib/aarch64-unknown-aros-abi1/lib/libcore-0434567890abcdef.rlib",
        ] {
            assert!(with.join(path).is_file(), "{path}");
        }
        assert_eq!(
            fs::read_link(with.join("lib/aros/c-sdk-aarch64/lib/libatomic_asneeded.a")).unwrap(),
            Path::new("libatomic.a")
        );
        assert_eq!(
            fs::read_link(with.join("lib/rustlib/aarch64-unknown-aros-abi1/target.json")).unwrap(),
            Path::new("aarch64-unknown-aros-abi1.json")
        );
        // The new target adds rows and changes none.
        let row = |file: &FileIdentity| (file.path.clone(), file.sha256.clone(), file.mode);
        let after_rows = after.files.iter().map(row).collect::<BTreeSet<_>>();
        assert!(
            before
                .files
                .iter()
                .map(row)
                .all(|row| after_rows.contains(&row))
        );
        assert!(
            after
                .files
                .iter()
                .filter(|file| !file.path.contains("aarch64"))
                .count()
                == before.files.len()
        );
    }

    #[test]
    fn refuses_an_incomplete_or_unknown_additional_component() {
        let refused = |change: &dyn Fn(&mut Fixture), edit: &dyn Fn(&mut NativePrefixSpec<'_>)| {
            let mut fixture = Fixture::new();
            change(&mut fixture);
            let destination = fixture.root.join("prefix");
            let mut spec = aarch64_spec(&fixture, &destination);
            edit(&mut spec);
            let failure = assemble_native_prefix(spec, || Ok(())).unwrap_err();
            assert!(!destination.exists());
            failure.to_string()
        };
        for (index, prefix) in [AARCH64_COMPILER_PREFIX, AARCH64_CSDK_PREFIX]
            .into_iter()
            .enumerate()
        {
            let reason = refused(&|_| (), &|spec| {
                spec.additional_components.remove(index);
            });
            assert!(reason.contains(prefix), "{reason}");
            let reason = refused(&|_| (), &|spec| {
                let repeated = spec.additional_components[index];
                spec.additional_components.push(repeated);
            });
            assert!(reason.contains("repeats an additional"), "{reason}");
        }
        let reason = refused(&|_| (), &|spec| {
            spec.additional_components[1].prefix = "lib/aros/c-sdk-other";
        });
        assert!(reason.contains("unsupported output prefix"), "{reason}");
        for tool in AARCH64_COMPILER_TOOLS {
            refused(
                &|fixture| {
                    fixture
                        .aarch64_compiler
                        .files
                        .retain(|row| row.path != tool)
                },
                &|_| (),
            );
        }
        // The compiler and the ABI-v11 C SDK have no links; the AArch64 C SDK has one.
        let reason = refused(&|_| (), &|spec| {
            spec.additional_components[1].prefix = ABI11_CSDK_PREFIX;
        });
        assert!(reason.contains("regular files only"), "{reason}");
        refused(
            &|fixture| {
                fixture.aarch64_csdk.symlinks[0].target = "libother.a".to_owned();
            },
            &|_| (),
        );
        refused(
            &|fixture| {
                fs::write(
                    fixture.aarch64_csdk.root.join("lib/libatomic.a"),
                    b"changed",
                )
                .unwrap();
            },
            &|_| (),
        );
    }

    #[test]
    fn public_view_covers_the_aarch64_compiler() {
        let (fixture, policy) = public_fixture();
        let destination = fixture.root.join("public-prefix");
        let receipt = assemble_native_prefix_inner(
            aarch64_spec(&fixture, &destination),
            || Ok(()),
            Some(policy),
        )
        .unwrap();
        assert_eq!(receipt.excluded_public_files.len(), 21);
        for omitted in &receipt.excluded_public_files {
            assert!(!destination.join(&omitted.path).exists());
        }

        let (mut fixture, policy) = public_fixture();
        fixture.aarch64_compiler.files.pop();
        let destination = fixture.root.join("public-prefix");
        assert!(
            assemble_native_prefix_inner(
                aarch64_spec(&fixture, &destination),
                || Ok(()),
                Some(policy)
            )
            .is_err()
        );
        assert!(!destination.exists());
    }

    #[test]
    fn refuses_path_traversal_and_component_collision_before_stage_creation() {
        let mut fixture = Fixture::new();
        let parent = fixture.root.join("output");
        fs::create_dir(&parent).unwrap();
        let destination = parent.join("prefix");
        fixture.csdk.files[0].path = "../escape".to_owned();
        assert!(assemble_native_prefix(fixture.spec(&destination), || Ok(())).is_err());
        assert_no_stage(&parent);

        let mut fixture = Fixture::new();
        let parent = fixture.root.join("output");
        fs::create_dir(&parent).unwrap();
        let destination = parent.join("prefix");
        fixture.target_libraries.files[0].path = "libcore-bad.rlib".to_owned();
        assert!(assemble_native_prefix(fixture.spec(&destination), || Ok(())).is_err());
        assert_no_stage(&parent);

        let mut fixture = Fixture::new();
        let parent = fixture.root.join("output");
        fs::create_dir(&parent).unwrap();
        let destination = parent.join("prefix");
        let collision = write_identity(
            &fixture.rust.root,
            "libexec/aros/gnu/x86_64-aros-collect-aros",
            b"collision",
        );
        fixture.rust.files.push(collision);
        assert!(assemble_native_prefix(fixture.spec(&destination), || Ok(())).is_err());
        assert!(!destination.exists());
        assert_no_stage(&parent);
    }

    #[test]
    fn refuses_escaping_symlink_before_publish() {
        let mut fixture = Fixture::new();
        let outside = fixture.root.join("outside");
        fs::write(&outside, b"outside").unwrap();
        let link_path = fixture.csdk.root.join("include/escape");
        symlink("../../../../outside", &link_path).unwrap();
        fixture.csdk.symlinks.push(LinkIdentity {
            path: "include/escape".to_owned(),
            target: "../../../../outside".to_owned(),
        });
        let parent = fixture.root.join("output");
        fs::create_dir(&parent).unwrap();
        let destination = parent.join("prefix");
        assert!(assemble_native_prefix(fixture.spec(&destination), || Ok(())).is_err());
        assert!(!destination.exists());
        assert_no_stage(&parent);
    }

    #[test]
    fn refuses_source_overlap_and_preserves_preexisting_destination() {
        let mut fixture = Fixture::new();
        let nested_destination = fixture.rust.root.join("composed");
        assert!(assemble_native_prefix(fixture.spec(&nested_destination), || Ok(())).is_err());

        let parent = fixture.root.join("output");
        fs::create_dir(&parent).unwrap();
        let destination = parent.join("prefix");
        fs::write(&destination, b"preserve").unwrap();
        fixture.csdk.files[0].sha256 = sha256_bytes(b"wrong bytes");
        let error = assemble_native_prefix(fixture.spec(&destination), || Ok(())).unwrap_err();
        assert_eq!(
            error.to_string(),
            "native prefix destination already exists"
        );
        assert_eq!(fs::read(&destination).unwrap(), b"preserve");
        assert_no_stage(&parent);
    }

    #[test]
    fn cancellation_after_stage_creation_cleans_owned_tree() {
        let fixture = Fixture::new();
        let parent = fixture.root.join("output");
        fs::create_dir(&parent).unwrap();
        let destination = parent.join("prefix");
        let saw_stage_file = std::cell::Cell::new(false);
        let result = assemble_native_prefix(fixture.spec(&destination), || {
            if saw_stage_file.get() {
                return Err(Refusal::new("fixture cancellation"));
            }
            for entry in fs::read_dir(&parent).unwrap() {
                let entry = entry.unwrap();
                let name = entry.file_name();
                if name.to_string_lossy().starts_with(".ami-rust-profile-")
                    && entry.path().is_dir()
                    && fs::read_dir(entry.path()).unwrap().next().is_some()
                {
                    saw_stage_file.set(true);
                }
            }
            Ok(())
        });
        assert!(saw_stage_file.get());
        assert!(result.is_err());
        assert!(!destination.exists());
        assert_no_stage(&parent);
    }
    #[test]
    fn portable_view_copies_aliases_and_preserves_source_modes_and_provenance() {
        let (fixture, policy) = public_fixture();
        let destination = fixture.root.join("portable-prefix");
        let receipt =
            assemble_prefix_view_inner(fixture.spec(&destination), || Ok(()), Some(policy), true)
                .unwrap();
        assert!(receipt.symlinks.is_empty());
        assert_eq!(receipt.measurement.symlinks, 0);
        assert_eq!(receipt.omitted_installer_files.len(), 2);
        assert_eq!(receipt.materialized_links.len(), 2);
        assert!(receipt.portable_view_policy_sha256.is_some());
        for row in &receipt.files {
            let metadata = fs::symlink_metadata(destination.join(&row.path)).unwrap();
            assert!(metadata.is_file() && !metadata.file_type().is_symlink());
            assert_eq!(row.mode, Some(metadata.mode() & 0o7777));
        }
        for link in &receipt.materialized_links {
            let alias = destination.join(&link.original.path);
            let canonical = destination.join(&link.resolved_file.path);
            assert_eq!(fs::read(&alias).unwrap(), fs::read(&canonical).unwrap());
            assert_eq!(
                fs::metadata(&alias).unwrap().mode() & 0o7777,
                fs::metadata(&canonical).unwrap().mode() & 0o7777
            );
        }
        for omitted in &receipt.omitted_installer_files {
            assert!(!destination.join(&omitted.path).exists());
            assert_eq!(
                fs::read(fixture.rust.root.join(&omitted.path))
                    .unwrap()
                    .len() as u64,
                omitted.bytes
            );
        }
        assert_no_stage(&fixture.root);
    }

    #[test]
    fn portable_view_rechecks_original_link_text_and_cleans_partial_stage() {
        let (mut fixture, policy) = public_fixture();
        let original = fixture.compiler.root.join("alias");
        symlink("x86_64-aros-gcc", &original).unwrap();
        fixture.compiler.symlinks.push(LinkIdentity {
            path: "alias".into(),
            target: "x86_64-aros-gcc".into(),
        });
        let destination = fixture.root.join("portable-prefix");
        let mut changed = false;
        let result = assemble_prefix_view_inner(
            fixture.spec(&destination),
            || {
                if !changed
                    && fs::read_dir(&fixture.root).unwrap().any(|entry| {
                        entry
                            .unwrap()
                            .file_name()
                            .to_string_lossy()
                            .starts_with(".ami-rust-profile-")
                    })
                {
                    fs::remove_file(&original).unwrap();
                    symlink("x86_64-aros-ld", &original).unwrap();
                    changed = true;
                }
                Ok(())
            },
            Some(policy),
            true,
        );
        assert!(changed);
        assert!(result.is_err());
        assert!(!destination.exists());
        assert_no_stage(&fixture.root);
    }

    #[test]
    fn portable_view_recomputes_expanded_byte_budget_before_creating_stage() {
        let (mut fixture, policy) = public_fixture();
        fixture.compiler.files.push(write_identity(
            &fixture.compiler.root,
            "lib/runtime",
            &[42; 1024],
        ));
        symlink("runtime", fixture.compiler.root.join("lib/copy")).unwrap();
        fixture.compiler.symlinks.push(LinkIdentity {
            path: "lib/copy".into(),
            target: "runtime".into(),
        });
        let destination = fixture.root.join("portable-prefix");
        let mut spec = fixture.spec(&destination);
        let inputs = open_inputs(&spec).unwrap();
        let plan = preflight(&spec, &inputs, &mut || Ok(()), Some(&policy)).unwrap();
        let original_bytes = plan.output_files.iter().map(|row| row.bytes).sum::<u64>();
        spec.limits.max_expanded_bytes = original_bytes;
        spec.limits.max_workspace_bytes = original_bytes;
        assert!(assemble_prefix_view_inner(spec, || Ok(()), Some(policy), true).is_err());
        assert!(!destination.exists());
        assert_no_stage(&fixture.root);
    }
    #[test]
    fn portable_view_records_real_permission_changes_without_rewriting_sources() {
        let (mut fixture, policy) = public_fixture();
        for (profile, path, mode) in [
            (&mut fixture.csdk, "include/stdio.h", 0o664),
            (&mut fixture.compiler, "x86_64-aros-gcc", 0o751),
        ] {
            fs::set_permissions(profile.root.join(path), Permissions::from_mode(mode)).unwrap();
            profile
                .files
                .iter_mut()
                .find(|f| f.path == path)
                .unwrap()
                .mode = Some(mode);
        }
        let destination = fixture.root.join("portable-prefix");
        let receipt =
            assemble_prefix_view_inner(fixture.spec(&destination), || Ok(()), Some(policy), true)
                .unwrap();
        assert_eq!(receipt.permission_changes.len(), 2);
        for change in &receipt.permission_changes {
            assert_eq!(
                fs::metadata(destination.join(&change.path)).unwrap().mode() & 0o7777,
                change.output_mode
            );
            let source = if change.path.starts_with("lib/aros/c-sdk/") {
                fixture
                    .csdk
                    .root
                    .join(change.path.strip_prefix("lib/aros/c-sdk/").unwrap())
            } else {
                fixture
                    .compiler
                    .root
                    .join(change.path.strip_prefix("libexec/aros/gnu/").unwrap())
            };
            assert_eq!(
                fs::metadata(source).unwrap().mode() & 0o7777,
                change.source_mode
            );
        }
    }

    #[test]
    fn portable_view_refuses_source_mode_drift_even_with_identical_normalized_mode() {
        let (mut fixture, policy) = public_fixture();
        let source = fixture.csdk.root.join("include/stdio.h");
        fs::set_permissions(&source, Permissions::from_mode(0o664)).unwrap();
        fixture
            .csdk
            .files
            .iter_mut()
            .find(|row| row.path == "include/stdio.h")
            .unwrap()
            .mode = Some(0o664);
        let destination = fixture.root.join("portable-prefix");
        let mut changed = false;
        let result = assemble_prefix_view_inner(
            fixture.spec(&destination),
            || {
                if !changed
                    && fs::read_dir(&fixture.root).unwrap().any(|entry| {
                        entry
                            .unwrap()
                            .file_name()
                            .to_string_lossy()
                            .starts_with(".ami-rust-profile-")
                    })
                {
                    fs::set_permissions(&source, Permissions::from_mode(0o644)).unwrap();
                    changed = true;
                }
                Ok(())
            },
            Some(policy),
            true,
        );
        assert!(changed && result.is_err());
        assert!(!destination.exists());
        assert_no_stage(&fixture.root);
    }
}
