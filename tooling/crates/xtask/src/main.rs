//! Maintainer operations. Producing a draft never authorizes signing/publication.
mod bare_target_producer;
mod cargo_producer;
mod cargo_storage_probe;
mod cargo_vendor_overlay;
mod consumer_observe;
mod consumer_report;
mod consumer_runtime;
mod mui_api_model;
mod mui_safe_codegen;
mod native_cargo_compare;
mod native_cargo_qualification;
mod native_prefix_compose;
mod native_run;
mod prepare_sigterm;
mod qualification_command;
mod std_patch;
mod target_rlib_compare;
#[cfg(test)]
mod test_support;
mod toolchain_capsule_acquire;
mod toolchain_producer;
mod toolchain_publisher_finalize;
mod toolchain_release_capsules;
mod toolchain_release_cutover;
mod toolchain_release_inventory;
mod toolchain_sign;

use ami_rust_core::{
    Refusal, Result,
    digest::sha256_bytes,
    directory::Directory,
    package::{PackageRuntime, check_native_package_root},
    public_transport::unpack_native_transport,
    publisher::verify_publisher_bundle,
};
use std::{
    collections::BTreeMap,
    ffi::OsString,
    fs,
    io::{Read, Write},
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
};

fn main() {
    if bare_target_producer::rustc_wrapper_active() {
        std::process::exit(bare_target_producer::run_rustc_wrapper(
            std::env::args_os().skip(1),
        ));
    }
    let classified = std::env::args_os()
        .nth(1)
        .is_some_and(|name| name == "qualification-command" || name == "native-run");
    if let Err(error) = run() {
        eprintln!("ami-rust maintainer task refused: {error}");
        let exit_code = if classified { error.exit_code() } else { 2 };
        std::process::exit(i32::from(exit_code));
    }
}

fn run() -> Result<()> {
    let mut arguments = std::env::args_os().skip(1);
    match arguments.next().as_deref().and_then(|value| value.to_str()) {
        Some("--cargo-plugin") => cargo_storage_probe::credential_provider(arguments),
        Some("--rc2-git-credential") => cargo_storage_probe::git_credential_helper(arguments),
        Some("cargo-storage-registry-probe") => cargo_storage_probe::run_registry(arguments),
        Some("cargo-storage-probe") => cargo_storage_probe::run(arguments),
        Some("cargo-storage-lifecycle-probe") => cargo_storage_probe::run_lifecycle(arguments),
        Some("cargo-storage-nested-probe") => cargo_storage_probe::run_nested(arguments),
        Some("cargo-storage-git-helper-probe") => cargo_storage_probe::run_git_helper(arguments),
        Some("cargo-storage-concurrent-gc-probe") => {
            cargo_storage_probe::run_concurrent_gc(arguments)
        }
        Some("bare-target-libraries") => bare_target_producer::run(arguments),
        Some("native-run") => native_run::run(arguments),
        Some("native-prefix-compose") => native_prefix_compose::run(arguments),
        Some("native-cargo-qualification") => native_cargo_qualification::run(arguments),
        Some("native-cargo-compare") => native_cargo_compare::run(arguments),
        Some("cargo-repro-producer") => cargo_producer::run(arguments),
        Some("aros-toolchains-inputs") => run_aros_toolchains_inputs(arguments),
        Some("cargo-vendor-overlay") => cargo_vendor_overlay::run(arguments),
        Some("toolchain-release-inventory") => toolchain_release_inventory::run(arguments),
        Some("toolchain-release-capsules") => toolchain_release_capsules::run(arguments),
        Some("toolchain-release-cutover") => toolchain_release_cutover::run(arguments),
        Some("toolchain-capsule-acquire") => toolchain_capsule_acquire::run(arguments),
        Some("toolchain-publisher-finalize") => toolchain_publisher_finalize::run(arguments),
        Some("toolchain-sign") => toolchain_sign::run(arguments),
        Some("toolchain-producer") => toolchain_producer::run(arguments),
        Some("generate") => run_generator(false, arguments),
        Some("check") => run_generator(true, arguments),
        Some("native-package-verify") => run_native_package_verify(arguments),
        Some("native-consumer-observe") => consumer_observe::run(arguments),
        Some("qualification-command") => qualification_command::run(arguments),
        Some("native-prepare-interruption") => prepare_sigterm::run(arguments),
        _ => Err(Refusal::new(
            "usage: ami-rust-xtask {generate mui|check mui|--cargo-plugin|--rc2-git-credential|cargo-storage-probe|cargo-storage-lifecycle-probe|cargo-storage-registry-probe|cargo-storage-nested-probe|cargo-storage-concurrent-gc-probe|cargo-storage-git-helper-probe|native-package-verify|native-consumer-observe|qualification-command|native-prepare-interruption|bare-target-libraries|native-run|native-prefix-compose|native-cargo-qualification|native-cargo-compare|cargo-repro-producer|aros-toolchains-inputs|cargo-vendor-overlay|toolchain-producer|toolchain-release-inventory|toolchain-release-capsules|toolchain-release-cutover|toolchain-capsule-acquire|toolchain-publisher-finalize|toolchain-sign} OPTIONS; composition does not accept a release",
        )),
    }
}

fn run_generator(check: bool, mut arguments: impl Iterator<Item = OsString>) -> Result<()> {
    match arguments.next().as_deref().and_then(|value| value.to_str()) {
        Some("mui") => mui_api_model::run(check, arguments),
        _ => Err(Refusal::new(
            "generator must be named: {generate|check} mui",
        )),
    }
}

fn run_native_package_verify(mut arguments: impl Iterator<Item = OsString>) -> Result<()> {
    let mut options = BTreeMap::new();
    while let Some(key) = arguments.next() {
        if !["--package", "--policy", "--inputs", "--work"]
            .iter()
            .any(|candidate| key == *candidate)
        {
            return Err(Refusal::new("unknown native-package-verify argument"));
        }
        let value = arguments
            .next()
            .ok_or_else(|| Refusal::new("package-verify option requires a value"))?;
        if options.insert(key, value).is_some() {
            return Err(Refusal::new("package-verify options may occur only once"));
        }
    }
    let root = fs::canonicalize(PathBuf::from(take(&mut options, "--package")?))?;
    let policy = PathBuf::from(take(&mut options, "--policy")?);
    let inputs = read_bounded(
        &PathBuf::from(take(&mut options, "--inputs")?),
        2 * 1024 * 1024,
    )?;
    let work = PathBuf::from(take(&mut options, "--work")?);
    let parent = fs::canonicalize(work.parent().unwrap_or(Path::new(".")))?;
    let work = parent.join(
        work.file_name()
            .ok_or_else(|| Refusal::new("verification work must name a fresh directory"))?,
    );
    if work.starts_with(&root) || root.starts_with(&work) {
        return Err(Refusal::new(
            "package verification work must be disjoint from its package",
        ));
    }
    let host = match (std::env::consts::OS, std::env::consts::ARCH) {
        ("linux", "x86_64") => ami_rust_core::records::Host::LinuxX86_64,
        ("macos", "aarch64") => ami_rust_core::records::Host::MacosAarch64,
        _ => return Err(Refusal::new("unsupported native verification host")),
    };
    let package = check_native_package_root(
        &root,
        PackageRuntime {
            host,
            cli_version: env!("CARGO_PKG_VERSION"),
        },
    )?;
    let outer =
        ami_rust_core::publisher::outer::verify_outer_package(&package, &policy, &inputs, || {
            false
        })?;
    fs::DirBuilder::new().mode(0o700).create(&work)?;
    let verify = || -> Result<()> {
        let archive = work.join("authenticated-capsule.tar.xz");
        write_new(&archive, outer.archive())?;
        unpack_native_transport(
            fs::File::open(archive)?,
            &outer.record().archive.name,
            &Directory::open(&work)?,
            "inner",
            outer.record(),
            || false,
        )?;
        let inner = verify_publisher_bundle(&work.join("inner"), &policy, || false)?;
        let inner = outer.bind_inner(inner)?;
        println!(
            "{}",
            serde_json::json!({
                "schema":"ami-rust-native-package-publisher-verification-v1", "status":"OUTER_AND_INNER_AUTHENTICATED",
                "host":host, "sdk_version":inner.manifest().version,
                "manifest_sha256":sha256_bytes(inner.raw_manifest()),
                "claim":"Actual native package outer/inner authentication and identity binding only; preparation and complete lifecycle acceptance remain separate"
            })
        );
        Ok(())
    };
    verify().map_err(|error| {
        Refusal::new(format!(
            "{error}; verification work retained at {}",
            work.display()
        ))
    })
}

fn read_bounded(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let mut raw = Vec::new();
    fs::File::open(path)?
        .take((limit + 1) as u64)
        .read_to_end(&mut raw)?;
    if raw.len() > limit {
        return Err(Refusal::new(format!(
            "maintainer input exceeds its format bound: {}",
            path.display()
        )));
    }
    Ok(raw)
}

fn take(options: &mut BTreeMap<OsString, OsString>, name: &str) -> Result<OsString> {
    options
        .remove(std::ffi::OsStr::new(name))
        .ok_or_else(|| Refusal::new(format!("missing {name}")))
}

fn write_new(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

/// `aros-toolchains-inputs --repository DIR [--require-pinned | --remote-tsv HOST]`
/// checks `release/aros-toolchains.json` and reports whether it waits for a
/// release. `--remote-tsv HOST` prints the release assets that HOST acquires,
/// one `role url bytes sha256` row each, and refuses while the manifest waits.
fn run_aros_toolchains_inputs(arguments: impl Iterator<Item = OsString>) -> Result<()> {
    use ami_rust_core::aros_toolchains::{self, HOSTS, Inputs};
    const USAGE: &str =
        "usage: aros-toolchains-inputs --repository DIR [--require-pinned | --remote-tsv HOST]";
    let mut repository = None;
    let mut require_pinned = false;
    let mut remote_host = None;
    let mut arguments = arguments;
    while let Some(key) = arguments.next() {
        match key.to_str() {
            Some("--repository") if repository.is_none() => {
                repository = Some(PathBuf::from(
                    arguments.next().ok_or_else(|| Refusal::new(USAGE))?,
                ));
            }
            Some("--require-pinned") if !require_pinned => require_pinned = true,
            Some("--remote-tsv") if remote_host.is_none() => {
                let host = arguments.next().ok_or_else(|| Refusal::new(USAGE))?;
                let host = host
                    .to_str()
                    .filter(|host| HOSTS.contains(host))
                    .ok_or_else(|| Refusal::new("--remote-tsv names an unknown host"))?
                    .to_owned();
                remote_host = Some(host);
            }
            _ => return Err(Refusal::new(USAGE)),
        }
    }
    if require_pinned && remote_host.is_some() {
        return Err(Refusal::new(USAGE));
    }
    let repository = repository.ok_or_else(|| Refusal::new(USAGE))?;
    let inputs = aros_toolchains::read(&fs::canonicalize(repository)?)?;
    if let Some(host) = remote_host {
        let pinned = inputs.require_pinned()?;
        let mut out = std::io::stdout().lock();
        for input in pinned.remote_inputs() {
            if input.hosts.contains(&host.as_str()) {
                writeln!(
                    out,
                    "{}\t{}\t{}\t{}",
                    input.role, input.asset.url, input.asset.bytes, input.asset.sha256
                )?;
            }
        }
        return Ok(());
    }
    match inputs {
        Inputs::Pinned(pinned) => println!(
            "{}: PINNED aros-toolchains {} from upstream AROS {}",
            aros_toolchains::MANIFEST_PATH,
            pinned.release,
            pinned.upstream_commit
        ),
        inputs @ Inputs::Awaiting { .. } if require_pinned => {
            inputs.require_pinned()?;
        }
        Inputs::Awaiting { missing } => println!(
            "{}: AWAITING_AROS_TOOLCHAINS_RELEASE ({} inputs missing)",
            aros_toolchains::MANIFEST_PATH,
            missing.len()
        ),
    }
    Ok(())
}
