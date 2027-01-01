//! Pure descriptions of the fixed AROS native build commands.
//!
//! Callers select and verify every input before constructing a recipe, then
//! create directories and supervise the described commands. This module does
//! not inspect the filesystem or execute tools.

use crate::{Refusal, Result};
use std::{
    ffi::OsString,
    path::{Component, Path, PathBuf},
};

/// Clang resource directory of the LLVM component, relative to its root. It
/// follows the compiler version that `release/aros-toolchains.json` pins.
const CLANG_RESOURCE_DIR: &str = "lib/clang/11.0.0";
/// Version of the GNU component, which is part of the path of its libgcc. It
/// follows the same pin.
const GNU_VERSION: &str = "16.2.0";

/// Compiler component whose inventory the caller has verified.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NativeCompiler {
    /// Clang, LLVM binutils and compiler-rt.
    Llvm,
    /// GCC 16.2.0, GNU binutils and libgcc.
    Gnu,
}

/// Processor a native build targets.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TargetArch {
    /// PC x86-64.
    X86_64,
    /// 64-bit Arm. Only [`NativeCompiler::Gnu`] with [`ArosAbi::Abi1`] has a
    /// recipe.
    Aarch64,
}

impl TargetArch {
    /// Path of a GNU tool of this processor, relative to its component root.
    fn gnu_tool(self, name: &str) -> String {
        match self {
            Self::X86_64 => format!("x86_64-aros-{name}"),
            Self::Aarch64 => format!("aarch64-aros-{name}"),
        }
    }

    /// Path of libgcc, relative to the root of the GNU component.
    fn gnu_runtime_archive(self) -> String {
        let triple = match self {
            Self::X86_64 => "x86_64-aros",
            Self::Aarch64 => "aarch64-aros",
        };
        format!("lib/gcc/{triple}/{GNU_VERSION}/libgcc.a")
    }

    /// Name of the linker emulation.
    fn emulation(self) -> &'static str {
        match self {
            Self::X86_64 => "elf_x86_64",
            Self::Aarch64 => "aarch64elf_aros",
        }
    }

    /// Processor the finished program is audited for.
    pub(crate) fn machine(self) -> aros_elf::elf::Machine {
        match self {
            Self::X86_64 => aros_elf::elf::Machine::X86_64,
            Self::Aarch64 => aros_elf::elf::Machine::Aarch64,
        }
    }
}

/// A program and its exact argument vector, ready for an external supervisor.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CommandRecipe {
    /// Path of the executable to run.
    pub program: PathBuf,
    /// Arguments in the order they must be passed, excluding the program name.
    /// Paths are kept as `OsString` so non-UTF-8 bytes survive unchanged.
    pub arguments: Vec<OsString>,
}

/// Paths selected and verified by the caller for the native build.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativeRecipePaths {
    /// Root of the staged native sources (`native/*.c` and
    /// `tests/measurement/`). It is also mapped to `/ami-rust` in compiled
    /// objects through `-ffile-prefix-map`.
    pub source_root: PathBuf,
    /// Root of the verified compiler component, including its runtime archive.
    pub toolchain_root: PathBuf,
    /// Root of the C SDK for the selected ABI: `include/`, `lib/startup.o` and
    /// the libraries linked by the collector live below it.
    pub sdk_root: PathBuf,
    /// Path of the linker program that [`NativeBuildRecipe::collector_spec_for_cargo`]
    /// runs.
    pub collector: PathBuf,
}

/// Inputs that affect the fixed native command recipes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativeBuildRecipe {
    /// The verified input paths.
    pub paths: NativeRecipePaths,
    /// Processor the commands are built for.
    pub arch: TargetArch,
    /// Compiler family for the selected ABI.
    pub compiler: NativeCompiler,
    /// The AROS ABI the commands are built for.
    pub abi: ArosAbi,
    /// Whether the qualification-only testing hooks are included: the
    /// `AMI_SDK_TESTING=1` define, the `bind.o` object and its compile step.
    pub testing: bool,
}

/// The AROS ABI a native build targets. It is chosen by the Cargo target
/// (`x86_64-unknown-aros-abi1` or `x86_64-unknown-aros-abi11`) and serialized as
/// `abi1` or `abi11`. It changes the SDK root, the startup symbol handling, the
/// objects linked and the library list.
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ArosAbi {
    /// Targets `x86_64-unknown-aros-abi1` and `aarch64-unknown-aros-abi1`. Uses
    /// its own library list.
    Abi1,
    /// Target `x86_64-unknown-aros-abi11`. Defines `AMI_RUST_ABI11=1` for C
    /// units and uses its own SDK root and a longer library list.
    Abi11,
}

/// C translation units in the frozen producer sequence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CSourceUnit {
    /// `native/entry.c`, compiled to `entry.o`.
    Entry,
    /// `native/sdk.c`, compiled to `sdk.o`.
    Sdk,
    /// `native/layout.c`, compiled to `layout.o`.
    Layout,
    /// `native/eh-frame-start.c`, compiled to `eh-frame-start.o`.
    EhFrameStart,
    /// `tests/measurement/ami_test_bind_diagnostics.c`, compiled to `bind.o`.
    /// Only available when the recipe has `testing` set.
    BindDiagnostics,
}

impl CSourceUnit {
    fn source_relative(self) -> &'static str {
        match self {
            Self::Entry => "native/entry.c",
            Self::Sdk => "native/sdk.c",
            Self::Layout => "native/layout.c",
            Self::EhFrameStart => "native/eh-frame-start.c",
            Self::BindDiagnostics => "tests/measurement/ami_test_bind_diagnostics.c",
        }
    }

    pub(crate) fn output_name(self) -> &'static str {
        match self {
            Self::Entry => "entry.o",
            Self::Sdk => "sdk.o",
            Self::Layout => "layout.o",
            Self::EhFrameStart => "eh-frame-start.o",
            Self::BindDiagnostics => "bind.o",
        }
    }
}

pub(crate) fn c_source_units(testing: bool, compiler: NativeCompiler) -> Vec<CSourceUnit> {
    let mut units = vec![CSourceUnit::Entry, CSourceUnit::Sdk, CSourceUnit::Layout];
    if compiler == NativeCompiler::Llvm {
        units.push(CSourceUnit::EhFrameStart);
    }
    if testing {
        units.push(CSourceUnit::BindDiagnostics);
    }
    units
}

impl NativeBuildRecipe {
    /// Refuse combinations without an AROS system and a pinned compiler.
    fn validate_combination(&self) -> Result<()> {
        if self.arch == TargetArch::Aarch64
            && (self.abi != ArosAbi::Abi1 || self.compiler != NativeCompiler::Gnu)
        {
            return Err(Refusal::new(
                "AArch64 AROS is supported only with ABI-v1 and the GNU compiler",
            ));
        }
        Ok(())
    }

    /// Describe the frozen C compile command with an explicit object directory.
    /// The directory is selected by the caller and need not exist.
    pub fn c_compile_spec_into(
        &self,
        unit: CSourceUnit,
        native_objects: &Path,
    ) -> Result<CommandRecipe> {
        self.validate_combination()?;
        if unit == CSourceUnit::BindDiagnostics && !self.testing {
            return Err(Refusal::new(
                "diagnostic binding C unit is available only to testing builds",
            ));
        }
        if unit == CSourceUnit::EhFrameStart && self.compiler == NativeCompiler::Gnu {
            return Err(Refusal::new(
                "GNU links use the collector's generated frame boundaries",
            ));
        }
        validate_explicit_path(&self.paths.source_root)?;
        validate_explicit_path(&self.paths.toolchain_root)?;
        validate_explicit_path(&self.paths.sdk_root)?;
        validate_explicit_path(native_objects)?;

        let (compiler, target) = match self.compiler {
            NativeCompiler::Llvm => (
                "bin/clang".to_owned(),
                OsString::from("--target=x86_64-unknown-aros"),
            ),
            NativeCompiler::Gnu => (
                self.arch.gnu_tool("gcc"),
                prefixed_path("--sysroot=", &self.paths.sdk_root, ""),
            ),
        };
        let mut arguments = vec![
            target,
            OsString::from("-D__AROS__=1"),
            OsString::from("-D__AROS_VERSION__=1"),
            OsString::from("-DAMIGA=1"),
            OsString::from("-D_AMIGA=1"),
            OsString::from("-ffreestanding"),
            OsString::from("-fno-stack-protector"),
        ];
        // The AArch64 procedure call standard has no red zone.
        if self.arch == TargetArch::X86_64 {
            arguments.push(OsString::from("-mno-red-zone"));
        }
        arguments.extend([
            OsString::from("-mcmodel=large"),
            OsString::from("-O2"),
            OsString::from("-g0"),
            OsString::from("-fno-ident"),
            OsString::from("-std=gnu11"),
            OsString::from("-Wall"),
            OsString::from("-Wextra"),
            OsString::from("-Werror"),
            prefixed_path("-ffile-prefix-map=", &self.paths.source_root, "=/ami-rust"),
            prefixed_path("-I", &self.paths.sdk_root.join("include/aros/stdc"), ""),
            prefixed_path("-I", &self.paths.sdk_root.join("include"), ""),
        ]);
        if self.testing {
            arguments.push(OsString::from("-DAMI_SDK_TESTING=1"));
        }
        if self.abi == ArosAbi::Abi11 {
            arguments.push(OsString::from("-DAMI_RUST_ABI11=1"));
            // The SDK's library call macros load the base into r12 before the
            // arguments are evaluated. GCC reuses r12 there unless it is fixed.
            if self.compiler == NativeCompiler::Gnu {
                arguments.push(OsString::from("-ffixed-r12"));
            }
        }
        arguments.push(OsString::from("-c"));
        arguments.push(
            self.paths
                .source_root
                .join(unit.source_relative())
                .into_os_string(),
        );
        arguments.push(OsString::from("-o"));
        arguments.push(native_objects.join(unit.output_name()).into_os_string());

        Ok(CommandRecipe {
            program: self.paths.toolchain_root.join(compiler),
            arguments,
        })
    }

    /// Describe startup symbol rewriting with an explicit native object
    /// directory. The directory is selected by the caller and need not exist.
    pub fn startup_spec_into(&self, native_objects: &Path) -> Result<CommandRecipe> {
        self.validate_combination()?;
        validate_explicit_path(&self.paths.toolchain_root)?;
        validate_explicit_path(&self.paths.sdk_root)?;
        validate_explicit_path(native_objects)?;

        let arguments = vec![
            OsString::from("--redefine-sym"),
            OsString::from("__startup_entry=ami_sdk_startup_entry"),
            self.paths.sdk_root.join("lib/startup.o").into_os_string(),
            native_objects.join("startup.o").into_os_string(),
        ];
        Ok(CommandRecipe {
            program: self.paths.toolchain_root.join(match self.compiler {
                NativeCompiler::Llvm => "bin/llvm-objcopy".to_owned(),
                NativeCompiler::Gnu => self.arch.gnu_tool("objcopy"),
            }),
            arguments,
        })
    }

    /// Describe the frozen collector command around caller-selected linker
    /// inputs and output paths. Linker inputs are preserved byte-for-byte.
    pub fn collector_spec_for_cargo(
        &self,
        native_objects: &Path,
        link_inputs: &[OsString],
        output: &Path,
        map: &Path,
    ) -> Result<CommandRecipe> {
        self.validate_combination()?;
        validate_explicit_path(&self.paths.sdk_root)?;
        validate_explicit_path(&self.paths.toolchain_root)?;
        validate_explicit_path(&self.paths.collector)?;
        validate_explicit_path(native_objects)?;
        validate_explicit_path(output)?;
        validate_explicit_path(map)?;

        let mut arguments = vec![
            prefixed_path("--sysroot=", &self.paths.sdk_root, ""),
            OsString::from("-m"),
            OsString::from(self.arch.emulation()),
            OsString::from("-Map"),
            map.as_os_str().to_os_string(),
            OsString::from("-o"),
            output.as_os_str().to_os_string(),
        ];
        arguments.extend([
            native_objects.join("entry.o").into_os_string(),
            native_objects.join("startup.o").into_os_string(),
            native_objects.join("sdk.o").into_os_string(),
            native_objects.join("layout.o").into_os_string(),
        ]);
        // GNU BFD discards the zero-sized marker. The collector supplies
        // __eh_frame_start for GNU at the beginning of the merged frame table.
        if self.compiler == NativeCompiler::Llvm {
            arguments.push(native_objects.join("eh-frame-start.o").into_os_string());
        }
        if self.testing {
            arguments.push(native_objects.join("bind.o").into_os_string());
        }
        arguments.extend(link_inputs.iter().cloned());
        arguments.push(prefixed_path("-L", &self.paths.sdk_root.join("lib"), ""));
        arguments.push(OsString::from("--start-group"));
        let libraries: &[&str] = match self.abi {
            ArosAbi::Abi1 => &[
                "-lmui",
                "-lamiga",
                "-larossupport",
                "-lstdcio",
                "-lstdc",
                "-lposixc",
                "-ldos",
                "-lexec",
                "-lautoinit",
                "-llibinit",
                "-lutility",
                "-laros",
                "-ldebug",
            ],
            ArosAbi::Abi11 => &[
                "-lmui",
                "-larossupport",
                "-lamiga",
                "-lm",
                "-lstdlib",
                "-lcrtprog",
                "-lcrt",
                "-lcodesets",
                "-lkeymap",
                "-lexpansion",
                "-lcommodities",
                "-ldiskfont",
                "-lasl",
                "-lmuimaster",
                "-ldatatypes",
                "-lcybergraphics",
                "-lworkbench",
                "-licon",
                "-lintuition",
                "-lgadtools",
                "-llayers",
                "-laros",
                "-lpartition",
                "-liffparse",
                "-lgraphics",
                "-llocale",
                "-ldos",
                "-lutility",
                "-lexec",
                "-lautoinit",
                "-llibinit",
            ],
        };
        arguments.extend(libraries.iter().copied().map(OsString::from));
        let end_group = OsString::from("--end-group");
        let toolchain = &self.paths.toolchain_root;
        match self.compiler {
            NativeCompiler::Llvm => arguments.extend([
                end_group,
                toolchain
                    .join(CLANG_RESOURCE_DIR)
                    .join("lib/aros/libclang_rt.builtins-x86_64.a")
                    .into_os_string(),
            ]),
            NativeCompiler::Gnu => arguments.extend([
                toolchain
                    .join(self.arch.gnu_runtime_archive())
                    .into_os_string(),
                end_group,
            ]),
        }

        Ok(CommandRecipe {
            program: self.paths.collector.clone(),
            arguments,
        })
    }

    /// Describe the relocatable link that follows the collector. With
    /// `native/restart.ld` as `script` it puts all variables of the program in
    /// `.data` and `.bss`, so that `entry.o` can set them back when a resident
    /// program starts again.
    pub fn variables_spec_for_paths(
        &self,
        script: &Path,
        input: &Path,
        output: &Path,
    ) -> Result<CommandRecipe> {
        self.validate_combination()?;
        validate_explicit_path(&self.paths.toolchain_root)?;
        validate_explicit_path(script)?;
        validate_explicit_path(input)?;
        validate_explicit_path(output)?;
        if self.compiler == NativeCompiler::Llvm {
            return Err(Refusal::new(
                "the variables of a program are collected with the GNU linker",
            ));
        }
        Ok(CommandRecipe {
            program: self.paths.toolchain_root.join(self.arch.gnu_tool("ld")),
            arguments: vec![
                OsString::from("-r"),
                OsString::from("-m"),
                OsString::from(self.arch.emulation()),
                OsString::from("-T"),
                script.as_os_str().to_os_string(),
                OsString::from("-o"),
                output.as_os_str().to_os_string(),
                input.as_os_str().to_os_string(),
            ],
        })
    }

    /// Describe the frozen strip command with explicit input and output paths.
    /// Both paths are checked lexically and need not exist.
    pub fn strip_spec_for_paths(&self, input: &Path, output: &Path) -> Result<CommandRecipe> {
        self.validate_combination()?;
        validate_explicit_path(&self.paths.toolchain_root)?;
        validate_explicit_path(input)?;
        validate_explicit_path(output)?;

        Ok(CommandRecipe {
            program: self.paths.toolchain_root.join(match self.compiler {
                NativeCompiler::Llvm => "bin/llvm-strip".to_owned(),
                NativeCompiler::Gnu => self.arch.gnu_tool("strip"),
            }),
            arguments: vec![
                OsString::from("--strip-unneeded"),
                OsString::from("--keep-symbol=__startup_entry"),
                OsString::from("-o"),
                output.as_os_str().to_os_string(),
                input.as_os_str().to_os_string(),
            ],
        })
    }
}

fn prefixed_path(prefix: &str, path: &Path, suffix: &str) -> OsString {
    let mut argument = OsString::from(prefix);
    argument.push(path.as_os_str());
    argument.push(suffix);
    argument
}

fn validate_explicit_path(path: &Path) -> Result<()> {
    let components_are_normal = path
        .components()
        .all(|component| matches!(component, Component::RootDir | Component::Normal(_)));
    #[cfg(unix)]
    let spelling_is_normal = {
        let bytes = path.as_os_str().as_encoded_bytes();
        bytes.first() == Some(&b'/')
            && !bytes.windows(2).any(|pair| pair == b"//")
            && !bytes
                .split(|byte| *byte == b'/')
                .skip(1)
                .any(|component| component.is_empty() || component == b"." || component == b"..")
    };
    #[cfg(not(unix))]
    let spelling_is_normal = components_are_normal;

    if !path.is_absolute()
        || path.file_name().is_none()
        || !components_are_normal
        || !spelling_is_normal
    {
        return Err(Refusal::new(
            "explicit native path must be absolute, normalized, and non-root",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsStr;

    #[test]
    fn clang_resource_dir_follows_the_pinned_compiler() {
        let manifest: serde_json::Value =
            serde_json::from_str(include_str!("../../../../release/aros-toolchains.json")).unwrap();
        if manifest["status"] == "PINNED" && manifest["compiler"]["family"] == "llvm" {
            let version = manifest["compiler"]["version"].as_str().unwrap();
            let major = version.split('.').next().unwrap();
            assert_eq!(CLANG_RESOURCE_DIR, format!("lib/clang/{major}"));
        }
        if manifest["compiler"]["family"] == "gnu" {
            let version = manifest["compiler"]["version"].as_str().unwrap();
            assert_eq!(GNU_VERSION, version);
        }
    }

    fn recipe(testing: bool) -> NativeBuildRecipe {
        NativeBuildRecipe {
            paths: NativeRecipePaths {
                source_root: PathBuf::from("/source tree"),
                toolchain_root: PathBuf::from("/target tools"),
                sdk_root: PathBuf::from("/sdk root"),
                collector: PathBuf::from("/collector tools/bin/collect-aros"),
            },
            arch: TargetArch::X86_64,
            abi: ArosAbi::Abi1,
            compiler: NativeCompiler::Llvm,
            testing,
        }
    }

    fn strings(values: &[OsString]) -> Vec<String> {
        values
            .iter()
            .map(|value| value.to_str().expect("test arguments are UTF-8").to_owned())
            .collect()
    }

    #[test]
    fn c_recipes_keep_source_names_flags_and_testing_bind_order() {
        let objects = Path::new("/Cargo native output/objects");
        let production = recipe(false);
        let entry = production
            .c_compile_spec_into(CSourceUnit::Entry, objects)
            .unwrap();
        assert_eq!(entry.program, Path::new("/target tools/bin/clang"));
        assert_eq!(
            strings(&entry.arguments),
            [
                "--target=x86_64-unknown-aros",
                "-D__AROS__=1",
                "-D__AROS_VERSION__=1",
                "-DAMIGA=1",
                "-D_AMIGA=1",
                "-ffreestanding",
                "-fno-stack-protector",
                "-mno-red-zone",
                "-mcmodel=large",
                "-O2",
                "-g0",
                "-fno-ident",
                "-std=gnu11",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-ffile-prefix-map=/source tree=/ami-rust",
                "-I/sdk root/include/aros/stdc",
                "-I/sdk root/include",
                "-c",
                "/source tree/native/entry.c",
                "-o",
                "/Cargo native output/objects/entry.o",
            ]
        );

        let sources = [
            (CSourceUnit::Entry, "native/entry.c", "entry.o"),
            (CSourceUnit::Sdk, "native/sdk.c", "sdk.o"),
            (CSourceUnit::Layout, "native/layout.c", "layout.o"),
            (
                CSourceUnit::BindDiagnostics,
                "tests/measurement/ami_test_bind_diagnostics.c",
                "bind.o",
            ),
        ];
        for (unit, source, output) in sources {
            if unit == CSourceUnit::BindDiagnostics {
                assert!(production.c_compile_spec_into(unit, objects).is_err());
                continue;
            }
            let command = production.c_compile_spec_into(unit, objects).unwrap();
            let expected_source = OsString::from(format!("/source tree/{source}"));
            let expected_output = OsString::from(format!("/Cargo native output/objects/{output}"));
            assert_eq!(
                command.arguments[command.arguments.len() - 3],
                expected_source
            );
            assert_eq!(command.arguments.last(), Some(&expected_output));
        }

        let testing = recipe(true);
        let bind = testing
            .c_compile_spec_into(CSourceUnit::BindDiagnostics, objects)
            .unwrap();
        assert_eq!(bind.arguments[19], OsStr::new("-DAMI_SDK_TESTING=1"));
        assert_eq!(bind.arguments[20], OsStr::new("-c"));
        assert_eq!(
            bind.arguments[21],
            OsStr::new("/source tree/tests/measurement/ami_test_bind_diagnostics.c")
        );
        assert_eq!(
            bind.arguments[23],
            OsStr::new("/Cargo native output/objects/bind.o")
        );
    }

    #[test]
    fn startup_collector_and_strip_recipes_preserve_argument_order() {
        let production = recipe(false);
        let objects = Path::new("/Cargo native output/objects");
        let startup = production.startup_spec_into(objects).unwrap();
        assert_eq!(startup.program, Path::new("/target tools/bin/llvm-objcopy"));
        assert_eq!(
            strings(&startup.arguments),
            [
                "--redefine-sym",
                "__startup_entry=ami_sdk_startup_entry",
                "/sdk root/lib/startup.o",
                "/Cargo native output/objects/startup.o",
            ]
        );

        let inputs = [OsString::from("/Cargo Rust output/lib application.a")];
        let output = Path::new("/Cargo native output/AMIRUST.unstripped");
        let map = Path::new("/Cargo native output/AMIRUST.map");
        let collector = production
            .collector_spec_for_cargo(objects, &inputs, output, map)
            .unwrap();
        assert_eq!(
            collector.program,
            Path::new("/collector tools/bin/collect-aros")
        );
        assert_eq!(
            strings(&collector.arguments),
            [
                "--sysroot=/sdk root",
                "-m",
                "elf_x86_64",
                "-Map",
                "/Cargo native output/AMIRUST.map",
                "-o",
                "/Cargo native output/AMIRUST.unstripped",
                "/Cargo native output/objects/entry.o",
                "/Cargo native output/objects/startup.o",
                "/Cargo native output/objects/sdk.o",
                "/Cargo native output/objects/layout.o",
                "/Cargo native output/objects/eh-frame-start.o",
                "/Cargo Rust output/lib application.a",
                "-L/sdk root/lib",
                "--start-group",
                "-lmui",
                "-lamiga",
                "-larossupport",
                "-lstdcio",
                "-lstdc",
                "-lposixc",
                "-ldos",
                "-lexec",
                "-lautoinit",
                "-llibinit",
                "-lutility",
                "-laros",
                "-ldebug",
                "--end-group",
                "/target tools/lib/clang/11.0.0/lib/aros/libclang_rt.builtins-x86_64.a",
            ]
        );

        let testing = recipe(true);
        let testing_collector = testing
            .collector_spec_for_cargo(objects, &inputs, output, map)
            .unwrap();
        assert_eq!(
            testing_collector.arguments[12],
            OsStr::new("/Cargo native output/objects/bind.o")
        );
        assert_eq!(testing_collector.arguments[13], inputs[0]);

        let input = Path::new("/Cargo native output/AMIRUST.unstripped");
        let stripped = Path::new("/Cargo native output/AMIRUST.stripped");
        let strip = production.strip_spec_for_paths(input, stripped).unwrap();
        assert_eq!(strip.program, Path::new("/target tools/bin/llvm-strip"));
        assert_eq!(
            strings(&strip.arguments),
            [
                "--strip-unneeded",
                "--keep-symbol=__startup_entry",
                "-o",
                "/Cargo native output/AMIRUST.stripped",
                "/Cargo native output/AMIRUST.unstripped",
            ]
        );
    }

    #[test]
    fn gnu_abi1_uses_cross_tools_and_groups_libgcc_with_sdk_libraries() {
        let objects = Path::new("/objects");
        let output = Path::new("/output/AMIRUST");
        let map = Path::new("/output/AMIRUST.map");
        let mut gnu = recipe(false);
        gnu.compiler = NativeCompiler::Gnu;
        let compile = gnu
            .c_compile_spec_into(CSourceUnit::Entry, objects)
            .unwrap();
        assert_eq!(compile.program, Path::new("/target tools/x86_64-aros-gcc"));
        assert_eq!(compile.arguments[0], OsStr::new("--sysroot=/sdk root"));
        assert_eq!(
            c_source_units(gnu.testing, gnu.compiler),
            [CSourceUnit::Entry, CSourceUnit::Sdk, CSourceUnit::Layout]
        );
        assert!(
            gnu.c_compile_spec_into(CSourceUnit::EhFrameStart, objects)
                .is_err()
        );
        let startup = gnu.startup_spec_into(objects).unwrap();
        assert_eq!(
            startup.program,
            Path::new("/target tools/x86_64-aros-objcopy")
        );
        assert_eq!(
            startup.arguments[1],
            OsStr::new("__startup_entry=ami_sdk_startup_entry")
        );
        let link = gnu
            .collector_spec_for_cargo(objects, &[], output, map)
            .unwrap();
        assert!(
            !link
                .arguments
                .iter()
                .any(|arg| arg == "/objects/eh-frame-start.o")
        );
        assert_eq!(
            strings(&link.arguments[link.arguments.len() - 3..]),
            [
                "-ldebug",
                "/target tools/lib/gcc/x86_64-aros/16.2.0/libgcc.a",
                "--end-group"
            ]
        );
        let strip = gnu
            .strip_spec_for_paths(output, Path::new("/output/AMIRUST.stripped"))
            .unwrap();
        assert_eq!(strip.program, Path::new("/target tools/x86_64-aros-strip"));
        let variables = gnu
            .variables_spec_for_paths(Path::new("/output/restart.ld"), output, map)
            .unwrap();
        assert_eq!(variables.program, Path::new("/target tools/x86_64-aros-ld"));
        assert_eq!(
            strings(&variables.arguments),
            [
                "-r",
                "-m",
                "elf_x86_64",
                "-T",
                "/output/restart.ld",
                "-o",
                "/output/AMIRUST.map",
                "/output/AMIRUST",
            ]
        );

        let fixed = OsString::from("-ffixed-r12");
        assert!(!compile.arguments.contains(&fixed));
        gnu.abi = ArosAbi::Abi11;
        let compile = gnu.c_compile_spec_into(CSourceUnit::Sdk, objects).unwrap();
        assert!(compile.arguments.contains(&fixed));
        gnu.compiler = NativeCompiler::Llvm;
        let compile = gnu.c_compile_spec_into(CSourceUnit::Sdk, objects).unwrap();
        assert!(!compile.arguments.contains(&fixed));
    }

    #[test]
    fn aarch64_uses_its_own_gnu_tools_and_only_abi1() {
        let objects = Path::new("/objects");
        let output = Path::new("/output/AMIRUST");
        let map = Path::new("/output/AMIRUST.map");
        let mut arm = recipe(false);
        arm.arch = TargetArch::Aarch64;
        arm.compiler = NativeCompiler::Gnu;
        let compile = arm.c_compile_spec_into(CSourceUnit::Sdk, objects).unwrap();
        assert_eq!(compile.program, Path::new("/target tools/aarch64-aros-gcc"));
        assert!(!compile.arguments.contains(&OsString::from("-mno-red-zone")));
        assert!(
            compile
                .arguments
                .contains(&OsString::from("-mcmodel=large"))
        );
        assert_eq!(
            arm.startup_spec_into(objects).unwrap().program,
            Path::new("/target tools/aarch64-aros-objcopy")
        );
        let link = arm
            .collector_spec_for_cargo(objects, &[], output, map)
            .unwrap();
        assert_eq!(strings(&link.arguments[1..3]), ["-m", "aarch64elf_aros"]);
        assert!(link.arguments.contains(&OsString::from(
            "/target tools/lib/gcc/aarch64-aros/16.2.0/libgcc.a"
        )));
        assert_eq!(
            arm.strip_spec_for_paths(output, map).unwrap().program,
            Path::new("/target tools/aarch64-aros-strip")
        );

        let abi11 = NativeBuildRecipe {
            abi: ArosAbi::Abi11,
            ..arm.clone()
        };
        let llvm = NativeBuildRecipe {
            compiler: NativeCompiler::Llvm,
            ..arm
        };
        for refused in [abi11, llvm] {
            assert!(
                refused
                    .c_compile_spec_into(CSourceUnit::Sdk, objects)
                    .is_err()
            );
            assert!(refused.startup_spec_into(objects).is_err());
            assert!(
                refused
                    .collector_spec_for_cargo(objects, &[], output, map)
                    .is_err()
            );
            assert!(refused.strip_spec_for_paths(output, map).is_err());
        }
    }

    #[cfg(unix)]
    #[test]
    fn collector_preserves_non_utf8_link_argument_bytes() {
        use std::os::unix::ffi::{OsStrExt, OsStringExt};

        let opaque = OsString::from_vec(vec![b'/', b'l', b'i', b'b', 0xff, b'.', b'a']);
        let command = recipe(false)
            .collector_spec_for_cargo(
                Path::new("/objects"),
                std::slice::from_ref(&opaque),
                Path::new("/output/AMIRUST.unstripped"),
                Path::new("/output/AMIRUST.map"),
            )
            .unwrap();
        assert_eq!(
            command.arguments[12].as_os_str().as_bytes(),
            opaque.as_bytes()
        );
    }

    #[test]
    fn explicit_paths_must_be_absolute_normalized_and_non_root() {
        let good_objects = Path::new("/native output/objects");
        let recipe = recipe(false);
        let input = Path::new("/native output/AMIRUST.unstripped");
        let output = Path::new("/native output/AMIRUST.stripped");
        let map = Path::new("/native output/AMIRUST.map");

        for bad in [
            Path::new("relative/objects"),
            Path::new("/"),
            Path::new("/native/../objects"),
            Path::new("/native/./objects"),
            Path::new("/native//objects"),
            Path::new("/native/objects/"),
        ] {
            assert!(recipe.startup_spec_into(bad).is_err(), "accepted {bad:?}");
            assert!(
                recipe.c_compile_spec_into(CSourceUnit::Entry, bad).is_err(),
                "accepted {bad:?}"
            );
            assert!(
                recipe
                    .collector_spec_for_cargo(bad, &[], output, map)
                    .is_err(),
                "accepted {bad:?}"
            );
            assert!(recipe.strip_spec_for_paths(bad, output).is_err());
        }

        assert!(
            recipe
                .collector_spec_for_cargo(good_objects, &[], Path::new("/"), map)
                .is_err()
        );
        assert!(
            recipe
                .collector_spec_for_cargo(good_objects, &[], input, Path::new("relative/map"))
                .is_err()
        );
        assert!(
            recipe
                .strip_spec_for_paths(input, Path::new("/native//stripped"))
                .is_err()
        );
    }
}
