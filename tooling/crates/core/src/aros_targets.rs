//! The AROS targets of every toolchain and the components each one links with.
//!
//! One row per target, in the order in which the producer builds them. The
//! x86-64 rows keep the paths of the first releases. AArch64 has a compiler
//! and a C SDK of its own next to them, because GCC finds its programs
//! relative to the directory of its driver.

/// One target of the composed toolchain.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ArosTarget {
    /// Rust target name.
    pub name: &'static str,
    /// ABI as the production contract names it.
    pub abi: &'static str,
    /// Production-contract role of the target specification.
    pub specification_role: &'static str,
    /// Production-contract role of the target pin.
    pub definition_role: &'static str,
    /// `e_machine` of the ELF objects of the target.
    pub elf_machine: u16,
    /// Directory of the C compiler below the toolchain root.
    pub compiler_prefix: &'static str,
    /// Directory of the C SDK below the toolchain root.
    pub csdk_prefix: &'static str,
}

/// Directory of the compiler for x86-64 AROS.
pub const X86_64_COMPILER_PREFIX: &str = "libexec/aros/gnu";
/// Directory of the compiler for AArch64 AROS.
pub const AARCH64_COMPILER_PREFIX: &str = "libexec/aros/gnu-aarch64";
/// Directory of the C SDK for x86-64 AROS ABI-v1.
pub const ABI1_CSDK_PREFIX: &str = "lib/aros/c-sdk";
/// Directory of the C SDK for x86-64 AROS ABI-v11.
pub const ABI11_CSDK_PREFIX: &str = "lib/aros/c-sdk-abi11";
/// Directory of the C SDK for AArch64 AROS ABI-v1.
pub const AARCH64_CSDK_PREFIX: &str = "lib/aros/c-sdk-aarch64";

/// Every target of the toolchain.
pub const AROS_TARGETS: [ArosTarget; 3] = [
    ArosTarget {
        name: "x86_64-unknown-aros-abi1",
        abi: "AROS ABI-v1",
        specification_role: "target-specification-abi1",
        definition_role: "target-definition-abi1",
        elf_machine: 62,
        compiler_prefix: X86_64_COMPILER_PREFIX,
        csdk_prefix: ABI1_CSDK_PREFIX,
    },
    ArosTarget {
        name: "x86_64-unknown-aros-abi11",
        abi: "AROS ABI-v11",
        specification_role: "target-specification-abi11",
        definition_role: "target-definition-abi11",
        elf_machine: 62,
        compiler_prefix: X86_64_COMPILER_PREFIX,
        csdk_prefix: ABI11_CSDK_PREFIX,
    },
    ArosTarget {
        name: "aarch64-unknown-aros-abi1",
        abi: "AROS ABI-v1",
        specification_role: "target-specification-aarch64-abi1",
        definition_role: "target-definition-aarch64-abi1",
        elf_machine: 183,
        compiler_prefix: AARCH64_COMPILER_PREFIX,
        csdk_prefix: AARCH64_CSDK_PREFIX,
    },
];

/// Names of every target, in producer order.
pub const AROS_TARGET_NAMES: [&str; AROS_TARGETS.len()] = {
    let mut names = [""; AROS_TARGETS.len()];
    let mut index = 0;
    while index < names.len() {
        names[index] = AROS_TARGETS[index].name;
        index += 1;
    }
    names
};

/// The row of `name`, or `None` for a target that no toolchain contains.
pub fn aros_target(name: &str) -> Option<&'static ArosTarget> {
    AROS_TARGETS.iter().find(|target| target.name == name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn rows_are_distinct_and_x86_64_keeps_its_paths() {
        for field in [
            |target: &ArosTarget| target.name,
            |target: &ArosTarget| target.specification_role,
            |target: &ArosTarget| target.definition_role,
            |target: &ArosTarget| target.csdk_prefix,
        ] {
            assert_eq!(
                AROS_TARGETS
                    .iter()
                    .map(field)
                    .collect::<BTreeSet<_>>()
                    .len(),
                AROS_TARGETS.len()
            );
        }
        let abi1 = aros_target("x86_64-unknown-aros-abi1").unwrap();
        assert_eq!(abi1.compiler_prefix, "libexec/aros/gnu");
        assert_eq!(abi1.csdk_prefix, "lib/aros/c-sdk");
        let abi11 = aros_target("x86_64-unknown-aros-abi11").unwrap();
        assert_eq!(abi11.compiler_prefix, "libexec/aros/gnu");
        assert_eq!(abi11.csdk_prefix, "lib/aros/c-sdk-abi11");
        assert_eq!(
            AROS_TARGET_NAMES,
            [
                "x86_64-unknown-aros-abi1",
                "x86_64-unknown-aros-abi11",
                "aarch64-unknown-aros-abi1"
            ]
        );
    }

    #[test]
    fn unknown_targets_have_no_row() {
        for name in [
            "",
            "x86_64-aros",
            "aarch64-unknown-aros-abi11",
            "aarch64-unknown-aros",
        ] {
            assert!(aros_target(name).is_none(), "{name}");
        }
    }
}
