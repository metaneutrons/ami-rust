# Changelog

All notable changes to ami-rust will be documented here.

## [0.6.0](https://github.com/metaneutrons/ami-rust/compare/v0.5.0...v0.6.0) (2026-12-31)


### Features

* **aros:** run on a stack of 128 KiB of its own and change file attributes ([#207](https://github.com/metaneutrons/ami-rust/issues/207)) ([0e9ad74](https://github.com/metaneutrons/ami-rust/commit/0e9ad741e66f2f5f28426b5e59a41a87ac0183ad))


### Bug Fixes

* **std:** correct the defects found in the review of the std patch ([#206](https://github.com/metaneutrons/ami-rust/issues/206)) ([96dcbe8](https://github.com/metaneutrons/ami-rust/commit/96dcbe8d8bc916c329a9eeb32d287855c7f467dc))

## [0.5.0](https://github.com/metaneutrons/ami-rust/compare/v0.4.0...v0.5.0) (2026-12-30)


### Features

* ARexx ports and Commodities brokers ([#193](https://github.com/metaneutrons/ami-rust/issues/193)) ([c5e3714](https://github.com/metaneutrons/ami-rust/commit/c5e3714ee9edbf3e356df3ada867dd28b4d5890b))
* **aros:** watch files and manage assigns ([#196](https://github.com/metaneutrons/ami-rust/issues/196)) ([12f8bb6](https://github.com/metaneutrons/ami-rust/commit/12f8bb6de201f54cf3be002edf98c3833c3ec681))
* **clipboard:** aros-clipboard for text and whole clips ([#191](https://github.com/metaneutrons/ami-rust/issues/191)) ([d184aed](https://github.com/metaneutrons/ami-rust/commit/d184aed67d715654661bd1c7c1ee39a73b75bd02))
* **graphics:** pixel buffers, colors and fonts ([#192](https://github.com/metaneutrons/ami-rust/issues/192)) ([b2c74a7](https://github.com/metaneutrons/ami-rust/commit/b2c74a7e7053aac28a1316d10ca6a1fbb6b5ebfd))
* load pictures, sounds and texts through datatypes ([#195](https://github.com/metaneutrons/ami-rust/issues/195)) ([285fdb5](https://github.com/metaneutrons/ami-rust/commit/285fdb59456cd7340f4f157624094acf0a916b19))
* **release:** pin aros-toolchains v0.4.0 ([#189](https://github.com/metaneutrons/ami-rust/issues/189)) ([f857689](https://github.com/metaneutrons/ami-rust/commit/f857689735babbf359eacfdd06a239aa5a7a629e))
* sound output through ahi.device ([#194](https://github.com/metaneutrons/ami-rust/issues/194)) ([1aa895d](https://github.com/metaneutrons/ami-rust/commit/1aa895dd7e2f78cc5911556b8b5117bc07038ba4))
* **std:** share sockets between threads and end waits with the program ([#190](https://github.com/metaneutrons/ami-rust/issues/190)) ([f143dec](https://github.com/metaneutrons/ami-rust/commit/f143decd5cf32c0beb776c03b416f6da49b84d19))
* **std:** support AArch64 ABI-v1 in the source tree ([#188](https://github.com/metaneutrons/ami-rust/issues/188)) ([b2c83fa](https://github.com/metaneutrons/ami-rust/commit/b2c83fa02043a02edc1ed917d88f90d7535b9991))
* **toolchain:** build AArch64 into every toolchain ([#200](https://github.com/metaneutrons/ami-rust/issues/200)) ([a4f30a1](https://github.com/metaneutrons/ami-rust/commit/a4f30a14c9765d5ef5a7435a5b9720d5bd8ff5a2))


### Bug Fixes

* **tests:** remove the file that the env mode leaves in RAM ([#199](https://github.com/metaneutrons/ami-rust/issues/199)) ([96fdf3d](https://github.com/metaneutrons/ami-rust/commit/96fdf3d0ce6217f832440a6a6c780ee17478699a))
* **website:** update packages with known vulnerabilities ([#198](https://github.com/metaneutrons/ami-rust/issues/198)) ([23f0402](https://github.com/metaneutrons/ami-rust/commit/23f0402cef01429b116491c9b9ad186062d8e7c2))

## [0.4.0](https://github.com/metaneutrons/ami-rust/compare/v0.3.0...v0.4.0) (2026-12-28)


### Features

* **std:** build std programs without restricted_std ([#179](https://github.com/metaneutrons/ami-rust/issues/179)) ([5200364](https://github.com/metaneutrons/ami-rust/commit/5200364cb7f247b94041f6cd09dd641277af8ad5))


### Bug Fixes

* **std:** free the table of task storage slots when a program ends ([#175](https://github.com/metaneutrons/ami-rust/issues/175)) ([4c6cc6f](https://github.com/metaneutrons/ami-rust/commit/4c6cc6f92c3b22ff12a1dc9cb885da31799e9150))
* **std:** raise the allocation limit to 64 GiB ([#178](https://github.com/metaneutrons/ami-rust/issues/178)) ([68841f2](https://github.com/metaneutrons/ami-rust/commit/68841f22b96f4417a1d13f23f7de53bd936462a3))

## [0.3.0](https://github.com/metaneutrons/ami-rust/compare/v0.2.0...v0.3.0) (2026-12-23)


### ⚠ BREAKING CHANGES

* **release:** pin aros-toolchains v0.2.0 with GCC ([#160](https://github.com/metaneutrons/ami-rust/issues/160))
* **release:** take ABI-v1 compilers and C SDK from aros-toolchains ([#155](https://github.com/metaneutrons/ami-rust/issues/155))

### Features

* **docs:** correct a published release's documentation from a documentation-only branch ([#109](https://github.com/metaneutrons/ami-rust/issues/109)) ([b2cb003](https://github.com/metaneutrons/ami-rust/commit/b2cb003668654c86b91fbfb447e10836fbc3ba22))
* **native-build:** add the GNU link recipe for ABI-v1 ([#159](https://github.com/metaneutrons/ami-rust/issues/159)) ([dfef610](https://github.com/metaneutrons/ami-rust/commit/dfef61007ec41a5713b17bf90c8905abbce331fe))
* **release:** pin aros-toolchains v0.2.0 with GCC ([#160](https://github.com/metaneutrons/ami-rust/issues/160)) ([59db0c2](https://github.com/metaneutrons/ami-rust/commit/59db0c233418b96643ea26b7eb8e91c81cfe9597))
* **release:** pin GNU compilers from aros-toolchains first, LLVM later ([#157](https://github.com/metaneutrons/ami-rust/issues/157)) ([2a7e9bd](https://github.com/metaneutrons/ami-rust/commit/2a7e9bd9bba3c27da9044b0959f4c1d3c9206a2e))
* **release:** ship the source of the ABI-v11 C SDK ([#169](https://github.com/metaneutrons/ami-rust/issues/169)) ([0d8be07](https://github.com/metaneutrons/ami-rust/commit/0d8be077ed4d8218bdef1b57eb52a62d6094cad6))
* **release:** take ABI-v1 compilers and C SDK from aros-toolchains ([#155](https://github.com/metaneutrons/ami-rust/issues/155)) ([d4a201e](https://github.com/metaneutrons/ami-rust/commit/d4a201ea670174522c506c334c3aecba4e0d9146))
* **std:** AROS paths and the current directory ([#127](https://github.com/metaneutrons/ami-rust/issues/127)) ([3fe4d87](https://github.com/metaneutrons/ami-rust/commit/3fe4d8705f380026744e2529c09229edf4eec8f8))
* **std:** files on AROS (open, read, write, seek, remove) ([#123](https://github.com/metaneutrons/ami-rust/issues/123)) ([67c51e7](https://github.com/metaneutrons/ami-rust/commit/67c51e7691d5b5c2ea27ae95368b8afc8e3087c1))
* **std:** let a program turn DOS requesters on and off ([#126](https://github.com/metaneutrons/ami-rust/issues/126)) ([f189107](https://github.com/metaneutrons/ami-rust/commit/f18910751322fb65c29651a39b6da47c4c9b676c))
* **std:** metadata, permissions and directories on AROS ([#125](https://github.com/metaneutrons/ami-rust/issues/125)) ([c8d7f1c](https://github.com/metaneutrons/ami-rust/commit/c8d7f1c3fd1e3b3788539b830a6cac483ab207cb))
* **std:** process::Command on AROS ([#141](https://github.com/metaneutrons/ami-rust/issues/141)) ([428ef46](https://github.com/metaneutrons/ami-rust/commit/428ef4693c9b3964092068074447453ad8698821))
* **std:** rename, canonicalize and file dates on AROS ([#128](https://github.com/metaneutrons/ami-rust/issues/128)) ([3c0731d](https://github.com/metaneutrons/ami-rust/commit/3c0731d71a88df2bc789e0d473d4e2b67ac8e70a))
* **std:** std builds and links on both ABIs ([#78](https://github.com/metaneutrons/ami-rust/issues/78)) ([5fd572b](https://github.com/metaneutrons/ami-rust/commit/5fd572b2bf4071e1ee6d29b1b4940adc8220177a))
* **std:** start a fn main program, clean exit, abort and panic, stdio, args and environment ([#116](https://github.com/metaneutrons/ami-rust/issues/116)) ([3d42bf3](https://github.com/metaneutrons/ami-rust/commit/3d42bf30e18bd8c82a031a32fa2003ebad162958))
* **std:** time and sleep ([#120](https://github.com/metaneutrons/ami-rust/issues/120)) ([0383436](https://github.com/metaneutrons/ami-rust/commit/03834365f0177d1b0bf8777e49804b7c0b86de8c))
* **std:** random numbers ([#121](https://github.com/metaneutrons/ami-rust/issues/121)) ([86c966a](https://github.com/metaneutrons/ami-rust/commit/86c966ae2f066eb5466c78335443ecec77883560))
* **std:** std::net on AROS over bsdsocket.library ([#143](https://github.com/metaneutrons/ami-rust/issues/143)) ([de02899](https://github.com/metaneutrons/ami-rust/commit/de02899b4d81b22f0815755b72873d0c819e7955))
* **std:** the std examples build with plain cargo against a toolchain that ships std ([#136](https://github.com/metaneutrons/ami-rust/issues/136)) ([f9f2c9d](https://github.com/metaneutrons/ami-rust/commit/f9f2c9d4b88bc80fb64cc29ddd84bb55acf24aa1))
* **std:** the toolchain producer builds std and panic_abort from the patched, pinned source ([#135](https://github.com/metaneutrons/ami-rust/issues/135)) ([053d6ba](https://github.com/metaneutrons/ami-rust/commit/053d6ba496beb22cc7617c48b4c272feec310980))
* **std:** threads on AROS ([#130](https://github.com/metaneutrons/ami-rust/issues/130)) ([34c5d49](https://github.com/metaneutrons/ami-rust/commit/34c5d4947df77cf5f42ce7b10675b86f814443bc))
* **tests:** register programs that are in development, with an owning issue ([#114](https://github.com/metaneutrons/ami-rust/issues/114)) ([78dca01](https://github.com/metaneutrons/ami-rust/commit/78dca01a57b5eb0205d7977187b802e324aa6712))


### Bug Fixes

* **native-build:** find the running task with FindTask(NULL) ([#154](https://github.com/metaneutrons/ami-rust/issues/154)) ([adabe24](https://github.com/metaneutrons/ami-rust/commit/adabe2434551d93f3f523a79f04229696c8ae959))
* **release:** mark the merged release proposal as tagged after publication ([#107](https://github.com/metaneutrons/ami-rust/issues/107)) ([1904844](https://github.com/metaneutrons/ami-rust/commit/1904844794c018f6662af21bbbf434099c6482f9))
* **tests:** run the native matrix on the upstream ABI-v1 image ([#165](https://github.com/metaneutrons/ami-rust/issues/165)) ([35b641f](https://github.com/metaneutrons/ami-rust/commit/35b641fd528baf5a08bf7714e843f382947708d3))

## [0.2.0](https://github.com/metaneutrons/ami-rust/compare/v0.1.0...v0.2.0) (2026-11-04)


### Features

* **aros:** 64-bit file sizes and positions through dos64.library ([#83](https://github.com/metaneutrons/ami-rust/issues/83)) ([573effc](https://github.com/metaneutrons/ami-rust/commit/573effce38c940c082222ab9a22477e16b799985))
* **aros:** directories, variables, current directory and argument templates ([#79](https://github.com/metaneutrons/ami-rust/issues/79)) ([f55e039](https://github.com/metaneutrons/ami-rust/commit/f55e039ac5773a2bea03124099909589f560cfde))
* **aros:** grow registries on demand and add devices and I/O requests ([#77](https://github.com/metaneutrons/ami-rust/issues/77)) ([8daf0ea](https://github.com/metaneutrons/ami-rust/commit/8daf0eac02d820a75f3012bef151c8b85423afe8))
* **asl:** aros-asl file requester returning owned paths ([#87](https://github.com/metaneutrons/ami-rust/issues/87)) ([bef7cde](https://github.com/metaneutrons/ami-rust/commit/bef7cde2d9378ffac77cc975ee6133d071f84e89))
* **build:** explain refusals and accept the sccache wrapper ([#47](https://github.com/metaneutrons/ami-rust/issues/47)) ([d79cbc8](https://github.com/metaneutrons/ami-rust/commit/d79cbc8423c13c4e4eb72a82e347225d3d8ad5b5))
* **docs:** build each release's documentation from its tag ([#51](https://github.com/metaneutrons/ami-rust/issues/51)) ([afdd270](https://github.com/metaneutrons/ami-rust/commit/afdd2707ff768b0ed087b284aac83aff75311f62))
* **docs:** editor setup, changelog, mobile gate and fully checked examples ([#48](https://github.com/metaneutrons/ami-rust/issues/48)) ([ef425b9](https://github.com/metaneutrons/ami-rust/commit/ef425b980d4756dbc94b0f7e120b0ba6011f7eb7))
* **docs:** render Rust API reference in Astro ([#45](https://github.com/metaneutrons/ami-rust/issues/45)) ([27200ec](https://github.com/metaneutrons/ami-rust/commit/27200ec232dc386e1e0058281dded49a613f08dc))
* **docs:** unify API reference and complete application guides ([#46](https://github.com/metaneutrons/ami-rust/issues/46)) ([09fc503](https://github.com/metaneutrons/ami-rust/commit/09fc503281652f7b7c28d4d99225d8d7ce6eb322))
* **docs:** versioned documentation ([#50](https://github.com/metaneutrons/ami-rust/issues/50)) ([467f471](https://github.com/metaneutrons/ami-rust/commit/467f471d5e8db29fe8f85a5e0aca05252598e686))
* **graphics:** aros-graphics on graphics.library ([#85](https://github.com/metaneutrons/ami-rust/issues/85)) ([a471520](https://github.com/metaneutrons/ami-rust/commit/a4715204e30374176568960ef7003b92d1c9ef08))
* **icon,workbench:** aros-icon and aros-workbench ([#89](https://github.com/metaneutrons/ami-rust/issues/89)) ([ffe3a6d](https://github.com/metaneutrons/ami-rust/commit/ffe3a6d51644249187930a90eb27d003162ba6d7))
* **intuition:** aros-intuition windows and typed events ([#86](https://github.com/metaneutrons/ami-rust/issues/86)) ([699c6fb](https://github.com/metaneutrons/ami-rust/commit/699c6fbeb91f95e5ad957f9c2607b1ce614bf6dd))
* **locale:** aros-locale catalogs with defaults and date formatting ([#88](https://github.com/metaneutrons/ami-rust/issues/88)) ([cf29175](https://github.com/metaneutrons/ami-rust/commit/cf29175e21c054a3b5c731b46b0e46859c29f679))
* **registry:** publish aros-native-build and aros-elf ([#94](https://github.com/metaneutrons/ami-rust/issues/94)) ([fd705ec](https://github.com/metaneutrons/ami-rust/commit/fd705ec9110908dd8deb1cf67811c72c9b4640b9))
* **registry:** publish the aros crates to a static Cargo registry ([#91](https://github.com/metaneutrons/ami-rust/issues/91)) ([d8e3851](https://github.com/metaneutrons/ami-rust/commit/d8e385159e8dd9b3042c4025bac20569461aa009))
* **sys:** generate ABI-v11 calls with up to twelve arguments ([#84](https://github.com/metaneutrons/ami-rust/issues/84)) ([4978a4f](https://github.com/metaneutrons/ami-rust/commit/4978a4fee40441567fe2564510b6fcb1a4a5355f))
* **timer:** aros-timer on timer.device ([#80](https://github.com/metaneutrons/ami-rust/issues/80)) ([4edb90d](https://github.com/metaneutrons/ami-rust/commit/4edb90d17c408eef2d8e5fae9a49bed3c846d028))


### Bug Fixes

* **cargo:** configure canonical AROS targets ([#35](https://github.com/metaneutrons/ami-rust/issues/35)) ([0bbb492](https://github.com/metaneutrons/ami-rust/commit/0bbb492842007a229bb30bf413d610a40438118d))
* **ci:** skip native matrix for documentation ([06f17c7](https://github.com/metaneutrons/ami-rust/commit/06f17c78b8f1905feeace655c2c5d3a5f7f90141))
* **docs:** use canonical site routes ([#41](https://github.com/metaneutrons/ami-rust/issues/41)) ([8fa4170](https://github.com/metaneutrons/ami-rust/commit/8fa41706ffa5efefeffa1f4b910a23b6b40066c3))
* **release:** refresh the pinned digest of the native vendor manifest ([#96](https://github.com/metaneutrons/ami-rust/issues/96)) ([a44250f](https://github.com/metaneutrons/ami-rust/commit/a44250fcbd38ccbc3c9a379be7b841e296e3dd6c))
* **sys:** declare Library and MsgPort as ABI-v11 does ([#97](https://github.com/metaneutrons/ami-rust/issues/97)) ([3f73203](https://github.com/metaneutrons/ami-rust/commit/3f73203fda135966a8030ae79ed9afc7d86f55de))

## 0.1.0 (2026-10-30)


### Features

* **bindings:** generate canonical MUI API model ([7bd2153](https://github.com/metaneutrons/ami-rust/commit/7bd21530b4208a338c6c711af6fb35fb2b41fa5b))
* **crates:** add AROS ABI-v1 libraries and examples ([cdcfa58](https://github.com/metaneutrons/ami-rust/commit/cdcfa58ba7507e41341c7a3f73c6ac5861762858))
* **crates:** establish the public AROS crate set ([#3](https://github.com/metaneutrons/ami-rust/issues/3)) ([c8100ec](https://github.com/metaneutrons/ami-rust/commit/c8100ec10fa4d46506a9dbf759b8964a0b4fe3c7))
* **crates:** generate the initial AROS API bindings ([ff5d0cd](https://github.com/metaneutrons/ami-rust/commit/ff5d0cd5c83e0adf9ac601410d7823834a27a418))
* **mui:** complete raw dual-ABI bindings ([20c8677](https://github.com/metaneutrons/ami-rust/commit/20c8677feffff7802cfb5fd50f071a9001d57239)), closes [#9](https://github.com/metaneutrons/ami-rust/issues/9)
* **mui:** complete safe interaction lifecycle ([#21](https://github.com/metaneutrons/ami-rust/issues/21)) ([72cad52](https://github.com/metaneutrons/ami-rust/commit/72cad52941d1da4290e7483b8b3969ead605104a)), closes [#12](https://github.com/metaneutrons/ami-rust/issues/12)
* **mui:** generate the complete standard class API ([614908c](https://github.com/metaneutrons/ami-rust/commit/614908ca22ba0787e7cb3d6e9da2cba507a49979))
* **mui:** implement safe scoped object model ([b8ab0a6](https://github.com/metaneutrons/ami-rust/commit/b8ab0a6a0b799042d0e038890da513d3fb18ef2e))
* **release:** prepare dual-ABI 0.1 candidate ([#24](https://github.com/metaneutrons/ami-rust/issues/24)) ([804ba2d](https://github.com/metaneutrons/ami-rust/commit/804ba2d8890f37caed1601daf6714f980e880f4a))
* **runtime:** qualify the x86-64 ABI11 baseline ([#16](https://github.com/metaneutrons/ami-rust/issues/16)) ([acdfc6f](https://github.com/metaneutrons/ami-rust/commit/acdfc6fc5936fb6eca7017ef40afb08cee74221e))
* **toolchain:** produce dual-ABI SDK candidates ([#22](https://github.com/metaneutrons/ami-rust/issues/22)) ([fe8cb82](https://github.com/metaneutrons/ami-rust/commit/fe8cb82325a90aff077e7bb4c0707e2ff514c5f5))
* **tooling:** add reproducible SDK production ([0c4cb6f](https://github.com/metaneutrons/ami-rust/commit/0c4cb6f76da56e4f1bdce6a49dfc3a8ad8d1086e))


### Bug Fixes

* **branding:** align pixel accents with monogram ([#2](https://github.com/metaneutrons/ami-rust/issues/2)) ([dc3721e](https://github.com/metaneutrons/ami-rust/commit/dc3721e5ac63b6cec1f0e7f2686578301e36109e))
* **ci:** retain per-host application identities ([#28](https://github.com/metaneutrons/ami-rust/issues/28)) ([9579552](https://github.com/metaneutrons/ami-rust/commit/95795520653aca959bb17b3b73cf025261d049a7))
* **release:** admit initial 0.1 toolchain ([#26](https://github.com/metaneutrons/ami-rust/issues/26)) ([613b65a](https://github.com/metaneutrons/ami-rust/commit/613b65a8e13fb88daa35d26dfd3158ca95bc1a84))
* **release:** refresh native prefix source pin ([#25](https://github.com/metaneutrons/ami-rust/issues/25)) ([80e713c](https://github.com/metaneutrons/ami-rust/commit/80e713c49fb5e9637decdb42a33f54b644f4fcb8))
* **release:** tag the reviewed release source ([#32](https://github.com/metaneutrons/ami-rust/issues/32)) ([51a9b35](https://github.com/metaneutrons/ami-rust/commit/51a9b356c7577dabef4e09a085f027c6101e62f5))
* **toolchain:** admit host-specific candidate inputs ([#27](https://github.com/metaneutrons/ami-rust/issues/27)) ([6ff27b6](https://github.com/metaneutrons/ami-rust/commit/6ff27b68ec3883ec418bd19cb593c46b84f4af07))
* **toolchain:** qualify dual-ABI SDK candidates ([#23](https://github.com/metaneutrons/ami-rust/issues/23)) ([405b97b](https://github.com/metaneutrons/ami-rust/commit/405b97b6f18ea07c961bd0904a05b15ca534cca3))
* **tooling:** repair historical fixture inputs ([df88a66](https://github.com/metaneutrons/ami-rust/commit/df88a66d34e33e5a8f4e6639b62a415168e97248))

## [Unreleased]
