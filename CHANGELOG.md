# Changelog

## [0.1.17](https://github.com/arkwarden-io/arkwarden-scan/compare/v0.1.16...v0.1.17) (2027-01-02)


### Bug Fixes

* **rules:** report a root without a lock file when terraform init has run ([#88](https://github.com/arkwarden-io/arkwarden-scan/issues/88)) ([0e3064e](https://github.com/arkwarden-io/arkwarden-scan/commit/0e3064ece97e413aa5024310e839d4eeb0985e0a6baf28b046dd4d2a108d7412))

## [0.1.16](https://github.com/arkwarden-io/arkwarden-scan/compare/v0.1.15...v0.1.16) (2027-01-02)


### Bug Fixes

* name the scanner missing from one side of a pull request comparison ([#86](https://github.com/arkwarden-io/arkwarden-scan/issues/86)) ([007d5cc](https://github.com/arkwarden-io/arkwarden-scan/commit/007d5ccb06aa8efced29be8de1655630ec32cb89f46f78bb7c70dd18a7cb2426))
* scan a root when a file it reads through a symlink changes ([#84](https://github.com/arkwarden-io/arkwarden-scan/issues/84)) ([3d345c4](https://github.com/arkwarden-io/arkwarden-scan/commit/3d345c4daadb6e88229ab4d78251cfe20f834869bd839d3a0bc524d3e6f0f517))
* stop counting existing findings as new when Checkov's output is read late ([#87](https://github.com/arkwarden-io/arkwarden-scan/issues/87)) ([d25bbd1](https://github.com/arkwarden-io/arkwarden-scan/commit/d25bbd1fb8a390650b0ca79ae265fac727f8fad10fc06b80e835fb9e1a69cb26))

## [0.1.15](https://github.com/arkwarden-io/arkwarden-scan/compare/v0.1.14...v0.1.15) (2026-12-31)


### Bug Fixes

* **hcl:** read the first block of a file that starts with a byte order mark ([#82](https://github.com/arkwarden-io/arkwarden-scan/issues/82)) ([b7807b1](https://github.com/arkwarden-io/arkwarden-scan/commit/b7807b1e2ba7d57b6bc1b57f7d638e61ff3a1c60577e2b4eac1ea9119ccda0e0))
* **rules:** report that a write-only argument can replace the resource ([#81](https://github.com/arkwarden-io/arkwarden-scan/issues/81)) ([2908f39](https://github.com/arkwarden-io/arkwarden-scan/commit/2908f3968e456ddab0f3892805343fab82713851cfeaf1c512050e8bb2f647c3))

## [0.1.14](https://github.com/arkwarden-io/arkwarden-scan/compare/v0.1.13...v0.1.14) (2026-12-30)


### Bug Fixes

* **deps:** switch off hooks named in a scanned repository's Git configuration ([#79](https://github.com/arkwarden-io/arkwarden-scan/issues/79)) ([42eb760](https://github.com/arkwarden-io/arkwarden-scan/commit/42eb7600a15c4e92520f5519187d92008c10e1c26fc69eb6ce1b60ef5eb60a22))
* **recovery:** say what a recovery setting is set to instead of calling it turned off ([#72](https://github.com/arkwarden-io/arkwarden-scan/issues/72)) ([5728c4e](https://github.com/arkwarden-io/arkwarden-scan/commit/5728c4ec0b5c9f62998843e9a9cf9cc8532a80686cab8819a22e750f4e17ac6d))
* reject unreadable suppressions, ignore allow comments and keep unchecked findings in Cloud ([#74](https://github.com/arkwarden-io/arkwarden-scan/issues/74)) ([8367028](https://github.com/arkwarden-io/arkwarden-scan/commit/8367028cfe3564042eacef15ce367500e4e08604611a4eb7205a156546851902))
* stop scanned trees from running programs or hiding changes from the gate ([#76](https://github.com/arkwarden-io/arkwarden-scan/issues/76)) ([6fef213](https://github.com/arkwarden-io/arkwarden-scan/commit/6fef213bb75716d3529e3cacbb767b03b7d5277c242e33baaba160738f5ab60f))


### Documentation

* say which scanners check git-sourced modules, instead of claiming a rule of our own ([#78](https://github.com/arkwarden-io/arkwarden-scan/issues/78)) ([ae96c19](https://github.com/arkwarden-io/arkwarden-scan/commit/ae96c190693288e5610957de549836a5fa379dece1157b3422fc193350e33304))


### Build & Dependencies

* **deps-dev:** move minimatch to 11.0.31, past its security advisory ([#77](https://github.com/arkwarden-io/arkwarden-scan/issues/77)) ([e63c916](https://github.com/arkwarden-io/arkwarden-scan/commit/e63c9163193685cca77debc4fafc5ce6c77a76dbfb203a8f88091eecd853bb81))

## [0.1.13](https://github.com/arkwarden-io/arkwarden-scan/compare/v0.1.12...v0.1.13) (2026-12-28)


### Features

* **rules:** report recovery settings that are turned off or left out ([#66](https://github.com/arkwarden-io/arkwarden-scan/issues/66)) ([58cb6ab](https://github.com/arkwarden-io/arkwarden-scan/commit/58cb6abd64dcc3dcc8bfaa100ce5e3a751f3c51884d2c38b7c3f72b72e793255))


### Bug Fixes

* **eval:** fail the detection check when a detection is lost or the check crashes ([#62](https://github.com/arkwarden-io/arkwarden-scan/issues/62)) ([2ebd07e](https://github.com/arkwarden-io/arkwarden-scan/commit/2ebd07ef6491edbc015133b3911b71606b167f5265fa80022ada6c52972b70b1))
* gate changes under non-ASCII paths, and say which folder a report covers ([#60](https://github.com/arkwarden-io/arkwarden-scan/issues/60)) ([5ceea36](https://github.com/arkwarden-io/arkwarden-scan/commit/5ceea367f00235aa08f770e88d37a225764982c5f19f7a5ecb25957c1227b643))
* read a module call's source and version from the call itself, not from an input's value ([#67](https://github.com/arkwarden-io/arkwarden-scan/issues/67)) ([ac6dc49](https://github.com/arkwarden-io/arkwarden-scan/commit/ac6dc49de8b40e85bb633e6a70b432a9225a5b2392335ca58637af25a1c7195c))
* **release:** publish nothing until the checks pass on the released commit ([#59](https://github.com/arkwarden-io/arkwarden-scan/issues/59)) ([e6e48e8](https://github.com/arkwarden-io/arkwarden-scan/commit/e6e48e8cb17e0b12b26f59f3a623b1591ec487719ed4c340ebf3165a00f52f40))
* **scan:** initialise a root again when its .terraform folder was removed between scans ([#61](https://github.com/arkwarden-io/arkwarden-scan/issues/61)) ([cb765d2](https://github.com/arkwarden-io/arkwarden-scan/commit/cb765d288b1149350a6bdef5858bb2fd329a9125635131d09fd4b3b0c07bb1ce))
* **scan:** read a Terraform setting written after a block comment on its line ([#56](https://github.com/arkwarden-io/arkwarden-scan/issues/56)) ([2ae1922](https://github.com/arkwarden-io/arkwarden-scan/commit/2ae1922d0553d5e92d1393f09f720c549d8b82ada033d98c3bd9adef040d9031))


### Documentation

* link the README to the Scan docs on arkwarden.io ([#58](https://github.com/arkwarden-io/arkwarden-scan/issues/58)) ([bbe21b1](https://github.com/arkwarden-io/arkwarden-scan/commit/bbe21b1f85ddbf835ceaf26f5a86788f7abafb669fa351245232bb8ba59f4175))
* show the black and white logo in the README and make the Marketplace badge black ([#71](https://github.com/arkwarden-io/arkwarden-scan/issues/71)) ([b22ef14](https://github.com/arkwarden-io/arkwarden-scan/commit/b22ef14afba583f6cb53ce7906d1c2343aaee5eed71806f8d8a385a6a89a2bce))


### Build & Dependencies

* **deps-dev:** bump knip from 6.54.0 to 6.55.0 in the npm-minor-patch group across 1 directory ([#48](https://github.com/arkwarden-io/arkwarden-scan/issues/48)) ([8072ea0](https://github.com/arkwarden-io/arkwarden-scan/commit/8072ea0700b9290f4703219be1f1d13d7984e76571f365d6c5d6759e10736645))
* **deps:** update the ArkWarden packages, the bundler and three npm packages, and rebuild the Action ([#68](https://github.com/arkwarden-io/arkwarden-scan/issues/68)) ([d9df3fc](https://github.com/arkwarden-io/arkwarden-scan/commit/d9df3fcb807a5cf3ee18535877a5017db93393ed98b8fce6090c8e24f44534c5))
* **deps:** update the bundler to rolldown 1.5.1 and rebuild the Action ([#70](https://github.com/arkwarden-io/arkwarden-scan/issues/70)) ([4e72e85](https://github.com/arkwarden-io/arkwarden-scan/commit/4e72e8593b00b33965d368cacad0790c312902a326cb3ca45989b948ff41da5f))

## [0.1.12](https://github.com/arkwarden-io/arkwarden-scan/compare/v0.1.11...v0.1.12) (2026-12-26)


### Bug Fixes

* **host:** keep a merge request's draft state, and trust only the tool's own Azure DevOps threads ([#50](https://github.com/arkwarden-io/arkwarden-scan/issues/50)) ([546a49d](https://github.com/arkwarden-io/arkwarden-scan/commit/546a49dd846fe846fe87b1cf019700a6ad1ceeffadac00c2e1e7b5142b7ab5ca))
* **scanners:** scan for secrets with Betterleaks 2.0.3, whose final release dropped the flag Scan used ([#55](https://github.com/arkwarden-io/arkwarden-scan/issues/55)) ([68a84ef](https://github.com/arkwarden-io/arkwarden-scan/commit/68a84ef00f4eacf4791e8ed8c9c3f4cc6ded489e26b0cf757c07df55b38ac765))
* **scan:** never let a scan with an empty scanner report or cut findings read as complete ([#52](https://github.com/arkwarden-io/arkwarden-scan/issues/52)) ([097e9af](https://github.com/arkwarden-io/arkwarden-scan/commit/097e9af9ea6ae290b4fab230076daeec0b559e660339072ba2ea2f18205dce2c))


### Documentation

* fail a pull request in the Blastmap workflow when Scan could not cover everything ([#54](https://github.com/arkwarden-io/arkwarden-scan/issues/54)) ([62238db](https://github.com/arkwarden-io/arkwarden-scan/commit/62238db638bb4077351cf3d208fefb7667b70ad1712be6f69f3715e8e0926305))
* show the two-job workflow that maps findings with Blastmap ([#53](https://github.com/arkwarden-io/arkwarden-scan/issues/53)) ([e072a64](https://github.com/arkwarden-io/arkwarden-scan/commit/e072a648417e71a07d9796c84fc9807e4ee2b4924c86dfabf673588198429084))

## [0.1.11](https://github.com/arkwarden-io/arkwarden-scan/compare/v0.1.10...v0.1.11) (2026-12-23)


### Features

* report the scanner's description of each finding ([#49](https://github.com/arkwarden-io/arkwarden-scan/issues/49)) ([0b5906b](https://github.com/arkwarden-io/arkwarden-scan/commit/0b5906bf9c749b0ca74a14334aab480aa226b3ebf6bc890666d592b265510fea))


### Build & Dependencies

* **deps-dev:** move qs and minimatch past their published advisories ([#42](https://github.com/arkwarden-io/arkwarden-scan/issues/42)) ([db3f371](https://github.com/arkwarden-io/arkwarden-scan/commit/db3f371d43d306a24363af71bb94a8733d9ad95138d1cc02b6bf84a084dd53dc))
* **deps:** update the npm dependencies and rebuild the Action bundle ([#45](https://github.com/arkwarden-io/arkwarden-scan/issues/45)) ([8558333](https://github.com/arkwarden-io/arkwarden-scan/commit/855833341c1e228eabebd830b4d076bcacbcdb17db5709e6edc7cbe82fb12cd7))

## [0.1.10](https://github.com/arkwarden-io/arkwarden-scan/compare/v0.1.9...v0.1.10) (2026-12-22)


### Bug Fixes

* **action:** do not report an inconclusive scan to Cloud, and rate Google Cloud SSH open to the internet high ([#39](https://github.com/arkwarden-io/arkwarden-scan/issues/39)) ([6e10995](https://github.com/arkwarden-io/arkwarden-scan/commit/6e10995b2f07aabba8fe9129daf774ca52f81ae802a42bd877ac72821d4c5967))

## [0.1.9](https://github.com/arkwarden-io/arkwarden-scan/compare/v0.1.8...v0.1.9) (2026-12-17)


### Features

* **action:** judge only what a pull request introduces by default, and say what a SARIF upload shows on a public repository ([#35](https://github.com/arkwarden-io/arkwarden-scan/issues/35)) ([0a731a6](https://github.com/arkwarden-io/arkwarden-scan/commit/0a731a68706b2d6c348feecabe852963013fee4425dac1aa9e827ef7557bd651))
* **action:** report a default-branch scan to ArkWarden Cloud when the workflow sets cloud: true ([#34](https://github.com/arkwarden-io/arkwarden-scan/issues/34)) ([035bf4e](https://github.com/arkwarden-io/arkwarden-scan/commit/035bf4efdd78b94415d1e3104e9e4b839b42d9061057507ad6b48df774cebc67))

## [0.1.8](https://github.com/arkwarden-io/arkwarden-scan/compare/v0.1.7...v0.1.8) (2026-12-16)


### Features

* **action:** add a require-sandbox input that refuses commands the runner cannot sandbox, on @arkwarden/sandbox 0.3.6 ([#33](https://github.com/arkwarden-io/arkwarden-scan/issues/33)) ([339a029](https://github.com/arkwarden-io/arkwarden-scan/commit/339a029e70b641c47963b0c4e9e6898d7a1ba70cffdfd33de1cf42c43e6e852a))


### Build & Dependencies

* **docker:** pull the base image from AWS's mirror of the Docker official images ([#31](https://github.com/arkwarden-io/arkwarden-scan/issues/31)) ([5980340](https://github.com/arkwarden-io/arkwarden-scan/commit/5980340bfc04ab0450e41426775904750aab6da488402dac67b3ed5cd6d1110b))

## [0.1.7](https://github.com/arkwarden-io/arkwarden-scan/compare/v0.1.6...v0.1.7) (2026-12-16)


### Features

* **exports:** publish the subpaths arkwarden-refactor imports under semver ([#29](https://github.com/arkwarden-io/arkwarden-scan/issues/29)) ([3a0c78e](https://github.com/arkwarden-io/arkwarden-scan/commit/3a0c78e01b031877ddc990ca09ee1fb60dfa51b6eed2e65f8853a8647d5e41d2))

## [0.1.6](https://github.com/arkwarden-io/arkwarden-scan/compare/v0.1.5...v0.1.6) (2026-12-16)


### Bug Fixes

* **action:** judge a merge queue run against the group's base commit ([#28](https://github.com/arkwarden-io/arkwarden-scan/issues/28)) ([d26e7ff](https://github.com/arkwarden-io/arkwarden-scan/commit/d26e7ff4d5493ed7e1d84f65cf75ffbd35d89892e6e13e5c8f70e595758c0848))
* **deps:** take the sandbox audit fixes from @arkwarden/sandbox 0.3.5 ([#26](https://github.com/arkwarden-io/arkwarden-scan/issues/26)) ([d91ae34](https://github.com/arkwarden-io/arkwarden-scan/commit/d91ae34ce6d0445ed2c095ef4d843f3520880b495ccc8df7429267b7d60e30d5))

## [0.1.5](https://github.com/arkwarden-io/arkwarden-scan/compare/v0.1.4...v0.1.5) (2026-12-16)


### Features

* **exports:** export suppression review and trigger trust for Refactor ([#24](https://github.com/arkwarden-io/arkwarden-scan/issues/24)) ([cac8060](https://github.com/arkwarden-io/arkwarden-scan/commit/cac8060288c2b3713931124ffc100c304d3e468b6bf3e6c7a84609859ed4fae8))


### Bug Fixes

* **gate:** fail closed where a review could pass without looking, and fail the Action step on inconclusive by default ([#23](https://github.com/arkwarden-io/arkwarden-scan/issues/23)) ([5291a80](https://github.com/arkwarden-io/arkwarden-scan/commit/5291a80ebc6079272df6f8ba358add56dccf07d28f1375bc2bf7c821dbb4c965))

## [0.1.4](https://github.com/arkwarden-io/arkwarden-scan/compare/v0.1.3...v0.1.4) (2026-12-15)


### Bug Fixes

* **action:** colour the Marketplace branding orange to match the other ArkWarden Actions ([#19](https://github.com/arkwarden-io/arkwarden-scan/issues/19)) ([fbdb58e](https://github.com/arkwarden-io/arkwarden-scan/commit/fbdb58e5a491f9b2587537f274613a29ad224a02f05ebc02d613b4233d9065eb))

## [0.1.3](https://github.com/arkwarden-io/arkwarden-scan/compare/v0.1.2...v0.1.3) (2026-12-15)


### Bug Fixes

* **action:** shorten the description to fit the GitHub Marketplace limit of 125 characters ([#17](https://github.com/arkwarden-io/arkwarden-scan/issues/17)) ([0e167b5](https://github.com/arkwarden-io/arkwarden-scan/commit/0e167b599d9fc2f5ead4b49fbb20ddf027e09b3e2908e749d15e7da1a560d45a))

## [0.1.2](https://github.com/arkwarden-io/arkwarden-scan/compare/v0.1.1...v0.1.2) (2026-12-15)


### Refactoring

* **terraform:** use the shared plan redaction from @arkwarden/core ([#15](https://github.com/arkwarden-io/arkwarden-scan/issues/15)) ([6e47d89](https://github.com/arkwarden-io/arkwarden-scan/commit/6e47d895bc4804826f0e74afa7e453cdd679bd3fb939bfa45ed354fd6bf4ff46))


### Build & Dependencies

* **deps-dev:** bump the npm-minor-patch group across 1 directory with 4 updates ([#10](https://github.com/arkwarden-io/arkwarden-scan/issues/10)) ([968354b](https://github.com/arkwarden-io/arkwarden-scan/commit/968354b802b6e0110b1a38fab458950ac0d1e52fed335265608570ead1bc8881))
* **deps:** bump ubuntu from `d66b366` to `a8417de` ([#12](https://github.com/arkwarden-io/arkwarden-scan/issues/12)) ([bd7f211](https://github.com/arkwarden-io/arkwarden-scan/commit/bd7f2117a789b2aad8caadfdcb27636c51e04a6caaa1f913cfcac6ca8d3608b9))

## [0.1.1](https://github.com/arkwarden-io/arkwarden-scan/compare/v0.1.0...v0.1.1) (2026-12-14)


### Bug Fixes

* **docker:** make the arkwarden-scan command executable in the image whatever mode the bundle arrives with ([#13](https://github.com/arkwarden-io/arkwarden-scan/issues/13)) ([0ed4ad3](https://github.com/arkwarden-io/arkwarden-scan/commit/0ed4ad3fc27fe48e0ca8ea67fabd6c4b0e02997eff1ecbfeec0108abec9453fe))

## 0.1.0 (2026-12-14)


### Features

* import the scanner from arkwarden-refactor ([#1](https://github.com/arkwarden-io/arkwarden-scan/issues/1)) ([bf7c23a](https://github.com/arkwarden-io/arkwarden-scan/commit/bf7c23a9b1488b7ef530dcc3c97545617d724dd532437222d4b1fb497d7e817a))


### Bug Fixes

* **action:** fail on findings by default, flag an empty directory ([#8](https://github.com/arkwarden-io/arkwarden-scan/issues/8)) ([6e636f0](https://github.com/arkwarden-io/arkwarden-scan/commit/6e636f0e09564396d64b86cca1bebdeea1dc4a57a8a57ae9397349dfc95209f4))
* **docker:** put the arkwarden-scan command in the image, run it as a user with no route to root, and gate the push ([#11](https://github.com/arkwarden-io/arkwarden-scan/issues/11)) ([b14ceb5](https://github.com/arkwarden-io/arkwarden-scan/commit/b14ceb56ae69cff4658b6c9c922c66fd1f0fde9222cf3e44886d062442adf094))
* **sandbox:** bind the sandbox host at the entry points, not at import ([#9](https://github.com/arkwarden-io/arkwarden-scan/issues/9)) ([fe7e9db](https://github.com/arkwarden-io/arkwarden-scan/commit/fe7e9db7d093c370e6d5e18b562c9056d887b0f926fe5e503fd68984a4ccab64))
* **templates:** install the bundled release command, pinned by a hash the release PR writes ([#5](https://github.com/arkwarden-io/arkwarden-scan/issues/5)) ([3b046d5](https://github.com/arkwarden-io/arkwarden-scan/commit/3b046d561e562b9bd891b66c4fb397f5c01d6c6f46a8d6e798e1784c768b2654))


### Documentation

* say what is held and what is not, and run Trivy with its built-in checks ([#6](https://github.com/arkwarden-io/arkwarden-scan/issues/6)) ([f585ff7](https://github.com/arkwarden-io/arkwarden-scan/commit/f585ff7ba51bc692ecec22dcf449eb0ba2825bc111e173539c04316f4108fdec))
