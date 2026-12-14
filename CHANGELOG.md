# Changelog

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
