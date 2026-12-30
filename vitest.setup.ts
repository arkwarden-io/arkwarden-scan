// SPDX-License-Identifier: AGPL-3.0-only
// Runs in every test worker before the suites, so they run hermetically on a CI runner too.

// A pull-request CI job exports the PR's run context (GITHUB_BASE_REF and friends). Code under
// test reads it to fetch the base branch, so on a PR the suites would try to reach origin
// instead of running hermetically, while the same suites pass on a push. Tests that need a base
// ref set it themselves.
for (const name of ["GITHUB_BASE_REF", "GITHUB_HEAD_REF"]) delete process.env[name];

// The event decides whether the checkout is the repository's own code: on a pull request job with
// no base to name, no waiver or baseline is read from it. Without one a run counts as local. The
// suites that exercise an event set it themselves.
for (const name of ["GITHUB_EVENT_NAME", "GITHUB_EVENT_PATH"]) delete process.env[name];

// A CI marker (`isCiRun`) switches on the sandbox for Terraform and the scanners, and resolves
// each program to an absolute path, so on a runner that can give a real namespace every suite
// that mocks a subprocess would run in one. The suites that exercise CI behaviour stub it
// themselves.
for (const name of ["CI", "GITHUB_ACTIONS", "TF_BUILD", "GITLAB_CI"]) delete process.env[name];

// The command and the Action bind the scanner's sandbox host at start-up; importing the library
// binds none. The suites that run a sandboxed command need one, so each worker binds it here.
// A suite that tests the binding itself resets it.
const { installScanSandbox } = await import("#src/mcp/sandboxHost");
installScanSandbox();
