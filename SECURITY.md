# Security Policy

ArkWarden Scan reads untrusted infrastructure code (a pull request's Terraform,
its modules and its configuration) and runs scanners over it in CI. We take
vulnerability reports seriously.

## Reporting a vulnerability

**Do not open a public issue for security vulnerabilities.**

Report privately via GitHub's [private vulnerability reporting](https://github.com/arkwarden-io/arkwarden-scan/security/advisories/new)
(Security → Report a vulnerability), or email **<security@arkwarden.io>**.

Please include:

- A description of the issue and its impact.
- Steps to reproduce (a minimal repository or workflow is ideal).
- Affected version or Action ref (tag or commit SHA).
- Any logs or proof of concept (redact secrets).

## What to expect

- **Acknowledgement** within 3 working days.
- **Triage and initial assessment** within 10 working days. Both clocks start
  when the report reaches us through either route above; a report that has gone
  unanswered past the first one is our miss, so send it again through the other
  route rather than reading the silence as a refusal.
- A coordinated **disclosure timeline** agreed with you; we aim to ship a fix
  and publish a GitHub Security Advisory (with credit, if you wish) within 90
  days, sooner for actively exploited issues.

## Safe harbour

If you make a good-faith effort to follow this policy while researching a
vulnerability, we will not pursue or support legal action against you, and we
will work with you to understand and resolve the issue quickly. Good faith
means: only test against your own repositories and installations, do not access,
modify or retain data that is not yours, do not degrade the service for others,
give us reasonable time to fix before public disclosure, and stop as soon as you
have enough to write the report. If you are unsure whether something is in
bounds, ask first at <security@arkwarden.io>.

This is not a bug-bounty programme; we pay no monetary rewards. We do credit
researchers in the advisory unless you would rather we didn't.

## Scope

In scope: the `@arkwarden/scan` package (library and CLI), the GitHub Action and
the CI templates in this repository, including how they read untrusted input,
invoke the scanners and handle credentials in CI. Out of scope: vulnerabilities
in the third-party scanners themselves (`terraform`, `tflint`, `trivy`,
`checkov`, `betterleaks`); report those upstream, though we welcome a heads-up if
ArkWarden Scan's use amplifies them.

## Supported versions

ArkWarden Scan is pre-release: no version is published or supported yet. Once
releases begin, each one is a `vX.Y.Z` tag with a GitHub Release, the same
version on npm as `@arkwarden/scan`, and the `vX` and `vX.Y` float tags moved
onto it. Security fixes land on `main` and ship in the next patch release of
the latest minor line; there are no release branches and no backports.
