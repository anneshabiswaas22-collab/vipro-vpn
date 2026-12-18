# Contributing to Vipro VPN

The [Mandatory Feature Implementation, Testing & Verification Guide](docs/verification.md) applies to all code, documentation, automation and AI-assisted changes. [Issue #18](https://github.com/anneshabiswaas22-collab/vipro-vpn/issues/18) mirrors this guide. Follow our [Code of Conduct](CODE_OF_CONDUCT.md).

## Before development

Search [Vipro issues](https://github.com/anneshabiswaas22-collab/vipro-vpn/issues) and the open PRs. Agree on scope for complex work. Start from this repository's latest `main`, read [the architecture and build instructions](README.md) and [agent instructions](AGENTS.md), and identify the owning layer. Each acceptance criterion needs a test, expected outcome and measured result. Reproduce defects before implementing the fix.

## Before opening a PR

Use [the local commands and mandatory test matrix](docs/verification.md) and the [quality control reference](docs/quality-controls.md). Include a built-target check, negative and recovery tests, regressions, compatibility and documentation evidence. Exercise affected devices. Never weaken a check to obtain a pass. Raise any missing capability in the evidence section.

Submit one coherent change to `anneshabiswaas22-collab/vipro-vpn:main` with a short Conventional Commit title. Finish every section of the [PR template](.github/pull_request_template.md). Include a sanitized transcript and before/after visuals for changed UI. Do not publish credentials or identifying data.

## Review and merge

Verify the latest revision, CI results and actual outcomes against the issue. Record inapplicable checks with reasons. A passing workflow alone cannot establish completeness. Review changes to tests, deployment privileges or quality rules independently. After merge verify main, link the PR to the relevant tracker item and close only completed standalone issues. Keep the implementation guide and unfinished trackers open.
