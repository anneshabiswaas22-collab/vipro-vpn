# Contributing to Vipro VPN

The [Mandatory Feature Implementation, Testing & Verification Guide](docs/verification.md) and [Engineering Verification Standard](docs/engineering/verification.md) apply to all code, documentation, automation and AI-assisted changes. [Issue #18](https://github.com/anneshabiswaas22-collab/vipro-vpn/issues/18) mirrors this guide. Follow our [Code of Conduct](CODE_OF_CONDUCT.md).

## Before development

Search [Vipro issues](https://github.com/anneshabiswaas22-collab/vipro-vpn/issues) and open/closed PRs so no already-merged feature is duplicated. Start from this repository's latest `main` (or `prod/foundation-vipro-vpn` for roadmap features), read [the architecture and build instructions](README.md) and [agent instructions](AGENTS.md), and identify the owning layer. Each acceptance criterion needs a test, expected outcome and measured result. Reproduce defects before implementing the fix.

## Before opening a PR

Use [the local commands and mandatory test matrix](docs/verification.md), [engineering verification](docs/engineering/verification.md), and the [quality control reference](docs/quality-controls.md). Deliver 1 feature per isolated branch with zero file overlaps across sibling feature PRs, real persistent storage, real cryptography, centralized fail-closed auth, mounted Flutter UI, and 3-tier tests (unit, integration, UI/widget). Never weaken a check to obtain a pass.

Submit one coherent change to `anneshabiswaas22-collab/vipro-vpn:main` with a short Conventional Commit title. Finish every section of the [PR template](.github/pull_request_template.md). Reference `Part of #2 (<ID>)` or `Part of #3 (<ID>)` and `Refs #18`; never use closing keywords on master trackers.

## Review and merge

Verify the latest revision, CI results (including `Vipro VPN Verification Gate`), and actual outcomes against the issue. Record inapplicable checks with reasons. A passing workflow alone cannot establish completeness. Review changes to tests, deployment privileges or quality rules independently. Keep the implementation guide and unfinished trackers open.
