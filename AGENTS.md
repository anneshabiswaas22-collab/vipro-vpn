# Vipro VPN contributor instructions

Every AI agent and developer must follow the [mandatory guide](docs/verification.md) and [issue #18](https://github.com/anneshabiswaas22-collab/vipro-vpn/issues/18). Work from the current `main` of `anneshabiswaas22-collab/vipro-vpn`. Open PRs in this repository. Keep one coherent change per branch and use Conventional Commits.

1. Read the complete issue and dependency graph. Map every acceptance criterion to an observable outcome, named test and failure case. Trace the existing implementation, including the user entry point and data ownership.
2. Reproduce the failure or demonstrate the missing behavior. Fix the owning layer and add a regression with an independent oracle. Never hide core failures with UI delays, retries, guessed state or swallowed exceptions.
3. Follow [core-specific guidance](hiddify-core/AGENTS.md) for Go. The core is tracked here. Restore the pinned replacements with `make core-deps`. Do not commit nested checkouts, local replacements, build artifacts, generated Dart sources, credentials, user profiles or private logs.
4. Run the local commands and risk-specific tests in the guide. Verify a built target through its real entry point. Preserve tests, thresholds and error reporting. Stop a completion claim if a requirement lacks evidence.
5. Use the [PR checklist](.github/pull_request_template.md). Include the exact commands, counts, limitations and redacted outputs. Require independent acceptance review and green checks on the latest revision. Verify the merge and update only the matching tracker items.

For UI work include before and after evidence on affected mobile and desktop layouts, in light and dark modes and both English and Persian where applicable. Keep recordings outside the source tree. For changes explicitly intended for upstream Hiddify, follow that project's own submission policy separately.
