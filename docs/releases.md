# Development and releases

## Daily changes

Branch from the latest `dev`. Open feature, fix and documentation PRs against
`dev` and merge after [CI](../tests/README.md) passes. Select the base explicitly
if GitHub defaults to `master`. Merging into `dev` runs checks without publishing.

## Promote a version

1. Review the changes since the last release. On a branch from `dev`, set the
   package version in `Cargo.toml` to a new stable `X.Y.Z` (the first release
   can use the current version). Run `cargo check` to refresh `Cargo.lock`,
   review the diff and merge any changes by PR into `dev`.
2. Open a PR **from this repository's dev to master**. Review the full diff
   and wait for CI. The quality job rejects other sources and existing tags.
   Use **Create a merge commit** to preserve shared history across releases.
3. Merging this PR starts [Release](../.github/workflows/release.yml).
   It runs the diagnostics workflow again on the merged commit, builds on
   Ubuntu 22.04, checks the extracted binary and publishes a GitHub Release
   with tag `vX.Y.Z`, generated notes, a Linux x86-64 glibc archive and
   `SHA256SUMS`. Only the publishing job receives write access.
   Closing without merging, pushing directly or creating a tag does not publish.

Download both assets into one directory and run `sha256sum -c SHA256SUMS`
before extracting the archive. For a transient failure, check for a draft
release or existing tag before retrying the failed jobs. Never move a published
tag. Fix released code through a new PR and version.

## One-time GitHub setup

Create `dev` from the latest `master` and merge the workflow changes into
`dev` by PR. Keep both branches after merges. Disable automatic head branch
deletion or protect `dev` against deletion before the first promotion.

In **Settings → Rules → Rulesets**, protect both branches against deletion
and force pushes, require a pull request and require these checks after
they first run:

- `Tests (ubuntu-22.04, debug)`
- `Tests (ubuntu-22.04, release)`
- `Tests (ubuntu-24.04, debug)`
- `Tests (ubuntu-24.04, release)`
- `Clippy and documentation`

Keep merge commits enabled. Review workflow changes carefully. The release
job needs permission to create tags and releases with the built-in
`GITHUB_TOKEN`. Repository rules are configured separately from workflow YAML.
