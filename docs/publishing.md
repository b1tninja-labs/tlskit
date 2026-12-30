# Publishing to crates.io

Release state: `tlskit`, `tlskit-io`, `tlskit-pki` and `tlskit-cli` are on crates.io at 0.1.0 (2026-12-05), 0.1.1
(2026-12-19, tag `v0.1.1`) and 0.2.0 (2026-12-21, from commit 40b7396; the repository has no `v0.2.0` tag). `main` is
0.3.0, not yet released. This page was written before the first publish, to set things up so that a release is a tag push:
"One-time setup" and "Exact commands" below are that preparation, kept as the record. What each package contains, the
path-to-version changes and the order across the repositories are in `docs/notes/packaging.md`.

The Trusted Publishing facts below come from the crates.io page <https://crates.io/docs/trusted-publishing> as read by
the `rdpkit` session on 2026-12-05 (RFC 3691 is the design); this repository's session did **not** re-read it. Read it
again before relying on a detail, since crates.io changes.

## What Trusted Publishing is

A GitHub Actions workflow proves its identity to crates.io with an OpenID Connect token, and crates.io hands back a
publish token that expires after 30 minutes. No long-lived API token is stored in the repository. crates.io checks the
repository owner, the repository name, the workflow file name and, optionally, a GitHub environment.

## Prerequisites (from the crates.io page)

- A crate must **already be published** before a trusted publisher can be added: the first publish of each crate needs
  an API token, made by the owner, used once from a terminal with `cargo login`, never stored in a repository or given to
  an agent. Trusted Publishing is for every later release.
- You must be an owner of the crate on crates.io.
- The repository must be on GitHub.

## `tlskit-pki` and `certpath` (D31, 2026-12-29)

`tlskit-pki` depends on `certpath` (`version = "0.1.0"`, `path = "../../certpath"`). **Do not tag a release until
`tlskit-pki` is known to build against the `certpath` that crates.io serves.** `certpath` 0.1.0 is listed there
(`cargo info certpath@0.1.0 --registry crates-io`, 2026-12-29); whether that published source is the one this crate is
built and tested with (the sibling checkout at its `main`) was **not** verified. If it is not, `certpath` has to publish a
new version first and the requirement here has to name it. `release.yml`'s `verify` job builds against the sibling
checkout and only lists package files, so it cannot see the difference; `publish` uploads `tlskit` and `tlskit-io` before
`tlskit-pki`, so a failure at `tlskit-pki` leaves a partial release that cannot be withdrawn, only yanked.

## `tlskit-trust`, a new crate (D37)

`tlskit-trust` has never been published. `release.yml` publishes it after `tlskit-pki` and before `tlskit-cli`, which
depends on it. **Before the first tag that includes it**, the owner does for it what steps 4 and 5 below did for the
others: one first publish with a token, then the Trusted Publishing entry. Without that the job stops at this crate and
leaves a partial release.

## `tlskit-schannel`, a new crate (D37)

`tlskit-schannel` has never been published. It has no dependency (its dev-dependencies are paths without a version, which
`cargo package` drops), and `release.yml` publishes it after `tlskit-trust`. The same one-time steps apply as for
`tlskit-trust`, **before the first tag that includes it**: one first publish with a token, then the Trusted Publishing
entry. `release.yml` publishes from Linux, where the crate's build for verification is the configuration types only, so
the Windows code is not compiled by that job; run `cargo publish --dry-run -p tlskit-schannel` on Windows first.

## One-time setup, in order (the owner's steps)

1. Decide the names (D1). A public lookup answers 404 for a free name (`https://crates.io/api/v1/crates/<name>`); this
   session made no such lookup and claims nothing about the four names `tlskit`, `tlskit-io`, `tlskit-pki`, `tlskit-cli`.
2. Publish the repositories this one depends on first (`berkit`, `pemkit`, `x509kit`; `cryptokit` 0.2.0 is already on crates.io; `docs/notes/packaging.md`), then
   make the four manifests publishable: add `version = "0.1.0"` next to each `path` dependency (the table in
   `packaging.md`), change the guards in `tests/smoke.rs` that forbid it, and remove `publish = false` from
   `[workspace.package]` **only when you say to publish**. The other fields (`description`, `license`, `repository`,
   `readme`, at most five `keywords`, `categories`, `rust-version`, `include`) are set.
3. `cargo package --list -p <each>` and `cargo publish --dry-run -p <each>` from the repository root. Only `tlskit` can be
   dry-run before its dependants exist on crates.io; `tlskit-io` needs `tlskit` there first.
4. Publish `0.1.0` once per crate with an API token, in dependency order: `cargo publish -p tlskit`, then `-p tlskit-io`,
   then `-p tlskit-pki`, then `-p tlskit-cli`.
5. On crates.io, for **each of the four crates**: Settings, Trusted Publishing, Add, GitHub: repository owner
   `b1tninja-labs`, repository name `tlskit`, workflow filename `release.yml`, environment `release`.
6. On GitHub: Settings, Environments, New environment `release`, with required reviewers and a deployment branch or tag
   rule. This is the human gate before any release.
7. Revoke the first API token on crates.io (Account Settings, API Tokens) once Trusted Publishing works.

`.github/workflows/assurance-release.yml` is a different workflow (scheduled release-mode tests, unrelated to publishing)
and is untouched: crates.io binds a trusted publisher to the workflow **file name**, which is why the publishing workflow
is a separate `release.yml`.

## A release

Bump `version` in the root `Cargo.toml` and in the five members (the verify job fails when they differ), commit, tag
`v<version>` and push the tag. `.github/workflows/release.yml`:

1. `verify`: checks the tag against the version of all six packages, runs `cargo fmt --all --check`, `clippy --workspace
   --all-targets -D warnings`, `cargo test --workspace`, `cargo doc --workspace --no-deps` with `-D warnings`, and
   `cargo package --list` for each package. Like every workflow it checks out `tlskit` and the siblings `berkit`,
   `certpath`, `pemkit`, `x509kit` beside each other (public repositories, no token; `tests/smoke.rs` reads the file).
2. `publish` (`needs: verify`, `environment: release`, `permissions: id-token: write`): waits for the environment
   approval, takes a short-lived token from `rust-lang/crates-io-auth-action`, then runs `cargo publish -p tlskit`,
   `-p tlskit-io`, `-p tlskit-pki`, `-p tlskit-trust`, `-p tlskit-schannel`,
   `-p tlskit-cli`, in that order.

A published version cannot be deleted from crates.io, only yanked, so the dry run and the approval are the safety.
No manifest sets `publish = false` now, and every path dependency carries a version.

### Waiting for the index between members

`tlskit-io` needs `tlskit` to be visible in the registry index when it is published. What was checked here: the pinned
toolchain is `stable` (`rust-toolchain.toml`, `dtolnay/rust-toolchain` at the `stable` branch), `cargo 1.100.0` is what
this machine has, its `cargo publish --help` lists `--dry-run`, `--package` and `--workspace` and **no wait option**. What
was **not** verified: that `cargo publish` itself waits until the uploaded crate appears in the index before it returns
(recalled from cargo's behaviour of the last several years, not read from a document in this session). The workflow
therefore adds no `sleep`; if the first real release shows `tlskit-io` failing with "no matching package named `tlskit`",
add a retry or a pause between the publish steps, or use `cargo publish --workspace`, which publishes the members in
dependency order and which the help text of this cargo lists (its waiting behaviour is likewise not verified).

## Pinned actions

The workflow pins each action to a commit, copied from the template of the `rdpkit` session (looked up there through
the GitHub API on 2026-12-05; not re-looked-up here): `actions/checkout` v6 `d23441a48e51...`, `rust-lang/crates-io-auth-action`
v1.0.6 `3268eb413133...` and `dtolnay/rust-toolchain` (stable branch) `39008827e6b4...`. Update a pin deliberately and
re-read the action's change log. `ci.yml` and the `assurance-*` workflows still use floating tags; pin them the same
way when they are next edited.

## The family

Every sibling repository needs its own `release.yml` and its own trusted-publisher entries, and the order is the one in
`docs/notes/packaging.md`: `berkit`, then `pemkit` and `x509kit`, then this repository's four packages, then the extras
(detached packages that this workflow does not publish).

## Exact commands (prepared 2026-12-05, not run)

State: every member dependency carries `version = "0.1.0"` beside its `path` (`tests/smoke.rs` accepts exactly a plain `X.Y.Z`
beside a `path`, nothing else); `publish = false` (workspace) is still set and is removed in separate commits, per crate,
only when that crate's turn comes.

Today `cargo package -p tlskit` passes (it has no dependencies); `tlskit-io`, `tlskit-pki` and `tlskit-cli` fail only because
`tlskit` (and, for `tlskit-pki`, `pemkit` and `x509kit`) are not on crates.io yet.

1. `tlskit`: remove `publish = false` for the core (the member must stop inheriting `publish.workspace`), commit, push, then
   `cargo package -p tlskit` and `cargo publish -p tlskit`.
2. `tlskit-io`: after `tlskit` is indexed: `cargo package -p tlskit-io`, `cargo publish -p tlskit-io`.
3. `tlskit-pki`: after `tlskit`, `pemkit` and `x509kit` are indexed: `cargo package -p tlskit-pki`, `cargo publish -p tlskit-pki`.
4. `tlskit-cli`: after the three above: `cargo package -p tlskit-cli`, `cargo publish -p tlskit-cli`.
