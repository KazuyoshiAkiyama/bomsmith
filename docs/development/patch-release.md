# Automatic patch release for a vulnerable dependency

The workflow `.github/workflows/patch-release.yml` releases bomsmith again when a crate that is part of the last release has a known vulnerability and `main` has the fix. It makes the next patch version, sets the tag, and publishes the crates. `scripts/patch_release.py` has the rules, and `scripts/test_patch_release.py` tests them.

Every other release stays a decision of the maintainer (B44 of [open-questions.md](open-questions.md)). That includes a new function, a fix in the code of bomsmith, and every minor or major version.

## The workflow is off

Nothing can be published until the maintainer does the steps of "Turn it on". Until then, the schedule does nothing, and a run by hand only makes and tests a release.

## What a release contains

A release starts from the tag of the last release and not from `main`, because `main` can have functions that are in no release. It has these changes:

- `Cargo.lock` has the vulnerable crates in the versions of `main`. [dependency-update.md](dependency-update.md) describes how these versions get to `main`.
- `Cargo.toml`, `Cargo.lock`, and each `toolVersion` in the examples and in the documents have the new version.
- `CHANGELOG.md` has a section with the updated crates and the vulnerabilities.
- `THIRD-PARTY.md` has the new versions of the crates.

## The gate

`patch_release.py gate` compares the files of the release with the last tag. It does not trust the step that made them. The release stops for each of these reasons:

- The version is not the next patch version.
- A file has another change than the ones above, or a file is added or removed, or its mode changed.
- A crate moves to another minor or major version, is added or removed, or does not come from crates.io.
- A crate has another version than on `main`, or another checksum in the same version.
- No update fixes a known vulnerability.
- OSV still lists a vulnerability in a crate that is part of bomsmith. Advisories that only say that a crate is unmaintained do not count.
- crates.io has a newer bomsmith than the last tag.

After the gate, the checks of the last release run on the new files, and pyshacl gives the same results. The tag step passes the gate a second time, because OSV can have a new entry by then.

If `main` fixes none of the vulnerabilities, there is no release and no message. The issue of the workflow `dependency-update` already lists them. In every other case, a stopped release opens an issue with the label `patch-release`, and the maintainer decides. If `main` fixes only some of them, the release stops too.

## Jobs

| Job | Work | Right to write |
| --- | --- | --- |
| `prepare` | Makes the files of the release and passes the gate | None |
| `check`, `pyshacl` | Run the checks of the last release on the files, and `cargo publish --dry-run` | None |
| `release` | Passes the gate again, pushes the tag, and publishes the crates | Contents, a token of crates.io |
| `record` | Opens a pull request that brings the version and the changelog to `main` | Contents, pull requests, actions |
| `notify` | Writes the issue | Issues |

The updated crates run only in `check` and `pyshacl`. `release` and `record` compare the hash of the files with the hash from `prepare`, and `release` publishes with `--no-verify`, so no code of a crate runs beside the token.

If `release` fails in the middle, the tag or some crates are public. "Re-run failed jobs" of GitHub goes on with the same files, accepts the tag that exists without a new scan, and publishes only the missing crates. Until crates.io has every crate of the last tag, and the changelog on `main` has its section, each run stops and the issue stays open.

A run that waits for an approval holds the next scheduled runs back.

## Credentials

The repository has no token of crates.io. The job `release` uses [Trusted Publishing](https://crates.io/docs/trusted-publishing): crates.io gives a token for 30 minutes to this workflow file in this repository and in the environment `crates-io`. The owner sets this up for each crate on crates.io.

## Turn it on

1. On crates.io, open "Settings" and "Trusted Publishing" of each of the ten crates. Add the repository `KazuyoshiAkiyama/bomsmith`, the workflow `patch-release.yml`, and the environment `crates-io`.
2. Set the repository variable `PATCH_RELEASE` to `on`. The job `release` now waits for an approval, because the environment `crates-io` has the maintainer as a required reviewer. It allows only the branch `main`.
3. After a first release that went well, remove the required reviewer from the environment `crates-io`. From then on, a release needs no person.

To turn it off, delete the variable.

## Try it without a release

Start the workflow by hand. `dry-run` is on by default. With `break`, the run damages the release before the gate, and it succeeds only if the gate stops the release.

- `code` changes a source file.
- `minor-version` sets another minor version.
- `old-dependency` leaves the vulnerable crate in place.
