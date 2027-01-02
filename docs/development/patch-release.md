# Automatic patch release for a vulnerable dependency

The workflow `.github/workflows/patch-release.yml` publishes a patch version of bomsmith without a person. It does so when a crate that is part of the last release has a known vulnerability and `main` has the fix. `scripts/patch_release.py` has the rules, and `scripts/test_patch_release.py` tests them.

The maintainer decides about every other release (B44 of [open-questions.md](open-questions.md)). Examples are a new function, a fix in the code of bomsmith, and a minor or major version.

## What a release contains

A release starts from the tag of the last release. It does not start from `main`, because `main` can have functions that are in no release. The release has these changes:

- `Cargo.lock` has the vulnerable crates in the versions of `main`. [dependency-update.md](dependency-update.md) describes how these versions get to `main`.
- `Cargo.toml`, `Cargo.lock`, and each `toolVersion` in the examples and in the documents have the new version.
- `CHANGELOG.md` has a section with the updated crates and the vulnerabilities, and `CHANGELOG.ja.md` has the same section in Japanese.
- `THIRD-PARTY.md` has the new versions of the crates.

## The gate

`patch_release.py gate` compares the files of the release with the last tag. It does not trust the step that made them. Any other change stops the release, and so does an update of a crate that is not a patch update. A vulnerability that OSV still lists in a crate of bomsmith also stops it. The function `reasons_to_stop` has every reason.

After the gate, the checks of the last release run on the new files. The job `release` passes the gate a second time, because OSV can have a new entry by then.

If `main` fixes none of the vulnerabilities, there is no release and no message. The workflow `dependency-update` already lists them. If `main` fixes only some of them, the release stops. After a stop, the run fails, and the maintainer decides. The name of the failed job has the reason.

## Rights

The updated crates run only in the jobs `check` and `pyshacl`, which have no secret and no right to write. The jobs `release` and `record` compare the hash of the files with the hash from `prepare`. `release` publishes with `--no-verify`, so no code of a crate runs beside the token.

The repository has no stored token of crates.io. The job `release` uses [Trusted Publishing](https://crates.io/docs/trusted-publishing). crates.io gives a token for 30 minutes to this workflow file, in this repository and in the environment `crates-io`. The environment allows only the branch `main`. Each crate on crates.io needs this setting, so a new crate needs it before the next automatic release.

## After a failure

If the job `release` fails, the tag or some crates can be public. Choose "Re-run failed jobs" on GitHub. The run goes on with the same files, accepts the tag that exists, and publishes only the missing crates.

After a release, the job `record` opens a pull request that brings the version and the changelog to `main`, starts CI on it, and deletes the second CI run of GitHub ([dependency-update.md](dependency-update.md#pull-requests)). Merge it. The run of the release fails with the name of this pull request, although the release is public. Each scheduled run fails as long as the changelog on `main` has no section for the last tag, or crates.io misses a crate of that tag.

## Turn it off

Delete the repository variable `PATCH_RELEASE`. The schedule then makes no release, and a run by hand only makes and tests a release. To make a person approve each release, add a required reviewer to the environment `crates-io`. A run that waits for an approval holds the next scheduled runs back.

## Try it without a release

Start the workflow by hand and leave `dry-run` on. With `break`, the run damages the release before the gate, and it succeeds only if the gate stops the release. A trial needs a vulnerability in the last release that `main` fixes. Without one, a run makes no release, and a run with `break` fails.
