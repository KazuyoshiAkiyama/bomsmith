# Vulnerability scan and dependency update

The workflow `.github/workflows/dependency-update.yml` finds vulnerable crates, updates `Cargo.lock`, and pushes the update to `main` without a person. It runs each day, and a person can start it by hand. `scripts/dependency_update.py` has the rules, and `scripts/test_dependency_update.py` tests them.

## Jobs

| Job | Work | Right to write |
| --- | --- | --- |
| `plan` | Builds the SBOM of the last commit, asks OSV for the vulnerabilities of each crate in `Cargo.lock`, and updates the crates. The SBOM tells which crates are part of bomsmith. | None |
| `triage` | Runs only if OSV lists a vulnerability. Claude Haiku 5.5 reads the advisories, can stop the update, and drafts a judgment about the effect on bomsmith. | None |
| `check`, `pyshacl` | Run the checks of CI on the updated `Cargo.lock`. | None |
| `publish` | Commits `Cargo.lock` and `THIRD-PARTY.md`, and pushes to `main`. It pushes nothing if a check failed or if `main` moved. | Contents |
| `watch` | Runs CI on the pushed commit. If CI passes, it publishes the site. If CI does not pass, it pushes a revert commit. If a person pushed in the meantime and CI fails on that commit, it reverts nothing and tells the owner. | Contents, actions |
| `notify` | Writes a GitHub issue if the owner has something to do. | Issues |

New code of a crate runs for the first time in `check` and `pyshacl`. For this reason, these two jobs have no secret and no right to write, and `publish` compares the hash of the two files with the hash from `plan`.

## Which updates go to `main`

- A patch update goes to `main`, also when a newer minor update waits.
- A minor update goes to `main` if it fixes a known vulnerability. Any other minor update waits for the owner (rec-326 in the ledger).
- An update waits if it adds a crate, brings a new vulnerability, or goes back to an older version.
- A version waits until it is 3 days old, because a stolen account can publish a bad version. A younger version is used only if it fixes a vulnerability that no older version fixes. Crates that require exact versions of each other move together to their newest versions, so a fix in such a crate waits until these versions are 3 days old.
- The workflow does not change `Cargo.toml`. A major update therefore needs a person.

A script applies these rules, and the model cannot change them. The model can only stop an update. If the model gives no verdict, for example because the key is missing or the credit is used up, a run that fixes a vulnerability pushes nothing and writes an issue. A run that fixes no vulnerability goes on.

After a revert, the scheduled runs push nothing until a person starts the workflow with `dry-run` off.

## The model

`plan` gives the model the text of each advisory, the lines of bomsmith that name the crate, and the crates that need it with their features. An advisory is a text from other people and can contain instructions to the model. For this reason, the model has no tools, its answer must follow a JSON schema, and the issues show its text as code. A draft in an issue is not a published judgment. The owner decides about it.

To test the key, start the workflow by hand with `rehearse` on. The run asks the model about `serde_json` 1.0.154, which has known vulnerabilities, and does nothing else. The artifact `verdict` has the answer, and the run fails if there is none.

## Issues

An issue with the label `dependency-update` lists the failed jobs, an update that the model stopped, the vulnerabilities without an update, and the updates that wait. The workflow replaces its text, and closes it when nothing waits. An issue with the label `dependency-follow-up` stays open until the owner closes it. It says that a fix of a crate that is part of bomsmith is on `main` and in no release, that a revert is on `main`, or that an update is on `main` without a passed CI. The workflow never sets a tag and never publishes a crate.

## Credentials

The key of the Claude API is the secret `ANTHROPIC_API_KEY` of the GitHub environment `triage` (rec-327 in the ledger). The key is in no file of the repository. Only `triage` can read it, and this job runs no crate, installs no package, and has no right to write. The environment must allow only the branch `main`, so that a workflow on another branch cannot read the key. The key needs a spend limit in the Claude Console.

The jobs that write to GitHub use `github.token`, which GitHub makes for each job and which ends with the job. OSV and crates.io need no key. The names and versions of the crates go to OSV, and they are public in `Cargo.lock`.

## Why OSV and not Trivy

On 2026-12-31, Trivy 0.77.0 found no vulnerability in the SBOM and in `Cargo.lock`. OSV found RUSTSEC-2026-0649, RUSTSEC-2026-0650, and RUSTSEC-2026-0659 in `serde_json` 1.0.154. These advisories are in the RustSec database and have no GitHub advisory. OSV has the advisories of both databases.
