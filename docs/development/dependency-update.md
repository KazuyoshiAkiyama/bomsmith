# Vulnerability scan and dependency update

The workflow `.github/workflows/dependency-update.yml` finds vulnerable crates, updates `Cargo.lock`, and pushes the update to `main` without a person. An update that cannot go to `main` by itself becomes a pull request. The workflow runs each day, and a person can start it by hand. `scripts/dependency_update.py` has the rules, and `scripts/test_dependency_update.py` tests them.

## Jobs

| Job | Work | Right to write |
| --- | --- | --- |
| `plan` | Builds the SBOM of the last commit, asks OSV for the vulnerabilities of each crate in `Cargo.lock`, and updates the crates. The SBOM tells which crates are part of bomsmith. The job writes the vulnerabilities that stay on `main` to the summary of the run. | None |
| `triage` | Runs only if the update leaves a vulnerability. Claude Haiku 5.5 reads the advisories and drafts a judgment about the effect on bomsmith. No other job needs the draft. | None |
| `check`, `pyshacl` | Run the checks of CI on the updated `Cargo.lock`. | None |
| `publish` | Asks OSV again, commits `Cargo.lock` and `THIRD-PARTY.md`, and pushes to `main`. It pushes nothing if a check failed, if OSV still lists a vulnerability that the update fixes, or if `main` moved. | Contents |
| `watch` | Runs CI on the pushed commit. If CI passes, it publishes the site. If CI does not pass, it pushes a revert commit. If a person pushed in the meantime and CI fails on that commit, it reverts nothing, and the run fails. | Contents, actions |
| `propose` | Opens a pull request for each update that did not go to `main`, and starts CI on it. | Contents, pull requests, actions |
| `headline`, `attention` | `headline` finds what waits for the owner. If something waits, `attention` fails and has the problem as its name. Otherwise it succeeds. | None |

New code of a crate runs for the first time in `check` and `pyshacl`. For this reason, these two jobs have no secret and no right to write, and `publish` and `propose` compare the hash of the files with the hash from `plan`.

## Which updates go to `main`

- A patch update goes to `main`, also when a newer minor update waits.
- A minor update goes to `main` if it fixes a known vulnerability, or if the crate is not part of bomsmith. Any other minor update becomes a pull request (rec-326 in the ledger).
- An update becomes a pull request if it adds a crate, brings a new vulnerability, or goes back to an older version.
- A version waits until it is 3 days old, because a stolen account can publish a bad version. A younger version is used only if it fixes a vulnerability that no older version fixes. Crates that require exact versions of each other move together to their newest versions, so a fix in such a crate waits until these versions are 3 days old.
- The workflow does not change `Cargo.toml`. It therefore neither makes nor reports a major update.

A script applies these rules. The model has no part in them, so a missing key, used-up credit, or an outage of its API stops no update. An update goes to `main` if the checks pass and a second scan after the checks confirms the fixes. If OSV lists a vulnerability in an updated crate that the plan did not expect, the run fails, and the next run makes a new plan. If some vulnerabilities have no fix, the fixes of the others still go to `main`. [patch-release.md](patch-release.md) releases fixes without the model, but it stops while a crate of bomsmith still has a vulnerability.

After a revert, the scheduled runs push nothing to `main` until `Cargo.lock` changes on `main` or a person starts the workflow with `dry-run` off. A merge of the pull request with the update is such a change.

## The viewer of the site

This workflow does not update spdx3tohtml, the viewer of the site. `.github/workflows/pages.yml` runs `spdx3tohtml@latest`, so each push to `main` and each daily run use the newest version on npm (rec-384 in the ledger). The version has no waiting time and no test before it. If it cannot build the pages, the run fails and the site keeps the last pages. The SBOM page names the version. GitHub turns off the daily run after 60 days without activity in the repository.

## Pull requests

Each update that the rules keep from `main` has a pull request and a branch of its own, such as `dependency-update/b-1` for version 1 of the crate `b`. If a check or a revert stops all updates of a run, they go together to the branch `dependency-update/all`, and the run opens no other pull request. The text gives the reason and the changes.

The next runs keep each pull request at the newest version and at the versions of `main`. They add commits and never force a push. They close a pull request that is no longer needed, and leave its branch. If a new version is too young, the pull request stays as it is until the version is old enough. A pull request that the owner closes comes back only with other versions. After a commit of a person on the branch of an open pull request, the workflow does not touch that branch.

The repository setting "Allow GitHub Actions to create and approve pull requests" must be on. If it is off, `propose` fails.

`propose` starts CI on the branch itself. GitHub adds a second CI run, which waits for an approval, to each pull request that a workflow opens or changes. After the merge, GitHub shows this run as failed, although none of its jobs ran. `propose` therefore deletes it. It never deletes a run that someone approved.

## The model

`triage` asks the model only about the vulnerabilities that the update leaves, and not about notices. If the model gives no draft, the summary of the run says why, and the run goes on.

The model gets the text of each advisory, the lines of bomsmith that name the crate, and the crates that need it with their features. An advisory is a text from other people and can contain instructions to the model. For this reason, the model has no tools, its answer must follow a JSON schema, and the pull requests and the summary show its text as code. A draft is not a published judgment. The owner decides about it.

To test the key, start the workflow by hand with `rehearse` on. The run asks the model for drafts about `serde_json` 1.0.154, which has known vulnerabilities, and does nothing else. The artifact `verdict` has the answer, and the run fails if there is none.

## What needs the owner

No workflow of this repository opens an issue. A run fails if something waits for the owner, and GitHub then sends its usual message about a failed run (rec-399 in the ledger). The name of the failed job says what the problem is, for example "Pull request #7 waits for you: Update b to 1.1.0". If there are several problems, the name has the first one and the number of the others, and the summary of the run lists all of them.

These states fail a run:

- A job failed, or the second scan did not confirm a fix. After a push to `main` whose CI did not pass, the name says whether a revert is on `main`.
- A pull request of this workflow is open.
- No update fixes a vulnerability, or the owner closed the pull request with the fix.

A fix that only waits until its version is 3 days old does not fail a run, and neither does a notice, for example that nobody maintains a crate. The summary of the run lists both.

Each daily run fails until nothing waits. To check earlier, start a new run. "Re-run failed jobs" keeps the old name, because `headline` does not run again. The name of the run itself stays `dependency-update`, because GitHub sets it before the first job starts. `scripts/attention.py` makes the name, and [patch-release.md](patch-release.md) uses it in the same way.

This workflow never sets a tag and never publishes a crate. [patch-release.md](patch-release.md) describes the workflow that releases a fix.

## Credentials

The key of the Claude API is the secret `ANTHROPIC_API_KEY` of the GitHub environment `triage` (rec-327 in the ledger). The key is in no file of the repository. In the workflow, only `triage` gets it, and this job runs no crate, installs no package, and has no right to write. The environment must allow only the branch `main`, so that a workflow on another branch cannot read the key. The key needs a spend limit in the Claude Console.

The jobs that write to GitHub use `github.token`, which GitHub makes for each job and which ends with the job. OSV and crates.io need no key. The names and versions of the crates go to OSV, and they are public in `Cargo.lock`.

## Why OSV and not Trivy

On 2026-12-31, Trivy 0.77.0 found no vulnerability in the SBOM and in `Cargo.lock`. OSV found RUSTSEC-2026-0649, RUSTSEC-2026-0650, and RUSTSEC-2026-0659 in `serde_json` 1.0.154. These advisories are in the RustSec database and have no GitHub advisory. OSV has the advisories of both databases.
