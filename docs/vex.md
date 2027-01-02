# How the vex commands decide about claims

[Japanese](ja/vex.md)

`bomsmith vex merge` chooses one claim when several claims are about the same vulnerability and product, and `bomsmith vex drift` finds the claims that no longer fit the SBOM of today. This document specifies how both decide. [Work with VEX documents](usage.md#work-with-vex-documents) describes all `vex` commands, their options, and their files.

## What a claim is

A claim is what one author says about one vulnerability in one product, such as `not_affected` with a justification. A claim can also name a part of the product.

- **Same vulnerability.** The CVE identifier decides, or another identifier when there is no CVE. An alias counts as well.
- **Same author.** The name and the email address decide. `Acme` and `Acme <security@example.com>` are two authors. Claims without an author count as claims of one author.
- **Same product.** The [rules of `merge` for components](merging.md#which-components-are-the-same) decide.
- **Same part.** A claim about a part of a product and a claim about the whole product are two claims. Neither replaces the other.

## How vex merge chooses a claim

`vex merge` first takes the newest claim of each author. When the claims that are left have different statuses, a policy decides between the authors. It cannot decide between two claims of one author with the same time.

### Claims of two authors

In this example, `Acme` changed its claim on 1 February, and `Upstream` states another status. A dashed box is a claim that does not count.

**Inputs**

![Inputs](assets/figures/vex-merge-inputs.svg)

The three inputs have one claim each about `CVE-2026-0001` in `shop` 1.0.

**Newest of each author**

![Newest of each author](assets/figures/vex-merge-newest.svg)

The older claim of `Acme` does not count. The other two have different statuses, so without a policy `vex merge` lists the claims and exits with 1.

**With a policy**

![With a policy](assets/figures/vex-merge-policy.svg)

The policy puts `Acme` first, so the output has `not_affected`.

```toml
authors = ["Acme", "Upstream"]
```

### Results of the rules

All claims in this table are about `CVE-2026-0001` in `shop` 1.0. The policy is the one above.

| Claims | Policy | Status in the output |
| --- | --- | --- |
| `Acme`: `affected` on 1 January, `not_affected` on 1 February | No | `not_affected` |
| `Acme`: `affected` and `not_affected`, both on 1 January | No | None, exit code 1 |
| `Acme`: `not_affected`. `Upstream`: `not_affected` | No | `not_affected`, from the newer claim |
| `Acme`: `not_affected`. `Upstream`: `affected` | No | None, exit code 1 |
| `Acme`: `not_affected`. `Upstream`: `affected` | Yes | `not_affected` |
| `Acme`: `not_affected`. `Upstream`: `affected` | With the exception below | `affected` |
| `Acme`: `not_affected`. `Upstream`: `affected` for the part `log` | No | `affected` and `not_affected` |

An exception decides for one vulnerability or product and takes precedence over `authors`.

```toml
[[exception]]
vulnerability = "CVE-2026-0001"
product = "pkg:npm/shop@1.0"
author = "Upstream"
reason = "The upstream project tested this version"
```

## How vex drift checks a claim

A claim with a version is about that version of a product and what it contained at that time. A claim about a Package URL without a version is about every version. `vex drift` compares a claim with the SBOM of today. With `--approved`, it also compares that SBOM with the one for which the team accepted the claim.

### What a claim rests on

In this example, `Acme` claims that `CVE-2026-0001` does not affect `shop` 1.0. `shop` needs `log`, and its developers use `linter`. A red box changed and makes the claim a violation.

**Approved SBOM**

![Approved SBOM](assets/figures/vex-drift-approved.svg)

The claim rests on `shop` 1.0 and `log` 2.0. It does not rest on `linter`, because `shop` needs it only for the development.

**`version-changed`**

![version-changed](assets/figures/vex-drift-version.svg)

The SBOM has only `shop` 1.1, and no claim is about this version.

**`basis-changed`**

![basis-changed](assets/figures/vex-drift-basis.svg)

`shop` is the same, but `log` is now 2.1. Code that the vulnerability needs can now be in use, so check the claim again. The new version of `linter` is no finding.

### Findings by status

The approved SBOM of this table is the one of the figure. In the last three rows, a scanner also finds `CVE-2026-0001`.

| Claim about `shop` 1.0 | SBOM of today | Finding |
| --- | --- | --- |
| `not_affected` | No change | None |
| `not_affected` | `log` 2.1 | `basis-changed` |
| `not_affected` | `linter` 3.1 | None |
| `affected` | `log` 2.1 | None |
| `not_affected` | `shop` 1.1 | `version-changed` |
| `not_affected` | No `shop` | `product-gone` |
| `fixed` | The scanner names `shop` | `fixed-but-detected` |
| `fixed` | The scanner names `log` | `fixed-but-detected` |
| `affected` | The scanner names `shop` | None |

`product-gone` is a warning, and the other findings are violations. `vex drift` exits with 1 when it finds a violation.

### What no finding means

`vex drift` can check only what its inputs state. Without `--approved`, it does not find `basis-changed`, and without `--detected`, it does not find `fixed-but-detected` and `undecided`. A `not-checked` line names the checks that did not run. An SBOM also has to state what the product needs. When it does not list `log`, or has no relationship from `shop` to `log`, `vex drift` does not find a change of `log` and prints no line about it.
