# Results of running bomsmith output through scanners

SBOMs that bomsmith converted (SPDX 2.3 JSON and tag-value, SPDX 3.0.1, and CycloneDX 1.6) were run through open-source scanners and checkers that read an SBOM, to see whether they read the conversion the same way as the original (2026-10-25). Problems found in bomsmith were fixed (section 5). Problems on the scanner side were not fixed (section 6). On 2026-11-02 this environment could reach each tool's real vulnerability database, so the same comparison was run again (section 8).

## 1. Method

### 1.1 Tools

| Tool | Version | How it was used |
| --- | --- | --- |
| Syft | 1.55.0 | `syft convert` (the same reader Grype uses to read an SBOM) |
| Grype | 0.121.0 | `grype sbom:<file>` |
| Trivy | 0.76.1 | `trivy sbom` (the package list comes from the license scanner, and vulnerabilities come from a database built for this test) |
| OSV-Scanner | 2.7.0 | `osv-scanner scan source -L <file> --offline-vulnerabilities` |
| Dependency-Track | 4.14.6 | An API server was run in this environment, the BOM was registered, and the components were counted (CycloneDX only) |
| sbomqs (Interlynk) | 2.1.3 | Quality score |
| sbom-scorecard (eBay) | 0.0.7 | Quality score |
| ntia-conformance-checker | 6.0.0 | NTIA minimum elements (SPDX 2 only) |
| sbom-utility (CycloneDX) | 1.0.1 | Schema check |
| cyclonedx-cli | 0.33.1 | Schema check |

- **Vulnerability databases** (sections 2 to 7). As of 2026-10-25, this environment could not reach the sites that distribute each tool's database (grype.anchore.io, ghcr.io, api.osv.dev, and NVD). Results on the real databases are in section 8. From the GitHub Advisory Database (OSV format on GitHub, about 37,000 GitHub-reviewed advisories), three databases were built. Grype's v6 database is SQLite of the published schema 6.1.10. Trivy's database is BoltDB, using the same conversion as trivy-db's `ghsa`. OSV-Scanner's offline database is a zip per ecosystem. The three scanners match the same information, so a difference is a difference in how the SBOM is read. The set is language packages only (npm, PyPI, Go, crates.io, Maven, NuGet, and similar). OS packages (Debian and Ubuntu), Yocto, and matching by CPE (NVD) are out of scope.
- **Commercial tools** (Snyk, Black Duck, FOSSA, Mend, and similar) were not tried. A trial also needs an account and a token.

### 1.2 Inputs

| Name | Format | How it was made | Components |
| --- | --- | --- | --- |
| syft-ubuntu-s and syft-ubuntu-c | SPDX 2.3 JSON and CycloneDX 1.7 | Syft scanned this environment (Ubuntu) | 2,962 (64,000 files) |
| cdxgen-npm, cdxgen-go, and cdxgen-py | CycloneDX 1.6 | cdxgen | 219 to 501 |
| cargo-rust | CycloneDX 1.5 | cargo-cyclonedx (of bomsmith itself) | 126 |
| shelter-chronicle, shelter-powershell, shelter-k8s, and shelter-redis | SPDX 2.2 JSON and tag-value, and CycloneDX 1.4 | bom-shelter (Syft, Microsoft SBOM Tool, k8s bom, and cyclonedx-npm) | 135 to 515 |
| aosp | SPDX 2.3 JSON | AOSP CI | 727 (9,000 files) |
| yocto-agl | SPDX 3.0.1 | Yocto (AGL, 90 MB) | 7,290 |
| yocto22-openssl and yocto22-curl | SPDX 2.2 JSON | Yocto (a recipe document) | 1 |
| kernel-src | SPDX 3.0.1 | Linux `make sbom` | 2,333 files |
| zephyr | SPDX 2.3 tag-value | Zephyr `west spdx` | 1 (282 files) |

Each input was converted with bomsmith into 4 formats. The policy was annotate for every conversion. Every tool was run on the 80 files in total, the originals and the conversions.

## 2. Which formats can be read

| Format | Syft and Grype | Trivy | OSV-Scanner | Dependency-Track | sbomqs | sbom-scorecard | NTIA | sbom-utility |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| SPDX 2.3 JSON | yes | yes | yes | no (CycloneDX only) | yes | yes | yes | yes |
| SPDX 2.3 tag-value | yes | yes | yes | no | yes | yes | yes | no (JSON only) |
| SPDX 3.0.1 | partial (below) | no | no | no | partial (the score is low) | no (fixed at 25 points) | no | no |
| CycloneDX 1.6 | yes | yes | yes | yes | yes | no (0 or 25 points) | n/a | yes |

- **Only Syft and Grype can read SPDX 3.0.1.** Even they cannot read a document that refers to an element in another document, or a document whose `@context` is an array (the Linux kernel). The cross-document case is a reference declared in `ExternalMap`, converted from an SPDX 2 `DocumentRef-` (Zephyr, Yocto 2.2, and k8s). Syft's SPDX 3 reader (spdx/tools-golang) has no code that accepts an external element. That was confirmed in the source.
- **An SBOM that exists only as SPDX 3 can be scanned after conversion.** Left as it was, Yocto's SPDX 3 could not be read by Trivy or OSV-Scanner, and Grype reported 0. As SPDX 2.3, Trivy read 136 packages, and OSV-Scanner read 796 packages and 11 vulnerabilities.
- sbom-scorecard cannot score CycloneDX 1.6 correctly. The original cdxgen BOM also scores 0. A 1.4 BOM scores 100.

## 3. Original against the conversion

Vulnerability counts, matched against the GitHub Advisory Database. "Original" is the original SBOM. The other columns are bomsmith's output. Each cell is OSV / Grype / Trivy.

| Input | Tool | Original | CycloneDX | SPDX 2.3 JSON | tag-value | SPDX 3 |
| --- | --- | --- | --- | --- | --- | --- |
| cdxgen-py | OSV / Grype / Trivy | 107 / 144 / 144 | 107 / 144 / 144 | 107 / 144 / 144 | 107 / 144 / 144 | n/a / 144 / n/a |
| cdxgen-go | OSV / Grype / Trivy | 15 / 16 / 15 | same | same | same | n/a / 16 / n/a |
| shelter-chronicle | OSV / Grype / Trivy | 176 / 176 / 176 | same | same | same | n/a / 176 / n/a |
| shelter-powershell | OSV / Grype / Trivy | 26 / 26 / 26 | same | same | same | n/a / 26 / n/a |
| shelter-redis | OSV / Grype / Trivy | 102 / 102 / 76 | 102 / 102 / 76 | 102 / 102 / 102 | 102 / 102 / 102 | n/a / 102 / n/a |
| syft-ubuntu-c | OSV / Grype / Trivy | 0 / 280 / 280 | same | same | same | unreadable |

- On every input that could be matched, a rewrite into the same format (CycloneDX to CycloneDX, SPDX 2 to SPDX 2) produced the same vulnerabilities as the original, after the fixes in section 5. Every difference that appears when the format changes is explained by the scanner reading each format differently (section 4). For example, Trivy reads fewer packages from the shelter-redis CycloneDX document than from SPDX.
- The counts of packages, purls, CPEs, and licenses that are read are also the same for the original and the conversion when the format is the same. That comparison used Syft, Trivy, and Dependency-Track. In another format, the package count Syft reads goes up for AOSP (363 to 727, section 4) and for Yocto's SPDX 3. The original has 7,704 packages, but Syft's SPDX 3 reader reads only 7,290. After conversion the count is 7,704. Dependency-Track accepted all 18 of bomsmith's CycloneDX documents. The original shelter-redis was rejected because of the shape of a URL (section 5). Where the original could also be registered (the 3 cdxgen documents, cargo-rust, and syft-ubuntu-c), the counts of components, purls, and licenses matched the original. For syft-ubuntu-c those counts are 65,378, 2,329, and 1,238. Conversion to CycloneDX turns files into components as well, so the component counts in Dependency-Track and sbomqs grow by the number of files.
- Left as in the original, a Yocto 2.2 CPE is not read as a CPE by Syft. The type is the RDF form `http://spdx.org/rdf/references/cpe23Type`. After conversion it is read as a CPE. The reader was fixed on 2026-10-25.
- The sbomqs score rises a little from CycloneDX to SPDX 2.3 (cdxgen-npm, 6.96 to 7.30) and falls from SPDX to CycloneDX (shelter-powershell, 6.96 to 5.38). Files are also counted as components, so the share of components that have a version and a purl falls.

## 4. Detections that rose or fell after conversion

These differences come from how the scanner reads each format.

- **Grype and AOSP.** Grype matches a package that has no type (no purl) by name alone, against every ecosystem (the stock matcher). AOSP's `TensorFlow` package has a version that is a commit hash or a build fingerprint, and it falsely matches PyPI tensorflow vulnerabilities (439 on the original). In the converted SPDX 2.3, the package count Syft reads rises from 363 to 727, and the false positives rise as well (882). Syft does not read the originating package of the original `GENERATED_FROM`, but it does read the inverted `GENERATES` that bomsmith writes. SPDX 3 has only `generates`. On CycloneDX the false positives fall to 0.
- **Grype and SPDX written by Syft.** Between the SPDX and the CycloneDX that Syft itself wrote, Grype's Python detections differ by 35 (SPDX 245, CycloneDX 280). After bomsmith's conversion, the count is still the count for the original format.
- **Trivy and CycloneDX.** On shelter-redis, Trivy reads 436 packages from CycloneDX and 515 from SPDX, and the vulnerabilities are 76 and 102. The original CycloneDX gives the same counts.
- **OSV-Scanner and the CycloneDX name.** OSV-Scanner matches a CycloneDX component by `name`, not by purl. That was confirmed in the osv-scalibr source. On SPDX it uses the name from the purl. A Yocto component is named `python3-pip-native` and its purl is `pkg:pypi/pip`, so CycloneDX does not find it (11 on Yocto SPDX 2.3, 1 on CycloneDX).
- **`metadata.component`.** Grype, Trivy, and OSV-Scanner do not match `metadata.component` (the subject of the BOM). An SBOM with one component (a Yocto recipe document), converted to CycloneDX, matches nothing. On SPDX 2.3, Grype matches 1. That is what CycloneDX specifies, but it is easy to miss.

## 5. bomsmith problems that were found (fixed)

1. **In CycloneDX, every component under the root was placed inside `metadata.component`.** Converting Syft's SPDX, where the directory root `CONTAINS` every package, left OSV-Scanner with no packages. The original CycloneDX has 2,325. Children of the root are now placed in the top-level `components`, and `contains` is kept as the property `bomsmith:cdx-contained-by` (section 5 of `docs/development/mapping/spdx3-cdx16.md`).
2. **The SPDX 2.3 tag-value writer emitted an external reference whose target was empty (`ExternalRef: <text>OTHER buildMeta </text>`).** Syft, Trivy, and sbomqs could not read the whole document. The value comes from a CycloneDX external reference that has no URL. A target that is empty, or that contains whitespace, is no longer written, and a loss is recorded.
3. **In SPDX 2 JSON, an item whose value is `null` made the whole element unreadable.** Microsoft SBOM Tool's `"hasFiles": null` did this to all 330 packages. The item is now read as absent, and warning `spdx2/null-value` is emitted.
4. **Dependency-Track would not accept a CycloneDX URL.** `git@github.com:org/repo.git` is not an RFC 3987 IRI reference. The original shelter-redis could not be registered. bomsmith's output was made registrable by rewriting the URL to `ssh://git@github.com/org/repo.git`.
5. **CycloneDX `email` was given a value that is not an email address.** Syft writes `name (A <a@x>, B <b@y>)`. sbom-utility reported a schema violation. On read, if the text inside the parentheses is not one email address, it is treated as part of the name. On write, the field is written only when the value has the form of an address. The URL in npm's `name <email> (URL)` was also read as an email. The same fix covers it.
6. **CycloneDX `group` was not included in the SPDX name.** `@babel` and `core` became only `core`. Grype and Trivy match by name, so the shelter-redis SPDX result was short by 4. For npm and Composer the name is now `group/name`.
7. **SPDX 2 `Creator: Organization:` was silently dropped in CycloneDX.** It is now `metadata.manufacturer`, which in 1.6 is the organization that created the BOM. A tool string of the form `name-version` is split into `name` and `version` (sbomqs `sbom_tool_version`).

## 6. Problems on the scanner side (not fixed)

- Trivy, OSV-Scanner, Dependency-Track, sbom-utility, and the NTIA checker cannot read SPDX 3. Syft cannot read a reference to an external element, or an `@context` that is an array (section 2).
- OSV-Scanner matches a CycloneDX component by `name`, and it does not read a component under `metadata.component` (section 4).
- Grype matches a package that has no type by name alone, which produces false positives (section 4).
- SPDX written by Syft contains relationships with no target (12 of them). bomsmith reports them and converts them unchanged. Once the result is SPDX 3, Syft itself cannot read it.
- sbom-scorecard cannot score CycloneDX 1.6. Dependency-Track drops the connection when a BOM sent as JSON is larger than about 20 MB. Multipart can send that BOM.
- Syft's SPDX reader does not read a CPE of type `cpe22Type`, and it leaves the type of a package with no purl empty. Grype then matches that package by name alone (false positives on AOSP, section 8.2).
- Trivy decides that an SPDX package is an OS only from the SPDXID prefix `SPDXRef-OperatingSystem` (section 8.2). Trivy and OSV-Scanner do not match `pkg:yocto` (section 8.3).
- Grype runs out of memory on a whole Yocto image, because kernel modules carry the kernel CPE (section 8.3).
- sbom-cve-check reads only the Yocto shape. The document root is `software_Sbom`, and SPDX 2 is one file per recipe (section 8.3).

## 7. Reproduction

The scripts for this work were left in the working directory and were not added to the repository, because they depend on external tools and external data. Database creation is `grypedb.py` and `trivydb.py`. The scans are `run.py`, `osv.py`, `vuln.py`, and `dt.py`. The summary is `report.py`. Section 8 adds the scan against the real databases (`real.py`), the summary `report-real.py`, and the sbom-cve-check database settings `db.toml`.

## 8. Re-check on the real databases (2026-11-02)

Once access to those hosts was allowed, the comparison in section 3 was run again on the database each tool distributes. A matcher for Yocto and the official SPDX 3 validator were added. The conversions were rebuilt with bomsmith after the fixes in section 5 and in section 8.4 below.

### 8.1 Tools and databases

| Tool | Database |
| --- | --- |
| Grype 0.121.0 | The v6 database from grype.anchore.io (schema 6.1.10, built on 2026-11-02). NVD, GHSA, the distributions, Bitnami, and similar sources |
| Trivy 0.76.1 | trivy-db from ghcr.io (updated on 2026-11-02) |
| OSV-Scanner 2.7.0 | Queries to api.osv.dev (online) |
| sbom-cve-check 1.3.5 | NVD (fkie-cad/nvd-json-data-feeds, fetched on 2026-10-25). It matches Yocto SPDX 3 by CPE and applies Yocto's VEX (`cve-status`) |
| spdx3-validate 0.0.7 | Checks SPDX 3.0.1 as JSON Schema and as SHACL shapes. This is SPDX's official validator |

### 8.2 Original against the conversion

Detection counts. Each cell is Grype / Trivy / OSV-Scanner. "Original" is the format of the original SBOM. In this section, n/a means the tool cannot read the document. Trivy and OSV-Scanner do not read SPDX 3. OSV-Scanner treats an SBOM that has no matchable package as an error, including a CycloneDX document that has only `metadata.component`, and kernel-src, which is files only.

| Input | Original | CycloneDX | SPDX 2.3 JSON | tag-value | SPDX 3 |
| --- | --- | --- | --- | --- | --- |
| cdxgen-py | 156 / 156 / 265 | same | same | same | 156 / n/a / n/a |
| cdxgen-go | 41 / 37 / 53 | same | same | same | 41 / n/a / n/a |
| cdxgen-npm | 5 / 5 / 5 | same | same | same | 5 / n/a / n/a |
| cargo-rust | 0 / 0 / 2 | same | same | same | 0 / n/a / n/a |
| shelter-chronicle | 280 / 273 / 454 | same | same | same | 280 / n/a / n/a |
| shelter-powershell | 28 / 28 / 28 | same | same | same | 28 / n/a / n/a |
| shelter-redis (the original is CycloneDX) | 106 / 79 / 106 | same | 106 / 107 / 106 | 106 / 107 / 106 | 106 / n/a / n/a |
| syft-ubuntu-c (the original is CycloneDX) | 6,554 / 945 / 1,990 | same | 6,554 / 719 / 1,127 | same as SPDX 2.3 JSON | unreadable |
| syft-ubuntu-s (the original is SPDX) | 6,518 / 719 / 1,127 | 6,554 / 719 / 1,990 | same | same | unreadable |
| aosp | 751 / 0 / 0 | 314 / 0 / 0 | 1,515 / 0 / 0 | 1,515 / 0 / 0 | 751 / n/a / n/a |
| yocto22-curl | 0 / 0 / 0 | 54 / 0 / n/a | 54 / 0 / 0 | 54 / 0 / 0 | unreadable |
| yocto22-openssl | 0 / 0 / 0 | 23 / 0 / n/a | 23 / 0 / 0 | 23 / 0 / 0 | unreadable |
| yocto-agl (the original is SPDX 3) | Grype stops / n/a / n/a | Grype stops / 1 / 2 | Grype stops / 1 / 30 | same | not tried / n/a / n/a |
| zephyr, kernel-src, and shelter-k8s | 0 or n/a | 0 or n/a | 0 or n/a | 0 or n/a | 0 or unreadable |

- **Within one format, the original and the conversion report the same detections, except for AOSP.** The match holds down to the pair of vulnerability id and component. AOSP grows from 751 to 1,515 on SPDX 2.3 to SPDX 2.3, for the same reason as in section 4. Syft reads the originating package through `GENERATES`.
- **A difference across formats is the same difference the two original formats already show.** Syft wrote both an SPDX document (syft-ubuntu-s) and a CycloneDX document (syft-ubuntu-c) from the same scan. As originals they already differ. Grype reports 6,518 and 6,554, Trivy reports 719 and 945, and OSV reports 1,127 and 1,990. After bomsmith's conversion, the count is the one that belongs to the output format.
  - Trivy decides the OS from the SPDXID prefix `SPDXRef-OperatingSystem` (`pkg/sbom/spdx/unmarshal.go` in Trivy 0.76.1). Neither SPDX written by Syft nor SPDX written by bomsmith uses that name, so Ubuntu packages are not matched, and those 226 vulnerabilities do not appear. In CycloneDX, a component of type `operating-system` can be used for that decision.
  - Every OSV-Scanner difference is the Go standard library (`stdlib`). The version is queried as `go1.22.2` on CycloneDX and as `1.22.2` on SPDX. 1,141 appear only on CycloneDX, and 278 appear only on SPDX.
- **A converted Yocto 2.2 recipe document can be matched by Grype on CPE** (curl 54, openssl 23). Both originals are 0. The original CPE type is the RDF form `http://spdx.org/rdf/references/cpe23Type`, which Syft does not read as a CPE (section 3). Trivy and OSV-Scanner do not match by CPE, so they stay at 0.
- **On AOSP, the way matching works changes with the format.** In SPDX, Syft leaves the package type empty, and Grype matches Bitnami vulnerabilities by name alone. The version is a commit hash or a build fingerprint, so the comparison is meaningless. TensorFlow alone accounts for 701. In CycloneDX the type becomes `UnknownPackage`, name matching is skipped, and the match uses CPE (50 components), compared on the CPE version (libxml2 81, curl 59, and similar). Syft's SPDX reader does not read a CPE of type `cpe22Type` (48 of AOSP's 50 CPEs). CycloneDX `cpe` is read even when it is in 2.2 form.
- One OSV-Scanner query returned 0 with no error (the 2,325 packages of syft-ubuntu). A retry returned 1,990. On an online match, a result of 0 has to be checked again.

### 8.3 The Yocto SBOM

- **Grype runs out of memory (8 GB) on the whole AGL image and stops.** Yocto's CPE has `part` `*`, and every kernel-module package (1,884 of them) carries the kernel CPE (`cpe:2.3:*:*:linux_kernel:…`). About 1,000 kernel CVEs match per package. The first 20 packages alone, 5 of them kernel modules, come to 5,065. Setting the CPE `part` to `a` brings that to 5. The original SPDX 3, bomsmith's SPDX 2.3, and bomsmith's CycloneDX all behave the same way. The problem is this combination of data and scanner (`docs/notes/yocto-spdx3-sbom.md` section 2.5).
- With the kernel modules removed, 5,819 packages remain, and Grype's detections agree between SPDX 2.3 and CycloneDX (13,524 findings, 1,498 CVEs, 1,250 packages). CycloneDX before the fix was short by 89, because it dropped the second and later CPEs (section 8.4).
- **sbom-cve-check agreed completely between the original SPDX 3 and the SPDX 3 that bomsmith wrote back.** The CSVs are identical. 190 recipes, 19,837 rows, of which affected is 1,240, fixed is 18,551, and not_affected is 46. bomsmith's output before the fix could not be read (section 8.4).
- sbom-cve-check reads only SPDX 3 whose document root is exactly one `software_Sbom` (the Yocto shape). SPDX 3 converted from SPDX 2.2 for curl and for openssl could not be read. It was reported as having no Sbom. By the user's decision, bomsmith's SPDX 3 was given this shape (`docs/development/open-questions.md` B21). After that fix, SPDX 3 converted from SPDX 2.2, from SPDX 2.3 tag-value, and from CycloneDX can also be read. The matcher still selects only packages whose purpose is `install` or `specification` (the Yocto shape), so the result is 0 rows. SPDX 2 input is accepted only as Yocto's per-recipe file layout, a directory or a `.spdx.tar`, so a single-document SPDX 2 cannot be tried.
- Trivy and OSV-Scanner do not match `pkg:yocto`. In a Yocto SBOM, the only components that match are those with a PyPI purl or a crates.io purl. The detections are 1 for Trivy and 30 for OSV-Scanner. OSV-Scanner's CycloneDX result (2) is smaller because of the name match in section 4.

### 8.4 bomsmith problems that were found (fixed)

1. **The CPE written to CycloneDX was the first in dictionary order.** Yocto puts the CPE that matches NVD first. For curl, `curl:curl` was selected, and Grype's detection count was 0. The first CPE in document order is now the one that is written.
2. **The second and later CPEs were dropped in CycloneDX** (a loss). A CPE 2.3 is now the property `syft:cpe23`, which Syft writes and which Syft and Grype read. On read, that property is turned back into a CPE. Grype's detections on the AGL CycloneDX document became the same as on SPDX 2.3.
3. **A timestamp with a fractional second was written to SPDX 3 unchanged** (Syft's `2021-11-13T19:38:32.447065011Z`). An SPDX 3 timestamp is `YYYY-MM-DDThh:mm:ssZ`, and spdx3-validate reported a schema violation. The fraction of a second is truncated, the offset is converted to UTC, and that value is written.
4. **An SPDX 3 extension property was read with its type dropped.** Yocto's `is-native: true` was read as the string `"true"` and written as `["true"]`. The SPDX Python bindings, which sbom-cve-check uses, could not read that. A JSON boolean or number is read with a JSON-LD type (`xsd:boolean`, `xsd:integer`, or `xsd:double`). A single value is written without an array around it.

### 8.5 Check against the official data

- **SPDX License List.** The bundled identifiers (3.29.0, 740 licenses and 86 exceptions, with the deprecated mark) matched the list published on spdx.org (3.29.0, 2026-09-16).
- **SPDX 3.0.1.** The bundled model (`spdx-model.ttl`) and the context are byte-for-byte the same as the files published on spdx.org. The JSON Schema differs. `schema/3.0.1/spdx-json-schema.json` on spdx.org (updated on 2025-11-21) was rebuilt so that each class uses `if`, `then`, and `else`, and that file is not the gh-pages edition of spdx-spec that is bundled. The set of classes is the same, and the 4 files that were tried passed on both (`crates/bomsmith-model/data/README.md`).
- **CycloneDX.** The bundled JSON Schemas (1.2 to 1.7, including `spdx`, `jsf`, and `cryptography-defs`) are the same JSON as the files published on cyclonedx.org. The only byte differences are formatting.
- **spdx3-validate.** bomsmith's SPDX 3 output passed, with the following exceptions. shelter-chronicle and aosp each have two elements with the same SPDXID in the original SBOM (bomsmith warns), so one element ends up with two `software_sourceInfo` values and two `name` values. That is a problem in the data. syft-ubuntu-c (64,000 elements) did not finish in 40 minutes. yocto-agl, which is larger, was not tried. The original kernel-src has an `@context` that is an array, so spdx3-validate does not read it.

### 8.6 What was not tried

- **Vulnerability matching in Dependency-Track.** An NVD mirror is several GB, and the work area had about 6 GB free. The previous attempt ran out of space where the data was stored. Grype, Trivy, OSV-Scanner, and sbom-cve-check had already matched the same databases, so this was left out.
- **cve-bin-tool.** Fetching NVD is equally large. Matching of Yocto CPEs against NVD was checked with sbom-cve-check.
- **Fetching the real data again.** The AGL, AOSP, and kernel SBOMs are copies that were received or built earlier.
- Commercial tools, for the same reason as in section 1.1.

## 9. Passing VEX to Grype (2026-11-03)

bomsmith's OpenVEX output (ADR 0007) was passed to Grype's `--vex`, to see whether the VEX changes the match result. The VEX formats Grype accepts are OpenVEX and CSAF. It reads neither CycloneDX `vulnerabilities[].analysis` nor SPDX 3 VEX. That is the same as its treatment of SPDX 2.3.

- Input. AGL Vimba 22.0.1 as SPDX 3, the same document as `cargo xtask fetch-agl`. It has 391 Yocto VEX statements (`security_Vex*`, built from `cve-status`). fixed is 285, not_affected is 105, and affected is 1.
- Conversion. `bomsmith convert --to openvex`. An assessment such as CVSS is dropped, because OpenVEX has nowhere to put it. The policy is `"spdx3-to-openvex/unsupported" = "drop"`. Also `bomsmith convert --to cdx`, with the kernel modules removed. If the modules are included, Grype runs out of memory and exits in this environment (`yocto-spdx2-sbom.md`).
- Product identifiers. `pkg:yocto` 379, `pkg:pypi` 11, and `pkg:cpan` 1. Every statement has one product.
- Result, on Grype 0.121.0 and the same database as in section 8.1. Without VEX, 8,488. With `--vex`, 4,234. 4,254 moved into `ignoredMatches`. The reasons are VEX fixed 3,208 and not_affected 1,046. An affected statement does not suppress a match, which is correct.
- One statement removes many matches because a Yocto binary package (`-dev`, `-dbg`, and similar) carries the same purl as its recipe, so the VEX attached to the recipe matches every one of those packages. The unit of Yocto's VEX is a recipe, and the unit of Grype's match is a package. Those units differ, but the purl is the same, so the result follows what Yocto intended.
- The match key is the purl. If the OpenVEX product `@id` is a purl, Grype compares it with the component's purl. When the product has a purl, bomsmith sets `@id` to that purl. Otherwise it sets `@id` to the element IRI (`docs/development/mapping/spdx3-openvex.md`). A product whose id is an IRI matches nothing in Grype.

The same SPDX 3, converted with `bomsmith convert --to csaf` to CSAF 2.0 VEX and passed to `--vex`, gave the same result as OpenVEX. Of 8,488, 4,254 were suppressed (fixed 3,208 and not_affected 1,046). Yocto's vulnerabilities have no description, so the `notes` entry that the CSAF VEX profile requires is missing. The file was written with the loss `spdx3-to-csaf/profile` set to drop. Grype still reads that file.

CycloneDX VEX, a BOM with no components whose `affects[].ref` is a BOM-Link, can be passed to Grype by merging it with the SBOM it points at (`bomsmith merge`) and converting the result to OpenVEX. See the BOM-Link in `formats.md` section 11.
