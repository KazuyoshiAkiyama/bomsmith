//! The differential test of the document-level projection (task W7).
//!
//! For each SPDX 3 input, bomsmith 0.1 (frozen) writes the graph as
//! N-Triples and the SPDX 2.3 document; the Lean oracle projects the same
//! N-Triples. The document-level summaries are compared, and the invariants
//! I1, I4, I5 and I7 are checked on 0.1's SPDX 2.3 output.
//!
//! `BOMSMITH_01` names the 0.1 binary; the oracle is
//! `formal/.lake/build/bin/oracle` (`lake build oracle`).

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use regex::Regex;
use serde_json::Value;

/// One side's document-level summary, ids normalized.
#[derive(Debug, PartialEq, Eq)]
struct Summary {
    namespace: String,
    describes: BTreeSet<String>,
    external_refs: BTreeSet<(String, String)>,
    elements: u64,
    element_losses: BTreeSet<String>,
}

fn run(cmd: &mut Command) -> Result<Vec<u8>, String> {
    let out = cmd.output().map_err(|e| format!("{cmd:?}: {e}"))?;
    if out.status.success() {
        Ok(out.stdout)
    } else {
        Err(format!(
            "{cmd:?}: {}\n{}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        ))
    }
}

struct Norm {
    hashed: Regex,
}

impl Norm {
    fn new() -> Result<Norm, String> {
        Ok(Norm {
            // Identifiers made from hashes differ between the two sides.
            hashed: Regex::new(r"(SPDXRef|DocumentRef|LicenseRef|bomsmith)-[0-9a-f]{6,}\b")
                .map_err(|e| e.to_string())?,
        })
    }
    fn id(&self, s: &str) -> String {
        self.hashed.replace_all(s, "$1-#").into_owned()
    }
}

fn strs(v: &Value) -> Vec<String> {
    v.as_array()
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

fn lean_summary(v: &Value, n: &Norm) -> Summary {
    Summary {
        namespace: n.id(v["documentNamespace"].as_str().unwrap_or_default()),
        describes: strs(&v["describes"]).iter().map(|s| n.id(s)).collect(),
        external_refs: v["externalDocumentRefs"]
            .as_array()
            .map(|a| {
                a.iter()
                    .map(|r| {
                        (
                            n.id(r["id"].as_str().unwrap_or_default()),
                            r["namespace"].as_str().unwrap_or_default().to_owned(),
                        )
                    })
                    .collect()
            })
            .unwrap_or_default(),
        elements: v["elements"].as_u64().unwrap_or_default(),
        element_losses: strs(&v["elementLosses"]).into_iter().collect(),
    }
}

fn annotations(d: &Value) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut take = |v: &Value| {
        for a in v["annotations"].as_array().into_iter().flatten() {
            if let Some(c) = a["comment"].as_str() {
                out.push(c.to_owned());
            }
        }
    };
    take(d);
    for k in ["packages", "files", "snippets"] {
        for e in d[k].as_array().into_iter().flatten() {
            take(e);
        }
    }
    out
}

fn old_summary(d: &Value, n: &Norm) -> Summary {
    let mut describes: BTreeSet<String> = strs(&d["documentDescribes"])
        .iter()
        .map(|s| n.id(s))
        .collect();
    for r in d["relationships"].as_array().into_iter().flatten() {
        if r["spdxElementId"] == "SPDXRef-DOCUMENT"
            && r["relationshipType"] == "DESCRIBES"
            && let Some(x) = r["relatedSpdxElement"].as_str()
        {
            describes.insert(n.id(x));
        }
    }
    let mut element_losses = BTreeSet::new();
    for c in annotations(d) {
        // "spdx3-to-spdx2/unsupported-element: SPDX 3 element <type> <iri> [name]"
        if let Some(rest) = c.strip_prefix("spdx3-to-spdx2/unsupported-element: SPDX 3 element ")
            && let Some(iri) = rest.split_whitespace().nth(1)
        {
            element_losses.insert(iri.to_owned());
        }
    }
    let count = |k: &str| d[k].as_array().map_or(0, |a| a.len() as u64);
    Summary {
        namespace: n.id(d["documentNamespace"].as_str().unwrap_or_default()),
        describes,
        external_refs: d["externalDocumentRefs"]
            .as_array()
            .map(|a| {
                a.iter()
                    .map(|r| {
                        (
                            n.id(r["externalDocumentId"].as_str().unwrap_or_default()),
                            r["spdxDocument"].as_str().unwrap_or_default().to_owned(),
                        )
                    })
                    .collect()
            })
            .unwrap_or_default(),
        elements: count("packages") + count("files") + count("snippets"),
        element_losses,
    }
}

/// I1, I4, I5 and I7 on 0.1's SPDX 2.3 output; the violations found.
fn checks(d: &Value) -> Vec<String> {
    let mut v = Vec::new();
    for k in [
        "spdxVersion",
        "dataLicense",
        "SPDXID",
        "name",
        "documentNamespace",
    ] {
        if d[k].as_str().is_none_or(str::is_empty) {
            v.push(format!("I1 {k}"));
        }
    }
    if d["name"] == "NOASSERTION" {
        v.push("I1 name NOASSERTION".to_owned());
    }
    if d["creationInfo"]["created"].as_str().is_none() {
        v.push("I1 created".to_owned());
    }
    if d["creationInfo"]["creators"]
        .as_array()
        .is_none_or(Vec::is_empty)
    {
        v.push("I1 creators".to_owned());
    }
    let refs: BTreeSet<&str> = d["externalDocumentRefs"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|r| r["externalDocumentId"].as_str())
        .collect();
    let text = d.to_string();
    if let Ok(re) = Regex::new(r"DocumentRef-[A-Za-z0-9.+-]+") {
        for m in re.find_iter(&text) {
            if !refs.contains(m.as_str()) {
                v.push(format!("I4 {}", m.as_str()));
            }
        }
    }
    let defined: BTreeSet<&str> = d["hasExtractedLicensingInfos"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|l| l["licenseId"].as_str())
        .collect();
    if let Ok(re) = Regex::new(r"(?:^|[^:A-Za-z0-9.-])(LicenseRef-[A-Za-z0-9.-]+)") {
        for k in ["packages", "files", "snippets"] {
            for e in d[k].as_array().into_iter().flatten() {
                for f in ["licenseConcluded", "licenseDeclared"] {
                    for c in re.captures_iter(e[f].as_str().unwrap_or_default()) {
                        if !defined.contains(&c[1]) {
                            v.push(format!("I4 {}", &c[1]));
                        }
                    }
                }
            }
        }
    }
    let mut ids = BTreeSet::new();
    for k in ["packages", "files", "snippets"] {
        for e in d[k].as_array().into_iter().flatten() {
            if let Some(id) = e["SPDXID"].as_str()
                && !ids.insert(id.to_owned())
            {
                v.push(format!("I5 {id}"));
            }
        }
    }
    for p in d["packages"].as_array().into_iter().flatten() {
        for f in ["name", "SPDXID", "downloadLocation"] {
            if p[f].as_str().is_none() {
                v.push(format!("I7 package {f}"));
            }
        }
    }
    for f in d["files"].as_array().into_iter().flatten() {
        let sha1 = f["checksums"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|c| c["algorithm"] == "SHA1");
        if !sha1 {
            v.push("I7 file without SHA1 (B19)".to_owned());
        }
    }
    v.sort();
    v.dedup();
    v
}

fn inputs(root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut walk = vec![
        root.join("tests/external/spdx-examples"),
        root.join("tests/regression/files"),
    ];
    while let Some(d) = walk.pop() {
        for e in fs::read_dir(&d).into_iter().flatten().flatten() {
            let p = e.path();
            if p.is_dir() {
                walk.push(p);
            } else if fs::read_to_string(&p)
                .is_ok_and(|t| t.contains("spdx.org/rdf/3.0.1/spdx-context.jsonld"))
            {
                out.push(p);
            }
        }
    }
    out.sort();
    out
}

pub fn run_all() -> Result<(), String> {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .ok_or("no workspace root")?
        .to_path_buf();
    let old =
        std::env::var("BOMSMITH_01").map_err(|_| "set BOMSMITH_01 to the bomsmith 0.1 binary")?;
    let oracle = root.join("formal/.lake/build/bin/oracle");
    let policy = root.join("tests/difftest/policy-annotate.toml");
    let tmp = root.join("target/difftest");
    fs::create_dir_all(&tmp).map_err(|e| e.to_string())?;
    let norm = Norm::new()?;
    let (mut same, mut differ, mut failed) = (0, 0, 0);
    let mut report = String::new();
    for input in inputs(&root) {
        let name = input
            .strip_prefix(&root)
            .unwrap_or(&input)
            .display()
            .to_string();
        let nt = tmp.join("in.nt");
        let out = tmp.join("out.spdx.json");
        let step = || -> Result<(Summary, Summary, Vec<String>), String> {
            let ntb = run(Command::new(&old)
                .args([
                    "query",
                    "-q",
                    // 0.1 adds derived edges (urn:bomsmith:rel:…); they are not in the input.
                    "CONSTRUCT {?s ?p ?o} WHERE {?s ?p ?o FILTER(!STRSTARTS(STR(?p), \"urn:bomsmith:\"))}",
                    "--format",
                    "nt",
                ])
                .arg(&input))?;
            fs::write(&nt, ntb).map_err(|e| e.to_string())?;
            let lean: Value =
                serde_json::from_slice(&run(Command::new(&oracle).arg("project").arg(&nt))?)
                    .map_err(|e| e.to_string())?;
            run(Command::new(&old)
                .args([
                    "convert",
                    "--to",
                    "spdx2-json",
                    "--non-interactive",
                    "--policy",
                ])
                .arg(&policy)
                .arg(&input)
                .arg("-o")
                .arg(&out))?;
            let doc: Value = serde_json::from_slice(&fs::read(&out).map_err(|e| e.to_string())?)
                .map_err(|e| e.to_string())?;
            Ok((
                lean_summary(&lean, &norm),
                old_summary(&doc, &norm),
                checks(&doc),
            ))
        };
        match step() {
            Err(e) => {
                failed += 1;
                report.push_str(&format!(
                    "FAIL {name}: {}\n",
                    e.lines().next().unwrap_or_default()
                ));
            }
            Ok((l, o, c)) => {
                let mut diffs = Vec::new();
                if l.namespace != o.namespace {
                    diffs.push(format!(
                        "namespace lean={} 0.1={}",
                        l.namespace, o.namespace
                    ));
                }
                if l.describes != o.describes {
                    diffs.push(format!(
                        "describes lean={:?} 0.1={:?}",
                        l.describes, o.describes
                    ));
                }
                if l.external_refs != o.external_refs {
                    diffs.push(format!(
                        "externalDocumentRefs lean={:?} 0.1={:?}",
                        l.external_refs, o.external_refs
                    ));
                }
                if l.elements != o.elements {
                    diffs.push(format!("elements lean={} 0.1={}", l.elements, o.elements));
                }
                if l.element_losses != o.element_losses {
                    let only_l: Vec<_> = l.element_losses.difference(&o.element_losses).collect();
                    let only_o: Vec<_> = o.element_losses.difference(&l.element_losses).collect();
                    diffs.push(format!(
                        "element losses only-lean={only_l:?} only-0.1={only_o:?}"
                    ));
                }
                if !c.is_empty() {
                    diffs.push(format!("0.1 invariants {c:?}"));
                }
                if diffs.is_empty() {
                    same += 1;
                    report.push_str(&format!("same {name}\n"));
                } else {
                    differ += 1;
                    report.push_str(&format!("DIFF {name}\n"));
                    for d in diffs {
                        report.push_str(&format!("    {d}\n"));
                    }
                }
            }
        }
    }
    print!("{report}");
    println!("same {same}, differ {differ}, failed {failed}");
    let saved = root.join("tests/difftest/last-report.txt");
    fs::write(&saved, &report).map_err(|e| e.to_string())?;
    Ok(())
}
