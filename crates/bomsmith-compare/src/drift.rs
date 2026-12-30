use std::collections::{BTreeMap, BTreeSet, HashSet};

use bomsmith_model::diagnostic::{Diagnostic, Outcome, Severity, Subject};
use bomsmith_model::graph::{Term, key};
use toml::{Table, Value};

use crate::component::{Component, Field};
use crate::diff::{Diff, RowEnd, label, one_line};
use crate::identity::{package_of, packages};
use crate::text::canonical_purl;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Added,
    Removed,
    Changed,
    Ambiguous,
    RelationshipAdded,
    RelationshipRemoved,
}

const KINDS: [(&str, Kind); 6] = [
    ("added", Kind::Added),
    ("removed", Kind::Removed),
    ("changed", Kind::Changed),
    ("ambiguous", Kind::Ambiguous),
    ("relationship-added", Kind::RelationshipAdded),
    ("relationship-removed", Kind::RelationshipRemoved),
];

impl Kind {
    fn name(self) -> &'static str {
        let mut kinds = KINDS.iter();
        kinds
            .find(|(_, kind)| *kind == self)
            .map_or("", |(name, _)| name)
    }
}

/// How many of the leading numbers of a version stay the same.
const UPDATES: [(&str, usize); 2] = [("minor", 1), ("patch", 2)];

#[derive(Debug)]
struct Allow {
    change: Kind,
    name: Option<String>,
    purl: Option<String>,
    fields: Option<Vec<Field>>,
    kept_numbers: Option<usize>,
    /// `YYYY-MM-DD`, the last day on which the entry applies.
    expires: Option<String>,
}

#[derive(Debug, Default)]
pub struct Policy {
    allow: Vec<Allow>,
}

pub(crate) fn one_of<T: Copy>(table: &[(&str, T)], key: &str, value: &str) -> Result<T, String> {
    let found = table.iter().find(|(name, _)| *name == value);
    found.map(|(_, value)| *value).ok_or_else(|| {
        let names: Vec<&str> = table.iter().map(|(name, _)| *name).collect();
        format!("{key} is {value:?}, and not one of {}", names.join(", "))
    })
}

pub fn text(entry: &mut Table, key: &str) -> Result<Option<String>, String> {
    match entry.remove(key) {
        None => Ok(None),
        Some(Value::String(text)) if !text.trim().is_empty() => Ok(Some(text)),
        Some(_) => Err(format!("{key} needs a text in quotes")),
    }
}

impl Allow {
    fn parse(mut entry: Table) -> Result<Allow, String> {
        let change = text(&mut entry, "change")?.ok_or("change is absent")?;
        let change = one_of(&KINDS, "change", &change)?;
        let (name, purl) = (text(&mut entry, "name")?, text(&mut entry, "purl")?);
        if name.is_none() && purl.is_none() {
            return Err(
                "name and purl are absent. `name = \"*\"` stands for every component".into(),
            );
        }
        text(&mut entry, "reason")?.ok_or("reason is absent")?;
        let fields = match entry.remove("fields") {
            None => None,
            Some(Value::Array(fields)) if !fields.is_empty() => {
                let known = Field::ALL.map(|field| (field.name(), field));
                let field =
                    |field: &Value| one_of(&known, "a field", field.as_str().unwrap_or_default());
                Some(fields.iter().map(field).collect::<Result<_, _>>()?)
            }
            Some(_) => return Err("fields needs a list such as [\"version\"]".into()),
        };
        let update = text(&mut entry, "update")?;
        let kept_numbers = update
            .map(|update| one_of(&UPDATES, "update", &update))
            .transpose()?;
        if change != Kind::Changed && (fields.is_some() || kept_numbers.is_some()) {
            return Err("fields and update go only with change = \"changed\"".into());
        }
        let expires = match entry.remove("expires") {
            None => None,
            Some(Value::Datetime(day)) if day.time.is_none() => Some(day.to_string()),
            Some(_) => return Err("expires needs a date without quotes, such as 2027-03-31".into()),
        };
        if let Some(key) = entry.keys().next() {
            return Err(format!("unknown key {key}"));
        }
        Ok(Allow {
            change,
            name,
            purl,
            fields,
            kept_numbers,
            expires,
        })
    }

    fn is_for(&self, component: Option<&Component>) -> bool {
        let is_name = |pattern: &String| {
            fits_with_wildcard(pattern, component.and_then(|c| c.shown(Field::Name)))
        };
        self.name.as_ref().is_none_or(is_name) && self.fits_purl(component)
    }

    /// An entry for a component does not allow that it becomes another one.
    fn is_for_change(&self, old: &Component, new: &Component) -> bool {
        let is_one = |field| old.compared(field) == new.compared(field);
        let is_name = is_one(Field::Name)
            || (self.name.as_ref())
                .is_none_or(|pattern| fits_with_wildcard(pattern, new.shown(Field::Name)));
        let is_new_purl = self.purl.is_none() && packages(old).is_empty();
        let is_purl = (self.purl.is_some() && self.fits_purl(Some(new)))
            || ((is_new_purl || packages(old) == packages(new)) && sources(old) == sources(new));
        self.is_for(Some(old)) && is_name && is_purl
    }

    fn fits_purl(&self, component: Option<&Component>) -> bool {
        let Some(pattern) = &self.purl else {
            return true;
        };
        let mut purls = component
            .into_iter()
            .flat_map(|c| c.all(Field::PackageUrl))
            .peekable();
        purls.peek().is_some() && purls.all(|purl| fits_purl(pattern, &purl.compared))
    }

    fn is_expired(&self, now: &str) -> bool {
        let day = now.get(..10).unwrap_or(now);
        self.expires.as_deref().is_some_and(|expires| expires < day)
    }
}

/// The qualifiers that say from where the package comes.
fn source_of(purl: &str) -> Vec<&str> {
    let qualifiers = purl.split_once('?').map_or("", |(_, rest)| rest);
    let qualifiers = qualifiers.split('#').next().unwrap_or("").split('&');
    let names = ["repository_url=", "download_url=", "vcs_url="];
    qualifiers
        .filter(|qualifier| names.iter().any(|name| qualifier.starts_with(name)))
        .collect()
}

fn sources(component: &Component) -> BTreeSet<&str> {
    let purls = component.all(Field::PackageUrl);
    purls.flat_map(|purl| source_of(&purl.compared)).collect()
}

pub fn fits_purl(pattern: &str, purl: &str) -> bool {
    let (pattern, purl) = (canonical_purl(pattern), &*canonical_purl(purl));
    let version = purl.split(['?', '#']).next().unwrap_or(purl);
    let without_version = format!("{}{}", package_of(purl), &purl[version.len()..]);
    let forms = [purl, version, package_of(purl), &without_version];
    let names_source = pattern.contains('?') || source_of(purl).is_empty();
    names_source
        && forms
            .into_iter()
            .any(|form| fits_with_wildcard(&pattern, Some(form)))
}

pub fn fits_with_wildcard(pattern: &str, value: Option<&str>) -> bool {
    match (pattern.strip_suffix('*'), value) {
        (Some(""), _) => true,
        (Some(start), Some(value)) => value.starts_with(start),
        (None, Some(value)) => value == pattern,
        (_, None) => false,
    }
}

fn is_update(old: &str, new: &str, kept: usize) -> bool {
    let parts = |version: &str| -> (Vec<String>, Option<Vec<u64>>) {
        let is_text = |c: char| !c.is_ascii_digit();
        let texts = version.split(|c: char| c.is_ascii_digit());
        let texts = texts.filter(|text| !text.is_empty()).map(str::to_owned);
        let numbers = version.split(is_text).filter(|number| !number.is_empty());
        (
            texts.collect(),
            numbers.map(|number| number.parse().ok()).collect(),
        )
    };
    let starts_with_numbers = |version: &str| {
        let version = version.strip_prefix('v').unwrap_or(version);
        let mut numbers = version.split('.').take(kept);
        let count = version.split('.').take(kept).count();
        count == kept && numbers.all(|number| number.parse::<u64>().is_ok())
    };
    let ((texts_of_old, Some(a)), (texts_of_new, Some(b))) = (parts(old), parts(new)) else {
        return false;
    };
    let is_one_form = texts_of_old == texts_of_new && a.len() == b.len();
    let keeps_numbers = starts_with_numbers(old) && a.get(..kept) == b.get(..kept);
    is_one_form && keeps_numbers && a < b
}

fn are_updated(old: &Component, new: &Component, kept: usize) -> bool {
    let versions = [old, new].map(|component| component.shown(Field::Version));
    let is_version_updated = match versions {
        [Some(old), Some(new)] => is_update(old, new, kept),
        [old, new] => old == new,
    };
    let version_of_package = |component: &Component| -> BTreeMap<String, String> {
        let purls = component.all(Field::PackageUrl).map(|purl| {
            let purl = purl.compared.split(['?', '#']).next().unwrap_or("");
            let package = package_of(purl);
            (package.to_owned(), purl[package.len()..].to_owned())
        });
        purls.collect()
    };
    let (of_old, of_new) = (version_of_package(old), version_of_package(new));
    let are_purls_updated = of_old.keys().eq(of_new.keys())
        && of_old.iter().all(|(package, old)| {
            let version = |version: &str| version.strip_prefix('@').map(str::to_owned);
            match (version(old), version(&of_new[package])) {
                (Some(old), Some(new)) => is_update(&old, &new, kept),
                (old, new) => old == new,
            }
        });
    is_version_updated && are_purls_updated
}

impl Policy {
    pub fn parse(text: &str) -> Result<Policy, String> {
        let mut file: Table = text.parse().map_err(|e: toml::de::Error| e.to_string())?;
        let entries = match file.remove("allow") {
            None => Vec::new(),
            Some(Value::Array(entries)) => entries,
            Some(_) => return Err("allow needs the form [[allow]]".to_owned()),
        };
        if let Some(key) = file.keys().next() {
            return Err(format!("unknown key {key}"));
        }
        let entries = entries.into_iter().enumerate().map(|(place, entry)| {
            let Value::Table(entry) = entry else {
                return Err("allow needs the form [[allow]]".to_owned());
            };
            Allow::parse(entry).map_err(|e| format!("allow entry {}: {e}", place + 1))
        });
        Ok(Policy {
            allow: entries.collect::<Result<_, _>>()?,
        })
    }
}

struct Judge<'p> {
    policy: &'p Policy,
    now: &'p str,
    used: HashSet<usize>,
    diagnostics: Vec<Diagnostic>,
}

impl Judge<'_> {
    fn judge(
        &mut self,
        kind: Kind,
        subject: Option<&Component>,
        fits: impl Fn(&Allow) -> bool,
        message: String,
    ) {
        let entries = self.policy.allow.iter().enumerate();
        let entries: Vec<(usize, &Allow)> = entries
            .filter(|(_, allow)| allow.change == kind && fits(allow))
            .collect();
        self.used.extend(entries.iter().map(|(place, _)| place));
        if entries.iter().any(|(_, allow)| !allow.is_expired(self.now)) {
            return;
        }
        let expired = entries.iter().find_map(|(place, allow)| {
            let day = allow.expires.as_ref()?;
            Some(format!(" (allow entry {} expired after {day})", place + 1))
        });
        let message = message + &expired.unwrap_or_default();
        self.report(Severity::Violation, kind.name(), subject, message);
    }

    fn report(&mut self, severity: Severity, rule: &str, at: Option<&Component>, message: String) {
        let focus = at.map(|component| key(&component.node).into_owned());
        self.diagnostics.push(Diagnostic {
            rule: format!("drift/{rule}"),
            severity,
            component: "drift".to_owned(),
            subject: Subject {
                focus,
                ..Subject::default()
            },
            path: Vec::new(),
            value: None,
            message: one_line(&message),
        });
    }
}

/// `now` starts with the day of the run, as `YYYY-MM-DD`.
pub fn drift(diff: &Diff, policy: &Policy, now: &str) -> Outcome {
    let mut judge = Judge {
        policy,
        now,
        used: HashSet::new(),
        diagnostics: Vec::new(),
    };
    let sides = [
        (Kind::Removed, &diff.removed, "is gone"),
        (Kind::Added, &diff.added, "is new"),
    ];
    for (kind, components, what) in sides {
        for component in components {
            let at = Some(*component);
            let message = format!("{} {what}", label(component));
            judge.judge(kind, at, |allow| allow.is_for(at), message);
        }
    }
    for changed in &diff.changed {
        let (old, new) = (changed.old, changed.new);
        for change in &changed.changes {
            let fits = |allow: &Allow| {
                let fields = allow.fields.as_ref();
                fields.is_none_or(|fields| fields.contains(&change.field))
                    && allow.is_for_change(old, new)
                    && (allow.kept_numbers).is_none_or(|kept| are_updated(old, new, kept))
            };
            let message = format!("{}: {}", label(old), change.text());
            judge.judge(Kind::Changed, Some(new), fits, message);
        }
    }
    for (old, new) in &diff.ambiguous {
        let labels = |side: &[&Component]| {
            Vec::from_iter(side.iter().map(|component| label(component))).join(", ")
        };
        let message = format!(
            "bomsmith cannot tell which component became which: {} -> {}",
            labels(old),
            labels(new)
        );
        let fits = |allow: &Allow| old.iter().chain(new).all(|c| allow.is_for(Some(c)));
        judge.judge(Kind::Ambiguous, new.first().copied(), fits, message);
    }
    let relationships = [
        (
            Kind::RelationshipRemoved,
            &diff.removed_relationships,
            &diff.removed,
            "is gone",
        ),
        (
            Kind::RelationshipAdded,
            &diff.added_relationships,
            &diff.added,
            "is new",
        ),
    ];
    for (kind, rows, only_here, what) in relationships {
        let only_here: HashSet<&Term> = only_here.iter().map(|c| &c.node).collect();
        for (from, name, to) in rows {
            // The finding about the component says it already.
            let ends = [from, to].map(|end| match end {
                RowEnd::Component(component) => Some(*component),
                _ => None,
            });
            let mut components = ends.iter().flatten();
            if components.any(|end| only_here.contains(&end.node)) {
                continue;
            }
            let [first, second] = ends;
            let message = format!(
                "the relationship {} {name} {} {what}",
                from.label(),
                to.label()
            );
            judge.judge(kind, first.or(second), |allow| allow.is_for(first), message);
        }
    }
    for (field, components) in &diff.not_compared {
        let message = format!(
            "the formats differ, and only one SBOM has the {} of {components} components",
            field.name()
        );
        judge.report(Severity::Warning, "not-compared", None, message);
    }
    if diff.relationships_not_compared > 0 {
        let message = format!(
            "bomsmith cannot compare {} relationships, because a component is ambiguous, an end has no name, or only one format has the type",
            diff.relationships_not_compared
        );
        judge.report(Severity::Warning, "not-compared", None, message);
    }
    for (place, allow) in policy.allow.iter().enumerate() {
        if !judge.used.contains(&place) {
            let message = format!(
                "allow entry {} fits no change with change = {:?}",
                place + 1,
                allow.change.name()
            );
            judge.report(Severity::Info, "unused-entry", None, message);
        }
    }
    Outcome {
        id: "drift",
        diagnostics: judge.diagnostics,
    }
}

#[cfg(test)]
mod tests {
    use super::is_update;

    #[test]
    fn an_update_goes_forward_and_keeps_the_first_numbers() {
        for (old, new, kept, wanted) in [
            ("1.2.3", "1.2.4", 2, true),
            ("1.2.9", "1.2.10", 2, true),
            ("1.2.3-r1", "1.2.3-r2", 2, true),
            ("1.2.4", "1.2.3", 2, false),
            ("1.2.3", "1.3.0", 2, false),
            ("1.2.3", "1.3.0", 1, true),
            ("1.2.3", "2.0.0", 1, false),
            ("1.2.3", "1.2.3-rc1", 2, false),
            ("1.2.3", "1.2.4-beta", 2, false),
            ("3.0.11-1~deb12u2", "3.0.13-1~deb12u1", 2, true),
            ("1.2.3", "1.2.3.1", 2, false),
            ("v1.2.3", "v1.2.4", 2, true),
            ("1:1.2.3", "1:1.2.4", 2, false),
            ("20260101", "20260102", 1, false),
            ("1.2é", "1.2è", 1, false),
            ("1.2.3-g1abc", "1.2.3-g2def", 2, false),
            ("1.2.3+g9f", "1.2.3+g12", 2, false),
        ] {
            assert_eq!(is_update(old, new, kept), wanted, "{old} {new} {kept}");
        }
    }
}
