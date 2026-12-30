use bomsmith_compare::{SharedComponent, fits_purl, fits_with_wildcard, policy_text as text};
use toml::{Table, Value};

use crate::claims::{Author, Claim};

pub(crate) struct Exception {
    vulnerability: Option<String>,
    product: Option<String>,
    pub author: String,
}

#[derive(Default)]
pub struct AuthorPolicy {
    authors: Vec<String>,
    exceptions: Vec<Exception>,
}

impl Exception {
    fn parse(mut entry: Table) -> Result<Exception, String> {
        let exception = Exception {
            vulnerability: text(&mut entry, "vulnerability")?,
            product: text(&mut entry, "product")?,
            author: text(&mut entry, "author")?.ok_or("author is absent")?,
        };
        text(&mut entry, "reason")?.ok_or("reason is absent")?;
        if let Some(key) = entry.keys().next() {
            return Err(format!("unknown key {key}"));
        }
        if exception.vulnerability.is_none() && exception.product.is_none() {
            return Err("vulnerability and product are absent".to_owned());
        }
        Ok(exception)
    }

    fn fits(&self, claim: &Claim, shared: &[SharedComponent]) -> bool {
        let vulnerability = self.vulnerability.as_ref().is_none_or(|pattern| {
            let names = &mut claim.vulnerability_names.iter();
            names
                .any(|name| fits_with_wildcard(&pattern.to_uppercase(), Some(&name.to_uppercase())))
        });
        let product = self.product.as_ref().is_none_or(|pattern| {
            let names = &mut shared[claim.about.product].names.iter();
            names.any(|name| fits_with_wildcard(pattern, Some(name)) || fits_purl(pattern, name))
        });
        vulnerability && product
    }
}

pub(crate) fn is_by(claim: &Claim, author: &str) -> bool {
    let mut names = claim.authors.iter().flat_map(Author::names);
    names.any(|name| fits_with_wildcard(author, Some(name)))
}

impl AuthorPolicy {
    pub fn parse(text: &str) -> Result<AuthorPolicy, String> {
        let mut file: Table = text.parse().map_err(|e: toml::de::Error| e.to_string())?;
        let authors = match file.remove("authors") {
            None => Vec::new(),
            Some(Value::Array(authors)) => authors,
            Some(_) => return Err("authors needs a list of texts".to_owned()),
        };
        let authors = authors.into_iter().map(|author| match author {
            Value::String(author) if !author.trim().is_empty() => Ok(author),
            _ => Err("authors needs a list of texts".to_owned()),
        });
        let authors = authors.collect::<Result<_, _>>()?;
        let entries = match file.remove("exception") {
            None => Vec::new(),
            Some(Value::Array(entries)) => entries,
            Some(_) => return Err("exception needs the form [[exception]]".to_owned()),
        };
        if let Some(key) = file.keys().next() {
            return Err(format!("unknown key {key}"));
        }
        let entries = entries.into_iter().enumerate().map(|(place, entry)| {
            let Value::Table(entry) = entry else {
                return Err("exception needs the form [[exception]]".to_owned());
            };
            Exception::parse(entry).map_err(|e| format!("exception entry {}: {e}", place + 1))
        });
        Ok(AuthorPolicy {
            authors,
            exceptions: entries.collect::<Result<_, _>>()?,
        })
    }

    pub(crate) fn author_patterns_by_priority(
        &self,
        claims: &[&Claim],
        shared: &[SharedComponent],
    ) -> Vec<&str> {
        let exceptions = self.exceptions.iter();
        let exceptions = exceptions.filter(|of| claims.iter().any(|claim| of.fits(claim, shared)));
        let exceptions = exceptions.map(|of| of.author.as_str());
        exceptions
            .chain(self.authors.iter().map(String::as_str))
            .collect()
    }
}
