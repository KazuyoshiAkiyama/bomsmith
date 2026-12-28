use super::input::digest;
use super::{Converter, only_keys, read_as};
use crate::mapping::{is_blank, is_keyword};
use crate::spdx2_to_spdx3::joined_licenses;
use bomsmith_fmt_cdx::{License, LicenseChoice};
use bomsmith_model::graph::Term;
use bomsmith_model::json::Json;

const HASHED: &str = "bomsmith-";

pub(crate) fn license_ref(name: &str, text: Option<&str>) -> String {
    let is_plain = !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.'));
    if is_plain && text.is_none() && !name.starts_with(HASHED) {
        return format!("LicenseRef-{name}");
    }
    let parts: Vec<&str> = std::iter::once(name).chain(text).collect();
    format!("LicenseRef-{HASHED}{}", digest(&parts))
}

pub(crate) fn is_one_id(text: &str) -> bool {
    !text.is_empty()
        && text
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '+'))
}

struct CustomLicense {
    name: String,
    text: String,
}

struct LicenseText {
    expression: String,
    custom: Option<CustomLicense>,
    holds_value: bool,
}

fn license_text(choice: &LicenseChoice) -> Option<LicenseText> {
    let of_expression = |expression: &String, holds_value| LicenseText {
        expression: expression.clone(),
        custom: None,
        holds_value,
    };
    let license = match (&choice.expression, &choice.license) {
        (Some(expression), None) => {
            let holds_value =
                !is_blank(expression) && !is_one_id(expression) && choice.bom_ref.is_none();
            return Some(of_expression(expression, holds_value));
        }
        (None, Some(license)) => license,
        _ => return None,
    };
    let License {
        bom_ref,
        id,
        name,
        acknowledgement: _,
        text,
        url,
        licensing,
        properties,
    } = license;
    let has_no_more = bom_ref.is_none()
        && text.is_none()
        && url.is_none()
        && licensing.is_none()
        && properties.is_none();
    if let Some(id) = id {
        let holds_value = has_no_more && name.is_none() && is_one_id(id) && !id.contains('+');
        return Some(of_expression(id, holds_value));
    }
    let name = name.as_ref()?;
    let content = text
        .as_ref()
        .and_then(|text| text.get("content")?.as_text());
    if (is_blank(name) || is_keyword(name)) && content.is_none_or(is_blank) {
        return Some(of_expression(name, false));
    }
    Some(LicenseText {
        expression: license_ref(name, content),
        custom: Some(CustomLicense {
            name: name.clone(),
            text: content.unwrap_or_default().to_owned(),
        }),
        holds_value: has_no_more,
    })
}

fn acknowledgement(choice: &LicenseChoice) -> Option<&str> {
    let of_license = || choice.license.as_ref()?.acknowledgement.as_deref();
    choice.acknowledgement.as_deref().or_else(of_license)
}

/// `acknowledgement` has one place for a license and one for an expression, and SPDX 3 does not hold which one the input used.
fn is_plain(choice: &LicenseChoice, list: &Json) -> bool {
    let licenses = list.as_array().unwrap_or_default().iter();
    let keys_are_held = if choice.license.is_some() {
        only_keys(list, &["license"])
            && licenses
                .filter_map(|item| item.get("license"))
                .all(|license| only_keys(license, &["id", "name", "acknowledgement"]))
    } else {
        only_keys(list, &["expression", "acknowledgement"])
    };
    keys_are_held && license_text(choice).is_some_and(|text| text.holds_value)
}

impl Converter<'_> {
    fn license(&mut self, licenses: &[LicenseText]) -> String {
        let expressions: Vec<String> = licenses
            .iter()
            .map(|license| license.expression.clone())
            .collect();
        let expression = joined_licenses(&expressions);
        if is_keyword(&expression) {
            let individual = if expression == "NONE" {
                "NoneLicense"
            } else {
                "NoAssertionLicense"
            };
            return super::full(&format!("expandedlicensing_{individual}"));
        }
        let customs: Vec<(&str, &CustomLicense)> = licenses
            .iter()
            .filter_map(|license| Some((license.expression.as_str(), license.custom.as_ref()?)))
            .collect();
        let ids = customs.iter().map(|(id, _)| *id);
        let parts: Vec<&str> = ["license", &expression].into_iter().chain(ids).collect();
        let license_iri = self.input.generated(&parts);
        let license = self.element(&license_iri, "simplelicensing_LicenseExpression");
        self.text(&license, "simplelicensing_licenseExpression", &expression);
        for (id, custom) in customs {
            let custom_iri = self.input.local(id);
            let node = self.element(&custom_iri, "expandedlicensing_CustomLicense");
            self.text(&node, "name", &custom.name);
            self.text(&node, "simplelicensing_licenseText", &custom.text);
            let entry = Term::Blank(format!("dict-{}", digest(&[&*license_iri, id])).into());
            self.part(
                &license,
                "simplelicensing_customIdToUri",
                &entry,
                "DictionaryEntry",
            );
            self.text(&entry, "key", id);
            self.text(&entry, "value", &custom_iri);
        }
        license_iri
    }

    pub(super) fn licenses(&mut self, owner: &str, value: &Json) -> bool {
        let Some(choices) = read_as::<Vec<LicenseChoice>>(value) else {
            return false;
        };
        let is_concluded = |choice: &&LicenseChoice| acknowledgement(choice) == Some("concluded");
        let (concluded, declared): (Vec<_>, Vec<_>) = choices.iter().partition(is_concluded);
        for (relationship, choices) in [
            ("hasConcludedLicense", concluded),
            ("hasDeclaredLicense", declared),
        ] {
            let licenses: Vec<_> = choices.into_iter().filter_map(license_text).collect();
            if !licenses.is_empty() {
                let license = self.license(&licenses);
                self.relationship(owner, relationship, &[&license], None, "Relationship");
            }
        }
        match &choices[..] {
            [choice] => {
                is_plain(choice, value)
                    && matches!(acknowledgement(choice), Some("declared" | "concluded"))
            }
            _ => false,
        }
    }

    pub(super) fn data_license(&mut self, value: &Json) -> bool {
        let choices = read_as::<Vec<LicenseChoice>>(value).unwrap_or_default();
        let licenses: Vec<_> = choices.iter().filter_map(license_text).collect();
        if licenses.is_empty() {
            return false;
        }
        let license = self.license(&licenses);
        self.link(&self.document.clone(), "dataLicense", &license);
        match &choices[..] {
            [choice] => {
                is_plain(choice, value)
                    && acknowledgement(choice).is_none()
                    && licenses.iter().all(|license| license.custom.is_none())
            }
            _ => false,
        }
    }
}
