use bomsmith_model::json::{Json, parse};

pub(crate) fn more_detailed_list(first: &str, last: &str) -> Option<String> {
    let (first, last) = (parse(first.as_bytes()).ok()?, parse(last.as_bytes()).ok()?);
    let (first, last) = (first.as_array()?, last.as_array()?);
    if first.len() != last.len() {
        return None;
    }
    let chosen = if matched_one_to_one(last, first, adds_details).is_some() {
        first.to_vec()
    } else {
        matched_one_to_one(first, last, adds_details)?
    };
    Some(Json::Array(chosen).to_string())
}

fn matched_one_to_one(
    entries: &[Json],
    others: &[Json],
    fits: impl Fn(&Json, &Json) -> bool,
) -> Option<Vec<Json>> {
    let mut open: Vec<&Json> = others.iter().collect();
    let pair = |entry| {
        let place = open.iter().position(|other| *other == entry);
        let place = place.or_else(|| open.iter().position(|other| fits(entry, other)))?;
        Some(open.remove(place).clone())
    };
    entries.iter().map(pair).collect()
}

fn adds_details(less: &Json, more: &Json) -> bool {
    is_concluded(less) == is_concluded(more)
        && text_of_named(less) == text_of_named(more)
        && is_part_of(less, more)
}

fn is_concluded(choice: &Json) -> bool {
    let license = choice.get("license").unwrap_or(choice);
    license.get("acknowledgement").and_then(Json::as_text) == Some("concluded")
}

fn text_of_named(choice: &Json) -> Option<&Json> {
    let license = choice.get("license")?;
    license.get("text").filter(|_| license.get("id").is_none())
}

fn is_part_of(less: &Json, more: &Json) -> bool {
    match (less.as_object(), more.as_object()) {
        (Some(less), Some(_)) => less.iter().all(|(name, value)| {
            let of_more = more.get(name);
            of_more.is_some_and(|of_more| is_part_of(value, of_more))
        }),
        _ => less == more,
    }
}

#[cfg(test)]
mod tests {
    use super::more_detailed_list;

    #[test]
    fn one_list_that_only_adds_details() {
        let (mit, isc) = (r#"{"license":{"id":"MIT"}}"#, r#"{"license":{"id":"ISC"}}"#);
        let with_url = r#"{"license":{"id":"MIT","url":"u"}}"#;
        let other_url = r#"{"license":{"id":"MIT","url":"v"}}"#;
        let concluded = r#"{"license":{"id":"MIT","acknowledgement":"concluded"}}"#;
        let named = r#"{"license":{"name":"Foo"}}"#;
        let named_with_text = r#"{"license":{"name":"Foo","text":{"content":"T"}}}"#;
        let list = |entries: &[&str]| format!("[{}]", entries.join(","));
        for (first, last, expected) in [
            (list(&[mit]), list(&[with_url]), Some(list(&[with_url]))),
            (list(&[with_url]), list(&[mit]), Some(list(&[with_url]))),
            (
                list(&[mit, isc]),
                list(&[isc, mit]),
                Some(list(&[mit, isc])),
            ),
            (
                list(&[mit, isc]),
                list(&[isc, with_url]),
                Some(list(&[with_url, isc])),
            ),
            (
                list(&[mit, with_url]),
                list(&[with_url, mit]),
                Some(list(&[mit, with_url])),
            ),
            (list(&[with_url]), list(&[other_url]), None),
            (list(&[mit]), list(&[isc]), None),
            (list(&[mit]), list(&[mit, mit]), None),
            (list(&[mit]), list(&[concluded]), None),
            (list(&[named]), list(&[named_with_text]), None),
            ("null".to_owned(), list(&[mit]), None),
        ] {
            assert_eq!(
                more_detailed_list(&first, &last),
                expected,
                "{first} {last}"
            );
        }
    }
}
