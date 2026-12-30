/// The name and the version of a Package URL.
pub fn name_and_version(purl: &str) -> Option<(String, Option<String>)> {
    let path = purl.strip_prefix("pkg:")?.split(['?', '#']).next()?;
    let (path, version) = match path.rsplit_once('@') {
        Some((before, version)) if !before.ends_with('/') => (before, Some(version)),
        _ => (path, None),
    };
    let (_, name) = path.trim_end_matches('/').rsplit_once('/')?;
    let version = version.filter(|version| !version.is_empty()).map(decode);
    (!name.is_empty()).then(|| (decode(name), version))
}

fn decode(text: &str) -> String {
    let mut bytes = Vec::with_capacity(text.len());
    let mut rest = text.as_bytes();
    while let [first, after @ ..] = rest {
        let hex = |digit: u8| char::from(digit).to_digit(16);
        let escaped = match after {
            [high, low, ..] if *first == b'%' => hex(*high).zip(hex(*low)),
            _ => None,
        };
        let escaped = escaped.and_then(|(high, low)| u8::try_from(high * 16 + low).ok());
        bytes.push(escaped.unwrap_or(*first));
        rest = if escaped.is_some() {
            &after[2..]
        } else {
            after
        };
    }
    String::from_utf8(bytes).unwrap_or_else(|_| text.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parts_of_a_package_url() {
        for (purl, name, version) in [
            ("pkg:npm/%40a/b@1.0%2B1?arch=x#d/e", "b", Some("1.0+1")),
            ("pkg:npm/@a/b", "b", None),
            ("pkg:golang/x.org/y/v2@v2.0.0", "v2", Some("v2.0.0")),
            ("pkg:oci/trivy?repository_url=ghcr.io/a@b", "trivy", None),
        ] {
            let version = version.map(str::to_owned);
            assert_eq!(name_and_version(purl), Some((name.to_owned(), version)));
        }
        assert_eq!(name_and_version("https://e.org/a"), None);
    }
}
