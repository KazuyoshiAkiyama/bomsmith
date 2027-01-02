use std::collections::BTreeMap;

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

pub(crate) fn qualifiers(purl: &str) -> BTreeMap<&str, &str> {
    let (_, rest) = purl.split_once('?').unwrap_or_default();
    let rest = rest.split('#').next().unwrap_or_default();
    rest.split('&').filter_map(|q| q.split_once('=')).collect()
}

pub(crate) fn with_normal_epoch_and_distro(canonical_purl: &str) -> String {
    let (package, rest) = canonical_purl
        .split_once('?')
        .unwrap_or((canonical_purl, ""));
    let (rest, subpath) = match rest.split_once('#') {
        Some((rest, subpath)) => (rest, format!("#{subpath}")),
        None => (rest, String::new()),
    };
    let mut package = match package.rsplit_once("@0:") {
        Some((name, version)) => format!("{name}@{version}"),
        None => package.to_owned(),
    };
    if rest.is_empty() {
        return package + &subpath;
    }
    let namespace = package.split('/').nth(1).unwrap_or_default().to_owned();
    let mut qualifiers = Vec::new();
    for qualifier in rest.split('&') {
        match qualifier.split_once('=') {
            Some(("epoch", "0")) => {}
            Some(("epoch", epoch))
                if let Some((name, version)) = package.rsplit_once('@')
                    && !version.contains(':') =>
            {
                package = format!("{name}@{epoch}:{version}");
            }
            Some(("distro", distro)) => {
                let version = distro.strip_prefix(&namespace);
                let version = version.and_then(|rest| rest.strip_prefix('-'));
                qualifiers.push(format!("distro={}", version.unwrap_or(distro)));
            }
            _ => qualifiers.push(qualifier.to_owned()),
        }
    }
    let mark = if qualifiers.is_empty() { "" } else { "?" };
    format!("{package}{mark}{}{subpath}", qualifiers.join("&"))
}

const QUALIFIERS_THAT_ONLY_ADD_DETAIL: [&str; 7] = [
    "arch",
    "distro",
    "download_url",
    "goarch",
    "goos",
    "upstream",
    "vcs_url",
];

pub(crate) fn qualifiers_only_add_details(less: &str, more: &str) -> bool {
    let subpath = |purl: &str| purl.split_once('#').map(|(_, subpath)| subpath.to_owned());
    let (of_less, of_more) = (qualifiers(less), qualifiers(more));
    let is_kept = |(name, value): (&&str, &&str)| of_more.get(name) == Some(value);
    let can_be_missing = |name: &&str| {
        QUALIFIERS_THAT_ONLY_ADD_DETAIL.contains(name)
            || (*name == "type" && less.starts_with("pkg:golang/"))
    };
    let mut added = of_more.keys().filter(|name| !of_less.contains_key(*name));
    subpath(less) == subpath(more) && of_less.iter().all(is_kept) && added.all(can_be_missing)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn two_notations_of_one_package_url() {
        for (a, b, is_same) in [
            (
                "pkg:deb/debian/a@1:2.5",
                "pkg:deb/debian/a@2.5?epoch=1",
                true,
            ),
            (
                "pkg:deb/debian/a@1:2.5",
                "pkg:deb/debian/a@2.5?epoch=2",
                false,
            ),
            (
                "pkg:deb/debian/a@1:2.5",
                "pkg:deb/debian/a@1:2.5?epoch=1",
                false,
            ),
            (
                "pkg:apk/alpine/a@1?arch=x&distro=alpine-3.23#s",
                "pkg:apk/alpine/a@1?arch=x&distro=3.23#s",
                true,
            ),
            (
                "pkg:deb/debian/a@1?distro=ubuntu-24",
                "pkg:deb/debian/a@1?distro=24",
                false,
            ),
            ("pkg:rpm/redhat/a@2.5?epoch=0", "pkg:rpm/redhat/a@2.5", true),
            (
                "pkg:deb/debian/a@0:2.5",
                "pkg:deb/debian/a@2.5?epoch=0",
                true,
            ),
            ("pkg:npm/a@1#s", "pkg:npm/a@1", false),
        ] {
            assert_eq!(
                with_normal_epoch_and_distro(a) == with_normal_epoch_and_distro(b),
                is_same,
                "{a} {b}"
            );
        }
    }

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
