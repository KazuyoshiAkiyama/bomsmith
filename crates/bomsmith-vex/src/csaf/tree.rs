use std::collections::{BTreeMap, BTreeSet};

use bomsmith_check::syntax::is_package_url;
use bomsmith_compare::name_and_version;
use bomsmith_model::graph::{Term, key};
use bomsmith_model::json::{self, Json, Object};
use bomsmith_model::vocabulary::member;

use super::{HASHES, KEPT};
use crate::Note;
use crate::claims::text;
use crate::source::Source;

const COMPONENT_OF: &str = "default_component_of";

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Pair {
    pub product: Term,
    pub part: Option<Term>,
}

struct Component {
    supplier: Option<String>,
    name: String,
    version: Option<(&'static str, String)>,
    full_name: String,
    helper: Object,
    kept_ids: Vec<String>,
    kept_relationships: Vec<Json>,
}

impl Component {
    fn add_kept_of(&mut self, nodes: Option<&Vec<Term>>, source: &Source) {
        let nodes = nodes.into_iter().flatten();
        let nodes = nodes.filter_map(|node| source.graph.nodes.get(node));
        for (name, value) in nodes.flat_map(|of| source.kept_values(of, KEPT)) {
            match name.as_str() {
                "product_id" if !self.kept_ids.contains(&value) => self.kept_ids.push(value),
                "relationship" => {
                    let entry = json::parse(value.as_bytes()).ok();
                    let entry = entry.filter(|entry| !self.kept_relationships.contains(entry));
                    self.kept_relationships.extend(entry);
                }
                _ => {}
            }
        }
    }
}

pub(super) struct ProductIds {
    ids: BTreeMap<Pair, String>,
    by_kept_id: BTreeMap<String, Vec<String>>,
    pub tree: Json,
}

type Versions = BTreeMap<(&'static str, String), Json>;

fn table(entries: impl IntoIterator<Item = (&'static str, Json)>) -> Json {
    let entries = entries.into_iter();
    Json::Object(
        entries
            .map(|(name, value)| (name.to_owned(), value))
            .collect(),
    )
}

fn branch(category: &str, name: &str, below: Vec<Json>) -> Json {
    table([
        ("category", category.into()),
        ("name", name.into()),
        ("branches", Json::Array(below)),
    ])
}

impl ProductIds {
    pub fn new(
        pairs: BTreeSet<Pair>,
        nodes_of: &BTreeMap<Term, Vec<Term>>,
        has_own_ids: bool,
        source: &mut Source,
    ) -> ProductIds {
        let nodes = pairs.iter().flat_map(|pair| {
            let part = pair.part.iter();
            part.chain([&pair.product])
        });
        let nodes: BTreeSet<&Term> = nodes.collect();
        let components = nodes.into_iter().map(|node| {
            let mut component = component(node, source);
            component.add_kept_of(nodes_of.get(node), source);
            if has_own_ids && let Some((first, others)) = component.kept_ids.split_first() {
                for id in others {
                    let detail = format!("product {id}: it is the same component as {first}");
                    source.lose(node, detail);
                }
            }
            if !has_own_ids {
                for entry in std::mem::take(&mut component.kept_relationships) {
                    if entry.get("category").and_then(Json::as_text) != Some(COMPONENT_OF) {
                        source.lose(node, format!("relationship: {entry}"));
                    }
                }
            }
            (node, component)
        });
        let mut components: Vec<(&Term, Component)> = components.collect();
        components.sort_by(|(a, of_a), (b, of_b)| {
            let order = |of: &Component| (of.supplier.clone(), of.name.clone(), of.version.clone());
            (order(of_a), a).cmp(&(order(of_b), b))
        });
        let place_of: BTreeMap<&Term, usize> = components
            .iter()
            .enumerate()
            .map(|(place, (node, _))| (*node, place))
            .collect();

        let mut wanted: Vec<(Pair, Vec<String>, Option<Json>)> = Vec::new();
        for (node, component) in &components {
            let pair = Pair {
                product: (*node).clone(),
                part: None,
            };
            wanted.push((pair, component.kept_ids.clone(), None));
        }
        for pair in pairs.iter().filter(|pair| pair.part.is_some()) {
            let of = |node: &Term| place_of.get(node).map(|place| &components[*place].1);
            let part = pair.part.as_ref().and_then(of);
            let kept = part.zip(of(&pair.product)).map(|(part, whole)| {
                let is_for = |entry: &Json, field: &str, component: &Component| {
                    let id = entry.get(field).and_then(Json::as_text);
                    id.is_some_and(|id| component.kept_ids.iter().any(|kept| kept == id))
                };
                let kept = part.kept_relationships.iter().filter(|entry| {
                    is_for(entry, "product_reference", part)
                        && is_for(entry, "relates_to_product_reference", whole)
                });
                kept.collect()
            });
            let kept: Vec<&Json> = kept.unwrap_or_default();
            let ids = kept.iter().filter_map(|entry| {
                let id = entry.get("full_product_name")?.get("product_id")?;
                id.as_text().map(str::to_owned)
            });
            let first = kept.first().map(|entry| (*entry).clone());
            wanted.push((pair.clone(), ids.collect(), first));
        }

        let mut taken: BTreeSet<String> = BTreeSet::new();
        let mut ids: BTreeMap<Pair, String> = BTreeMap::new();
        let mut by_kept_id: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (pair, kept_ids, _) in &wanted {
            if let Some(id) = kept_ids.first().filter(|id| taken.insert((*id).clone())) {
                ids.insert(pair.clone(), id.clone());
            }
        }
        let mut number = 0;
        for (pair, kept_ids, _) in &wanted {
            let id = ids.entry(pair.clone()).or_insert_with(|| {
                loop {
                    number += 1;
                    let id = format!("CSAFPID-{number:04}");
                    if taken.insert(id.clone()) {
                        return id;
                    }
                }
            });
            for kept_id in kept_ids.iter().filter(|_| has_own_ids) {
                let of_kept_id = by_kept_id.entry(kept_id.clone()).or_default();
                of_kept_id.push(id.clone());
            }
        }

        let mut branches: BTreeMap<Option<String>, BTreeMap<String, Versions>> = BTreeMap::new();
        let mut others = Vec::new();
        let mut names: BTreeMap<&Term, &str> = BTreeMap::new();
        for ((node, component), (pair, ..)) in components.iter().zip(&wanted) {
            names.insert(*node, component.full_name.as_str());
            let mut product = vec![
                ("name", component.full_name.as_str().into()),
                ("product_id", ids[pair].as_str().into()),
            ];
            if component.helper.iter().next().is_some() {
                let helper = Json::Object(component.helper.clone());
                product.push(("product_identification_helper", helper));
            }
            let product = table(product);
            let of_name = branches.entry(component.supplier.clone()).or_default();
            let of_name = of_name.entry(component.name.clone()).or_default();
            match &component.version {
                Some(version) if !of_name.contains_key(version) => {
                    of_name.insert(version.clone(), product);
                }
                _ => others.push(product),
            }
        }
        let relationships = wanted.iter().filter_map(|(pair, _, kept)| {
            let part = pair.part.as_ref()?;
            Some(relationship(pair, part, kept.as_ref(), &ids, &names))
        });
        let relationships: Vec<Json> = relationships.collect();
        let lists = [
            ("branches", written_branches(branches)),
            ("full_product_names", others),
            ("relationships", relationships),
        ];
        let lists = lists.into_iter().filter(|(_, list)| !list.is_empty());
        ProductIds {
            tree: table(lists.map(|(name, list)| (name, Json::Array(list)))),
            ids,
            by_kept_id,
        }
    }

    pub fn id(&self, pair: &Pair) -> &str {
        &self.ids[pair]
    }

    pub fn get(&self, pair: &Pair) -> Option<&String> {
        self.ids.get(pair)
    }

    pub fn only_one_that_had(&self, id: &str) -> Option<&String> {
        match self.by_kept_id.get(id).map(Vec::as_slice) {
            Some([id]) => Some(id),
            _ => None,
        }
    }
}

fn relationship(
    pair: &Pair,
    part: &Term,
    kept: Option<&Json>,
    ids: &BTreeMap<Pair, String>,
    names: &BTreeMap<&Term, &str>,
) -> Json {
    let id_of = |node: &Term| {
        let alone = Pair {
            product: node.clone(),
            part: None,
        };
        Json::from(ids[&alone].as_str())
    };
    let name = format!("{} in {}", names[part], names[&pair.product]);
    let product = kept.and_then(|kept| kept.get("full_product_name")?.as_object());
    let mut product = product.cloned().unwrap_or_default();
    if product.get("name").is_none() {
        product.insert("name".to_owned(), name.as_str().into());
    }
    product.insert("product_id".to_owned(), ids[pair].as_str().into());
    let category = kept.and_then(|kept| kept.get("category")).cloned();
    table([
        ("category", category.unwrap_or_else(|| COMPONENT_OF.into())),
        ("product_reference", id_of(part)),
        ("relates_to_product_reference", id_of(&pair.product)),
        ("full_product_name", Json::Object(product)),
    ])
}

fn written_branches(suppliers: BTreeMap<Option<String>, BTreeMap<String, Versions>>) -> Vec<Json> {
    let mut written = Vec::new();
    for (supplier, products) in suppliers {
        let products = products
            .into_iter()
            .filter(|(_, versions)| !versions.is_empty());
        let products = products.map(|(name, versions)| {
            let versions = versions.into_iter().map(|((category, name), product)| {
                table([
                    ("category", category.into()),
                    ("name", name.as_str().into()),
                    ("product", product),
                ])
            });
            branch("product_name", &name, versions.collect())
        });
        let products: Vec<Json> = products.collect();
        match supplier {
            _ if products.is_empty() => {}
            Some(supplier) => written.push(branch("vendor", &supplier, products)),
            None => written.extend(products),
        }
    }
    written
}

fn component(node: &Term, source: &mut Source) -> Component {
    let iri = key(node).into_owned();
    let graph = source.graph;
    let properties = graph.nodes.get(node);
    let not_empty = |text: &String| !text.trim().is_empty();
    let purl = properties.map_or_else(|| Some(iri.clone()), |of| source.purl(of));
    let purl = purl.filter(|purl| is_package_url(purl));
    let of_purl = purl.as_deref().and_then(name_and_version);
    let (name_in_purl, version_in_purl) = of_purl.unwrap_or((iri.clone(), None));
    let own = |property| {
        properties
            .and_then(|of| text(of, property))
            .filter(not_empty)
    };
    let mut kept: BTreeMap<String, String> = BTreeMap::new();
    let mut kept_relationships = Vec::new();
    for (name, value) in properties.map_or(Vec::new(), |of| source.kept_values(of, KEPT)) {
        if name == "relationship" {
            kept_relationships.extend(json::parse(value.as_bytes()));
        } else {
            kept.insert(name, value);
        }
    }
    let name = own("name").unwrap_or(name_in_purl);
    let version = own("software_packageVersion").or(version_in_purl);
    let version = version.filter(not_empty).map(|of| ("product_version", of));
    let range = kept.remove("product_version_range");
    let version = version.or(range.map(|range| ("product_version_range", range)));
    let full_name = kept.remove("full_product_name").unwrap_or_else(|| {
        let version = version
            .iter()
            .filter(|_| !kept.contains_key("product_id"))
            .map(|(_, version)| format!(" {version}"));
        name.clone() + &version.collect::<String>()
    });
    let supplier = properties.and_then(|of| of.get(&bomsmith_model::vocabulary::iri("suppliedBy")));
    let supplier = supplier
        .and_then(|suppliers| suppliers.iter().next())
        .map(|agent| {
            let name = graph.nodes.get(agent).and_then(|of| text(of, "name"));
            name.unwrap_or_else(|| source.agent(agent))
        });

    let helper = kept
        .remove("helper")
        .and_then(|text| json::parse(text.as_bytes()).ok());
    let mut helper = helper
        .and_then(|of| of.as_object().cloned())
        .unwrap_or_default();
    if let Some(purl) = &purl {
        helper.insert("purl".to_owned(), purl.as_str().into());
    }
    let cpes = ["cpe23", "cpe22"].into_iter();
    let cpes = cpes.flat_map(|kind| properties.map(|of| source.identifiers(of, kind)));
    let mut cpes = cpes.flatten().collect::<Vec<_>>().into_iter();
    let cpe = cpes.next();
    for other in cpes {
        source.lose(node, format!("cpe: {other}"));
    }
    if let Some(cpe) = &cpe {
        helper.insert("cpe".to_owned(), cpe.as_str().into());
    }
    let hashes = hashes(node, helper.remove("hashes"), source);
    if !hashes.is_empty() {
        helper.insert("hashes".to_owned(), Json::Array(hashes));
    }
    if purl.is_none() && cpe.is_none() {
        source.report.warnings.push(Note {
            pattern: "spdx3-to-csaf/no-identifier",
            location: iri,
            detail: "a scanner cannot match this product, because it has no Package URL and no CPE"
                .to_owned(),
        });
    }
    Component {
        supplier: supplier.filter(not_empty),
        name,
        version,
        full_name,
        helper,
        kept_ids: kept.remove("product_id").into_iter().collect(),
        kept_relationships,
    }
}

fn hashes(node: &Term, kept: Option<Json>, source: &mut Source) -> Vec<Json> {
    let mut of_files: BTreeMap<String, Vec<Json>> = BTreeMap::new();
    for file in kept.iter().filter_map(Json::as_array).flatten() {
        let name = file.get("filename").and_then(Json::as_text);
        let hashes = file.get("file_hashes").and_then(Json::as_array);
        let of_file = of_files
            .entry(name.unwrap_or_default().to_owned())
            .or_default();
        of_file.extend(hashes.into_iter().flatten().cloned());
    }
    let Some(properties) = source.graph.nodes.get(node) else {
        return Vec::new();
    };
    for hash in source.below(properties, "verifiedUsing") {
        let algorithm = text(hash, "algorithm").unwrap_or_default();
        let name = member("HashAlgorithm", &algorithm).unwrap_or(&algorithm);
        let csaf = HASHES.iter().find(|(_, spdx3)| *spdx3 == name);
        let value = text(hash, "hashValue").unwrap_or_default();
        let is_hex = value.len() >= 32 && value.bytes().all(|byte| byte.is_ascii_hexdigit());
        let file = text(hash, "comment").filter(|file| !file.is_empty());
        match (csaf.filter(|_| is_hex), file) {
            (Some((algorithm, _)), Some(file)) => {
                let hash = [
                    ("algorithm", (*algorithm).into()),
                    ("value", value.as_str().into()),
                ];
                of_files.entry(file).or_default().push(table(hash));
            }
            (Some(_), None) => {
                let detail = format!("hash {name}:{value}: CSAF needs the name of the file");
                source.lose(node, detail);
            }
            _ => source.lose(node, format!("hash {name}:{value}")),
        }
    }
    let of_files = of_files.into_iter();
    let of_files = of_files.map(|(file, hashes)| {
        table([
            ("filename", file.as_str().into()),
            ("file_hashes", Json::Array(hashes)),
        ])
    });
    of_files.collect()
}
