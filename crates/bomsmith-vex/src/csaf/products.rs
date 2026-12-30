use std::collections::{HashMap, HashSet};

use bomsmith_check::syntax::{is_cpe_22, is_cpe_23, is_package_url};
use bomsmith_compare::name_and_version;
use bomsmith_convert::cdx_to_spdx3::percent_encode;
use bomsmith_model::graph::Term;
use bomsmith_model::json::{Json, Object};
use bomsmith_model::record::Value;

use super::{Branch, HASHES, KEPT, Product, Tree};
use crate::elements::Elements;
use crate::{Note, found};

/// The component that a statement names, and the part of it that the statement is about.
#[derive(Clone)]
pub(super) struct Target {
    pub component: String,
    pub part: Option<String>,
}

#[derive(Default)]
pub(super) struct Products {
    targets: HashMap<String, Target>,
    groups: HashMap<String, Vec<String>>,
    suppliers: HashMap<String, String>,
    pub warnings: Vec<Note>,
    pub losses: Vec<Note>,
}

#[derive(Clone, Default)]
struct Path<'t> {
    vendor: Option<&'t str>,
    name: Option<&'t str>,
    version: Option<&'t str>,
    kept: Vec<(String, String)>,
}

fn needed<'t>(value: Option<&'t String>, field: &str, location: &str) -> Result<&'t str, String> {
    let value = value.map(String::as_str);
    value.ok_or_else(|| format!("{location}: no {field}"))
}

impl Products {
    pub fn read(tree: &Tree, elements: &mut Elements) -> Result<Products, String> {
        let mut products = Products::default();
        let start = Path::default();
        products.branches(&tree.branches, &start, "/product_tree", elements)?;
        for (place, product) in tree.full_product_names.iter().enumerate() {
            let location = format!("/product_tree/full_product_names/{place}");
            products.product(product, &start, &location, elements)?;
        }
        products.relationships(tree, elements)?;
        for (place, group) in tree.product_groups.iter().enumerate() {
            let location = format!("/product_tree/product_groups/{place}");
            let id = needed(group.group_id.as_ref(), "group_id", &location)?;
            for product in &group.product_ids {
                products.target(product, &location)?;
            }
            let known = products
                .groups
                .insert(id.to_owned(), group.product_ids.clone());
            if known.is_some() {
                return Err(format!("{location}: the group id {id:?} occurs twice"));
            }
        }
        Ok(products)
    }

    pub fn target(&self, id: &str, location: &str) -> Result<&Target, String> {
        let target = self.targets.get(id);
        target.ok_or_else(|| format!("{location}: the product tree has no product {id:?}"))
    }

    pub fn expanded<'p>(
        &'p self,
        products: &'p [String],
        groups: &[String],
        location: &str,
    ) -> Result<Vec<&'p str>, String> {
        let mut named: Vec<&str> = products.iter().map(String::as_str).collect();
        for group in groups {
            let of_group = self.groups.get(group);
            let of_group = of_group.ok_or_else(|| {
                format!("{location}: the product tree has no product group {group:?}")
            })?;
            named.extend(of_group.iter().map(String::as_str));
        }
        let mut ids: Vec<&str> = Vec::new();
        let mut known: HashSet<&str> = HashSet::new();
        for id in named {
            self.target(id, location)?;
            if known.insert(id) {
                ids.push(id);
            }
        }
        Ok(ids)
    }

    fn branches<'t>(
        &mut self,
        branches: &'t [Branch],
        above: &Path<'t>,
        location: &str,
        elements: &mut Elements,
    ) -> Result<(), String> {
        for (place, branch) in branches.iter().enumerate() {
            let location = format!("{location}/branches/{place}");
            let category = needed(branch.category.as_ref(), "category", &location)?;
            let name = needed(branch.name.as_ref(), "name", &location)?;
            let mut path = above.clone();
            let outer = match category {
                "vendor" => path.vendor.replace(name),
                "product_name" => path.name.replace(name),
                "product_version" => path.version.replace(name),
                "product_version_range" => {
                    let range = ("product_version_range".to_owned(), name.to_owned());
                    path.kept.push(range);
                    None
                }
                _ => Some(name),
            };
            if let Some(outer) = outer {
                let entry = (format!("branch:{category}"), outer.to_owned());
                path.kept.push(entry);
            }
            if let Some(product) = &branch.product {
                self.product(product, &path, &format!("{location}/product"), elements)?;
            }
            self.branches(&branch.branches, &path, &location, elements)?;
        }
        Ok(())
    }

    fn add(&mut self, id: &str, target: Target, location: &str) -> Result<(), String> {
        match self.targets.insert(id.to_owned(), target) {
            None => Ok(()),
            Some(_) => Err(format!("{location}: the product id {id:?} occurs twice")),
        }
    }

    fn product(
        &mut self,
        product: &Product,
        path: &Path,
        location: &str,
        elements: &mut Elements,
    ) -> Result<(), String> {
        let id = needed(product.product_id.as_ref(), "product_id", location)?;
        let full_name = needed(product.name.as_ref(), "name", location)?;
        let iri = elements.local(&format!("product-{}", percent_encode(id)));
        let target = Target {
            component: iri.clone(),
            part: None,
        };
        self.add(id, target, location)?;
        let node = elements.element(&iri, "software_Package");
        let mut kept = vec![("product_id".to_owned(), id.to_owned())];
        kept.extend(path.kept.iter().cloned());

        let mut rest = match &product.helper {
            None => Object::default(),
            Some(Json::Object(helper)) => helper.clone(),
            Some(_) => {
                let at = "product_identification_helper";
                return Err(format!("{location}/{at}: expected an object"));
            }
        };
        let of_field = |field: &str| rest.get(field).and_then(Json::as_text).map(str::to_owned);
        let (purl, cpe) = (of_field("purl"), of_field("cpe"));
        let is_cpe = |cpe: &String| is_cpe_23(cpe) || is_cpe_22(cpe);
        for (field, value, is_valid) in [
            (
                "purl",
                &purl,
                purl.as_ref().is_some_and(|of| is_package_url(of)),
            ),
            ("cpe", &cpe, cpe.as_ref().is_some_and(is_cpe)),
        ] {
            if is_valid {
                rest.remove(field);
            } else if let Some(value) = value {
                self.warnings.push(Note {
                    pattern: "csaf/invalid-identifier",
                    location: format!("{location}/product_identification_helper/{field}"),
                    detail: format!("{value}: this is no valid {field}"),
                });
            }
        }
        let purl = purl.filter(|_| rest.get("purl").is_none());
        let of_purl = purl.as_deref().and_then(name_and_version);
        let (name_in_purl, version_in_purl) =
            of_purl.map_or((None, None), |(name, version)| (Some(name), version));
        let name = path.name.map(str::to_owned).or(name_in_purl);
        let name = name.unwrap_or_else(|| full_name.to_owned());
        elements.text(&node, "name", &name);
        if name != full_name {
            kept.push(("full_product_name".to_owned(), full_name.to_owned()));
        }
        if let Some(version) = path.version.map(str::to_owned).or(version_in_purl) {
            elements.text(&node, "software_packageVersion", &version);
        }
        if let Some(purl) = &purl {
            elements.typed(&node, "software_packageUrl", purl, "anyURI");
        }
        if let Some(cpe) = cpe.filter(|_| rest.get("cpe").is_none()) {
            let kind = if is_cpe_23(&cpe) { "cpe23" } else { "cpe22" };
            elements.identifier(&node, kind, &cpe);
        }
        if let Some(hashes) = rest.remove("hashes") {
            let location = format!("{location}/product_identification_helper/hashes");
            let unmapped = self.hashes(&hashes, &node, &location, elements)?;
            if !unmapped.is_empty() {
                rest.insert("hashes".to_owned(), Json::Array(unmapped));
            }
        }
        if rest.iter().next().is_some() {
            kept.push(("helper".to_owned(), Json::Object(rest).to_string()));
        }
        if let Some(vendor) = path.vendor {
            let supplier = self.supplier(vendor, elements);
            elements.link(&node, "suppliedBy", &supplier);
        }
        keep(&node, kept, elements);
        Ok(())
    }

    fn supplier(&mut self, name: &str, elements: &mut Elements) -> String {
        if let Some(known) = self.suppliers.get(name) {
            return known.clone();
        }
        let iri = elements.local(&format!("vendor-{}", percent_encode(name)));
        let node = elements.element(&iri, "Organization");
        elements.text(&node, "name", name);
        self.suppliers.insert(name.to_owned(), iri.clone());
        iri
    }

    fn relationships(&mut self, tree: &Tree, elements: &mut Elements) -> Result<(), String> {
        let products = tree
            .relationships
            .iter()
            .filter_map(|of| of.product.as_ref());
        let of_relationships: HashSet<&String> =
            products.filter_map(|of| of.product_id.as_ref()).collect();
        let mut kept: HashMap<String, Vec<(String, String)>> = HashMap::new();
        let mut targets = Vec::new();
        for (place, relationship) in tree.relationships.iter().enumerate() {
            let location = format!("/product_tree/relationships/{place}");
            needed(relationship.category.as_ref(), "category", &location)?;
            let product = relationship.product.as_ref();
            let product = product.ok_or_else(|| format!("{location}: no full_product_name"))?;
            needed(product.name.as_ref(), "name", &location)?;
            let id = needed(product.product_id.as_ref(), "product_id", &location)?;
            let end = |id: Option<&String>, field: &str| {
                let is_nested = id.is_some_and(|id| of_relationships.contains(id));
                let id = needed(id, field, &location)?;
                if is_nested && !self.targets.contains_key(id) {
                    return Err(format!(
                        "{location}: {field} names {id:?}, which is a relationship itself, and SPDX 3 has no place for a part of a part"
                    ));
                }
                Ok(self.target(id, &location)?.component.clone())
            };
            let part = end(relationship.part.as_ref(), "product_reference")?;
            let whole = end(relationship.whole.as_ref(), "relates_to_product_reference")?;
            let of_part = kept.entry(part.clone()).or_default();
            of_part.push(("relationship_id".to_owned(), id.to_owned()));
            let entry = relationship.to_json().to_string();
            of_part.push(("relationship".to_owned(), entry));
            let target = Target {
                component: whole,
                part: Some(part),
            };
            targets.push((id, target, location));
        }
        for (id, target, location) in targets {
            self.add(id, target, &location)?;
        }
        let mut kept: Vec<_> = kept.into_iter().collect();
        kept.sort();
        for (part, kept) in kept {
            keep(&Term::Iri(part.into()), kept, elements);
        }
        Ok(())
    }

    fn hashes(
        &mut self,
        hashes: &Json,
        node: &Term,
        location: &str,
        elements: &mut Elements,
    ) -> Result<Vec<Json>, String> {
        let files = hashes.as_array();
        let files = files.ok_or_else(|| format!("{location}: expected an array"))?;
        let mut unmapped = Vec::new();
        for (place, file) in files.iter().enumerate() {
            let location = format!("{location}/{place}");
            let of_file = file.get("file_hashes").and_then(Json::as_array);
            let of_file = of_file.ok_or_else(|| format!("{location}: no file_hashes"))?;
            let file_name = file.get("filename").and_then(Json::as_text);
            let file_name = file_name.ok_or_else(|| format!("{location}: no filename"))?;
            self.lose_others(file, &["filename", "file_hashes"], &location);
            let mut left = Vec::new();
            for (place, hash) in of_file.iter().enumerate() {
                let text = |field: &str| {
                    let text = hash.get(field).and_then(Json::as_text);
                    text.ok_or_else(|| format!("{location}/file_hashes/{place}: no {field}"))
                };
                let (algorithm, value) = (text("algorithm")?, text("value")?);
                match found(&HASHES, algorithm) {
                    Some(known) => {
                        let part = elements.hash(node, known, value);
                        elements.text(&part, "comment", file_name);
                        let location = format!("{location}/file_hashes/{place}");
                        self.lose_others(hash, &["algorithm", "value"], &location);
                    }
                    None => left.push(hash.clone()),
                }
            }
            if !left.is_empty() {
                unmapped.push(Json::object([
                    ("filename", file_name.into()),
                    ("file_hashes", Json::Array(left)),
                ]));
            }
        }
        Ok(unmapped)
    }

    fn lose_others(&mut self, json: &Json, known: &[&str], location: &str) {
        let fields = json.as_object().into_iter().flat_map(Object::iter);
        let others = fields.filter(|(field, _)| !known.contains(&field.as_str()));
        self.losses.extend(others.map(|(field, value)| Note {
            pattern: "csaf-to-spdx3/unknown-field",
            location: format!("{location}/{field}"),
            detail: value.to_string(),
        }));
    }
}

pub(super) fn keep(node: &Term, values: Vec<(String, String)>, elements: &mut Elements) {
    let values = values.into_iter();
    let values = values.map(|(name, value)| (format!("{KEPT}{name}"), value));
    elements.keep_as_extension(node, &values.collect::<Vec<_>>());
}
