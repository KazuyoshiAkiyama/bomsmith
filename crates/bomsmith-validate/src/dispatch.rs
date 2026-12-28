//! In the schema of SPDX 3.0.1, a place for an element is an `anyOf` of all classes, and each class is
//! `{"if": {type is the class}, "then": ..., "else": {no object}}`. A validator then tries every class for every element,
//! and an invalid element fails in each of them. No element has the `type` of two classes, so this form is equal:
//! every class with `if` and `then` but without `else`, and an `anyOf` of the `if` parts.

use jsonschema::ValidationError;
use jsonschema::error::ValidationErrorKind as Kind;
use serde_json::{Map, Value, json};

const DEFINITIONS: &str = "#/$defs/";

pub(crate) fn on_type(schema: &mut Value) {
    let definitions = match schema.get("$defs") {
        Some(Value::Object(definitions)) => definitions.clone(),
        _ => return,
    };
    rewrite(schema, &definitions);
}

fn rewrite(schema: &mut Value, definitions: &Map<String, Value>) {
    match schema {
        Value::Array(items) => items.iter_mut().for_each(|item| rewrite(item, definitions)),
        Value::Object(fields) => {
            fields
                .values_mut()
                .for_each(|value| rewrite(value, definitions));
            let classes = fields
                .get("anyOf")
                .and_then(|any| classes(any, definitions));
            if let Some(classes) = classes
                && !fields.contains_key("allOf")
            {
                let kinds: Vec<_> = classes.iter().map(|class| class["if"].clone()).collect();
                let rules = classes
                    .into_iter()
                    .map(|class| json!({"if": class["if"], "then": class["then"]}));
                fields.insert("allOf".to_owned(), rules.collect());
                fields.insert("anyOf".to_owned(), Value::Array(kinds));
            }
        }
        _ => {}
    }
}

fn classes<'d>(any: &Value, definitions: &'d Map<String, Value>) -> Option<Vec<&'d Value>> {
    any.as_array()?
        .iter()
        .map(|item| {
            let name = item.get("$ref")?.as_str()?.strip_prefix(DEFINITIONS)?;
            let class = definitions.get(name)?;
            class.pointer("/if/properties/type")?;
            Some(class)
        })
        .collect()
}

pub(crate) fn unknown_type(error: &ValidationError) -> Option<String> {
    let Kind::AnyOf { context } = error.kind() else {
        return None;
    };
    let place = error.instance_path().as_str();
    let is_about_type = |cause: &ValidationError| {
        let inner = cause.instance_path().as_str().strip_prefix(place);
        inner == Some("/type")
            || matches!(cause.kind(), Kind::Required { property } if property == "type")
    };
    let is_type = context
        .iter()
        .all(|causes| causes.iter().all(is_about_type));
    is_type.then(|| "`type` is missing or names no class that is allowed here".to_owned())
}

#[cfg(test)]
mod tests {
    use super::on_type;
    use crate::{Format, parsed};
    use serde_json::{Value, json};

    fn changed(value: &Value, out: &mut Vec<Value>, put: &dyn Fn(Value) -> Value) {
        let others = [json!(1), json!("x"), json!("urn:x:y"), json!([]), json!({})];
        out.extend(others.into_iter().map(put));
        match value {
            Value::Object(fields) => {
                for (key, inner) in fields {
                    let mut without = fields.clone();
                    without.remove(key);
                    out.push(put(Value::Object(without)));
                    changed(inner, out, &|new| {
                        let mut fields = fields.clone();
                        fields.insert(key.clone(), new);
                        put(Value::Object(fields))
                    });
                }
                let mut more = fields.clone();
                more.insert("notAName".to_owned(), json!(1));
                out.push(put(Value::Object(more)));
            }
            Value::Array(items) => {
                for (i, inner) in items.iter().enumerate() {
                    changed(inner, out, &|new| {
                        let mut items = items.clone();
                        items[i] = new;
                        put(Value::Array(items))
                    });
                }
            }
            _ => {}
        }
    }

    #[test]
    fn the_rewritten_schema_accepts_the_same_documents() -> Result<(), String> {
        let official = parsed(Format::Spdx3.schema().1)?;
        let mut rewritten = official.clone();
        on_type(&mut rewritten);
        assert_ne!(official, rewritten);
        let validator = |schema| jsonschema::validator_for(schema).map_err(|e| e.to_string());
        let (official_validator, rewritten_validator) =
            (validator(&official)?, validator(&rewritten)?);

        let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../../examples/");
        let text = std::fs::read_to_string(format!("{root}conversions/D24/output.spdx3.json"));
        let example = parsed(&text.map_err(|e| e.to_string())?)?;
        assert!(rewritten_validator.is_valid(&example));
        let mut documents = Vec::new();
        changed(&example, &mut documents, &|new| new);
        let classes = official.pointer("/$defs/AnyClass/anyOf");
        for class in classes.and_then(Value::as_array).into_iter().flatten() {
            let name = class["$ref"]
                .as_str()
                .unwrap_or_default()
                .rsplit('/')
                .next();
            let node = json!({"type": name, "spdxId": "urn:x:y", "@id": "_:b"});
            documents.push(json!({"@context": example["@context"], "@graph": [node]}));
        }
        let is_valid: Vec<bool> = documents
            .iter()
            .map(|document| official_validator.is_valid(document))
            .collect();
        assert!(is_valid.contains(&true) && is_valid.contains(&false));
        for (document, is_valid) in documents.iter().zip(is_valid) {
            assert_eq!(
                rewritten_validator.is_valid(document),
                is_valid,
                "{document}"
            );
        }
        Ok(())
    }
}
