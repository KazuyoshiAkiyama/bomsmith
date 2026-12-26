//! Reads and writes JSON objects as records with a fixed list of keys.

use crate::json::{Json, Object, pointer_key};

pub trait Value: Sized {
    fn from_json(json: &Json) -> Result<Self, String>;
    fn to_json(&self) -> Json;
}

impl Value for String {
    fn from_json(json: &Json) -> Result<String, String> {
        json.as_text()
            .map(str::to_owned)
            .ok_or_else(|| "expected a string".to_owned())
    }

    fn to_json(&self) -> Json {
        Json::Text(self.clone())
    }
}

impl Value for bool {
    fn from_json(json: &Json) -> Result<bool, String> {
        if let Json::Bool(b) = json {
            Ok(*b)
        } else {
            Err("expected a boolean".to_owned())
        }
    }

    fn to_json(&self) -> Json {
        Json::Bool(*self)
    }
}

impl Value for Json {
    fn from_json(json: &Json) -> Result<Json, String> {
        Ok(json.clone())
    }

    fn to_json(&self) -> Json {
        self.clone()
    }
}

impl<T: Value> Value for Vec<T> {
    fn from_json(json: &Json) -> Result<Vec<T>, String> {
        let items = json.as_array().ok_or("expected an array")?;
        items.iter().map(T::from_json).collect()
    }

    fn to_json(&self) -> Json {
        Json::Array(self.iter().map(T::to_json).collect())
    }
}

pub trait Record {
    fn fields(&self) -> Vec<(&'static str, Json)>;
}

pub(crate) trait Field: Sized {
    fn read(object: &Object, key: &str) -> Result<Self, String>;
    fn written(&self) -> Option<Json>;
}

pub(crate) fn read_present<T: Value>(json: &Json, key: &str) -> Result<T, String> {
    T::from_json(json).map_err(|e| format!("{key}: {e}"))
}

impl<T: Value> Field for Option<T> {
    fn read(object: &Object, key: &str) -> Result<Option<T>, String> {
        object
            .get(key)
            .map(|json| read_present(json, key))
            .transpose()
    }

    fn written(&self) -> Option<Json> {
        self.as_ref().map(T::to_json)
    }
}

impl<T: Value> Field for Vec<T> {
    fn read(object: &Object, key: &str) -> Result<Vec<T>, String> {
        object
            .get(key)
            .map_or_else(|| Ok(Vec::new()), |json| read_present(json, key))
    }

    fn written(&self) -> Option<Json> {
        (!self.is_empty()).then(|| self.to_json())
    }
}

macro_rules! required_fields {
    ($($type:ty)*) => {$(
        impl $crate::record::Field for $type {
            fn read(object: &Object, key: &str) -> Result<$type, String> {
                $crate::record::read_present(object.get(key).ok_or_else(|| format!("missing {key}"))?, key)
            }

            fn written(&self) -> Option<Json> {
                Some(self.to_json())
            }
        }
    )*};
}
pub(crate) use required_fields;
required_fields!(String);

macro_rules! records {
    ($($(#[$attribute:meta])* $record:ident { $($field:ident: $type:ty = $key:literal,)* })*) => {$(
        $(#[$attribute])*
        #[derive(Debug, Clone, Default, PartialEq)]
        pub struct $record {
            $(pub $field: $type,)*
        }

        impl Record for $record {
            fn fields(&self) -> Vec<(&'static str, Json)> {
                [$(($key, Field::written(&self.$field)),)*].into_iter().filter_map(|(key, json)| Some((key, json?))).collect()
            }
        }

        impl Value for $record {
            fn from_json(json: &Json) -> Result<$record, String> {
                let object = json.as_object().ok_or("expected an object")?;
                Ok($record { $($field: Field::read(object, $key)?,)* })
            }

            fn to_json(&self) -> Json {
                Json::Object(self.fields().into_iter().map(|(key, json)| (key.to_owned(), json)).collect())
            }
        }
    )*};
}

pub(crate) use records;

/// A part of `input` that `read` lacks, with its JSON pointer and its key. An empty array is not one.
pub(crate) fn unread_keys<'a>(
    input: &'a Json,
    read: &Json,
    path: &str,
    unread: &mut Vec<(String, &'a str, &'a Json)>,
) {
    match (input, read) {
        (Json::Object(input), Json::Object(read)) => {
            for (key, value) in input {
                let path = format!("{path}/{}", pointer_key(key));
                match read.get(key) {
                    Some(read) => unread_keys(value, read, &path, unread),
                    None if value.as_array().is_some_and(<[Json]>::is_empty) => {}
                    None => unread.push((path, key, value)),
                }
            }
        }
        (Json::Array(input), Json::Array(read)) => {
            for (i, (value, read)) in input.iter().zip(read).enumerate() {
                unread_keys(value, read, &format!("{path}/{i}"), unread);
            }
        }
        _ => {}
    }
}
