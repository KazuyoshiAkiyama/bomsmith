//! An SPDX 2.3 document. Each value is as the input has it, and each type has the names of the JSON form.

use crate::json::{Json, Number, Object};

/// A value with one JSON form.
pub trait Value: Sized {
    fn from_json(json: &Json) -> Result<Self, String>;
    fn to_json(&self) -> Json;
}

impl Value for String {
    fn from_json(json: &Json) -> Result<String, String> {
        json.as_text()
            .map(str::to_owned)
            .ok_or_else(|| "expected a text".to_owned())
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

/// A number that is not negative and has no decimal places.
#[derive(Debug, Clone, PartialEq)]
pub struct Natural(Number);

impl Natural {
    /// `_` can stand between two digits.
    pub fn from_text(text: &str) -> Option<Natural> {
        let is_number = text
            .split('_')
            .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()));
        is_number.then(|| Natural(Number::from_json(&text.replace('_', ""))))
    }

    pub fn is_zero(&self) -> bool {
        self.0 == Number::from_json("0")
    }

    pub fn text(&self) -> String {
        self.0.canonical()
    }
}

impl Value for Natural {
    fn from_json(json: &Json) -> Result<Natural, String> {
        match json {
            Json::Number(number) if number.is_natural() => Ok(Natural(number.clone())),
            _ => Err("expected a non-negative integer".to_owned()),
        }
    }

    fn to_json(&self) -> Json {
        Json::Number(self.0.clone())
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

/// An object whose fields have a fixed order.
pub trait Record {
    fn fields(&self) -> Vec<(&'static str, Json)>;
}

/// The type of a field says when JSON leaves it out: an `Option` that is `None`, or a `Vec` that is empty.
trait Field: Sized {
    fn read(object: &Object, key: &str) -> Result<Self, String>;
    fn written(&self) -> Option<Json>;
}

fn read_present<T: Value>(json: &Json, key: &str) -> Result<T, String> {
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
        impl Field for $type {
            fn read(object: &Object, key: &str) -> Result<$type, String> {
                read_present(object.get(key).ok_or_else(|| format!("missing {key}"))?, key)
            }

            fn written(&self) -> Option<Json> {
                Some(self.to_json())
            }
        }
    )*};
}
required_fields!(String Pointer CreationInfo);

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

/// The names of the creators, which JSON always has.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Creators(pub Vec<String>);

impl Field for Creators {
    fn read(object: &Object, key: &str) -> Result<Creators, String> {
        Field::read(object, key).map(Creators)
    }

    fn written(&self) -> Option<Json> {
        Some(self.0.to_json())
    }
}

records! {
    Checksum {
        algorithm: String = "algorithm",
        value: String = "checksumValue",
    }

    CreationInfo {
        comment: Option<String> = "comment",
        created: Option<String> = "created",
        creators: Creators = "creators",
        license_list_version: Option<String> = "licenseListVersion",
    }

    ExternalDocumentRef {
        id: String = "externalDocumentId",
        document: String = "spdxDocument",
        checksum: Option<Checksum> = "checksum",
    }

    ExtractedLicensingInfo {
        id: String = "licenseId",
        extracted_text: Option<String> = "extractedText",
        name: Option<String> = "name",
        comment: Option<String> = "comment",
        see_alsos: Vec<String> = "seeAlsos",
    }

    Annotation {
        date: String = "annotationDate",
        kind: String = "annotationType",
        annotator: String = "annotator",
        comment: String = "comment",
    }

    Review {
        reviewer: Option<String> = "reviewer",
        date: String = "reviewDate",
        comment: Option<String> = "comment",
    }

    ExternalRef {
        category: String = "referenceCategory",
        locator: String = "referenceLocator",
        kind: String = "referenceType",
        comment: Option<String> = "comment",
    }

    PackageVerificationCode {
        value: String = "packageVerificationCodeValue",
        excluded_files: Vec<String> = "packageVerificationCodeExcludedFiles",
    }

    Package {
        id: String = "SPDXID",
        name: String = "name",
        version_info: Option<String> = "versionInfo",
        file_name: Option<String> = "packageFileName",
        supplier: Option<String> = "supplier",
        originator: Option<String> = "originator",
        download_location: Option<String> = "downloadLocation",
        files_analyzed: Option<bool> = "filesAnalyzed",
        verification_code: Option<PackageVerificationCode> = "packageVerificationCode",
        checksums: Vec<Checksum> = "checksums",
        homepage: Option<String> = "homepage",
        source_info: Option<String> = "sourceInfo",
        license_concluded: Option<String> = "licenseConcluded",
        license_info_from_files: Vec<String> = "licenseInfoFromFiles",
        license_declared: Option<String> = "licenseDeclared",
        license_comments: Option<String> = "licenseComments",
        copyright_text: Option<String> = "copyrightText",
        summary: Option<String> = "summary",
        description: Option<String> = "description",
        comment: Option<String> = "comment",
        external_refs: Vec<ExternalRef> = "externalRefs",
        attribution_texts: Vec<String> = "attributionTexts",
        primary_purpose: Option<String> = "primaryPackagePurpose",
        release_date: Option<String> = "releaseDate",
        built_date: Option<String> = "builtDate",
        valid_until_date: Option<String> = "validUntilDate",
        annotations: Vec<Annotation> = "annotations",
        has_files: Vec<String> = "hasFiles",
    }

    File {
        id: String = "SPDXID",
        name: String = "fileName",
        types: Vec<String> = "fileTypes",
        checksums: Vec<Checksum> = "checksums",
        license_concluded: Option<String> = "licenseConcluded",
        license_info_in_files: Vec<String> = "licenseInfoInFiles",
        license_comments: Option<String> = "licenseComments",
        copyright_text: Option<String> = "copyrightText",
        comment: Option<String> = "comment",
        notice_text: Option<String> = "noticeText",
        contributors: Vec<String> = "fileContributors",
        attribution_texts: Vec<String> = "attributionTexts",
        annotations: Vec<Annotation> = "annotations",
        dependencies: Vec<String> = "fileDependencies",
    }

    Pointer {
        reference: Option<String> = "reference",
        offset: Option<Natural> = "offset",
        line_number: Option<Natural> = "lineNumber",
    }

    Range {
        start: Pointer = "startPointer",
        end: Pointer = "endPointer",
    }

    Snippet {
        id: String = "SPDXID",
        from_file: String = "snippetFromFile",
        ranges: Vec<Range> = "ranges",
        license_concluded: Option<String> = "licenseConcluded",
        license_info_in_snippets: Vec<String> = "licenseInfoInSnippets",
        license_comments: Option<String> = "licenseComments",
        copyright_text: Option<String> = "copyrightText",
        comment: Option<String> = "comment",
        name: Option<String> = "name",
        attribution_texts: Vec<String> = "attributionTexts",
        annotations: Vec<Annotation> = "annotations",
    }

    #[derive(Eq, Hash)]
    Relationship {
        element: String = "spdxElementId",
        related: String = "relatedSpdxElement",
        kind: String = "relationshipType",
        comment: Option<String> = "comment",
    }

    Document {
        version: String = "spdxVersion",
        data_license: String = "dataLicense",
        id: String = "SPDXID",
        name: String = "name",
        namespace: String = "documentNamespace",
        external_document_refs: Vec<ExternalDocumentRef> = "externalDocumentRefs",
        creation_info: CreationInfo = "creationInfo",
        comment: Option<String> = "comment",
        describes: Vec<String> = "documentDescribes",
        annotations: Vec<Annotation> = "annotations",
        reviews: Vec<Review> = "revieweds",
        licenses: Vec<ExtractedLicensingInfo> = "hasExtractedLicensingInfos",
        packages: Vec<Package> = "packages",
        files: Vec<File> = "files",
        snippets: Vec<Snippet> = "snippets",
        relationships: Vec<Relationship> = "relationships",
    }
}

impl Document {
    /// SPDX 2.3 has only integers, so a number with a decimal point is refused in each part of the document.
    pub fn from_sbom(json: &Json) -> Result<Document, String> {
        if json.has_number(&|number| !number.is_written_as_integer()) {
            return Err("a number is not an integer".to_owned());
        }
        Document::from_json(json)
    }
}
