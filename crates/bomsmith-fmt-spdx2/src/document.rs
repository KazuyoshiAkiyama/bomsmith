use bomsmith_model::json::{Json, Number, Object};
pub use bomsmith_model::record::Value;
use bomsmith_model::record::{Field, Record, records, required_fields};

#[derive(Debug, Clone, PartialEq)]
pub struct Natural(Number);

impl Natural {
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

required_fields!(Pointer CreationInfo);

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
    pub fn from_sbom(json: &Json) -> Result<Document, String> {
        if json.has_number(&|number| !number.has_no_decimal_places()) {
            return Err("a number is not an integer".to_owned());
        }
        Document::from_json(json)
    }
}
