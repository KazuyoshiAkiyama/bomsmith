import Bomsmith.Generated.Model
import Bomsmith.Rdf.Nodes

/-!
The IRIs the SPDX 2.3 to SPDX 3.0.1 conversion writes (SPDX 3.0.1 model,
https://spdx.org/rdf/3.0.1/terms/).
-/

namespace Bomsmith.Spdx2To3.Terms

open Bomsmith.Model

def terms : String := "https://spdx.org/rdf/3.0.1/terms/"

def propertyIris : List String := properties.map (·.iri)

def core (n : String) : String := terms ++ "Core/" ++ n
def software (n : String) : String := terms ++ "Software/" ++ n
def simpleLicensing (n : String) : String := terms ++ "SimpleLicensing/" ++ n
def expandedLicensing (n : String) : String := terms ++ "ExpandedLicensing/" ++ n
def extensionTerm (n : String) : String := terms ++ "Extension/" ++ n

namespace Xsd
def ns : String := "http://www.w3.org/2001/XMLSchema#"
def string : String := ns ++ "string"
def anyURI : String := ns ++ "anyURI"
def dateTimeStamp : String := ns ++ "dateTimeStamp"
def positiveInteger : String := ns ++ "positiveInteger"
end Xsd

namespace C
def spdxDocument : String := Class.SpdxDocument.iri
def creationInfo : String := Class.CreationInfo.iri
def sbom : String := Class.software_Sbom.iri
def package : String := Class.software_Package.iri
def file : String := Class.software_File.iri
def snippet : String := Class.software_Snippet.iri
def person : String := Class.Person.iri
def organization : String := Class.Organization.iri
def tool : String := Class.Tool.iri
def softwareAgent : String := Class.SoftwareAgent.iri
def externalIdentifier : String := Class.ExternalIdentifier.iri
def externalMap : String := Class.ExternalMap.iri
def externalRef : String := Class.ExternalRef.iri
def hash : String := Class.Hash.iri
def relationship : String := Class.Relationship.iri
def lifecycleScopedRelationship : String := Class.LifecycleScopedRelationship.iri
def annotation : String := Class.Annotation.iri
def namespaceMap : String := Class.NamespaceMap.iri
def dictionaryEntry : String := Class.DictionaryEntry.iri
def packageVerificationCode : String := Class.PackageVerificationCode.iri
def licenseExpression : String := Class.simplelicensing_LicenseExpression.iri
def positiveIntegerRange : String := Class.PositiveIntegerRange.iri
def contentIdentifier : String := Class.software_ContentIdentifier.iri
def customLicense : String := expandedLicensing "CustomLicense"
def cdxPropertiesExtension : String := Class.extension_CdxPropertiesExtension.iri
def cdxPropertyEntry : String := Class.extension_CdxPropertyEntry.iri
end C

namespace I
def noneElement : String := core "NoneElement"
def noAssertionElement : String := core "NoAssertionElement"
def noneLicense : String := expandedLicensing "NoneLicense"
def noAssertionLicense : String := expandedLicensing "NoAssertionLicense"
end I

namespace P
def algorithm  : String := core "algorithm"
def annotationType  : String := core "annotationType"
def beginIntegerRange  : String := core "beginIntegerRange"
def builtTime  : String := core "builtTime"
def comment  : String := core "comment"
def completeness  : String := core "completeness"
def contentType  : String := core "contentType"
def created  : String := core "created"
def createdBy  : String := core "createdBy"
def createdUsing  : String := core "createdUsing"
def creationInfo  : String := core "creationInfo"
def dataLicense  : String := core "dataLicense"
def description  : String := core "description"
def element  : String := core "element"
def endIntegerRange  : String := core "endIntegerRange"
def extension  : String := core "extension"
def externalIdentifier  : String := core "externalIdentifier"
def externalIdentifierType  : String := core "externalIdentifierType"
def externalRef  : String := core "externalRef"
def externalRefType  : String := core "externalRefType"
def externalSpdxId  : String := core "externalSpdxId"
def «from»  : String := core "from"
def hashValue  : String := core "hashValue"
def identifier  : String := core "identifier"
def «import»  : String := core "import"
def key  : String := core "key"
def locationHint  : String := core "locationHint"
def locator  : String := core "locator"
def name  : String := core "name"
def «namespace»  : String := core "namespace"
def namespaceMap  : String := core "namespaceMap"
def originatedBy  : String := core "originatedBy"
def packageVerificationCodeExcludedFile : String :=
  core "packageVerificationCodeExcludedFile"
def «prefix»  : String := core "prefix"
def relationshipType  : String := core "relationshipType"
def releaseTime  : String := core "releaseTime"
def rootElement  : String := core "rootElement"
def scope  : String := core "scope"
def specVersion  : String := core "specVersion"
def statement  : String := core "statement"
def subject  : String := core "subject"
def summary  : String := core "summary"
def suppliedBy  : String := core "suppliedBy"
def to  : String := core "to"
def validUntilTime  : String := core "validUntilTime"
def value  : String := core "value"
def verifiedUsing  : String := core "verifiedUsing"

def additionalPurpose  : String := software "additionalPurpose"
def attributionText  : String := software "attributionText"
def byteRange  : String := software "byteRange"
def contentIdentifier  : String := software "contentIdentifier"
def contentIdentifierType  : String := software "contentIdentifierType"
def contentIdentifierValue  : String := software "contentIdentifierValue"
def copyrightText  : String := software "copyrightText"
def downloadLocation  : String := software "downloadLocation"
def fileKind  : String := software "fileKind"
def homePage  : String := software "homePage"
def lineRange  : String := software "lineRange"
def packageUrl  : String := software "packageUrl"
def packageVersion  : String := software "packageVersion"
def primaryPurpose  : String := software "primaryPurpose"
def snippetFromFile  : String := software "snippetFromFile"
def sourceInfo  : String := software "sourceInfo"

def cdxProperty  : String := extensionTerm "cdxProperty"
def cdxPropName  : String := extensionTerm "cdxPropName"
def cdxPropValue  : String := extensionTerm "cdxPropValue"

def customIdToUri  : String := simpleLicensing "customIdToUri"
def licenseExpression  : String := simpleLicensing "licenseExpression"
def licenseListVersion  : String := simpleLicensing "licenseListVersion"
def licenseText  : String := simpleLicensing "licenseText"

def all : List String := [
    algorithm,
    annotationType,
    beginIntegerRange,
    builtTime,
    comment,
    completeness,
    contentType,
    created,
    createdBy,
    createdUsing,
    creationInfo,
    dataLicense,
    description,
    element,
    endIntegerRange,
    extension,
    externalIdentifier,
    externalIdentifierType,
    externalRef,
    externalRefType,
    externalSpdxId,
    «from»,
    hashValue,
    identifier,
    «import»,
    key,
    locationHint,
    locator,
    name,
    «namespace»,
    namespaceMap,
    originatedBy,
    «prefix»,
    relationshipType,
    releaseTime,
    rootElement,
    scope,
    specVersion,
    statement,
    subject,
    summary,
    suppliedBy,
    to,
    validUntilTime,
    value,
    verifiedUsing,
    additionalPurpose,
    attributionText,
    byteRange,
    contentIdentifier,
    contentIdentifierType,
    contentIdentifierValue,
    copyrightText,
    downloadLocation,
    fileKind,
    homePage,
    lineRange,
    packageUrl,
    packageVersion,
    primaryPurpose,
    snippetFromFile,
    sourceInfo,
    cdxProperty,
    cdxPropName,
    cdxPropValue,
    customIdToUri,
    licenseExpression,
    licenseListVersion,
    licenseText,
    packageVerificationCodeExcludedFile]

theorem all_known : ∀ s ∈ all, s ∈ propertyIris := by decide +kernel

def seeAlso : String := expandedLicensing "seeAlso"
end P

end Bomsmith.Spdx2To3.Terms
