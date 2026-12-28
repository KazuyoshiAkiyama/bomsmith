//! Writes and checks a [Sigstore bundle] v0.3 with a [DSSE] envelope.
//! Its payload is an [in-toto statement] with the digest of the signed file.
//!
//! [Sigstore bundle]: https://github.com/sigstore/protobuf-specs/blob/v0.5.0/protos/sigstore_bundle.proto
//! [DSSE]: https://github.com/secure-systems-lab/dsse/blob/v1.0.2/protocol.md
//! [in-toto statement]: https://github.com/in-toto/attestation/blob/v1.1.0/spec/v1/statement.md

use std::path::Path;
use std::process::ExitCode;

use base64ct::{Base64, Encoding};
use bomsmith_compare::one_line;
use bomsmith_model::json::{self, Json};
use p256::ecdsa::signature::{Signer, Verifier};
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use p256::pkcs8::{DecodePrivateKey, DecodePublicKey};
use sha2::{Digest, Sha256};

use super::{file_bytes, file_name, print, write_file};

const BUNDLE: &str = "application/vnd.dev.sigstore.bundle.v0.3+json";
const PAYLOAD: &str = "application/vnd.in-toto+json";
const STATEMENT: &str = "https://in-toto.io/Statement/v1";
const PREDICATE: &str = "urn:bomsmith:signature:v1";

pub(super) fn sign(input: &str, output: &str, key: &str) -> Result<ExitCode, String> {
    let pem = file_text(key)?;
    let key = SigningKey::from_pkcs8_pem(&pem)
        .map_err(|_| format!("{key}: not an unencrypted P-256 private key in PKCS #8 PEM"))?;
    let signed = file_bytes(input)?;
    if signed.is_empty() {
        return Err(format!("{input}: the file is empty"));
    }
    if Path::new(output).is_file() && [pem.as_bytes(), &signed].contains(&&*file_bytes(output)?) {
        return Err(format!(
            "{output}: this file has the content of the file to sign or of the key, and the signature would replace it"
        ));
    }
    let digest = digest(&signed);
    let name = file_name(input);
    let statement = Json::object([
        ("_type", STATEMENT.into()),
        (
            "subject",
            Json::Array(vec![Json::object([
                ("name", name.into()),
                ("digest", Json::object([("sha256", digest.as_str().into())])),
            ])]),
        ),
        ("predicateType", PREDICATE.into()),
        ("predicate", Json::object([])),
    ]);
    let payload = statement.to_string();
    let signature: Signature = key.sign(&signed_bytes(PAYLOAD, payload.as_bytes()));
    let signature = Json::object([("sig", base64(signature.to_der().as_bytes()))]);
    let hint = Json::object([("hint", "".into())]);
    let bundle = Json::object([
        ("mediaType", BUNDLE.into()),
        ("verificationMaterial", Json::object([("publicKey", hint)])),
        (
            "dsseEnvelope",
            Json::object([
                ("payload", base64(payload.as_bytes())),
                ("payloadType", PAYLOAD.into()),
                ("signatures", Json::Array(vec![signature])),
            ]),
        ),
    ]);
    write_file(output, &bundle.pretty(&["mediaType"]))?;
    print(&format!("signed {}\nsha256 {digest}\n", one_line(name)))?;
    Ok(ExitCode::SUCCESS)
}

pub(super) fn verify(input: &str, bundle: &str, key: &str) -> Result<ExitCode, String> {
    let pem = file_text(key)?;
    let key = VerifyingKey::from_public_key_pem(&pem)
        .map_err(|_| format!("{key}: not a P-256 public key in PEM"))?;
    let not_a_bundle = |what: &str| format!("{bundle}: not a signature of bomsmith: {what}");
    let read = json::parse(&file_bytes(bundle)?).map_err(|e| format!("{bundle}: {e}"))?;
    let envelope = read
        .get("dsseEnvelope")
        .ok_or_else(|| not_a_bundle("no dsseEnvelope"))?;
    let member = |of: &Json, name: &str| {
        let text = of.get(name).and_then(Json::as_text);
        text.map(str::to_owned).ok_or_else(|| not_a_bundle(name))
    };
    let payload_type = member(envelope, "payloadType")?;
    let payload = decoded(&member(envelope, "payload")?).ok_or_else(|| not_a_bundle("payload"))?;
    let signatures = envelope.get("signatures").and_then(Json::as_array);
    let signed = signed_bytes(&payload_type, &payload);
    let is_valid = signatures.unwrap_or_default().iter().any(|signature| {
        let bytes = signature.get("sig").and_then(Json::as_text);
        let bytes = bytes.and_then(decoded);
        let signature = bytes.and_then(|bytes| Signature::from_der(&bytes).ok());
        signature.is_some_and(|signature| key.verify(&signed, &signature).is_ok())
    });
    let input_digest = digest(&file_bytes(input)?);
    let failure = if !is_valid {
        Some(
            "the signature is not from this key, or somebody changed the signature file".to_owned(),
        )
    } else {
        // Nothing of the payload is read before its signature is valid.
        let statement = json::parse(&payload).map_err(|e| format!("{bundle}: {e}"))?;
        let is =
            |name: &str, wanted: &str| statement.get(name).and_then(Json::as_text) == Some(wanted);
        if payload_type != PAYLOAD || !is("_type", STATEMENT) || !is("predicateType", PREDICATE) {
            return Err(not_a_bundle("it is another kind of statement"));
        }
        let subjects = statement.get("subject").and_then(Json::as_array);
        let subjects = subjects.unwrap_or_default();
        let has_digest = |subject: &Json| {
            let digest = subject
                .get("digest")
                .and_then(|digest| digest.get("sha256"));
            digest.and_then(Json::as_text) == Some(&input_digest)
        };
        let names = subjects
            .iter()
            .filter_map(|subject| subject.get("name")?.as_text());
        let names = Vec::from_iter(names.map(one_line)).join(", ");
        (!subjects.iter().any(has_digest))
            .then(|| format!("the signature is for {names} with another content"))
    };
    let name = one_line(file_name(input));
    Ok(match failure {
        None => {
            print(&format!("valid {name}\nsha256 {input_digest}\n"))?;
            ExitCode::SUCCESS
        }
        Some(failure) => {
            print(&format!(
                "not valid {name}: {failure}\nsha256 {input_digest}\n"
            ))?;
            ExitCode::FAILURE
        }
    })
}

/// The pre-authentication encoding of DSSE.
fn signed_bytes(payload_type: &str, payload: &[u8]) -> Vec<u8> {
    let (type_length, length) = (payload_type.len(), payload.len());
    let mut bytes = format!("DSSEv1 {type_length} {payload_type} {length} ").into_bytes();
    bytes.extend_from_slice(payload);
    bytes
}

fn base64(bytes: &[u8]) -> Json {
    Base64::encode_string(bytes).as_str().into()
}

/// DSSE allows the standard and the URL-safe alphabet.
fn decoded(text: &str) -> Option<Vec<u8>> {
    Base64::decode_vec(&text.replace('-', "+").replace('_', "/")).ok()
}

fn digest(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn file_text(path: &str) -> Result<String, String> {
    std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))
}
