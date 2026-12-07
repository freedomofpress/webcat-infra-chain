//! The enrollment format the oracle observes, per the spec:
//! https://github.com/freedomofpress/webcat-spec/blob/main/server.md

use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, num::NonZeroU32};

use ed25519_dalek::VerifyingKey;

use crate::Error;

/// An enrollment that meets the spec. Only `parse` makes one, so nothing unchecked reaches the
/// hash.
#[derive(Serialize)]
pub(crate) struct Enrollment(Version);

/// Enrollment policy structure as defined in the spec.
///
/// Add new versions as new variants rather than by changing an existing struct.
#[derive(Serialize)]
#[serde(untagged)]
enum Version {
    /// Enrollment with `enrollment_schema` of `1`.
    V1(EnrollmentV1),
}

impl Enrollment {
    /// Parse an enrollment JSON document, dispatch based on the `enrollment_schema` field.
    ///
    /// Each field's type carries its own constraints; the one spanning two fields is checked
    /// here.
    pub(crate) fn parse(json: &str) -> Result<Self, Error> {
        let value: serde_json::Value = serde_json::from_str(json)?;
        let version = match value.get("enrollment_schema") {
            None => Err(Error::InvalidEnrollment(
                "enrollment_schema is required; unversioned enrollments are no longer accepted"
                    .to_string(),
            )),
            Some(schema) if schema == 1 => serde_json::from_value(value)
                .map(Version::V1)
                .map_err(|e| Error::InvalidEnrollment(e.to_string())),
            Some(schema) => Err(Error::InvalidEnrollment(format!(
                "unsupported version: {schema}"
            ))),
        }?;

        // From the spec:
        // The value of threshold MUST be less than or equal to the number of entries in signers
        if let Version::V1(EnrollmentV1::Sigsum {
            signers, threshold, ..
        }) = &version
            && threshold.0.get() as usize > signers.len()
        {
            return Err(Error::InvalidEnrollment(format!(
                "threshold ({}) must be less than or equal to the number of signers ({})",
                threshold.0,
                signers.len()
            )));
        }
        Ok(Enrollment(version))
    }

    /// The canonical encoding (JCS, RFC 8785) whose SHA-256 the chain records.
    pub(crate) fn canonical(&self) -> Result<Vec<u8>, Error> {
        serde_json_canonicalizer::to_vec(self).map_err(Error::Canonicalization)
    }
}

/// Enrollment format with `enrollment_schema: 1`
///
/// The changes in this enrollment format relative to the unversioned are:
/// - `cas_url` is removed (in favor of having the well-known directory on the site itself)
#[derive(Serialize, Deserialize)]
#[serde(tag = "type")]
#[serde(rename_all = "lowercase")]
#[serde(deny_unknown_fields)]
enum EnrollmentV1 {
    /// Sigstore enrollment structure
    Sigstore {
        /// The version of the enrollment format - this must always be 1 for this struct.
        enrollment_schema: u32,
        /// A Sigstore trusted root JSON document.
        trusted_root: TrustedRoot,
        /// A map of expected certificate claims, keyed by OID.
        /// Each entry must match exactly and all conditions are evaluated
        /// as a logical AND.
        ///
        /// Examples:
        /// - "2.5.29.17" => "alice@example.com"
        /// - "1.3.6.1.4.1.57264.1.8" => "https://token.actions.githubusercontent.com"
        claims: Claims,
        /// The maximum number of seconds a manifest may remain valid after its signing timestamp.
        max_age: u64,
    },
    /// Sigsum enrollment structure
    Sigsum {
        /// The version of the enrollment format - this must always be 1 for this struct.
        enrollment_schema: u32,
        /// An array of Ed25519 public keys, base64url-encoded.
        signers: Vec<Ed25519Key>,
        /// The minimum number of distinct valid signatures required to accept a manifest as valid.
        threshold: Threshold,
        /// A base64url-encoded string representing the compiled Sigsum policy.
        policy: Policy,
        /// The maximum number of seconds a manifest may remain valid after its signing timestamp.
        max_age: u64,
        /// A mapping of Sigsum log public keys (base64url-encoded) to their corresponding log URLs.
        logs: BTreeMap<LogKey, String>,
    },
}

// The types below keep each value as served, since the enrollment hash covers it: parsing one
// proves it valid, without changing it. Their errors name the field, for the site operator.

/// A Sigstore trusted root: a JSON object.
#[derive(Serialize, Deserialize)]
#[serde(try_from = "serde_json::Value")]
struct TrustedRoot(serde_json::Map<String, serde_json::Value>);

impl TryFrom<serde_json::Value> for TrustedRoot {
    type Error = &'static str;

    fn try_from(value: serde_json::Value) -> Result<Self, Self::Error> {
        match value {
            serde_json::Value::Object(root) => Ok(Self(root)),
            _ => Err("trusted_root must be a valid JSON object"),
        }
    }
}

/// Expected certificate claims, keyed by OID: at least one, and none blank.
#[derive(Serialize, Deserialize)]
#[serde(try_from = "BTreeMap<String, String>")]
struct Claims(BTreeMap<String, String>);

impl TryFrom<BTreeMap<String, String>> for Claims {
    type Error = String;

    fn try_from(claims: BTreeMap<String, String>) -> Result<Self, String> {
        // Validate claims is not empty
        if claims.is_empty() {
            return Err("claims must not be empty".into());
        }

        // Validate each OID and value
        for (oid, value) in &claims {
            if oid.trim().is_empty() {
                return Err("claim OID must not be empty".into());
            }
            if value.trim().is_empty() {
                return Err(format!("claim value for OID {oid} must not be empty"));
            }
        }
        Ok(Self(claims))
    }
}

/// A base64url-encoded Ed25519 public key.
#[derive(Serialize, Deserialize)]
#[serde(try_from = "String")]
struct Ed25519Key(String);

impl TryFrom<String> for Ed25519Key {
    type Error = String;

    fn try_from(key: String) -> Result<Self, String> {
        let bytes = decode_base64url(&key, "key")?;
        // Try to parse as Ed25519 public key (must be exactly 32 bytes and valid)
        let bytes: [u8; 32] = bytes
            .try_into()
            .map_err(|_| "Ed25519 public key must be exactly 32 bytes")?;
        VerifyingKey::from_bytes(&bytes).map_err(|_| "invalid Ed25519 public key")?;
        Ok(Self(key))
    }
}

/// The minimum number of signatures: at least 1.
#[derive(Serialize, Deserialize)]
#[serde(try_from = "u32")]
struct Threshold(NonZeroU32);

impl TryFrom<u32> for Threshold {
    type Error = &'static str;

    fn try_from(threshold: u32) -> Result<Self, Self::Error> {
        NonZeroU32::new(threshold)
            .map(Self)
            .ok_or("threshold must be at least 1")
    }
}

/// A base64url-encoded compiled Sigsum policy.
#[derive(Serialize, Deserialize)]
#[serde(try_from = "String")]
struct Policy(String);

impl TryFrom<String> for Policy {
    type Error = String;

    fn try_from(policy: String) -> Result<Self, String> {
        decode_base64url(&policy, "policy")?;
        Ok(Self(policy))
    }
}

/// A base64url-encoded Sigsum log public key.
#[derive(Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(try_from = "String")]
struct LogKey(String);

impl TryFrom<String> for LogKey {
    type Error = String;

    fn try_from(key: String) -> Result<Self, String> {
        decode_base64url(&key, "log key")?;
        Ok(Self(key))
    }
}

fn decode_base64url(s: &str, field: &str) -> Result<Vec<u8>, String> {
    base64_url::decode(s).map_err(|_| format!("{field} must be a valid base64url string"))
}
