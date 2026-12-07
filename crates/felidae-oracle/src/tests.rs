//! Known-answer tests: what the oracle observes for a given enrollment body.
//!
//! The vectors live in `test_vectors/enrollment.json`, so that other implementations (the browser
//! extension, the CLI) can run the same ones. A changed hash for an accepted document means
//! oracles would disagree with every enrollment already on chain: treat it as a breaking change.

use super::*;
use felidae_types::transaction::Action;
use serde::Deserialize;
use serde_json::Value;

#[derive(Deserialize)]
struct Vectors {
    accept: Vec<Accept>,
    reject: Vec<Reject>,
}

#[derive(Deserialize)]
struct Accept {
    name: String,
    document: Value,
    canonical: String,
    sha256: String,
}

#[derive(Deserialize)]
struct Reject {
    name: String,
    document: Value,
    error: String,
}

fn vectors() -> Vectors {
    serde_json::from_str(include_str!("../test_vectors/enrollment.json")).expect("vectors parse")
}

/// A string is the body exactly as served; any other value stands for its serialization.
fn body(document: &Value) -> String {
    match document {
        Value::String(raw) => raw.clone(),
        value => value.to_string(),
    }
}

fn hash(hex: &str) -> HashObserved {
    HashObserved::Hash(hex::decode(hex).unwrap().try_into().unwrap())
}

#[test]
fn accepted_enrollments_have_known_canonical_form_and_hash() {
    let accept = vectors().accept;
    assert!(!accept.is_empty());
    for Accept {
        name,
        document,
        canonical,
        sha256,
    } in accept
    {
        let body = body(&document);
        let enrollment = Enrollment::parse(&body).unwrap_or_else(|e| panic!("{name}: {e}"));
        let actual = String::from_utf8(enrollment.canonical().unwrap()).unwrap();
        assert_eq!(actual, canonical, "{name}: canonical form");
        assert_eq!(observe(&body).unwrap(), hash(&sha256), "{name}: hash");
    }
}

#[test]
fn rejected_enrollments_fail_with_known_errors() {
    let reject = vectors().reject;
    assert!(!reject.is_empty());
    for Reject {
        name,
        document,
        error,
    } in reject
    {
        let actual = observe(&body(&document))
            .expect_err(&format!("{name}: must be rejected"))
            .to_string();
        assert!(!error.is_empty(), "{name}: vector must name its error");
        assert!(
            actual.contains(&error),
            "{name}: got {actual:?}, want {error:?}"
        );
    }
}

/// Oracles pass the empty string for a 404/410: the one input that votes to unenroll.
#[test]
fn only_the_empty_body_is_observed_as_not_found() {
    assert_eq!(observe("").unwrap(), HashObserved::NotFound);
    for body in [" ", "\n", "null", "{}", "\"\""] {
        assert!(
            observe(body).is_err(),
            "{body:?} must not be an observation"
        );
    }
}

fn witness_hash(enrollment: &str) -> Result<HashObserved, Error> {
    let keypair = hex::encode(KeyPair::generate().encode().unwrap());
    let tx = witness(
        keypair,
        "test-chain".to_string(),
        "00".repeat(32),
        1,
        "www.example.com.".to_string(),
        "example.com.".to_string(),
        enrollment.to_string(),
    )?;
    let tx = AuthenticatedTx::from_proto(hex::decode(tx).unwrap()).unwrap();
    match tx.actions.as_slice() {
        [Action::Observe(observe)] => Ok(observe.observation.hash_observed.clone()),
        actions => panic!("expected exactly one observation, got {actions:?}"),
    }
}

/// The signed transaction carries exactly what `observe` computes, and nothing is signed for a
/// rejected enrollment.
#[test]
fn witness_signs_the_observed_hash() {
    let Vectors { accept, reject } = vectors();
    let Accept {
        document, sha256, ..
    } = &accept[0];
    assert_eq!(witness_hash(&body(document)).unwrap(), hash(sha256));
    assert_eq!(witness_hash("").unwrap(), HashObserved::NotFound);
    assert!(witness_hash(&body(&reject[0].document)).is_err());
}
