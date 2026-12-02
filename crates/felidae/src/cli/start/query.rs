use axum::body::Body;
use axum::{
    Router,
    extract::{Path, RawQuery},
    routing::get,
};
use cnidarium::{StateDelta, StateRead, Storage};
use color_eyre::{
    Report,
    eyre::{OptionExt, eyre},
};
use felidae_state::Vote;
use felidae_state::{State, Substore};
use felidae_types::response::{
    AdminVote, ChainInfo, OracleInfo, OracleVote, PendingConfig, PendingObservation,
};
use felidae_types::transaction::{Domain, Empty, PrefixOrderDomain};
use fqdn::FQDN;
use futures::StreamExt;
use reqwest::StatusCode;
use serde::Serialize;
use tendermint_rpc::{Client, HttpClient, Paging};
use tracing::debug;

pub fn app(storage: Storage, rpc: HttpClient) -> Router {
    let chain_info = {
        let storage = storage.clone();
        move || async move {
            let snapshot = storage.latest_snapshot();
            let state = State::new(StateDelta::new(snapshot.clone()));

            let get_info = async {
                let block_height = state.block_height().await?;
                let chain_id = state.chain_id().await?;
                let block_time = state.block_time().await?;
                let app_hash = snapshot
                    .root_hash()
                    .await
                    .map_err(|e| eyre!("failed to get app hash: {}", e))?;

                Ok::<_, Report>(ChainInfo {
                    chain_id: chain_id.0,
                    block_height: block_height.value(),
                    block_time,
                    app_hash: hex::encode(app_hash.0.as_slice()),
                })
            };

            match get_info.await {
                Err(e) => (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    [("Content-Type", "text/plain")],
                    Body::from(e.to_string()),
                ),
                Ok(info) => (
                    StatusCode::OK,
                    [("Content-Type", "application/json")],
                    Body::from(serde_json::to_string_pretty(&info).unwrap()),
                ),
            }
        }
    };

    let config = {
        let storage = storage.clone();
        move || async move {
            let state = State::new(StateDelta::new(storage.latest_snapshot()));
            match state.config().await {
                Err(e) => (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    [("Content-Type", "text/plain")],
                    Body::from(e.to_string()),
                ),
                Ok(config) => (
                    StatusCode::OK,
                    [("Content-Type", "application/json")],
                    Body::from(serde_json::to_string_pretty(&config).unwrap()),
                ),
            }
        }
    };

    let admin_votes = {
        let storage = storage.clone();
        move || async move {
            let state = State::new(StateDelta::new(storage.latest_snapshot()));

            let get_votes = async move {
                let mut state = state;
                let vote_queue = state.admin_voting().await?;
                let votes = vote_queue.votes_for_key_prefix(Empty, None).await?;
                let votes: Vec<AdminVote> = votes
                    .into_iter()
                    .map(
                        |Vote {
                             party, time, value, ..
                         }| {
                            AdminVote {
                                admin: party,
                                time,
                                config: value,
                            }
                        },
                    )
                    .collect();
                Ok::<_, Report>(votes)
            };

            match get_votes.await {
                Err(e) => (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    [("Content-Type", "text/plain")],
                    Body::from(e.to_string()),
                ),
                Ok(votes) => (
                    StatusCode::OK,
                    [("Content-Type", "application/json")],
                    Body::from(serde_json::to_string_pretty(&votes).unwrap()),
                ),
            }
        }
    };

    let enrollment_votes = || {
        let storage = storage.clone();
        move |domain: Domain| async move {
            let state = State::new(StateDelta::new(storage.latest_snapshot()));

            let get_votes = async move {
                let mut state = state;
                let vote_queue = state.oracle_voting().await?;
                // When the domain is not the root, include the trailing dot, so that we only get
                // actual subdomains as opposed to random similar prefixes, but for the root domain,
                // don't include the dot so we get every domain.
                let votes = if domain.name != FQDN::default() {
                    vote_queue
                        .votes_for_key_prefix(domain.into(), Some('.'))
                        .await?
                } else {
                    vote_queue
                        .votes_for_key_prefix(
                            Domain {
                                name: FQDN::default(),
                            }
                            .into(),
                            None,
                        )
                        .await?
                };
                let votes: Vec<OracleVote> = votes
                    .into_iter()
                    .map(
                        |Vote {
                             party,
                             time,
                             value,
                             key,
                         }| {
                            let hash = value.hash_observed;
                            OracleVote {
                                oracle: party,
                                time,
                                domain: key.into(),
                                hash,
                            }
                        },
                    )
                    .collect();
                Ok::<_, Report>(votes)
            };

            match get_votes.await {
                Err(e) => (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    [("Content-Type", "text/plain")],
                    Body::from(e.to_string()),
                ),
                Ok(votes) => (
                    StatusCode::OK,
                    [("Content-Type", "application/json")],
                    Body::from(serde_json::to_string_pretty(&votes).unwrap()),
                ),
            }
        }
    };

    let admin_pending = {
        let storage = storage.clone();
        move || async move {
            let state = State::new(StateDelta::new(storage.latest_snapshot()));

            let get_pending = async move {
                let mut state = state;
                let vote_queue = state.admin_voting().await?;
                let pending = vote_queue.pending_for_key_prefix(Empty, None).await?;
                let pending: Vec<PendingConfig> = pending
                    .into_iter()
                    .map(|(time, _, value)| PendingConfig {
                        time,
                        config: value,
                    })
                    .collect();
                Ok::<_, Report>(pending)
            };

            match get_pending.await {
                Err(e) => (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    [("Content-Type", "text/plain")],
                    Body::from(e.to_string()),
                ),
                Ok(pending) => (
                    StatusCode::OK,
                    [("Content-Type", "application/json")],
                    Body::from(serde_json::to_string_pretty(&pending).unwrap()),
                ),
            }
        }
    };

    let enrollment_pending = || {
        let storage = storage.clone();
        move |domain: Domain| async move {
            let state = State::new(StateDelta::new(storage.latest_snapshot()));

            let get_pending = async move {
                let mut state = state;
                let vote_queue = state.oracle_voting().await?;
                // When the domain is not the root, include the trailing dot, so that we only get
                // actual subdomains as opposed to random similar prefixes, but for the root domain,
                // don't include the dot so we get every domain.
                let pending = if domain.name != FQDN::default() {
                    vote_queue
                        .pending_for_key_prefix(domain.into(), Some('.'))
                        .await?
                } else {
                    vote_queue
                        .pending_for_key_prefix(
                            Domain {
                                name: FQDN::default(),
                            }
                            .into(),
                            None,
                        )
                        .await?
                };
                let pending: Vec<PendingObservation> = pending
                    .into_iter()
                    .map(|(time, key, value)| {
                        let hash = value.hash_observed;
                        PendingObservation {
                            time,
                            domain: key.into(),
                            hash,
                        }
                    })
                    .collect();
                Ok::<_, Report>(pending)
            };

            match get_pending.await {
                Err(e) => (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    [("Content-Type", "text/plain")],
                    Body::from(e.to_string()),
                ),
                Ok(pending) => (
                    StatusCode::OK,
                    [("Content-Type", "application/json")],
                    Body::from(serde_json::to_string_pretty(&pending).unwrap()),
                ),
            }
        }
    };

    let oracles = {
        let storage = storage.clone();
        move || async move {
            let state = State::new(StateDelta::new(storage.latest_snapshot()));
            match state.config().await {
                Err(e) => (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    [("Content-Type", "text/plain")],
                    Body::from(e.to_string()),
                ),
                Ok(config) => {
                    let oracles: Vec<OracleInfo> = config
                        .oracles
                        .authorized
                        .into_iter()
                        .map(|oracle| OracleInfo {
                            identity: oracle.identity,
                            endpoint: oracle.endpoint,
                        })
                        .collect();
                    (
                        StatusCode::OK,
                        [("Content-Type", "application/json")],
                        Body::from(serde_json::to_string_pretty(&oracles).unwrap()),
                    )
                }
            }
        }
    };

    let canonical_leaves = {
        let storage = storage.clone();
        move || async move {
            let snapshot = storage.latest_snapshot();
            let get_leaves = async move {
                use felidae_proto::DomainType;
                use tendermint::block::Height;
                let block_height_bytes = snapshot
                    .get_raw(&Substore::Internal.prefix("current/block_height"))
                    .await
                    .map_err(|e| eyre!("failed to get block height: {}", e))?
                    .ok_or_else(|| eyre!("block height not found in state"))?;
                let block_height = Height::decode(block_height_bytes.as_ref())
                    .map_err(|e| eyre!("failed to decode block height: {}", e))?;

                let canonical_root_hash = snapshot
                    .prefix_root_hash("canonical")
                    .await
                    .map_err(|e| eyre!("failed to get canonical root hash: {}", e))?;
                let internal_root_hash = snapshot
                    .prefix_root_hash("internal")
                    .await
                    .map_err(|e| eyre!("failed to get internal root hash: {}", e))?;
                let app_hash = snapshot
                    .root_hash()
                    .await
                    .map_err(|e| eyre!("failed to get app hash: {}", e))?;
                debug!(
                    canonical_root_hash = hex::encode(canonical_root_hash.0.as_slice()),
                    internal_root_hash = hex::encode(internal_root_hash.0.as_slice()),
                    app_hash = hex::encode(app_hash.0.as_slice()),
                    "canonical leaves endpoint: canonical root hash, internal root hash, and app hash"
                );

                let mut leaves = Vec::new();
                // Use "canonical/" as the prefix to get all keys from canonical substore
                let canonical_prefix = "canonical/";
                let mut stream = Box::pin(StateRead::prefix_raw(&snapshot, canonical_prefix));
                let mut representative_key: Option<String> = None;
                while let Some(result) = stream.next().await {
                    let (key, value_bytes) = result.map_err(|e| eyre!("{}", e))?;
                    // we're intentionally keeping the full key including the "canonical/" prefix so the client can
                    // reconstruct the tree exactly
                    let value_hex = hex::encode(&value_bytes);
                    // Use the last key as the representative key for the proof
                    representative_key = Some(key.clone());
                    // Return as [key, value] pairs
                    leaves.push(serde_json::json!([key, value_hex]));
                }

                // Get a Merkle proof for the last key from the canonical substore
                // This proof will show the path from that key up to the app_hash
                let merkle_proof_info = if let Some(rep_key) = representative_key.clone() {
                    match snapshot.get_with_proof(rep_key.as_bytes().to_vec()).await {
                        Ok((value_opt, proof)) => {
                            // The proof is an ibc_types_core_commitment::proof::MerkleProof
                            // According to cnidarium's get_with_proof, this proof contains:
                            // 1. Proof from key to canonical_root_hash
                            // 2. Proof from canonical_root_hash to app_hash
                            //
                            // Serialize each CommitmentProof in the proofs vector using prost
                            let proof_bytes_vec: Vec<String> = proof
                                .proofs
                                .iter()
                                .map(|p| {
                                    let mut encoded = Vec::new();
                                    prost::Message::encode(p, &mut encoded)
                                        .map_err(|e| eyre!("failed to encode proof: {}", e))?;
                                    Ok::<String, Report>(hex::encode(&encoded))
                                })
                                .collect::<Result<Vec<String>, Report>>()?;

                            debug!(
                                proof_key = rep_key,
                                has_value = value_opt.is_some(),
                                num_proofs = proof.proofs.len(),
                                "Merkle proof generated for canonical key - includes proof from canonical_root_hash to app_hash"
                            );

                            Some(serde_json::json!({
                                "representative_key": rep_key,
                                "proof_bytes": proof_bytes_vec,
                            }))
                        }
                        Err(e) => {
                            debug!("Failed to get proof: {}", e);
                            None
                        }
                    }
                } else {
                    debug!("No canonical keys found, cannot generate proof");
                    None
                };

                // Construct the proof structure
                let mut proof = serde_json::json!({
                    "canonical_root_hash": hex::encode(canonical_root_hash.0.as_slice()),
                    "app_hash": hex::encode(app_hash.0.as_slice()),
                });

                // Add the Merkle proof if available
                // This proof contains the path from canonical_root_hash to app_hash
                if let Some(merkle_proof_info) = merkle_proof_info {
                    proof["merkle_proof"] = merkle_proof_info;
                }

                let response = serde_json::json!({
                    "block_height": block_height.value(),
                    "leaves": leaves,
                    "proof": proof,
                });

                Ok::<_, Report>(response)
            };

            match get_leaves.await {
                Err(e) => (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    [("Content-Type", "text/plain")],
                    Body::from(e.to_string()),
                ),
                Ok(leaves) => (
                    StatusCode::OK,
                    [("Content-Type", "application/json")],
                    Body::from(serde_json::to_string_pretty(&leaves).unwrap()),
                ),
            }
        }
    };

    let snapshot = || {
        let storage = storage.clone();
        move |domain| async move {
            // Get a list of canonical subdomains for the given domain:
            let state = State::new(StateDelta::new(storage.latest_snapshot()));
            match state.canonical_subdomains_hashes(domain).await {
                Err(e) => (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    [("Content-Type", "text/plain")],
                    Body::from(e.to_string()),
                ),
                Ok(stream) => {
                    // This is a streaming response to avoid collecting the entire snapshot
                    // in memory at once:
                    let entries = stream.enumerate().map(move |(i, result)| {
                        let (domain, hash) = result?;
                        let hash = hex::encode(hash);
                        let entry = if i == 0 {
                            format!("\"{domain}\":\"{hash}\"")
                        } else {
                            format!(",\"{domain}\":\"{hash}\"")
                        };
                        Ok::<_, Report>(entry)
                    });

                    (
                        StatusCode::OK,
                        [("Content-Type", "application/json")],
                        Body::from_stream(
                            futures::stream::once(async { Ok("{".to_string()) })
                                .chain(entries)
                                .chain(futures::stream::once(async { Ok("}".to_string()) })),
                        ),
                    )
                }
            }
        }
    };

    let history = {
        let storage = storage.clone();
        let rpc = rpc.clone();
        move |domain: Domain, with_proof: bool| async move {
            let get_history = async move {
                // we use one snapshot here so that all proofs use the same version. Proofs use
                // the previous version: its app hash is in the header of the latest block
                let latest = storage.latest_snapshot();
                let snapshot = if with_proof {
                    storage
                        .snapshot(latest.version().wrapping_sub(1))
                        .ok_or_eyre("no previous block to prove against yet")?
                } else {
                    latest
                };
                let state = State::new(StateDelta::new(snapshot.clone()));

                if !with_proof {
                    let mut history = Vec::new();
                    for (height, hash) in state.canonical_history(domain).await? {
                        history.push(serde_json::json!({
                            "height": height.value(),
                            "time": state.time_of_block(height).await?,
                            "hash": hash,
                        }));
                    }
                    return Ok::<_, Report>(serde_json::Value::from(history));
                }

                // if there is no history for that domain, then we include a proof of non existence
                let prove = async |key: String| {
                    let key = Substore::History.prefix(&key);
                    let (value, proof) = snapshot
                        .get_with_proof(key.clone().into_bytes())
                        .await
                        .map_err(|e| eyre!("failed to get proof for {key}: {e}"))?;
                    let proof: Vec<String> = proof
                        .proofs
                        .iter()
                        .map(|p| hex::encode(prost::Message::encode_to_vec(p)))
                        .collect();
                    let proven = serde_json::json!({
                        "key": key,
                        "value": value.as_ref().map(hex::encode),
                        "proof": proof,
                    });
                    Ok::<_, Report>((value, proven))
                };

                // We exposed the count such that clients can tell the history is complete
                let name = PrefixOrderDomain { name: domain.name };
                let (count, count_proven) = prove(format!("count/{name}")).await?;
                let count = match count {
                    Some(bytes) => <u64 as felidae_proto::DomainType>::decode(bytes.as_slice())?,
                    None => 0,
                };
                let mut entries = Vec::new();
                for seq in 0..count {
                    entries.push(prove(format!("entry/{name}/{seq:020}")).await?.1);
                }

                let app_hash = snapshot
                    .root_hash()
                    .await
                    .map_err(|e| eyre!("failed to get app hash: {}", e))?;
                let block_height = state.block_height().await?;
                let next_height = block_height.increment();
                let signed_header = rpc.commit(next_height).await?.signed_header;
                let validators = rpc.validators(next_height, Paging::All).await?.validators;
                let proposer = validators
                    .iter()
                    .find(|v| v.address == signed_header.header.proposer_address)
                    .cloned();
                Ok(serde_json::json!({
                    "block_height": block_height.value(),
                    "app_hash": hex::encode(app_hash.0.as_slice()),
                    "count": count_proven,
                    "entries": entries,
                    "light_block": {
                        "signed_header": signed_header,
                        "validator_set": tendermint::validator::Set::new(validators, proposer),
                    },
                }))
            };

            match get_history.await {
                Err(e) => (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    [("Content-Type", "text/plain")],
                    Body::from(e.to_string()),
                ),
                Ok(history) => (
                    StatusCode::OK,
                    [("Content-Type", "application/json")],
                    Body::from(serde_json::to_string_pretty(&history).unwrap()),
                ),
            }
        }
    };

    let validators = || {
        let storage = storage.clone();
        move |filter: Option<String>| async move {
            let state = State::new(StateDelta::new(storage.latest_snapshot()));
            let filtered = filter.clone();
            let get_validators = async move {
                let mut all = state.validator_info().await?;
                if let Some(ref id) = filtered {
                    let needle = id.trim_start_matches("0x").to_ascii_lowercase();
                    all.retain(|v| {
                        v.identity.to_string().starts_with(&needle)
                            || hex::encode(v.address.as_bytes()).starts_with(&needle)
                    });
                }
                Ok::<_, Report>(all)
            };
            match get_validators.await {
                Err(e) => (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    [("Content-Type", "text/plain")],
                    Body::from(e.to_string()),
                ),
                Ok(list) => {
                    // A single-validator lookup that finds nothing should 404 rather than
                    // silently returning an empty array.
                    if filter.is_some() && list.is_empty() {
                        return (
                            StatusCode::NOT_FOUND,
                            [("Content-Type", "text/plain")],
                            Body::from("no validator matched"),
                        );
                    }
                    (
                        StatusCode::OK,
                        [("Content-Type", "application/json")],
                        Body::from(serde_json::to_string_pretty(&list).unwrap()),
                    )
                }
            }
        }
    };

    // Duplicate underlying services as needed for routing:
    let root_snapshot = snapshot();
    let domain_snapshot = snapshot();
    let root_enrollment_votes = enrollment_votes();
    let domain_enrollment_votes = enrollment_votes();
    let root_enrollment_pending = enrollment_pending();
    let domain_enrollment_pending = enrollment_pending();
    let all_validators = validators();
    let one_validator = validators();

    Router::new()
        .route(
            "/",
            get(|| async {
                #[derive(Serialize)]
                struct EndpointInfo {
                    path: String,
                    description: String,
                }

                #[derive(Serialize)]
                struct RoutesResponse {
                    endpoints: Vec<EndpointInfo>,
                }

                let response = RoutesResponse {
                    endpoints: vec![
                        EndpointInfo {
                            path: "/chain-info".to_string(),
                            description:
                                "Get basic chain info (height, chain ID, block time, app hash)"
                                    .to_string(),
                        },
                        EndpointInfo {
                            path: "/config".to_string(),
                            description: "Get the current chain configuration".to_string(),
                        },
                        EndpointInfo {
                            path: "/oracles".to_string(),
                            description: "Get list of authorized oracle endpoints".to_string(),
                        },
                        EndpointInfo {
                            path: "/canonical/leaves".to_string(),
                            description:
                                "Get canonical state leaves for full client-side verification"
                                    .to_string(),
                        },
                        EndpointInfo {
                            path: "/enrollment/votes".to_string(),
                            description: "Get oracle votes for all domains submitted".to_string(),
                        },
                        EndpointInfo {
                            path: "/enrollment/votes/{domain}".to_string(),
                            description: "Get oracle votes for a specific domain".to_string(),
                        },
                        EndpointInfo {
                            path: "/enrollment/pending".to_string(),
                            description: "Get pending oracle observations for all domains"
                                .to_string(),
                        },
                        EndpointInfo {
                            path: "/enrollment/pending/{domain}".to_string(),
                            description: "Get pending oracle observations for a specific domain"
                                .to_string(),
                        },
                        EndpointInfo {
                            path: "/snapshot".to_string(),
                            description: "Get hashes for all domains".to_string(),
                        },
                        EndpointInfo {
                            path: "/snapshot/{domain}".to_string(),
                            description: "Get hash for a specific domain".to_string(),
                        },
                        EndpointInfo {
                            path: "/history/{domain}".to_string(),
                            description: "Get history for a specific domain (add ?proof=true for optional Merkle proofs)".to_string(),
                        },
                        EndpointInfo {
                            path: "/admin/votes".to_string(),
                            description: "Get admin votes for configuration changes".to_string(),
                        },
                        EndpointInfo {
                            path: "/admin/pending".to_string(),
                            description: "Get pending admin configuration changes".to_string(),
                        },
                        EndpointInfo {
                            path: "/validators".to_string(),
                            description: "Get info for every validator on the chain".to_string(),
                        },
                        EndpointInfo {
                            path: "/validators/{id}".to_string(),
                            description:
                                "Get info for a single validator by pubkey or address (prefix ok)"
                                    .to_string(),
                        },
                    ],
                };

                (
                    StatusCode::OK,
                    [("Content-Type", "application/json")],
                    Body::from(serde_json::to_string_pretty(&response).unwrap()),
                )
            }),
        )
        .route("/chain-info", get(move || async { chain_info().await }))
        .route("/config", get(move || async { config().await }))
        .route("/oracles", get(move || async { oracles().await }))
        .route(
            "/canonical/leaves",
            get(move || async { canonical_leaves().await }),
        )
        .route("/admin/votes", get(move || async { admin_votes().await }))
        .route(
            "/admin/pending",
            get(move || async { admin_pending().await }),
        )
        .route(
            "/enrollment/votes",
            get(move || async {
                root_enrollment_votes(Domain {
                    name: FQDN::default(),
                })
                .await
            }),
        )
        .route(
            "/enrollment/votes/{domain}",
            get(move |Path(domain): Path<String>| async move {
                match permissive_domain(domain) {
                    Ok(domain) => domain_enrollment_votes(domain).await,
                    Err(e) => e,
                }
            }),
        )
        .route(
            "/enrollment/pending",
            get(move || async {
                root_enrollment_pending(Domain {
                    name: FQDN::default(),
                })
                .await
            }),
        )
        .route(
            "/enrollment/pending/{domain}",
            get(move |Path(domain): Path<String>| async move {
                match permissive_domain(domain) {
                    Ok(domain) => domain_enrollment_pending(domain).await,
                    Err(e) => e,
                }
            }),
        )
        .route(
            "/snapshot",
            get(move || async move {
                root_snapshot(Domain {
                    name: FQDN::default(),
                })
                .await
            }),
        )
        .route(
            "/snapshot/{domain}",
            get(move |Path(domain): Path<String>| async move {
                match permissive_domain(domain) {
                    Ok(domain) => domain_snapshot(domain).await,
                    Err(e) => e,
                }
            }),
        )
        .route(
            "/history/{domain}",
            get(move |Path(domain): Path<String>, RawQuery(query): RawQuery| async move {
                match permissive_domain(domain) {
                    Ok(domain) => history(domain, query.as_deref() == Some("proof=true")).await,
                    Err(e) => e,
                }
            }),
        )
        .route(
            "/validators",
            get(move || async move { all_validators(None).await }),
        )
        .route(
            "/validators/{id}",
            get(move |Path(id): Path<String>| async move { one_validator(Some(id)).await }),
        )
}

/// Parse the domain name, permissively.
#[allow(clippy::type_complexity)]
fn permissive_domain(
    domain: String,
) -> Result<Domain, (StatusCode, [(&'static str, &'static str); 1], Body)> {
    if domain.is_empty() {
        Ok(Domain {
            name: FQDN::default(),
        })
    } else {
        let mut canonicalized = domain.trim_matches('.').to_string();
        canonicalized.push('.');
        match FQDN::from_ascii_str(&canonicalized) {
            Ok(name) => Ok(Domain { name }),
            Err(e) => Err((
                StatusCode::BAD_REQUEST,
                [("Content-Type", "text/plain")],
                Body::from(format!("invalid domain name: {e}")),
            )),
        }
    }
}
