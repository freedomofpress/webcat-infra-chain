//! Type conversions between Felidae domain types and their protobuf representations.
//!
//! Note that domain types *do not contain signatures*; we verify signatures over the protobuf
//! representation, then pull out the public keys into the domain types. Similarly, when signing,
//! we convert the domain types into protobuf types and insert signatures into the protobuf.

use felidae_proto::transaction::{self as proto, KeyPair};
use fqdn::FQDN;

use super::*;

impl TryFrom<proto::Transaction> for Transaction {
    type Error = crate::ParseError;

    fn try_from(tx: proto::Transaction) -> Result<Self, Self::Error> {
        let proto::Transaction { chain_id, actions } = tx;

        let chain_id = ChainId(chain_id);

        let actions = actions
            .into_iter()
            .map(TryInto::try_into)
            .collect::<Result<_, _>>()?;

        Ok(Transaction { chain_id, actions })
    }
}

impl From<Transaction> for proto::Transaction {
    fn from(tx: Transaction) -> Self {
        let Transaction { chain_id, actions } = tx;
        proto::Transaction {
            chain_id: chain_id.0,
            actions: actions.into_iter().map(Into::into).collect(),
        }
    }
}

impl TryFrom<String> for ChainId {
    type Error = crate::ParseError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        if value.is_empty() {
            Err(crate::ParseError::new::<ChainId>(value))
        } else {
            Ok(ChainId(value))
        }
    }
}

impl From<ChainId> for String {
    fn from(value: ChainId) -> Self {
        value.0
    }
}

impl TryFrom<String> for Domain {
    type Error = crate::ParseError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        let name = FQDN::from_ascii_str(&value)
            .map_err(|_| crate::ParseError::new::<Domain>(value.clone()))?;
        Ok(Domain { name })
    }
}

impl From<Domain> for String {
    fn from(value: Domain) -> Self {
        value.name.to_string()
    }
}

impl TryFrom<String> for Zone {
    type Error = crate::ParseError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        let name = FQDN::from_ascii_str(&value)
            .map_err(|_| crate::ParseError::new::<Zone>(value.clone()))?;
        Ok(Zone { name })
    }
}

impl From<Zone> for String {
    fn from(value: Zone) -> Self {
        value.name.to_string()
    }
}

impl From<PrefixOrderDomain> for String {
    fn from(value: PrefixOrderDomain) -> Self {
        // Use the Display format which produces prefix-order like ".best.jawn"
        value.to_string()
    }
}

impl TryFrom<String> for PrefixOrderDomain {
    type Error = crate::ParseError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        // Parse from prefix-order format like ".best.jawn"
        value
            .parse()
            .map_err(|_| crate::ParseError::new::<PrefixOrderDomain>(value))
    }
}

impl TryFrom<proto::Signature> for Unsigned {
    type Error = crate::ParseError;

    fn try_from(value: proto::Signature) -> Result<Self, Self::Error> {
        Ok(Unsigned {
            identity: Identity::from_sec1_bytes(&value.public_key)?,
        })
    }
}

impl From<Unsigned> for proto::Signature {
    fn from(unsigned: Unsigned) -> Self {
        proto::Signature::unsigned(unsigned.identity.to_bytes().into())
    }
}

impl From<KeyPair> for Unsigned {
    fn from(value: KeyPair) -> Self {
        Unsigned {
            identity: Identity::from_keypair(&value),
        }
    }
}

impl TryFrom<proto::Action> for Action {
    type Error = crate::ParseError;

    fn try_from(value: proto::Action) -> Result<Self, Self::Error> {
        match value.action {
            Some(proto::action::Action::Reconfigure(reconfigure)) => {
                Ok(Action::Reconfigure(reconfigure.try_into()?))
            }
            Some(proto::action::Action::Observe(observe)) => {
                Ok(Action::Observe(observe.try_into()?))
            }
            None => Err(crate::ParseError::new::<Action>("missing".to_string())),
        }
    }
}

impl From<Action> for proto::Action {
    fn from(action: Action) -> Self {
        match action {
            Action::Reconfigure(reconfigure) => proto::Action {
                action: Some(proto::action::Action::Reconfigure(reconfigure.into())),
            },
            Action::Observe(observe) => proto::Action {
                action: Some(proto::action::Action::Observe(observe.into())),
            },
        }
    }
}

impl TryFrom<proto::action::Reconfigure> for Reconfigure {
    type Error = crate::ParseError;

    fn try_from(value: proto::action::Reconfigure) -> Result<Self, Self::Error> {
        let proto::action::Reconfigure {
            signature,
            config,
            not_before,
            not_after,
        } = value;

        let admin: Admin = signature
            .map(Unsigned::try_from)
            .ok_or_else(|| crate::ParseError::new::<Admin>("missing".to_string()))??
            .into();

        let config = config
            .map(TryInto::try_into)
            .ok_or_else(|| crate::ParseError::new::<Config>("missing".to_string()))??;

        let not_before = not_before
            .map(TryInto::try_into)
            .ok_or_else(|| crate::ParseError::new::<tendermint::Time>("missing".to_string()))?
            .map_err(|_| crate::ParseError::new::<tendermint::Time>("missing".to_string()))?;

        let not_after = not_after
            .map(TryInto::try_into)
            .ok_or_else(|| crate::ParseError::new::<tendermint::Time>("missing".to_string()))?
            .map_err(|_| crate::ParseError::new::<tendermint::Time>("missing".to_string()))?;

        Ok(Reconfigure {
            admin,
            config,
            not_before,
            not_after,
        })
    }
}

impl From<Reconfigure> for proto::action::Reconfigure {
    fn from(reconfigure: Reconfigure) -> Self {
        let Reconfigure {
            admin,
            config,
            not_before,
            not_after,
        } = reconfigure;
        proto::action::Reconfigure {
            signature: Some(admin.into()),
            config: Some(config.into()),
            not_before: Some(not_before.into()),
            not_after: Some(not_after.into()),
        }
    }
}

impl TryFrom<proto::action::Observe> for Observe {
    type Error = crate::ParseError;

    fn try_from(value: proto::action::Observe) -> Result<Self, Self::Error> {
        let proto::action::Observe {
            signature,
            observation,
        } = value;

        let oracle: OracleIdentity = signature
            .map(Unsigned::try_from)
            .ok_or_else(|| crate::ParseError::new::<OracleIdentity>("missing".to_string()))??
            .into();

        let observation = observation
            .map(TryInto::try_into)
            .ok_or_else(|| crate::ParseError::new::<Observation>("missing".to_string()))??;

        Ok(Observe {
            oracle,
            observation,
        })
    }
}

impl From<Observe> for proto::action::Observe {
    fn from(observe: Observe) -> Self {
        let Observe {
            oracle,
            observation,
        } = observe;
        proto::action::Observe {
            signature: Some(oracle.into()),
            observation: Some(observation.into()),
        }
    }
}

impl TryFrom<proto::Config> for Config {
    type Error = crate::ParseError;

    fn try_from(value: proto::Config) -> Result<Self, Self::Error> {
        let proto::Config {
            version,
            admin_config,
            oracle_config,
            onion_config,
            validators,
            validator_config,
            history_activation_height,
        } = value;

        let version = version
            .try_into()
            .map_err(|_| crate::ParseError::new::<u32>("missing".to_string()))?;

        let admin_config = admin_config
            .map(TryInto::try_into)
            .ok_or_else(|| crate::ParseError::new::<AdminConfig>("missing".to_string()))??;

        let oracle_config = oracle_config
            .map(TryInto::try_into)
            .ok_or_else(|| crate::ParseError::new::<OracleConfig>("missing".to_string()))??;

        let onion_config = onion_config
            .map(TryInto::try_into)
            .ok_or_else(|| crate::ParseError::new::<OnionConfig>("missing".to_string()))??;

        let validators = validators
            .into_iter()
            .map(TryInto::try_into)
            .collect::<Result<_, _>>()?;

        let validator_config = validator_config
            .map(TryInto::try_into)
            .transpose()?
            .unwrap_or_default();

        let history_activation_height = history_activation_height
            .map(Height::try_from)
            .transpose()
            .map_err(|_| {
                crate::ParseError::new::<Height>("invalid history_activation_height".to_string())
            })?;

        Ok(Config {
            version,
            admins: admin_config,
            oracles: oracle_config,
            onion: onion_config,
            validators,
            validator_config,
            history_activation_height,
        })
    }
}

impl From<Config> for proto::Config {
    fn from(config: Config) -> Self {
        let Config {
            version,
            admins: admin_config,
            oracles: oracle_config,
            onion: onion_config,
            validators,
            validator_config,
            history_activation_height,
        } = config;
        proto::Config {
            version: version.into(),
            admin_config: Some(admin_config.into()),
            oracle_config: Some(oracle_config.into()),
            onion_config: Some(onion_config.into()),
            validators: validators.into_iter().map(Into::into).collect(),
            validator_config: Some(validator_config.into()),
            history_activation_height: history_activation_height.map(Into::into),
        }
    }
}

impl TryFrom<proto::config::ValidatorConfig> for ValidatorConfig {
    type Error = crate::ParseError;

    fn try_from(value: proto::config::ValidatorConfig) -> Result<Self, Self::Error> {
        let uptime_window = value
            .uptime_window
            .try_into()
            .map_err(|_| crate::ParseError::new::<u64>("invalid uptime_window".to_string()))?;
        let missed_blocks_max = value
            .missed_blocks_max
            .try_into()
            .map_err(|_| crate::ParseError::new::<u64>("invalid missed_blocks_max".to_string()))?;
        let unjail_missed_max = value
            .unjail_missed_max
            .try_into()
            .map_err(|_| crate::ParseError::new::<u64>("invalid unjail_missed_max".to_string()))?;
        Ok(ValidatorConfig {
            uptime_window,
            missed_blocks_max,
            unjail_missed_max,
        })
    }
}

impl From<ValidatorConfig> for proto::config::ValidatorConfig {
    fn from(config: ValidatorConfig) -> Self {
        proto::config::ValidatorConfig {
            uptime_window: i64::try_from(config.uptime_window).unwrap_or(i64::MAX),
            missed_blocks_max: i64::try_from(config.missed_blocks_max).unwrap_or(i64::MAX),
            unjail_missed_max: i64::try_from(config.unjail_missed_max).unwrap_or(i64::MAX),
        }
    }
}

impl TryFrom<proto::config::AdminConfig> for AdminConfig {
    type Error = crate::ParseError;

    fn try_from(value: proto::config::AdminConfig) -> Result<Self, Self::Error> {
        let proto::config::AdminConfig {
            admins,
            voting_config,
        } = value;

        let admins = admins
            .into_iter()
            .map(TryInto::try_into)
            .collect::<Result<_, _>>()?;

        let voting_config = voting_config
            .map(TryInto::try_into)
            .ok_or_else(|| crate::ParseError::new::<VotingConfig>("missing".to_string()))??;

        Ok(AdminConfig {
            authorized: admins,
            voting: voting_config,
        })
    }
}

impl From<AdminConfig> for proto::config::AdminConfig {
    fn from(config: AdminConfig) -> Self {
        let AdminConfig {
            authorized: admins,
            voting: voting_config,
        } = config;
        proto::config::AdminConfig {
            admins: admins.into_iter().map(Into::into).collect(),
            voting_config: Some(voting_config.into()),
        }
    }
}

impl TryFrom<proto::config::OracleConfig> for OracleConfig {
    type Error = crate::ParseError;

    fn try_from(value: proto::config::OracleConfig) -> Result<Self, Self::Error> {
        let proto::config::OracleConfig {
            enabled,
            oracles,
            voting_config,
            max_enrolled_subdomains,
            observation_timeout,
        } = value;

        let max_enrolled_subdomains: u64 = u64::try_from(max_enrolled_subdomains)
            .map_err(|_| crate::ParseError::new::<u64>("missing".to_string()))?;

        let oracles = oracles
            .into_iter()
            .map(TryInto::try_into)
            .collect::<Result<_, _>>()?;

        let voting_config = voting_config
            .map(TryInto::try_into)
            .ok_or_else(|| crate::ParseError::new::<VotingConfig>("missing".to_string()))??;

        let observation_timeout = Duration::from_secs(
            u64::try_from(observation_timeout)
                .map_err(|_| crate::ParseError::new::<Duration>("missing".to_string()))?,
        );

        Ok(OracleConfig {
            enabled,
            authorized: oracles,
            voting: voting_config,
            observation_timeout,
            max_enrolled_subdomains,
        })
    }
}

impl From<OracleConfig> for proto::config::OracleConfig {
    fn from(config: OracleConfig) -> Self {
        let OracleConfig {
            enabled,
            authorized: oracles,
            voting: voting_config,
            max_enrolled_subdomains,
            observation_timeout,
        } = config;
        proto::config::OracleConfig {
            enabled,
            oracles: oracles.into_iter().map(Into::into).collect(),
            voting_config: Some(voting_config.into()),
            observation_timeout: i64::try_from(observation_timeout.as_secs()).unwrap_or(i64::MAX),
            max_enrolled_subdomains: i64::try_from(max_enrolled_subdomains).unwrap_or(i64::MAX),
        }
    }
}

impl TryFrom<proto::config::OnionConfig> for OnionConfig {
    type Error = crate::ParseError;

    fn try_from(value: proto::config::OnionConfig) -> Result<Self, Self::Error> {
        let proto::config::OnionConfig { enabled } = value;
        Ok(OnionConfig { enabled })
    }
}

impl From<OnionConfig> for proto::config::OnionConfig {
    fn from(config: OnionConfig) -> Self {
        let OnionConfig { enabled } = config;
        proto::config::OnionConfig { enabled }
    }
}

impl TryFrom<proto::config::VotingConfig> for VotingConfig {
    type Error = crate::ParseError;

    fn try_from(value: proto::config::VotingConfig) -> Result<Self, Self::Error> {
        let proto::config::VotingConfig {
            total,
            quorum,
            timeout,
            delay,
        } = value;

        let total =
            Total(u64::try_from(total).map_err(|_| crate::ParseError::new::<Total>(total))?);
        let quorum =
            Quorum(u64::try_from(quorum).map_err(|_| crate::ParseError::new::<Quorum>(quorum))?);
        let timeout = Timeout(Duration::from_secs(
            u64::try_from(timeout).map_err(|_| crate::ParseError::new::<Timeout>(timeout))?,
        ));
        let delay = Delay(Duration::from_secs(
            u64::try_from(delay).map_err(|_| crate::ParseError::new::<Delay>(delay))?,
        ));

        Ok(VotingConfig {
            total,
            quorum,
            timeout,
            delay,
        })
    }
}

impl From<VotingConfig> for proto::config::VotingConfig {
    fn from(config: VotingConfig) -> Self {
        let VotingConfig {
            total,
            quorum,
            timeout,
            delay,
        } = config;
        proto::config::VotingConfig {
            total: i64::try_from(total.0).unwrap_or(i64::MAX),
            quorum: i64::try_from(quorum.0).unwrap_or(i64::MAX),
            timeout: i64::try_from(timeout.0.as_secs()).unwrap_or(i64::MAX),
            delay: i64::try_from(delay.0.as_secs()).unwrap_or(i64::MAX),
        }
    }
}

impl TryFrom<proto::action::observe::Observation> for Observation {
    type Error = crate::ParseError;

    fn try_from(value: proto::action::observe::Observation) -> Result<Self, Self::Error> {
        let proto::action::observe::Observation {
            domain,
            zone,
            hash_observed,
            blockstamp,
        } = value;

        let domain = Domain {
            name: FQDN::from_ascii_str(&domain)
                .map_err(|_| crate::ParseError::new::<Domain>(domain))?,
        };

        let zone = Zone {
            name: FQDN::from_ascii_str(&zone).map_err(|_| crate::ParseError::new::<Zone>(zone))?,
        };

        let hash_observed = hash_observed
            .map(TryInto::try_into)
            .ok_or_else(|| crate::ParseError::new::<HashObserved>("missing".to_string()))??;

        let blockstamp = blockstamp
            .ok_or_else(|| crate::ParseError::new::<Blockstamp>("missing".to_string()))?
            .try_into()
            .map_err(|_| crate::ParseError::new::<Blockstamp>("missing".to_string()))?;

        Ok(Observation {
            domain,
            zone,
            hash_observed,
            blockstamp,
        })
    }
}

impl From<Observation> for proto::action::observe::Observation {
    fn from(observation: Observation) -> Self {
        let Observation {
            domain,
            zone,
            hash_observed,
            blockstamp,
        } = observation;
        proto::action::observe::Observation {
            domain: domain.into(),
            zone: zone.into(),
            hash_observed: Some(hash_observed.into()),
            blockstamp: Some(blockstamp.into()),
        }
    }
}

impl TryFrom<proto::action::observe::observation::Blockstamp> for Blockstamp {
    type Error = crate::ParseError;

    fn try_from(
        value: proto::action::observe::observation::Blockstamp,
    ) -> Result<Self, Self::Error> {
        let proto::action::observe::observation::Blockstamp {
            block_hash,
            block_number,
        } = value;

        let block_hash = block_hash
            .to_vec()
            .try_into()
            .map_err(|_| crate::ParseError::new::<AppHash>("missing".to_string()))?;

        let block_height: Height = u64::try_from(block_number)
            .map_err(|_| crate::ParseError::new::<Height>("missing".to_string()))?
            .try_into()
            .map_err(|_| crate::ParseError::new::<Height>("missing".to_string()))?;

        Ok(Blockstamp {
            app_hash: block_hash,
            block_height,
        })
    }
}

impl From<Blockstamp> for proto::action::observe::observation::Blockstamp {
    fn from(blockstamp: Blockstamp) -> Self {
        let Blockstamp {
            app_hash,
            block_height,
        } = blockstamp;
        proto::action::observe::observation::Blockstamp {
            block_hash: app_hash.as_bytes().to_vec().into(),
            block_number: i64::try_from(block_height.value()).unwrap_or(i64::MAX),
        }
    }
}

impl TryFrom<proto::Admin> for Admin {
    type Error = crate::ParseError;

    fn try_from(value: proto::Admin) -> Result<Self, Self::Error> {
        Ok(Admin {
            identity: Identity::from_sec1_bytes(&value.public_key)?,
        })
    }
}

impl From<Unsigned> for Admin {
    fn from(Unsigned { identity }: Unsigned) -> Self {
        Admin { identity }
    }
}

impl From<Admin> for proto::Admin {
    fn from(admin: Admin) -> Self {
        proto::Admin {
            public_key: admin.identity.to_bytes().into(),
        }
    }
}

impl TryFrom<proto::Validator> for Validator {
    type Error = crate::ParseError;

    fn try_from(value: proto::Validator) -> Result<Self, Self::Error> {
        Ok(Validator {
            public_key: ValidatorKey::from_bytes(&value.public_key)?,
        })
    }
}

impl From<Validator> for proto::Validator {
    fn from(validator: Validator) -> Self {
        proto::Validator {
            public_key: validator.public_key.as_bytes().to_vec().into(),
        }
    }
}

impl From<Admin> for proto::Signature {
    fn from(admin: Admin) -> Self {
        proto::Signature::unsigned(admin.identity.to_bytes().into())
    }
}

impl TryFrom<proto::Oracle> for Oracle {
    type Error = crate::ParseError;

    fn try_from(value: proto::Oracle) -> Result<Self, Self::Error> {
        let public_key = value
            .public_key
            .ok_or_else(|| crate::ParseError::new::<OracleIdentity>("missing".to_string()))?
            .public_key;
        let endpoint_str = if value.endpoint.is_empty() {
            "http://127.0.0.1:8081"
        } else {
            &value.endpoint
        };
        let endpoint = url::Url::parse(endpoint_str).map_err(|_| {
            crate::ParseError::new::<Oracle>(format!("invalid endpoint URL: {}", endpoint_str))
        })?;
        Ok(Oracle {
            identity: Identity::from_sec1_bytes(&public_key)?,
            endpoint,
        })
    }
}

impl From<Oracle> for proto::Oracle {
    fn from(oracle: Oracle) -> Self {
        proto::Oracle {
            public_key: Some(proto::OracleIdentity {
                public_key: oracle.identity.to_bytes().into(),
            }),
            endpoint: oracle.endpoint.to_string(),
        }
    }
}

impl From<OracleIdentity> for proto::OracleIdentity {
    fn from(oracle: OracleIdentity) -> Self {
        proto::OracleIdentity {
            public_key: oracle.identity.to_bytes().into(),
        }
    }
}

impl TryFrom<proto::OracleIdentity> for OracleIdentity {
    type Error = crate::ParseError;

    fn try_from(value: proto::OracleIdentity) -> Result<Self, Self::Error> {
        Ok(OracleIdentity {
            identity: Identity::from_sec1_bytes(&value.public_key)?,
        })
    }
}

impl From<Unsigned> for OracleIdentity {
    fn from(Unsigned { identity }: Unsigned) -> Self {
        OracleIdentity { identity }
    }
}

impl From<OracleIdentity> for proto::Signature {
    fn from(oracle: OracleIdentity) -> Self {
        proto::Signature::unsigned(oracle.identity.to_bytes().into())
    }
}

impl From<Oracle> for proto::Signature {
    fn from(oracle: Oracle) -> Self {
        proto::Signature::unsigned(oracle.identity.to_bytes().into())
    }
}

impl From<FQDN> for Domain {
    fn from(name: FQDN) -> Self {
        Domain { name }
    }
}

impl From<Domain> for FQDN {
    fn from(domain: Domain) -> Self {
        domain.name
    }
}

impl From<Empty> for String {
    fn from(_: Empty) -> Self {
        String::new()
    }
}

impl TryFrom<String> for Empty {
    type Error = crate::ParseError;

    fn try_from(string: String) -> Result<Self, crate::ParseError> {
        string
            .parse()
            .map_err(|_| crate::ParseError::new::<Empty>(string))
    }
}

impl TryFrom<proto::action::observe::observation::HashObserved> for HashObserved {
    type Error = crate::ParseError;

    fn try_from(
        value: proto::action::observe::observation::HashObserved,
    ) -> Result<Self, Self::Error> {
        if value.hash.len() == 32 {
            let mut hash = [0u8; 32];
            hash.copy_from_slice(&value.hash);
            Ok(HashObserved::Hash(hash))
        } else if value.hash.is_empty() {
            Ok(HashObserved::NotFound)
        } else {
            Err(crate::ParseError::new::<HashObserved>(hex::encode(
                value.hash,
            )))
        }
    }
}

impl From<HashObserved> for proto::action::observe::observation::HashObserved {
    fn from(value: HashObserved) -> Self {
        match value {
            HashObserved::Hash(hash) => proto::action::observe::observation::HashObserved {
                hash: hash.to_vec().into(),
            },
            HashObserved::NotFound => proto::action::observe::observation::HashObserved {
                hash: prost::bytes::Bytes::new(),
            },
        }
    }
}

impl TryFrom<proto::OracleVoteValue> for OracleVoteValue {
    type Error = crate::ParseError;

    fn try_from(value: proto::OracleVoteValue) -> Result<Self, Self::Error> {
        let hash_observed = value
            .hash_observed
            .ok_or_else(|| {
                crate::ParseError::new::<OracleVoteValue>("missing hash_observed".to_string())
            })?
            .try_into()?;
        let zone = value
            .zone
            .parse()
            .map_err(|e| crate::ParseError::new::<OracleVoteValue>(format!("invalid zone: {e}")))?;
        Ok(OracleVoteValue {
            hash_observed,
            zone: Zone { name: zone },
        })
    }
}

impl From<OracleVoteValue> for proto::OracleVoteValue {
    fn from(value: OracleVoteValue) -> Self {
        proto::OracleVoteValue {
            hash_observed: Some(value.hash_observed.into()),
            zone: value.zone.name.to_string(),
        }
    }
}

impl TryFrom<proto::HistoryEntry> for HistoryEntry {
    type Error = crate::ParseError;

    fn try_from(value: proto::HistoryEntry) -> Result<Self, Self::Error> {
        let height = value
            .height
            .try_into()
            .map_err(|_| crate::ParseError::new::<HistoryEntry>("invalid height".to_string()))?;
        let hash_observed = value
            .hash_observed
            .ok_or_else(|| {
                crate::ParseError::new::<HistoryEntry>("missing hash_observed".to_string())
            })?
            .try_into()?;
        Ok(HistoryEntry {
            height,
            hash_observed,
        })
    }
}

impl From<HistoryEntry> for proto::HistoryEntry {
    fn from(value: HistoryEntry) -> Self {
        proto::HistoryEntry {
            height: value.height.value(),
            hash_observed: Some(value.hash_observed.into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use prost::Message;

    #[test]
    fn domain_parse() {
        let domain_str = "com.";
        let domain: FQDN = domain_str.parse().unwrap();
        assert_eq!(domain.to_string(), domain_str);
    }

    #[test]
    fn validator_try_from_rejects_bad_length_keys() {
        for len in [0usize, 31, 33] {
            let bad = proto::Validator {
                public_key: vec![1u8; len].into(),
            };
            assert!(
                Validator::try_from(bad).is_err(),
                "{len}-byte key must be rejected"
            );
        }
        let good = proto::Validator {
            public_key: vec![1u8; 32].into(),
        };
        assert!(Validator::try_from(good).is_ok());
    }

    #[test]
    fn config_decodes_from_pre_validator_proto_bytes() {
        // A Config committed by software predating validator support lacks the
        // validators and validator_config proto fields entirely (proto3 omits
        // empty/unset fields, so clearing them reproduces those bytes exactly).
        // It must decode under the strict parser with empty validators and a
        // default validator_config — this pins upgrade safety for existing chains.
        let mut old_proto: proto::Config = Config::template(1).into();
        old_proto.validators.clear();
        old_proto.validator_config = None;
        let old_bytes = old_proto.encode_to_vec();

        let decoded = Config::try_from(
            proto::Config::decode(old_bytes.as_slice()).expect("proto decode succeeds"),
        )
        .expect("pre-validator config bytes must decode under strict parsing");
        assert!(decoded.validators.is_empty());
        assert_eq!(decoded.validator_config, ValidatorConfig::default());
        assert_eq!(decoded.history_activation_height, None);
    }

    #[test]
    fn config_try_from_rejects_bad_validator_key() {
        // A malformed validator key must be rejected at the proto -> domain boundary
        // (i.e. at CheckTx), never reaching consensus-critical code.
        let mut proto_config: proto::Config = Config::template(1).into();
        proto_config.validators.push(proto::Validator {
            public_key: vec![1u8; 31].into(),
        });
        assert!(Config::try_from(proto_config).is_err());
    }

    // Domain `Config` carries `u64` fields that proto stores as `i64`; the
    // conversions clamp anything above `i64::MAX`. Generation is bounded to the
    // representable range so the round-trip is expected to be exact — a failure
    // then means a genuine conversion asymmetry, not a known lossy boundary.
    fn safe_u64() -> impl Strategy<Value = u64> {
        0u64..=(i64::MAX as u64)
    }

    /// A valid P-256 admin/oracle identity. Identities are parsed and validated
    /// at the proto -> domain boundary (`from_sec1_bytes`), so the round-trip is
    /// only meaningful for real curve points: derive each from a signing scalar
    /// and filter out the zero/out-of-range scalars `from_slice` rejects.
    fn arb_identity() -> impl Strategy<Value = Identity> {
        proptest::array::uniform32(any::<u8>()).prop_filter_map(
            "non-zero, in-range P-256 scalar",
            |bytes| {
                p256::ecdsa::SigningKey::from_slice(&bytes)
                    .ok()
                    .map(|sk| Identity::from(*sk.verifying_key()))
            },
        )
    }

    fn arb_voting() -> impl Strategy<Value = VotingConfig> {
        (safe_u64(), safe_u64(), safe_u64(), safe_u64()).prop_map(
            |(total, quorum, timeout, delay)| VotingConfig {
                total: Total(total),
                quorum: Quorum(quorum),
                timeout: Timeout(Duration::from_secs(timeout)),
                delay: Delay(Duration::from_secs(delay)),
            },
        )
    }

    fn arb_admin_config() -> impl Strategy<Value = AdminConfig> {
        (
            arb_voting(),
            proptest::collection::vec(arb_identity().prop_map(|identity| Admin { identity }), 0..5),
        )
            .prop_map(|(voting, authorized)| AdminConfig { voting, authorized })
    }

    fn arb_oracle_config() -> impl Strategy<Value = OracleConfig> {
        let arb_oracle = (arb_identity(), 0u32..1000).prop_map(|(identity, n)| Oracle {
            identity,
            // A URL that survives parse -> to_string -> parse unchanged, so any
            // divergence is attributable to the config conversion, not to URL
            // normalization.
            endpoint: Url::parse(&format!("https://oracle{n}.example.com/")).unwrap(),
        });
        (
            any::<bool>(),
            arb_voting(),
            safe_u64(),
            safe_u64(),
            proptest::collection::vec(arb_oracle, 0..5),
        )
            .prop_map(
                |(enabled, voting, max_enrolled_subdomains, obs_secs, authorized)| OracleConfig {
                    enabled,
                    voting,
                    max_enrolled_subdomains,
                    observation_timeout: Duration::from_secs(obs_secs),
                    authorized,
                },
            )
    }

    fn arb_validator() -> impl Strategy<Value = Validator> {
        // Any 32 bytes are a well-formed key as far as `ValidatorKey` is
        // concerned (it validates length, not curve membership).
        proptest::array::uniform32(any::<u8>()).prop_map(|bytes| Validator {
            public_key: ValidatorKey::from_bytes(&bytes).unwrap(),
        })
    }

    fn arb_validator_config() -> impl Strategy<Value = ValidatorConfig> {
        (safe_u64(), safe_u64(), safe_u64()).prop_map(
            |(uptime_window, missed_blocks_max, unjail_missed_max)| ValidatorConfig {
                uptime_window,
                missed_blocks_max,
                unjail_missed_max,
            },
        )
    }

    fn arb_config() -> impl Strategy<Value = Config> {
        (
            any::<u32>(),
            arb_admin_config(),
            arb_oracle_config(),
            any::<bool>(),
            proptest::collection::vec(arb_validator(), 0..5),
            arb_validator_config(),
            proptest::option::of((0..=i64::MAX).prop_map(|h| Height::try_from(h).unwrap())),
        )
            .prop_map(
                |(
                    version,
                    admins,
                    oracles,
                    onion,
                    validators,
                    validator_config,
                    history_activation_height,
                )| Config {
                    version,
                    admins,
                    oracles,
                    onion: OnionConfig { enabled: onion },
                    validators,
                    validator_config,
                    history_activation_height,
                },
            )
    }

    proptest! {
        /// Within the i64-representable range, every domain `Config` survives the
        /// exact proto encode -> decode -> strict-parse path an upgraded node uses
        /// to read committed state. This pins the conversion symmetry that
        /// `debug parse-config`'s round-trip checks — across the whole config
        /// space rather than a single live sample.
        #[test]
        fn config_proto_round_trip_is_identity(config in arb_config()) {
            let bytes = proto::Config::from(config.clone()).encode_to_vec();
            let decoded = proto::Config::decode(bytes.as_slice()).expect("proto decodes");
            let round_tripped = Config::try_from(decoded).expect("strict parse succeeds");
            prop_assert_eq!(round_tripped, config);
        }
    }
}
