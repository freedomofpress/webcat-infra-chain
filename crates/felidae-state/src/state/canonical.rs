use super::*;

// The canonical state maps each domain or subdomain to its most recently oracle-observed hash.
//
// This state is stored in prefix order, e.g. ".com.example" instead of "example.com", to allow
// prefix searches for subdomains.

/// Key in the history substore holding the activation height for history recording.
const HISTORY_START_KEY: &str = "start_height";

impl<S: StateReadExt + StateWriteExt + 'static> State<S> {
    /// Get the canonical hash for a given subdomain, if it exists.
    pub async fn canonical_hash(&self, subdomain: Domain) -> Result<Option<[u8; 32]>, Report> {
        let key = PrefixOrderDomain {
            name: subdomain.name.clone(),
        }
        .to_string();

        if let Some(bytes) = self.store.get::<Bytes>(Canonical, &key).await? {
            let hash = <[u8; 32]>::try_from(&bytes[..])
                .map_err(|_| eyre!("canonical hash for {} has invalid length", subdomain))?;
            Ok(Some(hash))
        } else {
            Ok(None)
        }
    }

    /// Get a stream of the canonical hashes for every subdomain under a registered domain,
    /// not including the registered domain itself.
    pub async fn canonical_strict_subdomains_hashes(
        &self,
        registered_domain: Domain,
    ) -> impl Stream<Item = Result<(Domain, [u8; 32]), Report>> + 'static {
        let mut prefix = PrefixOrderDomain {
            name: registered_domain.name.clone(),
        }
        .to_string();

        // Add a trailing dot to only get subdomains, not the registered domain itself, *UNLESS* the
        // registered domain being queried is the root domain, in which case it already ends with a
        // dot, so we shouldn't add one!
        if registered_domain.name != FQDN::default() {
            prefix.push('.'); // e.g. ".com.example."
        }

        self.store.prefix::<Bytes>(Canonical, prefix).map(|result| {
            let (key, bytes) = result?;
            let prefix_ordered = PrefixOrderDomain::from_str(&key)?;
            let domain = Domain {
                name: prefix_ordered.name,
            };
            let hash = <[u8; 32]>::try_from(&bytes[..])
                .map_err(|_| eyre!("canonical hash for {} has invalid length", domain))?;
            Ok((domain, hash))
        })
    }

    /// Get a stream of the canonical hashes for every subdomain including the registered domain
    /// itself.
    pub async fn canonical_subdomains_hashes(
        &self,
        registered_domain: Domain,
    ) -> Result<impl Stream<Item = Result<(Domain, [u8; 32]), Report>> + 'static, Report> {
        let subdomains = self
            .canonical_strict_subdomains_hashes(registered_domain.clone())
            .await;

        let domain = self.canonical_hash(registered_domain.clone()).await?;
        let domain = if let Some(domain) = domain {
            futures::stream::once(async move { Ok((registered_domain, domain)) }).boxed()
        } else {
            futures::stream::empty().boxed()
        };

        Ok(domain.chain(subdomains))
    }

    /// Returns a count of all subdomains including the registered domain itself in the canonical
    /// state.
    pub async fn canonical_subdomains(
        &self,
        registered_domain: Domain,
    ) -> Result<Vec<Domain>, Report> {
        let mut subdomains = self
            .canonical_strict_subdomains(registered_domain.clone())
            .await?;
        if self
            .canonical_hash(registered_domain.clone())
            .await?
            .is_some()
        {
            subdomains.push(registered_domain.clone());
        }
        Ok(subdomains)
    }

    /// Returns a count of all subdomains under a registered domain in the canonical state.
    ///
    /// This does not include the registered domain itself, only its subdomains.
    pub async fn canonical_strict_subdomains(
        &self,
        registered_domain: Domain,
    ) -> Result<Vec<Domain>, Report> {
        let mut prefix = PrefixOrderDomain {
            name: registered_domain.name.clone(),
        }
        .to_string();
        prefix.push('.'); // e.g. ".com.example."

        let mut subdomains = Vec::new();
        let mut stream = Box::pin(StateReadExt::prefix_keys(&self.store, Canonical, &prefix));
        while let Some(Ok(subdomain)) = stream.next().await {
            let prefix_ordered = PrefixOrderDomain::from_str(&subdomain)?;
            let subdomain = Domain {
                name: prefix_ordered.name,
            };
            subdomains.push(subdomain);
        }
        Ok(subdomains)
    }

    /// Get every change ever applied to the canonical hash of this subdomain, oldest first
    pub async fn canonical_history(
        &self,
        subdomain: Domain,
    ) -> Result<Vec<(Height, HashObserved)>, Report> {
        // The trailing slash restricts the search to this exact subdomain
        let prefix = format!(
            "entry/{}/",
            PrefixOrderDomain {
                name: subdomain.name
            }
        );

        let mut history = Vec::new();
        let mut stream = Box::pin(self.store.prefix::<HistoryEntry>(History, &prefix));
        while let Some(result) = stream.next().await {
            let (_key, entry) = result?;
            history.push((entry.height, entry.hash_observed));
        }
        Ok(history)
    }

    /// The block height at which history recording was switched on, if it has been.
    ///
    /// History is complete from this height onwards. An entry recorded at exactly this height
    /// with sequence number zero is backfilled, indicating the domain already had that
    /// hash when recording began (not that it was enrolled in that block).
    pub async fn history_start_height(&self) -> Result<Option<Height>, Report> {
        self.store.get::<Height>(History, HISTORY_START_KEY).await
    }

    /// Turns on history recording.
    ///
    /// Every domain in the canonical state gets an initial history entry at the current height, so
    /// that domains enrolled before recording began do not look like they were never enrolled.
    /// This must run BEFORE the block's own canonical changes are applied.
    pub(crate) async fn activate_history_if_due(&mut self) -> Result<(), Report> {
        // Early exit if we're already recording history, no migration needed
        if self.history_start_height().await?.is_some() {
            return Ok(());
        }

        let height = self.block_height().await?;

        // We're doing >= rather than == here because it's possible that a config turning on
        // history can arrive late, e.g. if that tx doesn't get included in the block with height
        // history_activation_height.
        match self.config().await?.history_activation_height {
            Some(activation) if height >= activation => {}
            _ => return Ok(()),
        }

        // Get all the canonical domains we need to populate history for
        let enrolled: Vec<(String, Bytes)> =
            futures::TryStreamExt::try_collect(self.store.prefix::<Bytes>(Canonical, "")).await?;
        info!(
            %height,
            backfilled = enrolled.len(),
            "activating enrollment history!"
        );
        for (key, bytes) in enrolled {
            let hash = <[u8; 32]>::try_from(&bytes[..])
                .map_err(|_| eyre!("canonical hash for {key} has invalid length"))?;
            // Add an entry with sequence number 0
            self.store.put(
                History,
                &format!("entry/{key}/{:020}", 0),
                HistoryEntry {
                    height,
                    hash_observed: HashObserved::Hash(hash),
                },
            );
            // Update the current count for this domain to be 1
            self.store.put(History, &format!("count/{key}"), 1u64);
        }

        // Mark in the KV store that the enrollment history tracking is now activated
        self.store.put(History, HISTORY_START_KEY, height);
        Ok(())
    }

    /// Update the canonical hash for a given subdomain.
    pub(crate) async fn update_canonical(
        &mut self,
        subdomain: Domain,
        hash_observed: HashObserved,
    ) -> Result<(), Report> {
        // We store subdomains in prefix order, e.g. ".com.example" instead of "example.com", to
        // allow prefix search for subdomains.
        let key = PrefixOrderDomain {
            name: subdomain.name.clone(),
        }
        .to_string(); // notice that we do not add a trailing dot here!

        // Note: This stanza only runs if enrollment history has been activated.
        //
        // Record the change in the history log. Entries are numbered consecutively from zero per
        // domain, and the number of entries is stored too - this lets client know the history is complete.
        if self.history_start_height().await?.is_some() {
            let count_key = format!("count/{key}");
            let count = self
                .store
                .get::<u64>(History, &count_key)
                .await?
                .unwrap_or(0);
            self.store.put(
                History,
                &format!("entry/{key}/{count:020}"),
                HistoryEntry {
                    height: self.block_height().await?,
                    hash_observed: hash_observed.clone(),
                },
            );
            self.store.put(History, &count_key, count + 1);
        }

        if let HashObserved::Hash(hash) = hash_observed {
            info!(
                domain = %subdomain.name,
                hash = hex::encode(hash),
                "updating canonical hash"
            );
            self.store.put(Canonical, &key, Vec::from(hash));
        } else {
            info!(domain = key, "deleting canonical hash");
            StateWriteExt::delete(&mut self.store, Canonical, &key);
        }
        Ok(())
    }
}
