/// Resolved STUN endpoints plus the source specs that must be retried in the
/// background because DNS resolution timed out or failed.
#[derive(Debug, Clone, Default)]
pub(crate) struct StunResolution {
    pub(crate) resolved: Vec<SocketAddr>,
    pub(crate) pending_specs: Vec<String>,
}

async fn parse_stun_servers(
    values: &[String],
    resolve_timeout: Duration,
) -> Result<Vec<SocketAddr>> {
    Ok(parse_stun_servers_with_pending(values, resolve_timeout)
        .await?
        .resolved)
}

async fn parse_stun_servers_with_pending(
    values: &[String],
    resolve_timeout: Duration,
) -> Result<StunResolution> {
    let using_defaults = values.is_empty();
    let specs: Vec<String> = if using_defaults {
        DEFAULT_STUN_SERVERS
            .iter()
            .map(|value| (*value).to_string())
            .collect()
    } else {
        values
            .iter()
            .map(|value| value.trim())
            .filter(|value| !value.is_empty())
            .map(ToString::to_string)
            .collect()
    };

    if specs
        .iter()
        .all(|value| is_stun_clear_value(value.as_str()))
    {
        return Ok(StunResolution::default());
    }

    resolve_stun_specs_with_pending(specs, using_defaults, resolve_timeout).await
}

/// Resolve Direct-only STUN sources concurrently while preserving their
/// configured order. Relay setup must not wait for a sequence of unrelated
/// DNS deadlines, but an explicitly configured malformed source remains a
/// configuration error rather than being silently discarded.
async fn resolve_stun_specs(
    specs: Vec<String>,
    using_defaults: bool,
    resolve_timeout: Duration,
) -> Result<Vec<SocketAddr>> {
    Ok(resolve_stun_specs_with_pending(specs, using_defaults, resolve_timeout)
        .await?
        .resolved)
}

/// Resolve STUN sources concurrently and retain every source whose DNS lookup
/// timed out or failed in `pending_specs` so a background task can retry it
/// with exponential backoff instead of losing the source for the whole session.
async fn resolve_stun_specs_with_pending(
    specs: Vec<String>,
    using_defaults: bool,
    resolve_timeout: Duration,
) -> Result<StunResolution> {
    let outcomes = futures_util::future::join_all(specs.into_iter().map(|spec| async move {
        if is_stun_clear_value(&spec) {
            return Ok(StunResolution::default());
        }
        if let Ok(addr) = spec.parse::<SocketAddr>() {
            return Ok(StunResolution {
                resolved: vec![addr],
                pending_specs: Vec::new(),
            });
        }

        let addrs = match tokio::time::timeout(resolve_timeout, lookup_host(&spec)).await {
            Ok(Ok(addrs)) => addrs.collect::<Vec<_>>(),
            Err(_) => {
                warn!(
                    "STUN server {spec} resolution timed out after {} ms; retaining source for background retry",
                    resolve_timeout.as_millis()
                );
                return Ok(StunResolution {
                    resolved: Vec::new(),
                    pending_specs: vec![spec],
                });
            }
            Ok(Err(err)) if using_defaults => {
                warn!(
                    "Default STUN server {spec} could not be resolved: {err}; retaining source for background retry"
                );
                return Ok(StunResolution {
                    resolved: Vec::new(),
                    pending_specs: vec![spec],
                });
            }
            Ok(Err(err)) => {
                return Err(DaemonError::Config(format!(
                    "invalid or unresolved STUN server '{spec}': {err}"
                )));
            }
        };
        if addrs.is_empty() {
            return Ok(StunResolution {
                resolved: Vec::new(),
                pending_specs: vec![spec],
            });
        }
        Ok(StunResolution {
            resolved: addrs,
            pending_specs: Vec::new(),
        })
    }))
    .await;

    let mut resolution = StunResolution::default();
    for outcome in outcomes {
        let outcome = outcome?;
        for addr in outcome.resolved {
            if !resolution.resolved.contains(&addr) {
                resolution.resolved.push(addr);
            }
        }
        for spec in outcome.pending_specs {
            if !resolution.pending_specs.contains(&spec) {
                resolution.pending_specs.push(spec);
            }
        }
    }
    Ok(resolution)
}

fn is_stun_clear_value(value: &str) -> bool {
    matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "none" | "off" | "false" | "clear" | "unset" | "disable" | "disabled"
    )
}

/// Exponential backoff for pending STUN DNS retries, starting at 3s and
/// capped at 30s.
pub(crate) fn pending_stun_backoff(
    attempt: u32,
    initial: Duration,
    max: Duration,
) -> Duration {
    let shift = attempt.min(16);
    initial.saturating_mul(1u32 << shift).min(max)
}

pub(crate) struct PendingStunRetryContext {
    pub(crate) pending_rx: tokio::sync::mpsc::UnboundedReceiver<Vec<String>>,
    pub(crate) resolve_timeout: Duration,
    pub(crate) runtime_stun_servers: Arc<RwLock<Vec<SocketAddr>>>,
    pub(crate) stun_updated_tx: tokio::sync::watch::Sender<u64>,
    pub(crate) shutdown_rx: tokio::sync::watch::Receiver<bool>,
    /// Injected by tests to avoid waiting for the production 3s backoff.
    pub(crate) initial_backoff: Duration,
    pub(crate) max_backoff: Duration,
}

/// Retry STUN sources that failed DNS resolution at startup or after a
/// network change. On success, merge the newly resolved addresses into
/// `runtime_stun_servers` and bump the update generation so UDP candidate
/// refresh immediately gathers with the expanded STUN set.
pub(crate) async fn run_pending_stun_retry_loop(ctx: PendingStunRetryContext) {
    let PendingStunRetryContext {
        mut pending_rx,
        resolve_timeout,
        runtime_stun_servers,
        stun_updated_tx,
        shutdown_rx,
        initial_backoff,
        max_backoff,
    } = ctx;
    let mut pending = Vec::new();
    let mut attempt = 0u32;
    loop {
        if pending.is_empty() {
            match pending_rx.recv().await {
                Some(specs) => {
                    pending = specs;
                    attempt = 0;
                }
                None => return,
            }
        }
        let backoff = pending_stun_backoff(attempt, initial_backoff, max_backoff);
        let mut shutdown_wait = shutdown_rx.clone();
        tokio::select! {
            _ = tokio::time::sleep(backoff) => {}
            received = pending_rx.recv() => {
                match received {
                    Some(specs) => {
                        for spec in specs {
                            if !pending.contains(&spec) {
                                pending.push(spec);
                            }
                        }
                        attempt = 0;
                    }
                    None => return,
                }
            }
            _ = async move {
                loop {
                    if *shutdown_wait.borrow() || shutdown_wait.changed().await.is_err() {
                        break;
                    }
                }
            } => return,
        }

        let mut still_pending = Vec::new();
        let mut newly_resolved = Vec::new();
        for spec in pending {
            match tokio::time::timeout(resolve_timeout, lookup_host(&spec)).await {
                Ok(Ok(addrs)) => {
                    let addrs: Vec<SocketAddr> = addrs.collect();
                    if addrs.is_empty() {
                        still_pending.push(spec);
                    } else {
                        info!("Pending STUN source {spec} resolved to {addrs:?}");
                        newly_resolved.extend(addrs);
                    }
                }
                Ok(Err(err)) => {
                    debug!("Pending STUN source {spec} could not be resolved: {err}");
                    still_pending.push(spec);
                }
                Err(_) => {
                    debug!(
                        "Pending STUN source {spec} resolution timed out after {} ms",
                        resolve_timeout.as_millis()
                    );
                    still_pending.push(spec);
                }
            }
        }
        if !newly_resolved.is_empty() {
            {
                let mut servers = runtime_stun_servers.write().await;
                for addr in newly_resolved {
                    if !servers.contains(&addr) {
                        servers.push(addr);
                    }
                }
            }
            stun_updated_tx
                .send_modify(|generation| *generation = generation.wrapping_add(1));
        }
        pending = still_pending;
        attempt = attempt.saturating_add(1);
    }
}
