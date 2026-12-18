use super::write_batch::{
    execute_coalesced_commands, write_all_or_shutdown, WriteBatchContext, WriteBatchOutcome,
};
use super::*;

impl RelayClient {
    pub async fn connect(
        addr: &str,
        node_id: &str,
    ) -> Result<(Self, mpsc::Receiver<RelayMessage>)> {
        Self::connect_with_config(addr, node_id, RelayClientConfig::default()).await
    }

    /// Connect with config.
    pub async fn connect_with_config(
        addr: &str,
        node_id: &str,
        config: RelayClientConfig,
    ) -> Result<(Self, mpsc::Receiver<RelayMessage>)> {
        let (client, rx) =
            Self::connect_config_with_read_options(addr, node_id, config, ReadOptions::legacy())
                .await?;
        Ok((client, rx.into_legacy()?))
    }

    pub async fn connect_with_read_origin(
        addr: &str,
        node_id: &str,
    ) -> Result<(Self, mpsc::Receiver<OriginalRelayDelivery>)> {
        Self::connect_with_config_and_read_origin(addr, node_id, RelayClientConfig::default()).await
    }

    /// Opt in to opaque full application-frame read facts on the original address/TCP path.
    pub async fn connect_with_config_and_read_origin(
        addr: &str,
        node_id: &str,
        config: RelayClientConfig,
    ) -> Result<(Self, mpsc::Receiver<OriginalRelayDelivery>)> {
        let (client, rx) = Self::connect_config_with_read_options(
            addr,
            node_id,
            config,
            ReadOptions::original(addr),
        )
        .await?;
        Ok((client, rx.into_original()?))
    }

    #[cfg(test)]
    #[allow(dead_code)] // Library unit descendants only; no public test backdoor.
    pub(super) async fn connect_with_config_and_read_origin_witness(
        addr: &str,
        node_id: &str,
        config: RelayClientConfig,
        witness: Arc<OriginalRelayReadWitness>,
    ) -> Result<(Self, mpsc::Receiver<OriginalRelayDelivery>)> {
        let (client, rx) = Self::connect_config_with_read_options(
            addr,
            node_id,
            config,
            ReadOptions::with_witness(addr, witness),
        )
        .await?;
        Ok((client, rx.into_original()?))
    }

    async fn connect_config_with_read_options(
        addr: &str,
        node_id: &str,
        config: RelayClientConfig,
        options: ReadOptions,
    ) -> Result<(Self, ReadInput)> {
        config.validate()?;
        let socket_addr: SocketAddr = addr
            .parse()
            .map_err(|e| RelayError::ConnectFailed(format!("invalid address '{addr}': {e}")))?;

        Self::connect_to_addr_with_read_options(socket_addr, node_id, config, options).await
    }

    /// Connect, register, and wait for the server's confirmation.
    pub async fn connect_verified(
        addr: &str,
        node_id: &str,
    ) -> Result<(Self, mpsc::Receiver<RelayMessage>)> {
        Self::connect(addr, node_id).await
    }

    /// Connect verified with config.
    pub async fn connect_verified_with_config(
        addr: &str,
        node_id: &str,
        config: RelayClientConfig,
    ) -> Result<(Self, mpsc::Receiver<RelayMessage>)> {
        Self::connect_with_config(addr, node_id, config).await
    }

    /// Connect to a relay using the tls:// or tcp:// scheme with optional auth.
    ///
    /// This is the A2 entry point that supports:
    /// - `tls://host:port` — TLS 1.3 with certificate validation
    /// - `tcp://host:port` — plaintext (only if config.allow_insecure_plaintext)
    /// - Auth register with relay ticket (if config.relay_ticket is set)
    pub async fn connect_with_endpoint(
        endpoint: &str,
        node_id: &str,
        config: RelayClientConfig,
    ) -> Result<(Self, mpsc::Receiver<RelayMessage>)> {
        let (client, rx) = Self::connect_endpoint_with_read_options(
            endpoint,
            node_id,
            config,
            ReadOptions::legacy(),
        )
        .await?;
        Ok((client, rx.into_legacy()?))
    }

    /// Opt in to opaque full application-frame read facts on the original TCP/TLS path.
    pub async fn connect_with_endpoint_and_read_origin(
        endpoint: &str,
        node_id: &str,
        config: RelayClientConfig,
    ) -> Result<(Self, mpsc::Receiver<OriginalRelayDelivery>)> {
        let (client, rx) = Self::connect_endpoint_with_read_options(
            endpoint,
            node_id,
            config,
            ReadOptions::original(endpoint),
        )
        .await?;
        Ok((client, rx.into_original()?))
    }

    #[cfg(test)]
    #[allow(dead_code)] // Library unit descendants only; no public test backdoor.
    pub(super) async fn connect_with_endpoint_and_read_origin_witness(
        endpoint: &str,
        node_id: &str,
        config: RelayClientConfig,
        witness: Arc<OriginalRelayReadWitness>,
    ) -> Result<(Self, mpsc::Receiver<OriginalRelayDelivery>)> {
        let (client, rx) = Self::connect_endpoint_with_read_options(
            endpoint,
            node_id,
            config,
            ReadOptions::with_witness(endpoint, witness),
        )
        .await?;
        Ok((client, rx.into_original()?))
    }

    async fn connect_endpoint_with_read_options(
        endpoint: &str,
        node_id: &str,
        config: RelayClientConfig,
        options: ReadOptions,
    ) -> Result<(Self, ReadInput)> {
        config.validate()?;

        let parsed = crate::tls::parse_endpoint(endpoint, config.allow_insecure_plaintext)?;

        match parsed.scheme.as_str() {
            "tls" => {
                let server_name = config
                    .tls_server_name
                    .clone()
                    .unwrap_or_else(|| parsed.connect_host().to_string());

                if config.prefer_datagrams && config.relay_ticket.is_some() {
                    let dial = super::quic::dial(
                        parsed.connect_host(),
                        parsed.port,
                        &server_name,
                        &config,
                    );
                    if let Ok(Ok(stream)) = tokio::time::timeout(
                        config.connect_timeout.min(super::quic::CONNECT_BUDGET),
                        dial,
                    )
                    .await
                    {
                        let mut udp_config = config.clone();
                        udp_config.register_timeout =
                            config.register_timeout.min(Duration::from_secs(2));
                        match Self::finish_connect_with_read_options(
                            stream,
                            node_id,
                            udp_config,
                            options.clone(),
                        )
                        .await
                        {
                            Ok((mut client, rx)) => {
                                client.udp = true;
                                return Ok((client, rx));
                            }
                            Err(
                                RelayError::Timeout(_) | RelayError::Io(_) | RelayError::Closed(_),
                            ) => {}
                            Err(error) => return Err(error),
                        }
                    }
                }
                let connector = crate::tls::build_tls_connector(config.tls_ca_cert_path.as_ref())?;
                let addresses = resolve_relay_addresses(
                    parsed.connect_host(),
                    parsed.port,
                    config.resolve_timeout,
                )
                .await?;
                let tcp_stream = connect_relay_address(
                    &addresses,
                    config.connect_timeout,
                    config.outbound_interface.as_deref(),
                )
                .await?;

                tcp_stream.set_nodelay(true).ok();

                let tls_stream = tokio::time::timeout(
                    config.register_timeout,
                    crate::tls::tls_connect(tcp_stream, &server_name, &connector),
                )
                .await
                .map_err(|_| RelayError::Timeout("TLS handshake timed out".into()))??;

                Self::finish_connect_with_read_options(tls_stream, node_id, config, options).await
            }
            "tcp" => {
                let addresses = resolve_relay_addresses(
                    parsed.connect_host(),
                    parsed.port,
                    config.resolve_timeout,
                )
                .await?;
                let stream = connect_relay_address(
                    &addresses,
                    config.connect_timeout,
                    config.outbound_interface.as_deref(),
                )
                .await?;

                stream.set_nodelay(true).ok();
                Self::finish_connect_with_read_options(stream, node_id, config, options).await
            }
            _ => Err(RelayError::TlsError(format!(
                "unsupported scheme: {}",
                parsed.scheme
            ))),
        }
    }

    /// Internal helper: finish connection after transport is established.
    #[allow(dead_code)] // Preserved legacy private fixture entry; production uses the shared mode core.
    pub(super) async fn finish_connect_with_stream<S>(
        stream: S,
        node_id: &str,
        config: RelayClientConfig,
    ) -> Result<(Self, mpsc::Receiver<RelayMessage>)>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let (client, rx) =
            Self::finish_connect_with_read_options(stream, node_id, config, ReadOptions::legacy())
                .await?;
        Ok((client, rx.into_legacy()?))
    }

    pub(super) async fn finish_connect_with_read_options<S>(
        mut stream: S,
        node_id: &str,
        config: RelayClientConfig,
        options: ReadOptions,
    ) -> Result<(Self, ReadInput)>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        use tokio::io::AsyncWriteExt;

        // Send Register or Auth Register frame
        if let Some(ref ticket) = config.relay_ticket {
            let auth_payload = crate::auth::encode_auth_register(node_id, ticket)
                .map_err(|e| RelayError::Protocol(format!("auth register encode: {e}")))?;
            let auth_frame =
                crate::protocol::Frame::new(crate::protocol::MSG_AUTH_REGISTER, auth_payload);
            let encoded = auth_frame.encode();
            tokio::time::timeout(config.register_timeout, stream.write_all(&encoded))
                .await
                .map_err(|_| RelayError::Timeout("registration write timed out".into()))??;
        } else {
            let reg_frame = crate::protocol::Frame::register(node_id);
            let encoded = reg_frame.encode();
            tokio::time::timeout(config.register_timeout, stream.write_all(&encoded))
                .await
                .map_err(|_| RelayError::Timeout("registration write timed out".into()))??;
        }

        let (reader, mut writer) = tokio::io::split(stream);

        // Channels
        let (cmd_tx, mut cmd_rx) = mpsc::channel::<ClientCommand>(config.cmd_queue_capacity);
        let write_origin = cmd_tx.downgrade();
        let (msg_tx, msg_rx) = options.channel(config.inbound_queue_capacity, &cmd_tx);
        #[cfg(test)]
        let read_witness = options.witness();
        let (reg_tx, reg_rx) = tokio::sync::oneshot::channel::<Result<()>>();
        let (close_signal, close_rx) = close::RelayCloseSignal::new();
        // Shared close-reason attribution shared by both background tasks.
        let close_reason = Arc::new(std::sync::Mutex::new(RelayCloseReason::Unknown));
        let ping_expectations = new_ping_expectations(effective_idle_timeout(
            config.idle_timeout,
            config.keepalive_interval,
        ));

        // Write task
        let write_close_signal = close_signal.clone();
        let mut write_close_rx = close_rx.clone();
        let max_payload = config.max_frame_payload;
        let write_reason = close_reason.clone();
        let write_ping_expectations = ping_expectations.clone();
        let keepalive_interval = config.keepalive_interval;
        let _write_task = tokio::spawn(async move {
            let mut keepalive = tokio::time::interval(keepalive_interval);
            keepalive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            keepalive.tick().await;

            loop {
                tokio::select! {
                    command = cmd_rx.recv() => {
                        let Some(cmd) = command else { break; };
                        let write_ctx = WriteBatchContext {
                            ping_expectations: &write_ping_expectations,
                            write_origin: &write_origin,
                            max_payload,
                            label: "Relay",
                        };
                        if execute_coalesced_commands(
                            &mut writer,
                            cmd,
                            &mut cmd_rx,
                            &mut write_close_rx,
                            &write_ctx,
                        )
                        .await == WriteBatchOutcome::CloseLocalWriteFailed
                        {
                            note_close_reason(&write_reason, RelayCloseReason::LocalWriteFailed);
                            break;
                        }
                    }
                    _ = keepalive.tick() => {
                        let (ping_token, frame) = begin_ping(&write_ping_expectations);
                        if let Err(err) = write_all_or_shutdown(
                            &mut writer,
                            &frame.encode(),
                            &mut write_close_rx,
                        )
                        .await
                        {
                            cancel_ping(&write_ping_expectations, ping_token);
                            warn!("Relay keepalive write error: {}", err);
                            note_close_reason(&write_reason, RelayCloseReason::LocalWriteFailed);
                            break;
                        }
                        debug!("Relay keepalive ping sent (interval={:?})", keepalive_interval);
                    }
                    changed = write_close_rx.changed() => {
                        if changed.is_ok() && *write_close_rx.borrow() {
                            note_close_reason(&write_reason, RelayCloseReason::LocalShutdown);
                            break;
                        }
                    }
                }
            }
            write_close_signal.publish_closed(close::ClosePublisher::GeneralWriter);
            debug!("Relay write task ended");
        });

        // Read task
        #[cfg(test)]
        if let Some(capture) = &config.original_workers_for_test {
            capture.install(0, _write_task, close_signal.clone());
        }
        let msg_tx_clone = msg_tx.clone();
        let mut reg_tx = Some(reg_tx);
        let read_close_signal = close_signal.clone();
        let mut read_close_rx = close_rx.clone();
        let idle_timeout = effective_idle_timeout(config.idle_timeout, config.keepalive_interval);
        let registration_timeout = config.register_timeout;
        let read_reason = close_reason.clone();
        let read_ping_expectations = ping_expectations;
        let read_task = tokio::spawn(async move {
            let mut reader = reader;
            let mut buf = vec![0u8; max_payload + FRAME_HEADER_SIZE];

            loop {
                let read_header_fut = reader.read_exact(&mut buf[..FRAME_HEADER_SIZE]);
                let read_timeout = if reg_tx.is_some() {
                    registration_timeout
                } else {
                    idle_timeout
                };
                let read_res = tokio::select! {
                    res = tokio::time::timeout(read_timeout, read_header_fut) => match res {
                        Ok(Ok(_)) => Ok(true),
                        Ok(Err(e)) => Err(e),
                        Err(_) => Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "idle timeout")),
                    },
                    changed = read_close_rx.changed() => {
                        let _ = changed;
                        Ok(false)
                    }
                };

                match read_res {
                    Ok(true) => {}
                    Ok(false) => {
                        // The write task already attributed the end (or the
                        // connection was shut down locally); leave the first
                        // attribution in place.
                        break;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                        note_close_reason(&read_reason, RelayCloseReason::ServerEof);
                        break;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => {
                        note_close_reason(&read_reason, RelayCloseReason::TcpReset);
                        break;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::TimedOut => {
                        if let Some(tx) = reg_tx.take() {
                            let _ = tx.send(Err(RelayError::Timeout(
                                "registration confirmation timed out".into(),
                            )));
                        } else {
                            note_close_reason(&read_reason, RelayCloseReason::IdleTimeout);
                            let _ = msg_tx_clone.try_send(RelayMessage::Error {
                                code: ERR_IDLE_TIMEOUT,
                                message: "idle timeout".to_string(),
                            });
                        }
                        break;
                    }
                    Err(e) => {
                        warn!("Relay read error: {}", e);
                        note_close_reason(&read_reason, RelayCloseReason::IoError);
                        break;
                    }
                }

                if buf[..4] != MAGIC {
                    break;
                }
                let version = buf[4];
                if version != VERSION {
                    if let Some(tx) = reg_tx.take() {
                        let _ = tx.send(Err(RelayError::UnsupportedVersion(version)));
                    }
                    break;
                }
                let msg_type = buf[5];
                let payload_len = u16::from_be_bytes([buf[6], buf[7]]) as usize;

                if payload_len > max_payload {
                    if let Some(tx) = reg_tx.take() {
                        let _ = tx.send(Err(RelayError::FrameTooLarge(payload_len, max_payload)));
                    }
                    break;
                }

                let mut frame_read = None;
                if payload_len > 0 {
                    if buf.len() < FRAME_HEADER_SIZE + payload_len {
                        buf.resize(FRAME_HEADER_SIZE + payload_len, 0);
                    }
                    let read_payload_fut = reader
                        .read_exact(&mut buf[FRAME_HEADER_SIZE..FRAME_HEADER_SIZE + payload_len]);
                    let read_timeout = if reg_tx.is_some() {
                        registration_timeout
                    } else {
                        idle_timeout
                    };
                    let read_payload_res = tokio::select! {
                        res = tokio::time::timeout(read_timeout, read_payload_fut) => match res {
                            Ok(Ok(_)) => Ok(true),
                            Ok(Err(e)) => Err(e),
                            Err(_) => Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "idle timeout")),
                        },
                        changed = read_close_rx.changed() => { let _ = changed; Ok(false) }
                    };
                    match read_payload_res {
                        Ok(true) => {
                            if msg_type == MSG_RECEIVED {
                                frame_read = msg_tx_clone.capture_data_read();
                            }
                        }
                        Ok(false) => break,
                        Err(e) if e.kind() == std::io::ErrorKind::TimedOut => {
                            if let Some(tx) = reg_tx.take() {
                                let _ = tx.send(Err(RelayError::Timeout(
                                    "registration confirmation timed out during payload".into(),
                                )));
                            } else {
                                note_close_reason(&read_reason, RelayCloseReason::IdleTimeout);
                                let _ = msg_tx_clone.try_send(RelayMessage::Error {
                                    code: ERR_IDLE_TIMEOUT,
                                    message: "idle timeout during payload".to_string(),
                                });
                            }
                            break;
                        }
                        Err(e) => {
                            warn!("Relay payload read error: {}", e);
                            note_close_reason(&read_reason, RelayCloseReason::IoError);
                            break;
                        }
                    }
                }

                let payload = &buf[FRAME_HEADER_SIZE..FRAME_HEADER_SIZE + payload_len];

                match msg_type {
                    MSG_RECEIVED => {
                        let frame = Frame::new(MSG_RECEIVED, payload.to_vec());
                        match frame.parse_forward_payload() {
                            Ok((src, data)) => {
                                #[cfg(test)]
                                if let (Some(witness), Some(read)) =
                                    (&read_witness, frame_read.as_ref())
                                {
                                    witness.observe_once(read).await;
                                }
                                // Preserve every frame while applying bounded
                                // backpressure.  `try_send` here used to
                                // close the read task as soon as the local
                                // inbound queue filled, which made relay
                                // frames disappear without an error visible
                                // to the dataplane (notably on a 256-packet
                                // burst).  Awaiting the bounded channel keeps
                                // the frame until the consumer accepts it;
                                // the relay's own bounded queue then provides
                                // the next backpressure boundary.
                                if msg_tx_clone
                                    .send_data(
                                        RelayMessage::Data {
                                            from_node: src.to_string(),
                                            data: data.to_vec(),
                                        },
                                        frame_read,
                                    )
                                    .await
                                    .is_err()
                                {
                                    note_close_reason(
                                        &read_reason,
                                        RelayCloseReason::LocalShutdown,
                                    );
                                    break;
                                }
                            }
                            Err(e) => {
                                warn!("Failed to parse received frame: {}", e);
                            }
                        }
                    }
                    MSG_REGISTERED => {
                        if let Some(tx) = reg_tx.take() {
                            let _ = tx.send(Ok(()));
                        }
                    }
                    MSG_PONG => {
                        let ts = if payload.len() >= 8 {
                            u64::from_be_bytes([
                                payload[0], payload[1], payload[2], payload[3], payload[4],
                                payload[5], payload[6], payload[7],
                            ])
                        } else {
                            0
                        };
                        let round_trip_time = consume_ping_rtt(&read_ping_expectations, ts);
                        if msg_tx_clone
                            .try_send(RelayMessage::Pong {
                                timestamp: ts,
                                round_trip_time,
                            })
                            .is_err()
                        {
                            break;
                        }
                    }
                    MSG_ERROR => {
                        let frame = Frame::new(MSG_ERROR, payload.to_vec());
                        let (code, message) = frame.parse_error().unwrap_or((0, "unknown".into()));
                        if let Some(tx) = reg_tx.take() {
                            let _ = tx.send(Err(RelayError::ServerError(code, message.clone())));
                        }
                        if msg_tx_clone
                            .try_send(RelayMessage::Error { code, message })
                            .is_err()
                        {
                            break;
                        }
                    }
                    MSG_CLOSE => {
                        note_close_reason(&read_reason, RelayCloseReason::ServerCloseFrame);
                        break;
                    }
                    _ => {
                        warn!("Unexpected message type {:#04X}", msg_type);
                    }
                }
            }

            let reason = resolve_close_reason(&read_reason);
            read_close_signal.publish_closed(close::ClosePublisher::GeneralReader);
            let _ = msg_tx_clone.try_send(RelayMessage::Closed { reason });
            debug!("Relay read task ended; close_reason={reason:?}");
        });
        #[cfg(test)]
        match &config.original_workers_for_test {
            Some(capture) => capture.install(1, read_task, close_signal.clone()),
            None => drop(read_task),
        }
        // Preserve the original immediate detached-handle drop outside tests.
        #[cfg(not(test))]
        drop(read_task);

        // Wait for registration confirmation
        match tokio::time::timeout(config.register_timeout, reg_rx).await {
            Ok(Ok(Ok(()))) => {}
            Ok(Ok(Err(e))) => return Err(e),
            Ok(Err(_)) => return Err(RelayError::Closed("registration channel dropped".into())),
            Err(_) => {
                return Err(RelayError::Timeout(
                    "registration confirmation timed out".into(),
                ))
            }
        }

        Ok((
            Self {
                cmd_tx,
                close_signal,
                udp: false,
            },
            msg_rx,
        ))
    }
}

/// Resolve the relay host inside its own deadline.
///
/// Resolution is intentionally not charged to `connect_timeout`. A resolver
/// that drops one UDP query blocks getaddrinfo for seconds, which used to
/// consume the entire SYN budget and be reported as "connect timed out".
async fn resolve_relay_addresses(
    host: &str,
    port: u16,
    budget: Duration,
) -> Result<Vec<SocketAddr>> {
    match tokio::time::timeout(budget, tokio::net::lookup_host((host, port))).await {
        Ok(Ok(addresses)) => {
            let addresses: Vec<SocketAddr> = addresses.collect();
            if addresses.is_empty() {
                return Err(RelayError::ConnectFailed(format!(
                    "resolver returned no addresses for {host}:{port}"
                )));
            }
            Ok(addresses)
        }
        Ok(Err(error)) => Err(RelayError::ConnectFailed(format!(
            "resolving {host}:{port} failed: {error}"
        ))),
        Err(_) => Err(RelayError::Timeout(format!(
            "DNS resolution for {host}:{port} exceeded {budget:?}"
        ))),
    }
}

/// Connect to the first reachable resolved address.
///
/// Every address gets the full `connect_timeout` for its own SYN/SYN-ACK stage
/// now that resolution has already been paid for.
async fn connect_relay_address(
    addresses: &[SocketAddr],
    budget: Duration,
    interface: Option<&str>,
) -> Result<tokio::net::TcpStream> {
    let mut last_error = None;
    for address in addresses {
        match tokio::time::timeout(
            budget,
            p2pnet_netbind::connect_tcp_addr(*address, interface),
        )
        .await
        {
            Ok(Ok(stream)) => return Ok(stream),
            Ok(Err(error)) => {
                last_error = Some(RelayError::ConnectFailed(error.to_string()));
            }
            Err(_) => {
                last_error = Some(RelayError::Timeout(format!(
                    "connect timed out after {budget:?} to {address}"
                )));
            }
        }
    }
    Err(last_error.unwrap_or_else(|| {
        RelayError::ConnectFailed("relay host resolved to no usable address".into())
    }))
}

#[cfg(test)]
mod relay_resolve_budget {
    use super::*;

    fn message_of(error: &RelayError) -> String {
        error.to_string()
    }

    #[tokio::test]
    async fn resolution_returns_loopback_for_localhost() {
        let addresses = resolve_relay_addresses("localhost", 18081, Duration::from_secs(2))
            .await
            .unwrap();
        assert!(!addresses.is_empty());
        assert!(addresses.iter().all(|address| address.ip().is_loopback()));
    }

    #[tokio::test]
    async fn resolver_stall_is_not_reported_as_a_tcp_connect_timeout() {
        // A budget that a blocking resolver thread can never meet must surface
        // as a resolution-stage failure; charging it to the SYN budget is the
        // defect that left a healthy host unregistered on the relay. The name
        // is guaranteed to need a real query (RFC 6761 `.invalid`), so it can
        // never complete on the first poll.
        let error = resolve_relay_addresses("relay.invalid", 18081, Duration::from_nanos(1))
            .await
            .unwrap_err();
        let message = message_of(&error);
        assert!(message.contains("DNS resolution"), "unexpected: {message}");
        assert!(
            !message.contains("connect timed out"),
            "unexpected: {message}"
        );
    }

    #[tokio::test]
    async fn unresolvable_host_is_reported_as_a_resolution_failure() {
        let error = resolve_relay_addresses("relay.invalid", 18081, Duration::from_secs(2))
            .await
            .unwrap_err();
        let message = message_of(&error);
        assert!(
            !message.contains("connect timed out"),
            "a resolution failure must not be attributed to the TCP stage: {message}"
        );
    }

    #[tokio::test]
    async fn connect_uses_the_tcp_budget_after_resolution() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let reachable = listener.local_addr().unwrap();
        assert!(
            connect_relay_address(&[reachable], Duration::from_secs(1), None)
                .await
                .is_ok()
        );

        let unreachable = {
            let probe = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            probe.local_addr().unwrap()
        };
        let error = connect_relay_address(&[unreachable], Duration::from_millis(200), None)
            .await
            .unwrap_err();
        let message = message_of(&error);
        assert!(
            !message.contains("DNS resolution"),
            "a TCP failure must not be attributed to resolution: {message}"
        );
    }
}

#[cfg(test)]
mod original_write_helper_controls {
    include!("tests/original_write_helpers.rs");
}
