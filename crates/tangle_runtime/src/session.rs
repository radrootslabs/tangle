#![forbid(unsafe_code)]

use crate::{
    client_message::{RuntimeClientMessage, parse_runtime_client_message},
    errors::BaseRelayError,
    event_bus::{TangleEventReceiveError, TangleEventReceiver},
    logging,
    relay::{
        auth::{BaseAuthState, generate_auth_challenge},
        core::BaseRelay,
        live::{CloseResult, LiveSubscriptionSet},
        outbound::RuntimeRelayMessage,
    },
    resource_limits::{RelayResourceLimiter, RelaySubscriptionPermit},
    runtime::{
        RelayProjectionContext, RelayRuntimeHandle, TangleClientMessageMetricKind,
        TangleClientRateLimitContext, TangleRuntimeLimits,
    },
};
use axum::extract::ws::{CloseFrame, Message, Utf8Bytes, WebSocket};
use std::{
    collections::BTreeMap,
    future::pending,
    net::IpAddr,
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tangle_protocol::{RelayMessage, SubscriptionId, UnixTimestamp};
use tangle_store_pocket::PocketOwnedFilter;
use tokio::{
    sync::{mpsc, watch},
    time::{MissedTickBehavior, interval_at, timeout},
};

#[derive(Debug)]
pub struct TangleWebSocketSession {
    connection_id: u64,
    peer_ip: Option<IpAddr>,
    connected_at: Instant,
    outbound: TangleOutboundSender,
    outbound_receiver: mpsc::Receiver<Message>,
    shutdown: watch::Receiver<bool>,
    runtime: RelayRuntimeHandle,
    limits: TangleRuntimeLimits,
    auth: BaseAuthState,
    subscriptions: LiveSubscriptionSet,
    resource_limiter: Option<RelayResourceLimiter>,
    tenant_subscription_limits: Option<RelayResourceLimiter>,
    subscription_permits: BTreeMap<SubscriptionId, SubscriptionPermits>,
    events: TangleEventReceiver,
    projection: RelayProjectionContext,
    keepalive: Option<TangleWebSocketKeepaliveConfig>,
    write_timeout: Option<Duration>,
}

static NEXT_TANGLE_CONNECTION_ID: AtomicU64 = AtomicU64::new(1);

#[derive(Debug)]
struct SubscriptionPermits {
    _host: Option<RelaySubscriptionPermit>,
    _tenant: Option<RelaySubscriptionPermit>,
}

#[derive(Debug, Clone, Default)]
pub struct TangleWebSocketSessionOptions {
    peer_ip: Option<IpAddr>,
    resource_limiter: Option<RelayResourceLimiter>,
    tenant_subscription_limits: Option<RelayResourceLimiter>,
    projection: RelayProjectionContext,
    keepalive: Option<TangleWebSocketKeepaliveConfig>,
    write_timeout: Option<Duration>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TangleWebSocketKeepaliveConfig {
    ping_interval: Duration,
    peer_timeout: Duration,
    write_timeout: Duration,
}

impl TangleWebSocketKeepaliveConfig {
    pub fn new(
        ping_interval: Duration,
        peer_timeout: Duration,
        write_timeout: Duration,
    ) -> Result<Self, BaseRelayError> {
        if ping_interval.is_zero() || peer_timeout.is_zero() || write_timeout.is_zero() {
            return Err(BaseRelayError::invalid(
                "websocket keepalive durations must be greater than zero",
            ));
        }
        if ping_interval >= peer_timeout {
            return Err(BaseRelayError::invalid(
                "websocket ping interval must be shorter than peer timeout",
            ));
        }
        if write_timeout > peer_timeout {
            return Err(BaseRelayError::invalid(
                "websocket write timeout must not exceed peer timeout",
            ));
        }
        Ok(Self {
            ping_interval,
            peer_timeout,
            write_timeout,
        })
    }

    pub fn ping_interval(self) -> Duration {
        self.ping_interval
    }

    pub fn peer_timeout(self) -> Duration {
        self.peer_timeout
    }

    pub fn write_timeout(self) -> Duration {
        self.write_timeout
    }
}

impl TangleWebSocketSessionOptions {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_peer_ip(mut self, peer_ip: Option<IpAddr>) -> Self {
        self.peer_ip = peer_ip;
        self
    }

    pub fn with_resource_limiter(mut self, resource_limiter: Option<RelayResourceLimiter>) -> Self {
        self.resource_limiter = resource_limiter;
        self
    }

    pub(crate) fn with_tenant_subscription_limits(mut self, limits: RelayResourceLimiter) -> Self {
        self.tenant_subscription_limits = Some(limits);
        self
    }

    pub fn with_projection_context(mut self, projection: RelayProjectionContext) -> Self {
        self.projection = projection;
        self
    }

    pub fn with_keepalive(mut self, keepalive: Option<TangleWebSocketKeepaliveConfig>) -> Self {
        self.keepalive = keepalive;
        self
    }

    pub(crate) fn with_write_timeout(mut self, write_timeout: Duration) -> Self {
        self.write_timeout = Some(write_timeout);
        self
    }
}

impl TangleWebSocketSession {
    pub fn new(
        limits: TangleRuntimeLimits,
        shutdown: watch::Receiver<bool>,
        runtime: RelayRuntimeHandle,
        auth: BaseAuthState,
        events: TangleEventReceiver,
    ) -> Result<Self, BaseRelayError> {
        Self::new_with_peer(limits, shutdown, runtime, auth, events, None)
    }

    pub fn new_with_peer(
        limits: TangleRuntimeLimits,
        shutdown: watch::Receiver<bool>,
        runtime: RelayRuntimeHandle,
        auth: BaseAuthState,
        events: TangleEventReceiver,
        peer_ip: Option<IpAddr>,
    ) -> Result<Self, BaseRelayError> {
        Self::new_with_peer_and_resources(limits, shutdown, runtime, auth, events, peer_ip, None)
    }

    pub fn new_with_peer_and_resources(
        limits: TangleRuntimeLimits,
        shutdown: watch::Receiver<bool>,
        runtime: RelayRuntimeHandle,
        auth: BaseAuthState,
        events: TangleEventReceiver,
        peer_ip: Option<IpAddr>,
        resource_limiter: Option<RelayResourceLimiter>,
    ) -> Result<Self, BaseRelayError> {
        Self::new_with_options(
            limits,
            shutdown,
            runtime,
            auth,
            events,
            TangleWebSocketSessionOptions::new()
                .with_peer_ip(peer_ip)
                .with_resource_limiter(resource_limiter),
        )
    }

    pub fn new_with_options(
        limits: TangleRuntimeLimits,
        shutdown: watch::Receiver<bool>,
        runtime: RelayRuntimeHandle,
        auth: BaseAuthState,
        events: TangleEventReceiver,
        options: TangleWebSocketSessionOptions,
    ) -> Result<Self, BaseRelayError> {
        let outbound_queue_capacity = limits.outbound_queue_capacity();
        let (sender, receiver) = mpsc::channel(outbound_queue_capacity);
        let subscriptions = LiveSubscriptionSet::new(
            limits.base_relay_limits().max_pending_events(),
            limits.base_relay_limits().max_subscriptions(),
        )?;
        Ok(Self {
            connection_id: NEXT_TANGLE_CONNECTION_ID.fetch_add(1, Ordering::Relaxed),
            peer_ip: options.peer_ip,
            connected_at: Instant::now(),
            outbound: TangleOutboundSender {
                sender,
                capacity: outbound_queue_capacity,
            },
            outbound_receiver: receiver,
            shutdown,
            runtime,
            limits,
            auth,
            subscriptions,
            resource_limiter: options.resource_limiter,
            tenant_subscription_limits: options.tenant_subscription_limits,
            subscription_permits: BTreeMap::new(),
            events,
            projection: options.projection,
            keepalive: options.keepalive,
            write_timeout: options.write_timeout.or_else(|| {
                options
                    .keepalive
                    .map(TangleWebSocketKeepaliveConfig::write_timeout)
            }),
        })
    }

    pub fn connected_at(&self) -> Instant {
        self.connected_at
    }

    pub fn outbound(&self) -> TangleOutboundSender {
        self.outbound.clone()
    }

    pub fn shutdown_requested(&self) -> bool {
        *self.shutdown.borrow()
    }

    #[cfg(test)]
    fn active_subscription_count(&self) -> usize {
        self.subscriptions.active_count()
    }

    pub async fn run(mut self, mut socket: WebSocket) {
        let metrics = self.runtime.metrics();
        metrics.record_session_opened();
        logging::log_websocket_session_opened(self.connection_id, self.peer_ip);
        if !self.issue_auth_challenge() {
            let closed_subscriptions = self.close_all_subscriptions();
            metrics.record_subscriptions_closed(closed_subscriptions);
            metrics.record_session_closed();
            metrics.record_event_bus_receivers(
                metrics.event_bus_receivers_current().saturating_sub(1),
            );
            logging::log_websocket_session_closed(
                self.connection_id,
                self.peer_ip,
                closed_subscriptions,
            );
            return;
        }
        let mut last_peer_activity = Instant::now();
        let mut keepalive_interval = self.keepalive.map(|config| {
            let mut interval = interval_at(
                tokio::time::Instant::now() + config.ping_interval(),
                config.ping_interval(),
            );
            interval.set_missed_tick_behavior(MissedTickBehavior::Delay);
            interval
        });
        loop {
            if self.shutdown_requested() {
                let _ = self
                    .send_socket_message(&mut socket, Message::Close(None))
                    .await;
                break;
            }
            tokio::select! {
                incoming = socket.recv() => {
                    match incoming {
                        Some(Ok(Message::Close(_))) | Some(Err(_)) | None => break,
                        Some(Ok(Message::Ping(payload))) => {
                            last_peer_activity = Instant::now();
                            if !self.send_socket_message(&mut socket, Message::Pong(payload)).await {
                                break;
                            }
                        }
                        Some(Ok(Message::Pong(_))) => {
                            last_peer_activity = Instant::now();
                        }
                        Some(Ok(message)) => {
                            last_peer_activity = Instant::now();
                            match self.handle_incoming_message(message).await {
                                TangleSessionControl::Continue => {}
                                TangleSessionControl::Close(message) => {
                                    let _ = self.send_socket_message(&mut socket, message).await;
                                    break;
                                }
                                TangleSessionControl::Stop => break,
                            }
                        }
                    }
                }
                outgoing = self.outbound_receiver.recv() => {
                    let Some(message) = outgoing else {
                        break;
                    };
                    if !self.send_socket_message(&mut socket, message).await {
                        break;
                    }
                }
                event = self.events.recv() => {
                    match self.handle_event_receive_result(event).await {
                        TangleSessionControl::Continue => {}
                        TangleSessionControl::Close(message) => {
                            let _ = self.send_socket_message(&mut socket, message).await;
                            break;
                        }
                        TangleSessionControl::Stop => break,
                    }
                }
                changed = self.shutdown.changed() => {
                    if changed.is_err() || self.shutdown_requested() {
                        let _ = self.send_socket_message(&mut socket, Message::Close(None)).await;
                        break;
                    }
                }
                _ = keepalive_tick(&mut keepalive_interval) => {
                    let Some(config) = self.keepalive else {
                        continue;
                    };
                    if last_peer_activity.elapsed() >= config.peer_timeout() {
                        let _ = self
                            .send_socket_message(&mut socket, keepalive_timeout_close_message())
                            .await;
                        break;
                    }
                    if !self
                        .send_socket_message(&mut socket, Message::Ping(Vec::new().into()))
                        .await
                    {
                        break;
                    }
                }
            }
        }
        let closed_subscriptions = self.close_all_subscriptions();
        metrics.record_subscriptions_closed(closed_subscriptions);
        metrics.record_session_closed();
        metrics.record_event_bus_receivers(metrics.event_bus_receivers_current().saturating_sub(1));
        logging::log_websocket_session_closed(
            self.connection_id,
            self.peer_ip,
            closed_subscriptions,
        );
    }

    async fn handle_event_receive_result(
        &mut self,
        result: Result<tangle_groups::StoreOffset, TangleEventReceiveError>,
    ) -> TangleSessionControl {
        match result {
            Ok(offset) => self.handle_event_offset(offset).await,
            Err(TangleEventReceiveError::Lagged(skipped)) => {
                self.runtime.metrics().record_event_bus_lagged(skipped);
                TangleSessionControl::Close(event_stream_lag_close_message())
            }
            Err(TangleEventReceiveError::Closed) => TangleSessionControl::Stop,
            Err(TangleEventReceiveError::Empty) => TangleSessionControl::Continue,
        }
    }

    async fn handle_event_offset(
        &mut self,
        offset: tangle_groups::StoreOffset,
    ) -> TangleSessionControl {
        let runtime = self.runtime.clone();
        let auth = self.auth.clone();
        let replies = match runtime
            .fanout_event_offset_with_projection_context(
                offset,
                &mut self.subscriptions,
                &auth,
                &self.projection,
            )
            .await
        {
            Ok(replies) => replies,
            Err(error) => vec![RelayMessage::Notice(error.prefixed_message()).into()],
        };
        for reply in replies {
            if let Err(control) = self.enqueue_relay_message(reply) {
                return control;
            }
        }
        TangleSessionControl::Continue
    }

    async fn handle_incoming_message(&mut self, message: Message) -> TangleSessionControl {
        match message {
            Message::Text(raw) => self.dispatch_text(raw.as_str()).await,
            Message::Binary(_) => self
                .enqueue_relay_message(
                    RelayMessage::Notice("invalid: client message must be a text frame".to_owned())
                        .into(),
                )
                .map(|_| TangleSessionControl::Continue)
                .unwrap_or_else(|control| control),
            Message::Ping(_) | Message::Pong(_) => TangleSessionControl::Continue,
            Message::Close(_) => TangleSessionControl::Stop,
        }
    }

    fn issue_auth_challenge(&mut self) -> bool {
        let message = generate_auth_challenge()
            .and_then(|challenge| {
                self.auth
                    .issue_challenge(challenge, current_unix_timestamp())
            })
            .unwrap_or_else(|error| RelayMessage::Notice(error.prefixed_message()));
        self.send_relay_message(message.into()).is_ok()
    }

    async fn dispatch_text(&mut self, raw: &str) -> TangleSessionControl {
        if raw.len() > self.limits.max_message_length() {
            return self
                .enqueue_relay_message(
                    RelayMessage::Notice(format!(
                        "invalid: client message length exceeds runtime max_message_length {}",
                        self.limits.max_message_length()
                    ))
                    .into(),
                )
                .map(|_| TangleSessionControl::Continue)
                .unwrap_or_else(|control| control);
        }
        let replies = match parse_runtime_client_message(raw) {
            Ok(message) => match self.handle_client_message(message).await {
                Ok(replies) => replies,
                Err(error) => vec![RelayMessage::Notice(error.prefixed_message()).into()],
            },
            Err(error) => vec![RelayMessage::Notice(format!("invalid: {error}")).into()],
        };
        for reply in replies {
            if let Err(control) = self.enqueue_relay_message(reply) {
                return control;
            }
        }
        TangleSessionControl::Continue
    }

    async fn handle_client_message(
        &mut self,
        message: RuntimeClientMessage,
    ) -> Result<Vec<RuntimeRelayMessage>, BaseRelayError> {
        match message {
            RuntimeClientMessage::Req {
                subscription_id,
                filters,
                search_present,
            } => {
                self.handle_req(subscription_id, filters, search_present)
                    .await
            }
            RuntimeClientMessage::Count {
                subscription_id,
                filters,
                search_present,
            } => {
                let context = self.client_rate_limit_context();
                self.runtime
                    .handle_client_message_with_rate_limit_context(
                        RuntimeClientMessage::Count {
                            subscription_id,
                            filters,
                            search_present,
                        },
                        &mut self.auth,
                        context,
                        current_unix_timestamp(),
                    )
                    .await
            }
            RuntimeClientMessage::Close(subscription_id) => {
                let metrics = self.runtime.metrics();
                metrics.record_client_message(TangleClientMessageMetricKind::Close);
                self.limits
                    .base_relay_limits()
                    .validate_subscription_id(&subscription_id)?;
                if self.subscriptions.close(&subscription_id) == CloseResult::Closed {
                    self.subscription_permits.remove(&subscription_id);
                    metrics.record_subscriptions_closed(1);
                }
                Ok(Vec::new())
            }
            message => {
                let context = self.client_rate_limit_context();
                self.runtime
                    .handle_client_message_with_rate_limit_context(
                        message,
                        &mut self.auth,
                        context,
                        current_unix_timestamp(),
                    )
                    .await
            }
        }
    }

    async fn handle_req(
        &mut self,
        subscription_id: SubscriptionId,
        filters: Vec<PocketOwnedFilter>,
        search_present: bool,
    ) -> Result<Vec<RuntimeRelayMessage>, BaseRelayError> {
        let metrics = self.runtime.metrics();
        metrics.record_client_message(TangleClientMessageMetricKind::Req);
        self.limits
            .base_relay_limits()
            .validate_subscription_id(&subscription_id)?;
        self.limits
            .base_relay_limits()
            .validate_pocket_filters(&filters)?;
        if let Some(message) =
            BaseRelay::unsupported_search_present_closed(&subscription_id, search_present)
        {
            return Ok(vec![message.into()]);
        }
        if let Some(message) = self
            .runtime
            .rate_limit_req_pocket(
                &subscription_id,
                &filters,
                &self.auth,
                self.client_rate_limit_context(),
                current_unix_timestamp(),
            )
            .await
        {
            return Ok(vec![message.into()]);
        }
        let should_subscribe = !pocket_filters_are_complete(&filters);
        let already_subscribed = self.subscriptions.contains(&subscription_id);
        if should_subscribe {
            self.subscriptions
                .ensure_can_subscribe(&subscription_id, &filters)?;
        }
        let permits = if should_subscribe && !already_subscribed {
            let host = self
                .resource_limiter
                .as_ref()
                .map(|limits| limits.try_open_subscriptions(1))
                .transpose()?;
            let tenant = self
                .tenant_subscription_limits
                .as_ref()
                .map(|limits| limits.try_open_subscriptions(1))
                .transpose()?;
            Some(SubscriptionPermits {
                _host: host,
                _tenant: tenant,
            })
        } else {
            None
        };
        let report = self
            .runtime
            .query_req_with_auth_report_with_projection_context(
                subscription_id.clone(),
                filters.clone(),
                search_present,
                &self.auth,
                &self.projection,
            )
            .await?;
        let closes_subscription = report.group_read_denied();
        let replies = report.into_messages();
        if closes_subscription || !should_subscribe {
            if self.subscriptions.close(&subscription_id) == CloseResult::Closed {
                self.subscription_permits.remove(&subscription_id);
                metrics.record_subscriptions_closed(1);
            }
        } else {
            self.subscriptions
                .subscribe(subscription_id.clone(), filters)?;
            if let Some(permit) = permits {
                self.subscription_permits
                    .insert(subscription_id.clone(), permit);
            }
            if !already_subscribed {
                metrics.record_subscription_opened();
                logging::log_subscription_opened(self.connection_id);
            }
        }
        Ok(replies)
    }

    fn close_all_subscriptions(&mut self) -> usize {
        let closed = self.subscriptions.close_all();
        self.subscription_permits.clear();
        closed
    }

    fn client_rate_limit_context(&self) -> TangleClientRateLimitContext {
        TangleClientRateLimitContext::new(self.peer_ip, Some(self.connection_id))
    }

    fn send_relay_message(&self, message: RuntimeRelayMessage) -> Result<(), TangleSessionControl> {
        let text = self
            .runtime
            .sanitize_public_message(message)
            .encode()
            .map_err(|_| TangleSessionControl::Close(outbound_encode_close_message()))?;
        self.outbound
            .try_send(Message::Text(text.into()))
            .map_err(|error| self.outbound_queue_error_control(error))
    }

    fn enqueue_relay_message(
        &self,
        message: RuntimeRelayMessage,
    ) -> Result<(), TangleSessionControl> {
        self.send_relay_message(message)
    }

    fn outbound_queue_error_control(
        &self,
        error: TangleOutboundQueueError,
    ) -> TangleSessionControl {
        match error {
            TangleOutboundQueueError::Full => {
                self.runtime.metrics().record_outbound_queue_full_close();
                TangleSessionControl::Close(outbound_queue_full_close_message())
            }
            TangleOutboundQueueError::Closed => TangleSessionControl::Stop,
        }
    }

    async fn send_socket_message(&self, socket: &mut WebSocket, message: Message) -> bool {
        match self.write_timeout {
            Some(write_timeout) => timeout(write_timeout, socket.send(message))
                .await
                .is_ok_and(|result| result.is_ok()),
            None => socket.send(message).await.is_ok(),
        }
    }
}

async fn keepalive_tick(interval: &mut Option<tokio::time::Interval>) {
    match interval {
        Some(interval) => {
            interval.tick().await;
        }
        None => pending::<()>().await,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum TangleSessionControl {
    Continue,
    Close(Message),
    Stop,
}

fn event_stream_lag_close_message() -> Message {
    Message::Close(Some(CloseFrame {
        code: 1008,
        reason: Utf8Bytes::from_static("event stream lagged; reconnect required"),
    }))
}

fn outbound_queue_full_close_message() -> Message {
    Message::Close(Some(CloseFrame {
        code: 1013,
        reason: Utf8Bytes::from_static("outbound queue full; reconnect required"),
    }))
}

fn outbound_encode_close_message() -> Message {
    Message::Close(Some(CloseFrame {
        code: 1011,
        reason: Utf8Bytes::from_static("outbound relay message encode failed"),
    }))
}

fn keepalive_timeout_close_message() -> Message {
    Message::Close(Some(CloseFrame {
        code: 1001,
        reason: Utf8Bytes::from_static("websocket peer timeout"),
    }))
}

#[derive(Debug, Clone)]
pub struct TangleOutboundSender {
    sender: mpsc::Sender<Message>,
    capacity: usize,
}

impl TangleOutboundSender {
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    pub fn try_send(&self, message: Message) -> Result<(), TangleOutboundQueueError> {
        self.sender.try_send(message).map_err(Into::into)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TangleOutboundQueueError {
    Full,
    Closed,
}

impl From<mpsc::error::TrySendError<Message>> for TangleOutboundQueueError {
    fn from(error: mpsc::error::TrySendError<Message>) -> Self {
        match error {
            mpsc::error::TrySendError::Full(_) => Self::Full,
            mpsc::error::TrySendError::Closed(_) => Self::Closed,
        }
    }
}

fn current_unix_timestamp() -> UnixTimestamp {
    UnixTimestamp::new(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_secs())
            .unwrap_or(0),
    )
}

fn pocket_filters_are_complete(filters: &[PocketOwnedFilter]) -> bool {
    !filters.is_empty() && filters.iter().all(|filter| filter.completes())
}

#[cfg(test)]
impl TangleWebSocketSession {
    async fn handle_protocol_client_message_for_test(
        &mut self,
        message: tangle_protocol::ClientMessage,
    ) -> Result<Vec<RelayMessage>, BaseRelayError> {
        let messages = self
            .handle_client_message(protocol_client_message_to_runtime_for_session_test(
                message,
            )?)
            .await?;
        crate::relay::outbound::protocol_messages_for_test(messages)
    }
}

#[cfg(test)]
fn protocol_client_message_to_runtime_for_session_test(
    message: tangle_protocol::ClientMessage,
) -> Result<RuntimeClientMessage, BaseRelayError> {
    match message {
        tangle_protocol::ClientMessage::Event(event) => Ok(RuntimeClientMessage::Event(
            crate::pocket_conversion::tangle_event_to_pocket(&event)?,
        )),
        tangle_protocol::ClientMessage::Req {
            subscription_id,
            filters,
        } => Ok(RuntimeClientMessage::Req {
            subscription_id,
            search_present: filters.iter().any(|filter| filter.search().is_some()),
            filters: filters
                .iter()
                .map(crate::pocket_conversion::tangle_filter_to_pocket)
                .collect::<Result<Vec<_>, _>>()?,
        }),
        tangle_protocol::ClientMessage::Count {
            subscription_id,
            filters,
        } => Ok(RuntimeClientMessage::Count {
            subscription_id,
            search_present: filters.iter().any(|filter| filter.search().is_some()),
            filters: filters
                .iter()
                .map(crate::pocket_conversion::tangle_filter_to_pocket)
                .collect::<Result<Vec<_>, _>>()?,
        }),
        tangle_protocol::ClientMessage::Close(subscription_id) => {
            Ok(RuntimeClientMessage::Close(subscription_id))
        }
        tangle_protocol::ClientMessage::Auth(event) => Ok(RuntimeClientMessage::Auth(
            crate::pocket_conversion::tangle_event_to_pocket(&event)?,
        )),
        tangle_protocol::ClientMessage::NegOpen {
            subscription_id,
            filter,
            message,
        } => Ok(RuntimeClientMessage::NegOpen {
            subscription_id,
            filter: crate::pocket_conversion::tangle_filter_to_pocket(&filter)?,
            message,
        }),
        tangle_protocol::ClientMessage::NegMsg {
            subscription_id,
            message,
        } => Ok(RuntimeClientMessage::NegMsg {
            subscription_id,
            message,
        }),
        tangle_protocol::ClientMessage::NegClose(subscription_id) => {
            Ok(RuntimeClientMessage::NegClose(subscription_id))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        TangleOutboundQueueError, TangleSessionControl, TangleWebSocketKeepaliveConfig,
        TangleWebSocketSession, current_unix_timestamp, event_stream_lag_close_message,
        keepalive_timeout_close_message, outbound_queue_full_close_message,
    };
    use crate::{
        config::BaseRelayRuntimeConfig,
        errors::BaseRelayError,
        event_bus::TangleEventReceiver,
        rate_limits::{TangleRateLimitKey, TangleRateLimitScope},
        relay::core::{BaseRelayLimitSettings, BaseRelayLimits},
        runtime::{RelayRuntime, RelayRuntimeHandle, TangleRuntimeLimits, TangleShutdownSignal},
    };
    use axum::extract::ws::Message;
    use serde_json::json;
    use std::{
        path::{Path, PathBuf},
        time::Duration,
    };
    use tangle_crypto::RelaySigner;
    use tangle_groups::{KIND_GROUP_CREATE_GROUP, StoreOffset};
    use tangle_protocol::{
        ClientMessage, Event, EventId, Filter, Kind, PublicKeyHex, RelayMessage, SignatureHex,
        SubscriptionId, Tag, UnixTimestamp, UnsignedEvent, event_to_value, filter_from_value,
    };
    use tangle_store_pocket::{
        PocketEvent, PocketKind, PocketOwnedEvent, PocketOwnedTags, PocketTime,
    };
    use tangle_test_support::FixtureKey;

    #[test]
    fn websocket_session_records_connection_time() {
        let before = std::time::Instant::now();
        let shutdown = TangleShutdownSignal::new();
        let (runtime, auth, events) = session_runtime("records-connection-time");
        let session = TangleWebSocketSession::new(
            session_limits(8),
            shutdown.subscribe(),
            runtime,
            auth,
            events,
        )
        .expect("session");

        assert!(session.connected_at() >= before);
    }

    #[test]
    fn websocket_keepalive_config_is_bounded_and_explicit() {
        let config = TangleWebSocketKeepaliveConfig::new(
            Duration::from_secs(30),
            Duration::from_secs(90),
            Duration::from_secs(5),
        )
        .expect("keepalive");
        assert_eq!(config.ping_interval(), Duration::from_secs(30));
        assert_eq!(config.peer_timeout(), Duration::from_secs(90));
        assert_eq!(config.write_timeout(), Duration::from_secs(5));
        assert!(
            TangleWebSocketKeepaliveConfig::new(
                Duration::ZERO,
                Duration::from_secs(90),
                Duration::from_secs(5),
            )
            .is_err()
        );
        assert!(
            TangleWebSocketKeepaliveConfig::new(
                Duration::from_secs(90),
                Duration::from_secs(90),
                Duration::from_secs(5),
            )
            .is_err()
        );
        assert!(
            TangleWebSocketKeepaliveConfig::new(
                Duration::from_secs(30),
                Duration::from_secs(90),
                Duration::from_secs(91),
            )
            .is_err()
        );
        let Message::Close(Some(frame)) = keepalive_timeout_close_message() else {
            panic!("keepalive close frame")
        };
        assert_eq!(frame.code, 1001);
        assert_eq!(frame.reason, "websocket peer timeout");
    }

    #[test]
    fn websocket_session_limit_config_rejects_zero_outbound_capacity() {
        assert!(session_limits_result(0).is_err());
    }

    #[test]
    fn websocket_session_observes_shutdown_request() {
        let shutdown = TangleShutdownSignal::new();
        let (runtime, auth, events) = session_runtime("observes-shutdown");
        let session = TangleWebSocketSession::new(
            session_limits(8),
            shutdown.subscribe(),
            runtime,
            auth,
            events,
        )
        .expect("session");

        assert!(!session.shutdown_requested());

        shutdown.request_shutdown();

        assert!(session.shutdown_requested());
    }

    #[tokio::test]
    async fn websocket_session_rejects_overlong_text_before_parsing() {
        let shutdown = TangleShutdownSignal::new();
        let (runtime, auth, events) = session_runtime("overlong-text");
        let mut session = TangleWebSocketSession::new(
            session_limits_with_message_length(8, 8),
            shutdown.subscribe(),
            runtime,
            auth,
            events,
        )
        .expect("session");

        assert_eq!(
            session.dispatch_text("123456789").await,
            TangleSessionControl::Continue
        );
        let message = session.outbound_receiver.try_recv().expect("notice");
        let Message::Text(text) = message else {
            panic!("expected text notice")
        };
        assert_eq!(
            text.as_str(),
            "[\"NOTICE\",\"invalid: client message length exceeds runtime max_message_length 8\"]"
        );
    }

    #[tokio::test]
    async fn websocket_session_preserves_chorus_malformed_message_parity() {
        let shutdown = TangleShutdownSignal::new();
        let (runtime, auth, events) = session_runtime("chorus-malformed-parity");
        let mut session = TangleWebSocketSession::new(
            session_limits(16),
            shutdown.subscribe(),
            runtime,
            auth,
            events,
        )
        .expect("session");
        let event = tangle_v2_event(FixtureKey::Member, 1_714_124_433, 1, Vec::new(), "parity")
            .expect("event");
        for (raw, expected) in [
            ("{", None),
            (
                "[\"NOTICE\",\"client\"]",
                Some("[\"NOTICE\",\"invalid: client message command `NOTICE` is unsupported\"]"),
            ),
            (
                "[\"NEG-OPEN\",\"sub\",{}]",
                Some(
                    "[\"NOTICE\",\"invalid: NEG-OPEN client message must contain a subscription id, filter, and message\"]",
                ),
            ),
            (
                "[\"REQ\"]",
                Some(
                    "[\"NOTICE\",\"invalid: REQ client message must contain a subscription id and filters\"]",
                ),
            ),
            (
                "[\"CLOSE\",1]",
                Some("[\"NOTICE\",\"invalid: CLOSE subscription id must be a string\"]"),
            ),
        ] {
            assert_eq!(
                session.dispatch_text(raw).await,
                TangleSessionControl::Continue
            );
            let text = take_outbound_text(&mut session);
            if let Some(expected) = expected {
                assert_eq!(text, expected);
            } else {
                assert!(text.starts_with("[\"NOTICE\",\"invalid: client message JSON is invalid:"));
            }
        }

        assert_eq!(
            session
                .dispatch_text("[\"REQ\",\"sub-search\",{\"search\":\"carrots\"}]")
                .await,
            TangleSessionControl::Continue
        );
        assert_eq!(
            take_outbound_text(&mut session),
            "[\"CLOSED\",\"sub-search\",\"unsupported: search filters are not supported\"]"
        );

        assert_eq!(
            session
                .dispatch_text(&json!(["EVENT", event_to_value(&event)]).to_string())
                .await,
            TangleSessionControl::Continue
        );
        assert_eq!(
            take_outbound_text(&mut session),
            format!("[\"OK\",\"{}\",true,\"\"]", event.id().as_str())
        );
    }

    #[tokio::test]
    async fn websocket_session_returns_disabled_negentropy_errors() {
        let shutdown = TangleShutdownSignal::new();
        let (runtime, auth, events) = session_runtime("disabled-negentropy");
        let mut session = TangleWebSocketSession::new(
            session_limits(16),
            shutdown.subscribe(),
            runtime,
            auth,
            events,
        )
        .expect("session");

        assert_eq!(
            session
                .dispatch_text("[\"NEG-OPEN\",\"neg-sub\",{\"kinds\":[1]},\"00\"]")
                .await,
            TangleSessionControl::Continue
        );
        assert_eq!(
            take_outbound_text(&mut session),
            "[\"NEG-ERR\",\"neg-sub\",\"blocked: Negentropy sync is disabled\"]"
        );
        assert_eq!(
            session
                .dispatch_text("[\"NEG-MSG\",\"neg-sub\",\"\"]")
                .await,
            TangleSessionControl::Continue
        );
        assert_eq!(
            take_outbound_text(&mut session),
            "[\"NEG-ERR\",\"neg-sub\",\"blocked: Negentropy sync is disabled\"]"
        );
        assert_eq!(
            session.dispatch_text("[\"NEG-CLOSE\",\"neg-sub\"]").await,
            TangleSessionControl::Continue
        );
        assert!(session.outbound_receiver.try_recv().is_err());
    }

    #[tokio::test]
    async fn websocket_session_disabled_negentropy_privacy_response_omits_filter_material() {
        let shutdown = TangleShutdownSignal::new();
        let (runtime, auth, events) = session_runtime("disabled-negentropy-privacy");
        let mut session = TangleWebSocketSession::new(
            session_limits(16),
            shutdown.subscribe(),
            runtime,
            auth,
            events,
        )
        .expect("session");
        let hidden_event_id = "a".repeat(64);
        let private_group_id = "private-group-alpha";
        let raw = json!([
            "NEG-OPEN",
            "neg-private",
            {"ids": [hidden_event_id], "#h": [private_group_id]},
            "00"
        ])
        .to_string();

        assert_eq!(
            session.dispatch_text(&raw).await,
            TangleSessionControl::Continue
        );
        let text = take_outbound_text(&mut session);

        assert_eq!(
            text,
            "[\"NEG-ERR\",\"neg-private\",\"blocked: Negentropy sync is disabled\"]"
        );
        assert!(!text.contains(private_group_id));
        assert!(!text.contains(&hidden_event_id));
        assert!(!text.contains("inventory"));
        assert!(!text.contains("#h"));
    }

    #[tokio::test]
    async fn websocket_session_scopes_subscriptions_per_connection() {
        let shutdown = TangleShutdownSignal::new();
        let root = temp_root("connection-scope");
        let _ = std::fs::remove_dir_all(&root);
        let runtime =
            RelayRuntimeHandle::new(RelayRuntime::open(runtime_config(&root)).expect("runtime"));
        let metrics = runtime.metrics();
        let auth_a = runtime.auth_state().await.expect("auth a");
        let auth_b = runtime.auth_state().await.expect("auth b");
        let events_a = runtime.subscribe_events().await;
        let events_b = runtime.subscribe_events().await;
        let mut first = TangleWebSocketSession::new(
            session_limits(8),
            shutdown.subscribe(),
            runtime.clone(),
            auth_a,
            events_a,
        )
        .expect("first");
        let mut second = TangleWebSocketSession::new(
            session_limits(8),
            shutdown.subscribe(),
            runtime.clone(),
            auth_b,
            events_b,
        )
        .expect("second");
        let subscription_id = SubscriptionId::new("shared").expect("subscription");

        assert_eq!(
            first
                .handle_protocol_client_message_for_test(req(subscription_id.clone()))
                .await
                .expect("first req"),
            vec![RelayMessage::Eose(subscription_id.clone())]
        );
        assert_eq!(
            second
                .handle_protocol_client_message_for_test(req(subscription_id.clone()))
                .await
                .expect("second req"),
            vec![RelayMessage::Eose(subscription_id.clone())]
        );
        assert_eq!(first.active_subscription_count(), 1);
        assert_eq!(second.active_subscription_count(), 1);

        assert_eq!(
            first
                .handle_protocol_client_message_for_test(ClientMessage::Close(
                    subscription_id.clone()
                ))
                .await
                .expect("close first"),
            Vec::<RelayMessage>::new()
        );
        assert_eq!(first.active_subscription_count(), 0);
        assert_eq!(second.active_subscription_count(), 1);

        assert_eq!(
            second
                .handle_protocol_client_message_for_test(req(subscription_id.clone()))
                .await
                .expect("replace second"),
            vec![RelayMessage::Eose(subscription_id.clone())]
        );
        assert_eq!(first.active_subscription_count(), 0);
        assert_eq!(second.active_subscription_count(), 1);

        assert_eq!(
            second
                .handle_protocol_client_message_for_test(ClientMessage::Close(subscription_id))
                .await
                .expect("close second"),
            Vec::<RelayMessage>::new()
        );
        assert_eq!(second.active_subscription_count(), 0);
        let snapshot = metrics.snapshot();
        assert_eq!(snapshot.client_messages(), 5);
        assert_eq!(snapshot.req_messages(), 3);
        assert_eq!(snapshot.close_messages(), 2);
        assert_eq!(snapshot.active_subscriptions(), 0);
        assert_eq!(snapshot.opened_subscriptions(), 2);
        assert_eq!(snapshot.closed_subscriptions(), 2);

        let _ = std::fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn websocket_session_live_fanout_uses_current_auth() {
        let shutdown = TangleShutdownSignal::new();
        let root = temp_root("current-auth-live");
        let _ = std::fs::remove_dir_all(&root);
        let runtime = RelayRuntimeHandle::new(
            RelayRuntime::open(runtime_config_with_groups(&root)).expect("runtime"),
        );
        let mut owner_auth = runtime.auth_state().await.expect("owner auth");
        owner_auth
            .issue_challenge("owner-live", UnixTimestamp::new(100))
            .expect("owner challenge");
        let owner_auth_event =
            tangle_v2_auth_event(FixtureKey::Owner, "owner-live", 120).expect("owner auth event");
        assert_eq!(
            runtime
                .handle_protocol_client_message_for_test(
                    ClientMessage::Auth(owner_auth_event.clone()),
                    &mut owner_auth,
                    UnixTimestamp::new(120)
                )
                .await
                .expect("owner auth"),
            vec![RelayMessage::Ok {
                event_id: owner_auth_event.id().clone(),
                accepted: true,
                message: String::new()
            }]
        );
        let create = tangle_v2_group_create_event(FixtureKey::Owner, "LiveFarm", 121, &["private"])
            .expect("create");
        assert_eq!(
            runtime
                .handle_protocol_client_message_for_test(
                    ClientMessage::Event(create.clone()),
                    &mut owner_auth,
                    UnixTimestamp::new(121)
                )
                .await
                .expect("create"),
            vec![RelayMessage::Ok {
                event_id: create.id().clone(),
                accepted: true,
                message: String::new()
            }]
        );
        let session_auth = runtime.auth_state().await.expect("session auth");
        let events = runtime.subscribe_events().await;
        let mut session = TangleWebSocketSession::new(
            session_limits(8),
            shutdown.subscribe(),
            runtime.clone(),
            session_auth,
            events,
        )
        .expect("session");
        let subscription_id = SubscriptionId::new("current-auth-live").expect("subscription");

        assert_eq!(
            session
                .handle_protocol_client_message_for_test(ClientMessage::Req {
                    subscription_id: subscription_id.clone(),
                    filters: vec![
                        filter_from_value(&json!({"kinds":[1], "#h":["LiveFarm"]}))
                            .expect("filter")
                    ],
                })
                .await
                .expect("req"),
            vec![RelayMessage::Eose(subscription_id.clone())]
        );
        assert_eq!(session.active_subscription_count(), 1);
        let before_auth =
            tangle_v2_group_event(FixtureKey::Owner, "LiveFarm", 122, 1, "before auth")
                .expect("before auth");
        let before_auth_id = before_auth.id().clone();
        assert_eq!(
            runtime
                .handle_protocol_client_message_for_test(
                    ClientMessage::Event(before_auth),
                    &mut owner_auth,
                    UnixTimestamp::new(122)
                )
                .await
                .expect("before event"),
            vec![RelayMessage::Ok {
                event_id: before_auth_id,
                accepted: true,
                message: String::new()
            }]
        );
        let offset = session.events.recv().await;
        assert_eq!(
            session.handle_event_receive_result(offset).await,
            TangleSessionControl::Continue
        );
        assert!(session.outbound_receiver.try_recv().is_err());

        let session_now = current_unix_timestamp();
        session
            .auth
            .issue_challenge("session-live", session_now)
            .expect("session challenge");
        let session_auth_event =
            tangle_v2_auth_event(FixtureKey::Owner, "session-live", session_now.as_u64())
                .expect("auth event");
        assert_eq!(
            session
                .handle_protocol_client_message_for_test(ClientMessage::Auth(
                    session_auth_event.clone()
                ))
                .await
                .expect("session auth"),
            vec![RelayMessage::Ok {
                event_id: session_auth_event.id().clone(),
                accepted: true,
                message: String::new()
            }]
        );
        let after_auth = tangle_v2_group_event(FixtureKey::Owner, "LiveFarm", 132, 1, "after auth")
            .expect("after auth");
        assert_eq!(
            runtime
                .handle_protocol_client_message_for_test(
                    ClientMessage::Event(after_auth.clone()),
                    &mut owner_auth,
                    UnixTimestamp::new(132)
                )
                .await
                .expect("after event"),
            vec![RelayMessage::Ok {
                event_id: after_auth.id().clone(),
                accepted: true,
                message: String::new()
            }]
        );
        let offset = session.events.recv().await;
        assert_eq!(
            session.handle_event_receive_result(offset).await,
            TangleSessionControl::Continue
        );
        assert_relay_message_text(
            &take_outbound_text(&mut session),
            RelayMessage::Event {
                subscription_id,
                event: after_auth,
            },
        );

        let _ = std::fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn websocket_session_complete_and_failed_reqs_do_not_subscribe() {
        let shutdown = TangleShutdownSignal::new();
        let root = temp_root("complete-req-lifecycle");
        let _ = std::fs::remove_dir_all(&root);
        let runtime =
            RelayRuntimeHandle::new(RelayRuntime::open(runtime_config(&root)).expect("runtime"));
        let mut auth = runtime.auth_state().await.expect("auth");
        let events = runtime.subscribe_events().await;
        let mut session = TangleWebSocketSession::new(
            session_limits(8),
            shutdown.subscribe(),
            runtime.clone(),
            runtime.auth_state().await.expect("session auth"),
            events,
        )
        .expect("session");
        let event = tangle_v2_event(FixtureKey::Member, 1_714_124_433, 1, Vec::new(), "complete")
            .expect("event");

        assert_eq!(
            runtime
                .handle_protocol_client_message_for_test(
                    ClientMessage::Event(event.clone()),
                    &mut auth,
                    UnixTimestamp::new(1_714_124_433)
                )
                .await
                .expect("event"),
            vec![RelayMessage::Ok {
                event_id: event.id().clone(),
                accepted: true,
                message: String::new()
            }]
        );
        let exact_id = SubscriptionId::new("exact-id").expect("subscription");
        assert_eq!(
            session
                .handle_protocol_client_message_for_test(ClientMessage::Req {
                    subscription_id: exact_id.clone(),
                    filters: vec![
                        filter_from_value(&json!({"ids":[event.id().as_str()]}))
                            .expect("exact filter")
                    ],
                })
                .await
                .expect("exact req"),
            vec![
                RelayMessage::Event {
                    subscription_id: exact_id.clone(),
                    event: event.clone()
                },
                RelayMessage::Eose(exact_id)
            ]
        );
        assert_eq!(session.active_subscription_count(), 0);

        let open = SubscriptionId::new("open").expect("subscription");
        assert_eq!(
            session
                .handle_protocol_client_message_for_test(ClientMessage::Req {
                    subscription_id: open.clone(),
                    filters: vec![filter_from_value(&json!({"kinds":[1]})).expect("open filter")],
                })
                .await
                .expect("open req"),
            vec![
                RelayMessage::Event {
                    subscription_id: open.clone(),
                    event
                },
                RelayMessage::Eose(open.clone())
            ]
        );
        assert_eq!(session.active_subscription_count(), 1);

        let search = SubscriptionId::new("search").expect("subscription");
        assert_eq!(
            session
                .handle_protocol_client_message_for_test(ClientMessage::Req {
                    subscription_id: search.clone(),
                    filters: vec![
                        filter_from_value(&json!({"search":"carrots"})).expect("search filter")
                    ],
                })
                .await
                .expect("search req"),
            vec![RelayMessage::Closed {
                subscription_id: search,
                message: "unsupported: search filters are not supported".to_owned()
            }]
        );
        assert_eq!(session.active_subscription_count(), 1);

        let invalid = SubscriptionId::new("invalid").expect("subscription");
        let invalid_result = session
            .handle_protocol_client_message_for_test(ClientMessage::Req {
                subscription_id: invalid,
                filters: vec![Filter::empty(); 11],
            })
            .await;
        assert!(invalid_result.is_err());
        assert_eq!(session.active_subscription_count(), 1);

        let _ = std::fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn websocket_session_redacted_initial_req_closes_without_live_subscription() {
        let shutdown = TangleShutdownSignal::new();
        let root = temp_root("redacted-req-close");
        let _ = std::fs::remove_dir_all(&root);
        let runtime = RelayRuntimeHandle::new(
            RelayRuntime::open(runtime_config_with_groups(&root)).expect("runtime"),
        );
        let mut owner_auth = runtime.auth_state().await.expect("owner auth");
        owner_auth
            .issue_challenge("owner-redacted", UnixTimestamp::new(100))
            .expect("owner challenge");
        let owner_auth_event = tangle_v2_auth_event(FixtureKey::Owner, "owner-redacted", 120)
            .expect("owner auth event");
        assert_eq!(
            runtime
                .handle_protocol_client_message_for_test(
                    ClientMessage::Auth(owner_auth_event.clone()),
                    &mut owner_auth,
                    UnixTimestamp::new(120)
                )
                .await
                .expect("owner auth"),
            vec![RelayMessage::Ok {
                event_id: owner_auth_event.id().clone(),
                accepted: true,
                message: String::new()
            }]
        );
        let create =
            tangle_v2_group_create_event(FixtureKey::Owner, "RedactedFarm", 121, &["private"])
                .expect("create");
        assert_eq!(
            runtime
                .handle_protocol_client_message_for_test(
                    ClientMessage::Event(create.clone()),
                    &mut owner_auth,
                    UnixTimestamp::new(121)
                )
                .await
                .expect("create"),
            vec![RelayMessage::Ok {
                event_id: create.id().clone(),
                accepted: true,
                message: String::new()
            }]
        );
        let public_event =
            tangle_v2_event(FixtureKey::Member, 1_714_124_433, 1, Vec::new(), "public")
                .expect("public");
        assert_eq!(
            runtime
                .handle_protocol_client_message_for_test(
                    ClientMessage::Event(public_event.clone()),
                    &mut owner_auth,
                    UnixTimestamp::new(122)
                )
                .await
                .expect("public event"),
            vec![RelayMessage::Ok {
                event_id: public_event.id().clone(),
                accepted: true,
                message: String::new()
            }]
        );
        let private_event =
            tangle_v2_group_event(FixtureKey::Owner, "RedactedFarm", 123, 1, "private")
                .expect("private");
        assert_eq!(
            runtime
                .handle_protocol_client_message_for_test(
                    ClientMessage::Event(private_event.clone()),
                    &mut owner_auth,
                    UnixTimestamp::new(123)
                )
                .await
                .expect("private event"),
            vec![RelayMessage::Ok {
                event_id: private_event.id().clone(),
                accepted: true,
                message: String::new()
            }]
        );

        let events = runtime.subscribe_events().await;
        let mut session = TangleWebSocketSession::new(
            session_limits(8),
            shutdown.subscribe(),
            runtime.clone(),
            runtime.auth_state().await.expect("session auth"),
            events,
        )
        .expect("session");
        let subscription_id = SubscriptionId::new("redacted-req").expect("subscription");
        assert_eq!(
            session
                .handle_protocol_client_message_for_test(ClientMessage::Req {
                    subscription_id: subscription_id.clone(),
                    filters: vec![filter_from_value(&json!({"kinds":[1]})).expect("filter")],
                })
                .await
                .expect("redacted req"),
            vec![
                RelayMessage::Event {
                    subscription_id: subscription_id.clone(),
                    event: public_event
                },
                RelayMessage::Closed {
                    subscription_id,
                    message: "auth-required: authentication required to read group events"
                        .to_owned()
                }
            ]
        );
        assert_eq!(session.active_subscription_count(), 0);

        let _ = std::fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn host_and_tenant_permits_are_reserved_before_queries_and_released_on_close() {
        use super::TangleWebSocketSessionOptions;
        use crate::resource_limits::RelayResourceLimiter;
        let root = temp_root("tenant-subscription-cap");
        let runtime =
            RelayRuntimeHandle::new(RelayRuntime::open(runtime_config(&root)).expect("relay"));
        let signal = TangleShutdownSignal::new();
        let host = RelayResourceLimiter::new(2, 2);
        let tenant = RelayResourceLimiter::for_tenant(1);
        let options = TangleWebSocketSessionOptions::new()
            .with_resource_limiter(Some(host.clone()))
            .with_tenant_subscription_limits(tenant.clone());
        let mut sessions = Vec::new();
        for _ in 0..2 {
            sessions.push(
                TangleWebSocketSession::new_with_options(
                    session_limits(8),
                    signal.subscribe(),
                    runtime.clone(),
                    runtime.auth_state().await.expect("auth"),
                    runtime.subscribe_events().await,
                    options.clone(),
                )
                .expect("session"),
            );
        }
        let req = || ClientMessage::Req {
            subscription_id: SubscriptionId::new("live").expect("id"),
            filters: vec![filter_from_value(&json!({"kinds":[1]})).expect("filter")],
        };
        sessions[0]
            .handle_protocol_client_message_for_test(req())
            .await
            .expect("open");
        sessions[0]
            .handle_protocol_client_message_for_test(req())
            .await
            .expect("replace existing");
        let queries = runtime.metrics().query_latency_count();
        let error = sessions[1]
            .handle_protocol_client_message_for_test(req())
            .await
            .expect_err("tenant cap");
        assert_eq!(error.message(), "tenant total subscription limit exceeded");
        assert_eq!(runtime.metrics().query_latency_count(), queries);
        assert_eq!(host.active_subscriptions(), 1);
        assert_eq!(tenant.active_subscriptions(), 1);

        sessions[0]
            .handle_protocol_client_message_for_test(ClientMessage::Close(
                SubscriptionId::new("live").expect("id"),
            ))
            .await
            .expect("close");
        sessions[1]
            .handle_protocol_client_message_for_test(req())
            .await
            .expect("reuse released capacity");
        drop(sessions);
        assert_eq!(host.active_subscriptions(), 0);
        assert_eq!(tenant.active_subscriptions(), 0);
        drop(runtime);
        std::fs::remove_dir_all(root).expect("remove store");
    }

    #[tokio::test]
    async fn websocket_session_preserves_chorus_close_scope_parity() {
        let shutdown = TangleShutdownSignal::new();
        let root = temp_root("chorus-close-scope-parity");
        let _ = std::fs::remove_dir_all(&root);
        let runtime =
            RelayRuntimeHandle::new(RelayRuntime::open(runtime_config(&root)).expect("runtime"));
        let metrics = runtime.metrics();
        let auth_a = runtime.auth_state().await.expect("auth a");
        let auth_b = runtime.auth_state().await.expect("auth b");
        let events_a = runtime.subscribe_events().await;
        let events_b = runtime.subscribe_events().await;
        let mut first = TangleWebSocketSession::new(
            session_limits(8),
            shutdown.subscribe(),
            runtime.clone(),
            auth_a,
            events_a,
        )
        .expect("first");
        let mut second = TangleWebSocketSession::new(
            session_limits(8),
            shutdown.subscribe(),
            runtime,
            auth_b,
            events_b,
        )
        .expect("second");
        let subscription_id = SubscriptionId::new("shared-close").expect("subscription");
        let req_text = json!(["REQ", subscription_id.as_str(), {"kinds":[1]}]).to_string();

        assert_eq!(
            first.dispatch_text(&req_text).await,
            TangleSessionControl::Continue
        );
        assert_eq!(
            take_outbound_text(&mut first),
            RelayMessage::Eose(subscription_id.clone()).encode()
        );
        assert_eq!(
            second.dispatch_text(&req_text).await,
            TangleSessionControl::Continue
        );
        assert_eq!(
            take_outbound_text(&mut second),
            RelayMessage::Eose(subscription_id.clone()).encode()
        );
        assert_eq!(first.active_subscription_count(), 1);
        assert_eq!(second.active_subscription_count(), 1);

        let close_text = json!(["CLOSE", subscription_id.as_str()]).to_string();
        assert_eq!(
            first.dispatch_text(&close_text).await,
            TangleSessionControl::Continue
        );
        assert!(first.outbound_receiver.try_recv().is_err());
        assert_eq!(
            first.dispatch_text(&close_text).await,
            TangleSessionControl::Continue
        );
        assert!(first.outbound_receiver.try_recv().is_err());
        assert_eq!(first.active_subscription_count(), 0);
        assert_eq!(second.active_subscription_count(), 1);

        let event = tangle_v2_event(
            FixtureKey::Member,
            1_714_124_433,
            1,
            Vec::new(),
            "close scope parity",
        )
        .expect("event");
        assert_eq!(
            first
                .dispatch_text(&json!(["EVENT", event_to_value(&event)]).to_string())
                .await,
            TangleSessionControl::Continue
        );
        assert_eq!(
            take_outbound_text(&mut first),
            RelayMessage::Ok {
                event_id: event.id().clone(),
                accepted: true,
                message: String::new()
            }
            .encode()
        );

        let first_offset = first.events.recv().await;
        let second_offset = second.events.recv().await;
        assert_eq!(
            first.handle_event_receive_result(first_offset).await,
            TangleSessionControl::Continue
        );
        assert!(first.outbound_receiver.try_recv().is_err());
        assert_eq!(
            second.handle_event_receive_result(second_offset).await,
            TangleSessionControl::Continue
        );
        assert_relay_message_text(
            &take_outbound_text(&mut second),
            RelayMessage::Event {
                subscription_id: subscription_id.clone(),
                event,
            },
        );
        let snapshot = metrics.snapshot();
        assert_eq!(snapshot.client_messages(), 5);
        assert_eq!(snapshot.event_messages(), 1);
        assert_eq!(snapshot.req_messages(), 2);
        assert_eq!(snapshot.close_messages(), 2);
        assert_eq!(snapshot.opened_subscriptions(), 2);
        assert_eq!(snapshot.closed_subscriptions(), 1);

        let _ = std::fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn websocket_session_rate_limited_req_does_not_subscribe() {
        let shutdown = TangleShutdownSignal::new();
        let root = temp_root("rate-limited-req");
        let _ = std::fs::remove_dir_all(&root);
        let runtime = RelayRuntime::open(runtime_config(&root)).expect("runtime");
        let rule = runtime.config().rate_limits().req().per_connection();
        let runtime = RelayRuntimeHandle::new(runtime);
        let auth = runtime.auth_state().await.expect("auth");
        let events = runtime.subscribe_events().await;
        let now = current_unix_timestamp();
        let mut session = TangleWebSocketSession::new(
            session_limits(8),
            shutdown.subscribe(),
            runtime.clone(),
            auth,
            events,
        )
        .expect("session");
        let key = TangleRateLimitKey::connection(TangleRateLimitScope::Req, session.connection_id);
        let limiter = runtime.rate_limiter().await;
        for _ in 0..rule.max_hits() {
            limiter.record(key.clone(), rule, now);
        }
        let subscription_id = SubscriptionId::new("limited").expect("subscription");

        assert_eq!(
            session
                .handle_protocol_client_message_for_test(ClientMessage::Req {
                    subscription_id: subscription_id.clone(),
                    filters: vec![
                        filter_from_value(&json!({"kinds": [1], "limit": 1})).expect("filter")
                    ]
                })
                .await
                .expect("req"),
            vec![RelayMessage::Closed {
                subscription_id,
                message: format!(
                    "rate-limited: req connection rate limit exceeded until {}",
                    now.as_u64() + 60
                )
            }]
        );
        assert_eq!(session.active_subscription_count(), 0);
        let snapshot = runtime.metrics().snapshot();
        assert_eq!(snapshot.client_messages(), 1);
        assert_eq!(snapshot.req_messages(), 1);
        assert_eq!(snapshot.opened_subscriptions(), 0);
        assert_eq!(snapshot.rate_limit_rejections(), 1);

        let _ = std::fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn websocket_session_closes_when_event_receiver_lags() {
        let shutdown = TangleShutdownSignal::new();
        let root = temp_root("event-receiver-lag");
        let _ = std::fs::remove_dir_all(&root);
        let runtime =
            RelayRuntime::open(runtime_config_with_outbound_queue(&root, 1)).expect("runtime");
        let auth = runtime.auth_state().expect("auth");
        let events = runtime.event_bus().subscribe();
        assert_eq!(runtime.event_bus().publish(StoreOffset::new(1)), 1);
        assert_eq!(runtime.event_bus().publish(StoreOffset::new(2)), 1);
        let runtime = RelayRuntimeHandle::new(runtime);
        let metrics = runtime.metrics();
        let mut session = TangleWebSocketSession::new(
            session_limits(1),
            shutdown.subscribe(),
            runtime,
            auth,
            events,
        )
        .expect("session");
        let event = session.events.recv().await;

        assert_eq!(
            session.handle_event_receive_result(event).await,
            TangleSessionControl::Close(event_stream_lag_close_message())
        );
        assert_eq!(metrics.event_bus_lagged_receivers(), 1);
        assert_eq!(metrics.event_bus_lagged_offsets(), 1);

        let _ = std::fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn websocket_session_preserves_chorus_live_fanout_backpressure_parity() {
        let shutdown = TangleShutdownSignal::new();
        let live_root = temp_root("chorus-live-fanout-parity");
        let _ = std::fs::remove_dir_all(&live_root);
        let runtime = RelayRuntimeHandle::new(
            RelayRuntime::open(runtime_config_with_outbound_queue(&live_root, 1)).expect("runtime"),
        );
        let metrics = runtime.metrics();
        let auth = runtime.auth_state().await.expect("auth");
        let events = runtime.subscribe_events().await;
        let mut session = TangleWebSocketSession::new(
            session_limits(1),
            shutdown.subscribe(),
            runtime,
            auth,
            events,
        )
        .expect("session");
        let subscription_id = SubscriptionId::new("chorus-live").expect("subscription");
        let req_text = json!(["REQ", subscription_id.as_str(), {"kinds":[1]}]).to_string();

        assert_eq!(
            session.dispatch_text(&req_text).await,
            TangleSessionControl::Continue
        );
        assert_eq!(
            take_outbound_text(&mut session),
            RelayMessage::Eose(subscription_id.clone()).encode()
        );
        for index in 0..3 {
            let content = format!("chorus live {index}");
            let event = tangle_v2_event(
                FixtureKey::Member,
                1_714_124_433 + index,
                1,
                Vec::new(),
                &content,
            )
            .expect("event");
            assert_eq!(
                session
                    .dispatch_text(&json!(["EVENT", event_to_value(&event)]).to_string())
                    .await,
                TangleSessionControl::Continue
            );
            assert_eq!(
                take_outbound_text(&mut session),
                RelayMessage::Ok {
                    event_id: event.id().clone(),
                    accepted: true,
                    message: String::new()
                }
                .encode()
            );
            let offset = session.events.recv().await;
            assert_eq!(
                session.handle_event_receive_result(offset).await,
                TangleSessionControl::Continue
            );
            assert_relay_message_text(
                &take_outbound_text(&mut session),
                RelayMessage::Event {
                    subscription_id: subscription_id.clone(),
                    event,
                },
            );
            assert_eq!(session.active_subscription_count(), 1);
        }
        assert_eq!(metrics.outbound_queue_full_closes(), 0);
        assert_eq!(metrics.event_bus_lagged_receivers(), 0);
        assert_eq!(metrics.event_bus_lagged_offsets(), 0);
        let _ = std::fs::remove_dir_all(live_root);

        let lag_root = temp_root("chorus-live-lag-parity");
        let _ = std::fs::remove_dir_all(&lag_root);
        let runtime =
            RelayRuntime::open(runtime_config_with_outbound_queue(&lag_root, 1)).expect("runtime");
        let auth = runtime.auth_state().expect("auth");
        let events = runtime.event_bus().subscribe();
        assert_eq!(runtime.event_bus().publish(StoreOffset::new(1)), 1);
        assert_eq!(runtime.event_bus().publish(StoreOffset::new(2)), 1);
        let runtime = RelayRuntimeHandle::new(runtime);
        let metrics = runtime.metrics();
        let mut lagged = TangleWebSocketSession::new(
            session_limits(1),
            shutdown.subscribe(),
            runtime,
            auth,
            events,
        )
        .expect("lagged");
        let event = lagged.events.recv().await;
        assert_eq!(
            lagged.handle_event_receive_result(event).await,
            TangleSessionControl::Close(event_stream_lag_close_message())
        );
        assert_eq!(metrics.event_bus_lagged_receivers(), 1);
        assert_eq!(metrics.event_bus_lagged_offsets(), 1);
        let _ = std::fs::remove_dir_all(lag_root);

        let (runtime, auth, events) = session_runtime("chorus-outbound-full-parity");
        let metrics = runtime.metrics();
        let mut blocked = TangleWebSocketSession::new(
            session_limits(1),
            shutdown.subscribe(),
            runtime,
            auth,
            events,
        )
        .expect("blocked");
        blocked
            .outbound()
            .try_send(Message::Text("blocked".into()))
            .expect("fill queue");
        assert_eq!(
            blocked.dispatch_text("{").await,
            TangleSessionControl::Close(outbound_queue_full_close_message())
        );
        assert_eq!(metrics.outbound_queue_full_closes(), 1);
    }

    #[test]
    fn outbound_queue_is_bounded() {
        let shutdown = TangleShutdownSignal::new();
        let (runtime, auth, events) = session_runtime("outbound-queue");
        let session = TangleWebSocketSession::new(
            session_limits(1),
            shutdown.subscribe(),
            runtime,
            auth,
            events,
        )
        .expect("session");
        let outbound = session.outbound();

        assert_eq!(outbound.capacity(), 1);
        outbound
            .try_send(Message::Text("first".into()))
            .expect("first");
        assert_eq!(
            outbound
                .try_send(Message::Text("second".into()))
                .expect_err("full"),
            TangleOutboundQueueError::Full
        );
    }

    #[tokio::test]
    async fn websocket_session_closes_when_outbound_queue_is_full() {
        let shutdown = TangleShutdownSignal::new();
        let (runtime, auth, events) = session_runtime("outbound-queue-full-close");
        let metrics = runtime.metrics();
        let mut session = TangleWebSocketSession::new(
            session_limits(1),
            shutdown.subscribe(),
            runtime,
            auth,
            events,
        )
        .expect("session");
        session
            .outbound()
            .try_send(Message::Text("blocked".into()))
            .expect("fill queue");

        assert_eq!(
            session.dispatch_text("{").await,
            TangleSessionControl::Close(outbound_queue_full_close_message())
        );
        assert_eq!(metrics.outbound_queue_full_closes(), 1);
    }

    fn tangle_v2_event(
        key: FixtureKey,
        created_at: u64,
        kind: u64,
        tags: Vec<Tag>,
        content: &str,
    ) -> Result<Event, String> {
        let event = session_pocket_event(key, created_at, kind, tags, content);
        session_pocket_event_to_protocol(&event)
    }

    fn tangle_v2_auth_event(
        key: FixtureKey,
        challenge: &str,
        created_at: u64,
    ) -> Result<Event, String> {
        tangle_v2_event(
            key,
            created_at,
            22_242,
            vec![
                Tag::from_parts("relay", &["wss://relay.radroots.test"])?,
                Tag::from_parts("challenge", &[challenge])?,
            ],
            "",
        )
    }

    fn tangle_v2_group_create_event(
        key: FixtureKey,
        group_id: &str,
        created_at: u64,
        flags: &[&str],
    ) -> Result<Event, String> {
        let mut tags = vec![
            Tag::from_parts("h", &[group_id])?,
            Tag::from_parts("name", &[group_id])?,
        ];
        for flag in flags {
            tags.push(Tag::from_parts(flag, &[])?);
        }
        tangle_v2_event(key, created_at, KIND_GROUP_CREATE_GROUP.into(), tags, "")
    }

    fn tangle_v2_group_event(
        key: FixtureKey,
        group_id: &str,
        created_at: u64,
        kind: u64,
        content: &str,
    ) -> Result<Event, String> {
        tangle_v2_event(
            key,
            created_at,
            kind,
            vec![Tag::from_parts("h", &[group_id])?],
            content,
        )
    }

    fn session_pocket_event(
        key: FixtureKey,
        created_at: u64,
        kind: u64,
        tags: Vec<Tag>,
        content: &str,
    ) -> PocketOwnedEvent {
        let tags = session_pocket_tags_from_protocol(&tags);
        let secret = format!("{:02x}", fixture_secret_byte(key)).repeat(32);
        RelaySigner::from_secret_hex(&secret)
            .expect("signer")
            .sign_pocket_event(
                PocketKind::from_u16(u16::try_from(kind).expect("pocket kind")),
                &tags,
                PocketTime::from_u64(created_at),
                content.as_bytes(),
            )
            .expect("pocket event")
    }

    fn session_pocket_tags_from_protocol(tags: &[Tag]) -> PocketOwnedTags {
        let parts = tags
            .iter()
            .map(|tag| tag.values().iter().map(String::as_str).collect::<Vec<_>>())
            .collect::<Vec<_>>();
        PocketOwnedTags::new(&parts).expect("pocket tags")
    }

    fn session_pocket_event_to_protocol(event: &PocketEvent) -> Result<Event, String> {
        let tags = event
            .tags()
            .map_err(|error| error.to_string())?
            .iter()
            .map(|tag| {
                Tag::new(
                    tag.map(|value| {
                        std::str::from_utf8(value)
                            .map(str::to_owned)
                            .map_err(|error| error.to_string())
                    })
                    .collect::<Result<Vec<_>, _>>()?,
                )
                .map_err(|error| error.to_string())
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Event::new(
            EventId::new(&event.id().as_hex_string()).map_err(|error| error.to_string())?,
            UnsignedEvent::new(
                PublicKeyHex::new(&event.pubkey().as_hex_string())
                    .map_err(|error| error.to_string())?,
                UnixTimestamp::new(event.created_at().as_u64()),
                Kind::new(u64::from(event.kind().as_u16())).map_err(|error| error.to_string())?,
                tags,
                std::str::from_utf8(event.content()).map_err(|error| error.to_string())?,
            ),
            SignatureHex::new(&event.sig().to_string()).map_err(|error| error.to_string())?,
        ))
    }

    fn fixture_secret_byte(key: FixtureKey) -> u8 {
        match key {
            FixtureKey::Relay => 9,
            FixtureKey::Owner => 10,
            FixtureKey::Admin => 11,
            FixtureKey::Member => 12,
            FixtureKey::Outsider => 13,
        }
    }

    fn session_runtime(
        name: &str,
    ) -> (
        RelayRuntimeHandle,
        crate::relay::auth::BaseAuthState,
        TangleEventReceiver,
    ) {
        let root = temp_root(name);
        let _ = std::fs::remove_dir_all(&root);
        let runtime = RelayRuntime::open(runtime_config(&root)).expect("runtime");
        let auth = runtime.auth_state().expect("auth");
        let events = runtime.event_bus().subscribe();
        (RelayRuntimeHandle::new(runtime), auth, events)
    }

    fn req(subscription_id: SubscriptionId) -> ClientMessage {
        ClientMessage::Req {
            subscription_id,
            filters: vec![Filter::empty()],
        }
    }

    fn take_outbound_text(session: &mut TangleWebSocketSession) -> String {
        let message = session.outbound_receiver.try_recv().expect("message");
        let Message::Text(text) = message else {
            panic!("expected text message")
        };
        text.to_string()
    }

    fn assert_relay_message_text(actual: &str, expected: RelayMessage) {
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(actual).expect("actual relay JSON"),
            serde_json::from_str::<serde_json::Value>(&expected.encode())
                .expect("expected relay JSON")
        );
    }

    fn runtime_config(root: &Path) -> BaseRelayRuntimeConfig {
        runtime_config_with_outbound_queue(root, 8)
    }

    fn runtime_config_with_groups(root: &Path) -> BaseRelayRuntimeConfig {
        let raw = json!({
            "pocket": {
                "data_directory": root.join("pocket"),
                "sync_policy": "flush_on_shutdown",
                "query": {
                  "allow_scraping": false,
                  "allow_scrape_if_limited_to": 100,
                  "allow_scrape_if_max_seconds": 3600
                }
            },
            "groups": {
                "enabled": true,
                "canonical_relay_url": "wss://relay.radroots.test",
                "relay_secret": "7777777777777777777777777777777777777777777777777777777777777777",
                "owner_pubkeys": [FixtureKey::Owner.public_key().as_str()],
                "policy": {
                    "public_join": false,
                    "invites_enabled": false
                }
            },
            "auth": {
                "challenge_ttl_seconds": 300,
                "created_at_skew_seconds": 600
            },
            "limits": {
                "max_message_length": 1048576,
                "max_subid_length": 64,
                "max_subscriptions_per_connection": 64,
                "max_filters_per_request": 10,
                "max_tag_values_per_filter": 100,
                "max_query_complexity": 2048,
                "max_limit": 500,
                "default_limit": 100,
                "max_event_tags": 200,
                "max_content_length": 65536,
                "broadcast_channel_capacity": 8,
                "per_connection_outbound_queue": 8
            },
            "rate_limits": {
                "auth": {
                    "per_ip": {"window_seconds": 60, "max_hits": 120},
                    "per_pubkey": {"window_seconds": 60, "max_hits": 30},
                    "failures": {"window_seconds": 300, "max_hits": 5},
                    "failures_per_ip": {"window_seconds": 300, "max_hits": 20}
                },
                "event": {
                    "per_ip": {"window_seconds": 60, "max_hits": 600},
                    "per_pubkey": {"window_seconds": 60, "max_hits": 120},
                    "per_kind": {"window_seconds": 60, "max_hits": 1000}
                },
                "group": {
                    "write_per_ip": {"window_seconds": 60, "max_hits": 300},
                    "write_per_pubkey": {"window_seconds": 60, "max_hits": 60},
                    "write_per_group": {"window_seconds": 60, "max_hits": 90},
                    "write_per_kind": {"window_seconds": 60, "max_hits": 300},
                    "join_flow": {"window_seconds": 300, "max_hits": 10},
                    "join_flow_per_ip": {"window_seconds": 300, "max_hits": 30}
                },
                "req": {
                    "per_ip": {"window_seconds": 60, "max_hits": 600},
                    "per_connection": {"window_seconds": 60, "max_hits": 120},
                    "per_pubkey": {"window_seconds": 60, "max_hits": 240},
                    "per_group": {"window_seconds": 60, "max_hits": 240},
                    "per_kind": {"window_seconds": 60, "max_hits": 500},
                    "broad": {"window_seconds": 60, "max_hits": 30}
                },
                "count": {
                    "per_ip": {"window_seconds": 60, "max_hits": 300},
                    "per_connection": {"window_seconds": 60, "max_hits": 60},
                    "per_pubkey": {"window_seconds": 60, "max_hits": 120},
                    "per_group": {"window_seconds": 60, "max_hits": 120},
                    "per_kind": {"window_seconds": 60, "max_hits": 240},
                    "broad": {"window_seconds": 60, "max_hits": 20}
                }
            }
        });
        BaseRelayRuntimeConfig::from_embedded_config(
            "127.0.0.1:0".parse().expect("listen address"),
            "wss://relay.radroots.test".to_owned(),
            serde_json::from_value(raw).expect("embedded settings"),
        )
        .expect("config")
    }

    fn runtime_config_with_outbound_queue(
        root: &Path,
        per_connection_outbound_queue: usize,
    ) -> BaseRelayRuntimeConfig {
        let raw = json!({
            "pocket": {
                "data_directory": root.join("pocket"),
                "sync_policy": "flush_on_shutdown",
                "query": {
                  "allow_scraping": false,
                  "allow_scrape_if_limited_to": 100,
                  "allow_scrape_if_max_seconds": 3600
                }
            },
            "groups": {
                "enabled": false
            },
            "auth": {
                "challenge_ttl_seconds": 300,
                "created_at_skew_seconds": 600
            },
            "limits": {
                "max_message_length": 1048576,
                "max_subid_length": 64,
                "max_subscriptions_per_connection": 64,
                "max_filters_per_request": 10,
                "max_tag_values_per_filter": 100,
                "max_query_complexity": 2048,
                "max_limit": 500,
                "default_limit": 100,
                "max_event_tags": 200,
                "max_content_length": 65536,
                "broadcast_channel_capacity": per_connection_outbound_queue,
                "per_connection_outbound_queue": per_connection_outbound_queue
            },
            "rate_limits": {
                "auth": {
                    "per_ip": {"window_seconds": 60, "max_hits": 120},
                    "per_pubkey": {"window_seconds": 60, "max_hits": 30},
                    "failures": {"window_seconds": 300, "max_hits": 5},
                    "failures_per_ip": {"window_seconds": 300, "max_hits": 20}
                },
                "event": {
                    "per_ip": {"window_seconds": 60, "max_hits": 600},
                    "per_pubkey": {"window_seconds": 60, "max_hits": 120},
                    "per_kind": {"window_seconds": 60, "max_hits": 1000}
                },
                "group": {
                    "write_per_ip": {"window_seconds": 60, "max_hits": 300},
                    "write_per_pubkey": {"window_seconds": 60, "max_hits": 60},
                    "write_per_group": {"window_seconds": 60, "max_hits": 90},
                    "write_per_kind": {"window_seconds": 60, "max_hits": 300},
                    "join_flow": {"window_seconds": 300, "max_hits": 10},
                    "join_flow_per_ip": {"window_seconds": 300, "max_hits": 30}
                },
                "req": {
                    "per_ip": {"window_seconds": 60, "max_hits": 600},
                    "per_connection": {"window_seconds": 60, "max_hits": 120},
                    "per_pubkey": {"window_seconds": 60, "max_hits": 240},
                    "per_group": {"window_seconds": 60, "max_hits": 240},
                    "per_kind": {"window_seconds": 60, "max_hits": 500},
                    "broad": {"window_seconds": 60, "max_hits": 30}
                },
                "count": {
                    "per_ip": {"window_seconds": 60, "max_hits": 300},
                    "per_connection": {"window_seconds": 60, "max_hits": 60},
                    "per_pubkey": {"window_seconds": 60, "max_hits": 120},
                    "per_group": {"window_seconds": 60, "max_hits": 120},
                    "per_kind": {"window_seconds": 60, "max_hits": 240},
                    "broad": {"window_seconds": 60, "max_hits": 20}
                }
            }
        });
        BaseRelayRuntimeConfig::from_embedded_config(
            "127.0.0.1:0".parse().expect("listen address"),
            "wss://relay.radroots.test".to_owned(),
            serde_json::from_value(raw).expect("embedded settings"),
        )
        .expect("config")
    }

    fn session_limits(per_connection_outbound_queue: usize) -> TangleRuntimeLimits {
        session_limits_result(per_connection_outbound_queue).expect("limits")
    }

    fn session_limits_with_message_length(
        max_message_length: usize,
        per_connection_outbound_queue: usize,
    ) -> TangleRuntimeLimits {
        TangleRuntimeLimits::new(
            max_message_length,
            BaseRelayLimits::new(BaseRelayLimitSettings {
                max_pending_events: per_connection_outbound_queue,
                max_subscription_id_length: 64,
                max_subscriptions: 64,
                max_filters_per_request: 10,
                max_tag_values_per_filter: 100,
                max_query_complexity: 610,
                max_event_tags: 200,
                max_content_length: 65_536,
                max_limit: 500,
                default_limit: 100,
            })
            .expect("relay limits"),
            16,
            per_connection_outbound_queue,
        )
        .expect("limits")
    }

    fn session_limits_result(
        per_connection_outbound_queue: usize,
    ) -> Result<TangleRuntimeLimits, BaseRelayError> {
        TangleRuntimeLimits::new(
            1_048_576,
            BaseRelayLimits::new(BaseRelayLimitSettings {
                max_pending_events: per_connection_outbound_queue,
                max_subscription_id_length: 64,
                max_subscriptions: 64,
                max_filters_per_request: 10,
                max_tag_values_per_filter: 100,
                max_query_complexity: 610,
                max_event_tags: 200,
                max_content_length: 65_536,
                max_limit: 500,
                default_limit: 100,
            })?,
            16,
            per_connection_outbound_queue,
        )
    }

    fn temp_root(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!("tangle-session-{name}-{}", std::process::id()))
    }
}
