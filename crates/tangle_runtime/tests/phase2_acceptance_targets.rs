#![forbid(unsafe_code)]

use futures_util::{SinkExt, StreamExt};
use http::header;
use serde_json::{Value, json};
use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpStream},
    path::{Path, PathBuf},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tangle_crypto::RelaySigner;
use tangle_groups::{
    GroupAuthContext, GroupAuthority, GroupErrorKind, GroupEventClass, GroupId, GroupMetadata,
    GroupMetadataFlags, GroupMetadataText, GroupPolicyConfig, GroupProjection, GroupReadDecision,
    GroupReadGate, GroupState, GroupWriteDecision, GroupWritePolicy, KIND_GROUP_ADMINS,
    KIND_GROUP_CREATE_GROUP, KIND_GROUP_EDIT_METADATA, KIND_GROUP_JOIN_REQUEST,
    KIND_GROUP_LEAVE_REQUEST, KIND_GROUP_MEMBERS, KIND_GROUP_METADATA, KIND_GROUP_PUT_USER,
    MemberState, MemberStatus, ProjectionOrderTuple, StoreOffset, SupportedKinds,
    parse_group_runtime_config_json,
};
use tangle_protocol::{
    Event, EventId, Filter, Kind, PublicKeyHex, RelayMessage, SignatureHex, SubscriptionId, Tag,
    UnixTimestamp, UnsignedEvent, event_to_value, filter_from_value, filter_to_value,
};
use tangle_runtime::{
    config::{
        BaseRelayRuntimeConfig, TangleHostRuntimeConfigSet, parse_tangle_host_runtime_config_json,
        parse_tenant_runtime_config_json,
    },
    errors::BaseRelayError,
    host::TangleHostRuntime,
    nip11::BaseRelayInfoConfig,
    relay::{auth::BaseAuthState, core::BaseRelay},
    runtime::RelayRuntime,
    server::serve_listener_until_shutdown,
};
use tangle_store_pocket::{
    PocketKind, PocketOwnedEvent, PocketOwnedTags, PocketStoreConfig, PocketStoreHandle,
    PocketTime, TANGLE_GROUP_CHECKPOINT_TABLE, TANGLE_GROUP_OUTBOX_TABLE,
    TANGLE_GROUP_PROJECTION_TABLE, parse_pocket_event_json, parse_pocket_filter_json,
};
use tangle_test_support::{FixtureKey, TANGLE_V2_RELAY_SECRET_HEX, TANGLE_V2_RELAY_URL};
use tokio::{net::TcpListener, time::timeout};
use tokio_tungstenite::tungstenite::{Message as TungsteniteMessage, client::IntoClientRequest};

trait BaseRelayEventTestExt {
    fn handle_event(&self, event: Event) -> Result<RelayMessage, BaseRelayError>;

    fn handle_event_with_auth(
        &self,
        event: Event,
        auth: &BaseAuthState,
    ) -> Result<RelayMessage, BaseRelayError>;
}

impl BaseRelayEventTestExt for BaseRelay {
    fn handle_event(&self, event: Event) -> Result<RelayMessage, BaseRelayError> {
        let raw = serde_json::to_vec(&event_to_value(&event)).expect("event JSON");
        let pocket = parse_pocket_event_json(&raw).expect("pocket event");
        self.handle_pocket_event(&pocket)
    }

    fn handle_event_with_auth(
        &self,
        event: Event,
        auth: &BaseAuthState,
    ) -> Result<RelayMessage, BaseRelayError> {
        let raw = serde_json::to_vec(&event_to_value(&event)).expect("event JSON");
        let pocket = parse_pocket_event_json(&raw).expect("pocket event");
        self.handle_pocket_event_with_auth(&pocket, auth)
    }
}

trait BaseRelayCountTestExt {
    fn handle_count_protocol(
        &self,
        subscription_id: SubscriptionId,
        filters: Vec<Filter>,
    ) -> Result<RelayMessage, BaseRelayError>;
}

impl BaseRelayCountTestExt for BaseRelay {
    fn handle_count_protocol(
        &self,
        subscription_id: SubscriptionId,
        filters: Vec<Filter>,
    ) -> Result<RelayMessage, BaseRelayError> {
        BaseRelay::handle_count(self, subscription_id, pocket_filters(filters))
    }
}

fn pocket_filters(filters: Vec<Filter>) -> Vec<tangle_store_pocket::PocketOwnedFilter> {
    filters
        .iter()
        .map(|filter| {
            let raw = serde_json::to_vec(&filter_to_value(filter)).expect("filter JSON");
            parse_pocket_filter_json(&raw).expect("pocket filter")
        })
        .collect()
}

fn authenticate_pocket_event_for_test(
    auth: &mut BaseAuthState,
    event: &Event,
    now: UnixTimestamp,
) -> Result<(), BaseRelayError> {
    let raw = serde_json::to_vec(&event_to_value(event)).expect("event JSON");
    let pocket = parse_pocket_event_json(&raw).expect("pocket event");
    auth.authenticate_pocket(&pocket, now).map(|_| ())
}

fn pocket_event_for_test(event: &Event) -> PocketOwnedEvent {
    let raw = serde_json::to_vec(&event_to_value(event)).expect("event JSON");
    parse_pocket_event_json(&raw).expect("pocket event")
}

fn pocket_protocol_event(
    key: FixtureKey,
    created_at: u64,
    kind: u64,
    tags: Vec<Tag>,
    content: &str,
) -> Event {
    let tags = pocket_tags_from_protocol(&tags);
    let pocket = signed_pocket_event(
        fixture_secret_byte(key),
        created_at,
        u16::try_from(kind).expect("pocket kind"),
        &tags,
        content.as_bytes(),
    );
    pocket_event_to_protocol(&pocket)
}

fn pocket_protocol_auth_event(key: FixtureKey, challenge: &str, created_at: u64) -> Event {
    pocket_protocol_event(
        key,
        created_at,
        22_242,
        vec![
            Tag::from_parts("relay", &[TANGLE_V2_RELAY_URL]).expect("relay"),
            Tag::from_parts("challenge", &[challenge]).expect("challenge"),
        ],
        "",
    )
}

fn pocket_protocol_group_create_event(
    key: FixtureKey,
    group_id: &str,
    created_at: u64,
    flags: &[&str],
) -> Event {
    let mut tags = vec![
        Tag::from_parts("h", &[group_id]).expect("h"),
        Tag::from_parts("name", &[group_id]).expect("name"),
    ];
    for flag in flags {
        tags.push(Tag::from_parts(flag, &[]).expect("flag"));
    }
    pocket_protocol_event(key, created_at, KIND_GROUP_CREATE_GROUP.into(), tags, "")
}

fn pocket_protocol_put_user_event(
    key: FixtureKey,
    group_id: &str,
    target: FixtureKey,
    created_at: u64,
) -> Event {
    let target_pubkey = target.public_key();
    pocket_protocol_event(
        key,
        created_at,
        KIND_GROUP_PUT_USER.into(),
        vec![
            Tag::from_parts("h", &[group_id]).expect("h"),
            Tag::from_parts("p", &[target_pubkey.as_str()]).expect("p"),
        ],
        "",
    )
}

fn pocket_protocol_group_event(
    key: FixtureKey,
    group_id: &str,
    created_at: u64,
    kind: u64,
    content: &str,
) -> Event {
    pocket_protocol_event(
        key,
        created_at,
        kind,
        vec![Tag::from_parts("h", &[group_id]).expect("h")],
        content,
    )
}

fn tangle_v2_event(
    key: FixtureKey,
    created_at: u64,
    kind: u64,
    tags: Vec<Tag>,
    content: &str,
) -> Result<Event, String> {
    Ok(pocket_protocol_event(key, created_at, kind, tags, content))
}

fn tangle_v2_auth_event(
    key: FixtureKey,
    challenge: &str,
    created_at: u64,
) -> Result<Event, String> {
    Ok(pocket_protocol_auth_event(key, challenge, created_at))
}

fn tangle_v2_group_create_event(
    key: FixtureKey,
    group_id: &str,
    created_at: u64,
    flags: &[&str],
) -> Result<Event, String> {
    Ok(pocket_protocol_group_create_event(
        key, group_id, created_at, flags,
    ))
}

fn tangle_v2_group_metadata_event(
    key: FixtureKey,
    group_id: &str,
    name: &str,
    created_at: u64,
    flags: &[&str],
) -> Result<Event, String> {
    let mut tags = vec![
        Tag::from_parts("h", &[group_id])?,
        Tag::from_parts("name", &[name])?,
    ];
    for flag in flags {
        tags.push(Tag::from_parts(flag, &[])?);
    }
    tangle_v2_event(key, created_at, KIND_GROUP_EDIT_METADATA.into(), tags, "")
}

fn tangle_v2_join_event(key: FixtureKey, group_id: &str, created_at: u64) -> Result<Event, String> {
    tangle_v2_group_event(
        key,
        group_id,
        created_at,
        KIND_GROUP_JOIN_REQUEST.into(),
        "",
    )
}

fn tangle_v2_put_user_event(
    key: FixtureKey,
    group_id: &str,
    target: FixtureKey,
    created_at: u64,
) -> Result<Event, String> {
    let target_pubkey = target.public_key();
    tangle_v2_event(
        key,
        created_at,
        KIND_GROUP_PUT_USER.into(),
        vec![
            Tag::from_parts("h", &[group_id])?,
            Tag::from_parts("p", &[target_pubkey.as_str()])?,
        ],
        "",
    )
}

fn tangle_v2_group_event(
    key: FixtureKey,
    group_id: &str,
    created_at: u64,
    kind: u64,
    content: &str,
) -> Result<Event, String> {
    Ok(pocket_protocol_group_event(
        key, group_id, created_at, kind, content,
    ))
}

fn signed_pocket_event(
    secret_byte: u8,
    created_at: u64,
    kind: u16,
    tags: &PocketOwnedTags,
    content: &[u8],
) -> PocketOwnedEvent {
    let secret = format!("{secret_byte:02x}").repeat(32);
    RelaySigner::from_secret_hex(&secret)
        .expect("signer")
        .sign_pocket_event(
            PocketKind::from_u16(kind),
            tags,
            PocketTime::from_u64(created_at),
            content,
        )
        .expect("pocket event")
}

fn pocket_tags_from_protocol(tags: &[Tag]) -> PocketOwnedTags {
    let parts = tags
        .iter()
        .map(|tag| tag.values().iter().map(String::as_str).collect::<Vec<_>>())
        .collect::<Vec<_>>();
    PocketOwnedTags::new(&parts).expect("pocket tags")
}

fn pocket_event_to_protocol(event: &PocketOwnedEvent) -> Event {
    let tags = event
        .tags()
        .expect("tags")
        .iter()
        .map(|tag| {
            Tag::new(
                tag.map(|value| std::str::from_utf8(value).expect("utf8").to_owned())
                    .collect::<Vec<_>>(),
            )
            .expect("tag")
        })
        .collect::<Vec<_>>();
    Event::new(
        EventId::new(&event.id().as_hex_string()).expect("event id"),
        UnsignedEvent::new(
            PublicKeyHex::new(&event.pubkey().as_hex_string()).expect("pubkey"),
            UnixTimestamp::new(event.created_at().as_u64()),
            Kind::new(u64::from(event.kind().as_u16())).expect("kind"),
            tags,
            std::str::from_utf8(event.content()).expect("content"),
        ),
        SignatureHex::new(&event.sig().to_string()).expect("sig"),
    )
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

#[tokio::test]
async fn tangle_run_serves_until_shutdown() {
    let root = temp_root("acceptance-server");
    let _ = std::fs::remove_dir_all(&root);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
    let address = listener.local_addr().expect("address");
    let runtime = host_runtime(&root, address);
    let shutdown = runtime.shutdown_signal().clone();
    let task = tokio::spawn(serve_listener_until_shutdown(runtime, listener));

    let ready = wait_for_http_ok(address, "/.well-known/tangle/ready", None).await;
    let metrics = wait_for_http_ok(address, "/.well-known/tangle/metrics", None).await;
    let tenants = wait_for_http_ok(address, "/.well-known/tangle/tenants", None).await;
    let nip11 = wait_for_http_ok(address, "/", Some("application/nostr+json")).await;

    assert!(ready.contains(r#""status":"ready""#));
    assert!(ready.contains(r#""active_tenants":"ready""#));
    assert!(metrics.contains(r#""tangle_readiness_ready":true"#));
    assert!(metrics.contains(r#""tangle_host_active_tenants":1"#));
    assert!(metrics.contains(r#""tangle_ws_connections_current":0"#));
    assert!(metrics.contains(r#""tangle_stored_event_offsets_total":0"#));
    assert!(tenants.contains(r#""tenant_id":"acceptance-relay""#));
    assert!(nip11.contains(r#""name":"tangle""#));
    assert!(
        nip11
            .to_ascii_lowercase()
            .contains("content-type: application/nostr+json")
    );
    assert!(!task.is_finished());

    shutdown.request_shutdown();

    let report = timeout(Duration::from_secs(2), task)
        .await
        .expect("shutdown timeout")
        .expect("task")
        .expect("serve");
    assert_eq!(report.listen_addr(), address);
    assert_eq!(report.closed_subscriptions(), 0);

    let _ = std::fs::remove_dir_all(root);
}

#[tokio::test]
async fn websocket_clients_use_nip01_nip42_and_nip45_flows() {
    let root = temp_root("acceptance-websocket");
    let _ = std::fs::remove_dir_all(&root);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
    let address = listener.local_addr().expect("address");
    let runtime = host_runtime(&root, address);
    let shutdown = runtime.shutdown_signal().clone();
    let task = tokio::spawn(serve_listener_until_shutdown(runtime, listener));
    let mut first = connect_nostr_socket(address).await;
    let mut second = connect_nostr_socket(address).await;
    let first_challenge = read_auth_challenge(&mut first).await;
    let second_challenge = read_auth_challenge(&mut second).await;
    let first_event = tangle_v2_event(
        FixtureKey::Member,
        1_714_124_433,
        1,
        Vec::new(),
        "websocket-one",
    )
    .expect("first event");
    let second_event = tangle_v2_event(
        FixtureKey::Member,
        1_714_124_434,
        1,
        Vec::new(),
        "websocket-two",
    )
    .expect("second event");
    let auth_created_at = current_unix_timestamp();
    let owner_auth = tangle_v2_auth_event(FixtureKey::Owner, &first_challenge, auth_created_at)
        .expect("owner auth");
    let admin_auth = tangle_v2_auth_event(
        FixtureKey::Admin,
        &first_challenge,
        auth_created_at.saturating_add(1),
    )
    .expect("admin auth");
    let wrong_challenge_auth = tangle_v2_auth_event(
        FixtureKey::Member,
        &second_challenge,
        auth_created_at.saturating_add(2),
    )
    .expect("wrong challenge auth");

    send_client_text(&mut first, "{").await;
    assert_notice_prefix(
        read_relay_value(&mut first).await,
        "invalid: client message JSON is invalid:",
    );

    send_client_binary(&mut first, &[1, 2, 3]).await;
    assert_eq!(
        read_relay_value(&mut first).await,
        json!(["NOTICE", "invalid: client message must be a text frame"])
    );

    send_client_value(&mut first, json!(["AUTH", event_to_value(&owner_auth)])).await;
    assert_ok(read_relay_value(&mut first).await, &owner_auth, true, "");
    send_client_value(&mut first, json!(["AUTH", event_to_value(&admin_auth)])).await;
    assert_ok(read_relay_value(&mut first).await, &admin_auth, true, "");
    send_client_value(
        &mut first,
        json!(["AUTH", event_to_value(&wrong_challenge_auth)]),
    )
    .await;
    assert_ok(
        read_relay_value(&mut first).await,
        &wrong_challenge_auth,
        false,
        "auth-required: auth challenge does not match",
    );

    let group_create = tangle_v2_group_create_event(
        FixtureKey::Owner,
        "WebsocketFarm",
        auth_created_at.saturating_add(3),
        &[],
    )
    .expect("group create");
    send_client_value(&mut second, json!(["EVENT", event_to_value(&group_create)])).await;
    assert_ok(
        read_relay_value(&mut second).await,
        &group_create,
        false,
        "auth-required: group event author must authenticate with AUTH",
    );
    send_client_value(&mut first, json!(["EVENT", event_to_value(&group_create)])).await;
    assert_ok(read_relay_value(&mut first).await, &group_create, true, "");

    send_client_value(&mut first, json!(["EVENT", event_to_value(&first_event)])).await;
    assert_ok(read_relay_value(&mut first).await, &first_event, true, "");
    send_client_value(&mut first, json!(["EVENT", event_to_value(&first_event)])).await;
    assert_ok(
        read_relay_value(&mut first).await,
        &first_event,
        true,
        "duplicate: already have this event",
    );

    send_client_value(
        &mut first,
        json!(["COUNT", "count-websocket", {"kinds":[1], "since": 1_714_124_433, "until": 1_714_124_433}]),
    )
    .await;
    assert_eq!(
        read_relay_value(&mut first).await,
        json!(["COUNT", "count-websocket", {"count": 1}])
    );

    send_client_value(&mut first, json!(["REQ", "shared-sub", {"kinds":[1]}])).await;
    assert_live_event(
        read_relay_value(&mut first).await,
        "shared-sub",
        &first_event,
    );
    assert_eq!(
        read_relay_value(&mut first).await,
        json!(["EOSE", "shared-sub"])
    );

    send_client_value(&mut second, json!(["REQ", "shared-sub", {"kinds":[1]}])).await;
    assert_live_event(
        read_relay_value(&mut second).await,
        "shared-sub",
        &first_event,
    );
    assert_eq!(
        read_relay_value(&mut second).await,
        json!(["EOSE", "shared-sub"])
    );

    send_client_value(&mut first, json!(["CLOSE", "shared-sub"])).await;
    expect_no_relay_message(&mut first).await;

    send_client_value(&mut first, json!(["EVENT", event_to_value(&second_event)])).await;
    assert_ok(read_relay_value(&mut first).await, &second_event, true, "");
    assert_live_event(
        read_relay_value(&mut second).await,
        "shared-sub",
        &second_event,
    );
    expect_no_relay_message(&mut first).await;

    send_client_value(&mut first, json!(["EVENT", event_to_value(&second_event)])).await;
    assert_ok(
        read_relay_value(&mut first).await,
        &second_event,
        true,
        "duplicate: already have this event",
    );
    expect_no_relay_message(&mut second).await;

    send_client_value(&mut second, json!(["CLOSE", "shared-sub"])).await;
    expect_no_relay_message(&mut second).await;

    shutdown.request_shutdown();
    read_websocket_close(&mut first).await;
    read_websocket_close(&mut second).await;
    let report = timeout(Duration::from_secs(2), task)
        .await
        .expect("shutdown timeout")
        .expect("task")
        .expect("serve");
    assert_eq!(report.listen_addr(), address);

    let _ = std::fs::remove_dir_all(root);
}

#[tokio::test]
async fn websocket_public_relay_covers_query_count_ephemeral_and_rejection_flows() {
    let root = temp_root("acceptance-public-websocket");
    let _ = std::fs::remove_dir_all(&root);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
    let address = listener.local_addr().expect("address");
    let runtime = host_runtime(&root, address);
    let shutdown = runtime.shutdown_signal().clone();
    let task = tokio::spawn(serve_listener_until_shutdown(runtime, listener));
    let mut publisher = connect_nostr_socket(address).await;
    let mut subscriber = connect_nostr_socket(address).await;
    let _ = read_auth_challenge(&mut publisher).await;
    let _ = read_auth_challenge(&mut subscriber).await;
    let first = pocket_protocol_event(
        FixtureKey::Member,
        1_714_124_433,
        1,
        Vec::new(),
        "public one",
    );
    let second = pocket_protocol_event(
        FixtureKey::Admin,
        1_714_124_435,
        1,
        Vec::new(),
        "public two",
    );
    let other_kind = pocket_protocol_event(
        FixtureKey::Owner,
        1_714_124_436,
        2,
        Vec::new(),
        "public other",
    );
    let ephemeral = pocket_protocol_event(
        FixtureKey::Member,
        1_714_124_437,
        20_001,
        Vec::new(),
        "public transient",
    );
    let signature_source = pocket_protocol_event(
        FixtureKey::Owner,
        1_714_124_438,
        1,
        Vec::new(),
        "signature source",
    );
    let invalid = Event::new(
        first.id().clone(),
        first.unsigned().clone(),
        signature_source.sig().clone(),
    );

    send_client_value(
        &mut subscriber,
        json!(["REQ", "live-public", {"kinds":[1, 20001]}]),
    )
    .await;
    assert_eq!(
        read_relay_value(&mut subscriber).await,
        json!(["EOSE", "live-public"])
    );

    send_client_value(&mut publisher, json!(["EVENT", event_to_value(&invalid)])).await;
    assert_ok_message_prefix(
        read_relay_value(&mut publisher).await,
        &invalid,
        false,
        "invalid:",
    );
    expect_no_relay_message(&mut subscriber).await;

    send_client_value(&mut publisher, json!(["EVENT", event_to_value(&first)])).await;
    assert_ok(read_relay_value(&mut publisher).await, &first, true, "");
    assert_live_event(
        read_relay_value(&mut subscriber).await,
        "live-public",
        &first,
    );

    send_client_value(&mut publisher, json!(["EVENT", event_to_value(&second)])).await;
    assert_ok(read_relay_value(&mut publisher).await, &second, true, "");
    assert_live_event(
        read_relay_value(&mut subscriber).await,
        "live-public",
        &second,
    );

    send_client_value(
        &mut publisher,
        json!(["EVENT", event_to_value(&other_kind)]),
    )
    .await;
    assert_ok(
        read_relay_value(&mut publisher).await,
        &other_kind,
        true,
        "",
    );
    expect_no_relay_message(&mut subscriber).await;

    send_client_value(&mut publisher, json!(["EVENT", event_to_value(&ephemeral)])).await;
    assert_ok(read_relay_value(&mut publisher).await, &ephemeral, true, "");
    expect_no_relay_message(&mut subscriber).await;

    send_client_value(
        &mut publisher,
        json!(["COUNT", "count-kind-one", {"kinds":[1], "since": 1_714_124_433, "until": 1_714_124_435}]),
    )
    .await;
    assert_eq!(
        read_relay_value(&mut publisher).await,
        json!(["COUNT", "count-kind-one", {"count": 2}])
    );

    send_client_value(
        &mut publisher,
        json!(["COUNT", "count-ephemeral", {"kinds":[20001], "since": 1_714_124_437, "until": 1_714_124_437}]),
    )
    .await;
    assert_eq!(
        read_relay_value(&mut publisher).await,
        json!(["COUNT", "count-ephemeral", {"count": 0}])
    );

    send_client_value(
        &mut publisher,
        json!([
            "REQ",
            "query-public",
            {"kinds":[1], "limit":1},
            {"ids":[first.id().as_str(), other_kind.id().as_str()]}
        ]),
    )
    .await;
    assert_live_event(
        read_relay_value(&mut publisher).await,
        "query-public",
        &other_kind,
    );
    assert_live_event(
        read_relay_value(&mut publisher).await,
        "query-public",
        &second,
    );
    assert_live_event(
        read_relay_value(&mut publisher).await,
        "query-public",
        &first,
    );
    assert_eq!(
        read_relay_value(&mut publisher).await,
        json!(["EOSE", "query-public"])
    );

    send_client_value(&mut subscriber, json!(["CLOSE", "live-public"])).await;
    expect_no_relay_message(&mut subscriber).await;
    send_client_value(&mut publisher, json!(["CLOSE", "query-public"])).await;
    expect_no_relay_message(&mut publisher).await;

    let after_close = pocket_protocol_event(
        FixtureKey::Admin,
        1_714_124_439,
        1,
        Vec::new(),
        "after close",
    );
    send_client_value(
        &mut publisher,
        json!(["EVENT", event_to_value(&after_close)]),
    )
    .await;
    assert_ok(
        read_relay_value(&mut publisher).await,
        &after_close,
        true,
        "",
    );
    expect_no_relay_message(&mut subscriber).await;

    shutdown.request_shutdown();
    read_websocket_close(&mut publisher).await;
    read_websocket_close(&mut subscriber).await;
    let report = timeout(Duration::from_secs(2), task)
        .await
        .expect("shutdown timeout")
        .expect("task")
        .expect("serve");
    assert_eq!(report.listen_addr(), address);

    let _ = std::fs::remove_dir_all(root);
}

#[tokio::test]
async fn websocket_healthy_subscriber_receives_more_than_outbound_capacity() {
    let root = temp_root("acceptance-healthy-live-volume");
    let _ = std::fs::remove_dir_all(&root);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
    let address = listener.local_addr().expect("address");
    let runtime = host_runtime(&root, address);
    let shutdown = runtime.shutdown_signal().clone();
    let task = tokio::spawn(serve_listener_until_shutdown(runtime, listener));
    let mut publisher = connect_nostr_socket(address).await;
    let mut subscriber = connect_nostr_socket(address).await;
    let _ = read_auth_challenge(&mut publisher).await;
    let _ = read_auth_challenge(&mut subscriber).await;
    send_client_value(
        &mut subscriber,
        json!(["REQ", "healthy-live", {"kinds":[1]}]),
    )
    .await;
    assert_eq!(
        read_relay_value(&mut subscriber).await,
        json!(["EOSE", "healthy-live"])
    );
    let delivered_count = 10_u64;
    for index in 0..delivered_count {
        let event = tangle_v2_event(
            FixtureKey::Member,
            1_714_124_500 + index,
            1,
            Vec::new(),
            &format!("healthy live {index}"),
        )
        .expect("event");
        send_client_value(&mut publisher, json!(["EVENT", event_to_value(&event)])).await;
        assert_ok(read_relay_value(&mut publisher).await, &event, true, "");
        assert_live_event(
            read_relay_value(&mut subscriber).await,
            "healthy-live",
            &event,
        );
    }
    send_client_value(
        &mut subscriber,
        json!(["COUNT", "healthy-count", {"kinds":[1], "since": 1_714_124_500, "until": 1_714_124_509}]),
    )
    .await;
    assert_eq!(
        read_relay_value(&mut subscriber).await,
        json!(["COUNT", "healthy-count", {"count": delivered_count}])
    );

    shutdown.request_shutdown();
    read_websocket_close(&mut publisher).await;
    read_websocket_close(&mut subscriber).await;
    let report = timeout(Duration::from_secs(2), task)
        .await
        .expect("shutdown timeout")
        .expect("task")
        .expect("serve");
    assert_eq!(report.listen_addr(), address);

    let _ = std::fs::remove_dir_all(root);
}

#[tokio::test]
async fn websocket_nip29_group_lifecycle_state_and_live_paths_are_integrated() {
    let root = temp_root("acceptance-nip29-websocket");
    let _ = std::fs::remove_dir_all(&root);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
    let address = listener.local_addr().expect("address");
    let runtime = host_runtime(&root, address);
    let shutdown = runtime.shutdown_signal().clone();
    let task = tokio::spawn(serve_listener_until_shutdown(runtime, listener));
    let mut owner = connect_nostr_socket(address).await;
    let mut member = connect_nostr_socket(address).await;
    let mut outsider = connect_nostr_socket(address).await;
    let mut observer = connect_nostr_socket(address).await;
    let owner_challenge = read_auth_challenge(&mut owner).await;
    let member_challenge = read_auth_challenge(&mut member).await;
    let outsider_challenge = read_auth_challenge(&mut outsider).await;
    let _ = read_auth_challenge(&mut observer).await;
    let auth_created_at = current_unix_timestamp();

    authenticate_client(
        &mut owner,
        FixtureKey::Owner,
        &owner_challenge,
        auth_created_at,
    )
    .await;
    authenticate_client(
        &mut member,
        FixtureKey::Member,
        &member_challenge,
        auth_created_at.saturating_add(1),
    )
    .await;
    authenticate_client(
        &mut outsider,
        FixtureKey::Outsider,
        &outsider_challenge,
        auth_created_at.saturating_add(2),
    )
    .await;

    let create = tangle_v2_group_create_event(FixtureKey::Owner, "SocketFarm", 1_714_124_440, &[])
        .expect("create");
    send_client_value(&mut owner, json!(["EVENT", event_to_value(&create)])).await;
    assert_ok(read_relay_value(&mut owner).await, &create, true, "");

    let denied_join =
        tangle_v2_join_event(FixtureKey::Outsider, "SocketFarm", 1_714_124_441).expect("join");
    send_client_value(
        &mut outsider,
        json!(["EVENT", event_to_value(&denied_join)]),
    )
    .await;
    assert_ok(
        read_relay_value(&mut outsider).await,
        &denied_join,
        false,
        "restricted: group is unavailable",
    );

    let metadata = tangle_v2_group_metadata_event(
        FixtureKey::Owner,
        "SocketFarm",
        "Socket Market",
        1_714_124_442,
        &[],
    )
    .expect("metadata");
    send_client_value(&mut owner, json!(["EVENT", event_to_value(&metadata)])).await;
    assert_ok(read_relay_value(&mut owner).await, &metadata, true, "");

    let put_member = tangle_v2_put_user_event(
        FixtureKey::Owner,
        "SocketFarm",
        FixtureKey::Member,
        1_714_124_443,
    )
    .expect("put member");
    send_client_value(&mut owner, json!(["EVENT", event_to_value(&put_member)])).await;
    assert_ok(read_relay_value(&mut owner).await, &put_member, true, "");

    for (subscription_id, kind) in [
        ("metadata-count", KIND_GROUP_METADATA),
        ("admins-count", KIND_GROUP_ADMINS),
        ("members-count", KIND_GROUP_MEMBERS),
    ] {
        send_client_value(
            &mut observer,
            json!(["COUNT", subscription_id, {"kinds":[kind], "#d":["SocketFarm"]}]),
        )
        .await;
        assert_eq!(
            read_relay_value(&mut observer).await,
            json!(["COUNT", subscription_id, {"count": 1}])
        );
    }

    for (subscription_id, kind) in [
        ("metadata-state", KIND_GROUP_METADATA),
        ("admins-state", KIND_GROUP_ADMINS),
        ("members-state", KIND_GROUP_MEMBERS),
    ] {
        send_client_value(
            &mut observer,
            json!(["REQ", subscription_id, {"kinds":[kind], "#d":["SocketFarm"]}]),
        )
        .await;
        assert_relay_event_kind_tag(
            read_relay_value(&mut observer).await,
            subscription_id,
            kind,
            "d",
            "SocketFarm",
        );
        assert_eq!(
            read_relay_value(&mut observer).await,
            json!(["EOSE", subscription_id])
        );
        send_client_value(&mut observer, json!(["CLOSE", subscription_id])).await;
        expect_no_relay_message(&mut observer).await;
    }

    send_client_value(
        &mut observer,
        json!(["REQ", "group-live", {"kinds":[1], "#h":["SocketFarm"]}]),
    )
    .await;
    assert_eq!(
        read_relay_value(&mut observer).await,
        json!(["EOSE", "group-live"])
    );

    let group_note = tangle_v2_group_event(
        FixtureKey::Member,
        "SocketFarm",
        1_714_124_444,
        1,
        "harvest",
    )
    .expect("group note");
    send_client_value(&mut member, json!(["EVENT", event_to_value(&group_note)])).await;
    assert_ok(read_relay_value(&mut member).await, &group_note, true, "");
    assert_live_event(
        read_relay_value(&mut observer).await,
        "group-live",
        &group_note,
    );

    send_client_value(
        &mut observer,
        json!(["COUNT", "group-note-count", {"kinds":[1], "#h":["SocketFarm"]}]),
    )
    .await;
    assert_eq!(
        read_relay_value(&mut observer).await,
        json!(["COUNT", "group-note-count", {"count": 1}])
    );

    send_client_value(
        &mut observer,
        json!(["REQ", "group-note-query", {"kinds":[1], "#h":["SocketFarm"]}]),
    )
    .await;
    assert_live_event(
        read_relay_value(&mut observer).await,
        "group-note-query",
        &group_note,
    );
    assert_eq!(
        read_relay_value(&mut observer).await,
        json!(["EOSE", "group-note-query"])
    );

    shutdown.request_shutdown();
    read_websocket_close(&mut owner).await;
    read_websocket_close(&mut member).await;
    read_websocket_close(&mut outsider).await;
    read_websocket_close(&mut observer).await;
    let report = timeout(Duration::from_secs(2), task)
        .await
        .expect("shutdown timeout")
        .expect("task")
        .expect("serve");
    assert_eq!(report.listen_addr(), address);

    let _ = std::fs::remove_dir_all(root);
}

#[tokio::test]
async fn websocket_private_and_hidden_groups_do_not_leak_through_query_count_or_live() {
    let root = temp_root("acceptance-privacy-websocket");
    let _ = std::fs::remove_dir_all(&root);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
    let address = listener.local_addr().expect("address");
    let runtime = host_runtime(&root, address);
    let shutdown = runtime.shutdown_signal().clone();
    let task = tokio::spawn(serve_listener_until_shutdown(runtime, listener));
    let mut owner_writer = connect_nostr_socket(address).await;
    let mut owner_reader = connect_nostr_socket(address).await;
    let mut member_writer = connect_nostr_socket(address).await;
    let mut member_reader = connect_nostr_socket(address).await;
    let mut observer = connect_nostr_socket(address).await;
    let owner_writer_challenge = read_auth_challenge(&mut owner_writer).await;
    let owner_reader_challenge = read_auth_challenge(&mut owner_reader).await;
    let member_writer_challenge = read_auth_challenge(&mut member_writer).await;
    let member_reader_challenge = read_auth_challenge(&mut member_reader).await;
    let _ = read_auth_challenge(&mut observer).await;
    let auth_created_at = current_unix_timestamp();

    authenticate_client(
        &mut owner_writer,
        FixtureKey::Owner,
        &owner_writer_challenge,
        auth_created_at,
    )
    .await;
    authenticate_client(
        &mut owner_reader,
        FixtureKey::Owner,
        &owner_reader_challenge,
        auth_created_at.saturating_add(1),
    )
    .await;
    authenticate_client(
        &mut member_writer,
        FixtureKey::Member,
        &member_writer_challenge,
        auth_created_at.saturating_add(2),
    )
    .await;
    authenticate_client(
        &mut member_reader,
        FixtureKey::Member,
        &member_reader_challenge,
        auth_created_at.saturating_add(3),
    )
    .await;

    let private_create = pocket_protocol_group_create_event(
        FixtureKey::Owner,
        "PrivateSocket",
        1_714_124_450,
        &["private"],
    );
    send_client_value(
        &mut owner_writer,
        json!(["EVENT", event_to_value(&private_create)]),
    )
    .await;
    assert_ok(
        read_relay_value(&mut owner_writer).await,
        &private_create,
        true,
        "",
    );

    let private_put = pocket_protocol_put_user_event(
        FixtureKey::Owner,
        "PrivateSocket",
        FixtureKey::Member,
        1_714_124_451,
    );
    send_client_value(
        &mut owner_writer,
        json!(["EVENT", event_to_value(&private_put)]),
    )
    .await;
    assert_ok(
        read_relay_value(&mut owner_writer).await,
        &private_put,
        true,
        "",
    );

    assert_count_message(
        &mut observer,
        "private-metadata-public-count",
        json!({"kinds":[KIND_GROUP_METADATA], "#d":["PrivateSocket"]}),
        1,
    )
    .await;
    assert_count_message(
        &mut observer,
        "private-admins-public-count",
        json!({"kinds":[KIND_GROUP_ADMINS], "#d":["PrivateSocket"]}),
        1,
    )
    .await;
    assert_count_message(
        &mut observer,
        "private-members-public-count",
        json!({"kinds":[KIND_GROUP_MEMBERS], "#d":["PrivateSocket"]}),
        0,
    )
    .await;
    assert_count_message(
        &mut member_reader,
        "private-members-member-count",
        json!({"kinds":[KIND_GROUP_MEMBERS], "#d":["PrivateSocket"]}),
        1,
    )
    .await;
    assert_req_kind_tag_then_eose(
        &mut observer,
        "private-metadata-public-query",
        json!({"kinds":[KIND_GROUP_METADATA], "#d":["PrivateSocket"]}),
        KIND_GROUP_METADATA,
        "d",
        "PrivateSocket",
    )
    .await;
    assert_req_kind_tag_then_eose(
        &mut observer,
        "private-admins-public-query",
        json!({"kinds":[KIND_GROUP_ADMINS], "#d":["PrivateSocket"]}),
        KIND_GROUP_ADMINS,
        "d",
        "PrivateSocket",
    )
    .await;
    assert_redacted_req_closed(
        &mut observer,
        "private-members-public-query",
        json!({"kinds":[KIND_GROUP_MEMBERS], "#d":["PrivateSocket"]}),
    )
    .await;
    assert_req_kind_tag_then_eose(
        &mut member_reader,
        "private-members-member-query",
        json!({"kinds":[KIND_GROUP_MEMBERS], "#d":["PrivateSocket"]}),
        KIND_GROUP_MEMBERS,
        "d",
        "PrivateSocket",
    )
    .await;

    send_client_value(
        &mut observer,
        json!(["REQ", "private-public-live", {"kinds":[1], "#h":["PrivateSocket"]}]),
    )
    .await;
    assert_eq!(
        read_relay_value(&mut observer).await,
        json!(["EOSE", "private-public-live"])
    );
    send_client_value(
        &mut member_reader,
        json!(["REQ", "private-member-live", {"kinds":[1], "#h":["PrivateSocket"]}]),
    )
    .await;
    assert_eq!(
        read_relay_value(&mut member_reader).await,
        json!(["EOSE", "private-member-live"])
    );

    let private_note = pocket_protocol_group_event(
        FixtureKey::Member,
        "PrivateSocket",
        1_714_124_452,
        1,
        "private harvest",
    );
    send_client_value(
        &mut member_writer,
        json!(["EVENT", event_to_value(&private_note)]),
    )
    .await;
    assert_ok(
        read_relay_value(&mut member_writer).await,
        &private_note,
        true,
        "",
    );
    assert_live_event(
        read_relay_value(&mut member_reader).await,
        "private-member-live",
        &private_note,
    );
    expect_no_relay_message(&mut observer).await;
    assert_count_message(
        &mut observer,
        "private-public-count",
        json!({"kinds":[1], "#h":["PrivateSocket"]}),
        0,
    )
    .await;
    assert_count_message(
        &mut member_reader,
        "private-member-count",
        json!({"kinds":[1], "#h":["PrivateSocket"]}),
        1,
    )
    .await;
    assert_count_closed(
        &mut observer,
        "private-public-broad-count",
        json!({"kinds":[1], "#h":["PrivateSocket"], "limit":500}),
        "restricted: count filters are too broad or expensive",
    )
    .await;
    send_client_value(
        &mut observer,
        json!(["COUNT", "private-approx-count", {"kinds":[1], "#h":["PrivateSocket"], "approximate":true}]),
    )
    .await;
    assert_eq!(
        read_relay_value(&mut observer).await,
        json!([
            "NOTICE",
            "invalid: filter field `approximate` is unsupported"
        ])
    );
    assert_redacted_req_closed(
        &mut observer,
        "private-public-query",
        json!({"kinds":[1], "#h":["PrivateSocket"]}),
    )
    .await;
    assert_req_event_then_eose(
        &mut member_reader,
        "private-member-query",
        json!({"kinds":[1], "#h":["PrivateSocket"]}),
        &private_note,
    )
    .await;

    let hidden_create = pocket_protocol_group_create_event(
        FixtureKey::Owner,
        "HiddenSocket",
        1_714_124_453,
        &["hidden"],
    );
    send_client_value(
        &mut owner_writer,
        json!(["EVENT", event_to_value(&hidden_create)]),
    )
    .await;
    assert_ok(
        read_relay_value(&mut owner_writer).await,
        &hidden_create,
        true,
        "",
    );

    let hidden_put = pocket_protocol_put_user_event(
        FixtureKey::Owner,
        "HiddenSocket",
        FixtureKey::Member,
        1_714_124_454,
    );
    send_client_value(
        &mut owner_writer,
        json!(["EVENT", event_to_value(&hidden_put)]),
    )
    .await;
    assert_ok(
        read_relay_value(&mut owner_writer).await,
        &hidden_put,
        true,
        "",
    );

    for (subscription_id, kind) in [
        ("hidden-metadata-public-count", KIND_GROUP_METADATA),
        ("hidden-admins-public-count", KIND_GROUP_ADMINS),
        ("hidden-members-public-count", KIND_GROUP_MEMBERS),
    ] {
        assert_count_message(
            &mut observer,
            subscription_id,
            json!({"kinds":[kind], "#d":["HiddenSocket"]}),
            0,
        )
        .await;
    }
    for (subscription_id, kind) in [
        ("hidden-metadata-owner-count", KIND_GROUP_METADATA),
        ("hidden-admins-owner-count", KIND_GROUP_ADMINS),
        ("hidden-members-owner-count", KIND_GROUP_MEMBERS),
    ] {
        assert_count_message(
            &mut owner_reader,
            subscription_id,
            json!({"kinds":[kind], "#d":["HiddenSocket"]}),
            1,
        )
        .await;
    }
    for (subscription_id, kind) in [
        ("hidden-metadata-public-query", KIND_GROUP_METADATA),
        ("hidden-admins-public-query", KIND_GROUP_ADMINS),
        ("hidden-members-public-query", KIND_GROUP_MEMBERS),
    ] {
        assert_redacted_req_closed(
            &mut observer,
            subscription_id,
            json!({"kinds":[kind], "#d":["HiddenSocket"]}),
        )
        .await;
    }
    for (subscription_id, kind) in [
        ("hidden-metadata-owner-query", KIND_GROUP_METADATA),
        ("hidden-admins-owner-query", KIND_GROUP_ADMINS),
        ("hidden-members-owner-query", KIND_GROUP_MEMBERS),
    ] {
        assert_req_kind_tag_then_eose(
            &mut owner_reader,
            subscription_id,
            json!({"kinds":[kind], "#d":["HiddenSocket"]}),
            kind,
            "d",
            "HiddenSocket",
        )
        .await;
    }

    send_client_value(
        &mut observer,
        json!(["REQ", "hidden-public-live", {"kinds":[1], "#h":["HiddenSocket"]}]),
    )
    .await;
    assert_eq!(
        read_relay_value(&mut observer).await,
        json!(["EOSE", "hidden-public-live"])
    );
    send_client_value(
        &mut owner_reader,
        json!(["REQ", "hidden-owner-live", {"kinds":[1], "#h":["HiddenSocket"]}]),
    )
    .await;
    assert_eq!(
        read_relay_value(&mut owner_reader).await,
        json!(["EOSE", "hidden-owner-live"])
    );
    send_client_value(
        &mut member_reader,
        json!(["REQ", "hidden-member-live", {"kinds":[1], "#h":["HiddenSocket"]}]),
    )
    .await;
    assert_eq!(
        read_relay_value(&mut member_reader).await,
        json!(["EOSE", "hidden-member-live"])
    );

    let hidden_note = pocket_protocol_group_event(
        FixtureKey::Owner,
        "HiddenSocket",
        1_714_124_455,
        1,
        "hidden harvest",
    );
    send_client_value(
        &mut owner_writer,
        json!(["EVENT", event_to_value(&hidden_note)]),
    )
    .await;
    assert_ok(
        read_relay_value(&mut owner_writer).await,
        &hidden_note,
        true,
        "",
    );
    assert_live_event(
        read_relay_value(&mut owner_reader).await,
        "hidden-owner-live",
        &hidden_note,
    );
    assert_live_event(
        read_relay_value(&mut member_reader).await,
        "hidden-member-live",
        &hidden_note,
    );
    expect_no_relay_message(&mut observer).await;
    assert_count_message(
        &mut observer,
        "hidden-public-count",
        json!({"kinds":[1], "#h":["HiddenSocket"]}),
        0,
    )
    .await;
    assert_count_message(
        &mut owner_reader,
        "hidden-owner-count",
        json!({"kinds":[1], "#h":["HiddenSocket"]}),
        1,
    )
    .await;
    assert_count_closed(
        &mut observer,
        "hidden-public-broad-count",
        json!({"kinds":[1], "#h":["HiddenSocket"], "limit":500}),
        "restricted: count filters are too broad or expensive",
    )
    .await;
    send_client_value(
        &mut observer,
        json!(["COUNT", "hidden-approx-count", {"kinds":[1], "#h":["HiddenSocket"], "approximate":true}]),
    )
    .await;
    assert_eq!(
        read_relay_value(&mut observer).await,
        json!([
            "NOTICE",
            "invalid: filter field `approximate` is unsupported"
        ])
    );
    assert_redacted_req_closed(
        &mut observer,
        "hidden-public-query",
        json!({"kinds":[1], "#h":["HiddenSocket"]}),
    )
    .await;
    assert_req_event_then_eose(
        &mut owner_reader,
        "hidden-owner-query",
        json!({"kinds":[1], "#h":["HiddenSocket"]}),
        &hidden_note,
    )
    .await;

    let metrics = wait_for_http_ok(address, "/.well-known/tangle/metrics", None).await;
    for private_value in [
        "PrivateSocket",
        "HiddenSocket",
        "private harvest",
        "hidden harvest",
        "private-public-broad-count",
        "hidden-public-broad-count",
        "private-approx-count",
        "hidden-approx-count",
    ] {
        assert!(!metrics.contains(private_value));
    }
    let metrics_body = metrics.split_once("\r\n\r\n").expect("metrics body").1;
    let metrics_value: Value = serde_json::from_str(metrics_body).expect("metrics json");
    assert_eq!(metrics_value["tangle_count_refusals_total"], 2);
    assert_eq!(metrics_value["tangle_broad_query_rejections_total"], 2);
    assert!(
        metrics_value["tangle_query_candidates_scanned_total"]
            .as_u64()
            .expect("candidates")
            >= metrics_value["tangle_query_redacted_events_total"]
                .as_u64()
                .expect("redacted")
    );
    assert!(
        metrics_value["tangle_query_redacted_events_total"]
            .as_u64()
            .expect("redacted")
            >= 2
    );

    shutdown.request_shutdown();
    read_websocket_close(&mut owner_writer).await;
    read_websocket_close(&mut owner_reader).await;
    read_websocket_close(&mut member_writer).await;
    read_websocket_close(&mut member_reader).await;
    read_websocket_close(&mut observer).await;
    let report = timeout(Duration::from_secs(2), task)
        .await
        .expect("shutdown timeout")
        .expect("task")
        .expect("serve");
    assert_eq!(report.listen_addr(), address);

    let _ = std::fs::remove_dir_all(root);
}

#[tokio::test]
async fn nip11_includes_cors_headers_and_truthful_supported_nips() {
    let root = temp_root("acceptance-nip11");
    let _ = std::fs::remove_dir_all(&root);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
    let address = listener.local_addr().expect("address");
    let runtime = host_runtime(&root, address);
    let shutdown = runtime.shutdown_signal().clone();
    let task = tokio::spawn(serve_listener_until_shutdown(runtime, listener));

    let response = wait_for_http_ok(address, "/", Some("application/nostr+json")).await;
    let lower = response.to_ascii_lowercase();
    assert!(lower.contains("content-type: application/nostr+json"));
    assert!(lower.contains("access-control-allow-origin: *"));
    assert!(lower.contains("access-control-allow-headers: *"));
    assert!(lower.contains("access-control-allow-methods: *"));

    let document = serde_json::from_str::<Value>(response_body(&response)).expect("nip11 json");
    assert_eq!(document["supported_nips"], json!([1, 11, 29, 42, 45, 70]));
    assert!(
        !document["supported_nips"]
            .as_array()
            .expect("supported nips")
            .contains(&json!(50))
    );
    assert!(
        !document["supported_nips"]
            .as_array()
            .expect("supported nips")
            .contains(&json!(77))
    );
    assert!(
        !document["supported_nips"]
            .as_array()
            .expect("supported nips")
            .contains(&json!(99))
    );

    shutdown.request_shutdown();
    let report = timeout(Duration::from_secs(2), task)
        .await
        .expect("shutdown timeout")
        .expect("task")
        .expect("serve");
    assert_eq!(report.listen_addr(), address);

    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn auth_rejects_events_outside_created_at_skew() {
    let mut auth = BaseAuthState::new(TANGLE_V2_RELAY_URL, 300, 10).expect("auth");

    assert_eq!(
        auth.issue_challenge("challenge-a", UnixTimestamp::new(100))
            .expect("challenge"),
        RelayMessage::Auth("challenge-a".to_owned())
    );

    authenticate_pocket_event_for_test(
        &mut auth,
        &tangle_v2_auth_event(FixtureKey::Owner, "challenge-a", 100).expect("fresh"),
        UnixTimestamp::new(100),
    )
    .expect("fresh");

    assert_eq!(
        authenticate_pocket_event_for_test(
            &mut auth,
            &tangle_v2_auth_event(FixtureKey::Admin, "challenge-a", 89).expect("auth"),
            UnixTimestamp::new(100),
        )
        .expect_err("stale")
        .prefixed_message(),
        "auth-required: auth event created_at is outside configured skew"
    );
    assert_eq!(
        authenticate_pocket_event_for_test(
            &mut auth,
            &tangle_v2_auth_event(FixtureKey::Member, "challenge-a", 111).expect("auth"),
            UnixTimestamp::new(100),
        )
        .expect_err("future")
        .prefixed_message(),
        "auth-required: auth event created_at is outside configured skew"
    );
}

#[test]
fn protected_events_require_author_auth_before_nip70_is_advertised() {
    let root = temp_root("acceptance-nip70");
    let _ = std::fs::remove_dir_all(&root);
    let config = runtime_config(&root, SocketAddr::from(([127, 0, 0, 1], 0)));
    let document = BaseRelayInfoConfig::new("tangle", &config)
        .expect("info config")
        .build_document()
        .expect("document");
    let relay = config.open_relay().expect("relay");
    let protected = tangle_v2_event(
        FixtureKey::Member,
        1_714_124_433,
        1,
        vec![Tag::from_parts("-", &[]).expect("protected")],
        "protected",
    )
    .expect("protected event");
    let mut auth = BaseAuthState::new(TANGLE_V2_RELAY_URL, 300, 10).expect("auth");
    auth.issue_challenge("challenge-a", UnixTimestamp::new(1_714_124_433))
        .expect("challenge");
    authenticate_pocket_event_for_test(
        &mut auth,
        &tangle_v2_auth_event(FixtureKey::Member, "challenge-a", 1_714_124_433).expect("auth"),
        UnixTimestamp::new(1_714_124_433),
    )
    .expect("author auth");

    assert!(document.supported_nips.contains(&70));
    assert_eq!(
        relay.handle_event(protected.clone()).expect("unauth"),
        RelayMessage::Ok {
            event_id: protected.id().clone(),
            accepted: false,
            message: "auth-required: protected event requires authenticated event author"
                .to_owned()
        }
    );
    assert_eq!(
        relay
            .handle_event_with_auth(protected.clone(), &auth)
            .expect("author write"),
        RelayMessage::Ok {
            event_id: protected.id().clone(),
            accepted: true,
            message: String::new()
        }
    );

    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn negentropy_remains_unconfigurable_and_unadvertised_until_read_gated() {
    let root = temp_root("acceptance-negentropy");
    let mut raw = runtime_config_value(&root);
    raw.as_object_mut()
        .expect("config object")
        .insert("negentropy".to_owned(), json!({"enabled": true}));

    let error = serde_json::from_value::<tangle_runtime::config::EmbeddedRelayConfig>(raw.clone())
        .err()
        .expect("negentropy rejected");
    assert!(error.to_string().contains("unknown field `negentropy`"));

    raw.as_object_mut()
        .expect("config object")
        .remove("negentropy")
        .expect("negentropy field");
    let config = runtime_from_settings(SocketAddr::from(([127, 0, 0, 1], 0)), raw);
    let document = BaseRelayInfoConfig::new("tangle", &config)
        .expect("info config")
        .build_document()
        .expect("document");
    assert!(!document.supported_nips.contains(&77));

    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn private_but_not_hidden_group_metadata_remains_visible() {
    let owner = phase2_pubkey("1");
    let projection = phase2_projection_with_group(
        "Farm",
        phase2_metadata(true, false, false, false),
        owner.clone(),
    );
    let authority = GroupAuthority::new([owner.clone()], Vec::<PublicKeyHex>::new());
    let gate = GroupReadGate::new(&projection, &authority);

    assert_eq!(
        gate.screen_event(
            &pocket_event_for_test(&phase2_snapshot_event(KIND_GROUP_METADATA, "Farm")),
            None,
            Default::default()
        )
        .expect("metadata"),
        GroupReadDecision::Visible
    );
    assert_eq!(
        gate.screen_event(
            &pocket_event_for_test(&phase2_snapshot_event(KIND_GROUP_ADMINS, "Farm")),
            None,
            Default::default()
        )
        .expect("admins"),
        GroupReadDecision::Visible
    );
    assert_eq!(
        gate.screen_event(
            &pocket_event_for_test(&phase2_snapshot_event(KIND_GROUP_MEMBERS, "Farm")),
            None,
            Default::default()
        )
        .expect("members"),
        GroupReadDecision::Hidden
    );

    let hidden_projection =
        phase2_projection_with_group("Hidden", phase2_metadata(false, false, true, false), owner);
    let hidden_gate = GroupReadGate::new(&hidden_projection, &authority);
    assert_eq!(
        hidden_gate
            .screen_event(
                &pocket_event_for_test(&phase2_snapshot_event(KIND_GROUP_METADATA, "Hidden")),
                None,
                Default::default()
            )
            .expect("hidden metadata"),
        GroupReadDecision::Hidden
    );
}

#[test]
fn public_join_defaults_false() {
    let owner = phase2_pubkey("1");
    let joiner = phase2_pubkey("2");
    let projection = phase2_projection_with_group(
        "Farm",
        phase2_metadata(false, false, false, false),
        owner.clone(),
    );
    let authority = GroupAuthority::new([owner], Vec::<PublicKeyHex>::new());
    let policy = GroupWritePolicy::new(&projection, &authority, GroupPolicyConfig::strict());
    let join = phase2_group_event(KIND_GROUP_JOIN_REQUEST, "Farm", joiner.clone());
    let join_pocket = pocket_event_for_test(&join);
    let error = policy
        .check_event(
            &join_pocket,
            &GroupEventClass::Normal {
                group_id: GroupId::new("Farm").expect("group"),
            },
            &GroupAuthContext::new([joiner]),
        )
        .expect_err("join");

    assert_eq!(error.kind(), GroupErrorKind::GroupUnavailable);
    assert_eq!(error.prefixed_message(), "restricted: group is unavailable");
}

#[test]
fn duplicate_join_and_leave_use_duplicate_prefix() {
    let owner = phase2_pubkey("1");
    let member = phase2_pubkey("2");
    let outsider = phase2_pubkey("3");
    let mut projection = phase2_projection_with_group(
        "Farm",
        phase2_metadata(false, false, false, false),
        owner.clone(),
    );
    projection.put_member(
        GroupId::new("Farm").expect("group"),
        MemberState::new(
            member.clone(),
            MemberStatus::Member,
            Default::default(),
            phase2_event_id("20"),
            phase2_order_tuple(20, "20", 2),
        ),
    );
    let authority = GroupAuthority::new([owner], Vec::<PublicKeyHex>::new());
    let policy = GroupWritePolicy::new(
        &projection,
        &authority,
        GroupPolicyConfig::new(true, false).expect("policy"),
    );

    let duplicate_join = policy
        .check_event(
            &pocket_event_for_test(&phase2_group_event(
                KIND_GROUP_JOIN_REQUEST,
                "Farm",
                member.clone(),
            )),
            &GroupEventClass::Normal {
                group_id: GroupId::new("Farm").expect("group"),
            },
            &GroupAuthContext::new([member]),
        )
        .expect_err("duplicate join");
    assert_eq!(
        duplicate_join.prefixed_message(),
        "duplicate: group member already exists"
    );

    let duplicate_leave = policy
        .check_event(
            &pocket_event_for_test(&phase2_group_event(
                KIND_GROUP_LEAVE_REQUEST,
                "Farm",
                outsider.clone(),
            )),
            &GroupEventClass::Normal {
                group_id: GroupId::new("Farm").expect("group"),
            },
            &GroupAuthContext::new([outsider]),
        )
        .expect_err("duplicate leave");
    assert_eq!(
        duplicate_leave.prefixed_message(),
        "duplicate: group member does not exist"
    );
}

#[test]
fn closed_groups_use_strict_nip29_semantics_without_compatibility_flag() {
    let owner = phase2_pubkey("1");
    let outsider = phase2_pubkey("2");
    let projection = phase2_projection_with_group(
        "Closed",
        phase2_metadata(false, false, false, true),
        owner.clone(),
    );
    let authority = GroupAuthority::new([owner], Vec::<PublicKeyHex>::new());
    let policy = GroupWritePolicy::new(
        &projection,
        &authority,
        GroupPolicyConfig::new(true, false).expect("policy"),
    );

    let join_error = policy
        .check_event(
            &pocket_event_for_test(&phase2_group_event(
                KIND_GROUP_JOIN_REQUEST,
                "Closed",
                outsider.clone(),
            )),
            &GroupEventClass::Normal {
                group_id: GroupId::new("Closed").expect("group"),
            },
            &GroupAuthContext::new([outsider.clone()]),
        )
        .expect_err("closed join");
    assert_eq!(join_error.kind(), GroupErrorKind::GroupUnavailable);
    assert_eq!(
        join_error.prefixed_message(),
        "restricted: group is unavailable"
    );

    assert_eq!(
        policy
            .check_event(
                &pocket_event_for_test(&phase2_group_event(1, "Closed", outsider.clone())),
                &GroupEventClass::Normal {
                    group_id: GroupId::new("Closed").expect("group"),
                },
                &GroupAuthContext::new([outsider]),
            )
            .expect("normal write"),
        GroupWriteDecision::Accept
    );

    let error = parse_group_runtime_config_json(
        r#"{"enabled": false, "policy": {"compat_closed_means_restricted": true}}"#,
    )
    .expect_err("compat");
    assert!(
        error
            .message()
            .contains("unknown field `compat_closed_means_restricted`")
    );
}

#[test]
fn req_count_and_live_fanout_share_one_group_read_gate() {
    let relay_core = include_str!("../src/relay/core.rs");
    let runtime = include_str!("../src/runtime.rs");

    assert_eq!(
        relay_core
            .matches("fn group_read_gate_visible_to_auth")
            .count(),
        1
    );
    assert_eq!(
        relay_core
            .matches("Self::group_read_gate_visible_to_auth")
            .count(),
        3
    );
    assert_eq!(
        runtime
            .matches("BaseRelay::group_read_gate_visible_to_auth")
            .count(),
        3
    );
    assert!(!relay_core.contains("fn event_visible_to_auth("));
    assert!(!relay_core.contains("fn pocket_event_visible_to_auth("));
}

#[test]
fn runtime_event_handling_does_not_lock_relay_state() {
    let runtime = include_str!("../src/runtime.rs");
    let event_branch = runtime
        .split("RuntimeClientMessage::Event(pocket_event) => {")
        .nth(1)
        .expect("event branch")
        .split("RuntimeClientMessage::Req")
        .next()
        .expect("req branch");

    assert!(!event_branch.contains("relay.lock().await"));
    assert!(!event_branch.contains("pocket_event_to_tangle(&pocket_event)?"));
    assert!(event_branch.contains("handle_pocket_event_with_auth_report(&pocket_event, auth)?"));
}

#[test]
fn runtime_req_handling_does_not_lock_relay_state() {
    let runtime = include_str!("../src/runtime.rs");
    let req_branch = runtime
        .split("RuntimeClientMessage::Req {")
        .nth(1)
        .expect("req branch")
        .split("RuntimeClientMessage::Count")
        .next()
        .expect("count branch");
    let query_helper = runtime
        .split("pub(crate) async fn query_req_with_auth")
        .nth(1)
        .expect("query helper")
        .split("pub async fn event_by_offset_with_auth")
        .next()
        .expect("offset helper");

    assert!(!req_branch.contains("relay.lock().await"));
    assert!(!query_helper.contains("relay.lock().await"));
    assert!(!req_branch.contains("runtime_filters_to_protocol(filters, search_present)?"));
    assert!(req_branch.contains("validate_pocket_filters(&filters)?"));
    assert!(req_branch.contains("rate_limit_req_pocket("));
    assert!(req_branch.contains("query_req_with_auth_report("));
    assert!(query_helper.contains("query_req_with_auth_report("));
}

#[test]
fn runtime_count_handling_does_not_lock_relay_state() {
    let runtime = include_str!("../src/runtime.rs");
    let count_branch = runtime
        .split(
            "            RuntimeClientMessage::Count {\n                subscription_id,\n                filters,\n                search_present,\n            } => {",
        )
        .nth(1)
        .expect("count branch")
        .split("RuntimeClientMessage::Auth")
        .next()
        .expect("auth branch");

    assert!(!count_branch.contains("relay.lock().await"));
    assert!(!count_branch.contains("runtime_filters_to_protocol("));
    assert!(count_branch.contains("validate_pocket_filters(&filters)?"));
    assert!(count_branch.contains("rate_limit_count_pocket("));
    assert!(count_branch.contains("handle_count_with_auth_report("));
    assert!(count_branch.contains("search_present"));
}

#[test]
fn relay_core_exposes_pocket_native_req_and_fanout_boundaries() {
    let relay_core = include_str!("../src/relay/core.rs");

    assert!(relay_core.contains("pub fn handle_pocket_req("));
    assert!(relay_core.contains("pub fn handle_pocket_req_with_auth("));
    assert!(relay_core.contains("pub fn fanout_pocket("));
    assert!(relay_core.contains("pub fn fanout_pocket_with_group_auth("));
    assert!(!relay_core.contains("pub fn handle_req("));
    assert!(!relay_core.contains("pub fn handle_req_with_auth("));
    assert!(!relay_core.contains("pub fn fanout("));
    assert!(!relay_core.contains("pub fn fanout_with_group_auth("));
    assert!(!relay_core.contains("pub fn query_events_with_auth("));
    assert!(!relay_core.contains("pub fn validate_event("));
    assert!(!relay_core.contains("pub fn validate_filters("));
    assert!(relay_core.contains("handle_protocol_req_for_test"));
    assert!(relay_core.contains("fanout_protocol_for_test"));
}

#[test]
fn runtime_live_fanout_offset_lookup_does_not_lock_relay_state() {
    let runtime = include_str!("../src/runtime.rs");
    let fanout_helper = runtime
        .split("pub(crate) async fn fanout_event_offset")
        .nth(1)
        .expect("fanout helper")
        .split("pub async fn shutdown")
        .next()
        .expect("shutdown helper");

    assert!(!fanout_helper.contains("relay.lock().await"));
    assert!(fanout_helper.contains("self.inner.store.event_by_offset"));
    assert!(fanout_helper.contains("BaseRelay::group_read_gate_visible_to_auth"));
}

#[test]
fn runtime_shared_shell_does_not_keep_transitional_base_relay_mutex() {
    let runtime = include_str!("../src/runtime.rs");
    let shared_shell = runtime
        .split("struct RelayRuntimeShared {")
        .nth(1)
        .expect("shared shell")
        .split("impl RelayRuntimeShared")
        .next()
        .expect("shared shell fields");
    let handle_impl = runtime
        .split("impl RelayRuntimeHandle")
        .nth(1)
        .expect("runtime handle")
        .split("fn auth_response_failed")
        .next()
        .expect("runtime handle body");

    assert!(!runtime.contains("Mutex<BaseRelay>"));
    assert!(!runtime.contains("relay.lock().await"));
    assert!(!shared_shell.contains("relay:"));
    assert!(handle_impl.contains("BaseRelay::handle_pocket_auth_with_limits"));
    assert!(handle_impl.contains("self.inner.store.sync()?"));
}

#[test]
fn runtime_hot_path_does_not_stringify_and_reparse_events() {
    let conversion_boundary = include_str!("../src/pocket_conversion.rs");
    for forbidden in [
        "event_to_value",
        "filter_to_value",
        "parse_event_json",
        "parse_pocket_event_json",
        "parse_pocket_filter_json",
        ".as_json()",
    ] {
        assert!(
            !conversion_boundary.contains(forbidden),
            "runtime Pocket conversion boundary contains forbidden JSON bridge `{forbidden}`"
        );
    }
}

#[test]
fn projection_and_outbox_recover_from_canonical_pocket_events() {
    let root = temp_root("acceptance-recovery");
    let _ = std::fs::remove_dir_all(&root);
    let config = runtime_config(&root, "127.0.0.1:0".parse().expect("listen addr"));
    let mut auth = config.auth_state().expect("auth");
    auth.issue_challenge("recovery-challenge", UnixTimestamp::new(1_714_124_470))
        .expect("challenge");
    let owner_auth = tangle_v2_auth_event(FixtureKey::Owner, "recovery-challenge", 1_714_124_470)
        .expect("owner auth");
    let member_auth = tangle_v2_auth_event(FixtureKey::Member, "recovery-challenge", 1_714_124_471)
        .expect("member auth");
    authenticate_pocket_event_for_test(&mut auth, &owner_auth, UnixTimestamp::new(1_714_124_470))
        .expect("owner");
    authenticate_pocket_event_for_test(&mut auth, &member_auth, UnixTimestamp::new(1_714_124_471))
        .expect("member");
    let create =
        tangle_v2_group_create_event(FixtureKey::Owner, "RecoverSocket", 1_714_124_472, &[])
            .expect("create");
    let put_member = tangle_v2_put_user_event(
        FixtureKey::Owner,
        "RecoverSocket",
        FixtureKey::Member,
        1_714_124_473,
    )
    .expect("put member");
    let note = tangle_v2_group_event(
        FixtureKey::Member,
        "RecoverSocket",
        1_714_124_474,
        1,
        "recover harvest",
    )
    .expect("note");

    {
        let mut runtime = RelayRuntime::open(config.clone()).expect("runtime");
        assert_relay_ok(
            runtime
                .relay_mut()
                .handle_event_with_auth(create.clone(), &auth)
                .expect("create"),
            &create,
            true,
            "",
        );
        assert_relay_ok(
            runtime
                .relay_mut()
                .handle_event_with_auth(put_member.clone(), &auth)
                .expect("put member"),
            &put_member,
            true,
            "",
        );
        assert_relay_ok(
            runtime
                .relay_mut()
                .handle_event_with_auth(note.clone(), &auth)
                .expect("note"),
            &note,
            true,
            "",
        );
        assert_relay_count(
            runtime
                .relay()
                .handle_count_protocol(
                    subscription_id("pre-recovery-members"),
                    vec![relay_filter(
                        json!({"kinds":[KIND_GROUP_MEMBERS], "#d":["RecoverSocket"]}),
                    )],
                )
                .expect("members count"),
            "pre-recovery-members",
            1,
        );
        runtime.shutdown().expect("shutdown");
    }

    delete_group_extra_records(config.pocket_config());

    let recovered = RelayRuntime::open(config.clone()).expect("recovered");
    let readiness = recovered.readiness_state().response();
    assert_eq!(readiness.checks.group_projection, "ready");
    assert_eq!(readiness.checks.group_outbox_replay, "ready");
    assert_eq!(readiness.checks.event_bus, "ready");
    assert!(
        recovered
            .relay()
            .group_projection()
            .expect("projection")
            .group(&GroupId::new("RecoverSocket").expect("group"))
            .is_some()
    );
    assert_relay_count(
        recovered
            .relay()
            .handle_count_protocol(
                subscription_id("recovered-metadata"),
                vec![relay_filter(
                    json!({"kinds":[KIND_GROUP_METADATA], "#d":["RecoverSocket"]}),
                )],
            )
            .expect("metadata count"),
        "recovered-metadata",
        1,
    );
    assert_relay_count(
        recovered
            .relay()
            .handle_count_protocol(
                subscription_id("recovered-admins"),
                vec![relay_filter(
                    json!({"kinds":[KIND_GROUP_ADMINS], "#d":["RecoverSocket"]}),
                )],
            )
            .expect("admins count"),
        "recovered-admins",
        1,
    );
    assert_relay_count(
        recovered
            .relay()
            .handle_count_protocol(
                subscription_id("recovered-members"),
                vec![relay_filter(
                    json!({"kinds":[KIND_GROUP_MEMBERS], "#d":["RecoverSocket"]}),
                )],
            )
            .expect("members count"),
        "recovered-members",
        1,
    );
    assert_relay_count(
        recovered
            .relay()
            .handle_count_protocol(
                subscription_id("recovered-note"),
                vec![relay_filter(json!({"kinds":[1], "#h":["RecoverSocket"]}))],
            )
            .expect("note count"),
        "recovered-note",
        1,
    );

    let _ = std::fs::remove_dir_all(root);
}

#[tokio::test]
async fn relay_generated_events_are_stored_projected_and_broadcast_to_websocket_clients() {
    let root = temp_root("acceptance-generated-websocket");
    let _ = std::fs::remove_dir_all(&root);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
    let address = listener.local_addr().expect("address");
    let runtime = host_runtime(&root, address);
    let shutdown = runtime.shutdown_signal().clone();
    let task = tokio::spawn(serve_listener_until_shutdown(runtime, listener));
    let mut owner = connect_nostr_socket(address).await;
    let mut observer = connect_nostr_socket(address).await;
    let owner_challenge = read_auth_challenge(&mut owner).await;
    let _ = read_auth_challenge(&mut observer).await;
    authenticate_client(
        &mut owner,
        FixtureKey::Owner,
        &owner_challenge,
        current_unix_timestamp(),
    )
    .await;

    send_client_value(
        &mut observer,
        json!([
            "REQ",
            "generated-state-live",
            {"kinds":[KIND_GROUP_METADATA, KIND_GROUP_ADMINS, KIND_GROUP_MEMBERS], "#d":["GeneratedSocket"]}
        ]),
    )
    .await;
    assert_eq!(
        read_relay_value(&mut observer).await,
        json!(["EOSE", "generated-state-live"])
    );

    let create =
        tangle_v2_group_create_event(FixtureKey::Owner, "GeneratedSocket", 1_714_124_460, &[])
            .expect("create");
    send_client_value(&mut owner, json!(["EVENT", event_to_value(&create)])).await;
    assert_ok(read_relay_value(&mut owner).await, &create, true, "");
    let create_generated_kinds = [
        relay_event_kind_tag(
            read_relay_value(&mut observer).await,
            "generated-state-live",
            "d",
            "GeneratedSocket",
        ),
        relay_event_kind_tag(
            read_relay_value(&mut observer).await,
            "generated-state-live",
            "d",
            "GeneratedSocket",
        ),
    ];
    assert!(create_generated_kinds.contains(&KIND_GROUP_METADATA));
    assert!(create_generated_kinds.contains(&KIND_GROUP_ADMINS));
    assert_count_message(
        &mut observer,
        "generated-metadata-count",
        json!({"kinds":[KIND_GROUP_METADATA], "#d":["GeneratedSocket"]}),
        1,
    )
    .await;
    assert_count_message(
        &mut observer,
        "generated-admins-count",
        json!({"kinds":[KIND_GROUP_ADMINS], "#d":["GeneratedSocket"]}),
        1,
    )
    .await;

    let put_member = tangle_v2_put_user_event(
        FixtureKey::Owner,
        "GeneratedSocket",
        FixtureKey::Member,
        1_714_124_461,
    )
    .expect("put member");
    send_client_value(&mut owner, json!(["EVENT", event_to_value(&put_member)])).await;
    assert_ok(read_relay_value(&mut owner).await, &put_member, true, "");
    assert_eq!(
        relay_event_kind_tag(
            read_relay_value(&mut observer).await,
            "generated-state-live",
            "d",
            "GeneratedSocket",
        ),
        KIND_GROUP_MEMBERS
    );
    assert_count_message(
        &mut observer,
        "generated-members-count",
        json!({"kinds":[KIND_GROUP_MEMBERS], "#d":["GeneratedSocket"]}),
        1,
    )
    .await;

    shutdown.request_shutdown();
    read_websocket_close(&mut owner).await;
    read_websocket_close(&mut observer).await;
    let report = timeout(Duration::from_secs(2), task)
        .await
        .expect("shutdown timeout")
        .expect("task")
        .expect("serve");
    assert_eq!(report.listen_addr(), address);

    let _ = std::fs::remove_dir_all(root);
}

#[tokio::test]
async fn private_relay_generated_events_reach_authorized_websocket_subscribers() {
    let root = temp_root("acceptance-private-generated-websocket");
    let _ = std::fs::remove_dir_all(&root);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
    let address = listener.local_addr().expect("address");
    let runtime = host_runtime(&root, address);
    let shutdown = runtime.shutdown_signal().clone();
    let task = tokio::spawn(serve_listener_until_shutdown(runtime, listener));
    let mut owner_writer = connect_nostr_socket(address).await;
    let mut owner_reader = connect_nostr_socket(address).await;
    let writer_challenge = read_auth_challenge(&mut owner_writer).await;
    let reader_challenge = read_auth_challenge(&mut owner_reader).await;
    let auth_created_at = current_unix_timestamp();

    authenticate_client(
        &mut owner_writer,
        FixtureKey::Owner,
        &writer_challenge,
        auth_created_at,
    )
    .await;
    authenticate_client(
        &mut owner_reader,
        FixtureKey::Owner,
        &reader_challenge,
        auth_created_at.saturating_add(1),
    )
    .await;

    send_client_value(
        &mut owner_reader,
        json!([
            "REQ",
            "private-generated-live",
            {"kinds":[KIND_GROUP_METADATA, KIND_GROUP_ADMINS, KIND_GROUP_MEMBERS], "#d":["PrivateGeneratedSocket"]}
        ]),
    )
    .await;
    assert_eq!(
        read_relay_value(&mut owner_reader).await,
        json!(["EOSE", "private-generated-live"])
    );

    let create = tangle_v2_group_create_event(
        FixtureKey::Owner,
        "PrivateGeneratedSocket",
        1_714_124_470,
        &["private"],
    )
    .expect("create");
    send_client_value(&mut owner_writer, json!(["EVENT", event_to_value(&create)])).await;
    assert_ok(read_relay_value(&mut owner_writer).await, &create, true, "");
    let create_generated_kinds = [
        relay_event_kind_tag(
            read_relay_value(&mut owner_reader).await,
            "private-generated-live",
            "d",
            "PrivateGeneratedSocket",
        ),
        relay_event_kind_tag(
            read_relay_value(&mut owner_reader).await,
            "private-generated-live",
            "d",
            "PrivateGeneratedSocket",
        ),
    ];
    assert!(create_generated_kinds.contains(&KIND_GROUP_METADATA));
    assert!(create_generated_kinds.contains(&KIND_GROUP_ADMINS));

    let put_member = tangle_v2_put_user_event(
        FixtureKey::Owner,
        "PrivateGeneratedSocket",
        FixtureKey::Member,
        1_714_124_471,
    )
    .expect("put member");
    send_client_value(
        &mut owner_writer,
        json!(["EVENT", event_to_value(&put_member)]),
    )
    .await;
    assert_ok(
        read_relay_value(&mut owner_writer).await,
        &put_member,
        true,
        "",
    );
    assert_eq!(
        relay_event_kind_tag(
            read_relay_value(&mut owner_reader).await,
            "private-generated-live",
            "d",
            "PrivateGeneratedSocket",
        ),
        KIND_GROUP_MEMBERS
    );

    shutdown.request_shutdown();
    read_websocket_close(&mut owner_writer).await;
    read_websocket_close(&mut owner_reader).await;
    let report = timeout(Duration::from_secs(2), task)
        .await
        .expect("shutdown timeout")
        .expect("task")
        .expect("serve");
    assert_eq!(report.listen_addr(), address);

    let _ = std::fs::remove_dir_all(root);
}

fn runtime_config(root: &Path, listen_addr: SocketAddr) -> BaseRelayRuntimeConfig {
    runtime_from_settings(listen_addr, runtime_config_value(root))
}

fn runtime_from_settings(listen_addr: SocketAddr, settings: Value) -> BaseRelayRuntimeConfig {
    BaseRelayRuntimeConfig::from_embedded_config(
        listen_addr,
        "wss://relay.radroots.test".to_owned(),
        serde_json::from_value(settings).expect("embedded settings"),
    )
    .expect("config")
}

fn host_runtime(root: &Path, listen_addr: SocketAddr) -> TangleHostRuntime {
    let host = parse_tangle_host_runtime_config_json(
        &json!({
            "listen_addr": listen_addr.to_string(),
            "tenant_config_dir": "tenants",
            "limits": {
                "max_total_connections": 128,
                "max_total_subscriptions": 1024,
                "tenant_startup_concurrency": 4
            }
        })
        .to_string(),
    )
    .expect("host config");
    let tenant = parse_tenant_runtime_config_json(
        &json!({
            "tenant_id": "acceptance-relay",
            "tenant_schema": "acceptance_relay",
            "host": "relay.radroots.test",
            "relay_url": "wss://relay.radroots.test",
            "info": {
                "name": "tangle"
            },
            "pocket": {
                "data_directory": root.join("pocket"),
                "sync_policy": "flush_on_shutdown"
            },
            "pocket_query": {
              "allow_scraping": false,
              "allow_scrape_if_limited_to": 100,
              "allow_scrape_if_max_seconds": 3600
            },
            "groups": {
                "enabled": true,
                "canonical_relay_url": "wss://relay.radroots.test",
                "relay_secret": TANGLE_V2_RELAY_SECRET_HEX,
                "owner_pubkeys": [FixtureKey::Owner.public_key().as_str()]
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
        })
        .to_string(),
    )
    .expect("tenant config");
    let config = TangleHostRuntimeConfigSet::new(host, vec![tenant]).expect("host config set");
    TangleHostRuntime::open(config).expect("host runtime")
}

fn runtime_config_value(root: &Path) -> Value {
    json!({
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
            "relay_secret": TANGLE_V2_RELAY_SECRET_HEX,
            "owner_pubkeys": [FixtureKey::Owner.public_key().as_str()]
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
    })
}

async fn wait_for_http_ok(
    address: SocketAddr,
    path: &'static str,
    accept: Option<&'static str>,
) -> String {
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut last_error = String::new();
    while Instant::now() < deadline {
        match tokio::task::spawn_blocking(move || http_get(address, path, accept))
            .await
            .expect("http task")
        {
            Ok(response) if response.starts_with("HTTP/1.1 200 OK") => return response,
            Ok(response) => {
                last_error = response.lines().next().unwrap_or("").to_owned();
            }
            Err(error) => {
                last_error = error.to_string();
            }
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("server did not answer {path}: {last_error}");
}

fn http_get(address: SocketAddr, path: &str, accept: Option<&str>) -> std::io::Result<String> {
    let mut stream = TcpStream::connect_timeout(&address, Duration::from_millis(200))?;
    stream.set_read_timeout(Some(Duration::from_millis(500)))?;
    stream.set_write_timeout(Some(Duration::from_millis(500)))?;
    let mut request =
        format!("GET {path} HTTP/1.1\r\nHost: relay.radroots.test\r\nConnection: close\r\n");
    if let Some(accept) = accept {
        request.push_str(&format!("Accept: {accept}\r\n"));
    }
    request.push_str("\r\n");
    stream.write_all(request.as_bytes())?;
    let mut response = String::new();
    stream.read_to_string(&mut response)?;
    Ok(response)
}

fn response_body(response: &str) -> &str {
    response.split_once("\r\n\r\n").expect("response body").1
}

fn temp_root(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!("tangle-runtime-{name}-{}", std::process::id()))
}

type TestWebSocket =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

async fn connect_nostr_socket(address: SocketAddr) -> TestWebSocket {
    let mut request = format!("ws://{address}/")
        .into_client_request()
        .expect("request");
    request.headers_mut().insert(
        header::SEC_WEBSOCKET_PROTOCOL,
        http::HeaderValue::from_static("nostr"),
    );
    request.headers_mut().insert(
        header::HOST,
        http::HeaderValue::from_static("relay.radroots.test"),
    );
    let (socket, response) = tokio_tungstenite::connect_async(request)
        .await
        .expect("websocket");
    assert_eq!(response.status(), http::StatusCode::SWITCHING_PROTOCOLS);
    assert_eq!(
        response
            .headers()
            .get(header::SEC_WEBSOCKET_PROTOCOL)
            .expect("protocol"),
        "nostr"
    );
    socket
}

async fn send_client_value(socket: &mut TestWebSocket, value: Value) {
    send_client_text(socket, &value.to_string()).await;
}

async fn send_client_text(socket: &mut TestWebSocket, value: &str) {
    socket
        .send(TungsteniteMessage::Text(value.to_owned().into()))
        .await
        .expect("send client message");
}

async fn send_client_binary(socket: &mut TestWebSocket, value: &[u8]) {
    socket
        .send(TungsteniteMessage::Binary(value.to_vec().into()))
        .await
        .expect("send client binary");
}

async fn read_relay_value(socket: &mut TestWebSocket) -> Value {
    let message = timeout(Duration::from_secs(1), socket.next())
        .await
        .expect("relay message timeout")
        .expect("relay message")
        .expect("relay message result");
    let TungsteniteMessage::Text(text) = message else {
        panic!("expected relay text message, got {message:?}");
    };
    serde_json::from_str(text.as_str()).expect("relay json")
}

async fn read_auth_challenge(socket: &mut TestWebSocket) -> String {
    let auth = read_relay_value(socket).await;
    assert_eq!(auth[0], "AUTH");
    auth[1].as_str().expect("auth challenge").to_owned()
}

async fn read_websocket_close(socket: &mut TestWebSocket) {
    let next = timeout(Duration::from_secs(1), socket.next())
        .await
        .expect("websocket close");
    match next {
        Some(Ok(TungsteniteMessage::Close(_))) | None => {}
        other => panic!("expected websocket close, got {other:?}"),
    }
}

async fn expect_no_relay_message(socket: &mut TestWebSocket) {
    assert!(
        timeout(Duration::from_millis(75), socket.next())
            .await
            .is_err()
    );
}

async fn authenticate_client(
    socket: &mut TestWebSocket,
    fixture_key: FixtureKey,
    challenge: &str,
    created_at: u64,
) {
    let auth = pocket_protocol_auth_event(fixture_key, challenge, created_at);
    send_client_value(socket, json!(["AUTH", event_to_value(&auth)])).await;
    assert_ok(read_relay_value(socket).await, &auth, true, "");
}

async fn assert_count_message(
    socket: &mut TestWebSocket,
    subscription_id: &str,
    filter: Value,
    count: u64,
) {
    send_client_value(socket, json!(["COUNT", subscription_id, filter])).await;
    assert_eq!(
        read_relay_value(socket).await,
        json!(["COUNT", subscription_id, {"count": count}])
    );
}

async fn assert_count_closed(
    socket: &mut TestWebSocket,
    subscription_id: &str,
    filter: Value,
    message: &str,
) {
    send_client_value(socket, json!(["COUNT", subscription_id, filter])).await;
    assert_eq!(
        read_relay_value(socket).await,
        json!(["CLOSED", subscription_id, message])
    );
}

async fn assert_redacted_req_closed(
    socket: &mut TestWebSocket,
    subscription_id: &str,
    filter: Value,
) {
    send_client_value(socket, json!(["REQ", subscription_id, filter])).await;
    assert_eq!(
        read_relay_value(socket).await,
        json!([
            "CLOSED",
            subscription_id,
            "auth-required: authentication required to read group events"
        ])
    );
}

async fn assert_req_event_then_eose(
    socket: &mut TestWebSocket,
    subscription_id: &str,
    filter: Value,
    event: &Event,
) {
    send_client_value(socket, json!(["REQ", subscription_id, filter])).await;
    assert_live_event(read_relay_value(socket).await, subscription_id, event);
    assert_eq!(
        read_relay_value(socket).await,
        json!(["EOSE", subscription_id])
    );
}

async fn assert_req_kind_tag_then_eose(
    socket: &mut TestWebSocket,
    subscription_id: &str,
    filter: Value,
    kind: u32,
    tag_name: &str,
    tag_value: &str,
) {
    send_client_value(socket, json!(["REQ", subscription_id, filter])).await;
    assert_relay_event_kind_tag(
        read_relay_value(socket).await,
        subscription_id,
        kind,
        tag_name,
        tag_value,
    );
    assert_eq!(
        read_relay_value(socket).await,
        json!(["EOSE", subscription_id])
    );
}

fn assert_relay_ok(message: RelayMessage, event: &Event, accepted: bool, reason: &str) {
    assert_eq!(
        message,
        RelayMessage::Ok {
            event_id: event.id().clone(),
            accepted,
            message: reason.to_owned()
        }
    );
}

fn assert_relay_count(message: RelayMessage, subscription_id: &str, count: u64) {
    assert_eq!(
        message,
        RelayMessage::Count {
            subscription_id: SubscriptionId::new(subscription_id).expect("subscription"),
            count,
            hll: None
        }
    );
}

fn relay_filter(value: Value) -> Filter {
    filter_from_value(&value).expect("filter")
}

fn subscription_id(value: &str) -> SubscriptionId {
    SubscriptionId::new(value).expect("subscription")
}

fn delete_group_extra_records(config: &PocketStoreConfig) {
    let store = PocketStoreHandle::open(config).expect("store");
    for table in [
        TANGLE_GROUP_PROJECTION_TABLE,
        TANGLE_GROUP_OUTBOX_TABLE,
        TANGLE_GROUP_CHECKPOINT_TABLE,
    ] {
        for (key, _) in store.scan_extra_records(table).expect("scan") {
            store.delete_extra_record(table, &key).expect("delete");
        }
    }
    store.sync().expect("sync");
}

fn assert_notice_prefix(value: Value, prefix: &str) {
    assert_eq!(value[0], "NOTICE");
    assert!(value[1].as_str().expect("notice").starts_with(prefix));
}

fn assert_ok(value: Value, event: &Event, accepted: bool, message: &str) {
    assert_eq!(value, json!(["OK", event.id().as_str(), accepted, message]));
}

fn assert_ok_message_prefix(value: Value, event: &Event, accepted: bool, prefix: &str) {
    assert_eq!(value[0], "OK");
    assert_eq!(value[1], event.id().as_str());
    assert_eq!(value[2], accepted);
    assert!(
        value[3]
            .as_str()
            .is_some_and(|message| message.starts_with(prefix))
    );
}

fn assert_live_event(value: Value, subscription_id: &str, event: &Event) {
    assert_eq!(value[0], "EVENT");
    assert_eq!(value[1], subscription_id);
    assert_eq!(value[2]["id"], event.id().as_str());
}

fn assert_relay_event_kind_tag(
    value: Value,
    subscription_id: &str,
    kind: u32,
    tag_name: &str,
    tag_value: &str,
) {
    assert_eq!(
        relay_event_kind_tag(value, subscription_id, tag_name, tag_value),
        kind
    );
}

fn relay_event_kind_tag(
    value: Value,
    subscription_id: &str,
    tag_name: &str,
    tag_value: &str,
) -> u32 {
    assert_eq!(value[0], "EVENT");
    assert_eq!(value[1], subscription_id);
    let tags = value[2]["tags"].as_array().expect("tags");
    assert!(tags.iter().any(|tag| {
        let Some(parts) = tag.as_array() else {
            return false;
        };
        parts.first().and_then(Value::as_str) == Some(tag_name)
            && parts.get(1).and_then(Value::as_str) == Some(tag_value)
    }));
    u32::try_from(value[2]["kind"].as_u64().expect("event kind")).expect("event kind fits u32")
}

fn phase2_projection_with_group(
    group_id: &str,
    metadata: GroupMetadata,
    author: PublicKeyHex,
) -> GroupProjection {
    let mut projection = GroupProjection::new();
    projection.put_group(GroupState::new(
        tangle_groups::GroupId::new(group_id).expect("group"),
        metadata,
        author,
        phase2_event_id("10"),
        phase2_order_tuple(10, "10", 1),
    ));
    projection
}

fn phase2_metadata(private: bool, restricted: bool, hidden: bool, closed: bool) -> GroupMetadata {
    GroupMetadata::from_parts(
        GroupMetadataText::empty(),
        GroupMetadataFlags::new(private, restricted, hidden, closed),
        SupportedKinds::UnspecifiedAll,
    )
}

fn phase2_snapshot_event(kind: u32, group_id: &str) -> Event {
    Event::new(
        phase2_event_id("01"),
        UnsignedEvent::new(
            phase2_pubkey("9"),
            UnixTimestamp::new(1),
            Kind::new(kind.into()).expect("kind"),
            vec![Tag::from_parts("d", &[group_id]).expect("d")],
            "",
        ),
        SignatureHex::new(&"2".repeat(128)).expect("sig"),
    )
}

fn phase2_group_event(kind: u32, group_id: &str, author: PublicKeyHex) -> Event {
    Event::new(
        phase2_event_id("02"),
        UnsignedEvent::new(
            author,
            UnixTimestamp::new(2),
            Kind::new(kind.into()).expect("kind"),
            vec![Tag::from_parts("h", &[group_id]).expect("h")],
            "",
        ),
        SignatureHex::new(&"3".repeat(128)).expect("sig"),
    )
}

fn phase2_pubkey(suffix: &str) -> PublicKeyHex {
    PublicKeyHex::new(&suffix.repeat(64)).expect("pubkey")
}

fn phase2_event_id(suffix: &str) -> EventId {
    let mut value = "0".repeat(64 - suffix.len());
    value.push_str(suffix);
    EventId::new(&value).expect("id")
}

fn phase2_order_tuple(created_at: u64, suffix: &str, offset: u64) -> ProjectionOrderTuple {
    ProjectionOrderTuple::new(
        UnixTimestamp::new(created_at),
        phase2_event_id(suffix),
        StoreOffset::new(offset),
    )
}

fn current_unix_timestamp() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system time")
        .as_secs()
}
