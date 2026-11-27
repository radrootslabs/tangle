use super::{
    TangleChild, http_get_for_host, reserve_loopback_addr, response_body, wait_for_http_ok,
};
use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    net::SocketAddr,
    path::{Path, PathBuf},
    process::{Command, Output},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tangle_crypto::verify_event_signature;
use tangle_protocol::{Event, event_from_value, event_to_value};
use tangle_test_support::{
    FixtureKey, tangle_v2_auth_event, tangle_v2_event, tangle_v2_group_create_event,
};
use tokio::time::timeout;
use tokio_tungstenite::{
    MaybeTlsStream, WebSocketStream, connect_async,
    tungstenite::{Message, client::IntoClientRequest, http::HeaderValue},
};

const ALPHA: &str = "relay.radroots.test";
const BETA: &str = "beta.relay.radroots.test";
const NOTE_COUNT: u64 = 130;
type Socket = WebSocketStream<MaybeTlsStream<tokio::net::TcpStream>>;

#[tokio::test]
async fn serving_binary_validates_config_and_refuses_unknown_and_inactive_hosts() {
    let root = TestRoot::new();
    let address = reserve_loopback_addr();
    let config = write_config(&root.0, address, "alpha-store");
    let beta_config = root.0.join("tenants/beta.json");
    let mut beta: Value =
        serde_json::from_slice(&fs::read(&beta_config).expect("tenant")).expect("tenant JSON");
    beta["inactive"] = json!(true);
    fs::write(beta_config, beta.to_string()).expect("inactive tenant");

    let validate = |config: &Path| {
        Command::new(env!("CARGO_BIN_EXE_tangle"))
            .args(["config", "validate", "--config"])
            .arg(config)
            .output()
            .expect("validate config")
    };
    let legacy = root.0.join("legacy.json");
    fs::write(&legacy, br#"{"server":{"listen_addr":"127.0.0.1:0"}}"#).expect("legacy config");
    assert_rejected(
        validate(&legacy),
        "legacy single-relay config is not supported",
    );
    let validation = validate(&config);
    assert!(
        validation.status.success(),
        "{}",
        String::from_utf8_lossy(&validation.stderr)
    );
    assert!(!root.0.join("alpha-store").exists());
    assert!(!root.0.join("beta-store").exists());

    let host = TangleChild::spawn(&config);
    wait_for_http_ok(address, "/.well-known/tangle/ready", None);
    for authority in [BETA, "unknown.relay.radroots.test"] {
        let response = http_get_for_host(address, authority, "/", Some("application/nostr+json"))
            .expect("NIP-11 response");
        assert!(response.starts_with("HTTP/1.1 404 "), "{response}");
        let error = open_socket(address, authority)
            .await
            .expect_err("unknown tenant upgrade");
        assert!(
            matches!(error, tokio_tungstenite::tungstenite::Error::Http(response) if response.status().as_u16() == 404)
        );
    }
    let mut alpha = connect(address, ALPHA).await;
    assert_eq!(receive(&mut alpha).await[0], "AUTH");
    drop(alpha);
    stop(host);
    assert!(root.0.join("alpha-store").is_dir());
    assert!(!root.0.join("beta-store").exists());
}

#[tokio::test]
async fn tenant_artifacts_round_trip_preserves_exact_events_and_serves_restored_group_state() {
    let root = TestRoot::new();
    let address = reserve_loopback_addr();
    let config = write_config(&root.0, address, "alpha-store");
    let mut host = TangleChild::spawn(&config);
    wait_for_http_ok(address, "/.well-known/tangle/ready", None);
    let nip11 = wait_for_http_ok(address, "/", Some("application/nostr+json"));
    let nip11: Value = serde_json::from_str(response_body(&nip11)).expect("NIP-11 JSON");
    let relay_key = nip11["self"].as_str().expect("tenant relay self key");

    let mut alpha = connect(address, ALPHA).await;
    let mut beta = connect(address, BETA).await;
    authenticate_owner(&mut alpha).await;
    let mut expected = BTreeMap::new();
    for index in 0..NOTE_COUNT {
        let note = tangle_v2_event(FixtureKey::Member, 1_714_200_000 + index, 1, vec![], "note")
            .expect("signed note");
        publish(&mut alpha, &note).await;
        expected.insert(note.id().as_str().to_owned(), event_to_value(&note));
    }
    let beta_only = tangle_v2_event(FixtureKey::Member, 1_714_201_000, 1, vec![], "beta only")
        .expect("signed beta event");
    publish(&mut beta, &beta_only).await;
    let group =
        tangle_v2_group_create_event(FixtureKey::Owner, "vendors", 1_714_200_200, &["public"])
            .expect("signed group creation");
    publish(&mut alpha, &group).await;
    expected.insert(group.id().as_str().to_owned(), event_to_value(&group));
    let group_filter = json!({"kinds":[39000,39001], "#d":["vendors"]});
    let snapshots = request_events(&mut alpha, "group-before", &group_filter).await;
    assert_eq!(snapshots.len(), 2);
    for snapshot in &snapshots {
        assert_eq!(snapshot["pubkey"], relay_key);
        let event = event_from_value(snapshot).expect("signed group snapshot");
        verify_event_signature(&event).expect("group snapshot signature");
        expected.insert(event.id().as_str().to_owned(), snapshot.clone());
    }

    let bundle = root.0.join("backup");
    let export = root.0.join("alpha.jsonl");
    let target = root.0.join("restored-store");
    assert_rejected(
        tenant_command(&config, "alpha", "backup", &[("--output", &bundle)]),
        "exclusive store lock",
    );
    assert_rejected(
        tenant_command(&config, "alpha", "export", &[("--output", &export)]),
        "exclusive store lock",
    );
    assert!(!bundle.exists());
    assert!(!export.exists());
    drop(alpha);
    drop(beta);
    stop(host);

    let backup_report = assert_success(tenant_command(
        &config,
        "alpha",
        "backup",
        &[("--output", &bundle)],
    ));
    assert_eq!(backup_report["tenant_id"], "alpha");
    assert_rejected(
        tenant_command(
            &config,
            "beta",
            "restore",
            &[("--input", &bundle), ("--target-data-dir", &target)],
        ),
        "backup tenant identity does not match",
    );
    assert!(!target.exists());
    let export_report = assert_success(tenant_command(
        &config,
        "alpha",
        "export",
        &[("--output", &export)],
    ));
    assert_export(&export_report, &export, &expected);
    let restore_report = assert_success(tenant_command(
        &config,
        "alpha",
        "restore",
        &[("--input", &bundle), ("--target-data-dir", &target)],
    ));
    assert_eq!(restore_report["tenant_id"], "alpha");

    let config = write_config(&root.0, address, "restored-store");
    host = TangleChild::spawn(&config);
    wait_for_http_ok(address, "/.well-known/tangle/ready", None);
    let mut alpha = connect(address, ALPHA).await;
    authenticate_owner(&mut alpha).await;
    let restored = request_events(&mut alpha, "group-after", &group_filter).await;
    assert_eq!(events_by_id(restored), events_by_id(snapshots));

    let notes = request_events(&mut alpha, "notes-after", &json!({"kinds":[1],"limit":200})).await;
    let expected_notes = expected
        .iter()
        .filter(|(_, event)| event["kind"] == 1)
        .map(|(id, event)| (id.clone(), event.clone()))
        .collect();
    assert_eq!(events_by_id(notes), expected_notes);
    let mut beta = connect(address, BETA).await;
    assert_eq!(
        request_events(&mut beta, "beta-after", &json!({"kinds":[1]})).await,
        vec![event_to_value(&beta_only)],
    );
    drop(alpha);
    drop(beta);
    stop(host);
}

fn write_config(root: &Path, address: SocketAddr, alpha_store: &str) -> PathBuf {
    let mut host: Value =
        serde_json::from_str(include_str!("../../../../config/tangle.host.example.json"))
            .expect("host example");
    host["listen_addr"] = json!(address.to_string());
    host["observability"]["tracing"]["enabled"] = json!(false);
    let mut alpha: Value = serde_json::from_str(include_str!(
        "../../../../config/tenants/farmers_market.example.json"
    ))
    .expect("tenant example");
    alpha["tenant_id"] = json!("alpha");
    alpha["tenant_schema"] = json!("alpha");
    alpha["pocket"]["data_directory"] = json!(alpha_store);
    alpha["groups"]["owner_pubkeys"] = json!([FixtureKey::Owner.public_key().as_str()]);
    alpha["groups"]["admin_pubkeys"] = json!([FixtureKey::Admin.public_key().as_str()]);
    alpha["rate_limits"]["event"]["per_pubkey"]["max_hits"] = json!(200);
    alpha["pocket_query"]["allow_scrape_if_limited_to"] = json!(200);
    let mut beta = alpha.clone();
    beta["tenant_id"] = json!("beta");
    beta["tenant_schema"] = json!("beta");
    beta["host"] = json!(BETA);
    beta["relay_url"] = json!(format!("wss://{BETA}"));
    beta["groups"]["canonical_relay_url"] = beta["relay_url"].clone();
    beta["groups"]["relay_secret"] = json!("88".repeat(32));
    beta["pocket"]["data_directory"] = json!("beta-store");
    let tenants = root.join("tenants");
    fs::create_dir_all(&tenants).expect("tenant config directory");
    fs::write(tenants.join("alpha.json"), alpha.to_string()).expect("alpha config");
    fs::write(tenants.join("beta.json"), beta.to_string()).expect("beta config");
    let path = root.join("host.json");
    fs::write(&path, host.to_string()).expect("host config");
    path
}

async fn connect(address: SocketAddr, host: &str) -> Socket {
    open_socket(address, host).await.expect("WebSocket")
}

async fn open_socket(
    address: SocketAddr,
    host: &str,
) -> Result<Socket, tokio_tungstenite::tungstenite::Error> {
    let mut request = format!("ws://{address}/")
        .into_client_request()
        .expect("request");
    request
        .headers_mut()
        .insert("Host", HeaderValue::from_str(host).expect("host"));
    request
        .headers_mut()
        .insert("Sec-WebSocket-Protocol", HeaderValue::from_static("nostr"));
    timeout(Duration::from_secs(5), connect_async(request))
        .await
        .expect("WebSocket deadline")
        .map(|(socket, _)| socket)
}

async fn authenticate_owner(socket: &mut Socket) {
    let challenge = receive(socket).await;
    assert_eq!(challenge[0], "AUTH");
    let auth = tangle_v2_auth_event(
        FixtureKey::Owner,
        challenge[1].as_str().expect("challenge"),
        epoch().as_secs(),
    )
    .expect("signed AUTH");
    send(socket, json!(["AUTH", event_to_value(&auth)])).await;
    assert_eq!(
        receive(socket).await,
        json!(["OK", auth.id().as_str(), true, ""])
    );
}

async fn publish(socket: &mut Socket, event: &Event) {
    send(socket, json!(["EVENT", event_to_value(event)])).await;
    let mut reply = receive(socket).await;
    if reply[0] == "AUTH" {
        reply = receive(socket).await;
    }
    assert_eq!(reply, json!(["OK", event.id().as_str(), true, ""]));
}

async fn request_events(socket: &mut Socket, id: &str, filter: &Value) -> Vec<Value> {
    send(socket, json!(["REQ", id, filter])).await;
    let mut events = Vec::new();
    loop {
        let reply = receive(socket).await;
        if reply[0] == "AUTH" {
            continue;
        }
        assert_eq!(reply[1], id);
        if reply[0] == "EOSE" {
            return events;
        }
        assert_eq!(reply[0], "EVENT", "{reply}");
        events.push(reply[2].clone());
    }
}

async fn send(socket: &mut Socket, value: Value) {
    timeout(
        Duration::from_secs(5),
        socket.send(Message::Text(value.to_string().into())),
    )
    .await
    .expect("send deadline")
    .expect("send");
}

async fn receive(socket: &mut Socket) -> Value {
    let message = timeout(Duration::from_secs(5), socket.next())
        .await
        .expect("receive deadline")
        .expect("message")
        .expect("WebSocket read");
    serde_json::from_str(message.to_text().expect("text")).expect("relay JSON")
}

fn events_by_id(events: impl IntoIterator<Item = Value>) -> BTreeMap<String, Value> {
    let mut by_id = BTreeMap::new();
    for event in events {
        let id = event["id"].as_str().expect("event id").to_owned();
        assert!(by_id.insert(id, event).is_none(), "duplicate event ID");
    }
    by_id
}

fn assert_export(report: &Value, export: &Path, expected: &BTreeMap<String, Value>) {
    assert_eq!(report["tenant_id"], "alpha");
    assert_eq!(report["event_count"], expected.len());
    let bytes = fs::read(export).expect("JSONL");
    let manifest_path = report["manifest_path"].as_str().expect("manifest path");
    let manifest: Value = serde_json::from_slice(&fs::read(manifest_path).expect("manifest read"))
        .expect("manifest JSON");
    assert_eq!(manifest["source"]["tenant_id"], "alpha");
    assert_eq!(manifest["events"]["count"], expected.len());
    assert_eq!(manifest["events"]["size_bytes"], bytes.len());
    assert_eq!(
        manifest["events"]["sha256"],
        format!("{:x}", Sha256::digest(&bytes))
    );
    let events = std::str::from_utf8(&bytes)
        .expect("UTF-8 JSONL")
        .lines()
        .map(|line| {
            let value: Value = serde_json::from_str(line).expect("event JSON");
            let event = event_from_value(&value).expect("signed export event");
            verify_event_signature(&event).expect("export event signature");
            value
        });
    assert_eq!(&events_by_id(events), expected);
}

fn tenant_command(config: &Path, tenant: &str, command: &str, paths: &[(&str, &Path)]) -> Output {
    let mut cli = Command::new(env!("CARGO_BIN_EXE_tangle"));
    cli.args(["tenant", command, "--tenant", tenant, "--config"])
        .arg(config);
    for (flag, path) in paths {
        cli.arg(flag).arg(path);
    }
    cli.output().expect("run tenant command")
}

fn assert_success(output: Output) -> Value {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("tenant report")
}

fn assert_rejected(output: Output, reason: &str) {
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains(reason), "{stderr}");
}

fn stop(host: TangleChild) {
    let output = host.stop().expect("stop Tangle");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn epoch() -> Duration {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("test clock")
}

struct TestRoot(PathBuf);

impl TestRoot {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "tangle-artifacts-{}-{}",
            std::process::id(),
            epoch().as_nanos()
        ));
        fs::create_dir(&path).expect("artifact test directory");
        Self(path)
    }
}

impl Drop for TestRoot {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
