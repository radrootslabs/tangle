#![forbid(unsafe_code)]

use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    env, fs, io,
    path::{Path, PathBuf},
    time::Instant,
};
use tangle_protocol::event_to_value;
use tangle_runtime::{
    backup::{TenantBackupRequest, backup_tenant},
    export::{TenantExportRequest, export_tenant},
    host::TangleHostRuntime,
    load_tangle_host_runtime_config,
};
use tangle_store_pocket::{PocketStoreHandle, parse_pocket_event_json};
use tangle_test_support::{FixtureKey, tangle_v2_event};

const TENANT: &str = "farmers-market";
const EVENT_COUNT: u64 = 1_000_000;
type BenchResult<T> = Result<T, Box<dyn std::error::Error>>;

fn main() -> BenchResult<()> {
    let mut arguments = env::args_os().skip(1);
    let root = PathBuf::from(
        arguments
            .next()
            .ok_or("expected a fresh output directory")?,
    );
    let count = arguments
        .next()
        .map(|value| value.to_string_lossy().parse::<u64>())
        .transpose()?
        .unwrap_or(EVENT_COUNT);
    if !(1..=EVENT_COUNT).contains(&count) || arguments.next().is_some() {
        return Err("expected an output directory and an optional count from 1 to 1000000".into());
    }

    fs::create_dir(&root)?;
    let root = fs::canonicalize(root)?;
    let config = create_config(&root)?;
    let loaded = load_tangle_host_runtime_config(&config)?;
    let tenant = loaded.tenants().first().ok_or("missing benchmark tenant")?;
    let runtime = tokio::runtime::Builder::new_current_thread().build()?;
    let started = Instant::now();
    let host = TangleHostRuntime::open(loaded.clone())?;
    let store_open_ms = started.elapsed().as_millis();
    runtime.block_on(host.shutdown())?;
    drop(host);

    let started = Instant::now();
    {
        let store = PocketStoreHandle::open(tenant.pocket_config())?;
        for index in 0..count {
            let event = tangle_v2_event(
                FixtureKey::Member,
                1_714_200_000 + index,
                1,
                Vec::new(),
                "synthetic tenant benchmark event",
            )?;
            let event = parse_pocket_event_json(event_to_value(&event).to_string().as_bytes())?;
            store.store_event(&event)?;
        }
        store.sync()?;
    }
    let seed_ms = started.elapsed().as_millis();

    let backup = root.join("backup");
    let started = Instant::now();
    let backup_report = backup_tenant(TenantBackupRequest {
        config_path: &config,
        tenant_id: TENANT,
        output: path_str(&backup)?,
        include_secrets: false,
    })?;
    let backup_seconds = started.elapsed().as_secs_f64();

    let export = root.join("events.jsonl");
    let started = Instant::now();
    let export_report = export_tenant(TenantExportRequest {
        config_path: &config,
        tenant_id: TENANT,
        output: path_str(&export)?,
    })?;
    let export_seconds = started.elapsed().as_secs_f64();
    if export_report.event_count != count {
        return Err(format!(
            "expected {count} export events, got {}",
            export_report.event_count
        )
        .into());
    }

    let started = Instant::now();
    let checksums: Value =
        serde_json::from_slice(&fs::read(backup_report.checksum_manifest_path)?)?;
    let mut backup_payload_bytes = 0;
    for file in checksums["files"]
        .as_array()
        .ok_or("missing backup checksums")?
    {
        let relative = file["path"].as_str().ok_or("missing backup path")?;
        let (hash, bytes) = hash_file(&backup.join(relative))?;
        if hash != file["sha256"] || bytes != file["size_bytes"] {
            return Err(format!("backup checksum or size mismatch for {relative}").into());
        }
        backup_payload_bytes += bytes;
    }
    let (export_sha256, export_bytes) = hash_file(&export)?;
    if export_sha256 != export_report.sha256 {
        return Err("export checksum mismatch".into());
    }
    let checksum_validation_ms = started.elapsed().as_millis();
    let report = json!({
        "synthetic_event_count": count,
        "tenant_id": TENANT,
        "store_open_ms": store_open_ms,
        "seed_ms": seed_ms,
        "backup_seconds": backup_seconds,
        "backup_events_per_second": count as f64 / backup_seconds,
        "backup_payload_bytes": backup_payload_bytes,
        "export_seconds": export_seconds,
        "export_events_per_second": count as f64 / export_seconds,
        "export_bytes": export_bytes,
        "export_sha256": export_sha256,
        "checksum_validation_ms": checksum_validation_ms
    });
    let output = root.join("report.json");
    fs::write(&output, serde_json::to_vec_pretty(&report)?)?;
    println!("{}", output.display());
    Ok(())
}

fn create_config(root: &Path) -> BenchResult<String> {
    let tenants = root.join("tenants");
    fs::create_dir(&tenants)?;
    let mut tenant: Value = serde_json::from_str(include_str!(
        "../../../../config/tenants/farmers_market.example.json"
    ))?;
    tenant["pocket"]["data_directory"] = json!("tenant-store");
    fs::write(
        tenants.join("farmers_market.json"),
        serde_json::to_vec(&tenant)?,
    )?;
    let host = root.join("host.json");
    fs::write(
        &host,
        br#"{"listen_addr":"127.0.0.1:0","tenant_config_dir":"tenants"}"#,
    )?;
    Ok(path_str(&host)?.to_owned())
}

fn path_str(path: &Path) -> BenchResult<&str> {
    path.to_str()
        .ok_or_else(|| "benchmark path is not UTF-8".into())
}

fn hash_file(path: &Path) -> BenchResult<(String, u64)> {
    let mut hash = Sha256::new();
    let bytes = io::copy(&mut fs::File::open(path)?, &mut hash)?;
    Ok((format!("{:x}", hash.finalize()), bytes))
}
