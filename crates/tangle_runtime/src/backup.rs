#![forbid(unsafe_code)]

use crate::{
    TANGLE_RELAY_VERSION,
    artifact::{
        ArtifactStage, canonical_artifact_path, create_private_file, require_absent, sync_directory,
    },
    config::{TangleHostRuntimeConfigSet, TenantRuntimeConfig},
    load_tangle_host_runtime_config,
    pocket_event_validation::verify_pocket_event_signature,
    runtime::RelayRuntime,
    store_authority::{
        PERSISTENT_POCKET_FILES, STORE_IDENTITY, STORE_SCAN_PAGE_EVENTS, TenantStoreAuthority,
        check_regular_file,
    },
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{Read, Write},
    path::{Component, Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

pub const TANGLE_SPEC_VERSION: &str = "tangle_v1_mvp";
const LEGACY_BACKUP_SCHEMA: &str = "tangle.tenant.backup.v1";
const LEGACY_POCKET_LOCK: &str = "pocket_store/lmdb/lock.mdb";
const BACKUP_SCHEMA: &str = "tangle.tenant.backup.v2";
const CHECKSUM_SCHEMA: &str = "tangle.tenant.checksums.v1";
const POCKET_STORE_DIR: &str = "pocket_store";
const REDACTED_TENANT_CONFIG: &str = "tenant_config.redacted.json";
const BACKUP_MANIFEST: &str = "backup_manifest.json";
const CHECKSUM_MANIFEST: &str = "checksums.json";
const MAX_MANIFEST_BYTES: u64 = 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TenantBackupRequest<'a> {
    pub config_path: &'a str,
    pub tenant_id: &'a str,
    pub output: &'a str,
    pub include_secrets: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TenantRestoreRequest<'a> {
    pub config_path: &'a str,
    pub tenant_id: &'a str,
    pub input: &'a str,
    pub target_data_dir: &'a str,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TenantBackupReport {
    pub tenant_id: String,
    pub output_path: String,
    pub manifest_path: String,
    pub checksum_manifest_path: String,
    pub checksum_file_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TenantRestoreReport {
    pub tenant_id: String,
    pub input_path: String,
    pub target_data_dir: String,
    pub restored_file_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ChecksumManifest {
    schema: String,
    algorithm: String,
    files: Vec<ChecksumFile>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ChecksumFile {
    path: String,
    sha256: String,
    size_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TenantBackupManifest {
    schema: String,
    tangle_version: String,
    tangle_spec_version: String,
    created_at: u64,
    source: TenantManifestSource,
    store: TenantStoreManifest,
    redacted_tenant_config_path: String,
    checksum_manifest_path: String,
    checksum_manifest_sha256: String,
    checksum_file_count: usize,
    includes_secrets: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TenantManifestSource {
    tenant_id: String,
    tenant_schema: String,
    host: String,
    relay_url: String,
    relay_self_pubkey: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TenantStoreManifest {
    source_data_directory: String,
    snapshot_path: String,
}

pub fn backup_tenant(request: TenantBackupRequest<'_>) -> Result<TenantBackupReport, String> {
    if request.include_secrets {
        return Err("including tenant secrets in backups is unsupported".to_owned());
    }
    let offline = OfflineTenant::load(request.config_path, request.tenant_id)?;
    let tenant = offline.tenant();
    if !tenant.backup_export().backup_enabled() {
        return Err(format!(
            "tenant backup is disabled for {}",
            tenant.tenant_id()
        ));
    }
    let output = offline.checked_path(Path::new(request.output), false)?;
    require_absent(&output, "backup output")?;
    let _authority =
        TenantStoreAuthority::for_offline(tenant).map_err(|error| error.to_string())?;
    let stage = ArtifactStage::create(&output)?;
    copy_store_files(
        tenant.pocket_config().data_directory(),
        &stage.path().join(POCKET_STORE_DIR),
        store_files(),
    )?;
    write_json_file(
        &stage.path().join(REDACTED_TENANT_CONFIG),
        &tenant.redacted_summary(),
    )?;
    let checksums = ChecksumManifest {
        schema: CHECKSUM_SCHEMA.to_owned(),
        algorithm: "sha256".to_owned(),
        files: collect_checksums(stage.path())?,
    };
    let checksum_path = stage.path().join(CHECKSUM_MANIFEST);
    write_json_file(&checksum_path, &checksums)?;
    let (checksum_manifest_sha256, _) = file_sha256_hex(&checksum_path)?;
    let manifest = TenantBackupManifest {
        schema: BACKUP_SCHEMA.to_owned(),
        tangle_version: TANGLE_RELAY_VERSION.to_owned(),
        tangle_spec_version: TANGLE_SPEC_VERSION.to_owned(),
        created_at: now_unix_seconds()?,
        source: tenant_manifest_source(tenant),
        store: TenantStoreManifest {
            source_data_directory: tenant
                .pocket_config()
                .data_directory()
                .display()
                .to_string(),
            snapshot_path: POCKET_STORE_DIR.to_owned(),
        },
        redacted_tenant_config_path: REDACTED_TENANT_CONFIG.to_owned(),
        checksum_manifest_path: CHECKSUM_MANIFEST.to_owned(),
        checksum_manifest_sha256,
        checksum_file_count: checksums.files.len(),
        includes_secrets: false,
    };
    write_json_file(&stage.path().join(BACKUP_MANIFEST), &manifest)?;
    verify_backup(stage.path(), tenant)?;
    stage.publish_directory(&output)?;
    Ok(TenantBackupReport {
        tenant_id: tenant.tenant_id().as_str().to_owned(),
        output_path: output.display().to_string(),
        manifest_path: output.join(BACKUP_MANIFEST).display().to_string(),
        checksum_manifest_path: output.join(CHECKSUM_MANIFEST).display().to_string(),
        checksum_file_count: checksums.files.len(),
    })
}

pub fn restore_tenant(request: TenantRestoreRequest<'_>) -> Result<TenantRestoreReport, String> {
    let offline = OfflineTenant::load(request.config_path, request.tenant_id)?;
    let tenant = offline.tenant();
    if !tenant.backup_export().backup_enabled() {
        return Err(format!(
            "tenant backup is disabled for {}",
            tenant.tenant_id()
        ));
    }
    let input = offline.checked_path(Path::new(request.input), false)?;
    let target = offline.checked_path(Path::new(request.target_data_dir), true)?;
    require_absent(&target, "restore target data directory")?;
    if input.starts_with(&target) || target.starts_with(&input) {
        return Err("backup input and restore target must be disjoint".to_owned());
    }
    let (checksums, legacy) = verify_backup(&input, tenant)?;
    let files = || store_files().filter(|path| !legacy || *path != STORE_IDENTITY);
    let stage = ArtifactStage::create(&target)?;
    copy_store_files(&input.join(POCKET_STORE_DIR), stage.path(), files())?;
    for relative in files() {
        let manifest_path = format!("{POCKET_STORE_DIR}/{relative}");
        let entry = checksums
            .files
            .iter()
            .find(|file| file.path == manifest_path)
            .ok_or_else(|| format!("backup is missing {manifest_path}"))?;
        let (digest, size) = file_sha256_hex(&stage.path().join(relative))?;
        if digest != entry.sha256 || size != entry.size_bytes {
            return Err(format!(
                "backup payload changed while restoring {manifest_path}"
            ));
        }
    }
    let mut restored = tenant.clone();
    restored
        .set_store_path(stage.path().to_path_buf())
        .map_err(|error| error.to_string())?;
    let config = restored.to_base_relay_runtime_config(
        offline.configs.host().listen_addr(),
        offline.configs.host().tracing().clone(),
    );
    let _authority =
        TenantStoreAuthority::for_restore(&restored, legacy).map_err(|error| error.to_string())?;
    let mut runtime = RelayRuntime::open(config).map_err(|error| error.to_string())?;
    {
        let store = runtime.relay().store_handle();
        let mut offset = None;
        loop {
            let events = store
                .scan_events_page(offset, STORE_SCAN_PAGE_EVENTS)
                .map_err(|error| error.to_string())?;
            if events.is_empty() {
                break;
            }
            for stored in events {
                verify_pocket_event_signature(stored.event()).map_err(|error| error.to_string())?;
                offset = Some(stored.store_offset());
            }
        }
    }
    runtime.shutdown().map_err(|error| error.to_string())?;
    drop(runtime);
    sync_directory(&stage.path().join("lmdb"))?;
    stage.publish_directory(&target)?;
    Ok(TenantRestoreReport {
        tenant_id: tenant.tenant_id().as_str().to_owned(),
        input_path: input.display().to_string(),
        target_data_dir: target.display().to_string(),
        restored_file_count: files().count(),
    })
}

pub(crate) struct OfflineTenant {
    configs: TangleHostRuntimeConfigSet,
    index: usize,
}

impl OfflineTenant {
    pub(crate) fn load(config_path: &str, tenant_id: &str) -> Result<Self, String> {
        let configs =
            load_tangle_host_runtime_config(config_path).map_err(|error| error.to_string())?;
        let index = configs
            .tenants()
            .iter()
            .position(|tenant| tenant.tenant_id().as_str() == tenant_id)
            .ok_or_else(|| format!("tenant not found: {tenant_id}"))?;
        if configs.tenants()[index].inactive() {
            return Err(format!("tenant is inactive: {tenant_id}"));
        }
        Ok(Self { configs, index })
    }

    pub(crate) fn tenant(&self) -> &TenantRuntimeConfig {
        &self.configs.tenants()[self.index]
    }

    pub(crate) fn checked_path(
        &self,
        path: &Path,
        restore_selected: bool,
    ) -> Result<PathBuf, String> {
        let path = canonical_artifact_path(path)?;
        for (index, tenant) in self.configs.tenants().iter().enumerate() {
            let store = tenant.pocket_config().data_directory();
            if restore_selected && index == self.index && store == path {
                continue;
            }
            if path.starts_with(store) || store.starts_with(&path) {
                return Err(format!(
                    "artifact path overlaps configured tenant store {}",
                    tenant.tenant_id()
                ));
            }
        }
        Ok(path)
    }
}

pub(crate) fn load_selected_tenant_config(
    config_path: &str,
    tenant_id: &str,
) -> Result<TenantRuntimeConfig, String> {
    Ok(OfflineTenant::load(config_path, tenant_id)?
        .tenant()
        .clone())
}

pub(crate) fn tenant_manifest_source(tenant: &TenantRuntimeConfig) -> TenantManifestSource {
    TenantManifestSource {
        tenant_id: tenant.tenant_id().as_str().to_owned(),
        tenant_schema: tenant.tenant_schema().as_str().to_owned(),
        host: tenant.host().as_str().to_owned(),
        relay_url: tenant.relay_url().as_str().to_owned(),
        relay_self_pubkey: Some(tenant.relay_self_pubkey().as_str().to_owned()),
    }
}

pub(crate) fn write_json_file<T>(path: &Path, value: &T) -> Result<(), String>
where
    T: Serialize,
{
    let raw = serde_json::to_vec_pretty(value).map_err(|error| error.to_string())?;
    let mut file = create_private_file(path)?;
    file.write_all(&raw)
        .and_then(|()| file.sync_all())
        .map_err(|error| format!("failed to write {}: {error}", path.display()))
}

pub(crate) fn file_sha256_hex(path: &Path) -> Result<(String, u64), String> {
    let mut file = fs::File::open(path)
        .map_err(|error| format!("failed to open {}: {error}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut size = 0_u64;
    let mut buffer = [0_u8; 16 * 1024];
    loop {
        let read = file
            .read(&mut buffer)
            .map_err(|error| format!("failed to read {}: {error}", path.display()))?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
        size = size
            .checked_add(u64::try_from(read).expect("read size fits u64"))
            .ok_or_else(|| format!("file {} exceeds u64 size", path.display()))?;
    }
    Ok((lower_hex(&hasher.finalize()), size))
}

pub(crate) fn now_unix_seconds() -> Result<u64, String> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(|error| error.to_string())
}

pub(crate) fn collect_files(root: &Path) -> Result<Vec<PathBuf>, String> {
    let mut files = Vec::new();
    collect_files_into(root, root, &mut files)?;
    files.sort();
    Ok(files)
}

pub(crate) fn lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(char::from(HEX[usize::from(byte >> 4)]));
        output.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    output
}

fn store_files() -> impl Iterator<Item = &'static str> {
    PERSISTENT_POCKET_FILES.into_iter().chain([STORE_IDENTITY])
}

fn copy_store_files(
    source: &Path,
    target: &Path,
    files: impl Iterator<Item = &'static str>,
) -> Result<(), String> {
    let source_indexes = source.join("lmdb");
    if !fs::symlink_metadata(&source_indexes).is_ok_and(|metadata| metadata.is_dir()) {
        return Err(format!(
            "unsafe or missing Pocket indexes: {}",
            source_indexes.display()
        ));
    }
    fs::create_dir_all(target.join("lmdb")).map_err(|error| error.to_string())?;
    for relative in files {
        let input = source.join(relative);
        let output = target.join(relative);
        require_regular_file(&input)?;
        fs::copy(&input, &output)
            .map_err(|error| format!("failed to copy {}: {error}", input.display()))?;
        fs::File::open(&output)
            .and_then(|file| file.sync_all())
            .map_err(|error| format!("failed to sync {}: {error}", output.display()))?;
    }
    sync_directory(&target.join("lmdb"))?;
    sync_directory(target)
}

fn require_regular_file(path: &Path) -> Result<(), String> {
    check_regular_file(path)
        .map_err(|error| error.to_string())?
        .ok_or_else(|| format!("required backup file is missing: {}", path.display()))?;
    Ok(())
}

fn verify_backup(
    input: &Path,
    tenant: &TenantRuntimeConfig,
) -> Result<(ChecksumManifest, bool), String> {
    if !fs::symlink_metadata(input).is_ok_and(|metadata| metadata.is_dir()) {
        return Err("backup path must be a real directory".to_owned());
    }
    let manifest_path = input.join(BACKUP_MANIFEST);
    require_bounded_manifest(&manifest_path)?;
    let manifest = read_backup_manifest(&manifest_path)?;
    let legacy = manifest.schema == LEGACY_BACKUP_SCHEMA;
    if (!legacy && manifest.schema != BACKUP_SCHEMA)
        || manifest.tangle_spec_version != TANGLE_SPEC_VERSION
        || manifest.tangle_version.is_empty()
    {
        return Err("unsupported backup version".to_owned());
    }
    if legacy && manifest.source.relay_self_pubkey.is_none() {
        return Err("v1 backup has no relay identity; recover offline with the original relay and adopt a verified independent copy".to_owned());
    }
    if manifest.source != tenant_manifest_source(tenant) {
        return Err("backup tenant identity does not match the requested tenant".to_owned());
    }
    if manifest.includes_secrets
        || manifest.store.snapshot_path != POCKET_STORE_DIR
        || manifest.checksum_manifest_path != CHECKSUM_MANIFEST
        || manifest.redacted_tenant_config_path != REDACTED_TENANT_CONFIG
    {
        return Err("backup manifest must use the canonical secret-free bundle layout".to_owned());
    }
    let checksum_path = input.join(CHECKSUM_MANIFEST);
    require_bounded_manifest(&checksum_path)?;
    let (digest, _) = file_sha256_hex(&checksum_path)?;
    if digest != manifest.checksum_manifest_sha256 {
        return Err("backup checksum manifest digest mismatch".to_owned());
    }
    let expected = read_checksum_manifest(&checksum_path)?;
    let mut names = store_files()
        .filter(|path| !legacy || *path != STORE_IDENTITY)
        .map(|path| format!("{POCKET_STORE_DIR}/{path}"))
        .collect::<Vec<_>>();
    names.push(REDACTED_TENANT_CONFIG.to_owned());
    if legacy
        && expected
            .files
            .iter()
            .any(|file| file.path == LEGACY_POCKET_LOCK)
    {
        names.push(LEGACY_POCKET_LOCK.to_owned());
    }
    names.sort();
    let mut checksums = expected.files.iter().collect::<Vec<_>>();
    checksums.sort_by_key(|file| &file.path);
    if manifest.checksum_file_count != names.len()
        || checksums.iter().map(|file| &file.path).ne(&names)
    {
        return Err(
            "backup checksum manifest membership does not match the canonical payload".to_owned(),
        );
    }
    let actual = collect_checksums(input)?;
    if actual.iter().ne(checksums) {
        return Err("backup checksum mismatch or unexpected payload".to_owned());
    }
    Ok((expected, legacy))
}

fn require_bounded_manifest(path: &Path) -> Result<(), String> {
    let metadata = check_regular_file(path)
        .map_err(|error| error.to_string())?
        .ok_or_else(|| format!("required manifest is missing: {}", path.display()))?;
    if metadata.len() > MAX_MANIFEST_BYTES {
        return Err(format!(
            "manifest exceeds its size limit: {}",
            path.display()
        ));
    }
    Ok(())
}

fn collect_checksums(root: &Path) -> Result<Vec<ChecksumFile>, String> {
    collect_files(root)?
        .into_iter()
        .map(|path| {
            let relative = path
                .strip_prefix(root)
                .map_err(|error| error.to_string())
                .and_then(relative_path_string)?;
            let (sha256, size_bytes) = file_sha256_hex(&path)?;
            Ok(ChecksumFile {
                path: relative,
                sha256,
                size_bytes,
            })
        })
        .collect()
}

fn collect_files_into(root: &Path, path: &Path, files: &mut Vec<PathBuf>) -> Result<(), String> {
    let metadata = fs::symlink_metadata(path)
        .map_err(|error| format!("failed to stat {}: {error}", path.display()))?;
    let file_type = metadata.file_type();
    if file_type.is_symlink() {
        return Err(format!(
            "symlink is not supported in backup bundles: {}",
            path.display()
        ));
    }
    if file_type.is_file() {
        require_regular_file(path)?;
        files.push(path.to_path_buf());
        return Ok(());
    }
    if !file_type.is_dir() {
        return Err(format!(
            "special file is not supported in backup bundles: {}",
            path.display()
        ));
    }
    let mut entries = fs::read_dir(path)
        .map_err(|error| format!("failed to read {}: {error}", path.display()))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| format!("failed to read {}: {error}", path.display()))?;
    entries.sort_by_key(|entry| entry.path());
    for entry in entries {
        let child = entry.path();
        if child == root.join(BACKUP_MANIFEST) || child == root.join(CHECKSUM_MANIFEST) {
            continue;
        }
        collect_files_into(root, &child, files)?;
    }
    Ok(())
}

fn relative_path_string(path: &Path) -> Result<String, String> {
    let mut parts = Vec::new();
    for component in path.components() {
        match component {
            Component::Normal(part) => {
                parts.push(
                    part.to_str()
                        .ok_or_else(|| format!("path is not UTF-8: {}", path.display()))?
                        .to_owned(),
                );
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(format!("path is not relative: {}", path.display()));
            }
        }
    }
    Ok(parts.join("/"))
}

fn read_backup_manifest(path: &Path) -> Result<TenantBackupManifest, String> {
    let raw = fs::read_to_string(path)
        .map_err(|error| format!("failed to read {}: {error}", path.display()))?;
    serde_json::from_str(&raw).map_err(|error| format!("backup manifest JSON is invalid: {error}"))
}

fn read_checksum_manifest(path: &Path) -> Result<ChecksumManifest, String> {
    let raw = fs::read_to_string(path)
        .map_err(|error| format!("failed to read {}: {error}", path.display()))?;
    let manifest: ChecksumManifest = serde_json::from_str(&raw)
        .map_err(|error| format!("checksum manifest JSON is invalid: {error}"))?;
    if manifest.schema != CHECKSUM_SCHEMA {
        return Err(format!("unsupported checksum schema: {}", manifest.schema));
    }
    if manifest.algorithm != "sha256" {
        return Err(format!(
            "unsupported checksum algorithm: {}",
            manifest.algorithm
        ));
    }
    Ok(manifest)
}

#[cfg(test)]
mod tests {
    use super::{TenantBackupRequest, TenantRestoreRequest, backup_tenant, restore_tenant};
    use crate::{
        backup::{BACKUP_MANIFEST, CHECKSUM_MANIFEST, REDACTED_TENANT_CONFIG},
        pocket_conversion::tangle_event_to_pocket,
    };
    use serde_json::{Value, json};
    use std::path::{Path, PathBuf};
    use tangle_protocol::Tag;
    use tangle_store_pocket::{PocketStoreConfig, PocketStoreHandle, PocketSyncPolicy};
    use tangle_test_support::{FixtureKey, tangle_v2_event};

    #[test]
    fn backup_creates_manifest_redacted_config_checksum_and_store_snapshot() {
        let fixture = BackupFixture::new("backup-create");
        fixture.write_config();
        fixture.store_event("alpha event", 1_714_300_001);
        let report = backup_tenant(TenantBackupRequest {
            config_path: fixture.host_config.to_str().expect("config"),
            tenant_id: "alpha",
            output: fixture.backup_dir.to_str().expect("backup"),
            include_secrets: false,
        })
        .expect("backup");

        assert_eq!(report.tenant_id, "alpha");
        let manifest = read_json(&fixture.backup_dir.join(BACKUP_MANIFEST));
        assert_eq!(manifest["schema"], "tangle.tenant.backup.v2");
        assert_eq!(manifest["source"]["tenant_id"], "alpha");
        assert_eq!(manifest["includes_secrets"], false);
        assert!(manifest["checksum_file_count"].as_u64().expect("count") >= 3);
        assert!(
            fixture
                .backup_dir
                .join("pocket_store")
                .join("event.map")
                .exists()
        );
        assert!(
            fixture
                .backup_dir
                .join("pocket_store")
                .join("lmdb")
                .join("data.mdb")
                .exists()
        );
        assert!(fixture.backup_dir.join(CHECKSUM_MANIFEST).exists());
        let redacted = fs_read(&fixture.backup_dir.join(REDACTED_TENANT_CONFIG));
        assert!(redacted.contains("\"relay_secret\": \"<redacted>\""));
        assert!(
            !redacted.contains("7777777777777777777777777777777777777777777777777777777777777777")
        );

        fixture.cleanup();
    }

    #[test]
    fn backup_rejects_secret_inclusion_requests() {
        let fixture = BackupFixture::new("backup-secrets");
        fixture.write_config();
        fixture.store_event("alpha event", 1_714_300_011);
        let error = backup_tenant(TenantBackupRequest {
            config_path: fixture.host_config.to_str().expect("config"),
            tenant_id: "alpha",
            output: fixture.backup_dir.to_str().expect("backup"),
            include_secrets: true,
        })
        .expect_err("secrets unsupported");

        assert_eq!(error, "including tenant secrets in backups is unsupported");

        fixture.cleanup();
    }

    #[test]
    fn restore_verifies_checksums_and_recreates_usable_store() {
        let fixture = BackupFixture::new("backup-restore");
        fixture.write_config();
        fixture.store_event("alpha event", 1_714_300_021);
        backup_tenant(TenantBackupRequest {
            config_path: fixture.host_config.to_str().expect("config"),
            tenant_id: "alpha",
            output: fixture.backup_dir.to_str().expect("backup"),
            include_secrets: false,
        })
        .expect("backup");
        let report = restore_tenant(TenantRestoreRequest {
            config_path: fixture.host_config.to_str().expect("config"),
            tenant_id: "alpha",
            input: fixture.backup_dir.to_str().expect("backup"),
            target_data_dir: fixture.restore_dir.to_str().expect("restore"),
        })
        .expect("restore");
        let restored_config =
            PocketStoreConfig::new(&fixture.restore_dir, PocketSyncPolicy::FlushOnShutdown)
                .expect("config");
        let restored = PocketStoreHandle::open(&restored_config).expect("open");
        let events = restored.scan_events().expect("scan");

        assert_eq!(report.tenant_id, "alpha");
        assert_eq!(events.len(), 1);
        assert_eq!(event_content(events[0].event()), "alpha event");

        fixture.cleanup();
    }

    #[test]
    fn restore_binds_a_v1_snapshot_only_when_its_recorded_identity_matches() {
        let fixture = BackupFixture::new("backup-v1-restore");
        fixture.write_config();
        fixture.store_event("legacy note", 1_714_300_025);
        let config_path = fixture.host_config.to_str().expect("config");
        let input = fixture.backup_dir.to_str().expect("backup");
        backup_tenant(TenantBackupRequest {
            config_path,
            tenant_id: "alpha",
            output: input,
            include_secrets: false,
        })
        .expect("backup");

        let manifest_path = fixture.backup_dir.join(BACKUP_MANIFEST);
        let checksum_path = fixture.backup_dir.join(CHECKSUM_MANIFEST);
        let mut manifest = super::read_backup_manifest(&manifest_path).expect("manifest");
        std::fs::remove_file(
            fixture
                .backup_dir
                .join("pocket_store")
                .join(super::STORE_IDENTITY),
        )
        .expect("v1 did not persist a store identity");
        std::fs::remove_file(&manifest_path).expect("replace manifest");
        std::fs::remove_file(&checksum_path).expect("replace checksums");
        std::fs::write(
            fixture.backup_dir.join(super::LEGACY_POCKET_LOCK),
            b"old lock",
        )
        .expect("v1 copied transient LMDB lock files");
        let checksums = super::ChecksumManifest {
            schema: super::CHECKSUM_SCHEMA.to_owned(),
            algorithm: "sha256".to_owned(),
            files: super::collect_checksums(&fixture.backup_dir).expect("v1 checksums"),
        };
        super::write_json_file(&checksum_path, &checksums).expect("checksums");
        manifest.schema = super::LEGACY_BACKUP_SCHEMA.to_owned();
        manifest.checksum_manifest_sha256 =
            super::file_sha256_hex(&checksum_path).expect("digest").0;
        manifest.checksum_file_count = checksums.files.len();

        let request = TenantRestoreRequest {
            config_path,
            tenant_id: "alpha",
            input,
            target_data_dir: fixture.restore_dir.to_str().expect("restore"),
        };
        let relay_key = manifest.source.relay_self_pubkey.take();
        super::write_json_file(&manifest_path, &manifest).expect("keyless v1 manifest");
        assert!(
            restore_tenant(request)
                .expect_err("missing key")
                .contains("v1 backup has no relay identity")
        );
        assert!(!fixture.restore_dir.exists());
        std::fs::remove_file(&manifest_path).expect("replace keyless manifest");
        manifest.source.relay_self_pubkey = relay_key;
        super::write_json_file(&manifest_path, &manifest).expect("v1 manifest");

        restore_tenant(request).expect("restore v1");
        let mut tenant = super::load_selected_tenant_config(config_path, "alpha").expect("tenant");
        tenant
            .set_store_path(std::fs::canonicalize(&fixture.restore_dir).expect("path"))
            .expect("store path");
        let authority =
            super::TenantStoreAuthority::for_offline(&tenant).expect("restored store identity");
        let restored = PocketStoreHandle::open(tenant.pocket_config()).expect("restored store");
        let events = restored.scan_events().expect("events");
        assert_eq!(events.len(), 1);
        assert_eq!(event_content(events[0].event()), "legacy note");
        drop(restored);
        drop(authority);
        fixture.cleanup();
    }

    #[test]
    fn restore_refuses_non_empty_targets_and_corrupt_backup_files() {
        let fixture = BackupFixture::new("backup-corrupt");
        fixture.write_config();
        fixture.store_event("alpha event", 1_714_300_031);
        backup_tenant(TenantBackupRequest {
            config_path: fixture.host_config.to_str().expect("config"),
            tenant_id: "alpha",
            output: fixture.backup_dir.to_str().expect("backup"),
            include_secrets: false,
        })
        .expect("backup");
        std::fs::create_dir_all(&fixture.restore_dir).expect("restore dir");
        std::fs::write(fixture.restore_dir.join("existing"), b"present").expect("existing");
        let dirty_error = restore_tenant(TenantRestoreRequest {
            config_path: fixture.host_config.to_str().expect("config"),
            tenant_id: "alpha",
            input: fixture.backup_dir.to_str().expect("backup"),
            target_data_dir: fixture.restore_dir.to_str().expect("restore"),
        })
        .expect_err("dirty target");

        assert!(dirty_error.contains("restore target data directory already exists"));
        std::fs::remove_dir_all(&fixture.restore_dir).expect("clean target");
        std::fs::write(
            fixture.backup_dir.join("pocket_store").join("event.map"),
            b"corrupt",
        )
        .expect("corrupt");
        let corrupt_error = restore_tenant(TenantRestoreRequest {
            config_path: fixture.host_config.to_str().expect("config"),
            tenant_id: "alpha",
            input: fixture.backup_dir.to_str().expect("backup"),
            target_data_dir: fixture.restore_dir.to_str().expect("restore"),
        })
        .expect_err("corrupt");

        assert!(corrupt_error.contains("backup checksum mismatch"));

        fixture.cleanup();
    }

    #[test]
    fn restore_rejects_malformed_bundles_and_unsafe_paths_without_creating_a_store() {
        let fixture = BackupFixture::new("backup-rejected");
        fixture.write_config();
        fixture.store_event("alpha event", 1_714_300_041);
        let config_path = fixture.host_config.to_str().expect("config");
        let input = fixture.backup_dir.to_str().expect("backup");
        backup_tenant(TenantBackupRequest {
            config_path,
            tenant_id: "alpha",
            output: input,
            include_secrets: false,
        })
        .expect("backup");

        let restore = |input: &str, target: &Path| {
            restore_tenant(TenantRestoreRequest {
                config_path,
                tenant_id: "alpha",
                input,
                target_data_dir: target.to_str().expect("restore path"),
            })
            .expect_err("restore must fail")
        };
        let overlapping = fixture.alpha_store.join("restore");
        assert!(restore(input, &overlapping).contains("overlaps configured tenant store alpha"));
        assert!(!overlapping.exists());
        let nested = fixture.backup_dir.join("restore");
        assert!(restore(input, &nested).contains("input and restore target must be disjoint"));
        assert!(!nested.exists());
        let traversal = fixture.backup_dir.join("../backup");
        assert!(
            restore(traversal.to_str().expect("input"), &fixture.restore_dir)
                .contains("must not contain parent traversal")
        );

        let manifest = fixture.backup_dir.join(BACKUP_MANIFEST);
        let original_manifest = std::fs::read(&manifest).expect("backup manifest");
        std::fs::write(&manifest, b"{").expect("malformed manifest");
        assert!(restore(input, &fixture.restore_dir).contains("backup manifest JSON is invalid"));
        std::fs::write(&manifest, original_manifest).expect("repair fixture manifest");

        let snapshot = fixture.backup_dir.join("pocket_store/event.map");
        let payload = std::fs::read(&snapshot).expect("snapshot payload");
        std::fs::remove_file(&snapshot).expect("omit required member");
        assert!(restore(input, &fixture.restore_dir).contains("backup checksum mismatch"));
        std::fs::write(&snapshot, payload).expect("replace required member");
        std::fs::write(fixture.backup_dir.join("unexpected"), b"extra").expect("extra member");
        assert!(restore(input, &fixture.restore_dir).contains("unexpected payload"));
        assert!(!fixture.restore_dir.exists());
        assert!(
            std::fs::read_dir(&fixture.root)
                .expect("test root")
                .all(|entry| !entry
                    .expect("entry")
                    .file_name()
                    .to_string_lossy()
                    .contains(".stage-"))
        );

        fixture.cleanup();
    }

    struct BackupFixture {
        root: PathBuf,
        host_config: PathBuf,
        alpha_store: PathBuf,
        backup_dir: PathBuf,
        restore_dir: PathBuf,
    }

    impl BackupFixture {
        fn new(name: &str) -> Self {
            let root = temp_root(name);
            let _ = std::fs::remove_dir_all(&root);
            Self {
                host_config: root.join("host.json"),
                alpha_store: root.join("alpha-pocket"),
                backup_dir: root.join("backup"),
                restore_dir: root.join("restore-pocket"),
                root,
            }
        }

        fn write_config(&self) {
            std::fs::create_dir_all(self.root.join("tenants")).expect("tenants");
            std::fs::write(
                &self.host_config,
                json!({
                    "listen_addr": "127.0.0.1:0",
                    "tenant_config_dir": "tenants"
                })
                .to_string(),
            )
            .expect("host");
            std::fs::write(
                self.root.join("tenants").join("alpha.json"),
                tenant_config_json("alpha", "alpha.test", &self.alpha_store).to_string(),
            )
            .expect("alpha tenant");
            std::fs::write(
                self.root.join("tenants").join("beta.json"),
                tenant_config_json("beta", "beta.test", &self.root.join("beta-pocket")).to_string(),
            )
            .expect("beta tenant");
        }

        fn store_event(&self, content: &str, created_at: u64) {
            let tenant = super::load_selected_tenant_config(
                self.host_config.to_str().expect("host config path"),
                "alpha",
            )
            .expect("tenant");
            let _authority = crate::store_authority::TenantStoreAuthority::for_serving(&tenant)
                .expect("bind fixture store");
            let config =
                PocketStoreConfig::new(&self.alpha_store, PocketSyncPolicy::FlushOnShutdown)
                    .expect("config");
            let handle = PocketStoreHandle::open(&config).expect("open");
            let event = tangle_v2_event(
                FixtureKey::Member,
                created_at,
                1,
                vec![Tag::from_parts("t", &["alpha"]).expect("tag")],
                content,
            )
            .expect("event");
            let pocket = tangle_event_to_pocket(&event).expect("pocket");
            handle.store_event(&pocket).expect("store");
            handle.sync().expect("sync");
        }

        fn cleanup(self) {
            let _ = std::fs::remove_dir_all(self.root);
        }
    }

    fn tenant_config_json(tenant_id: &str, host: &str, store: &Path) -> Value {
        let relay_secret = if tenant_id == "alpha" {
            "7777777777777777777777777777777777777777777777777777777777777777"
        } else {
            "8888888888888888888888888888888888888888888888888888888888888888"
        };
        json!({
            "tenant_id": tenant_id,
            "tenant_schema": tenant_id,
            "host": host,
            "relay_url": format!("wss://{host}"),
            "info": {"name": format!("{tenant_id} relay")},
            "pocket": {
                "data_directory": store,
                "sync_policy": "flush_on_shutdown"
            },
            "pocket_query": {
                "allow_scraping": false,
                "allow_scrape_if_limited_to": 100,
                "allow_scrape_if_max_seconds": 3600
            },
            "groups": {
                "enabled": true,
                "canonical_relay_url": format!("wss://{host}"),
                "relay_secret": relay_secret,
                "owner_pubkeys": [FixtureKey::Owner.public_key().as_str()],
                "admin_pubkeys": [FixtureKey::Admin.public_key().as_str()]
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
                "broadcast_channel_capacity": 16,
                "per_connection_outbound_queue": 16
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
            },
            "backup_export": {
                "backup_enabled": true,
                "export_enabled": true
            }
        })
    }

    fn read_json(path: &Path) -> Value {
        serde_json::from_str(&fs_read(path)).expect("json")
    }

    fn fs_read(path: &Path) -> String {
        std::fs::read_to_string(path).expect("read")
    }

    fn event_content(event: &tangle_store_pocket::PocketEvent) -> String {
        std::str::from_utf8(event.content())
            .expect("utf8")
            .to_owned()
    }

    fn temp_root(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!("tangle-runtime-{name}-{}", std::process::id()))
    }
}
