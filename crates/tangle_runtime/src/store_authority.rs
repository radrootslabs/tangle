#![forbid(unsafe_code)]

use crate::{
    backup::{file_sha256_hex, load_selected_tenant_config},
    config::TenantRuntimeConfig,
    errors::BaseRelayError,
};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Write},
    path::{Path, PathBuf},
};

const STORE_LOCK: &str = ".tangle-store.lock";
pub(crate) const STORE_IDENTITY: &str = "tangle-tenant.json";
const PENDING_IDENTITY: &str = ".tangle-tenant.pending";
const IDENTITY_SCHEMA: &str = "tangle.tenant.store.v1";
const MAX_IDENTITY_BYTES: u64 = 16 * 1024;
pub(crate) const PERSISTENT_POCKET_FILES: [&str; 2] = ["event.map", "lmdb/data.mdb"];
pub(crate) const STORE_SCAN_PAGE_EVENTS: usize = 128;

pub fn adopt_tenant_store(
    config_path: &str,
    tenant_id: &str,
    preimage: &Path,
) -> Result<(), String> {
    let tenant = load_selected_tenant_config(config_path, tenant_id)?;
    let authority = TenantStoreAuthority::acquire(tenant.pocket_config().data_directory())
        .map_err(|error| error.to_string())?;
    authority
        .adopt(&tenant, preimage)
        .map_err(|error| error.to_string())
}

pub(crate) struct TenantStoreAuthority {
    root: PathBuf,
    _lock: File,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TenantStoreIdentity {
    schema: String,
    tenant_id: String,
    tenant_schema: String,
    relay_url: String,
    relay_self: String,
}

impl TenantStoreIdentity {
    fn from_config(tenant: &TenantRuntimeConfig) -> Self {
        Self {
            schema: IDENTITY_SCHEMA.to_owned(),
            tenant_id: tenant.tenant_id().as_str().to_owned(),
            tenant_schema: tenant.tenant_schema().as_str().to_owned(),
            relay_url: tenant.relay_url().as_str().to_owned(),
            relay_self: tenant.relay_self_pubkey().as_str().to_owned(),
        }
    }
}

impl TenantStoreAuthority {
    pub(crate) fn for_serving(tenant: &TenantRuntimeConfig) -> Result<Self, BaseRelayError> {
        let path = tenant.pocket_config().data_directory();
        fs::create_dir_all(path).map_err(|error| store_error(path, error))?;
        let authority = Self::acquire(path)?;
        authority.check_layout()?;
        let expected = TenantStoreIdentity::from_config(tenant);
        if !authority.check_identity(&expected)? {
            let entries =
                fs::read_dir(&authority.root).map_err(|error| store_error(path, error))?;
            for entry in entries {
                let name = entry.map_err(|error| store_error(path, error))?.file_name();
                if name != STORE_LOCK && name != PENDING_IDENTITY {
                    return Err(store_error(
                        path,
                        "unbound populated tenant store requires offline adoption",
                    ));
                }
            }
            authority.write_identity(&expected)?;
        }
        Ok(authority)
    }

    pub(crate) fn for_offline(tenant: &TenantRuntimeConfig) -> Result<Self, BaseRelayError> {
        let authority = Self::acquire(tenant.pocket_config().data_directory())?;
        authority.check_layout()?;
        if !authority.check_identity(&TenantStoreIdentity::from_config(tenant))? {
            return Err(store_error(&authority.root, "tenant identity is missing"));
        }
        Ok(authority)
    }

    pub(crate) fn for_restore(
        tenant: &TenantRuntimeConfig,
        legacy: bool,
    ) -> Result<Self, BaseRelayError> {
        if !legacy {
            return Self::for_offline(tenant);
        }
        let authority = Self::acquire(tenant.pocket_config().data_directory())?;
        authority.check_layout()?;
        authority.write_identity(&TenantStoreIdentity::from_config(tenant))?;
        Ok(authority)
    }

    fn adopt(&self, tenant: &TenantRuntimeConfig, preimage: &Path) -> Result<(), BaseRelayError> {
        self.check_layout()?;
        let expected = TenantStoreIdentity::from_config(tenant);
        if self.check_identity(&expected)? {
            return Err(store_error(&self.root, "tenant store is already bound"));
        }
        let preimage = fs::canonicalize(preimage).map_err(|error| store_error(preimage, error))?;
        if preimage.starts_with(&self.root) || self.root.starts_with(&preimage) {
            return Err(store_error(
                &preimage,
                "adoption requires a separate recovery copy",
            ));
        }
        if !path_metadata(&preimage.join("lmdb"))?.is_some_and(|metadata| metadata.is_dir()) {
            return Err(store_error(
                &preimage,
                "recovery copy is missing its LMDB directory",
            ));
        }
        for relative in PERSISTENT_POCKET_FILES {
            let original = self.root.join(relative);
            let backup = preimage.join(relative);
            let fingerprint = |path: &Path| {
                if check_regular_file(path)?.is_none() {
                    return Err(store_error(path, "persistent Pocket file is missing"));
                }
                file_sha256_hex(path).map_err(|error| store_error(path, error))
            };
            if fingerprint(&original)? != fingerprint(&backup)? {
                return Err(store_error(
                    &backup,
                    "recovery copy does not match the store",
                ));
            }
        }
        self.write_identity(&expected)
    }

    fn acquire(path: &Path) -> Result<Self, BaseRelayError> {
        let root = fs::canonicalize(path).map_err(|error| store_error(path, error))?;
        if root != path || !root.is_dir() {
            return Err(store_error(
                path,
                "tenant store path changed after validation",
            ));
        }
        let lock_path = root.join(STORE_LOCK);
        let mut options = OpenOptions::new();
        options.create(true).truncate(false).read(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        check_regular_file(&lock_path)?;
        let lock = options
            .open(&lock_path)
            .map_err(|error| store_error(path, error))?;
        lock.try_lock().map_err(|error| {
            store_error(
                path,
                format!("exclusive store lock is unavailable: {error}"),
            )
        })?;
        Ok(Self { root, _lock: lock })
    }

    fn check_layout(&self) -> Result<(), BaseRelayError> {
        check_regular_file(&self.root.join("event.map"))?;
        let indexes = self.root.join("lmdb");
        if let Some(metadata) = path_metadata(&indexes)? {
            if !metadata.is_dir() {
                return Err(store_error(&indexes, "LMDB path must be a directory"));
            }
            check_regular_file(&indexes.join("data.mdb"))?;
            check_regular_file(&indexes.join("lock.mdb"))?;
        }
        Ok(())
    }

    fn check_identity(&self, expected: &TenantStoreIdentity) -> Result<bool, BaseRelayError> {
        let path = self.root.join(STORE_IDENTITY);
        let Some(metadata) = check_regular_file(&path)? else {
            return Ok(false);
        };
        if metadata.len() > MAX_IDENTITY_BYTES {
            return Err(store_error(&path, "tenant identity exceeds its size limit"));
        }
        let bytes = fs::read(&path).map_err(|error| store_error(&path, error))?;
        let actual: TenantStoreIdentity = serde_json::from_slice(&bytes)
            .map_err(|_| store_error(&path, "invalid tenant identity record"))?;
        if &actual != expected {
            return Err(store_error(
                &path,
                "tenant identity does not match configuration",
            ));
        }
        Ok(true)
    }

    fn write_identity(&self, identity: &TenantStoreIdentity) -> Result<(), BaseRelayError> {
        let path = self.root.join(STORE_IDENTITY);
        let pending = self.root.join(PENDING_IDENTITY);
        let bytes = serde_json::to_vec(identity).map_err(|error| store_error(&path, error))?;
        if check_regular_file(&pending)?.is_some() {
            fs::remove_file(&pending).map_err(|error| store_error(&pending, error))?;
        }
        let mut file = File::create_new(&pending).map_err(|error| store_error(&pending, error))?;
        let written = file.write_all(&bytes).and_then(|()| file.sync_all());
        drop(file);
        let published = written.and_then(|()| fs::rename(&pending, &path));
        if let Err(error) = published {
            let _ = fs::remove_file(&pending);
            return Err(store_error(&path, error));
        }
        #[cfg(unix)]
        File::open(&self.root)
            .and_then(|directory| directory.sync_all())
            .map_err(|error| store_error(&self.root, error))?;
        Ok(())
    }
}

pub(crate) fn check_regular_file(path: &Path) -> Result<Option<fs::Metadata>, BaseRelayError> {
    let metadata = path_metadata(path)?;
    if let Some(metadata) = &metadata {
        #[cfg(unix)]
        let has_alias = std::os::unix::fs::MetadataExt::nlink(metadata) != 1;
        #[cfg(not(unix))]
        let has_alias = false;
        if !metadata.is_file() || has_alias {
            return Err(store_error(
                path,
                "tenant store entry must be an unaliased regular file",
            ));
        }
    }
    Ok(metadata)
}

fn path_metadata(path: &Path) -> Result<Option<fs::Metadata>, BaseRelayError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => Ok(Some(metadata)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(store_error(path, error)),
    }
}

fn store_error(path: &Path, error: impl std::fmt::Display) -> BaseRelayError {
    BaseRelayError::error(format!("tenant store `{}`: {error}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::{STORE_IDENTITY, TenantStoreAuthority};
    use crate::config::parse_tenant_runtime_config_json;
    use serde_json::{Value, json};
    use std::{
        fs,
        time::{SystemTime, UNIX_EPOCH},
    };
    use tangle_store_pocket::PocketStoreHandle;

    #[test]
    fn offline_adoption_verifies_a_distinct_recovery_copy_before_binding() {
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let root =
            std::env::temp_dir().join(format!("tangle-adopt-{}-{timestamp}", std::process::id()));
        fs::create_dir(&root).expect("fixture root");
        let root = fs::canonicalize(root).expect("canonical fixture");
        let store = root.join("store");
        let mut value: Value = serde_json::from_str(include_str!(
            "../../../config/tenants/farmers_market.example.json"
        ))
        .expect("tenant fixture");
        value["pocket"]["data_directory"] = json!(store);
        let tenant = parse_tenant_runtime_config_json(&value.to_string()).expect("tenant config");
        let prior = PocketStoreHandle::open(tenant.pocket_config()).expect("unbound legacy store");
        prior.sync().expect("save store");
        drop(prior);
        assert!(
            TenantStoreAuthority::for_serving(&tenant)
                .err()
                .expect("unbound store refusal")
                .message()
                .contains("offline adoption")
        );
        let preimage = root.join("preimage");
        fs::create_dir_all(preimage.join("lmdb")).expect("recovery directory");
        fs::copy(store.join("event.map"), preimage.join("event.map")).expect("previous events");
        fs::write(preimage.join("lmdb/data.mdb"), b"mismatch").expect("corrupt preimage");
        let guard = TenantStoreAuthority::acquire(&store).expect("offline lock");
        assert!(guard.adopt(&tenant, &store).is_err());
        assert!(guard.adopt(&tenant, &preimage).is_err());
        assert!(!store.join(STORE_IDENTITY).exists());
        fs::copy(store.join("lmdb/data.mdb"), preimage.join("lmdb/data.mdb"))
            .expect("verify previous indexes");
        guard
            .adopt(&tenant, &preimage)
            .expect("bind after verified preimage");
        assert!(!preimage.join(STORE_IDENTITY).exists());
        drop(guard);
        let serving = TenantStoreAuthority::for_serving(&tenant).expect("bound store");
        assert!(TenantStoreAuthority::for_offline(&tenant).is_err());
        drop(serving);
        value["tenant_schema"] = json!("other");
        let other =
            parse_tenant_runtime_config_json(&value.to_string()).expect("different identity");
        assert!(
            TenantStoreAuthority::for_serving(&other)
                .err()
                .expect("different tenant refusal")
                .message()
                .contains("identity does not match")
        );
        fs::remove_dir_all(root).expect("clean fixture");
    }
}
