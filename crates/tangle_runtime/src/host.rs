#![forbid(unsafe_code)]

use crate::{
    config::{TangleHostRuntimeConfigSet, TenantRuntimeConfig},
    errors::BaseRelayError,
    ops::BaseRelayReadinessCheckStatus,
    resource_limits::RelayResourceLimiter,
    runtime::{RelayRuntime, RelayRuntimeHandle, TangleShutdownSignal},
    store_authority::TenantStoreAuthority,
    tenant::{CanonicalHost, TenantId, TenantRelayUrl, TenantSchema},
};
use http::{HeaderMap, header, uri::Authority};
use std::collections::BTreeMap;

#[derive(Debug, Clone)]
pub struct TangleHostRuntime {
    config: TangleHostRuntimeConfigSet,
    registry: TenantRegistry,
    resources: RelayResourceLimiter,
    shutdown: TangleShutdownSignal,
}

impl TangleHostRuntime {
    pub fn open(config: TangleHostRuntimeConfigSet) -> Result<Self, BaseRelayError> {
        let limits = config.host().limits();
        let resources = RelayResourceLimiter::new(
            limits.max_total_connections(),
            limits.max_total_subscriptions(),
        );
        let registry = TenantRegistry::open(&config)?;
        Ok(Self {
            config,
            registry,
            resources,
            shutdown: TangleShutdownSignal::new(),
        })
    }

    pub fn config(&self) -> &TangleHostRuntimeConfigSet {
        &self.config
    }

    pub fn registry(&self) -> &TenantRegistry {
        &self.registry
    }

    pub fn resources(&self) -> RelayResourceLimiter {
        self.resources.clone()
    }

    pub fn shutdown_signal(&self) -> &TangleShutdownSignal {
        &self.shutdown
    }

    pub fn readiness_state(&self) -> TangleHostReadinessState {
        TangleHostReadinessState::new(
            BaseRelayReadinessCheckStatus::Ready,
            registry_ready(self.registry.active_tenant_count()),
            active_tenants_ready(&self.registry),
            self.shutdown.requested(),
        )
    }

    pub fn metrics_snapshot(&self) -> TangleHostMetricsSnapshot {
        TangleHostMetricsSnapshot::new(
            self.config.tenants().len(),
            self.registry.active_tenant_count(),
            self.config
                .tenants()
                .iter()
                .filter(|tenant| tenant.inactive())
                .count(),
            self.resources.active_connections(),
            self.resources.active_subscriptions(),
            self.config.host().limits().max_total_connections(),
            self.config.host().limits().max_total_subscriptions(),
        )
    }

    pub fn tenant_for_request(
        &self,
        headers: &HeaderMap,
        uri_authority: Option<&Authority>,
    ) -> Result<&TenantRuntimeEntry, HostResolutionError> {
        let host = resolve_request_host(headers, uri_authority)?;
        self.registry
            .tenant_by_host(&host)
            .ok_or(HostResolutionError::Unknown)
    }

    pub fn tenant_inventory(&self) -> Vec<TangleHostTenantInventoryItem> {
        let mut items = Vec::with_capacity(self.config.tenants().len());
        for tenant in self.config.tenants() {
            let runtime = self.registry.tenant_by_id(tenant.tenant_id());
            items.push(TangleHostTenantInventoryItem::new(
                tenant.tenant_id().clone(),
                tenant.tenant_schema().clone(),
                tenant.host().clone(),
                tenant.relay_url().clone(),
                runtime.is_some(),
                runtime.map(|entry| entry.runtime().readiness_handle().snapshot().is_ready()),
            ));
        }
        items
    }

    pub async fn shutdown(&self) -> Result<TangleHostShutdownReport, BaseRelayError> {
        self.shutdown.request_shutdown();
        self.resources.wait_for_connections().await;
        let mut closed_subscriptions = 0;
        let mut failures = Vec::new();
        for tenant in self.registry.active_tenants() {
            match tenant.runtime().shutdown().await {
                Ok(report) => closed_subscriptions += report.closed_subscriptions(),
                Err(error) => failures.push(format!("tenant `{}`: {error}", tenant.tenant_id())),
            }
        }
        if !failures.is_empty() {
            return Err(BaseRelayError::error(format!(
                "failed to sync tenant stores during shutdown: {}",
                failures.join(", ")
            )));
        }
        Ok(TangleHostShutdownReport::new(
            self.registry.active_tenant_count(),
            closed_subscriptions,
        ))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TangleHostTenantInventoryItem {
    tenant_id: TenantId,
    tenant_schema: TenantSchema,
    host: CanonicalHost,
    relay_url: TenantRelayUrl,
    active: bool,
    ready: Option<bool>,
}

impl TangleHostTenantInventoryItem {
    pub fn new(
        tenant_id: TenantId,
        tenant_schema: TenantSchema,
        host: CanonicalHost,
        relay_url: TenantRelayUrl,
        active: bool,
        ready: Option<bool>,
    ) -> Self {
        Self {
            tenant_id,
            tenant_schema,
            host,
            relay_url,
            active,
            ready,
        }
    }

    pub fn tenant_id(&self) -> &TenantId {
        &self.tenant_id
    }

    pub fn tenant_schema(&self) -> &TenantSchema {
        &self.tenant_schema
    }

    pub fn host(&self) -> &CanonicalHost {
        &self.host
    }

    pub fn relay_url(&self) -> &TenantRelayUrl {
        &self.relay_url
    }

    pub fn active(&self) -> bool {
        self.active
    }

    pub fn ready(&self) -> bool {
        self.ready.unwrap_or(false)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TangleHostReadinessState {
    config: BaseRelayReadinessCheckStatus,
    tenant_registry: BaseRelayReadinessCheckStatus,
    active_tenants: BaseRelayReadinessCheckStatus,
    shutdown_requested: bool,
}

impl TangleHostReadinessState {
    pub fn new(
        config: BaseRelayReadinessCheckStatus,
        tenant_registry: BaseRelayReadinessCheckStatus,
        active_tenants: BaseRelayReadinessCheckStatus,
        shutdown_requested: bool,
    ) -> Self {
        Self {
            config,
            tenant_registry,
            active_tenants,
            shutdown_requested,
        }
    }

    pub fn is_ready(&self) -> bool {
        !self.shutdown_requested
            && self.config.is_ready()
            && self.tenant_registry.is_ready()
            && self.active_tenants.is_ready()
    }

    pub fn config(&self) -> BaseRelayReadinessCheckStatus {
        self.config
    }

    pub fn tenant_registry(&self) -> BaseRelayReadinessCheckStatus {
        self.tenant_registry
    }

    pub fn active_tenants(&self) -> BaseRelayReadinessCheckStatus {
        self.active_tenants
    }

    pub fn shutdown_requested(&self) -> bool {
        self.shutdown_requested
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TangleHostMetricsSnapshot {
    configured_tenants: usize,
    active_tenants: usize,
    inactive_tenants: usize,
    active_connections: usize,
    active_subscriptions: usize,
    max_total_connections: usize,
    max_total_subscriptions: usize,
}

impl TangleHostMetricsSnapshot {
    pub fn new(
        configured_tenants: usize,
        active_tenants: usize,
        inactive_tenants: usize,
        active_connections: usize,
        active_subscriptions: usize,
        max_total_connections: usize,
        max_total_subscriptions: usize,
    ) -> Self {
        Self {
            configured_tenants,
            active_tenants,
            inactive_tenants,
            active_connections,
            active_subscriptions,
            max_total_connections,
            max_total_subscriptions,
        }
    }

    pub fn configured_tenants(&self) -> usize {
        self.configured_tenants
    }

    pub fn active_tenants(&self) -> usize {
        self.active_tenants
    }

    pub fn inactive_tenants(&self) -> usize {
        self.inactive_tenants
    }

    pub fn failed_tenants(&self) -> usize {
        self.configured_tenants
            .saturating_sub(self.active_tenants)
            .saturating_sub(self.inactive_tenants)
    }

    pub fn active_connections(&self) -> usize {
        self.active_connections
    }

    pub fn active_subscriptions(&self) -> usize {
        self.active_subscriptions
    }

    pub fn max_total_connections(&self) -> usize {
        self.max_total_connections
    }

    pub fn max_total_subscriptions(&self) -> usize {
        self.max_total_subscriptions
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TangleHostShutdownReport {
    tenants_shutdown: usize,
    closed_subscriptions: usize,
}

impl TangleHostShutdownReport {
    pub fn new(tenants_shutdown: usize, closed_subscriptions: usize) -> Self {
        Self {
            tenants_shutdown,
            closed_subscriptions,
        }
    }

    pub fn tenants_shutdown(&self) -> usize {
        self.tenants_shutdown
    }

    pub fn closed_subscriptions(&self) -> usize {
        self.closed_subscriptions
    }
}

#[derive(Debug, Clone)]
pub struct TenantRegistry {
    tenants_by_host: BTreeMap<CanonicalHost, TenantRuntimeEntry>,
    host_by_tenant_id: BTreeMap<TenantId, CanonicalHost>,
}

impl TenantRegistry {
    pub fn open(config: &TangleHostRuntimeConfigSet) -> Result<Self, BaseRelayError> {
        Self::open_with(config, |tenant| open_tenant_runtime(config, tenant))
    }

    fn open_with(
        config: &TangleHostRuntimeConfigSet,
        open: impl Fn(&TenantRuntimeConfig) -> Result<RelayRuntime, BaseRelayError> + Sync,
    ) -> Result<Self, BaseRelayError> {
        let concurrency = config.host().limits().tenant_startup_concurrency();
        let active_tenants = config.active_tenants().collect::<Vec<_>>();
        let mut opened = Vec::with_capacity(active_tenants.len());
        for chunk in active_tenants.chunks(concurrency) {
            let mut failures = Vec::new();
            std::thread::scope(|scope| {
                let workers = chunk
                    .iter()
                    .map(|&tenant| {
                        let open = &open;
                        let worker =
                            std::thread::Builder::new().spawn_scoped(scope, move || open(tenant));
                        (tenant, worker)
                    })
                    .collect::<Vec<_>>();
                for (tenant, worker) in workers {
                    let outcome = worker
                        .map_err(|error| {
                            BaseRelayError::error(format!("cannot start worker: {error}"))
                        })
                        .and_then(|worker| {
                            worker
                                .join()
                                .map_err(|_| BaseRelayError::error("startup worker panicked"))
                        })
                        .and_then(|result| result);
                    match outcome {
                        Ok(runtime) => opened.push((tenant, runtime)),
                        Err(error) => failures.push(format!(
                            "failed to open active tenant `{}`: {error}",
                            tenant.tenant_id()
                        )),
                    }
                }
            });
            if !failures.is_empty() {
                for (tenant, runtime) in &mut opened {
                    if let Err(error) = runtime.shutdown() {
                        failures.push(format!(
                            "failed to sync tenant `{}` after startup failure: {error}",
                            tenant.tenant_id()
                        ));
                    }
                }
                return Err(BaseRelayError::error(failures.join(", ")));
            }
        }
        Self::new(
            opened
                .into_iter()
                .map(|(tenant, runtime)| {
                    TenantRuntimeEntry::new(tenant.clone(), RelayRuntimeHandle::new(runtime))
                })
                .collect(),
        )
    }

    pub fn new(entries: Vec<TenantRuntimeEntry>) -> Result<Self, BaseRelayError> {
        let mut tenants_by_host = BTreeMap::new();
        let mut host_by_tenant_id = BTreeMap::new();
        for entry in entries {
            if tenants_by_host.contains_key(entry.host()) {
                return Err(BaseRelayError::invalid(format!(
                    "duplicate active tenant host: {}",
                    entry.host()
                )));
            }
            if host_by_tenant_id
                .insert(entry.tenant_id().clone(), entry.host().clone())
                .is_some()
            {
                return Err(BaseRelayError::invalid(format!(
                    "duplicate active tenant id: {}",
                    entry.tenant_id()
                )));
            }
            tenants_by_host.insert(entry.host().clone(), entry);
        }
        Ok(Self {
            tenants_by_host,
            host_by_tenant_id,
        })
    }

    pub fn active_tenant_count(&self) -> usize {
        self.tenants_by_host.len()
    }

    pub fn active_tenants(&self) -> impl Iterator<Item = &TenantRuntimeEntry> {
        self.tenants_by_host.values()
    }

    pub fn tenant_by_host(&self, host: &CanonicalHost) -> Option<&TenantRuntimeEntry> {
        self.tenants_by_host.get(host)
    }

    pub fn tenant_by_id(&self, tenant_id: &TenantId) -> Option<&TenantRuntimeEntry> {
        self.host_by_tenant_id
            .get(tenant_id)
            .and_then(|host| self.tenants_by_host.get(host))
    }
}

#[derive(Clone)]
pub struct TenantRuntimeEntry {
    config: TenantRuntimeConfig,
    runtime: RelayRuntimeHandle,
    subscription_limits: RelayResourceLimiter,
}

impl TenantRuntimeEntry {
    pub fn new(config: TenantRuntimeConfig, runtime: RelayRuntimeHandle) -> Self {
        let subscription_limits =
            RelayResourceLimiter::for_tenant(config.limits().max_subscriptions_per_tenant());
        Self {
            config,
            runtime,
            subscription_limits,
        }
    }

    pub(crate) fn subscription_limits(&self) -> &RelayResourceLimiter {
        &self.subscription_limits
    }

    pub fn config(&self) -> &TenantRuntimeConfig {
        &self.config
    }

    pub fn tenant_id(&self) -> &TenantId {
        self.config.tenant_id()
    }

    pub fn tenant_schema(&self) -> &TenantSchema {
        self.config.tenant_schema()
    }

    pub fn host(&self) -> &CanonicalHost {
        self.config.host()
    }

    pub fn relay_url(&self) -> &TenantRelayUrl {
        self.config.relay_url()
    }

    pub fn runtime(&self) -> &RelayRuntimeHandle {
        &self.runtime
    }
}

impl std::fmt::Debug for TenantRuntimeEntry {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("TenantRuntimeEntry")
            .field("tenant_id", self.tenant_id())
            .field("tenant_schema", self.tenant_schema())
            .field("host", self.host())
            .field("relay_url", self.relay_url())
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostResolutionError {
    Missing,
    Invalid,
    Unknown,
}

fn open_tenant_runtime(
    config: &TangleHostRuntimeConfigSet,
    tenant: &TenantRuntimeConfig,
) -> Result<RelayRuntime, BaseRelayError> {
    let authority = TenantStoreAuthority::for_serving(tenant)?;
    let runtime_config = tenant
        .to_base_relay_runtime_config(config.host().listen_addr(), config.host().tracing().clone());
    RelayRuntime::open(runtime_config).map(|runtime| runtime.with_store_authority(authority))
}

fn registry_ready(active_tenant_count: usize) -> BaseRelayReadinessCheckStatus {
    if active_tenant_count == 0 {
        BaseRelayReadinessCheckStatus::NotReady
    } else {
        BaseRelayReadinessCheckStatus::Ready
    }
}

fn active_tenants_ready(registry: &TenantRegistry) -> BaseRelayReadinessCheckStatus {
    if registry
        .active_tenants()
        .all(|tenant| tenant.runtime().readiness_handle().snapshot().is_ready())
    {
        BaseRelayReadinessCheckStatus::Ready
    } else {
        BaseRelayReadinessCheckStatus::NotReady
    }
}

fn resolve_request_host(
    headers: &HeaderMap,
    uri_authority: Option<&Authority>,
) -> Result<CanonicalHost, HostResolutionError> {
    let mut host_headers = headers.get_all(header::HOST).iter();
    let host = host_headers.next().ok_or(HostResolutionError::Missing)?;
    if host_headers.next().is_some() {
        return Err(HostResolutionError::Invalid);
    }
    let host = CanonicalHost::new(host.to_str().map_err(|_| HostResolutionError::Invalid)?)
        .map_err(|_| HostResolutionError::Invalid)?;
    if let Some(authority) = uri_authority {
        let authority =
            CanonicalHost::new(authority.as_str()).map_err(|_| HostResolutionError::Invalid)?;
        if authority != host {
            return Err(HostResolutionError::Invalid);
        }
    }
    Ok(host)
}

#[cfg(test)]
mod tests {
    use super::TangleHostRuntime;
    use crate::{
        config::{
            TangleHostRuntimeConfigSet, parse_tangle_host_runtime_config_json,
            parse_tenant_runtime_config_json,
        },
        ops::BaseRelayReadinessCheckStatus,
        resource_limits::RelayResourceLimiter,
        tenant::{CanonicalHost, TenantId},
    };
    use serde_json::json;
    use std::{
        fs,
        path::{Path, PathBuf},
        time::{SystemTime, UNIX_EPOCH},
    };
    use tangle_test_support::FixtureKey;

    #[test]
    fn host_runtime_opens_two_active_tenants_with_distinct_serving_maps() {
        let root = temp_root("two-active-tenants");
        let _ = fs::remove_dir_all(&root);
        let config = config_set(
            &root,
            vec![
                tenant_config(&root, "alpha", "alpha_schema", "alpha.relay.test", false, 9),
                tenant_config(&root, "beta", "beta_schema", "beta.relay.test", false, 10),
            ],
        );

        let host = TangleHostRuntime::open(config).expect("host");
        let alpha_host = CanonicalHost::new("alpha.relay.test").expect("alpha host");
        let beta_id = TenantId::new("beta").expect("beta id");

        assert_eq!(host.registry().active_tenant_count(), 2);
        assert_eq!(
            host.registry()
                .tenant_by_host(&alpha_host)
                .expect("alpha")
                .tenant_id()
                .as_str(),
            "alpha"
        );
        assert_eq!(
            host.registry()
                .tenant_by_id(&beta_id)
                .expect("beta")
                .host()
                .as_str(),
            "beta.relay.test"
        );
        assert!(root.join("alpha/pocket").exists());
        assert!(root.join("beta/pocket").exists());
        assert_eq!(host.metrics_snapshot().configured_tenants(), 2);
        assert_eq!(host.metrics_snapshot().active_tenants(), 2);
        assert_eq!(host.metrics_snapshot().inactive_tenants(), 0);

        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn cloned_tenant_runtime_keeps_store_exclusive_after_host_drop() {
        let root = temp_root("store-lock-lifetime");
        let config = config_set(
            &root,
            vec![tenant_config(
                &root,
                "alpha",
                "alpha",
                "alpha.relay.test",
                false,
                9,
            )],
        );
        let host = TangleHostRuntime::open(config.clone()).expect("host");
        let runtime = host
            .registry()
            .active_tenants()
            .next()
            .expect("tenant")
            .runtime()
            .clone();
        drop(host);
        let error =
            TangleHostRuntime::open(config.clone()).expect_err("cloned handle keeps store locked");
        assert!(
            error
                .message()
                .contains("exclusive store lock is unavailable")
        );
        drop(runtime);
        drop(TangleHostRuntime::open(config).expect("lock released after runtime drop"));
        std::fs::remove_dir_all(root).expect("remove fixture");
    }

    #[test]
    fn tenant_startup_opens_concurrently_without_exceeding_configured_limit() {
        use std::{
            sync::{Condvar, Mutex},
            time::Duration,
        };
        let root = temp_root("bounded-startup");
        let config = config_set(
            &root,
            vec![
                tenant_config(&root, "alpha", "alpha", "alpha.relay.test", false, 9),
                tenant_config(&root, "beta", "beta", "beta.relay.test", false, 10),
                tenant_config(&root, "gamma", "gamma", "gamma.relay.test", false, 11),
            ],
        );
        let attempts = Mutex::new((0, 0, 0));
        let both_starting = Condvar::new();
        let registry = super::TenantRegistry::open_with(&config, |tenant| {
            let mut state = attempts.lock().expect("startup counters");
            state.0 += 1;
            state.1 += 1;
            state.2 = state.2.max(state.1);
            both_starting.notify_all();
            if tenant.tenant_id().as_str() != "gamma" {
                let (counter, deadline) = both_starting
                    .wait_timeout_while(state, Duration::from_secs(2), |state| state.0 < 2)
                    .expect("other open started");
                assert!(!deadline.timed_out(), "startup opens must overlap");
                state = counter;
            } else {
                assert_eq!(state.1, 1, "the next batch waits for both workers");
            }
            drop(state);
            let result = super::open_tenant_runtime(&config, tenant);
            attempts.lock().expect("startup counters").1 -= 1;
            result
        })
        .expect("concurrent open");
        assert_eq!(*attempts.lock().expect("startup counters"), (3, 0, 2));
        assert_eq!(registry.active_tenant_count(), 3);
        drop(registry);
        fs::remove_dir_all(root).expect("remove stores");
    }

    #[test]
    fn inactive_tenants_validate_without_serving_or_storage() {
        let root = temp_root("inactive-tenant");
        let _ = fs::remove_dir_all(&root);
        let config = config_set(
            &root,
            vec![
                tenant_config(
                    &root,
                    "active",
                    "active_schema",
                    "active.relay.test",
                    false,
                    9,
                ),
                tenant_config(
                    &root,
                    "inactive",
                    "inactive_schema",
                    "inactive.relay.test",
                    true,
                    10,
                ),
            ],
        );

        let host = TangleHostRuntime::open(config).expect("host");
        let inactive_host = CanonicalHost::new("inactive.relay.test").expect("inactive host");
        let inactive_id = TenantId::new("inactive").expect("inactive id");
        let active_id = TenantId::new("active").expect("active id");

        assert_eq!(host.registry().active_tenant_count(), 1);
        assert!(host.registry().tenant_by_host(&inactive_host).is_none());
        assert!(host.registry().tenant_by_id(&inactive_id).is_none());
        assert!(host.registry().tenant_by_id(&active_id).is_some());
        assert!(!root.join("inactive/pocket").exists());
        assert_eq!(host.metrics_snapshot().configured_tenants(), 2);
        assert_eq!(host.metrics_snapshot().inactive_tenants(), 1);

        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn active_tenant_open_failure_fails_host_startup() {
        let root = temp_root("active-open-failure");
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).expect("root");
        let config = config_set(
            &root,
            vec![
                tenant_config_with_pocket_path(
                    &root,
                    "broken",
                    "broken_schema",
                    "broken.relay.test",
                    false,
                    9,
                    root.join("broken-pocket"),
                ),
                tenant_config(&root, "sibling", "sibling", "sibling.relay.test", false, 10),
                tenant_config(&root, "later", "later", "later.relay.test", false, 11),
            ],
        );
        let sibling = config.tenants()[1].pocket_config().clone();
        fs::write(root.join("broken-pocket"), "not a directory").expect("file");

        let error = TangleHostRuntime::open(config).expect_err("open failure");
        assert!(error.message().contains("failed to open active tenant"));
        assert!(error.message().contains("broken"));
        assert!(sibling.data_directory().is_dir());
        assert!(!root.join("later/pocket").exists());
        assert!(tangle_store_pocket::PocketStoreHandle::open(&sibling).is_ok());

        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn host_readiness_requires_all_active_tenants_and_ignores_inactive_tenants() {
        let root = temp_root("host-readiness");
        let _ = fs::remove_dir_all(&root);
        let config = config_set(
            &root,
            vec![
                tenant_config(&root, "alpha", "alpha_schema", "alpha-ready.test", false, 9),
                tenant_config(&root, "beta", "beta_schema", "beta-ready.test", false, 10),
                tenant_config(
                    &root,
                    "paused",
                    "paused_schema",
                    "paused-ready.test",
                    true,
                    11,
                ),
            ],
        );
        let host = TangleHostRuntime::open(config).expect("host");
        let alpha = TenantId::new("alpha").expect("alpha id");
        let beta = TenantId::new("beta").expect("beta id");

        assert!(!host.readiness_state().is_ready());
        host.registry()
            .tenant_by_id(&alpha)
            .expect("alpha")
            .runtime()
            .readiness_handle()
            .set_server_bind(BaseRelayReadinessCheckStatus::Ready);
        assert!(!host.readiness_state().is_ready());
        host.registry()
            .tenant_by_id(&beta)
            .expect("beta")
            .runtime()
            .readiness_handle()
            .set_server_bind(BaseRelayReadinessCheckStatus::Ready);
        let readiness = host.readiness_state();
        assert!(readiness.is_ready());
        assert_eq!(
            readiness.active_tenants(),
            BaseRelayReadinessCheckStatus::Ready
        );

        let _ = fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn host_shutdown_drains_all_active_tenant_runtimes() {
        let root = temp_root("host-shutdown");
        let _ = fs::remove_dir_all(&root);
        let config = config_set(
            &root,
            vec![
                tenant_config(
                    &root,
                    "alpha",
                    "alpha_schema",
                    "alpha-shutdown.test",
                    false,
                    9,
                ),
                tenant_config(
                    &root,
                    "beta",
                    "beta_schema",
                    "beta-shutdown.test",
                    false,
                    10,
                ),
            ],
        );
        let host = TangleHostRuntime::open(config).expect("host");

        let report = host.shutdown().await.expect("shutdown");

        assert!(host.shutdown_signal().requested());
        assert_eq!(report.tenants_shutdown(), 2);
        assert_eq!(report.closed_subscriptions(), 0);
        assert!(!host.readiness_state().is_ready());

        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn host_caps_reject_aggregate_connection_and_subscription_limits() {
        let resources = RelayResourceLimiter::new(1, 2);

        let connection = resources.try_open_connection().expect("connection");
        assert_eq!(resources.active_connections(), 1);
        assert!(resources.try_open_connection().is_err());
        drop(connection);
        assert_eq!(resources.active_connections(), 0);
        let connection = resources.try_open_connection().expect("connection again");
        connection.release();
        assert_eq!(resources.active_connections(), 0);

        let subscriptions = resources.try_open_subscriptions(2).expect("subscriptions");
        assert_eq!(resources.active_subscriptions(), 2);
        assert!(resources.try_open_subscriptions(1).is_err());
        drop(subscriptions);
        assert_eq!(resources.active_subscriptions(), 0);
        let subscriptions = resources
            .try_open_subscriptions(1)
            .expect("subscriptions again");
        subscriptions.release();
        assert_eq!(resources.active_subscriptions(), 0);
    }

    fn config_set(
        root: &Path,
        tenants: Vec<crate::config::TenantRuntimeConfig>,
    ) -> TangleHostRuntimeConfigSet {
        let host = parse_tangle_host_runtime_config_json(
            &json!({
                "listen_addr": "127.0.0.1:0",
                "tenant_config_dir": root.join("tenants"),
                "limits": {
                    "max_total_connections": 16,
                    "max_total_subscriptions": 32,
                    "tenant_startup_concurrency": 2
                },
                "ops": {
                    "enabled": true,
                    "expose_tenant_inventory": true
                },
                "trusted_proxy": {
                    "enabled": false,
                    "trusted_peers": []
                }
            })
            .to_string(),
        )
        .expect("host config");
        TangleHostRuntimeConfigSet::new(host, tenants).expect("config set")
    }

    fn tenant_config(
        root: &Path,
        tenant_id: &str,
        tenant_schema: &str,
        host: &str,
        inactive: bool,
        secret_byte: u8,
    ) -> crate::config::TenantRuntimeConfig {
        tenant_config_with_pocket_path(
            root,
            tenant_id,
            tenant_schema,
            host,
            inactive,
            secret_byte,
            root.join(tenant_id).join("pocket"),
        )
    }

    fn tenant_config_with_pocket_path(
        root: &Path,
        tenant_id: &str,
        tenant_schema: &str,
        host: &str,
        inactive: bool,
        secret_byte: u8,
        pocket_path: PathBuf,
    ) -> crate::config::TenantRuntimeConfig {
        let relay_url = format!("wss://{host}");
        let secret = format!("{secret_byte:02x}").repeat(32);
        let raw = json!({
            "tenant_id": tenant_id,
            "tenant_schema": tenant_schema,
            "host": host,
            "relay_url": relay_url,
            "inactive": inactive,
            "info": {
                "name": format!("tenant {tenant_id}")
            },
            "pocket": {
                "data_directory": pocket_path,
                "sync_policy": "flush_on_shutdown"
            },
            "pocket_query": {
                "allow_scraping": false,
                "allow_scrape_if_limited_to": 100,
                "allow_scrape_if_max_seconds": 3600
            },
            "groups": {
                "enabled": true,
                "canonical_relay_url": relay_url,
                "relay_secret": secret,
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
        .to_string();
        let tenant = parse_tenant_runtime_config_json(&raw).expect("tenant config");
        assert!(tenant.pocket_config().data_directory().starts_with(root));
        tenant
    }

    fn temp_root(name: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("time")
            .as_nanos();
        std::env::temp_dir().join(format!("tangle-host-{name}-{nanos}"))
    }
}
