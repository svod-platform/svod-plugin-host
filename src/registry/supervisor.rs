use std::{
    sync::{
        Mutex, PoisonError, Weak,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use futures_util::{StreamExt, stream};
use serde::Serialize;
use svod_kernel::diagnostics::{Check, Status};
use svod_plugin_sdk::ProcessHealth;
use tokio::time::{Instant, MissedTickBehavior, interval};
use utoipa::ToSchema;
use uuid::Uuid;

use super::{
    ApiResult, AppError, Arc, BTreeMap, Connection, Registry, Snapshot, lifecycle::Action,
    sync::ActiveRevision,
};

const STABLE: Duration = Duration::from_secs(60);
const MAX_FAILURES: u8 = 4;
pub(super) const CONCURRENT: usize = 8;

#[derive(Clone, Copy, Debug, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Failure {
    Exited,
    Unresponsive,
    NotReady,
    LaunchFailed,
}

pub(super) struct Probe {
    pub(super) started: Instant,
    state: Mutex<(u8, Option<(Failure, Instant)>)>,
    last_call: Mutex<Option<(Instant, Status)>>,
}

impl Default for Probe {
    fn default() -> Self {
        Self {
            started: Instant::now(),
            state: Mutex::default(),
            last_call: Mutex::default(),
        }
    }
}

impl Probe {
    pub(super) fn record_call<T>(&self, result: &ApiResult<T>) {
        let status = match result {
            Ok(_) => Status::Healthy,
            Err(AppError::UpstreamRateLimited(_)) => Status::Degraded,
            Err(AppError::BadGateway(_) | AppError::NotConfigured(_)) => Status::Down,
            // A rejected input or policy check says nothing about upstream availability.
            Err(_) => return,
        };
        *self
            .last_call
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some((Instant::now(), status));
    }

    pub(super) fn call_check(&self, id: &str, max_age: i64) -> Check {
        let target = format!("call:{id}");
        let Some((at, status)) = *self
            .last_call
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
        else {
            return Check::new(target, Status::Unknown);
        };
        let age = at.elapsed().as_secs() as i64;
        Check::new(
            target,
            if age > max_age {
                Status::Unknown
            } else {
                status
            },
        )
        .measure("age_seconds", age)
    }
    pub(super) fn failure(&self) -> Option<Failure> {
        self.fault().map(|(failure, _)| failure)
    }

    fn fault(&self) -> Option<(Failure, Instant)> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner).1
    }

    pub(super) fn record(&self, health: ProcessHealth) -> Option<Failure> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if state.1.is_some() {
            return None;
        }
        let failure = match health {
            ProcessHealth::Ready => {
                state.0 = 0;
                return None;
            }
            ProcessHealth::Exited => Failure::Exited,
            ProcessHealth::NotReady => Failure::NotReady,
            ProcessHealth::Unresponsive => Failure::Unresponsive,
        };
        state.0 += 1;
        if state.0 < 2 && health != ProcessHealth::Exited {
            return None;
        }
        state.1 = Some((failure, Instant::now()));
        Some(failure)
    }
}

struct Circuit {
    revision: Uuid,
    attempts: u8,
    counted_process: Option<Instant>,
    next: Instant,
    failure: Option<Failure>,
    rollback_tried: bool,
}

impl Circuit {
    fn new(revision: Uuid, now: Instant) -> Self {
        Self {
            revision,
            attempts: 0,
            counted_process: None,
            next: now,
            failure: None,
            rollback_tried: false,
        }
    }

    fn fault(&mut self, now: Instant, failure: Failure, jitter: u64) {
        self.failure = Some(failure);
        self.attempts = self.attempts.saturating_add(1);
        let ceiling = 2_000_u64 << self.attempts.saturating_sub(1).min(MAX_FAILURES - 1);
        self.next = now + Duration::from_millis(ceiling / 2 + jitter % (1 + ceiling / 2));
    }

    fn due(&self, now: Instant) -> bool {
        self.attempts < MAX_FAILURES && now >= self.next
    }
}

#[derive(Default)]
pub(super) struct Supervisor {
    stopping: AtomicBool,
    circuits: Mutex<BTreeMap<String, Circuit>>,
    retired: Mutex<Vec<Weak<Connection>>>,
}

impl Supervisor {
    pub(super) fn retire(&self, old: &Snapshot, next: &Snapshot) {
        let mut retired = self.retired.lock().unwrap_or_else(PoisonError::into_inner);
        retired.retain(|process| process.strong_count() != 0);
        retired.extend(
            old.connections
                .iter()
                .filter(|(id, conn)| {
                    !next
                        .connections
                        .get(*id)
                        .is_some_and(|new| Arc::ptr_eq(conn, new))
                })
                .map(|(_, conn)| Arc::downgrade(conn)),
        );
    }

    pub(super) fn prune(&self, desired: &[ActiveRevision]) {
        let mut circuits = self.circuits.lock().unwrap_or_else(PoisonError::into_inner);
        if !circuits.is_empty() {
            let desired: BTreeMap<_, _> = desired
                .iter()
                .map(|r| (r.id.as_str(), r.revision))
                .collect();
            circuits.retain(|id, circuit| desired.get(id.as_str()) == Some(&circuit.revision));
        }
    }

    pub(super) fn due(&self, row: &ActiveRevision, process: Option<&Connection>) -> bool {
        let failure = match process {
            Some(process) => match process.probe.fault() {
                None => return false,
                Some((failure, when)) => Some((process.probe.started, failure, when)),
            },
            None => None,
        };
        let now = Instant::now();
        let mut circuits = self.circuits.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((started, failure, failed_at)) = failure {
            let circuit = circuits
                .entry(row.id.clone())
                .or_insert_with(|| Circuit::new(row.revision, now));
            if circuit.counted_process != Some(started) {
                if failed_at.duration_since(started) >= STABLE {
                    *circuit = Circuit::new(row.revision, now);
                }
                circuit.counted_process = Some(started);
                circuit.fault(now, failure, jitter());
            }
            return circuit.due(now);
        }
        circuits.get(&row.id).is_none_or(|circuit| circuit.due(now))
    }

    pub(super) fn launch_failed(&self, id: &str, revision: Uuid) {
        let now = Instant::now();
        self.circuits
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(id.into())
            .or_insert_with(|| Circuit::new(revision, now))
            .fault(now, Failure::LaunchFailed, jitter());
    }

    pub(super) fn diagnostic(&self, id: &str, revision: Uuid) -> (bool, Option<Failure>) {
        self.circuits
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(id)
            .filter(|c| c.revision == revision)
            .map_or((false, None), |c| (c.attempts >= MAX_FAILURES, c.failure))
    }

    fn rollback_candidates(&self) -> Vec<(String, Uuid)> {
        self.circuits
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter_mut()
            .filter_map(|(id, circuit)| {
                if circuit.attempts >= MAX_FAILURES && !circuit.rollback_tried {
                    circuit.rollback_tried = true;
                    Some((id.clone(), circuit.revision))
                } else {
                    None
                }
            })
            .collect()
    }
}

fn jitter() -> u64 {
    (Uuid::new_v4().as_u128() >> 64) as u64
}

impl Registry {
    pub(super) fn accepting(&self) -> ApiResult<()> {
        if self.supervisor.stopping.load(Ordering::Acquire) || svod_kernel::runtime::draining() {
            return Err(AppError::NotConfigured("Server is shutting down".into()));
        }
        Ok(())
    }

    pub(super) async fn ensure_runnable(
        &self,
        connection: &Connection,
        local: bool,
    ) -> ApiResult<()> {
        self.ensure_current(connection).await?;
        self.accepting()?;
        let active = self.snapshot();
        if !active
            .connections
            .get(&connection.id)
            .is_some_and(|current| std::ptr::eq(&**current, connection))
        {
            return Err(super::lifecycle::changed());
        }
        if !local && connection.probe.failure().is_some() {
            return Err(AppError::BadGateway("Plugin unavailable".into()));
        }
        Ok(())
    }

    pub(crate) fn start_sync(self: &Arc<Self>) {
        let registry = Arc::downgrade(self);
        let watched = registry.clone();
        tokio::spawn(async move {
            let mut tick = interval(Duration::from_secs(2));
            tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
            loop {
                tick.tick().await;
                let Some(registry) = watched.upgrade() else {
                    break;
                };
                if registry.accepting().is_err() {
                    break;
                }
                let active = registry.snapshot();
                stream::iter(active.connections.values()).for_each_concurrent(CONCURRENT, |conn| async move {
                    if conn.probe.failure().is_none()
                        && let Some(failure) = conn.probe.record(conn.client.process_health().await)
                    {
                        tracing::warn!(connection = %conn.id, revision = %conn.launch_id, ?failure, "Plugin stopped responding");
                        conn.client.stop(Duration::ZERO).await;
                    }
                }).await;
            }
        });
        tokio::spawn(async move {
            let mut tick = interval(Duration::from_secs(2));
            tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
            loop {
                tick.tick().await;
                let Some(registry) = registry.upgrade() else {
                    break;
                };
                if registry.accepting().is_err() {
                    break;
                }
                if registry.refresh().await.is_err() {
                    tracing::warn!("Plugin registry reconciliation failed");
                    continue;
                }
                for (id, revision) in registry.supervisor.rollback_candidates() {
                    match registry
                        .transition(id.clone(), Action::AutomaticRollback(revision))
                        .await
                    {
                        Ok(_) => {
                            tracing::warn!(connection = %id, %revision, "Plugin rolled back after restart exhaustion")
                        }
                        Err(AppError::Conflict(_)) | Err(AppError::NotFound) => {}
                        Err(_) => {
                            tracing::warn!(connection = %id, %revision, "Plugin rollback candidate failed")
                        }
                    }
                }
            }
        });
    }

    pub async fn wait_stopped(&self) {
        self.supervisor.stopping.store(true, Ordering::Release);
        let processes = {
            let _guard = self.writer.lock().await;
            let snapshot = self.snapshot();
            let mut retired = self
                .supervisor
                .retired
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let mut processes: Vec<_> = retired
                .drain(..)
                .filter_map(|process| process.upgrade())
                .collect();
            processes.extend(snapshot.connections.values().cloned());
            processes
        };
        stream::iter(processes).for_each_concurrent(None, |conn| async move {
            if !conn.client.stop(Duration::from_secs(2)).await {
                tracing::warn!(connection = %conn.id, "Plugin process did not reap before shutdown deadline");
            }
        }).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn throttling_is_not_a_crashed_process_or_a_successful_call() {
        let probe = Probe::default();
        assert_eq!(probe.call_check("test", 60).status, Status::Unknown);
        probe.record_call::<()>(&Err(AppError::UpstreamRateLimited(5)));
        probe.record_call::<()>(&Err(AppError::Forbidden));
        assert_eq!(probe.call_check("test", 60).status, Status::Degraded);
        assert!(probe.failure().is_none());
        probe.record_call(&Ok(()));
        assert_eq!(probe.call_check("test", 60).status, Status::Healthy);
    }

    #[test]
    fn transient_readiness_failures_clear_but_a_dead_child_cannot_recover_in_place() {
        let probe = Probe::default();
        assert!(probe.record(ProcessHealth::NotReady).is_none());
        assert!(probe.record(ProcessHealth::Ready).is_none());
        assert!(probe.record(ProcessHealth::Unresponsive).is_none());
        assert!(matches!(
            probe.record(ProcessHealth::Exited),
            Some(Failure::Exited)
        ));
        probe.record(ProcessHealth::Ready);
        assert!(matches!(probe.failure(), Some(Failure::Exited)));
    }

    #[test]
    fn jitter_delays_restarts_and_the_fourth_failure_quarantines_the_revision() {
        let now = Instant::now();
        let revision = Uuid::new_v4();
        let mut early = Circuit::new(revision, now);
        let mut late = Circuit::new(revision, now);
        early.fault(now, Failure::Exited, 0);
        late.fault(now, Failure::Exited, 1000);
        assert!(!early.due(now));
        assert!(early.due(now + Duration::from_secs(1)));
        assert!(!late.due(now + Duration::from_secs(1)));
        for _ in 1..MAX_FAILURES {
            early.fault(now, Failure::LaunchFailed, 0);
        }
        assert!(!early.due(now + STABLE));
        assert!(Circuit::new(Uuid::new_v4(), now).due(now));
    }

    #[tokio::test]
    #[ignore = "requires SVOD_TEST_DATABASE_URL and make runtime-info in SVOD_PLUGIN_ROOT"]
    async fn repairs_same_revision_and_patches_an_unresponsive_old_process() -> anyhow::Result<()> {
        use anyhow::Context;
        use diesel_async::{
            AsyncPgConnection, SimpleAsyncConnection,
            pooled_connection::AsyncDieselConnectionManager,
        };
        use serde_json::json;
        use svod_kernel::storage::PgPool;

        let manager = AsyncDieselConnectionManager::<AsyncPgConnection>::new(
            std::env::var("TEST_DATABASE_URL")
                .or_else(|_| std::env::var("SVOD_TEST_DATABASE_URL"))?,
        );
        let pool = PgPool::builder(manager).max_size(1).build()?;
        {
            let mut db = pool.get().await?;
            for migration in crate::MIGRATIONS {
                db.batch_execute(&migration.sql.replace("CREATE TABLE", "CREATE TEMP TABLE"))
                    .await?;
            }
        }
        let root = std::env::var_os("SVOD_PLUGIN_ROOT").context("set SVOD_PLUGIN_ROOT")?;
        let registry = Registry::load(root.into(), pool).await?;
        let revision = registry
            .transition(
                "live".into(),
                Action::Put(crate::manifest::Activation {
                    package: "runtime_info".into(),
                    version: "0.2.0".into(),
                    settings: BTreeMap::from([("label".into(), json!("alpha"))]),
                }),
            )
            .await?;
        let before = registry.snapshot();
        let crashed = before
            .connections
            .get("live")
            .context("missing initial process")?;
        assert!(crashed.client.stop(Duration::ZERO).await);
        assert!(matches!(
            crashed.probe.record(crashed.client.process_health().await),
            Some(Failure::Exited)
        ));
        registry.refresh().await?;
        {
            let mut circuits = registry
                .supervisor
                .circuits
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            circuits
                .get_mut("live")
                .context("missing restart backoff")?
                .next = Instant::now();
        }
        registry.refresh().await?;
        let after = registry.snapshot();
        let recovered = after
            .connections
            .get("live")
            .context("missing restored process")?;
        assert!(!Arc::ptr_eq(recovered, crashed));
        assert!(recovered.healthy().await);
        assert_eq!(recovered.launch_id, crashed.launch_id);
        assert_eq!(
            recovered
                .embedded_ui()
                .context("missing UI after recovery")?,
            crashed
                .embedded_ui()
                .context("missing UI before recovery")?
        );
        assert_eq!(after.revision, revision);

        assert!(recovered.client.stop(Duration::ZERO).await);
        let patched = registry
            .patch(
                "live".into(),
                crate::settings::SettingsPatch {
                    revision: recovered.launch_id,
                    settings: BTreeMap::from([("label".into(), json!("repaired"))]),
                    reset: vec![],
                },
            )
            .await?;
        let after_patch = registry.snapshot();
        let active = after_patch
            .connections
            .get("live")
            .context("missing corrected process")?;
        assert_eq!(active.settings.public_values()["label"], "repaired");
        assert_ne!(patched, recovered.launch_id);
        assert!(active.healthy().await);
        Ok(())
    }
}
