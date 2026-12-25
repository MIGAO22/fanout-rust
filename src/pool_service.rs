//! Runtime, persistence CRUD, and SOCKS5 listeners for exit pools.
//!
//! Pool membership is stored by tunnel hostname and resolved on every dial, so
//! reconnects and node swaps do not require rebuilding listeners. Dialing never
//! falls back to the host network: it only uses a selected tunnel's dialer.

use crate::{
    manager::{Manager, Tunnel},
    models::{Pool, PoolStore, PoolView, SocksCred, TunnelState},
    nodes::{new_socks_cred, node_supports_aead, validate_cred},
    panel_native::egress_tag,
    pools_logic::{
        assess_pool_fill, auto_pool_mode, canonical_pool_mode, country_fill_plan,
        country_is_preferred, creation_room, fill_avoid, fill_candidates, fill_completion_note,
        fill_failure_reason, fill_slot, host_in_pool, load_pool_store, order_race_members,
        parse_pool_seq, pool_reuse_pick, pool_view, probe_target_at, retire_slot, target_key,
        udp_probe_at, PoolFillState, PoolMember, PoolRuntimeState, StableLease, POOL_FILL_INTERVAL,
        POOL_FILL_SLOT_FLOOR, POOL_FILL_WAIT_UP, POOL_MODE_BALANCE, POOL_MODE_ROUND_ROBIN,
        POOL_MODE_SINGLE, POOL_MODE_STABLE, POOL_MODE_STEADY, POOL_PROBE_INTERVAL,
        POOL_RACE_STAGGER, POOL_RACE_WIDTH, POOL_STABLE_BW_SAMPLE_KB, POOL_STABLE_SHED_THRESHOLD,
        POOL_STABLE_UDP_RETEST, POOL_TRY_TIMEOUT,
    },
    process::output_command,
    socks5::{serve_socks, DialGuard, DialNetwork, DialSocket, SocksDialer},
};
use anyhow::{anyhow, bail, Context, Result};
use async_trait::async_trait;
use chrono::Utc;
use futures::StreamExt;
use std::{
    collections::{HashMap, HashSet},
    fmt, fs,
    net::{Ipv4Addr, SocketAddr},
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
        Arc, Mutex as StdMutex, MutexGuard, OnceLock, Weak,
    },
    time::{Duration, Instant as StdInstant},
};
use tokio::{
    net::TcpListener,
    sync::{mpsc, Mutex as AsyncMutex, OwnedMutexGuard, Semaphore},
    task::JoinHandle,
    time::{interval_at, sleep, timeout, Instant},
};
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

/// 探针目标轮换游标：每次探针取下一个目标，分散单目标被特殊路由误判的风险。
static PROBE_TARGET_CURSOR: AtomicUsize = AtomicUsize::new(0);

fn next_probe_index() -> usize {
    PROBE_TARGET_CURSOR.fetch_add(1, Ordering::Relaxed)
}

fn dns_query(id: u16, name: &str) -> Vec<u8> {
    let mut query = Vec::with_capacity(32);
    query.extend_from_slice(&id.to_be_bytes());
    query.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in name.split('.') {
        query.push(label.len() as u8);
        query.extend_from_slice(label.as_bytes());
    }
    query.push(0);
    query.extend_from_slice(&[0, 1, 0, 1]);
    query
}

const LOOPBACK: Ipv4Addr = Ipv4Addr::LOCALHOST;
const RAND_PORT_MIN: u16 = 20_000;
const RAND_PORT_MAX: u16 = 60_000;
const LISTEN_ATTEMPTS: usize = 4;
const MEMBER_CACHE_TTL: Duration = Duration::from_millis(250);
const POOL_MAX_CONNECTIONS: usize = 512;
const EXTERNAL_XRAY_CONFIG: &str = "/usr/local/etc/xray/config.json";

static POOL_PORTS: OnceLock<StdMutex<HashSet<u16>>> = OnceLock::new();

fn pool_port_set() -> &'static StdMutex<HashSet<u16>> {
    POOL_PORTS.get_or_init(|| StdMutex::new(HashSet::new()))
}

/// Returns the loopback ports currently reserved by pool listeners.
///
/// This deliberately does not touch `Manager` or service state, so future port
/// allocation can call it while holding the manager's tunnel lock.
pub fn pool_ports() -> HashSet<u16> {
    lock_unpoisoned(pool_port_set()).clone()
}

fn note_pool_port(port: u16) {
    if port != 0 {
        lock_unpoisoned(pool_port_set()).insert(port);
    }
}

fn unnote_pool_port(port: u16) {
    if port != 0 {
        lock_unpoisoned(pool_port_set()).remove(&port);
    }
}

fn lock_unpoisoned<T>(mutex: &StdMutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// The information a routing backend needs for one live pool listener.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct PoolEgress {
    pub identity: String,
    pub tag: String,
    pub port: u16,
    pub cred: SocksCred,
    pub up: usize,
    pub ready: bool,
}

/// A SOCKS5 dialer bound to one pool. Clones share the service and pool ID.
#[derive(Clone)]
pub struct PoolDialer {
    service: PoolService,
    pool_id: String,
}

impl fmt::Debug for PoolDialer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PoolDialer")
            .field("pool_id", &self.pool_id)
            .finish()
    }
}

#[async_trait]
impl SocksDialer for PoolDialer {
    async fn dial(&self, network: DialNetwork, addr: &str) -> Result<DialSocket> {
        self.service
            .dial(&self.pool_id, network, addr)
            .await
            .map(|(socket, _)| socket)
    }

    async fn dial_guarded(
        &self,
        network: DialNetwork,
        addr: &str,
    ) -> Result<(DialSocket, DialGuard)> {
        self.service
            .dial_guarded(&self.pool_id, network, addr)
            .await
            .map(|(socket, _, guard)| (socket, guard))
    }
}

#[derive(Default)]
struct ServiceState {
    store: PoolStore,
    runs: HashMap<String, Arc<PoolRun>>,
    probing: HashSet<(String, String)>,
    fill: PoolFillState,
    member_cache: HashMap<String, (StdInstant, Vec<ResolvedMember>)>,
}

struct PoolServiceInner {
    dir: PathBuf,
    manager: Arc<Manager>,
    state: StdMutex<ServiceState>,
    operations: AsyncMutex<()>,
    probe_limit: Arc<Semaphore>,
    closed: AtomicBool,
    shutdown: CancellationToken,
    probe_task: StdMutex<Option<JoinHandle<()>>>,
    bw_task: StdMutex<Option<JoinHandle<()>>>,
    fill_task: StdMutex<Option<JoinHandle<()>>>,
}

impl Drop for PoolServiceInner {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::SeqCst);
        self.shutdown.cancel();
        if let Some(task) = lock_unpoisoned(&self.probe_task).take() {
            task.abort();
        }
        if let Some(task) = lock_unpoisoned(&self.bw_task).take() {
            task.abort();
        }
        if let Some(task) = lock_unpoisoned(&self.fill_task).take() {
            task.abort();
        }
        let runs = {
            let mut state = lock_unpoisoned(&self.state);
            state.probing.clear();
            std::mem::take(&mut state.runs)
        };
        for (_, run) in &runs {
            if let Some(task) = run.shutdown() {
                task.abort();
            }
            unnote_pool_port(run.port);
        }
        drop(runs);
    }
}

struct PoolRun {
    listener: StdMutex<Option<Arc<TcpListener>>>,
    port: u16,
    step: AtomicUsize,
    membership_epoch: AtomicU64,
    stable_switch: AsyncMutex<()>,
    route_switch: Arc<AsyncMutex<()>>,
    closing: AtomicBool,
    runtime: Arc<StdMutex<PoolRuntimeState>>,
    connections: Arc<Semaphore>,
    udp_cursor: AtomicUsize,
    shutdown: CancellationToken,
    task: StdMutex<Option<JoinHandle<()>>>,
}

impl PoolRun {
    fn new(listener: TcpListener, pool: &Pool) -> Self {
        let port = listener
            .local_addr()
            .expect("a bound pool listener has a local address")
            .port();
        note_pool_port(port);
        Self {
            listener: StdMutex::new(Some(Arc::new(listener))),
            port,
            step: AtomicUsize::new(pool.rr_step),
            membership_epoch: AtomicU64::new(0),
            stable_switch: AsyncMutex::new(()),
            route_switch: Arc::new(AsyncMutex::new(())),
            closing: AtomicBool::new(false),
            runtime: Arc::new(StdMutex::new(PoolRuntimeState::with_steady(
                &pool.mode,
                pool.rr_step,
                pool.steady.clone(),
            ))),
            connections: Arc::new(Semaphore::new(POOL_MAX_CONNECTIONS)),
            udp_cursor: AtomicUsize::new(0),
            shutdown: CancellationToken::new(),
            task: StdMutex::new(None),
        }
    }

    fn choose(
        &self,
        target: &str,
        members: &[PoolMember],
        allow_race: bool,
    ) -> crate::pools_logic::PoolChoice {
        let mode = self.current_mode();
        self.choose_with_mode(
            target,
            members,
            allow_race,
            &mode,
            self.step.load(Ordering::Relaxed),
        )
    }

    fn choose_with_mode(
        &self,
        target: &str,
        members: &[PoolMember],
        allow_race: bool,
        mode: &str,
        step: usize,
    ) -> crate::pools_logic::PoolChoice {
        let mut runtime = lock_unpoisoned(&self.runtime);
        if runtime.policy.mode != mode {
            runtime.reconfigure(mode, step);
        }
        let steady = canonical_pool_mode(mode) == Some(POOL_MODE_STEADY);
        let mut choice = if steady {
            runtime.steady_pick(members)
        } else {
            runtime.policy.pick(target, members)
        };
        if steady {
            if let Some(first) = choice.order.first() {
                runtime.steady_dispatch(&first.host);
            }
        }
        if !allow_race && choice.concurrent {
            choice.concurrent = false;
            if !choice.order.is_empty() {
                let cursor = self.udp_cursor.fetch_add(1, Ordering::Relaxed);
                let len = choice.order.len();
                choice.order.rotate_left(cursor % len);
            }
        }
        choice
    }

    fn current_mode(&self) -> String {
        lock_unpoisoned(&self.runtime).policy.mode.clone()
    }

    fn apply_state(&self, members: &mut [PoolMember]) {
        lock_unpoisoned(&self.runtime).apply_state(members, Utc::now());
    }

    fn reconfigure(&self, mode: &str, step: usize) {
        self.step.store(step, Ordering::Relaxed);
        lock_unpoisoned(&self.runtime).reconfigure(mode, step);
    }

    fn membership_changed(&self) {
        // 只推进代际号，让在途预检结果失效；成员差异由 reconcile 收敛。
        // 这里整体 reset 会把当前 active 出口一并打掉，成员增删/换节点频繁时
        // 稳定模式会反复回到「无出口」状态。
        self.membership_epoch.fetch_add(1, Ordering::AcqRel);
    }

    fn membership_epoch(&self) -> u64 {
        self.membership_epoch.load(Ordering::Acquire)
    }

    async fn route_swap_lock(self: &Arc<Self>) -> OwnedMutexGuard<()> {
        self.route_switch.clone().lock_owned().await
    }

    fn apply_target_state(&self, target: &str, members: &mut [PoolMember]) {
        lock_unpoisoned(&self.runtime).apply_target_state(target, members);
    }

    fn note_success(&self, target: &str, host: &str, sample: Duration) {
        lock_unpoisoned(&self.runtime).note_target_success(target, host, sample, Utc::now());
    }

    fn member_latency(&self, host: &str) -> Duration {
        lock_unpoisoned(&self.runtime)
            .stats
            .get(host)
            .map(|stat| stat.latency)
            .unwrap_or(Duration::ZERO)
    }

    fn note_failure(&self, host: &str) {
        lock_unpoisoned(&self.runtime).note_failure(host, Utc::now());
    }

    fn note_failure_timed(&self, host: &str, timeout: bool) {
        lock_unpoisoned(&self.runtime).note_failure_timed(host, timeout, Utc::now());
    }

    fn set_steady_config(&self, config: &crate::steady_pick::SteadyConfig) {
        lock_unpoisoned(&self.runtime).set_steady_config(config.clone());
    }

    fn stable_reconcile(&self, members: &[PoolMember]) {
        let mut runtime = lock_unpoisoned(&self.runtime);
        let now = Instant::now();
        runtime.stable.reconcile(members, now);
        if runtime.stable.status(members, now).phase == "rollback" {
            runtime.stable.rollback(members, now);
        }
    }

    fn stable_acquire_lease(&self, target: &str, members: &[PoolMember]) -> Option<StableLease> {
        if self.closing.load(Ordering::Acquire) {
            return None;
        }
        lock_unpoisoned(&self.runtime)
            .stable
            .acquire_lease(target, members)
    }

    fn stable_release_lease(&self, lease: &StableLease) {
        lock_unpoisoned(&self.runtime).stable.release_lease(lease);
    }

    fn stable_begin_probe(&self, host: &str) -> bool {
        lock_unpoisoned(&self.runtime)
            .stable
            .begin_probe(host, Instant::now())
    }

    fn stable_finish_probe(&self, host: &str, ok: bool, latency: Duration) {
        lock_unpoisoned(&self.runtime)
            .stable
            .finish_probe(host, ok, latency, Instant::now());
    }

    fn stable_mark_verified(&self, host: &str, latency: Duration) {
        lock_unpoisoned(&self.runtime)
            .stable
            .mark_verified(host, latency, Instant::now());
    }

    fn stable_mark_light_verified(&self, host: &str, latency: Duration) {
        lock_unpoisoned(&self.runtime)
            .stable
            .mark_light_verified(host, latency, Instant::now());
    }

    fn stable_finish_probe_infra(&self, host: &str) {
        lock_unpoisoned(&self.runtime)
            .stable
            .finish_probe_infra(host);
    }

    fn stable_udp_probe_allowed(&self, host: &str) -> bool {
        lock_unpoisoned(&self.runtime)
            .stable
            .udp_probe_allowed(host, Instant::now())
    }

    fn stable_note_udp_failure(&self, host: &str) -> bool {
        lock_unpoisoned(&self.runtime)
            .stable
            .note_udp_failure(host, Instant::now())
    }

    fn stable_note_udp_success(&self, host: &str) {
        lock_unpoisoned(&self.runtime).stable.note_udp_success(host);
    }

    fn stable_bw_due(&self, host: &str) -> bool {
        lock_unpoisoned(&self.runtime)
            .stable
            .bw_due(host, Instant::now())
    }

    fn stable_seed_bw(&self, host: &str, kbps: u64) {
        lock_unpoisoned(&self.runtime).stable.seed_bw(host, kbps);
    }

    fn stable_note_bw(&self, host: &str, kbps: u64) {
        lock_unpoisoned(&self.runtime)
            .stable
            .note_bw(host, kbps, Instant::now());
    }

    fn stable_stutter_candidate(&self, members: &[PoolMember]) -> Option<String> {
        lock_unpoisoned(&self.runtime)
            .stable
            .stutter_candidate(members, Instant::now())
    }

    fn stable_active(&self) -> String {
        lock_unpoisoned(&self.runtime).stable.active_host()
    }

    fn stable_acquire_shed_lease(
        &self,
        target: &str,
        members: &[PoolMember],
    ) -> Option<StableLease> {
        if self.closing.load(Ordering::Acquire) {
            return None;
        }
        lock_unpoisoned(&self.runtime).stable.acquire_shed_lease(
            target,
            members,
            POOL_STABLE_SHED_THRESHOLD,
        )
    }

    fn stable_no_active(&self) -> bool {
        !lock_unpoisoned(&self.runtime).stable.has_active()
    }

    fn stable_strong_fresh(&self, host: &str) -> bool {
        lock_unpoisoned(&self.runtime)
            .stable
            .strong_fresh(host, Instant::now())
    }

    fn stable_strong_due(&self, host: &str) -> bool {
        lock_unpoisoned(&self.runtime)
            .stable
            .strong_due(host, Instant::now())
    }

    fn stable_candidate(&self, members: &[PoolMember], verified_only: bool) -> Option<String> {
        lock_unpoisoned(&self.runtime)
            .stable
            .candidate(members, verified_only)
    }

    fn stable_begin_transition(&self, candidate: String) -> bool {
        lock_unpoisoned(&self.runtime)
            .stable
            .begin_transition(candidate, Instant::now())
    }

    fn stable_abort_transition(&self, members: &[PoolMember]) {
        lock_unpoisoned(&self.runtime)
            .stable
            .abort_transition(members, Instant::now());
    }

    fn stable_commit(&self, candidate: &str, members: &[PoolMember]) -> bool {
        lock_unpoisoned(&self.runtime)
            .stable
            .commit(candidate, members, Instant::now())
    }

    fn stable_promote_verified(&self, host: &str, members: &[PoolMember]) -> bool {
        lock_unpoisoned(&self.runtime)
            .stable
            .promote_verified(host, members, Instant::now())
    }

    fn stable_note_dial_success(&self, target: &str, host: &str, latency: Duration) {
        lock_unpoisoned(&self.runtime).stable.note_dial_success(
            target,
            host,
            latency,
            Instant::now(),
        );
    }

    fn stable_note_dial_failure(&self, host: &str, path_failure: bool) {
        lock_unpoisoned(&self.runtime)
            .stable
            .note_dial_failure(host, path_failure, Instant::now());
    }

    fn stable_pinned(&self, host: &str) -> bool {
        lock_unpoisoned(&self.runtime)
            .stable
            .pinned(host, Instant::now())
    }

    fn stable_status(&self, members: &[PoolMember]) -> crate::pools_logic::StableStatus {
        lock_unpoisoned(&self.runtime)
            .stable
            .status(members, Instant::now())
    }

    fn listener(&self) -> Arc<TcpListener> {
        lock_unpoisoned(&self.listener)
            .as_ref()
            .expect("a running pool has a listener")
            .clone()
    }

    fn shutdown(&self) -> Option<JoinHandle<()>> {
        self.closing.store(true, Ordering::Release);
        self.shutdown.cancel();
        drop(lock_unpoisoned(&self.listener).take());
        lock_unpoisoned(&self.task).take()
    }

    async fn stop(&self) {
        if let Some(task) = self.shutdown() {
            task.abort();
            let _ = task.await;
        }
        unnote_pool_port(self.port);
    }
}

struct StableLeaseGuard {
    run: Arc<PoolRun>,
    lease: StableLease,
}

impl Drop for StableLeaseGuard {
    fn drop(&mut self) {
        self.run.stable_release_lease(&self.lease);
    }
}

impl Drop for PoolRun {
    fn drop(&mut self) {
        if let Some(task) = self.shutdown() {
            task.abort();
        }
        unnote_pool_port(self.port);
    }
}

/// Owns all pool listeners and their persistent configuration.
///
/// Clones share one service. Call [`PoolService::close`] during shutdown; the
/// inner object also aborts listeners if the last service clone is dropped.
#[derive(Clone)]
pub struct PoolService {
    inner: Arc<PoolServiceInner>,
}

impl PoolService {
    /// Loads `pools.json` and starts one loopback listener per stored pool.
    /// A listener bind failure is logged and retained for a later `set_pool`.
    pub async fn new(dir: impl Into<PathBuf>, manager: Arc<Manager>) -> Result<Self> {
        let dir = dir.into();
        let store = load_pool_store(&dir)?;
        Self::load(dir, manager, store).await
    }

    /// Starts a service from an already-loaded store, normalizing it as the Go
    /// loader does. This is also useful for tests and explicit reloads.
    pub async fn load(
        dir: impl Into<PathBuf>,
        manager: Arc<Manager>,
        mut store: PoolStore,
    ) -> Result<Self> {
        let dir = dir.into();
        let mut repaired = false;
        for pool in &mut store.pools {
            pool.normalize();
            if pool.cred.user.is_empty() {
                pool.cred = new_socks_cred();
                repaired = true;
            }
            validate_cred(&pool.cred)?;
        }
        if repaired {
            store.save(&dir)?;
        }
        let highest = store
            .pools
            .iter()
            .map(|pool| parse_pool_seq(&pool.id))
            .max()
            .unwrap_or(0);
        store.next = store.next.max(highest.saturating_add(1)).max(1);

        let inner = Arc::new(PoolServiceInner {
            dir,
            manager,
            state: StdMutex::new(ServiceState {
                store,
                ..ServiceState::default()
            }),
            operations: AsyncMutex::new(()),
            probe_limit: Arc::new(Semaphore::new(4)),
            closed: AtomicBool::new(false),
            shutdown: CancellationToken::new(),
            probe_task: StdMutex::new(None),
            bw_task: StdMutex::new(None),
            fill_task: StdMutex::new(None),
        });
        let service = Self { inner };
        for pool in service.pools() {
            if let Err(error) = service.ensure_listener(&pool).await {
                warn!(
                    "出口组 {} 监听没起来: {error}（绑定关系保留，下次启动重试）",
                    pool.name
                );
            }
        }

        let shutdown = service.inner.shutdown.clone();
        let task = tokio::spawn(probe_loop(service.clone(), shutdown.clone()));
        *lock_unpoisoned(&service.inner.probe_task) = Some(task);
        let task = tokio::spawn(stable_bw_loop(service.clone(), shutdown));
        *lock_unpoisoned(&service.inner.bw_task) = Some(task);
        Ok(service)
    }

    /// Adds or updates a pool and returns the stored value, including its
    /// assigned ID, generated credentials, and actual listener port.
    ///
    /// Editing preserves the existing port and credentials. New IDs are `pN`
    /// and are never taken from caller input.
    pub async fn set_pool(&self, mut pool: Pool) -> Result<Pool> {
        let _operation = self.inner.operations.lock().await;
        self.ensure_open()?;
        pool.id = pool.id.trim().to_string();
        pool.normalize();
        pool.validate()?;

        let mut store = lock_unpoisoned(&self.inner.state).store.clone();
        let existing = store.get(&pool.id).is_some();
        let routing_changed = if let Some(previous) = store.get(&pool.id) {
            previous.hosts != pool.hosts
                || canonical_pool_mode(&previous.mode) != canonical_pool_mode(&pool.mode)
        } else {
            false
        };
        let _route_guard = if existing {
            if let Some(run) = self.run_of(&pool.id) {
                Some(run.route_swap_lock().await)
            } else {
                None
            }
        } else {
            None
        };
        if let Some(index) = store.pools.iter().position(|item| item.id == pool.id) {
            pool.port = store.pools[index].port;
            pool.cred = store.pools[index].cred.clone();
            store.pools[index] = pool.clone();
        } else {
            pool.id = format!("p{}", store.next);
            store.next = store
                .next
                .checked_add(1)
                .ok_or_else(|| anyhow!("出口组编号已用完"))?;
            if pool.cred.user.is_empty() {
                pool.cred = new_socks_cred();
            }
            store.pools.push(pool.clone());
        }
        store.save(&self.inner.dir)?;

        {
            let mut state = lock_unpoisoned(&self.inner.state);
            state.store = store;
            state.member_cache.remove(&pool.id);
        }
        if existing {
            if let Some(run) = self.run_of(&pool.id) {
                if routing_changed {
                    run.membership_changed();
                }
                run.reconfigure(&pool.mode, pool.rr_step);
                run.set_steady_config(&pool.steady);
            }
        }
        self.ensure_listener(&pool).await?;
        Ok(self.pool(&pool.id).unwrap_or(pool))
    }

    /// Deletes a pool, persists the removal, and stops its listener. Existing
    /// established SOCKS5 sessions are left alone, matching the Go service.
    pub async fn delete_pool(&self, id: &str) -> Result<()> {
        let _operation = self.inner.operations.lock().await;
        self.ensure_open()?;
        let mut store = lock_unpoisoned(&self.inner.state).store.clone();
        let index = store
            .pools
            .iter()
            .position(|pool| pool.id == id)
            .ok_or_else(|| anyhow!("出口组不存在"))?;
        let _route_guard = if let Some(run) = self.run_of(id) {
            Some(run.route_swap_lock().await)
        } else {
            None
        };
        store.pools.remove(index);
        store.save(&self.inner.dir)?;
        {
            let mut state = lock_unpoisoned(&self.inner.state);
            state.store = store;
            state.fill.drop_ledger(id);
            state.member_cache.remove(id);
        }
        let run = lock_unpoisoned(&self.inner.state).runs.remove(id);
        if let Some(run) = run {
            run.stop().await;
        }
        Ok(())
    }

    /// Changes SOCKS5 credentials without rebuilding the listener. Two empty
    /// fields generate a credential pair; all other values are validated.
    pub async fn set_cred(&self, id: &str, cred: SocksCred) -> Result<SocksCred> {
        let _operation = self.inner.operations.lock().await;
        self.ensure_open()?;
        let cred = if cred.user.is_empty() && cred.pass.is_empty() {
            new_socks_cred()
        } else {
            validate_cred(&cred)?;
            cred
        };

        let mut store = lock_unpoisoned(&self.inner.state).store.clone();
        let pool = store.get_mut(id).ok_or_else(|| anyhow!("出口组不存在"))?;
        pool.cred = cred.clone();
        store.save(&self.inner.dir)?;
        lock_unpoisoned(&self.inner.state).store = store;
        Ok(cred)
    }

    /// Updates member hostnames after a tunnel changes nodes.
    pub async fn rename_host(&self, old_host: &str, new_host: &str) -> Result<bool> {
        let _operation = self.inner.operations.lock().await;
        self.ensure_open()?;
        if old_host.is_empty() || new_host.is_empty() || old_host == new_host {
            return Ok(false);
        }
        let mut store = lock_unpoisoned(&self.inner.state).store.clone();
        let affected: Vec<String> = store
            .pools
            .iter()
            .filter(|pool| pool.hosts.iter().any(|host| host == old_host))
            .map(|pool| pool.id.clone())
            .collect();
        if affected.is_empty() {
            return Ok(false);
        }
        let mut route_guards = Vec::new();
        for id in &affected {
            if let Some(run) = self.run_of(id) {
                route_guards.push(run.route_swap_lock().await);
            }
        }
        for pool in &mut store.pools {
            for host in &mut pool.hosts {
                if host == old_host {
                    *host = new_host.to_string();
                }
            }
        }
        store.save(&self.inner.dir)?;
        {
            let mut state = lock_unpoisoned(&self.inner.state);
            state.store = store;
            for id in &affected {
                state.member_cache.remove(id);
            }
        }
        for id in affected {
            if let Some(run) = self.run_of(&id) {
                run.membership_changed();
            }
        }
        Ok(true)
    }

    /// Returns deep copies sorted by display name and numeric pool sequence.
    pub fn pools(&self) -> Vec<Pool> {
        lock_unpoisoned(&self.inner.state)
            .store
            .sorted()
            .into_iter()
            .cloned()
            .collect()
    }

    /// Returns a deep copy of one pool.
    pub fn pool(&self, id: &str) -> Option<Pool> {
        lock_unpoisoned(&self.inner.state).store.get(id).cloned()
    }

    /// Resolves configured hostnames against the manager's current tunnels and
    /// applies this pool's latency/cooldown snapshot.
    pub async fn resolve_members(&self, id: &str) -> Vec<PoolMember> {
        self.resolved_members(id)
            .await
            .into_iter()
            .map(|member| member.member)
            .collect()
    }

    /// Builds UI views. Inbound attachment and autofill notes remain concerns
    /// of the later HTTP/autofill integration.
    pub async fn views(&self) -> Vec<PoolView> {
        let aead_hosts: HashSet<String> = self
            .inner
            .manager
            .states()
            .await
            .iter()
            .filter(|state| node_supports_aead(&state.node.config))
            .map(|state| state.node.hostname.clone())
            .collect();
        let notes = lock_unpoisoned(&self.inner.state).fill.notes();
        let mut views = Vec::new();
        for pool in self.pools() {
            let mut members = self.resolve_members(&pool.id).await;
            if pool.strict_country {
                members.retain(|member| {
                    country_is_preferred(&member.country_code, &pool.preferred_countries)
                });
            }
            let run = lock_unpoisoned(&self.inner.state)
                .runs
                .get(&pool.id)
                .cloned();
            let running = run.is_some();
            let current_mode = run
                .as_ref()
                .map(|run| run.current_mode())
                .unwrap_or_else(|| pool.mode.clone());
            let effective_mode = auto_pool_mode(&pool, &members, &current_mode).to_string();
            let stable = run.as_ref().map(|run| lock_unpoisoned(&run.runtime));
            let note = notes.get(&pool.id);
            views.push(pool_view(
                &pool,
                &members,
                running,
                note.map(String::as_str),
                &aead_hosts,
                &effective_mode,
                stable.as_ref().map(|runtime| &runtime.stable),
            ));
        }
        views
    }

    /// The pool_api.go host validator, exposed for the future HTTP layer.
    /// Blank and duplicate entries are removed in configured order.
    pub async fn check_pool_hosts(&self, pool: &mut Pool) -> Result<()> {
        if pool.strict_country && pool.preferred_countries.is_empty() {
            bail!("严格国家模式至少要选择一个国家");
        }
        let known: HashMap<String, String> = self
            .inner
            .manager
            .states()
            .await
            .into_iter()
            .map(|state| (state.node.hostname, state.node.country_code))
            .collect();
        let mut seen = HashSet::new();
        let mut unique = Vec::with_capacity(pool.hosts.len());
        let mut missing = Vec::new();
        for raw in &pool.hosts {
            let host = raw.trim();
            if host.is_empty() || !seen.insert(host.to_string()) {
                continue;
            }
            if !known.contains_key(host) {
                missing.push(host.to_string());
                continue;
            }
            if pool.strict_country
                && !country_is_preferred(
                    known.get(host).map(String::as_str).unwrap_or(""),
                    &pool.preferred_countries,
                )
            {
                continue;
            }
            unique.push(host.to_string());
        }
        if !missing.is_empty() {
            bail!("这些出口当前不存在，请重新勾选：{}", missing.join("、"));
        }
        pool.hosts = unique;
        Ok(())
    }

    /// Lists only pools whose listeners are actually running.
    pub async fn egresses(&self) -> Vec<PoolEgress> {
        let snapshots: Vec<(Pool, String)> = {
            let state = lock_unpoisoned(&self.inner.state);
            state
                .store
                .sorted()
                .into_iter()
                .filter_map(|pool| {
                    state
                        .runs
                        .get(&pool.id)
                        .map(|_| (pool.clone(), pool.identity()))
                })
                .collect()
        };
        let mut out = Vec::with_capacity(snapshots.len());
        for (pool, identity) in snapshots {
            let mut members = self.resolve_members(&pool.id).await;
            if pool.strict_country {
                members.retain(|member| {
                    country_is_preferred(&member.country_code, &pool.preferred_countries)
                });
            }
            let up = members.iter().filter(|member| member.up).count();
            let ready = if pool.mode == POOL_MODE_STABLE {
                self.run_of(&pool.id)
                    .is_some_and(|run| run.stable_status(&members).ready)
            } else {
                up > 0
            };
            out.push(PoolEgress {
                tag: egress_tag(&identity),
                identity,
                port: pool.port,
                cred: pool.cred,
                up,
                ready,
            });
        }
        out
    }

    /// Looks up a live pool by its `pool-<id>` identity.
    pub async fn egress(&self, identity: &str) -> Option<PoolEgress> {
        self.egresses()
            .await
            .into_iter()
            .find(|egress| egress.identity == identity)
    }

    /// Returns the dialer accepted by `serve_socks` for one pool.
    pub fn dialer_for(&self, id: &str) -> PoolDialer {
        PoolDialer {
            service: self.clone(),
            pool_id: id.to_string(),
        }
    }

    /// Alias for [`PoolService::dialer_for`].
    pub fn dialer(&self, id: &str) -> PoolDialer {
        self.dialer_for(id)
    }

    async fn member_current(&self, member: &ResolvedMember) -> bool {
        let Some(tunnel) = member.tunnel.as_ref() else {
            return false;
        };
        if tunnel.generation() != member.generation || !self.inner.manager.is_current(tunnel).await
        {
            return false;
        }
        let state = tunnel.state().await;
        state.status == "up" && state.node.hostname == member.member.host
    }

    async fn stable_tcp_probe(&self, member: &ResolvedMember) -> Result<Duration> {
        let dialer = member
            .dialer
            .as_ref()
            .ok_or_else(|| anyhow!("成员没有可用拨号器"))?;
        let started = Instant::now();
        let socket = timeout(
            POOL_TRY_TIMEOUT,
            dialer.dial(DialNetwork::Tcp, probe_target_at(next_probe_index())),
        )
        .await
        .map_err(|_| anyhow!("稳定预检 TCP 拨号超时"))??;
        drop(socket);
        Ok(started.elapsed())
    }

    async fn stable_udp_probe(&self, member: &ResolvedMember) -> Result<()> {
        let dialer = member
            .dialer
            .as_ref()
            .ok_or_else(|| anyhow!("成员没有可用拨号器"))?;
        let (server, qname) = udp_probe_at(next_probe_index());
        let socket = timeout(
            POOL_TRY_TIMEOUT,
            dialer.dial(DialNetwork::Udp, &format!("{server}:53")),
        )
        .await
        .map_err(|_| anyhow!("稳定预检 UDP 拨号超时"))??;
        let DialSocket::Udp(socket) = socket else {
            anyhow::bail!("稳定预检 UDP 返回了错误 socket 类型");
        };
        let id = rand::random::<u16>();
        let query = dns_query(id, qname);
        socket.send(&query).await?;
        let mut response = [0_u8; 512];
        let len = timeout(Duration::from_secs(2), socket.recv(&mut response))
            .await
            .map_err(|_| anyhow!("稳定预检 UDP DNS 响应超时"))??;
        if len < 12 || response[..2] != id.to_be_bytes() {
            anyhow::bail!("稳定预检 UDP DNS 响应不匹配");
        }
        let flags = u16::from_be_bytes([response[2], response[3]]);
        if flags & 0x8000 == 0 || flags & 0x000f != 0 {
            anyhow::bail!("稳定预检 UDP DNS 响应无效");
        }
        Ok(())
    }

    /// 带宽抽测：经该出口下载固定字节，返回 kbps。失败只记录不扣健康分。
    async fn stable_bw_probe(&self, member: &ResolvedMember) -> Result<u64> {
        if !self.member_current(member).await {
            anyhow::bail!("成员身份已变化");
        }
        let namespace = member.member.namespace.clone();
        if namespace.is_empty() {
            anyhow::bail!("成员命名空间为空");
        }
        let bytes = POOL_STABLE_BW_SAMPLE_KB.saturating_mul(1024);
        let url = format!("https://speed.cloudflare.com/__down?bytes={bytes}");
        let args = vec![
            "netns".into(),
            "exec".into(),
            namespace,
            "curl".into(),
            "-s".into(),
            "-L".into(),
            "--max-time".into(),
            "10".into(),
            "-o".into(),
            "/dev/null".into(),
            "-w".into(),
            "%{speed_download}".into(),
            url,
        ];
        let probe = tokio::task::spawn_blocking(move || output_command("ip", &args)).await;
        let bytes_per_sec: f64 = match probe {
            Ok(Ok(output)) => String::from_utf8_lossy(&output.stdout)
                .trim()
                .parse()
                .unwrap_or(0.0),
            Ok(Err(error)) => anyhow::bail!("带宽抽测命令失败: {error}"),
            Err(error) => anyhow::bail!("带宽抽测任务失败: {error}"),
        };
        let kbps = (bytes_per_sec * 8.0 / 1000.0).max(0.0) as u64;
        if kbps == 0 {
            anyhow::bail!("带宽抽测没有拿到有效速率");
        }
        Ok(kbps)
    }

    /// 轻预检：TCP 必测；UDP 在降级重测窗口内跳过（只信 TCP）。
    /// `udp: None` 表示本轮跳过，调用方据此决定是否记录 UDP 结果。
    async fn stable_light_probe(
        &self,
        member: &ResolvedMember,
        probe_udp: bool,
    ) -> Result<LightProbeOutcome> {
        if !self.member_current(member).await {
            anyhow::bail!("成员身份已变化");
        }
        let tunnel = member
            .tunnel
            .as_ref()
            .ok_or_else(|| anyhow!("成员没有隧道运行时"))?;
        tunnel.runtime.local_ready().await?;
        let tcp = self.stable_tcp_probe(member).await?;
        let udp = if probe_udp {
            Some(self.stable_udp_probe(member).await)
        } else {
            None
        };
        if !self.member_current(member).await {
            anyhow::bail!("预检期间成员身份已变化");
        }
        Ok(LightProbeOutcome { latency: tcp, udp })
    }

    async fn stable_strong_verify(
        &self,
        run: &PoolRun,
        member: &ResolvedMember,
        membership_epoch: u64,
    ) -> Result<()> {
        let expected = member.member.exit_ip.clone();
        if expected.is_empty() {
            anyhow::bail!("成员没有可信出口 IP");
        }
        let tunnel = member
            .tunnel
            .as_ref()
            .ok_or_else(|| anyhow!("成员没有隧道运行时"))?;
        tunnel.runtime.verify_ready(&expected).await?;
        if run.membership_epoch() != membership_epoch || !self.member_current(member).await {
            anyhow::bail!("强预检期间出口组或成员已变化");
        }
        Ok(())
    }

    async fn stable_promote_verified(
        &self,
        run: &Arc<PoolRun>,
        member: &ResolvedMember,
        members: &[PoolMember],
        membership_epoch: u64,
    ) {
        if run.membership_epoch() != membership_epoch || !self.member_current(member).await {
            return;
        }
        let host = member.member.host.clone();
        let _switch = run.stable_switch.lock().await;
        if run.membership_epoch() != membership_epoch || !self.member_current(member).await {
            return;
        }
        run.stable_reconcile(members);
        run.stable_promote_verified(&host, members);
    }

    /// 带宽卡顿切换：对候选做强预检，通过后走原子切换（已有连接靠租约继续）。
    async fn stable_switch_verified(
        &self,
        run: &Arc<PoolRun>,
        member: &ResolvedMember,
        members: &[PoolMember],
        membership_epoch: u64,
    ) {
        if run.membership_epoch() != membership_epoch || !self.member_current(member).await {
            return;
        }
        let host = member.member.host.clone();
        let _switch = run.stable_switch.lock().await;
        if run.membership_epoch() != membership_epoch || !self.member_current(member).await {
            return;
        }
        run.stable_reconcile(members);
        if !run.stable_begin_transition(host.clone()) {
            return;
        }
        match self
            .stable_strong_verify(run, member, membership_epoch)
            .await
        {
            Ok(()) => {
                let from = run.stable_active();
                if run.stable_commit(&host, members) {
                    tracing::info!("稳定出口带宽卡顿切换：{} -> {}", from, host);
                } else {
                    run.stable_abort_transition(members);
                }
            }
            Err(error) => {
                if stable_infra_error(&error) {
                    run.stable_finish_probe_infra(&host);
                } else {
                    run.stable_finish_probe(&host, false, Duration::ZERO);
                }
                run.stable_abort_transition(members);
            }
        }
    }

    async fn stable_preflight(
        &self,
        run: &PoolRun,
        member: &ResolvedMember,
        membership_epoch: u64,
    ) -> Result<Duration> {
        let host = member.member.host.clone();
        let udp_allowed = run.stable_udp_probe_allowed(&host);
        let outcome = self.stable_light_probe(member, udp_allowed).await?;
        if let Some(udp) = outcome.udp {
            match udp {
                Ok(()) => run.stable_note_udp_success(&host),
                Err(error) => {
                    if run.stable_note_udp_failure(&host) {
                        tracing::info!(
                            "稳定备选 {host} 连续 UDP 预检失败，{} 秒内仅用 TCP 预检",
                            POOL_STABLE_UDP_RETEST.as_secs()
                        );
                    }
                    return Err(error.context("稳定预检 UDP 失败"));
                }
            }
        }
        self.stable_strong_verify(run, member, membership_epoch)
            .await?;
        Ok(outcome.latency)
    }

    async fn stable_dial(
        &self,
        run: &Arc<PoolRun>,
        network: DialNetwork,
        addr: &str,
        target: &str,
        members: Vec<ResolvedMember>,
    ) -> Result<(DialSocket, String, DialGuard)> {
        let mut policy_members: Vec<PoolMember> =
            members.iter().map(|member| member.member.clone()).collect();
        run.apply_state(&mut policy_members);
        run.apply_target_state(target, &mut policy_members);
        let loads = self.slot_loads();
        for member in &mut policy_members {
            if let Some((connections, bps)) = loads.get(&member.slot) {
                member.connections = *connections;
                member.bps = *bps;
            }
        }
        run.stable_reconcile(&policy_members);

        let selected = {
            let _switch = run.stable_switch.lock().await;
            run.stable_reconcile(&policy_members);
            // 过载让路：active 太忙时新目标临时租给最轻的合格备选，不改变 active。
            let shed = run.stable_acquire_shed_lease(target, &policy_members);
            if let Some(lease) = shed.or_else(|| run.stable_acquire_lease(target, &policy_members))
            {
                (lease.host.clone(), lease)
            } else {
                let membership_epoch = run.membership_epoch();
                let mut last_error = None;
                let mut switched = None;
                for _ in 0..3 {
                    let candidate = run
                        .stable_candidate(&policy_members, true)
                        .or_else(|| run.stable_candidate(&policy_members, false));
                    let Some(host) = candidate else {
                        break;
                    };
                    let Some(member) = members.iter().find(|member| member.member.host == host)
                    else {
                        continue;
                    };
                    if !run.stable_begin_transition(host.clone()) {
                        if let Some(lease) = run.stable_acquire_lease(target, &policy_members) {
                            switched = Some((lease.host.clone(), lease));
                            break;
                        }
                        continue;
                    }
                    // 当前没有 active 时只做轻预检（本来就没有可用出口，不能被强预检卡死）；
                    // 从可用出口切走时仍然走强预检。
                    let light_only = run.stable_no_active();
                    let preflight = if light_only || run.stable_strong_fresh(&host) {
                        let udp_allowed = run.stable_udp_probe_allowed(&host);
                        self.stable_light_probe(member, udp_allowed)
                            .await
                            .and_then(|outcome| {
                                if let Some(udp) = outcome.udp {
                                    match udp {
                                        Ok(()) => run.stable_note_udp_success(&host),
                                        Err(error) => {
                                            if run.stable_note_udp_failure(&host) {
                                                tracing::info!(
                                                    "稳定备选 {host} 连续 UDP 预检失败，{} 秒内仅用 TCP 预检",
                                                    POOL_STABLE_UDP_RETEST.as_secs()
                                                );
                                            }
                                            return Err(error.context("稳定预检 UDP 失败"));
                                        }
                                    }
                                }
                                Ok(if light_only {
                                    Some((outcome.latency, false))
                                } else {
                                    None
                                })
                            })
                    } else {
                        self.stable_preflight(run, member, membership_epoch)
                            .await
                            .map(|latency| Some((latency, true)))
                    };
                    match preflight {
                        Ok(verified_latency) => {
                            if run.membership_epoch() != membership_epoch
                                || !self.member_current(member).await
                            {
                                run.stable_abort_transition(&policy_members);
                                continue;
                            }
                            if let Some((latency, strong)) = verified_latency {
                                if strong {
                                    run.stable_mark_verified(&host, latency);
                                } else {
                                    run.stable_mark_light_verified(&host, latency);
                                }
                            }
                            if run.stable_commit(&host, &policy_members) {
                                if let Some(lease) =
                                    run.stable_acquire_lease(target, &policy_members)
                                {
                                    switched = Some((lease.host.clone(), lease));
                                    break;
                                }
                            }
                            run.stable_abort_transition(&policy_members);
                        }
                        Err(error) => {
                            // 验证设施自身故障不归咎于出口，保持健康计数不动。
                            if stable_infra_error(&error) {
                                run.stable_finish_probe_infra(&host);
                            } else {
                                run.stable_finish_probe(&host, false, Duration::ZERO);
                            }
                            last_error = Some(error);
                            run.stable_abort_transition(&policy_members);
                        }
                    }
                }
                switched.ok_or_else(|| {
                    anyhow!(
                        "没有通过强预检的稳定出口{}",
                        last_error
                            .map(|error| format!("：{error}"))
                            .unwrap_or_default()
                    )
                })?
            }
        };

        let (host, lease) = selected;
        let member = members
            .iter()
            .find(|member| member.member.host == host)
            .ok_or_else(|| anyhow!("稳定出口成员已消失"))?;
        let _lease = StableLeaseGuard {
            run: run.clone(),
            lease,
        };
        let outcome = dial_candidate_guarded(member, network, addr, DialGuard::none()).await;
        match outcome.result {
            Ok(socket) => {
                run.note_success(target, &host, outcome.elapsed);
                run.stable_note_dial_success(target, &host, outcome.elapsed);
                Ok((socket, host, outcome.guard.unwrap_or_else(DialGuard::none)))
            }
            Err(error) => {
                run.stable_note_dial_failure(&host, is_path_failure(&error));
                Err(error)
            }
        }
    }

    /// 隧道实时负载快照：活跃连接数与上下行合计速率（bit/s）。
    fn slot_loads(&self) -> HashMap<usize, (u64, u64)> {
        self.inner
            .manager
            .observability
            .snapshots()
            .into_iter()
            .map(|snapshot| {
                (
                    snapshot.slot,
                    (
                        snapshot.active_connections,
                        snapshot.up_bps.max(0.0) as u64 + snapshot.down_bps.max(0.0) as u64,
                    ),
                )
            })
            .collect()
    }

    /// Selects and dials a pool member, returning the chosen hostname as well
    /// as the socket. No host-network fallback is performed.
    pub async fn dial(
        &self,
        id: &str,
        network: DialNetwork,
        addr: &str,
    ) -> Result<(DialSocket, String)> {
        self.dial_guarded(id, network, addr)
            .await
            .map(|(socket, host, _)| (socket, host))
    }

    pub async fn dial_guarded(
        &self,
        id: &str,
        network: DialNetwork,
        addr: &str,
    ) -> Result<(DialSocket, String, DialGuard)> {
        self.ensure_open()?;
        let run = self.run_of(id).ok_or_else(|| anyhow!("出口组未在运行"))?;
        let target = target_key(addr);
        loop {
            let membership_epoch = run.membership_epoch();
            let mut members = self.resolved_members(id).await;
            let route_guard = run.route_swap_lock().await;
            if run.membership_epoch() != membership_epoch {
                continue;
            }
            let Some(pool) = self.pool(id) else {
                bail!("出口组不存在");
            };
            if pool.strict_country {
                members.retain(|member| {
                    country_is_preferred(&member.member.country_code, &pool.preferred_countries)
                });
            }
            let mut policy_members: Vec<PoolMember> =
                members.iter().map(|member| member.member.clone()).collect();
            run.apply_state(&mut policy_members);
            run.apply_target_state(&target, &mut policy_members);
            // 负载均衡需要实时连接数/带宽：从隧道观测快照填充。
            let loads = self.slot_loads();
            for member in &mut policy_members {
                if let Some((connections, bps)) = loads.get(&member.slot) {
                    member.connections = *connections;
                    member.bps = *bps;
                }
            }
            let current_mode = run.current_mode();
            let mode = auto_pool_mode(&pool, &policy_members, &current_mode).to_string();
            if mode == POOL_MODE_STABLE {
                drop(route_guard);
                let (socket, host, guard) = self
                    .stable_dial(&run, network, addr, &target, members)
                    .await?;
                return Ok((socket, host, guard));
            }
            let choice = run.choose_with_mode(
                &target,
                &policy_members,
                network == DialNetwork::Tcp,
                &mode,
                pool.rr_step,
            );
            if choice.order.is_empty() {
                bail!("出口组内没有可用出口");
            }
            let order = if choice.concurrent {
                // 冲刺顺序：目标级延迟样本优先，没有时退到全局 EMA；未知的垫底。
                order_race_members(choice.order, |host| run.member_latency(host))
            } else {
                choice.order
            };
            let mut guarded = Vec::new();
            for chosen in order {
                let Some(member) = members
                    .iter()
                    .find(|member| member.member.host == chosen.host)
                    .filter(|member| usable(member))
                else {
                    continue;
                };
                let Some(tunnel) = member.tunnel.as_ref() else {
                    continue;
                };
                let Some(guard) = self.inner.manager.lease_tunnel(tunnel) else {
                    continue;
                };
                guarded.push((member.clone(), guard));
            }
            if guarded.is_empty() {
                bail!("出口组内没有可用出口");
            }
            drop(route_guard);

            if choice.concurrent {
                let mut current = Vec::new();
                for (member, guard) in guarded {
                    if self.member_current(&member).await {
                        current.push((member, guard));
                    }
                }
                if current.is_empty() {
                    bail!("出口组内没有可用出口");
                }
                return Self::race_dial(&run, current, network, addr, &target).await;
            }

            let mut last_error = None;
            for (member, guard) in guarded {
                if !self.member_current(&member).await {
                    continue;
                }
                let outcome = dial_candidate_guarded(&member, network, addr, guard).await;
                match outcome.result {
                    Ok(socket) => {
                        run.note_success(&target, &outcome.host, outcome.elapsed);
                        return Ok((socket, outcome.host, outcome.guard.unwrap()));
                    }
                    Err(error) => {
                        run.note_failure_timed(&outcome.host, dial_timed_out(&error));
                        last_error = Some(error);
                    }
                }
            }
            return Err(last_error.unwrap_or_else(|| anyhow!("出口组内没有可用出口")));
        }
    }

    /// Runs one periodic stale-sample probe pass. The background task calls
    /// this automatically; it is public for diagnostics and focused tests.
    pub async fn probe_stale(&self) {
        let pools = self.pools();
        for pool in pools {
            let Some(run) = self.run_of(&pool.id) else {
                continue;
            };
            let mut members = self.resolved_members(&pool.id).await;
            if pool.strict_country {
                members.retain(|member| {
                    country_is_preferred(&member.member.country_code, &pool.preferred_countries)
                });
            }
            let policy_members: Vec<PoolMember> =
                members.iter().map(|member| member.member.clone()).collect();
            run.stable_reconcile(&policy_members);
            let current_mode = run.current_mode();
            let mode = auto_pool_mode(&pool, &policy_members, &current_mode);
            if !matches!(
                canonical_pool_mode(mode),
                Some(POOL_MODE_SINGLE)
                    | Some(POOL_MODE_ROUND_ROBIN)
                    | Some(POOL_MODE_BALANCE)
                    | Some(POOL_MODE_STABLE)
                    | Some(POOL_MODE_STEADY)
            ) {
                continue;
            }
            let stable_mode = mode == POOL_MODE_STABLE;
            let stale: Vec<_> = {
                let runtime = lock_unpoisoned(&run.runtime);
                let now = Utc::now();
                members
                    .iter()
                    .filter(|member| {
                        if stable_mode {
                            runtime.stable_probe_due(&member.member, Instant::now())
                        } else {
                            runtime.needs_probe(mode, &member.member, now)
                        }
                    })
                    .cloned()
                    .collect()
            };
            for member in stale {
                let Some(dialer) = member.dialer.as_ref() else {
                    continue;
                };
                let key = (pool.id.clone(), member.member.host.clone());
                let inserted = {
                    let mut state = lock_unpoisoned(&self.inner.state);
                    !self.inner.closed.load(Ordering::SeqCst) && state.probing.insert(key.clone())
                };
                if !inserted {
                    continue;
                }

                let runtime = Arc::clone(&run.runtime);
                let run_for_probe = Arc::clone(&run);
                let membership_epoch = run.membership_epoch();
                let probe_members = policy_members.clone();
                let dialer = Arc::clone(dialer);
                let host = member.member.host.clone();
                let shutdown = self.inner.shutdown.clone();
                let weak = Arc::downgrade(&self.inner);
                let probe_limit = self.inner.probe_limit.clone();
                tokio::spawn(async move {
                    if stable_mode {
                        let _permit = probe_limit.acquire_owned().await.ok();
                        if let Some(inner) = weak.upgrade() {
                            let service = PoolService { inner };
                            let probe_udp = run_for_probe.stable_udp_probe_allowed(&host);
                            let attempt = tokio::select! {
                                biased;
                                _ = shutdown.cancelled() => None,
                                result = service.stable_light_probe(&member, probe_udp) => Some(result),
                            };
                            let attempt = attempt
                                .filter(|_| run_for_probe.membership_epoch() == membership_epoch);
                            if let Some(result) = attempt {
                                match result {
                                    Ok(outcome) => {
                                        let latency = outcome.latency;
                                        let udp_ok = match outcome.udp {
                                            None => true,
                                            Some(Ok(())) => {
                                                lock_unpoisoned(&runtime)
                                                    .stable
                                                    .note_udp_success(&host);
                                                true
                                            }
                                            Some(Err(error)) => {
                                                let downgraded = lock_unpoisoned(&runtime)
                                                    .stable
                                                    .note_udp_failure(&host, Instant::now());
                                                if downgraded {
                                                    tracing::info!(
                                                        "稳定备选 {host} 连续 UDP 预检失败，{} 秒内仅用 TCP 预检",
                                                        POOL_STABLE_UDP_RETEST.as_secs()
                                                    );
                                                }
                                                debug!("稳定模式备选 {host} UDP 预检失败: {error}");
                                                lock_unpoisoned(&runtime).stable.finish_probe(
                                                    &host,
                                                    false,
                                                    Duration::ZERO,
                                                    Instant::now(),
                                                );
                                                false
                                            }
                                        };
                                        if !udp_ok {
                                            // UDP 失败已按预检失败计入，本轮不再晋升。
                                        } else {
                                            lock_unpoisoned(&runtime).note_success(
                                                &host,
                                                latency,
                                                Utc::now(),
                                            );
                                            lock_unpoisoned(&runtime).stable.finish_probe(
                                                &host,
                                                true,
                                                latency,
                                                Instant::now(),
                                            );
                                            if run_for_probe.stable_no_active() {
                                                // 组内当前没有 active：连续轻预检通过即可先晋升一个。
                                                // 这里必须先于强验证分支执行——强验证在 WARP 抖动时
                                                // 可能连续失败并把成功次数清零，从而让恢复永远轮不到。
                                                service
                                                    .stable_promote_verified(
                                                        &run_for_probe,
                                                        &member,
                                                        &probe_members,
                                                        membership_epoch,
                                                    )
                                                    .await;
                                            } else if run_for_probe.stable_strong_due(&host) {
                                                let epoch = run_for_probe.membership_epoch();
                                                match service
                                                    .stable_strong_verify(
                                                        &run_for_probe,
                                                        &member,
                                                        epoch,
                                                    )
                                                    .await
                                                {
                                                    Ok(()) => {
                                                        lock_unpoisoned(&runtime)
                                                            .stable
                                                            .mark_verified(
                                                                &host,
                                                                latency,
                                                                Instant::now(),
                                                            );
                                                        service
                                                            .stable_promote_verified(
                                                                &run_for_probe,
                                                                &member,
                                                                &probe_members,
                                                                membership_epoch,
                                                            )
                                                            .await;
                                                    }
                                                    Err(error) => {
                                                        debug!(
                                                            "稳定模式强预检 {host} 失败: {error}"
                                                        );
                                                        if stable_infra_error(&error) {
                                                            lock_unpoisoned(&runtime)
                                                                .stable
                                                                .finish_probe_infra(&host);
                                                        } else {
                                                            lock_unpoisoned(&runtime)
                                                                .stable
                                                                .finish_probe(
                                                                    &host,
                                                                    false,
                                                                    Duration::ZERO,
                                                                    Instant::now(),
                                                                );
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                    Err(error) => {
                                        if stable_infra_error(&error) {
                                            debug!(
                                                "稳定模式备选 {host} 预检设施故障（不记出口失败）: {error}"
                                            );
                                            lock_unpoisoned(&runtime)
                                                .stable
                                                .finish_probe_infra(&host);
                                        } else {
                                            debug!("稳定模式备选 {host} 预检失败: {error}");
                                            lock_unpoisoned(&runtime).stable.finish_probe(
                                                &host,
                                                false,
                                                Duration::ZERO,
                                                Instant::now(),
                                            );
                                        }
                                    }
                                }
                            }
                        }
                    } else {
                        let started = Instant::now();
                        let probe_target = probe_target_at(next_probe_index());
                        let attempt = tokio::select! {
                            biased;
                            _ = shutdown.cancelled() => None,
                            result = timeout(
                                POOL_TRY_TIMEOUT,
                                dialer.dial(DialNetwork::Tcp, probe_target),
                            ) => Some(result),
                        };
                        if let Some(result) = attempt {
                            match result {
                                Ok(Ok(DialSocket::Tcp(socket))) => {
                                    drop(socket);
                                    lock_unpoisoned(&runtime).note_success(
                                        &host,
                                        started.elapsed(),
                                        Utc::now(),
                                    );
                                }
                                _ => lock_unpoisoned(&runtime).note_failure(&host, Utc::now()),
                            }
                        }
                    }
                    if let Some(service) = weak.upgrade() {
                        lock_unpoisoned(&service.state).probing.remove(&key);
                    }
                });
            }
        }
    }

    /// Starts autofill after persisted tunnels have been restored.
    /// 稳定模式的带宽维护：给未知成员补先验、抽测到期出口、按带宽判据触发切换。
    async fn stable_bw_pass(&self) {
        if self.inner.closed.load(Ordering::SeqCst) {
            return;
        }
        for pool in self.pools() {
            let Some(run) = self.run_of(&pool.id) else {
                continue;
            };
            let resolved = self.resolved_members(&pool.id).await;
            if resolved.is_empty() {
                continue;
            }
            let mut policy_members: Vec<PoolMember> = resolved
                .iter()
                .map(|member| member.member.clone())
                .collect();
            run.apply_state(&mut policy_members);
            let current_mode = run.current_mode();
            let mode = auto_pool_mode(&pool, &policy_members, &current_mode);
            if !matches!(canonical_pool_mode(mode), Some(POOL_MODE_STABLE)) {
                continue;
            }
            run.stable_reconcile(&policy_members);
            // VPN Gate 标称速度做先验（首个实测覆盖）。
            for member in &resolved {
                if let Some(tunnel) = member.tunnel.as_ref() {
                    let speed = tunnel.state().await.node.speed_mbps;
                    if speed > 0.0 {
                        run.stable_seed_bw(&member.member.host, (speed * 1000.0) as u64);
                    }
                }
            }
            // 每轮抽测一个到期成员；probe_limit 限并发。
            if let Some(member) = resolved
                .iter()
                .find(|member| usable(member) && run.stable_bw_due(&member.member.host))
                .cloned()
            {
                let service = PoolService {
                    inner: Arc::clone(&self.inner),
                };
                let run_probe = Arc::clone(&run);
                let host = member.member.host.clone();
                let probe_limit = Arc::clone(&self.inner.probe_limit);
                tokio::spawn(async move {
                    let _permit = probe_limit.acquire_owned().await.ok();
                    match service.stable_bw_probe(&member).await {
                        Ok(kbps) => {
                            run_probe.stable_note_bw(&host, kbps);
                            debug!("稳定带宽抽测 {host}: {kbps} kbps");
                        }
                        Err(error) => debug!("稳定带宽抽测 {host} 失败: {error}"),
                    }
                });
            }
            // 卡顿切换：带宽为主判据，延迟仅设容忍上限。
            if let Some(target) = run.stable_stutter_candidate(&policy_members) {
                if let Some(member) = resolved
                    .iter()
                    .find(|member| member.member.host == target && usable(member))
                    .cloned()
                {
                    let service = PoolService {
                        inner: Arc::clone(&self.inner),
                    };
                    let run_switch = Arc::clone(&run);
                    let epoch = run.membership_epoch();
                    let members = policy_members.clone();
                    tokio::spawn(async move {
                        service
                            .stable_switch_verified(&run_switch, &member, &members, epoch)
                            .await;
                    });
                }
            }
        }
    }

    pub fn start_fill_task(&self) {
        if self.inner.closed.load(Ordering::SeqCst)
            || lock_unpoisoned(&self.inner.fill_task).is_some()
        {
            return;
        }
        let task = tokio::spawn(fill_loop(self.clone(), self.inner.shutdown.clone()));
        *lock_unpoisoned(&self.inner.fill_task) = Some(task);
    }

    /// Runs one autofill pass. A previous pass that is still connecting a new
    /// exit makes this call a no-op, so slow nodes cannot queue extra work.
    pub async fn fill_once(&self) {
        if !self.ensure_open().is_ok() {
            return;
        }
        {
            let mut state = lock_unpoisoned(&self.inner.state);
            if !state.fill.begin_fill() {
                return;
            }
        }
        let pools: Vec<_> = self
            .pools()
            .into_iter()
            .filter(|pool| pool.auto_fill)
            .collect();
        let mut fills = futures::stream::iter(pools.into_iter().map(|pool| async move {
            self.fill_pool(&pool).await;
        }))
        .buffer_unordered(2);
        while fills.next().await.is_some() {}
        let mut state = lock_unpoisoned(&self.inner.state);
        state.fill.finish_fill();
        state.fill.prune_bad(Utc::now());
    }

    async fn fill_pool(&self, pool: &Pool) {
        let now = Utc::now();
        let mut first_dead = lock_unpoisoned(&self.inner.state)
            .fill
            .dead_snapshot(&pool.id);
        let members = self.resolve_members(&pool.id).await;
        let mut assessment = assess_pool_fill(pool, &members, &mut first_dead, now);
        let country_plan = country_fill_plan(pool, &members);
        assessment.need = if pool.strict_country {
            assessment
                .need
                .max(country_plan.preferred_deficit)
                .max(country_plan.excess_nonpreferred.len())
        } else {
            assessment.need.max(
                country_plan
                    .preferred_deficit
                    .min(country_plan.excess_nonpreferred.len()),
            )
        };
        {
            let mut state = lock_unpoisoned(&self.inner.state);
            let store = state.store.clone();
            state.fill.merge_dead(&pool.id, first_dead, &store);
        }
        if assessment.need == 0 {
            lock_unpoisoned(&self.inner.state)
                .fill
                .set_note(&pool.id, assessment.note);
            return;
        }

        let mut replacements = assessment.gone.clone();
        for host in country_plan.excess_nonpreferred {
            if !replacements.contains(&host) {
                replacements.push(host);
            }
        }
        let tunnels = self.inner.manager.states().await;
        let candidates = {
            let state = lock_unpoisoned(&self.inner.state);
            fill_candidates(
                &state.store.pools,
                &pool.id,
                &tunnels,
                &state.fill.bad_until,
                now,
            )
        };
        // 全局严格出口国家也要管住「复用现成出口」这条路径，否则补位会从别国的
        // 空闲出口里挑，绕开面板上勾的国家。
        let gate =
            crate::nodes::country_gate(&self.inner.manager.settings().await.conn.strict_countries);
        let candidates: Vec<_> = candidates
            .into_iter()
            .filter(|candidate| {
                gate.is_empty() || gate.contains(&candidate.country_code.to_uppercase())
            })
            .collect();
        let preferred_slots = if pool.strict_country {
            assessment.need
        } else {
            country_plan.preferred_deficit.min(assessment.need)
        };
        let preferred_candidates: Vec<_> = candidates
            .iter()
            .filter(|candidate| {
                country_is_preferred(&candidate.country_code, &pool.preferred_countries)
            })
            .cloned()
            .collect();
        let other_candidates: Vec<_> = if pool.strict_country {
            Vec::new()
        } else {
            candidates
                .iter()
                .filter(|candidate| {
                    !country_is_preferred(&candidate.country_code, &pool.preferred_countries)
                })
                .cloned()
                .collect()
        };

        let other_slots = assessment.need.saturating_sub(preferred_slots);
        let mut preferred_picks =
            pool_reuse_pick(&preferred_candidates, preferred_slots).into_iter();
        let mut other_picks = pool_reuse_pick(&other_candidates, other_slots).into_iter();
        let mut room = creation_room(
            self.inner
                .manager
                .exit_limit()
                .await
                .saturating_sub(self.inner.manager.tunnels().await.len()),
        );
        let mut reused = 0;
        let mut created = 0;
        let mut reason = None;
        for index in 0..assessment.need {
            let preferred_only = index < preferred_slots;
            let old_host = fill_slot(&replacements, index).unwrap_or("");
            let mut completed = false;
            if preferred_only {
                while let Some(host) = preferred_picks.next() {
                    if self.reuse_one(pool, old_host, &host).await {
                        reused += 1;
                        completed = true;
                        break;
                    }
                }
                if !completed && room > 0 {
                    room -= 1;
                    let current_members = self.resolve_members(&pool.id).await;
                    let avoid = {
                        let state = lock_unpoisoned(&self.inner.state);
                        fill_avoid(&current_members, &state.fill.bad_until, Utc::now())
                    };
                    match self.pick_fill_node(pool, &avoid, true).await {
                        Ok(node) => match self.fill_one(pool, node, old_host).await {
                            Ok(()) => {
                                created += 1;
                                completed = true;
                            }
                            Err(host) => reason = Some(fill_failure_reason(&host)),
                        },
                        Err(err) => reason = Some(err.to_string()),
                    }
                }
            }
            if completed {
                continue;
            }
            if pool.strict_country {
                reason.get_or_insert_with(|| {
                    format!(
                        "严格国家模式下没有足够的 {} 节点，不会补入其他国家",
                        pool.preferred_countries.join("/")
                    )
                });
                continue;
            }
            while let Some(host) = other_picks.next() {
                if self.reuse_one(pool, old_host, &host).await {
                    reused += 1;
                    completed = true;
                    break;
                }
            }
            if completed {
                continue;
            }
            if room == 0 {
                break;
            }
            room -= 1;
            let current_members = self.resolve_members(&pool.id).await;
            let avoid = {
                let state = lock_unpoisoned(&self.inner.state);
                fill_avoid(&current_members, &state.fill.bad_until, Utc::now())
            };
            let node = match self.pick_fill_node(pool, &avoid, false).await {
                Ok(node) => node,
                Err(err) => {
                    reason = Some(err.to_string());
                    break;
                }
            };
            match self.fill_one(pool, node, old_host).await {
                Ok(()) => created += 1,
                Err(host) => reason = Some(fill_failure_reason(&host)),
            }
        }
        let note = fill_completion_note(pool, &assessment, reused, created, reason);
        lock_unpoisoned(&self.inner.state)
            .fill
            .set_note(&pool.id, note);
    }

    async fn pick_fill_node(
        &self,
        pool: &Pool,
        avoid: &HashSet<String>,
        preferred_only: bool,
    ) -> Result<crate::models::Node> {
        self.inner.manager.ensure_nodes().await.ok();
        let mut nodes = self.inner.manager.node_list(false).await.0;
        // 全局严格出口国家同样管着补位：组自己的首选国家之外，还要过这道闸。
        let gate =
            crate::nodes::country_gate(&self.inner.manager.settings().await.conn.strict_countries);
        crate::nodes::keep_strict_countries(&mut nodes, &gate);
        let used: HashSet<_> = self
            .inner
            .manager
            .states()
            .await
            .into_iter()
            .map(|state| state.node.hostname)
            .collect();
        nodes
            .into_iter()
            .find(|node| {
                !avoid.contains(&node.hostname)
                    && !used.contains(&node.hostname)
                    && (!preferred_only
                        || country_is_preferred(&node.country_code, &pool.preferred_countries))
            })
            .ok_or_else(|| {
                if preferred_only {
                    anyhow!(
                        "首选国家 {} 没有可补位的空闲节点",
                        pool.preferred_countries.join("/")
                    )
                } else {
                    anyhow!("挑不到可补位的空闲节点")
                }
            })
    }

    async fn reuse_one(&self, pool: &Pool, old_host: &str, host: &str) -> bool {
        if let Err(err) = self.swap_member(&pool.id, old_host, host).await {
            warn!("出口组 {} 顶替 {} 失败: {err}", pool.name, host);
            return false;
        }
        lock_unpoisoned(&self.inner.state)
            .fill
            .forget_dead(&pool.id, old_host);
        self.retire_member(old_host).await;
        true
    }

    async fn fill_one(
        &self,
        pool: &Pool,
        node: crate::models::Node,
        old_host: &str,
    ) -> Result<(), String> {
        let tunnel = match self.inner.manager.start(node.clone()).await {
            Ok(tunnel) => tunnel,
            Err(err) => {
                warn!("出口组 {} 补位起不来: {err}", pool.name);
                self.mark_fill_bad(&node.hostname).await;
                return Err(node.hostname);
            }
        };
        if self.inner.manager.wait_up(&tunnel, POOL_FILL_WAIT_UP).await != "up" {
            let _ = self.inner.manager.stop(tunnel.slot).await;
            self.mark_fill_bad(&node.hostname).await;
            return Err(node.hostname);
        }
        let swapped = {
            let _operation = self.inner.operations.lock().await;
            if self.pool(&pool.id).is_none() {
                Err(anyhow!("出口组已被删除"))
            } else {
                self.swap_member_locked(&pool.id, old_host, &node.hostname)
                    .await
            }
        };
        if let Err(err) = swapped {
            warn!("出口组 {} 补位成功但写回成员失败: {err}", pool.name);
            let _ = self.inner.manager.stop_current(&tunnel).await;
            self.mark_fill_bad(&node.hostname).await;
            return Err(node.hostname);
        }
        lock_unpoisoned(&self.inner.state)
            .fill
            .forget_dead(&pool.id, old_host);
        self.retire_member(old_host).await;
        Ok(())
    }

    async fn mark_fill_bad(&self, host: &str) {
        lock_unpoisoned(&self.inner.state)
            .fill
            .mark_bad(host, Utc::now());
    }

    async fn swap_member(&self, id: &str, old_host: &str, new_host: &str) -> Result<()> {
        let _operation = self.inner.operations.lock().await;
        self.swap_member_locked(id, old_host, new_host).await
    }

    async fn swap_member_locked(&self, id: &str, old_host: &str, new_host: &str) -> Result<()> {
        let _route_guard = if let Some(run) = self.run_of(id) {
            Some(run.route_swap_lock().await)
        } else {
            None
        };
        let changed = {
            let mut state = lock_unpoisoned(&self.inner.state);
            let mut store = state.store.clone();
            if store.swap_member(id, old_host, new_host)? {
                store.save(&self.inner.dir)?;
                state.store = store;
                state.member_cache.remove(id);
                true
            } else {
                false
            }
        };
        if changed {
            if let Some(run) = self.run_of(id) {
                run.membership_changed();
            }
        }
        Ok(())
    }

    async fn retire_member(&self, host: &str) {
        let mut found = None;
        for tunnel in self.inner.manager.tunnels().await {
            if tunnel.host().await == host {
                found = Some(tunnel);
                break;
            }
        }
        let Some(tunnel) = found else {
            return;
        };
        let used_by_pool = host_in_pool(&self.pools(), host);
        let stable_pinned = lock_unpoisoned(&self.inner.state)
            .runs
            .values()
            .any(|run| run.stable_pinned(host));
        if stable_pinned {
            debug!("稳定模式仍在租约或回滚窗口内使用 {host}，推迟退休");
            return;
        }
        let inbound_bound = self.host_bound(host).await;
        if let Some(slot) = retire_slot(
            host,
            Some(&tunnel.state().await),
            used_by_pool,
            inbound_bound,
        ) {
            if let Err(err) = self.inner.manager.stop_if_idle(&tunnel).await {
                warn!("出口组顶替后收尾 {host}（槽位 {slot}）失败: {err}");
            }
        }
    }

    async fn host_bound(&self, host: &str) -> Option<bool> {
        let panel = self.inner.manager.panel()?;
        let inbounds = panel.inbounds().await.ok()?;
        let tag = crate::panel_native::sanitize_tag(host);
        Some(inbounds.iter().any(|inbound| inbound.bound_to == tag))
    }

    /// Stops probing and all listeners. Established relay sessions are not
    /// forcibly aborted. Calling `close` more than once is safe.
    pub async fn close(&self) {
        let _operation = self.inner.operations.lock().await;
        if self.inner.closed.swap(true, Ordering::SeqCst) {
            return;
        }
        self.inner.shutdown.cancel();
        let probe_task = lock_unpoisoned(&self.inner.probe_task).take();
        if let Some(task) = probe_task {
            task.abort();
            let _ = task.await;
        }
        let bw_task = lock_unpoisoned(&self.inner.bw_task).take();
        if let Some(task) = bw_task {
            task.abort();
            let _ = task.await;
        }
        let fill_task = lock_unpoisoned(&self.inner.fill_task).take();
        if let Some(task) = fill_task {
            task.abort();
            let _ = task.await;
        }
        let runs: Vec<_> = {
            let mut state = lock_unpoisoned(&self.inner.state);
            state.probing.clear();
            state.runs.drain().map(|(_, run)| run).collect()
        };
        for run in runs {
            run.stop().await;
        }
    }

    fn ensure_open(&self) -> Result<()> {
        if self.inner.closed.load(Ordering::SeqCst) {
            bail!("出口组服务已关闭");
        }
        Ok(())
    }

    fn run_of(&self, id: &str) -> Option<Arc<PoolRun>> {
        lock_unpoisoned(&self.inner.state).runs.get(id).cloned()
    }

    pub fn cred_of(&self, id: &str) -> Option<SocksCred> {
        lock_unpoisoned(&self.inner.state)
            .store
            .get(id)
            .map(|pool| pool.cred.clone())
    }

    async fn resolved_members(&self, id: &str) -> Vec<ResolvedMember> {
        if self.pool(id).is_none() {
            lock_unpoisoned(&self.inner.state).member_cache.remove(id);
            return Vec::new();
        }
        let resolution_epoch = self.run_of(id).map(|run| run.membership_epoch());
        if let Some((_at, members)) = lock_unpoisoned(&self.inner.state)
            .member_cache
            .get(id)
            .filter(|(at, _)| at.elapsed() < MEMBER_CACHE_TTL)
            .cloned()
        {
            return members;
        }
        let Some(pool) = self.pool(id) else {
            return Vec::new();
        };
        // Resolve the manager before taking any service-state lock. This keeps
        // the lock direction opposite to the one used by Go's port registry.
        let wanted: HashSet<&str> = pool.hosts.iter().map(String::as_str).collect();
        let mut by_host: HashMap<String, ResolvedTunnel> = HashMap::new();
        for tunnel in self.inner.manager.tunnels().await {
            let Some(state) = tunnel.state_if_host(&wanted).await else {
                continue;
            };
            let dialer = tunnel.runtime.socks_dialer();
            let generation = tunnel.generation();
            by_host.insert(
                state.node.hostname.clone(),
                ResolvedTunnel {
                    tunnel: Arc::clone(&tunnel),
                    generation,
                    state,
                    dialer,
                },
            );
        }
        let run = self.run_of(id);
        let mut members: Vec<_> = pool
            .hosts
            .iter()
            .map(|host| {
                let tunnel = by_host.get(host);
                // `namespace` is the pure policy layer's existence marker. The
                // actual namespace-affine dialer travels beside this snapshot.
                let member = PoolMember {
                    host: host.clone(),
                    namespace: if tunnel.is_some() {
                        host.clone()
                    } else {
                        String::new()
                    },
                    slot: tunnel.map_or(0, |tunnel| tunnel.state.slot),
                    country_code: tunnel
                        .map_or_else(String::new, |tunnel| tunnel.state.node.country_code.clone()),
                    exit_ip: tunnel.map_or_else(String::new, |tunnel| tunnel.state.exit_ip.clone()),
                    up: tunnel.is_some_and(|tunnel| tunnel.state.status == "up"),
                    status: tunnel.map_or_else(String::new, |tunnel| tunnel.state.status.clone()),
                    ..PoolMember::default()
                };
                ResolvedMember {
                    member,
                    dialer: tunnel.map(|tunnel| Arc::clone(&tunnel.dialer)),
                    tunnel: tunnel.map(|tunnel| Arc::clone(&tunnel.tunnel)),
                    generation: tunnel.map_or(0, |tunnel| tunnel.generation),
                }
            })
            .collect();
        if let Some(run) = run {
            let mut snapshots: Vec<_> =
                members.iter().map(|member| member.member.clone()).collect();
            run.apply_state(&mut snapshots);
            for (member, snapshot) in members.iter_mut().zip(snapshots) {
                member.member.latency = snapshot.latency;
                member.member.cooling = snapshot.cooling;
            }
        }
        let publish_epoch = self.run_of(id).map(|run| run.membership_epoch());
        {
            let mut state = lock_unpoisoned(&self.inner.state);
            if state.member_cache.len() >= 128 {
                state.member_cache.clear();
            }
            if publish_epoch == resolution_epoch {
                state
                    .member_cache
                    .insert(id.to_string(), (StdInstant::now(), members.clone()));
            }
        }
        members
    }

    async fn ensure_listener(&self, pool: &Pool) -> Result<()> {
        if self.run_of(&pool.id).is_some() {
            return Ok(());
        }
        let listener = match listen_pool(pool.port).await {
            Ok(listener) => listener,
            Err(error) => {
                let taken = self.taken_ports().await;
                free_random_listener(taken)
                    .await
                    .with_context(|| format!("监听 {} 失败且无备用端口: {error}", pool.port))?
            }
        };
        let port = listener
            .local_addr()
            .context("读取出口组监听地址失败")?
            .port();
        let mut current = self.pool(&pool.id).unwrap_or_else(|| pool.clone());
        if current.port != port {
            current.port = port;
            let mut store = lock_unpoisoned(&self.inner.state).store.clone();
            if let Some(saved) = store.get_mut(&pool.id) {
                saved.port = port;
            }
            lock_unpoisoned(&self.inner.state).store = store.clone();
            if let Err(error) = store.save(&self.inner.dir) {
                warn!("出口组 {} 端口回写失败: {error}", current.name);
            }
        }

        let run = Arc::new(PoolRun::new(listener, &current));
        let id = current.id.clone();
        let listener = run.listener();
        let connections = run.connections.clone();
        let shutdown = run.shutdown.clone();
        let task = tokio::spawn(accept_loop(
            self.clone(),
            id.clone(),
            listener,
            connections,
            shutdown,
        ));
        *lock_unpoisoned(&run.task) = Some(task);
        lock_unpoisoned(&self.inner.state).runs.insert(id, run);
        Ok(())
    }

    async fn taken_ports(&self) -> HashSet<u16> {
        let mut taken = pool_ports();
        taken.extend(external_used_ports());
        taken.extend(
            self.inner
                .manager
                .tunnels()
                .await
                .into_iter()
                .map(|tunnel| tunnel.port),
        );
        let state = lock_unpoisoned(&self.inner.state);
        taken.extend(state.store.pools.iter().map(|pool| pool.port));
        taken.extend(state.runs.values().map(|run| run.port));
        taken
    }

    /// 对冲并发：最快出口先发，未出结果再按错峰逐级加宽（最多 POOL_RACE_WIDTH 路）。
    /// 先成功的连接立即返回；剩余在途结果只用于更新延迟样本。
    async fn race_dial(
        run: &PoolRun,
        candidates: Vec<(ResolvedMember, DialGuard)>,
        network: DialNetwork,
        addr: &str,
        target: &str,
    ) -> Result<(DialSocket, String, DialGuard)> {
        let total = candidates.len();
        if total == 0 {
            bail!("出口组内没有可用出口");
        }
        let width = total.min(POOL_RACE_WIDTH);
        let (tx, mut rx) = mpsc::channel(total);
        let mut queue = candidates.into_iter();
        let mut started = 0usize;
        let mut finished = 0usize;
        let mut first_error = None;
        let mut launch_at = None;

        if let Some((member, guard)) = queue.next() {
            spawn_race_attempt(&tx, member, guard, network, addr);
            started += 1;
            launch_at = (started < width).then(|| tokio::time::Instant::now() + POOL_RACE_STAGGER);
        }

        loop {
            let can_launch = started < width && started < total;
            if can_launch {
                if launch_at.is_none_or(|at| tokio::time::Instant::now() >= at) {
                    if let Some((member, guard)) = queue.next() {
                        spawn_race_attempt(&tx, member, guard, network, addr);
                        started += 1;
                        launch_at = Some(tokio::time::Instant::now() + POOL_RACE_STAGGER);
                    }
                    continue;
                }
            } else {
                launch_at = None;
                if finished == started {
                    break;
                }
            }
            let maybe = tokio::select! {
                biased;
                maybe = rx.recv() => maybe,
                _ = tokio::time::sleep(POOL_RACE_STAGGER), if can_launch => continue,
                else => break,
            };
            let Some(outcome) = maybe else {
                break;
            };
            finished += 1;
            match outcome.result {
                Ok(socket) => {
                    run.note_success(target, &outcome.host, outcome.elapsed);
                    let remaining = started - finished;
                    if remaining != 0 {
                        let runtime = Arc::clone(&run.runtime);
                        let late_target = target.to_string();
                        tokio::spawn(async move {
                            while let Some(late) = rx.recv().await {
                                note_outcome(&runtime, &late, &late_target);
                                if let Ok(socket) = late.result {
                                    drop(socket);
                                }
                            }
                        });
                    }
                    return Ok((socket, outcome.host, outcome.guard.unwrap()));
                }
                Err(error) => {
                    run.note_failure_timed(&outcome.host, dial_timed_out(&error));
                    if first_error.is_none() {
                        first_error = Some(error);
                    }
                    if started < width && started < total {
                        // 失败立即补位，不必再等错峰间隔
                        launch_at = Some(tokio::time::Instant::now());
                    }
                }
            }
        }
        Err(first_error.unwrap_or_else(|| anyhow!("出口组内没有可用出口")))
    }
}

#[derive(Clone)]
struct ResolvedTunnel {
    tunnel: Arc<Tunnel>,
    generation: u64,
    state: TunnelState,
    dialer: Arc<dyn SocksDialer>,
}

#[derive(Clone)]
struct ResolvedMember {
    member: PoolMember,
    dialer: Option<Arc<dyn SocksDialer>>,
    tunnel: Option<Arc<Tunnel>>,
    generation: u64,
}

struct AttemptOutcome {
    host: String,
    elapsed: Duration,
    result: Result<DialSocket>,
    guard: Option<DialGuard>,
}

struct LightProbeOutcome {
    latency: Duration,
    /// None 表示本轮跳过了 UDP 预检（该出口处于只信 TCP 的重测窗口）。
    udp: Option<Result<()>>,
}

fn usable(member: &ResolvedMember) -> bool {
    member.member.up && !member.member.namespace.is_empty() && member.dialer.is_some()
}

fn is_path_failure(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause.downcast_ref::<std::io::Error>().is_some_and(|error| {
            matches!(
                error.kind(),
                std::io::ErrorKind::TimedOut
                    | std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::ConnectionAborted
                    | std::io::ErrorKind::NetworkUnreachable
                    | std::io::ErrorKind::HostUnreachable
                    | std::io::ErrorKind::BrokenPipe
                    | std::io::ErrorKind::UnexpectedEof
                    | std::io::ErrorKind::NotConnected
            )
        })
    })
}

fn spawn_race_attempt(
    tx: &mpsc::Sender<AttemptOutcome>,
    member: ResolvedMember,
    guard: DialGuard,
    network: DialNetwork,
    addr: &str,
) {
    let tx = tx.clone();
    let addr = addr.to_string();
    tokio::spawn(async move {
        let outcome = dial_candidate_guarded(&member, network, &addr, guard).await;
        let _ = tx.send(outcome).await;
    });
}

async fn dial_candidate_guarded(
    member: &ResolvedMember,
    network: DialNetwork,
    addr: &str,
    guard: DialGuard,
) -> AttemptOutcome {
    dial_candidate_inner(member, network, addr, Some(guard)).await
}

async fn dial_candidate_inner(
    member: &ResolvedMember,
    network: DialNetwork,
    addr: &str,
    mut guard: Option<DialGuard>,
) -> AttemptOutcome {
    let started = Instant::now();
    let host = member.member.host.clone();
    let result = async {
        let dialer = member
            .dialer
            .as_ref()
            .ok_or_else(|| anyhow!("成员没有可用拨号器"))?;
        let (socket, traffic_guard) = timeout(POOL_TRY_TIMEOUT, dialer.dial_guarded(network, addr))
            .await
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "拨号超时"))??;
        guard = Some(match guard.take() {
            Some(route_guard) => route_guard.combine(traffic_guard),
            None => traffic_guard,
        });
        let matches = match (&socket, network) {
            (DialSocket::Tcp(_), DialNetwork::Tcp) | (DialSocket::Udp(_), DialNetwork::Udp) => true,
            _ => false,
        };
        if !matches {
            drop(socket);
            let expected = match network {
                DialNetwork::Tcp => "TcpStream",
                DialNetwork::Udp => "UdpSocket",
            };
            bail!("拨号返回的 socket 类型不是 {expected}");
        }
        Ok(socket)
    }
    .await;
    AttemptOutcome {
        host,
        elapsed: started.elapsed(),
        result,
        guard,
    }
}

/// 判定稳定模式预检失败是否来自验证设施自身（WARP/观测探针/身份变化），
/// 这类失败不能归咎于出口，不做健康计分，避免把好出口误标坏。
fn stable_infra_error(error: &anyhow::Error) -> bool {
    let text = format!("{error:#}").to_lowercase();
    [
        "warp 尚未握手",
        "warp 握手未就绪",
        "cloudflare 中转",
        "成员身份已变化",
        "出口组或成员已变化",
        "探测超时",
        "探测任务失败",
        "没有可用探测源",
    ]
    .iter()
    .any(|needle| text.contains(needle))
}

fn note_outcome(runtime: &StdMutex<PoolRuntimeState>, outcome: &AttemptOutcome, target: &str) {
    let mut runtime = lock_unpoisoned(runtime);
    match &outcome.result {
        Ok(_) => runtime.note_target_success(target, &outcome.host, outcome.elapsed, Utc::now()),
        Err(error) => runtime.note_failure_timed(&outcome.host, dial_timed_out(error), Utc::now()),
    }
}

fn dial_timed_out(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|error| error.kind() == std::io::ErrorKind::TimedOut)
    })
}

async fn accept_loop(
    service: PoolService,
    id: String,
    listener: Arc<TcpListener>,
    connections: Arc<Semaphore>,
    shutdown: CancellationToken,
) {
    loop {
        tokio::select! {
            biased;
            _ = shutdown.cancelled() => break,
            accepted = listener.accept() => {
                let (client, _) = match accepted {
                    Ok(accepted) => accepted,
                    Err(error)
                        if matches!(
                            error.kind(),
                            std::io::ErrorKind::ConnectionAborted
                                | std::io::ErrorKind::Interrupted
                                | std::io::ErrorKind::WouldBlock
                        ) => continue,
                    Err(error) => {
                        warn!("出口组 {id} 接受连接失败，稍后重试: {error}");
                        sleep(Duration::from_millis(100)).await;
                        continue;
                    }
                };
                // Missing pools must be dropped, not served with AUTH_NONE.
                let Some(cred) = service.cred_of(&id) else {
                    drop(client);
                    continue;
                };
                let Ok(permit) = connections.clone().try_acquire_owned() else {
                    drop(client);
                    continue;
                };
                let dialer = service.dialer_for(&id);
                tokio::spawn(async move {
                    let _permit = permit;
                    if let Err(error) = serve_socks(client, Some(&cred), &dialer).await {
                        debug!("出口组 SOCKS5 连接结束: {error}");
                    }
                });
            }
        }
    }
}

async fn probe_loop(service: PoolService, shutdown: CancellationToken) {
    let mut ticker = interval_at(Instant::now() + POOL_PROBE_INTERVAL, POOL_PROBE_INTERVAL);
    loop {
        tokio::select! {
            biased;
            _ = shutdown.cancelled() => break,
            _ = ticker.tick() => {
                service.probe_stale().await;
            }
        }
    }
}

async fn stable_bw_loop(service: PoolService, shutdown: CancellationToken) {
    // 10 秒一拍：18 个成员也能在 300 秒抽测窗口内轮完。
    let mut ticker = interval_at(
        Instant::now() + Duration::from_secs(10),
        Duration::from_secs(10),
    );
    loop {
        tokio::select! {
            biased;
            _ = shutdown.cancelled() => break,
            _ = ticker.tick() => service.stable_bw_pass().await,
        }
    }
}

async fn fill_loop(service: PoolService, shutdown: CancellationToken) {
    let mut ticker = interval_at(Instant::now() + POOL_FILL_INTERVAL, POOL_FILL_INTERVAL);
    loop {
        tokio::select! {
            biased;
            _ = shutdown.cancelled() => break,
            _ = ticker.tick() => {
                service.fill_once().await;
            }
        }
    }
}

async fn listen_pool(port: u16) -> std::io::Result<TcpListener> {
    let mut last_error = None;
    for attempt in 0..LISTEN_ATTEMPTS {
        match TcpListener::bind(SocketAddr::from((LOOPBACK, port))).await {
            Ok(listener) => return Ok(listener),
            Err(error) => {
                last_error = Some(error);
                if attempt + 1 < LISTEN_ATTEMPTS {
                    sleep(Duration::from_secs(1)).await;
                }
            }
        }
    }
    Err(last_error.expect("at least one listen attempt was made"))
}

async fn free_random_listener(taken: HashSet<u16>) -> std::io::Result<TcpListener> {
    let mut last_error = None;
    for _ in 0..200 {
        let port = RAND_PORT_MIN + rand::random::<u16>() % (RAND_PORT_MAX - RAND_PORT_MIN);
        if taken.contains(&port) {
            continue;
        }
        match TcpListener::bind(SocketAddr::from((LOOPBACK, port))).await {
            Ok(listener) => return Ok(listener),
            Err(error) => last_error = Some(error),
        }
    }
    Err(last_error.unwrap_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::AddrNotAvailable, "找不到可用端口")
    }))
}

fn external_used_ports() -> HashSet<u16> {
    let mut used = HashSet::new();
    let Ok(blob) = fs::read(EXTERNAL_XRAY_CONFIG) else {
        return used;
    };
    let Ok(config) = serde_json::from_slice::<serde_json::Value>(&blob) else {
        return used;
    };
    if let Some(inbounds) = config.get("inbounds").and_then(serde_json::Value::as_array) {
        for inbound in inbounds {
            if let Some(port) = inbound
                .get("port")
                .and_then(serde_json::Value::as_u64)
                .filter(|port| *port > 0 && *port <= u64::from(u16::MAX))
            {
                used.insert(port as u16);
            }
        }
    }
    used
}

#[cfg(test)]
#[path = "pool_service_test.rs"]
mod tests;
