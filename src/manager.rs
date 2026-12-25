use anyhow::{anyhow, bail, Result};
use chrono::Utc;
use std::{
    collections::{HashMap, HashSet},
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, Mutex as StdMutex,
    },
    time::{Duration, Instant},
};
use tokio::sync::{Mutex, RwLock, Semaphore};

use crate::{
    config::WebSettings,
    ipquality::{IpQualityStore, LOOP_INTERVAL as IP_QUALITY_INTERVAL},
    jobs::{JobHandle, JobStore},
    models::{Exit, Node, PersistedTunnel, RegionStat, SocksCred, TunnelState, MAX_EXITS},
    node_health::NodeHealthStore,
    nodecache::{NodeCache, SESSION_REFRESH_SECONDS},
    nodes::{
        country_label, fetch_nodes_via_socks, new_socks_cred, node_label, node_score,
        order_candidates, order_candidates_scored,
    },
    observability::ObservabilityStore,
    panel::Panel,
    pool_service::PoolService,
    runtime::{TunnelFactory, TunnelRuntime},
    socks5::DialGuard,
    state::{load_state, save_state, StateFile},
    util::{one_line, random_token},
    warp_runtime::WarpService,
};

pub struct TunnelInner {
    pub node: Node,
    pub status: String,
    pub exit_ip: String,
    pub err: String,
    pub since: chrono::DateTime<Utc>,
    pub prev_host: Option<String>,
    pub avoid: Vec<String>,
    pub failed_since: Option<Instant>,
    pub up_since: Option<Instant>,
    pub last_switch_at: Option<Instant>,
}

pub struct Tunnel {
    pub slot: usize,
    pub port: u16,
    pub cred: RwLock<SocksCred>,
    pub runtime: Arc<dyn TunnelRuntime>,
    pub inner: Mutex<TunnelInner>,
    generation: AtomicU64,
    run_lock: Mutex<()>,
}

impl Tunnel {
    fn new(
        slot: usize,
        port: u16,
        cred: SocksCred,
        node: Node,
        runtime: Arc<dyn TunnelRuntime>,
    ) -> Arc<Self> {
        Arc::new(Self {
            slot,
            port,
            cred: RwLock::new(cred),
            runtime,
            inner: Mutex::new(TunnelInner {
                node,
                status: "starting".into(),
                exit_ip: String::new(),
                err: String::new(),
                since: Utc::now(),
                prev_host: None,
                avoid: Vec::new(),
                failed_since: None,
                up_since: None,
                last_switch_at: None,
            }),
            generation: AtomicU64::new(0),
            run_lock: Mutex::new(()),
        })
    }

    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    pub fn bump_generation(&self) -> u64 {
        self.generation.fetch_add(1, Ordering::AcqRel) + 1
    }

    pub async fn state(&self) -> TunnelState {
        let i = self.inner.lock().await;
        TunnelState {
            slot: self.slot,
            port: self.port,
            node: i.node.clone(),
            status: i.status.clone(),
            exit_ip: i.exit_ip.clone(),
            err: i.err.clone(),
            since: i.since,
            cred: self.cred.read().await.clone(),
        }
    }

    pub async fn state_if_host(&self, hosts: &HashSet<&str>) -> Option<TunnelState> {
        let i = self.inner.lock().await;
        if !hosts.contains(i.node.hostname.as_str()) {
            return None;
        }
        Some(TunnelState {
            slot: self.slot,
            port: self.port,
            node: i.node.clone(),
            status: i.status.clone(),
            exit_ip: i.exit_ip.clone(),
            err: i.err.clone(),
            since: i.since,
            cred: self.cred.read().await.clone(),
        })
    }

    pub async fn persisted(&self) -> PersistedTunnel {
        let i = self.inner.lock().await;
        let cred = self.cred.read().await.clone();
        PersistedTunnel {
            slot: self.slot,
            port: self.port,
            hostname: i.node.hostname.clone(),
            country_code: i.node.country_code.clone(),
            country: i.node.country.clone(),
            config: i.node.config.clone(),
            socks_user: Some(cred.user),
            socks_pass: Some(cred.pass),
            prev_host: i.prev_host.clone(),
            speed_mbps: i.node.speed_mbps,
            sessions: i.node.sessions,
            stats_updated: i.node.stats_updated,
        }
    }

    pub async fn set_node(&self, node: Node) {
        self.inner.lock().await.node = node;
    }

    pub async fn update_node_stats(
        &self,
        sessions: i64,
        speed_mbps: f64,
        updated_at: Option<chrono::DateTime<Utc>>,
    ) -> bool {
        let mut inner = self.inner.lock().await;
        let node = &mut inner.node;
        if node.sessions == sessions
            && (node.speed_mbps - speed_mbps).abs() < f64::EPSILON
            && node.stats_updated == updated_at
        {
            return false;
        }
        node.sessions = sessions;
        node.speed_mbps = speed_mbps;
        node.stats_updated = updated_at;
        true
    }

    pub async fn set_status(&self, status: &str, err: &str) {
        let mut i = self.inner.lock().await;
        i.status = status.into();
        i.err = one_line(err, 500);
        i.failed_since = if status == "failed" {
            Some(i.failed_since.unwrap_or_else(Instant::now))
        } else {
            None
        };
        if status == "up" {
            i.since = Utc::now();
            i.up_since = Some(Instant::now());
        } else {
            i.up_since = None;
        }
    }

    pub async fn set_up(&self, ip: String) {
        let mut i = self.inner.lock().await;
        i.status = "up".into();
        i.exit_ip = ip;
        i.err.clear();
        i.avoid.clear();
        i.failed_since = None;
        i.up_since = Some(Instant::now());
        i.since = Utc::now();
    }

    pub async fn host(&self) -> String {
        self.inner.lock().await.node.hostname.clone()
    }

    pub async fn node(&self) -> Node {
        self.inner.lock().await.node.clone()
    }

    pub async fn status(&self) -> String {
        self.inner.lock().await.status.clone()
    }

    pub async fn exit_ip(&self) -> String {
        self.inner.lock().await.exit_ip.clone()
    }

    pub async fn failed_since(&self) -> Option<Instant> {
        self.inner.lock().await.failed_since
    }

    pub async fn mark_switched(&self) {
        self.inner.lock().await.last_switch_at = Some(Instant::now());
    }

    pub async fn up_for(&self) -> Option<Duration> {
        self.inner
            .lock()
            .await
            .up_since
            .map(|since| since.elapsed())
    }

    pub async fn since_switch(&self) -> Option<Duration> {
        self.inner
            .lock()
            .await
            .last_switch_at
            .map(|at| at.elapsed())
    }
}

#[derive(Clone, Default)]
pub struct ProvisionRequest {
    pub region: String,
    pub count: usize,
    pub template_id: usize,
    pub every_region: bool,
}

#[derive(Default)]
struct TunnelLeaseState {
    active: usize,
    retiring: bool,
    stopping: bool,
}

#[derive(Clone)]
pub struct Manager {
    pub dir: PathBuf,
    pub max_slots: usize,
    pub settings: Arc<RwLock<WebSettings>>,
    pub nodes: NodeCache,
    pub node_health: Arc<NodeHealthStore>,
    pub quality: Arc<IpQualityStore>,
    pub jobs: Arc<JobStore>,
    factory: Arc<dyn TunnelFactory>,
    pub tunnels: Arc<Mutex<HashMap<usize, Arc<Tunnel>>>>,
    pub observability: Arc<ObservabilityStore>,
    allocate: Arc<Mutex<()>>,
    leases: Arc<StdMutex<HashMap<(usize, u64), TunnelLeaseState>>>,
    closing: Arc<AtomicBool>,
    /// 健康巡检心跳：每完成一轮 +1，进程级看门狗据此判断控制环是否还活着。
    health_beats: Arc<AtomicU64>,
    panel: std::sync::OnceLock<Arc<dyn Panel>>,
}

impl Manager {
    pub fn new(
        dir: PathBuf,
        max_slots: usize,
        settings: Arc<RwLock<WebSettings>>,
        jobs: Arc<JobStore>,
        factory: Arc<dyn TunnelFactory>,
        observability: Arc<ObservabilityStore>,
    ) -> Arc<Self> {
        Arc::new(Self {
            dir,
            max_slots,
            settings,
            nodes: NodeCache::default(),
            node_health: Arc::new(NodeHealthStore::default()),
            quality: Arc::new(IpQualityStore::default()),
            jobs,
            factory,
            tunnels: Arc::new(Mutex::new(HashMap::new())),
            observability,
            allocate: Arc::new(Mutex::new(())),
            leases: Arc::new(StdMutex::new(HashMap::new())),
            closing: Arc::new(AtomicBool::new(false)),
            health_beats: Arc::new(AtomicU64::new(0)),
            panel: std::sync::OnceLock::new(),
        })
    }

    pub fn health_beats(&self) -> u64 {
        self.health_beats.load(Ordering::Acquire)
    }

    pub fn set_panel(&self, panel: Arc<dyn Panel>) {
        let _ = self.panel.set(panel);
    }

    pub fn panel(&self) -> Option<Arc<dyn Panel>> {
        self.panel.get().cloned()
    }

    /// 允许并存的出口数：`-max`、内置硬上限、严格模式目标数量三者取小。
    /// 槽位分配、开通数量、出口组补位都走这里，严格模式才不会被旁路绕过去。
    pub async fn exit_limit(&self) -> usize {
        let strict = self.settings().await.conn.strict_exit_count;
        crate::config::strict_exit_cap(strict, self.max_slots.min(MAX_EXITS))
    }

    /// 严格模式下本轮最多能再开几条；未启用时返回 `None` 表示由调用方自己定。
    async fn strict_room(&self) -> Option<usize> {
        let strict = self.settings().await.conn.strict_exit_count;
        if strict == 0 {
            return None;
        }
        Some(strict.saturating_sub(self.tunnels().await.len()))
    }

    pub async fn settings(&self) -> WebSettings {
        self.settings.read().await.clone()
    }

    pub async fn update_settings(&self, next: WebSettings) -> Result<()> {
        let next = next.normalized();
        let strict_now = next.conn.ip_quality_strict;
        let strict_was = self.settings().await.conn.ip_quality_strict;
        let count_cap = next.conn.strict_exit_count;
        {
            let _file_guard = crate::config::settings_file_lock()
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            crate::config::save_settings(&self.dir, &next)?;
        }
        *self.settings.write().await = next;
        if count_cap > 0 {
            let me = self.clone();
            tokio::spawn(async move {
                // 数量写小了要真降下来才算「写多少就多少」：从槽位号最大的开始停，
                // 每停一条等一下，别把正在跑的出口一次全打断。
                loop {
                    let tunnels = me.tunnels().await;
                    let Some(extra) = tunnels.last().cloned() else {
                        break;
                    };
                    if tunnels.len() <= count_cap || me.closing.load(Ordering::Acquire) {
                        break;
                    }
                    tracing::info!(
                        "严格模式锁定 {count_cap} 条出口，停掉多余的出口 {}",
                        extra.slot
                    );
                    if let Err(err) = me.stop(extra.slot).await {
                        tracing::warn!("停掉多余出口 {} 失败: {err}", extra.slot);
                        break;
                    }
                    tokio::time::sleep(Duration::from_secs(2)).await;
                }
            });
        }
        if strict_now && !strict_was {
            let me = self.clone();
            tokio::spawn(async move {
                // 刚打开时逐轮换掉不合格出口，直到这一轮没有可换的为止。
                for _ in 0..40 {
                    if me.enforce_exit_quality().await == 0 {
                        break;
                    }
                    tokio::time::sleep(Duration::from_secs(5)).await;
                }
            });
        }
        Ok(())
    }

    pub async fn tunnels(&self) -> Vec<Arc<Tunnel>> {
        let mut v: Vec<_> = self.tunnels.lock().await.values().cloned().collect();
        v.sort_by_key(|t| t.slot);
        v
    }

    pub async fn is_current(&self, tunnel: &Arc<Tunnel>) -> bool {
        self.tunnels
            .lock()
            .await
            .get(&tunnel.slot)
            .is_some_and(|current| Arc::ptr_eq(current, tunnel))
    }

    pub fn lease_tunnel(self: &Arc<Self>, tunnel: &Arc<Tunnel>) -> Option<DialGuard> {
        let key = (tunnel.slot, tunnel.generation());
        let mut leases = self
            .leases
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let state = leases.entry(key).or_default();
        if state.retiring || state.stopping {
            return None;
        }
        state.active += 1;
        drop(leases);

        let manager = Arc::clone(self);
        let tunnel = Arc::clone(tunnel);
        Some(DialGuard::new(move || {
            let ready = {
                let mut leases = manager
                    .leases
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let Some(state) = leases.get_mut(&key) else {
                    return;
                };
                state.active = state.active.saturating_sub(1);
                state.active == 0 && state.retiring && !state.stopping
            };
            if ready {
                if let Ok(handle) = tokio::runtime::Handle::try_current() {
                    let manager = Arc::clone(&manager);
                    let tunnel = Arc::clone(&tunnel);
                    handle.spawn(async move {
                        let _ = manager.stop_if_idle(&tunnel).await;
                    });
                }
            }
        }))
    }

    pub async fn stop_if_idle(&self, tunnel: &Arc<Tunnel>) -> Result<()> {
        let key = (tunnel.slot, tunnel.generation());
        let should_stop = {
            let mut leases = self
                .leases
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let state = leases.entry(key).or_default();
            state.retiring = true;
            if state.active == 0 && !state.stopping {
                state.stopping = true;
                true
            } else {
                false
            }
        };
        if !should_stop {
            return Ok(());
        }
        let result = self.stop_current(tunnel).await;
        let mut leases = self
            .leases
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if leases
            .get(&key)
            .is_some_and(|state| state.active == 0 && state.stopping)
        {
            leases.remove(&key);
        }
        result
    }

    pub async fn states(&self) -> Vec<TunnelState> {
        let mut out = Vec::new();
        for t in self.tunnels().await {
            out.push(t.state().await);
        }
        out
    }

    /// 强制重新拉取节点列表（面板上的"刷新"，不看缓存 TTL）。
    pub async fn refresh_nodes(&self) -> Result<usize> {
        let s = self.settings().await;
        self.fetch_nodes(&s, None).await
    }

    /// 缓存过期才拉节点列表，其余同 `refresh_nodes`。
    pub async fn ensure_nodes(&self) -> Result<usize> {
        let s = self.settings().await;
        self.fetch_nodes(&s, Some(s.conn.node_ttl)).await
    }

    /// 会话数按 SESSION_REFRESH_SECONDS 的节奏刷新。
    pub async fn ensure_session_stats(&self) {
        let s = self.settings().await;
        self.fetch_nodes(&s, Some(SESSION_REFRESH_SECONDS))
            .await
            .ok();
    }

    /// 取节点列表。隐私与可用性的边界在这里：
    /// - 有在线出口时先经隧道的 SOCKS5 拉取，不把母机真实 IP 暴露给 vpngate；
    /// - 一个在线出口都没有时（全新机器首次引导、或隧道全挂）才允许母机 IP 直连兜底。
    ///   直连是首次引导唯一的出路：0 隧道 → 拿不到节点 → 建不了第一条隧道，
    ///   老逻辑在这种机器上必然 502「没有在线出口可用于拉取节点列表」，永远启动不起来。
    /// ttl 为 Some 时缓存还新就直接返回计数，不发请求（面板轮询和重连循环靠它挡流量）。
    async fn fetch_nodes(&self, settings: &WebSettings, ttl: Option<u64>) -> Result<usize> {
        let residential_only = settings.residential_only();
        if let Some(ttl) = ttl {
            if self.nodes.is_fresh(ttl).await {
                return Ok(self.nodes.nodes(residential_only).await.len());
            }
        }
        let online = self.online_exit_count().await;
        if proxy_first_for_nodes(online) {
            match self.refresh_nodes_via_proxies(settings).await {
                Ok(count) => return Ok(count),
                Err(error) => {
                    tracing::warn!("经 {online} 条在线出口拉取节点列表失败，改用直连兜底: {error}")
                }
            }
        }
        let result = match ttl {
            Some(ttl) => {
                self.nodes
                    .ensure(ttl, &settings.conn.score_mode, residential_only)
                    .await
            }
            None => {
                self.nodes
                    .refresh(&settings.conn.score_mode, residential_only)
                    .await
            }
        };
        if let Err(error) = &result {
            // 走到这里说明连直连都失败了，冷启动的最后一环必须能在日志里看到原因。
            tracing::warn!("直连拉取节点列表失败: {error}");
        }
        result
    }

    /// 当前处于 up 状态的出口数。
    async fn online_exit_count(&self) -> usize {
        let mut count = 0usize;
        for t in self.tunnels().await {
            if t.status().await == "up" {
                count += 1;
            }
        }
        count
    }

    pub async fn sync_exit_session_stats(&self) {
        let (live_nodes, snapshot_at) = self.nodes.live_node_stats().await;
        let mut changed = false;
        for t in self.tunnels().await {
            let host = t.host().await;
            let Some((sessions, speed, updated)) = live_nodes.get(&host).copied() else {
                continue;
            };
            changed |= t
                .update_node_stats(sessions, speed, updated.or(snapshot_at))
                .await;
        }
        if changed {
            self.persist().await.ok();
        }
    }

    /// 复核正在使用的出口 IP 类型：不达标的出口马上换节点，新出口在建立时会被再检一遍。
    /// 检测服务不可用时保留现有出口，不把外部故障当成节点故障。返回本轮换掉的出口数。
    pub async fn enforce_exit_quality(&self) -> usize {
        let s = self.settings().await;
        if !s.conn.ip_quality_strict || self.closing.load(Ordering::Acquire) {
            return 0;
        }
        let limit = s.conn.reconnect_limit.max(1);
        let mut replaced = 0usize;
        for t in self.tunnels().await {
            if replaced >= limit {
                break;
            }
            if t.status().await != "up" {
                continue;
            }
            let ip = t.exit_ip().await;
            if ip.is_empty() {
                continue;
            }
            if self.quality.cached(&ip).await.is_none() && self.quality.recently_failed(&ip).await {
                continue;
            }
            let Some(quality) = self.quality.check(&ip).await else {
                continue;
            };
            if !quality.classified || quality.pass {
                continue;
            }
            let host = t.host().await;
            let why = format!(
                "出口 {ip} 检测为 {}，不是家庭宽带/原生/单播",
                quality.label()
            );
            tracing::info!("隧道 {} {why}，换节点", t.slot);
            self.observability.record_event(
                t.slot,
                host.clone(),
                t.generation(),
                "exit_quality_down",
                "starting",
                &why,
            );
            self.avoid_failed(&t, &host).await;
            self.reconnect(t.clone(), host).await;
            replaced += 1;
        }
        replaced
    }

    pub async fn ip_quality_loop(self: Arc<Self>) {
        loop {
            tokio::time::sleep(IP_QUALITY_INTERVAL).await;
            if self.closing.load(Ordering::Acquire) {
                return;
            }
            self.enforce_exit_quality().await;
        }
    }

    pub async fn session_stats_loop(self: Arc<Self>) {
        let interval = Duration::from_secs(SESSION_REFRESH_SECONDS);
        loop {
            tokio::time::sleep(interval).await;
            if self.closing.load(Ordering::Acquire) {
                return;
            }
            if self.tunnels.lock().await.is_empty() {
                continue;
            }
            self.ensure_session_stats().await;
            self.sync_exit_session_stats().await;
        }
    }

    async fn refresh_nodes_via_proxies(&self, settings: &WebSettings) -> Result<usize> {
        let mut last_error = None;
        for tunnel in self.tunnels().await {
            if tunnel.status().await != "up" {
                continue;
            }
            let cred = tunnel.cred.read().await.clone();
            let proxy = format!(
                "socks5h://{}:{}@127.0.0.1:{}",
                cred.user, cred.pass, tunnel.port
            );
            match fetch_nodes_via_socks(&proxy, Duration::from_secs(25), &settings.conn.score_mode)
                .await
            {
                Ok(nodes) => {
                    let count = nodes.len();
                    self.nodes.replace(nodes).await;
                    return Ok(count);
                }
                Err(error) => last_error = Some(error),
            }
        }
        Err(last_error.unwrap_or_else(|| anyhow!("没有在线出口可用于拉取节点列表")))
    }

    pub async fn node_list(&self, all: bool) -> (Vec<Node>, bool) {
        let fetched = self.nodes.fetched().await;
        let s = self.settings().await;
        let nodes = if all {
            self.nodes.all_nodes().await
        } else {
            self.nodes.nodes(s.residential_only()).await
        };
        (nodes, fetched)
    }

    async fn used_hosts(&self, except: Option<usize>) -> HashSet<String> {
        let mut used = HashSet::new();
        for t in self.tunnels().await {
            if Some(t.slot) == except {
                continue;
            }
            used.insert(t.host().await);
        }
        used
    }

    async fn free_slot_port(&self) -> Result<(usize, u16)> {
        let limit = self.exit_limit().await;
        let tunnels = self.tunnels.lock().await;
        let slot = (1..=limit)
            .find(|s| !tunnels.contains_key(s))
            .ok_or_else(|| {
                anyhow!("出口总数已达 {limit} 台上限（开了严格模式就先改设置里的出口数量）")
            })?;
        let mut ports: HashSet<u16> = tunnels.values().map(|t| t.port).collect();
        for p in crate::pool_service::pool_ports() {
            ports.insert(p);
        }
        drop(tunnels);
        for _ in 0..200 {
            let p = rand::random::<u16>() % 40000 + 20000;
            if !ports.contains(&p) {
                return Ok((slot, p));
            }
        }
        Err(anyhow!("找不到空闲 SOCKS5 端口"))
    }

    /// 严格出口国家的准入判断：面板上手动点某个节点开通也要走这里，
    /// 否则勾了国家还能靠点一下越过去。空集合表示不限制。
    async fn ensure_country_allowed(&self, node: &Node) -> Result<()> {
        let gate = crate::nodes::country_gate(&self.settings().await.conn.strict_countries);
        if gate.is_empty() || gate.contains(&node.country_code.to_uppercase()) {
            return Ok(());
        }
        let mut allowed: Vec<_> = gate.into_iter().collect();
        allowed.sort();
        let where_ = if node.country.is_empty() {
            &node.country_code
        } else {
            &node.country
        };
        bail!(
            "严格出口国家只允许 {}，{} 在 {}，不在范围内",
            allowed.join("/"),
            node.hostname,
            where_
        )
    }

    pub async fn start(&self, node: Node) -> Result<Arc<Tunnel>> {
        self.ensure_country_allowed(&node).await?;
        self.ensure_nodes().await.ok();
        let _allocation = self.allocate.lock().await;
        if self.closing.load(Ordering::Acquire) {
            bail!("服务正在关闭，不能新建出口");
        }
        let (slot, port) = self.free_slot_port().await?;
        let cred = new_socks_cred();
        let runtime = self.factory.create(slot, port, cred.clone(), &self.dir);
        let t = Tunnel::new(slot, port, cred, node, runtime);
        self.tunnels.lock().await.insert(slot, t.clone());
        self.persist().await?;
        let m = self.clone();
        let bg = t.clone();
        let generation = t.generation();
        self.observability
            .update_identity(slot, t.host().await, generation);
        tokio::spawn(async move {
            m.bring_up(bg, true, false, generation).await;
        });
        Ok(t)
    }

    pub async fn stop(&self, slot: usize) -> Result<()> {
        let _allocation = self.allocate.lock().await;
        let t = self
            .tunnels
            .lock()
            .await
            .remove(&slot)
            .ok_or_else(|| anyhow!("出口不存在"))?;
        self.stop_removed(t).await
    }

    pub async fn stop_current(&self, tunnel: &Arc<Tunnel>) -> Result<()> {
        let _allocation = self.allocate.lock().await;
        let t = {
            let mut tunnels = self.tunnels.lock().await;
            if !tunnels
                .get(&tunnel.slot)
                .is_some_and(|current| Arc::ptr_eq(current, tunnel))
            {
                return Ok(());
            }
            tunnels.remove(&tunnel.slot).expect("checked above")
        };
        self.stop_removed(t).await
    }

    async fn stop_removed(&self, tunnel: Arc<Tunnel>) -> Result<()> {
        let leased_generation = tunnel.generation();
        tunnel.bump_generation();
        tunnel.set_status("stopped", "").await;
        let _ = tunnel.runtime.stop().await;
        self.persist().await?;
        self.notify_panel().await;
        self.leases
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&(tunnel.slot, leased_generation));
        Ok(())
    }

    pub async fn set_cred(&self, slot: usize, user: String, pass: String) -> Result<SocksCred> {
        let t = self
            .tunnels
            .lock()
            .await
            .get(&slot)
            .cloned()
            .ok_or_else(|| anyhow!("出口不存在"))?;
        let cred = if user.is_empty() && pass.is_empty() {
            new_socks_cred()
        } else {
            SocksCred { user, pass }
        };
        crate::nodes::validate_cred(&cred)?;
        t.runtime.set_cred(cred.clone()).await?;
        *t.cred.write().await = cred.clone();
        self.persist().await?;
        self.notify_panel().await;
        Ok(cred)
    }

    pub async fn swap(&self, slot: usize) -> Result<()> {
        let t = self
            .tunnels
            .lock()
            .await
            .get(&slot)
            .cloned()
            .ok_or_else(|| anyhow!("出口不存在"))?;
        let old = t.host().await;
        let candidates = self.candidates_for(&t, true).await;
        let next = candidates
            .into_iter()
            .find(|n| n.hostname != old)
            .ok_or_else(|| anyhow!("没有可换的节点"))?;
        let generation = t.bump_generation();
        t.mark_switched().await;
        self.observability
            .record_reconnect(t.slot, old.clone(), generation, "manual_swap");
        t.set_node(next).await;
        self.observability
            .update_identity(t.slot, t.host().await, generation);
        let m = self.clone();
        tokio::spawn(async move {
            m.reconnect(t, old).await;
        });
        Ok(())
    }

    pub async fn reconnect(&self, t: Arc<Tunnel>, old_host: String) {
        let generation = t.bump_generation();
        t.mark_switched().await;
        self.observability
            .update_identity(t.slot, t.host().await, generation);
        t.set_status("starting", "正在换节点重连").await;
        {
            let mut i = t.inner.lock().await;
            i.exit_ip.clear();
            i.prev_host = Some(old_host.clone());
        }
        self.persist().await.ok();
        let m = self.clone();
        tokio::spawn(async move {
            let _ = t.runtime.stop().await;
            m.bring_up(t.clone(), false, true, generation).await;
            if generation == t.generation() && m.active(&t).await {
                if t.status().await == "up" && t.host().await != old_host {
                    if let Some(p) = m.panel.get() {
                        let _ = p.rebind(&old_host, &t.host().await).await;
                    }
                }
                let _ = p_resync(&m, &t).await;
            }
        });
    }

    pub async fn replace_failed(
        &self,
        t: Arc<Tunnel>,
        old_host: String,
        reason: String,
        warp: Arc<WarpService>,
        pools: Arc<PoolService>,
    ) {
        let generation = t.bump_generation();
        t.mark_switched().await;
        self.observability
            .update_identity(t.slot, old_host.clone(), generation);
        self.observability.record_reconnect(
            t.slot,
            old_host.clone(),
            generation,
            "failure_replacement",
        );
        t.set_status("starting", &format!("{reason}，正在清除并更换出口"))
            .await;
        {
            let mut i = t.inner.lock().await;
            i.exit_ip.clear();
            i.prev_host = Some(old_host.clone());
            if !i.avoid.contains(&old_host) {
                i.avoid.push(old_host.clone());
            }
        }
        if let Some(next) = self
            .candidates_for(&t, false)
            .await
            .into_iter()
            .find(|node| node.hostname != old_host)
        {
            tracing::info!(
                "隧道 {} {}，换节点 {} -> {}",
                t.slot,
                reason,
                old_host,
                next.hostname
            );
            t.set_node(next).await;
        } else {
            tracing::warn!("隧道 {} {}，但没有其它候选节点", t.slot, reason);
        }
        self.persist().await.ok();
        let m = self.clone();
        tokio::spawn(async move {
            let _ = t.runtime.stop().await;
            if let Err(err) = warp.remove(t.slot).await {
                tracing::warn!("清理隧道 {} 的 WARP 注册失败: {err}", t.slot);
            }
            m.bring_up(t.clone(), false, true, generation).await;
            if generation == t.generation() && m.active(&t).await {
                if t.status().await == "up" && t.host().await != old_host {
                    let new_host = t.host().await;
                    if let Err(err) = pools.rename_host(&old_host, &new_host).await {
                        tracing::warn!("更新出口组成员 {} -> {} 失败: {err}", old_host, new_host);
                    }
                    if let Some(p) = m.panel.get() {
                        let _ = p.rebind(&old_host, &new_host).await;
                    }
                }
                let _ = p_resync(&m, &t).await;
            }
        });
    }

    async fn avoid_failed(&self, t: &Arc<Tunnel>, host: &str) {
        let max_avoid = self
            .settings()
            .await
            .conn
            .max_tries
            .saturating_mul(2)
            .clamp(4, 64);
        let mut inner = t.inner.lock().await;
        if !inner.avoid.iter().any(|candidate| candidate == host) {
            inner.avoid.push(host.to_string());
        }
        while inner.avoid.len() > max_avoid {
            inner.avoid.remove(0);
        }
    }

    async fn candidates_for(&self, t: &Arc<Tunnel>, prefer_current: bool) -> Vec<Node> {
        let s = self.settings().await;
        let mut nodes = self.nodes.nodes(s.residential_only()).await;
        if s.conn.ip_quality_strict {
            let rejected = self.quality.rejected_ips().await;
            nodes.retain(|node| node.ip.is_empty() || !rejected.contains(&node.ip));
        }
        // 严格出口国家：掉线补上来的也必须是勾中的国家，不跨国家兜底。
        let gate = crate::nodes::country_gate(&s.conn.strict_countries);
        crate::nodes::keep_strict_countries(&mut nodes, &gate);
        let first = t.node().await;
        // 勾了严格国家就得让「同区优先」让位：候选已经被过滤成只剩所选国家，
        // 再按原国家分区会让第一轮直接空转，永远换不进所选国家。
        let region = if first.country_code.is_empty() || !gate.is_empty() {
            String::new()
        } else {
            first.country_code.clone()
        };
        let used = self.used_hosts(Some(t.slot)).await;
        let mut used_map = HashMap::new();
        for h in &used {
            used_map.insert(h.clone(), true);
        }
        let avoid = t.inner.lock().await.avoid.clone();
        let mut avoid_map = HashMap::new();
        for h in &avoid {
            avoid_map.insert(h.clone(), true);
        }
        let mut ordered = if s.conn.smart_selection {
            let mode = s.conn.score_mode.clone();
            let health = self.node_health.clone();
            order_candidates_scored(
                &first,
                &region,
                prefer_current,
                s.conn.max_tries,
                &nodes,
                &used_map,
                &avoid_map,
                |node| health.score(&node.hostname, node_score(node, &mode)),
                |host| health.is_quarantined(host),
            )
        } else {
            order_candidates(
                &first,
                &region,
                prefer_current,
                s.conn.max_tries,
                &nodes,
                &used_map,
                &avoid_map,
            )
        };
        // 排序函数会把隧道当前那个节点塞回候选（同节点重连），严格国家下它可能
        // 正是别国那台；这里再过一次闸，补位才绕不出去。
        crate::nodes::keep_strict_countries(&mut ordered, &gate);
        ordered
    }

    async fn active(&self, t: &Arc<Tunnel>) -> bool {
        if self.closing.load(Ordering::Acquire) || t.status().await == "stopped" {
            return false;
        }
        self.tunnels
            .lock()
            .await
            .get(&t.slot)
            .is_some_and(|v| Arc::ptr_eq(v, t))
    }

    async fn automatic_switch_allowed(&self, t: &Arc<Tunnel>, hard_failure: bool) -> bool {
        let settings = self.settings().await;
        if hard_failure || !settings.conn.smart_selection {
            return true;
        }
        let dwell = Duration::from_secs(settings.conn.min_dwell_secs);
        let cooldown = Duration::from_secs(settings.conn.switch_cooldown_secs);
        let dwell_ok = t.up_for().await.is_none_or(|elapsed| elapsed >= dwell);
        let cooldown_ok = t
            .since_switch()
            .await
            .is_none_or(|elapsed| elapsed >= cooldown);
        dwell_ok && cooldown_ok
    }

    async fn bring_up(&self, t: Arc<Tunnel>, notify: bool, persist: bool, generation: u64) {
        let _run = t.run_lock.lock().await;
        if generation != t.generation() {
            return;
        }
        let s = self.settings().await;
        let mut backoff = Duration::from_secs(s.conn.backoff_min);
        let ceiling = Duration::from_secs(s.conn.backoff_max);
        let mut prefer = true;
        loop {
            if generation != t.generation() || !self.active(&t).await {
                return;
            }
            let (ok, err) = self.try_candidates(&t, notify, prefer, generation).await;
            if generation != t.generation() {
                return;
            }
            if ok {
                return;
            }
            if !persist || !self.active(&t).await {
                if persist {
                    return;
                }
                t.set_status("failed", &err).await;
                self.persist().await.ok();
                return;
            }
            prefer = false;
            t.set_status(
                "starting",
                &format!(
                    "暂无可用节点，{:.0} 秒后重试（{}）",
                    backoff.as_secs_f64(),
                    one_line(&err, 320)
                ),
            )
            .await;
            tokio::time::sleep(backoff).await;
            if generation != t.generation() || !self.active(&t).await {
                return;
            }
            // 这里用 ensure_nodes 而不是 refresh_nodes：重连循环是每条隧道各自跑的，
            // 强制刷新会让低配机器在节点全挂时反复下载整份 1.3MB 列表，缓存还新就该跳过。
            self.ensure_nodes().await.ok();
            backoff = (backoff * 2).min(ceiling);
        }
    }

    async fn try_candidates(
        &self,
        t: &Arc<Tunnel>,
        notify: bool,
        prefer_current: bool,
        generation: u64,
    ) -> (bool, String) {
        let candidates = self.candidates_for(t, prefer_current).await;
        let home = t.node().await.country_code;
        let settings = self.settings().await;
        let quarantine = Duration::from_secs(settings.conn.node_quarantine_secs);
        let warp_enabled = settings.warp().enabled;
        let chain_enabled = settings.chain.enabled;
        let chain_pool = candidates.clone();
        let mut last = "没有可用候选节点".to_string();
        for (i, node) in candidates.into_iter().enumerate() {
            if generation != t.generation() || !self.active(t).await {
                return (false, last);
            }
            if i > 0 && self.used_hosts(Some(t.slot)).await.contains(&node.hostname) {
                continue;
            }
            t.set_node(node.clone()).await;
            self.observability
                .update_identity(t.slot, node.hostname.clone(), generation);
            let note = if i == 0 {
                String::new()
            } else {
                crate::nodes::swap_note(i, &home, &node.country_code)
            };
            t.set_status("starting", &note).await;
            let hop2 = if chain_enabled {
                match chain_peer(&node, &chain_pool) {
                    Some(peer) => Some(peer.clone()),
                    None => {
                        last = "双跳出口需要至少两个不同的候选节点".to_string();
                        continue;
                    }
                }
            } else {
                None
            };
            let started = Instant::now();
            let start_result = match t.runtime.start_chain(&node, hop2.as_ref()).await {
                Ok(ip) => Ok(ip),
                // 双跳失败自动回退单跳：隐私增强不能以牺牲可用性为代价。
                Err(error) if hop2.is_some() => {
                    tracing::warn!(
                        "隧道 {} 双跳失败，回退单跳（{}）: {error}",
                        t.slot,
                        node.hostname
                    );
                    t.runtime.start(&node).await
                }
                Err(error) => Err(error),
            };
            match start_result {
                Ok(ip) => {
                    if generation != t.generation() || !self.active(t).await {
                        return (false, last);
                    }
                    if settings.conn.ip_quality_strict {
                        match self.quality.check(&ip).await {
                            Some(quality) if quality.classified && !quality.pass => {
                                let why = format!(
                                    "出口 {ip} 检测为 {}，不是家庭宽带/原生/单播，已剔除并换下一个节点",
                                    quality.label()
                                );
                                self.node_health.record_probe(
                                    &node.hostname,
                                    false,
                                    None,
                                    quarantine,
                                );
                                self.observability.record_failure(
                                    t.slot,
                                    node.hostname.clone(),
                                    generation,
                                    "exit_quality_rejected",
                                    &why,
                                );
                                tracing::info!("隧道 {} 出口质检不达标：{why}", t.slot);
                                let _ = t.runtime.stop().await;
                                self.avoid_failed(t, &node.hostname).await;
                                last = why;
                                continue;
                            }
                            _ => {}
                        }
                    }
                    t.set_up(ip).await;
                    self.node_health.record_connect(
                        &node.hostname,
                        true,
                        started.elapsed().as_secs_f64() * 1000.0,
                        quarantine,
                    );
                    if warp_enabled {
                        self.node_health.record_warp(&node.hostname, true);
                    }
                    self.observability.record_event(
                        t.slot,
                        node.hostname.clone(),
                        generation,
                        "candidate_ready",
                        "up",
                        &format!("连接耗时 {} ms", started.elapsed().as_millis()),
                    );
                    self.persist().await.ok();
                    if notify {
                        self.notify_panel().await;
                    }
                    return (true, String::new());
                }
                Err(e) => {
                    if generation != t.generation() || !self.active(t).await {
                        return (false, last);
                    }
                    last = e.to_string();
                    self.node_health.record_connect(
                        &node.hostname,
                        false,
                        started.elapsed().as_secs_f64() * 1000.0,
                        quarantine,
                    );
                    if warp_enabled && last.to_ascii_lowercase().contains("warp") {
                        self.node_health.record_warp(&node.hostname, false);
                    }
                    self.observability.record_failure(
                        t.slot,
                        node.hostname.clone(),
                        generation,
                        "candidate_failed",
                        &last,
                    );
                    let _ = t.runtime.stop().await;
                    self.avoid_failed(t, &node.hostname).await;
                }
            }
        }
        (false, last)
    }

    pub async fn provision(&self, req: ProvisionRequest) -> Result<JobHandle> {
        if req.count == 0 {
            return Err(anyhow!("数量至少为 1"));
        }
        if let Some(room) = self.strict_room().await {
            if room == 0 {
                let strict = self.settings().await.conn.strict_exit_count;
                return Err(anyhow!("严格模式已锁定 {strict} 条出口，先停掉多余的再开"));
            }
        }
        self.ensure_nodes().await.ok();
        let picks = self.pick_nodes(&req).await?;
        let labels = picks
            .iter()
            .map(|n| format!("{} 出口", node_label(n)))
            .collect();
        let job = self
            .jobs
            .new_job(
                if req.region.is_empty() {
                    format!("开 {} 个任意地区出口", picks.len())
                } else {
                    format!("开 {} 个 {} 出口", picks.len(), req.region)
                },
                labels,
            )
            .await;
        let mut tasks = Vec::new();
        for (i, node) in picks.into_iter().enumerate() {
            job.set(i, "running", &format!("正在连接 {}", node.hostname))
                .await;
            let m = self.clone();
            let j = job.clone();
            tasks.push(tokio::spawn(async move {
                match m.start(node).await {
                    Ok(t) => {
                        if m.wait_up(&t, Duration::from_secs(420)).await == "up" {
                            j.set(i, "ok", &t.exit_ip().await).await;
                        } else {
                            j.set(i, "failed", &t.inner.lock().await.err).await;
                        }
                    }
                    Err(e) => j.set(i, "failed", &e.to_string()).await,
                }
            }));
        }
        let done = job.clone();
        tokio::spawn(async move {
            for task in tasks {
                let _ = task.await;
            }
            done.finish().await;
        });
        Ok(job)
    }

    async fn pick_nodes(&self, req: &ProvisionRequest) -> Result<Vec<Node>> {
        let s = self.settings().await;
        let mut nodes = self.nodes.nodes(s.residential_only()).await;
        let gate = crate::nodes::country_gate(&s.conn.strict_countries);
        crate::nodes::keep_strict_countries(&mut nodes, &gate);
        let used = self.used_hosts(None).await;
        let mut out = Vec::new();
        if req.every_region {
            let mut by: HashMap<String, Vec<Node>> = HashMap::new();
            for n in nodes {
                if !used.contains(&n.hostname) {
                    by.entry(n.country_code.clone()).or_default().push(n);
                }
            }
            let mut regions: Vec<_> = by.keys().cloned().collect();
            regions.sort();
            for r in regions {
                for n in by.remove(&r).unwrap().into_iter().take(req.count) {
                    out.push(n);
                }
            }
        } else {
            for n in nodes {
                if !req.region.is_empty() && n.country_code != req.region {
                    continue;
                }
                if used.contains(&n.hostname) {
                    continue;
                }
                out.push(n);
                if out.len() == req.count {
                    break;
                }
            }
        }
        // 「每地区各开 N 条」会成倍放大总数，严格模式下按剩余额度截断。
        if let Some(room) = self.strict_room().await {
            out.truncate(room);
        }
        if out.is_empty() {
            if !gate.is_empty() {
                let mut codes: Vec<_> = gate.into_iter().collect();
                codes.sort();
                return Err(anyhow!(
                    "严格出口国家 {} 里没有符合条件的空闲节点，不会跨国家补位",
                    codes.join("/")
                ));
            }
            Err(anyhow!("没有符合条件的空闲节点"))
        } else {
            Ok(out)
        }
    }

    pub async fn wait_up(&self, t: &Arc<Tunnel>, timeout: Duration) -> String {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let s = t.status().await;
            if s == "up" || s == "failed" || s == "stopped" {
                return s;
            }
            if tokio::time::Instant::now() >= deadline {
                return s;
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    }

    pub async fn regions(&self) -> Vec<RegionStat> {
        self.ensure_nodes().await.ok();
        let s = self.settings().await;
        let nodes = self.nodes.nodes(s.residential_only()).await;
        let used = self.used_hosts(None).await;
        let mut map: HashMap<String, RegionStat> = HashMap::new();
        for n in nodes {
            if used.contains(&n.hostname) {
                continue;
            }
            let r = map
                .entry(n.country_code.clone())
                .or_insert_with(|| RegionStat {
                    code: n.country_code.clone(),
                    name: country_label(&n.country_code, &n.country),
                    ..Default::default()
                });
            r.available += 1;
            if r.best_ping == 0 || n.ping < r.best_ping {
                r.best_ping = n.ping;
            }
            if n.speed_mbps > r.best_speed_mbps {
                r.best_speed_mbps = n.speed_mbps;
            }
        }
        let mut out: Vec<_> = map.into_values().collect();
        out.sort_by(|a, b| a.code.cmp(&b.code));
        out
    }

    pub async fn country_choices(&self) -> Vec<RegionStat> {
        self.ensure_nodes().await.ok();
        let s = self.settings().await;
        let nodes = self.nodes.nodes(s.residential_only()).await;
        let mut map: HashMap<String, RegionStat> = HashMap::new();
        for node in nodes {
            let region = map
                .entry(node.country_code.clone())
                .or_insert_with(|| RegionStat {
                    code: node.country_code.clone(),
                    name: country_label(&node.country_code, &node.country),
                    ..Default::default()
                });
            region.available += 1;
            if region.best_ping == 0 || node.ping < region.best_ping {
                region.best_ping = node.ping;
            }
            if node.speed_mbps > region.best_speed_mbps {
                region.best_speed_mbps = node.speed_mbps;
            }
        }
        let mut out: Vec<_> = map.into_values().collect();
        out.sort_by(|a, b| a.code.cmp(&b.code));
        out
    }

    pub async fn exits(&self) -> Vec<Exit> {
        let metrics: HashMap<_, _> = self
            .observability
            .snapshots()
            .into_iter()
            .map(|item| (item.slot, item))
            .collect();
        let (live_nodes, live_at) = self.nodes.live_node_stats().await;
        let mut out = Vec::new();
        for t in self.tunnels().await {
            let s = t.state().await;
            let country = node_label(&s.node);
            let aead = crate::nodes::node_supports_aead(&s.node.config);
            let (warp_ip, warp_live) = t.runtime.transit_status().await;
            let live = live_nodes.get(&s.node.hostname).copied();
            let (node_sessions, node_speed, node_stats_at) = match live {
                Some((sessions, speed, _)) => (sessions, speed, live_at),
                None => (s.node.sessions, s.node.speed_mbps, s.node.stats_updated),
            };
            let node_stats_source = if live.is_some() {
                "live"
            } else if node_stats_at.is_some() {
                "last_known"
            } else {
                "unknown"
            };
            let ip_quality = if s.exit_ip.is_empty() {
                None
            } else {
                self.quality.cached(&s.exit_ip).await
            };
            out.push(Exit {
                slot: s.slot,
                port: s.port,
                host: s.node.hostname,
                region: s.node.country_code,
                country,
                exit_ip: s.exit_ip,
                status: s.status,
                err: s.err,
                since: s.since,
                socks_user: s.cred.user,
                socks_pass: s.cred.pass,
                inbounds: Vec::new(),
                warp_ip,
                warp_live,
                aead,
                node_speed,
                node_sessions,
                node_stats_at,
                node_stats_source: node_stats_source.to_string(),
                ip_quality,
                metrics: metrics.get(&s.slot).cloned(),
            });
        }
        out
    }

    pub async fn restore(&self) -> Result<()> {
        let state = load_state(&self.dir)?;
        // 严格模式要在重启后仍然成立：旧 state 里多出来的出口按槽位号排序，只恢复前 N 条。
        // 不启用时不动原来的恢复范围，`-max` 大于内置上限的机器不该被这里削掉。
        let strict = self.settings().await.conn.strict_exit_count;
        let mut persisted = state.tunnels;
        persisted.sort_by_key(|p| p.slot);
        if strict > 0 && persisted.len() > strict {
            tracing::info!(
                "严格模式锁定 {strict} 条出口，跳过恢复多余的 {}",
                persisted.len() - strict
            );
            persisted.truncate(strict);
        }
        for p in persisted {
            if p.slot == 0 || p.slot > self.max_slots {
                continue;
            }
            let node = Node {
                hostname: p.hostname,
                ip: String::new(),
                country: p.country.clone(),
                country_code: p.country_code,
                ping: 0,
                speed_mbps: p.speed_mbps,
                sessions: p.sessions,
                stats_updated: p.stats_updated,
                residential: true,
                config: p.config,
            };
            let cred = SocksCred {
                user: p.socks_user.unwrap_or_else(|| random_token(10)),
                pass: p.socks_pass.unwrap_or_else(|| random_token(10)),
            };
            let runtime = self.factory.create(p.slot, p.port, cred.clone(), &self.dir);
            let t = Tunnel::new(p.slot, p.port, cred, node, runtime);
            t.inner.lock().await.prev_host = p.prev_host;
            self.tunnels.lock().await.insert(p.slot, t.clone());
            let m = self.clone();
            let generation = t.generation();
            self.observability
                .update_identity(p.slot, t.host().await, generation);
            tokio::spawn(async move {
                m.bring_up(t, true, true, generation).await;
            });
        }
        Ok(())
    }

    pub async fn persist(&self) -> Result<()> {
        let mut state = StateFile::default();
        for t in self.tunnels().await {
            state.tunnels.push(t.persisted().await);
        }
        save_state(&self.dir, &state)
    }

    async fn notify_panel(&self) {
        if let Some(p) = self.panel.get() {
            if let Err(e) = p.on_tunnels_changed().await {
                tracing::warn!("同步节点链接后端失败: {e}");
            }
        }
    }

    pub async fn health_loop(self: Arc<Self>, warp: Arc<WarpService>, pools: Arc<PoolService>) {
        let mut fails: HashMap<usize, u32> = HashMap::new();
        let mut warp_fail_since: HashMap<usize, Instant> = HashMap::new();
        // slot -> (上次 fork 检查 WARP 的时刻, 那次是否握手中)
        let mut warp_probe_at: HashMap<usize, (Instant, bool)> = HashMap::new();
        loop {
            let s = self.settings().await;
            tokio::time::sleep(Duration::from_secs(s.conn.health_interval)).await;
            // 单轮巡检必须有硬上限：任何锁等待或子探针挂起都不能让巡检整体停摆，
            // 否则掉线的隧道永远不会被重连，稳定模式也就永远拿不到出口。
            let budget = Duration::from_secs(health_pass_budget_secs(s.conn.health_timeout));
            let pass = self.health_pass(
                &warp,
                &pools,
                &mut fails,
                &mut warp_fail_since,
                &mut warp_probe_at,
            );
            if tokio::time::timeout(budget, pass).await.is_err() {
                tracing::warn!(
                    "健康巡检单轮超过 {} 秒未完成，已中止本轮并继续下一轮",
                    budget.as_secs()
                );
            }
            // 无论本轮成功还是超时都算“控制环仍在前进”，供进程级看门狗判断。
            self.health_beats.fetch_add(1, Ordering::Release);
        }
    }

    async fn health_pass(
        &self,
        warp: &Arc<WarpService>,
        pools: &Arc<PoolService>,
        fails: &mut HashMap<usize, u32>,
        warp_fail_since: &mut HashMap<usize, Instant>,
        warp_probe_at: &mut HashMap<usize, (Instant, bool)>,
    ) {
        {
            let s = self.settings().await;
            let warp_enabled = s.warp().enabled;
            let tunnels = self.tunnels().await;
            let active_slots: HashSet<_> = tunnels.iter().map(|tunnel| tunnel.slot).collect();
            fails.retain(|slot, _| active_slots.contains(slot));
            warp_fail_since.retain(|slot, _| active_slots.contains(slot));
            warp_probe_at.retain(|slot, _| active_slots.contains(slot));
            match tokio::time::timeout(WARP_PRUNE_LIMIT, warp.prune(&active_slots)).await {
                Ok(Ok(())) => {}
                Ok(Err(error)) => {
                    tracing::warn!("清理停止槽位的 WARP 注册失败: {error}");
                }
                Err(_) => tracing::warn!("清理停止槽位的 WARP 注册超时，稍后重试"),
            }
            let warp_timeout =
                Duration::from_secs(s.conn.warp_handshake_timeout.saturating_mul(60));
            let sem = Arc::new(Semaphore::new(8));
            let warp_window = warp_check_window(s.conn.health_interval);
            let mut warp_checked: HashSet<usize> = HashSet::new();
            let mut tasks = Vec::new();
            let mut down = Vec::new();
            for t in tunnels {
                let state = t.state().await;
                if state.status != "up" {
                    warp_fail_since.remove(&t.slot);
                    if failed_exit_retry_due(
                        &state.status,
                        warp_enabled,
                        t.failed_since().await,
                        warp_timeout,
                    ) {
                        down.push((
                            t,
                            format!(
                                "出口失败已超过 {} 分钟：{}",
                                s.conn.warp_handshake_timeout, state.err
                            ),
                            true,
                        ));
                    }
                    continue;
                }
                let sem = sem.clone();
                let (check_warp, warp_live) = match warp_probe_at.get(&t.slot) {
                    Some((at, live)) if at.elapsed() < warp_window => (false, *live),
                    _ => (true, true),
                };
                if check_warp {
                    warp_checked.insert(t.slot);
                }
                let observability = self.observability.clone();
                let node_health = self.node_health.clone();
                let warp_for_task = warp.clone();
                let quarantine = Duration::from_secs(s.conn.node_quarantine_secs);
                let host = t.host().await;
                let generation = t.generation();
                tasks.push(tokio::spawn(async move {
                    let _permit = sem.acquire_owned().await.ok();
                    if check_warp {
                        if let Err(e) = t.runtime.guard_transit().await {
                            observability.record_failure(
                                t.slot,
                                host.clone(),
                                generation,
                                "transit_guard_failed",
                                &e.to_string(),
                            );
                            tracing::warn!("隧道 {} 中转路由对齐失败: {e}", t.slot);
                        }
                        if warp_enabled {
                            let (_, live) = t.runtime.transit_status().await;
                            if !live {
                                node_health.record_warp(&host, false);
                                warp_for_task.note_handshake_failure(t.slot).await;
                                return (t, false, "WARP 尚未握手".to_string(), false, true);
                            }
                            node_health.record_warp(&host, true);
                            warp_for_task.note_handshake_success(t.slot).await;
                        }
                    } else if !warp_live {
                        return (t, false, "WARP 尚未握手".to_string(), false, true);
                    }
                    if let Some(why) = t.runtime.dead_reason() {
                        node_health.record_probe(&host, false, None, quarantine);
                        observability.record_failure(
                            t.slot,
                            host.clone(),
                            generation,
                            "process_dead",
                            &why,
                        );
                        return (t, false, why, true, false);
                    }
                    let started = Instant::now();
                    match t.runtime.probe_exit_ip().await {
                        Ok(ip) => {
                            let latency = started.elapsed().as_secs_f64() * 1000.0;
                            let expected = t.exit_ip().await;
                            let same = ip == expected;
                            let why = if same {
                                String::new()
                            } else {
                                format!("出口变成 {ip}")
                            };
                            observability.record_probe(
                                t.slot,
                                host.clone(),
                                generation,
                                same,
                                Some(latency),
                                &why,
                            );
                            node_health.record_probe(&host, same, Some(latency), quarantine);
                            (t, same, why, false, false)
                        }
                        Err(e) => {
                            let latency = started.elapsed().as_secs_f64() * 1000.0;
                            let why = e.to_string();
                            observability.record_probe(
                                t.slot,
                                host.clone(),
                                generation,
                                false,
                                Some(latency),
                                &why,
                            );
                            node_health.record_probe(&host, false, Some(latency), quarantine);
                            (t, false, why, false, false)
                        }
                    }
                }));
            }
            let probe_budget = Duration::from_secs(
                s.conn
                    .health_timeout
                    .saturating_mul(6)
                    .max(HEALTH_PROBE_MIN_SECS),
            );
            for mut task in tasks {
                let result = match tokio::time::timeout(probe_budget, &mut task).await {
                    Ok(result) => result,
                    Err(_) => {
                        // 阻塞探针可能永远不返回（例如命名空间里的命令挂住），
                        // 放弃该探针，不能让整轮巡检跟着挂死。
                        task.abort();
                        tracing::warn!("健康巡检探针超时，已放弃该探针");
                        continue;
                    }
                };
                if let Ok((t, ok, why, certain, warp_pending)) = result {
                    if warp_checked.remove(&t.slot) {
                        warp_probe_at.insert(t.slot, (Instant::now(), !warp_pending));
                    }
                    if warp_pending {
                        let since = warp_fail_since.entry(t.slot).or_insert_with(Instant::now);
                        if since.elapsed() >= warp_timeout {
                            warp_fail_since.remove(&t.slot);
                            down.push((t, format!("WARP 握手超时（{why}）"), true));
                        }
                        continue;
                    }
                    warp_fail_since.remove(&t.slot);
                    if ok {
                        fails.insert(t.slot, 0);
                        continue;
                    }
                    // 出口探测失败多半就是中转断了，下一轮立刻恢复成每轮检查。
                    warp_probe_at.remove(&t.slot);
                    let n = fails.entry(t.slot).or_insert(0);
                    *n += 1;
                    if certain || *n >= s.conn.health_failures {
                        fails.insert(t.slot, 0);
                        if self.automatic_switch_allowed(&t, certain).await {
                            down.push((t, why, false));
                        }
                    }
                }
            }
            // 严格模式是给低配机用的：一轮只重建一条，其余掉线的靠各自的 bring_up 重试，
            // 免得 N 条同时重连把机器打进连接风暴。
            let rebuild_limit = if s.conn.strict_exit_count > 0 {
                1
            } else {
                s.conn.reconnect_limit
            };
            for (t, why, warp_timeout) in down.into_iter().take(rebuild_limit) {
                tracing::info!("隧道 {} 已掉线：{}", t.slot, why);
                let old = t.host().await;
                self.observability.record_event(
                    t.slot,
                    old.clone(),
                    t.generation(),
                    "health_down",
                    "failed",
                    &why,
                );
                if warp_timeout {
                    self.replace_failed(t, old, why, warp.clone(), pools.clone())
                        .await;
                } else {
                    self.reconnect(t, old).await;
                }
            }
        }
    }

    pub async fn shutdown(&self) {
        self.closing.store(true, Ordering::Release);
        let _allocation = self.allocate.lock().await;
        let list = self.tunnels().await;
        for tunnel in list {
            tunnel.bump_generation();
            tunnel.set_status("stopped", "").await;
            let _ = tunnel.runtime.stop().await;
        }
        if let Some(panel) = self.panel.get() {
            let _ = panel.close().await;
        }
    }
}

const HEALTH_PASS_MIN_SECS: u64 = 180;
const HEALTH_PROBE_MIN_SECS: u64 = 60;
const WARP_PRUNE_LIMIT: Duration = Duration::from_secs(60);

/// 单轮健康巡检的硬上限（秒）。巡检循环和进程级看门狗共用，
/// 看门狗宽限必须覆盖「巡检间隔 + 本上限」，否则合法的慢巡检会被误杀。
/// WARP 状态核对每轮要 fork 两个 netns 进程（`ip route show` + `wg show dump`），
/// 低配机上按巡检节拍做会把 CPU 吃满。窗口取巡检间隔的倍数并设下限；
/// 隧道一旦探测失败就立刻退回每轮检查，所以变慢只发生在健康期间。
const WARP_CHECK_MIN_SECS: u64 = 45;
const WARP_CHECK_INTERVAL_MULTIPLIER: u64 = 4;

pub(crate) fn warp_check_window(health_interval_secs: u64) -> Duration {
    Duration::from_secs(
        health_interval_secs
            .saturating_mul(WARP_CHECK_INTERVAL_MULTIPLIER)
            .max(WARP_CHECK_MIN_SECS),
    )
}

pub(crate) fn health_pass_budget_secs(health_timeout_secs: u64) -> u64 {
    health_timeout_secs
        .saturating_mul(10)
        .max(HEALTH_PASS_MIN_SECS)
}

/// 双跳的第二跳：优先不同国家、其次不同主机；找不到返回 None。
fn chain_peer<'a>(node: &Node, pool: &'a [Node]) -> Option<&'a Node> {
    pool.iter()
        .filter(|candidate| candidate.hostname != node.hostname)
        .min_by_key(|candidate| usize::from(candidate.country_code == node.country_code))
}

/// 节点列表的来源优先级：只要还有在线出口就先把隧道当取列表的通道（隐私要求，
/// 母机真实 IP 不该出现在 vpngate 的访问日志里）；在线出口为 0 才是首次引导，
/// 此时唯一能用的就是直连，否则全新装好的机器会卡在"没节点→建不了隧道→更没节点"。
fn proxy_first_for_nodes(online_exits: usize) -> bool {
    online_exits > 0
}

fn failed_exit_retry_due(
    status: &str,
    warp_enabled: bool,
    failed_since: Option<Instant>,
    timeout: Duration,
) -> bool {
    warp_enabled
        && status == "failed"
        && failed_since.is_some_and(|since| since.elapsed() >= timeout)
}

async fn p_resync(m: &Manager, t: &Arc<Tunnel>) -> Result<()> {
    if t.status().await != "up" {
        return Ok(());
    }
    if let Some(p) = m.panel.get() {
        p.resync_outbound(&t.host().await).await?;
    }
    Ok(())
}

#[cfg(test)]
#[path = "manager_test.rs"]
mod tests;
