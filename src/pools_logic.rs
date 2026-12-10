use crate::models::{self, Pool, PoolMemberView, PoolStore, PoolView, SocksCred, TunnelState};
use anyhow::{anyhow, Context, Result};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde::Deserialize;
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::time::Instant;

pub use crate::models::{POOL_DEFAULT_RR_STEP, POOL_MAX_HOSTS, POOL_MODES};

pub const POOL_MODE_SINGLE: &str = "single";
pub const POOL_MODE_ROUND_ROBIN: &str = "roundrobin";
pub const POOL_MODE_BALANCE: &str = "balance";
pub const POOL_MODE_CONCURRENT: &str = "concurrent";
pub const POOL_MODE_STABLE: &str = "stable";
pub const POOL_MODE_OUTLIER: &str = "outlier";
/// Envoy 式离群检测：连续失败 3 次或窗口成功率 <50% 触发驱逐，
/// 驱逐时长 30s 起按次数倍增、上限 5 分钟；最多驱逐一半成员；
/// 健康成员不足一半时 panic 全放（全不驱逐）。
pub const POOL_OUTLIER_CONSECUTIVE: u32 = 3;
pub const POOL_OUTLIER_WINDOW: usize = 20;
pub const POOL_OUTLIER_MIN_SAMPLES: usize = 5;
pub const POOL_OUTLIER_SR_MIN: f64 = 0.5;
pub const POOL_OUTLIER_BASE_EJECT: Duration = Duration::from_secs(30);
pub const POOL_OUTLIER_MAX_EJECT: Duration = Duration::from_secs(300);
pub const POOL_OUTLIER_MAX_EJECT_PERCENT: u64 = 50;
pub const POOL_OUTLIER_PANIC_PERCENT: u64 = 25;
pub const POOL_OUTLIER_DECAY_SUCCESSES: u32 = 5;
// The Rust UI already uses these two spellings. Accept them without rewriting
// stored JSON, while treating them as the Go policies during selection.
pub const POOL_MODE_LATENCY: &str = "latency";
pub const POOL_MODE_RACE: &str = "race";
pub const POOL_MODE_STEADY: &str = "steadypick";
/// 带宽优先：按实时速率挑最空闲的出口，同一目标钉住一条，滞环不抖。
pub const POOL_MODE_THROUGHPUT: &str = "throughput";
/// 择优竞速：只让带宽最优的几条出口参与竞速，避免黑洞出口让请求干等。
pub const POOL_MODE_TOPRACE: &str = "toprace";
const POOL_TOPRACE_WIDTH: usize = 2;
/// 带宽优先的滞环：亲和出口的实时速率不超过「最空闲者 × 比例 + 底数」就继续用。
const POOL_THROUGHPUT_STICKY_RATIO: u64 = 2;
const POOL_THROUGHPUT_STICKY_FLOOR: u64 = 2_000_000;
pub const GO_POOL_MODES: &[&str] = &[
    POOL_MODE_SINGLE,
    POOL_MODE_ROUND_ROBIN,
    POOL_MODE_BALANCE,
    POOL_MODE_CONCURRENT,
];

pub const POOL_TAG_PREFIX: &str = "pool-";
pub const POOL_MAX_RR_STEP: usize = 1000;
pub const POOL_TRY_TIMEOUT: Duration = Duration::from_secs(4);
pub const POOL_AFFINITY_MAX: usize = 4096;
pub const POOL_TARGET_STATS_MAX: usize = 4096;
pub const POOL_SWITCH_RATIO: u32 = 2;
/// 负载均衡延迟带：随最优延迟等比放宽 1.5 倍，收敛在 [+30ms, +100ms]。
pub const POOL_BALANCE_BAND_MIN: Duration = Duration::from_millis(30);
pub const POOL_BALANCE_BAND_MAX: Duration = Duration::from_millis(100);
/// 单个出口承载的连接上限：达到后新连接绕行，避免长连接把一条出口堆爆。
pub const POOL_BALANCE_MEMBER_CAP: u64 = 128;
/// 每 N 次选路抽样一个未测延迟的成员，避免新出口长期零流量。
pub const POOL_BALANCE_UNKNOWN_EVERY: usize = 16;
/// 亲和打破阈值：钉住的出口连接数超过组内最轻出口的 4 倍且大于 8 时迁移。
pub const POOL_BALANCE_STICKY_RATIO: u64 = 4;
pub const POOL_BALANCE_STICKY_MIN: u64 = 8;
pub const POOL_EWMA_ALPHA: f64 = 0.3;
pub const POOL_COOL_BASE: Duration = Duration::from_secs(10);
pub const POOL_COOL_MAX: Duration = Duration::from_secs(180);
pub const POOL_PROBE_INTERVAL: Duration = Duration::from_secs(20);
pub const POOL_PROBE_STALE: Duration = Duration::from_secs(120);
/// 探针多源轮换：避免单一目标被出口的特殊路由影响判定。
pub const POOL_PROBE_TARGETS: &[&str] = &["1.1.1.1:443", "8.8.8.8:443", "9.9.9.9:443"];
pub const POOL_UDP_PROBES: &[(&str, &str)] =
    &[("1.1.1.1", "one.one.one.one"), ("8.8.8.8", "dns.google")];

pub fn probe_target_at(index: usize) -> &'static str {
    POOL_PROBE_TARGETS[index % POOL_PROBE_TARGETS.len()]
}

pub fn udp_probe_at(index: usize) -> (&'static str, &'static str) {
    POOL_UDP_PROBES[index % POOL_UDP_PROBES.len()]
}
/// 并发出口最多同时冲刺的出口数。
pub const POOL_RACE_WIDTH: usize = 3;
/// 并发出口两枪之间的错峰间隔。
pub const POOL_RACE_STAGGER: Duration = Duration::from_millis(120);
pub const POOL_STABLE_PROBE_INTERVAL: Duration = Duration::from_secs(20);
/// 强验证结果仍新鲜的健康备选降频探针，避免每 20 秒全组空转。
pub const POOL_STABLE_PROBE_RELAXED: Duration = Duration::from_secs(120);
pub const POOL_STABLE_SUCCESSES: u32 = 2;
pub const POOL_STABLE_OBSERVE: Duration = Duration::from_secs(30);
pub const POOL_STABLE_PREVIOUS_PIN: Duration = Duration::from_secs(600);
pub const POOL_STABLE_FAILURES: u32 = 2;
/// 强验证新鲜窗口与重验间隔。
pub const POOL_STABLE_STRONG_FRESH: Duration = Duration::from_secs(30);
pub const POOL_STABLE_STRONG_RETRY: Duration = Duration::from_secs(60);
/// 连续 UDP 预检失败达到该次数后，出口在重测窗口内只信 TCP。
pub const POOL_STABLE_UDP_DOWNGRADE: u32 = 3;
pub const POOL_STABLE_UDP_RETEST: Duration = Duration::from_secs(600);
/// active 出口连接数达到该阈值后，新目标临时租给最轻的合格备选（过载让路）。
pub const POOL_STABLE_SHED_THRESHOLD: u64 = 192;
/// 带宽判据：延迟漂亮但限速的出口不能占着 active。
/// 抽测 512KB、每 300 秒一轮；active 吞吐持续低于最优备选 1.5 倍且差 ≥2 Mbps，
/// 连续 2 轮成立才切换（强预检后原子切换，10 分钟冷却）。
pub const POOL_STABLE_BW_INTERVAL: Duration = Duration::from_secs(300);
pub const POOL_STABLE_BW_SAMPLE_KB: u64 = 512;
pub const POOL_STABLE_BW_EWMA: f64 = 0.4;
pub const POOL_STABLE_BW_SWITCH_RATIO: f64 = 1.5;
pub const POOL_STABLE_BW_MIN_GAIN_KBPS: u64 = 2_000;
pub const POOL_STABLE_BW_SUSTAIN: u32 = 2;
pub const POOL_STABLE_BW_COOLDOWN: Duration = Duration::from_secs(600);
/// 卡顿候选的延迟容忍上限：又慢延迟又高的出口不该抢位。
pub const POOL_STABLE_LATENCY_TOLERANCE: Duration = Duration::from_millis(300);

pub const POOL_FILL_INTERVAL: Duration = Duration::from_secs(10);
pub const POOL_FILL_DEAD_AFTER: Duration = Duration::from_secs(90);
pub const POOL_FILL_WAIT_UP: Duration = Duration::from_secs(90);
pub const POOL_FILL_SLOT_FLOOR: usize = 2;
pub const POOL_FILL_PENALTY: Duration = Duration::from_secs(600);
pub const POOL_PREFERRED_COUNTRY_PERCENT: usize = 60;
pub const POOL_MAX_SIZE: usize = POOL_MAX_HOSTS;

/// Returns the canonical Go policy spelling. Rust's `latency` and `race`
/// aliases are intentionally accepted alongside `balance` and `concurrent`.
pub fn canonical_pool_mode(mode: &str) -> Option<&'static str> {
    match mode {
        POOL_MODE_SINGLE => Some(POOL_MODE_SINGLE),
        POOL_MODE_ROUND_ROBIN => Some(POOL_MODE_ROUND_ROBIN),
        POOL_MODE_BALANCE | POOL_MODE_LATENCY => Some(POOL_MODE_BALANCE),
        POOL_MODE_CONCURRENT | POOL_MODE_RACE => Some(POOL_MODE_CONCURRENT),
        POOL_MODE_STABLE => Some(POOL_MODE_STABLE),
        POOL_MODE_OUTLIER => Some(POOL_MODE_OUTLIER),
        POOL_MODE_STEADY => Some(POOL_MODE_STEADY),
        POOL_MODE_THROUGHPUT => Some(POOL_MODE_THROUGHPUT),
        POOL_MODE_TOPRACE => Some(POOL_MODE_TOPRACE),
        _ => None,
    }
}

pub fn valid_pool_mode(mode: &str) -> bool {
    canonical_pool_mode(mode).is_some()
}

/// 带宽优先的排序键：先看是否被驱逐，再看实时速率和连接数，最后才看延迟。
fn throughput_key(member: &PoolMember) -> (bool, u64, u64, bool, Duration, String) {
    (
        member.ejected,
        member.bps,
        member.connections,
        member.latency.is_zero(),
        member.latency,
        member.host.clone(),
    )
}

impl Pool {
    pub fn identity(&self) -> String {
        format!("{POOL_TAG_PREFIX}{}", self.id)
    }

    /// Normalizes user input while preserving a valid stored mode spelling.
    pub fn normalize(&mut self) {
        if !valid_pool_mode(&self.mode) {
            self.mode = POOL_MODE_SINGLE.to_string();
        }
        self.rr_step = self.rr_step.clamp(POOL_DEFAULT_RR_STEP, POOL_MAX_RR_STEP);

        let mut seen = HashSet::with_capacity(self.hosts.len());
        let mut hosts = Vec::with_capacity(self.hosts.len());
        for host in &self.hosts {
            let host = host.trim();
            if host.is_empty() || !seen.insert(host.to_string()) {
                continue;
            }
            hosts.push(host.to_string());
        }
        self.hosts = hosts;

        let mut countries = Vec::new();
        let mut seen_countries = HashSet::new();
        for raw in &self.preferred_countries {
            let code = raw.trim().to_ascii_uppercase();
            if code.len() == 2
                && code.bytes().all(|byte| byte.is_ascii_alphabetic())
                && seen_countries.insert(code.clone())
            {
                countries.push(code);
            }
        }
        self.preferred_countries = countries;

        self.size = self.size.min(POOL_MAX_SIZE);
        if self.auto_fill && self.size < 1 {
            self.size = self.hosts.len();
        }
        if self.name.trim().is_empty() {
            self.name = format!("出口组 {}", self.id);
        }
        self.name = self.name.trim().to_string();
        self.steady = self.steady.clone().normalized();
    }

    pub fn validate(&self) -> Result<()> {
        if self.hosts.is_empty() {
            anyhow::bail!("出口组至少要选一个出口");
        }
        if self.hosts.len() > POOL_MAX_SIZE {
            anyhow::bail!("一个出口组最多 32 个出口");
        }
        if self.strict_country && self.preferred_countries.is_empty() {
            anyhow::bail!("严格国家模式至少要选择一个国家");
        }
        // Go's len(string) counts bytes, not Unicode scalar values.
        if self.name.len() > 64 {
            anyhow::bail!("组名最长 64 个字符");
        }
        Ok(())
    }
}

pub fn preferred_country_target(size: usize) -> usize {
    size.saturating_mul(POOL_PREFERRED_COUNTRY_PERCENT)
        .saturating_add(99)
        / 100
}

pub fn country_is_preferred(code: &str, preferred: &[String]) -> bool {
    preferred
        .iter()
        .any(|country| country.eq_ignore_ascii_case(code))
}

#[derive(Clone, Debug, Default)]
pub struct CountryFillPlan {
    pub preferred_deficit: usize,
    pub excess_nonpreferred: Vec<String>,
}

pub fn country_fill_plan(pool: &Pool, members: &[PoolMember]) -> CountryFillPlan {
    if pool.preferred_countries.is_empty() {
        return CountryFillPlan::default();
    }
    let target = if pool.strict_country {
        pool.size
    } else {
        preferred_country_target(pool.size)
    };
    let preferred_live = members
        .iter()
        .filter(|member| {
            member.up && country_is_preferred(&member.country_code, &pool.preferred_countries)
        })
        .count();
    if pool.strict_country {
        return CountryFillPlan {
            preferred_deficit: target.saturating_sub(preferred_live),
            excess_nonpreferred: members
                .iter()
                .filter(|member| {
                    !country_is_preferred(&member.country_code, &pool.preferred_countries)
                })
                .map(|member| member.host.clone())
                .collect(),
        };
    }
    let nonpreferred_live = members
        .iter()
        .filter(|member| {
            member.up && !country_is_preferred(&member.country_code, &pool.preferred_countries)
        })
        .count();
    let allowed = pool.size.saturating_sub(target);
    let excess = nonpreferred_live.saturating_sub(allowed);
    let deficit = target.saturating_sub(preferred_live);
    CountryFillPlan {
        preferred_deficit: deficit,
        excess_nonpreferred: members
            .iter()
            .filter(|member| {
                member.up && !country_is_preferred(&member.country_code, &pool.preferred_countries)
            })
            .take(deficit.min(excess))
            .map(|member| member.host.clone())
            .collect(),
    }
}

pub fn pool_identity_to_id(identity: &str) -> Option<String> {
    let id = identity.strip_prefix(POOL_TAG_PREFIX)?;
    if id.is_empty() {
        None
    } else {
        Some(id.to_string())
    }
}

pub fn pool_state_path(dir: impl AsRef<Path>) -> PathBuf {
    dir.as_ref().join("pools.json")
}

/// Extracts the sequence from IDs such as `p12`. Invalid IDs and overflows
/// are treated as sequence zero.
pub fn parse_pool_seq(id: &str) -> u64 {
    let Some(digits) = id.strip_prefix('p') else {
        return 0;
    };
    if digits.is_empty() {
        return 0;
    }
    digits
        .bytes()
        .try_fold(0u64, |n, b| {
            if !b.is_ascii_digit() {
                return None;
            }
            n.checked_mul(10)?.checked_add(u64::from(b - b'0'))
        })
        .unwrap_or(0)
}

impl PoolStore {
    pub fn new() -> Self {
        Self {
            next: 1,
            pools: Vec::new(),
        }
    }

    pub fn get(&self, id: &str) -> Option<&Pool> {
        self.pools.iter().find(|pool| pool.id == id)
    }

    pub fn get_mut(&mut self, id: &str) -> Option<&mut Pool> {
        self.pools.iter_mut().find(|pool| pool.id == id)
    }

    /// Sorts by display name and then numeric pool sequence, without
    /// reordering the store itself.
    pub fn sorted(&self) -> Vec<&Pool> {
        let mut pools: Vec<&Pool> = self.pools.iter().collect();
        pools.sort_by(|a, b| {
            a.name
                .cmp(&b.name)
                .then_with(|| parse_pool_seq(&a.id).cmp(&parse_pool_seq(&b.id)))
        });
        pools
    }

    /// Applies an autofill member swap in memory. The caller persists the
    /// store only when `Ok(true)` is returned. An already-present new host is
    /// a successful no-op, matching the Go service.
    pub fn swap_member(&mut self, id: &str, old_host: &str, new_host: &str) -> Result<bool> {
        let pool = self
            .get_mut(id)
            .ok_or_else(|| anyhow!("出口组 {} 已不存在", id))?;
        if pool.hosts.iter().any(|host| host == new_host) {
            return Ok(false);
        }
        if !old_host.is_empty() {
            if let Some(index) = pool.hosts.iter().position(|host| host == old_host) {
                pool.hosts[index] = new_host.to_string();
                return Ok(true);
            }
        }
        pool.hosts.push(new_host.to_string());
        Ok(true)
    }

    pub fn save(&self, dir: impl AsRef<Path>) -> Result<()> {
        let path = pool_state_path(dir);
        let blob = serde_json::to_vec_pretty(self).context("序列化出口组存档失败")?;
        crate::util::atomic_write(&path, &blob, 0o600)
            .with_context(|| format!("保存 {} 失败", path.display()))
    }
}

// The existing public models use usize/u16. This wire mirror retains Go's
// zero-value behavior for missing/null fields and accepts negative integers
// so normalize can apply the same defaults and clamps as the Go loader.
#[derive(Default, Deserialize)]
#[serde(default)]
struct StoredCred {
    user: Option<String>,
    pass: Option<String>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct StoredPool {
    id: Option<String>,
    name: Option<String>,
    mode: Option<String>,
    hosts: Option<Vec<String>>,
    rr_step: Option<i64>,
    port: Option<i64>,
    cred: Option<StoredCred>,
    auto_fill: Option<bool>,
    size: Option<i64>,
    preferred_countries: Option<Vec<String>>,
    strict_country: Option<bool>,
    auto_strategy: Option<bool>,
    steady: Option<crate::steady_pick::SteadyConfig>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct StoredPoolStore {
    next: Option<i64>,
    pools: Option<Vec<StoredPool>>,
}

fn go_usize(value: Option<i64>) -> usize {
    usize::try_from(value.unwrap_or(0).max(0)).unwrap_or(usize::MAX)
}

fn go_u64(value: Option<i64>) -> u64 {
    u64::try_from(value.unwrap_or(0).max(0)).unwrap_or(u64::MAX)
}

fn go_port(value: Option<i64>) -> u16 {
    value.unwrap_or(0).clamp(0, i64::from(u16::MAX)) as u16
}

impl From<StoredPool> for Pool {
    fn from(stored: StoredPool) -> Self {
        let cred = stored.cred.unwrap_or_default();
        let mut pool = Pool {
            id: stored.id.unwrap_or_default(),
            name: stored.name.unwrap_or_default(),
            mode: stored.mode.unwrap_or_default(),
            hosts: stored.hosts.unwrap_or_default(),
            rr_step: go_usize(stored.rr_step),
            port: go_port(stored.port),
            cred: SocksCred {
                user: cred.user.unwrap_or_default(),
                pass: cred.pass.unwrap_or_default(),
            },
            auto_fill: stored.auto_fill.unwrap_or(false),
            size: go_usize(stored.size),
            preferred_countries: stored.preferred_countries.unwrap_or_default(),
            strict_country: stored.strict_country.unwrap_or(false),
            auto_strategy: stored.auto_strategy.unwrap_or(false),
            steady: stored.steady.unwrap_or_default(),
        };
        pool.normalize();
        pool
    }
}

pub fn load_pool_store(dir: impl AsRef<Path>) -> Result<PoolStore> {
    let path = pool_state_path(dir);
    let blob = match fs::read(&path) {
        Ok(blob) => blob,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(PoolStore::new()),
        Err(error) => return Err(error).with_context(|| format!("读取 {} 失败", path.display())),
    };
    let stored: Option<StoredPoolStore> =
        serde_json::from_slice(&blob).with_context(|| format!("解析 {} 失败", path.display()))?;
    let stored = stored.unwrap_or_default();
    let pools = stored.pools.unwrap_or_default();
    let mut store = PoolStore {
        next: go_u64(stored.next),
        pools: pools.into_iter().map(Pool::from).collect(),
    };
    let highest = store
        .pools
        .iter()
        .map(|pool| parse_pool_seq(&pool.id))
        .max()
        .unwrap_or(0);
    store.next = store.next.max(highest.saturating_add(1)).max(1);
    Ok(store)
}

/// A resolved runtime snapshot of one configured pool member.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PoolMember {
    pub host: String,
    pub namespace: String,
    pub slot: usize,
    pub country_code: String,
    pub exit_ip: String,
    pub up: bool,
    pub status: String,
    /// Zero means that no latency sample exists.
    pub latency: Duration,
    pub cooling: bool,
    /// 当前活跃连接数（选路时从隧道实时填充，不持久化）。
    pub connections: u64,
    /// 当前上下行合计速率（bit/s，选路时实时填充）。
    pub bps: u64,
    /// Envoy 式离群检测：当前是否处于驱逐期（选路时实时填充）。
    pub ejected: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PoolChoice {
    /// Priority order for sequential attempts, or the full race set when
    /// `concurrent` is true.
    pub order: Vec<PoolMember>,
    pub concurrent: bool,
}

/// Cross-connection selection state. The future listener/service should call
/// `pick` while holding its own lock; this type deliberately has no I/O.
#[derive(Clone, Debug)]
pub struct PoolPolicy {
    pub mode: String,
    pub step: usize,
    current: String,
    cursor: usize,
    balance_cursor: usize,
    affinity: HashMap<String, String>,
    affinity_order: Vec<String>,
}

impl PoolPolicy {
    pub fn new(mode: &str, step: usize) -> Self {
        Self {
            mode: mode.to_string(),
            step: if step < 1 { POOL_DEFAULT_RR_STEP } else { step },
            current: String::new(),
            cursor: 0,
            balance_cursor: 0,
            affinity: HashMap::new(),
            affinity_order: Vec::new(),
        }
    }

    pub fn pick(&mut self, target: &str, members: &[PoolMember]) -> PoolChoice {
        let mut available = Vec::with_capacity(members.len());
        let mut cold = Vec::with_capacity(members.len());
        for member in members {
            if !member.up {
                continue;
            }
            if member.cooling {
                cold.push(member.clone());
            } else {
                available.push(member.clone());
            }
        }
        if available.is_empty() {
            available = cold;
            cold = Vec::new();
        }
        if available.is_empty() {
            return PoolChoice::default();
        }

        let with_cold = |chosen: &str| {
            let mut order = put_first(&available, chosen);
            order.extend(cold.iter().cloned());
            order
        };
        let mode = canonical_pool_mode(&self.mode);

        if mode == Some(POOL_MODE_STABLE) || mode == Some(POOL_MODE_STEADY) {
            return PoolChoice::default();
        }
        if mode == Some(POOL_MODE_CONCURRENT) {
            return PoolChoice {
                order: available.clone(),
                concurrent: true,
            };
        }
        if mode == Some(POOL_MODE_OUTLIER) {
            // 未驱逐成员按延迟优先，驱逐成员垫底（全被驱逐时仍可用最轻的）。
            let mut healthy: Vec<PoolMember> = available
                .iter()
                .filter(|member| !member.ejected)
                .cloned()
                .collect();
            let mut parked: Vec<PoolMember> = available
                .iter()
                .filter(|member| member.ejected)
                .cloned()
                .collect();
            let by_latency = |a: &PoolMember, b: &PoolMember| {
                (a.latency.is_zero(), a.latency, a.host.as_str()).cmp(&(
                    b.latency.is_zero(),
                    b.latency,
                    b.host.as_str(),
                ))
            };
            healthy.sort_by(by_latency);
            parked.sort_by(by_latency);
            healthy.extend(parked);
            return PoolChoice {
                order: healthy,
                concurrent: false,
            };
        }
        if mode == Some(POOL_MODE_SINGLE) {
            if !self.current.is_empty() && member_of(&available, &self.current).is_some() {
                return PoolChoice {
                    order: with_cold(&self.current),
                    concurrent: false,
                };
            }
            self.current = available[0].host.clone();
            return PoolChoice {
                order: with_cold(&self.current),
                concurrent: false,
            };
        }

        if mode == Some(POOL_MODE_TOPRACE) {
            let mut ranked: Vec<PoolMember> = available.clone();
            ranked.sort_by_key(|member| throughput_key(member));
            ranked.truncate(POOL_TOPRACE_WIDTH);
            return PoolChoice {
                order: ranked,
                concurrent: true,
            };
        }

        if mode == Some(POOL_MODE_THROUGHPUT) {
            let mut ranked: Vec<PoolMember> = available.clone();
            ranked.sort_by_key(|member| throughput_key(member));
            let chosen = self.pick_throughput(target, &ranked);
            let mut order = put_first(&ranked, &chosen);
            order.extend(cold.iter().cloned());
            return PoolChoice {
                order,
                concurrent: false,
            };
        }

        if mode == Some(POOL_MODE_BALANCE) {
            let chosen = self.pick_balance(target, &available);
            return PoolChoice {
                order: with_cold(&chosen),
                concurrent: false,
            };
        }

        if let Some(host) = self.affinity.get(target).cloned() {
            if let Some(member) = member_of(&available, &host) {
                if self.still_sticky(member, &available) {
                    return PoolChoice {
                        order: with_cold(&host),
                        concurrent: false,
                    };
                }
            }
            self.affinity.remove(target);
        }

        let step = self.step;
        let index = (self.cursor / step) % available.len();
        let chosen = available[index].host.clone();
        self.cursor = self.cursor.wrapping_add(1);
        self.bind(target, &chosen);
        PoolChoice {
            order: with_cold(&chosen),
            concurrent: false,
        }
    }

    /// 带宽优先：同一目标钉住一条出口，只要它的实时速率没明显超过最空闲的那条就
    /// 继续用，避免因为一点波动换出口。
    fn pick_throughput(&mut self, target: &str, ranked: &[PoolMember]) -> String {
        let lightest = ranked.first().map(|member| member.bps).unwrap_or(0);
        if let Some(host) = self.affinity.get(target).cloned() {
            if let Some(member) = member_of(ranked, &host) {
                let limit = lightest
                    .saturating_mul(POOL_THROUGHPUT_STICKY_RATIO)
                    .saturating_add(POOL_THROUGHPUT_STICKY_FLOOR);
                if !member.ejected && member.bps <= limit {
                    return host;
                }
            }
            self.affinity.remove(target);
        }
        let chosen = ranked
            .first()
            .map(|member| member.host.clone())
            .unwrap_or_default();
        self.bind(target, &chosen);
        chosen
    }

    fn pick_balance(&mut self, target: &str, available: &[PoolMember]) -> String {
        let measured: Vec<&PoolMember> = available
            .iter()
            .filter(|member| !member.latency.is_zero())
            .collect();
        let unknown: Vec<&PoolMember> = available
            .iter()
            .filter(|member| member.latency.is_zero())
            .collect();
        if measured.is_empty() {
            // 全组都没有延迟样本：按负载选，别把新连接叠在同一个新出口上。
            let host = self.least_loaded(available.iter().collect());
            self.bind(target, &host);
            return host;
        }
        let best = measured.iter().map(|member| member.latency).min().unwrap();
        let limit = balance_band(best);
        let mut band: Vec<&PoolMember> = available
            .iter()
            .filter(|member| !member.latency.is_zero() && member.latency <= limit)
            .collect();
        if band.is_empty() {
            band = measured.clone();
        }
        // 饱和的出口让路；全饱和时退回按负载挑最轻的，保持 fail-open。
        let capped: Vec<&PoolMember> = band
            .iter()
            .copied()
            .filter(|member| member.connections < POOL_BALANCE_MEMBER_CAP)
            .collect();
        let candidates = if capped.is_empty() { band } else { capped };
        // 目标亲和：钉住的出口仍在候选且没有明显超载时保持不变。
        if let Some(host) = self.affinity.get(target).cloned() {
            if let Some(member) = candidates.iter().find(|member| member.host == host) {
                let lightest = candidates
                    .iter()
                    .filter(|other| other.host != host)
                    .map(|other| other.connections)
                    .min()
                    .unwrap_or(0);
                let sticky_limit = lightest
                    .saturating_mul(POOL_BALANCE_STICKY_RATIO)
                    .max(POOL_BALANCE_STICKY_MIN);
                if member.connections <= sticky_limit {
                    return host;
                }
            }
            self.affinity.remove(target);
            self.affinity_order.retain(|candidate| candidate != target);
        }
        // 未测成员抽样：每 N 次给一个新出口补测量的机会，其余流量走测得成员。
        if !unknown.is_empty() && self.balance_cursor % POOL_BALANCE_UNKNOWN_EVERY == 0 {
            let pick = (self.balance_cursor / POOL_BALANCE_UNKNOWN_EVERY) % unknown.len();
            let host = unknown[pick].host.clone();
            self.balance_cursor = self.balance_cursor.wrapping_add(1);
            self.bind(target, &host);
            return host;
        }
        let host = self.least_loaded(candidates);
        self.bind(target, &host);
        host
    }

    /// 在候选里挑负载最低的；负载打平时按延迟排序并用游标轮转，
    /// 避免短连接场景全部钉在同一个最快出口上。
    fn least_loaded<'a>(&mut self, candidates: Vec<&'a PoolMember>) -> String {
        let mut sorted = candidates;
        sorted.sort_by(|a, b| {
            (member_load(a), a.latency, a.host.as_str()).cmp(&(
                member_load(b),
                b.latency,
                b.host.as_str(),
            ))
        });
        let Some(first) = sorted.first() else {
            return String::new();
        };
        let min_load = member_load(first);
        let tied: Vec<&PoolMember> = sorted
            .into_iter()
            .filter(|member| member_load(member) == min_load)
            .collect();
        let index = self.balance_cursor % tied.len();
        self.balance_cursor = self.balance_cursor.wrapping_add(1);
        tied[index].host.clone()
    }

    fn still_sticky(&self, member: &PoolMember, available: &[PoolMember]) -> bool {
        if canonical_pool_mode(&self.mode) != Some(POOL_MODE_BALANCE) {
            return true;
        }
        if member.latency.is_zero() {
            return true;
        }
        let Some(best) = best_by_latency(available) else {
            return true;
        };
        if best.latency.is_zero() {
            return true;
        }
        member.latency.as_nanos()
            <= best
                .latency
                .as_nanos()
                .saturating_mul(u128::from(POOL_SWITCH_RATIO))
    }

    fn bind(&mut self, target: &str, host: &str) {
        if !self.affinity.contains_key(target) {
            if self.affinity.len() >= POOL_AFFINITY_MAX && !self.affinity_order.is_empty() {
                let oldest = self.affinity_order.remove(0);
                self.affinity.remove(&oldest);
            }
            self.affinity_order.push(target.to_string());
        }
        self.affinity.insert(target.to_string(), host.to_string());
    }

    pub fn forget_member(&mut self, host: &str) {
        self.affinity.retain(|_, bound| bound.as_str() != host);
        let affinity = &self.affinity;
        self.affinity_order
            .retain(|target| affinity.contains_key(target));
        if self.current == host {
            self.current.clear();
        }
    }

    /// Mirrors policy replacement on config edits: retain target affinity,
    /// but reset single-mode stickiness and the round-robin cursor.
    pub fn reconfigure(&mut self, mode: &str, step: usize) {
        self.mode = mode.to_string();
        self.step = if step < 1 { POOL_DEFAULT_RR_STEP } else { step };
        self.current.clear();
        self.cursor = 0;
        self.balance_cursor = 0;
    }

    pub fn affinity(&self) -> &HashMap<String, String> {
        &self.affinity
    }

    pub fn affinity_order(&self) -> &[String] {
        &self.affinity_order
    }

    pub fn current_host(&self) -> &str {
        &self.current
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum StablePhase {
    #[default]
    Idle,
    Active,
    Preflight,
    Observing,
    Rollback,
    Degraded,
}

impl StablePhase {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Active => "active",
            Self::Preflight => "preflight",
            Self::Observing => "observing",
            Self::Rollback => "rollback",
            Self::Degraded => "degraded",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StableHealth {
    Unknown,
    Healthy,
    Suspect,
    Failed,
}

#[derive(Clone, Debug)]
struct StableMemberHealth {
    health: StableHealth,
    successes: u32,
    failures: u32,
    latency: Duration,
    last_success: Option<Instant>,
    strong_verified_at: Option<Instant>,
    retry_at: Option<Instant>,
    udp_failures: u32,
    udp_skip_until: Option<Instant>,
    /// 实测吞吐 EWMA（kbps）；0 表示未知。`bw_measured` 表示收到过真实样本。
    throughput_kbps: u64,
    bw_seeded: bool,
    bw_measured: bool,
    bw_at: Option<Instant>,
}

impl Default for StableMemberHealth {
    fn default() -> Self {
        Self {
            health: StableHealth::Unknown,
            successes: 0,
            failures: 0,
            latency: Duration::ZERO,
            last_success: None,
            strong_verified_at: None,
            retry_at: None,
            udp_failures: 0,
            udp_skip_until: None,
            throughput_kbps: 0,
            bw_seeded: false,
            bw_measured: false,
            bw_at: None,
        }
    }
}

#[derive(Clone, Debug)]
struct StableTransition {
    from: String,
    to: String,
    started_at: Instant,
}

#[derive(Clone, Debug)]
pub struct StableLease {
    pub host: String,
    pub route_version: u64,
}

#[derive(Clone, Debug, Default)]
pub struct StableStatus {
    pub phase: String,
    pub active: String,
    pub ready: bool,
    pub standby: usize,
    pub preflight: String,
    pub switch_from: String,
    pub switch_to: String,
    pub rollback: bool,
}

#[derive(Clone, Debug, Default)]
pub struct StableState {
    active: Option<String>,
    previous: Option<String>,
    previous_until: Option<Instant>,
    phase: StablePhase,
    route_version: u64,
    leases: HashMap<String, usize>,
    inflight: HashSet<String>,
    transition: Option<StableTransition>,
    rollback_until: Option<Instant>,
    health: HashMap<String, StableMemberHealth>,
    affinity: HashMap<String, String>,
    affinity_order: VecDeque<String>,
    switched_at: Option<Instant>,
    bw_hits: u32,
}

fn stable_ewma(previous: Duration, sample: Duration) -> Duration {
    if previous.is_zero() {
        sample
    } else if sample >= previous {
        previous + (sample - previous) / 2
    } else {
        previous - (previous - sample) / 2
    }
}

impl StableState {
    fn member<'a>(&self, members: &'a [PoolMember], host: &str) -> Option<&'a PoolMember> {
        member_of(members, host)
    }

    fn usable(&self, members: &[PoolMember], host: &str) -> bool {
        self.member(members, host).is_some_and(|member| {
            member.up
                && !member.cooling
                && self
                    .health
                    .get(host)
                    .is_none_or(|health| health.health != StableHealth::Failed)
        })
    }

    fn eligible(&self, members: &[PoolMember], host: &str) -> bool {
        self.usable(members, host)
            && self.health.get(host).is_some_and(|health| {
                health.health == StableHealth::Healthy && health.successes >= POOL_STABLE_SUCCESSES
            })
    }

    pub fn reconcile(&mut self, members: &[PoolMember], now: Instant) {
        let hosts: HashSet<&str> = members.iter().map(|member| member.host.as_str()).collect();
        self.health.retain(|host, _| hosts.contains(host.as_str()));
        self.inflight.retain(|host| hosts.contains(host.as_str()));
        self.affinity
            .retain(|_, host| hosts.contains(host.as_str()));
        self.affinity_order
            .retain(|target| self.affinity.contains_key(target));
        if self
            .active
            .as_deref()
            .is_some_and(|host| !hosts.contains(host))
        {
            self.active = None;
            self.transition = None;
            self.rollback_until = None;
        }
        if self
            .previous
            .as_deref()
            .is_some_and(|host| !hosts.contains(host))
        {
            self.previous = None;
            self.previous_until = None;
        }
        if self
            .transition
            .as_ref()
            .is_some_and(|transition| !hosts.contains(transition.to.as_str()))
        {
            self.transition = None;
        }
        self.refresh_phase(members, now);
    }

    fn refresh_phase(&mut self, members: &[PoolMember], now: Instant) {
        if self.transition.is_some() {
            self.phase = StablePhase::Preflight;
            return;
        }
        if self.rollback_until.is_some_and(|until| now < until) {
            self.phase = if self.active.as_deref().is_some_and(|host| {
                self.health
                    .get(host)
                    .is_some_and(|health| health.health == StableHealth::Failed)
            }) {
                StablePhase::Rollback
            } else {
                StablePhase::Observing
            };
            return;
        }
        self.rollback_until = None;
        self.phase = if self
            .active
            .as_deref()
            .is_some_and(|host| self.usable(members, host))
        {
            StablePhase::Active
        } else {
            StablePhase::Degraded
        };
    }

    pub fn acquire_lease(&mut self, target: &str, members: &[PoolMember]) -> Option<StableLease> {
        let affinity = self.affinity.get(target).cloned();
        let host = affinity
            .filter(|host| self.usable(members, host))
            .or_else(|| self.active.clone())?;
        if !self.usable(members, &host) {
            return None;
        }
        *self.leases.entry(host.clone()).or_default() += 1;
        Some(StableLease {
            host,
            route_version: self.route_version,
        })
    }

    pub fn release_lease(&mut self, lease: &StableLease) {
        if let Some(count) = self.leases.get_mut(&lease.host) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                self.leases.remove(&lease.host);
            }
        }
    }

    /// 过载让路：active 连接数达到阈值时，把新目标临时租给最轻的合格备选。
    /// 只加租约与亲和，不改 active/route_version，切换语义不受影响。
    pub fn acquire_shed_lease(
        &mut self,
        target: &str,
        members: &[PoolMember],
        threshold: u64,
    ) -> Option<StableLease> {
        let active = self.active.clone()?;
        let active_load = member_of(members, &active)
            .map(|member| member.connections)
            .unwrap_or(0);
        if active_load < threshold {
            return None;
        }
        let mut candidates: Vec<&PoolMember> = members
            .iter()
            .filter(|member| member.host != active && self.eligible(members, &member.host))
            .collect();
        candidates.sort_by_key(|member| (member.connections, member.latency));
        let picked = candidates.first()?;
        if picked.connections.saturating_add(1) >= active_load {
            return None;
        }
        if !self.affinity.contains_key(target) {
            while self.affinity.len() >= POOL_AFFINITY_MAX {
                if let Some(oldest) = self.affinity_order.pop_front() {
                    self.affinity.remove(&oldest);
                } else {
                    break;
                }
            }
            self.affinity_order.push_back(target.to_string());
        }
        self.affinity
            .insert(target.to_string(), picked.host.clone());
        *self.leases.entry(picked.host.clone()).or_default() += 1;
        Some(StableLease {
            host: picked.host.clone(),
            route_version: self.route_version,
        })
    }

    pub fn pinned(&self, host: &str, now: Instant) -> bool {
        self.active.as_deref() == Some(host)
            || (self.previous.as_deref() == Some(host)
                && self.previous_until.is_some_and(|until| now < until))
            || self.leases.contains_key(host)
            || self
                .transition
                .as_ref()
                .is_some_and(|transition| transition.from == host || transition.to == host)
    }

    pub fn begin_probe(&mut self, host: &str, now: Instant) -> bool {
        if self.inflight.contains(host) {
            return false;
        }
        if self
            .health
            .get(host)
            .and_then(|health| health.retry_at)
            .is_some_and(|retry| now < retry)
        {
            return false;
        }
        self.inflight.insert(host.to_string());
        true
    }

    /// 只清掉在途标记，不动健康计数：用于「验证设施自身故障/身份变化」
    /// 这类不能归咎于出口的失败，避免把好出口误标坏。
    pub fn finish_probe_infra(&mut self, host: &str) {
        self.inflight.remove(host);
    }

    pub fn finish_probe(&mut self, host: &str, ok: bool, latency: Duration, now: Instant) {
        self.inflight.remove(host);
        let health = self.health.entry(host.to_string()).or_default();
        if ok {
            health.successes = health.successes.saturating_add(1);
            health.failures = 0;
            health.health = StableHealth::Healthy;
            health.last_success = Some(now);
            health.retry_at = None;
            health.latency = stable_ewma(health.latency, latency);
        } else {
            health.successes = 0;
            health.failures = health.failures.saturating_add(1);
            health.strong_verified_at = None;
            health.health = if health.failures >= POOL_STABLE_FAILURES {
                StableHealth::Failed
            } else {
                StableHealth::Suspect
            };
            let backoff =
                Duration::from_secs(5_u64.pow(health.failures.min(3))).min(Duration::from_secs(60));
            health.retry_at = Some(now + backoff);
        }
    }

    pub fn mark_verified(&mut self, host: &str, latency: Duration, now: Instant) {
        let health = self.health.entry(host.to_string()).or_default();
        health.health = StableHealth::Healthy;
        health.successes = health.successes.max(POOL_STABLE_SUCCESSES);
        health.failures = 0;
        health.last_success = Some(now);
        health.strong_verified_at = Some(now);
        health.retry_at = None;
        health.latency = latency;
    }

    /// 组内当前有没有正在服役的出口。没有时（首次或掉线恢复）
    /// 只需要轻预检通过即可晋升；强验证用来约束从可用出口切走的路径。
    pub fn has_active(&self) -> bool {
        self.active.is_some()
    }

    /// 初始晋升用的轻量确认：不刷新强验证时间戳，只累积连续成功次数。
    pub fn mark_light_verified(&mut self, host: &str, latency: Duration, now: Instant) {
        let health = self.health.entry(host.to_string()).or_default();
        health.health = StableHealth::Healthy;
        health.successes = health.successes.max(POOL_STABLE_SUCCESSES);
        health.failures = 0;
        health.last_success = Some(now);
        health.retry_at = None;
        health.latency = latency;
    }

    /// 该出口当前是否允许做 UDP 预检（进入降级重测窗口时只信 TCP）。
    pub fn udp_probe_allowed(&self, host: &str, now: Instant) -> bool {
        self.health
            .get(host)
            .is_none_or(|health| health.udp_skip_until.is_none_or(|until| now >= until))
    }

    /// 记录一次「TCP 通但 UDP 不通」；达到阈值后进入只信 TCP 的重测窗口。
    /// 返回本次是否刚触发降级。
    pub fn note_udp_failure(&mut self, host: &str, now: Instant) -> bool {
        let health = self.health.entry(host.to_string()).or_default();
        health.udp_failures = health.udp_failures.saturating_add(1);
        if health.udp_failures >= POOL_STABLE_UDP_DOWNGRADE {
            health.udp_failures = 0;
            health.udp_skip_until = Some(now + POOL_STABLE_UDP_RETEST);
            return true;
        }
        false
    }

    pub fn note_udp_success(&mut self, host: &str) {
        if let Some(health) = self.health.get_mut(host) {
            health.udp_failures = 0;
            health.udp_skip_until = None;
        }
    }

    /// 该出口是否到了下一轮带宽抽测时间（未知成员立即到期）。
    pub fn bw_due(&self, host: &str, now: Instant) -> bool {
        self.health.get(host).is_none_or(|health| {
            health
                .bw_at
                .is_none_or(|at| now.duration_since(at) >= POOL_STABLE_BW_INTERVAL)
        })
    }

    /// 用 VPN Gate 标称速度做先验（只是占位，首个实测样本会覆盖）。
    pub fn seed_bw(&mut self, host: &str, kbps: u64) {
        if kbps == 0 {
            return;
        }
        let health = self.health.entry(host.to_string()).or_default();
        if health.throughput_kbps == 0 && !health.bw_seeded {
            health.throughput_kbps = kbps;
            health.bw_seeded = true;
        }
    }

    /// 记录一轮实测吞吐（kbps）。首个实测覆盖先验，之后做 EWMA。
    pub fn note_bw(&mut self, host: &str, kbps: u64, now: Instant) {
        if kbps == 0 {
            return;
        }
        let health = self.health.entry(host.to_string()).or_default();
        if !health.bw_measured {
            health.throughput_kbps = kbps;
        } else {
            let previous = health.throughput_kbps as f64;
            let sample = kbps as f64;
            let next = previous + POOL_STABLE_BW_EWMA * (sample - previous);
            health.throughput_kbps = next.max(0.0) as u64;
        }
        health.bw_seeded = true;
        health.bw_measured = true;
        health.bw_at = Some(now);
    }

    /// 带宽卡顿识别：active 吞吐连续明显低于最优备选时，返回切换目标。
    pub fn stutter_candidate(&mut self, members: &[PoolMember], now: Instant) -> Option<String> {
        if self.active.is_none() || !matches!(self.phase, StablePhase::Active) {
            self.bw_hits = 0;
            return None;
        }
        if self
            .switched_at
            .is_some_and(|at| now.duration_since(at) < POOL_STABLE_BW_COOLDOWN)
        {
            return None;
        }
        let active = self.active.clone().unwrap_or_default();
        let Some(active_health) = self.health.get(&active) else {
            self.bw_hits = 0;
            return None;
        };
        if active_health.health != StableHealth::Healthy {
            self.bw_hits = 0;
            return None;
        }
        let active_bw = active_health.throughput_kbps;
        if active_bw == 0 {
            self.bw_hits = 0;
            return None;
        }
        let best = members
            .iter()
            .filter(|member| member.host != active && self.eligible(members, &member.host))
            .filter_map(|member| {
                self.health
                    .get(&member.host)
                    .map(|health| (member.host.clone(), health.throughput_kbps, health.latency))
            })
            .filter(|(_, kbps, latency)| *kbps > 0 && *latency <= POOL_STABLE_LATENCY_TOLERANCE)
            .max_by(|a, b| a.1.cmp(&b.1).then_with(|| b.2.cmp(&a.2)));
        let Some((host, best_bw, _)) = best else {
            self.bw_hits = 0;
            return None;
        };
        let ratio_bad = best_bw as f64 >= active_bw as f64 * POOL_STABLE_BW_SWITCH_RATIO;
        let gain_bad = best_bw.saturating_sub(active_bw) >= POOL_STABLE_BW_MIN_GAIN_KBPS;
        if ratio_bad && gain_bad {
            self.bw_hits = self.bw_hits.saturating_add(1);
            if self.bw_hits >= POOL_STABLE_BW_SUSTAIN {
                self.bw_hits = 0;
                return Some(host);
            }
        } else {
            self.bw_hits = 0;
        }
        None
    }

    pub fn active_host(&self) -> String {
        self.active.clone().unwrap_or_default()
    }

    pub fn strong_fresh(&self, host: &str, now: Instant) -> bool {
        self.health
            .get(host)
            .and_then(|health| health.strong_verified_at)
            .is_some_and(|verified| now.duration_since(verified) < POOL_STABLE_STRONG_FRESH)
    }

    pub fn strong_due(&self, host: &str, now: Instant) -> bool {
        self.health.get(host).is_some_and(|health| {
            health.health == StableHealth::Healthy
                && health.successes >= POOL_STABLE_SUCCESSES
                && health
                    .strong_verified_at
                    .is_none_or(|verified| now.duration_since(verified) >= POOL_STABLE_STRONG_RETRY)
        })
    }

    pub fn note_dial_success(&mut self, target: &str, host: &str, latency: Duration, now: Instant) {
        if self.active.as_deref() != Some(host) && !self.leases.contains_key(host) {
            return;
        }
        if !self.affinity.contains_key(target) {
            // LRU 逐条淘汰，别整表清空造成所有目标同时重新选路。
            while self.affinity.len() >= POOL_AFFINITY_MAX {
                if let Some(oldest) = self.affinity_order.pop_front() {
                    self.affinity.remove(&oldest);
                } else {
                    break;
                }
            }
            self.affinity_order.push_back(target.to_string());
        }
        self.affinity.insert(target.to_string(), host.to_string());
        let health = self.health.entry(host.to_string()).or_default();
        health.health = StableHealth::Healthy;
        health.successes = health.successes.max(POOL_STABLE_SUCCESSES);
        health.failures = 0;
        health.last_success = Some(now);
        health.retry_at = None;
        health.latency = stable_ewma(health.latency, latency);
    }

    pub fn note_dial_failure(&mut self, host: &str, path_failure: bool, now: Instant) {
        if (self.active.as_deref() != Some(host) && !self.leases.contains_key(host))
            || !path_failure
        {
            return;
        }
        let health = self.health.entry(host.to_string()).or_default();
        health.successes = 0;
        health.failures = health.failures.saturating_add(1);
        health.strong_verified_at = None;
        self.affinity.retain(|_, bound| bound != host);
        health.health = if health.failures >= POOL_STABLE_FAILURES {
            StableHealth::Failed
        } else {
            StableHealth::Suspect
        };
    }

    pub fn candidate(&self, members: &[PoolMember], verified_only: bool) -> Option<String> {
        let active = self.active.as_deref();
        let mut candidates: Vec<_> = members
            .iter()
            .filter(|member| {
                member.up
                    && !member.cooling
                    && Some(member.host.as_str()) != active
                    && !self.inflight.contains(&member.host)
                    && (!verified_only || self.eligible(members, &member.host))
            })
            .cloned()
            .collect();
        candidates.sort_by(|a, b| {
            let a_health = self.health.get(&a.host).map(|health| health.latency);
            let b_health = self.health.get(&b.host).map(|health| health.latency);
            a_health
                .unwrap_or(Duration::ZERO)
                .cmp(&b_health.unwrap_or(Duration::ZERO))
                .then_with(|| a.host.cmp(&b.host))
        });
        candidates.into_iter().next().map(|member| member.host)
    }

    pub fn begin_transition(&mut self, candidate: String, now: Instant) -> bool {
        if self.transition.is_some() {
            return false;
        }
        let from = self.active.clone().unwrap_or_default();
        self.transition = Some(StableTransition {
            from,
            to: candidate,
            started_at: now,
        });
        self.phase = StablePhase::Preflight;
        true
    }

    pub fn abort_transition(&mut self, members: &[PoolMember], now: Instant) {
        self.transition = None;
        self.refresh_phase(members, now);
    }

    pub fn commit(&mut self, candidate: &str, members: &[PoolMember], now: Instant) -> bool {
        if !self
            .transition
            .as_ref()
            .is_some_and(|transition| transition.to == candidate)
            || !self.eligible(members, candidate)
        {
            return false;
        }
        self.previous = self.active.take();
        self.previous_until = Some(now + POOL_STABLE_PREVIOUS_PIN);
        self.active = Some(candidate.to_string());
        self.route_version = self.route_version.saturating_add(1);
        self.transition = None;
        self.rollback_until = Some(now + POOL_STABLE_OBSERVE);
        self.phase = StablePhase::Observing;
        self.switched_at = Some(now);
        self.bw_hits = 0;
        true
    }

    pub fn promote_verified(&mut self, host: &str, members: &[PoolMember], now: Instant) -> bool {
        if self.active.is_some() || self.transition.is_some() || !self.eligible(members, host) {
            return false;
        }
        // 没有 active 时不要求强验证：此时组内本来就没有可用出口，
        // 再拿强预检卡晋升只会让稳定模式永远取不到出口。
        // 从可用出口切走的路径在 stable_dial 里仍然强制强验证。
        if !self.begin_transition(host.to_string(), now) {
            return false;
        }
        if self.commit(host, members, now) {
            return true;
        }
        self.abort_transition(members, now);
        false
    }

    pub fn rollback(&mut self, members: &[PoolMember], now: Instant) -> bool {
        if !matches!(self.phase, StablePhase::Observing | StablePhase::Rollback) {
            return false;
        }
        let Some(previous) = self.previous.clone() else {
            return false;
        };
        if !self.usable(members, &previous) {
            return false;
        }
        self.previous = self.active.take();
        self.previous_until = Some(now + POOL_STABLE_PREVIOUS_PIN);
        self.active = Some(previous);
        self.route_version = self.route_version.saturating_add(1);
        self.rollback_until = Some(now + POOL_STABLE_OBSERVE);
        self.phase = StablePhase::Observing;
        self.switched_at = Some(now);
        self.bw_hits = 0;
        true
    }

    pub fn probe_due(&self, host: &str, now: Instant) -> bool {
        if self.inflight.contains(host) {
            return false;
        }
        let Some(health) = self.health.get(host) else {
            return true;
        };
        if health.retry_at.is_some_and(|retry| now >= retry) {
            return true;
        }
        // Active 的样本决定切换判据，永远保持高频探测。
        if self.active.as_deref() == Some(host) {
            return health
                .last_success
                .is_none_or(|last| now.duration_since(last) >= POOL_STABLE_PROBE_INTERVAL);
        }
        // 分层节奏：强验证仍新鲜的健康备选降频，未知/可疑成员保持高频。
        let interval = if health.health == StableHealth::Healthy
            && health
                .strong_verified_at
                .is_some_and(|verified| now.duration_since(verified) < POOL_STABLE_STRONG_RETRY)
        {
            POOL_STABLE_PROBE_RELAXED
        } else {
            POOL_STABLE_PROBE_INTERVAL
        };
        health
            .last_success
            .is_none_or(|last| now.duration_since(last) >= interval)
    }

    pub fn status(&self, members: &[PoolMember], now: Instant) -> StableStatus {
        let mut status = StableStatus {
            phase: self.phase.as_str().into(),
            active: self.active.clone().unwrap_or_default(),
            ready: self
                .active
                .as_deref()
                .is_some_and(|host| self.usable(members, host)),
            standby: members
                .iter()
                .filter(|member| member.up && Some(member.host.as_str()) != self.active.as_deref())
                .count(),
            rollback: matches!(self.phase, StablePhase::Observing | StablePhase::Rollback)
                && self.rollback_until.is_some_and(|until| now < until),
            ..StableStatus::default()
        };
        if let Some(transition) = &self.transition {
            status.preflight = transition.to.clone();
            status.switch_from = transition.from.clone();
            status.switch_to = transition.to.clone();
        }
        status
    }

    pub fn role(&self, host: &str) -> &'static str {
        if self
            .transition
            .as_ref()
            .is_some_and(|transition| transition.to == host)
        {
            "preflight"
        } else if self.active.as_deref() == Some(host) {
            "active"
        } else {
            "standby"
        }
    }

    pub fn reset(&mut self) {
        let leases = std::mem::take(&mut self.leases);
        *self = Self::default();
        self.leases = leases;
    }
}

pub fn member_of<'a>(members: &'a [PoolMember], host: &str) -> Option<&'a PoolMember> {
    members.iter().find(|member| member.host == host)
}

pub fn put_first(members: &[PoolMember], host: &str) -> Vec<PoolMember> {
    let mut out = Vec::with_capacity(members.len());
    if let Some(member) = member_of(members, host) {
        out.push(member.clone());
    }
    out.extend(members.iter().filter(|member| member.host != host).cloned());
    out
}

/// 选路负载分数：连接数为主、带宽为辅；1 条连接约等于 2 Mbps。
pub fn member_load(member: &PoolMember) -> u128 {
    u128::from(member.connections) * 2_000_000 + u128::from(member.bps)
}

/// 负载均衡延迟带：随最优延迟放宽，但收敛在 [最优+30ms, 最优+100ms]。
pub fn balance_band(best: Duration) -> Duration {
    let scaled = best + best / 2;
    scaled.clamp(
        best.saturating_add(POOL_BALANCE_BAND_MIN),
        best.saturating_add(POOL_BALANCE_BAND_MAX),
    )
}

/// 竞速起步顺序：有样本的按延迟升序在前，无样本的保持原顺序垫底。
/// `fallback` 用于给没有目标级样本的成员补全局延迟。
pub fn order_race_members<F>(members: Vec<PoolMember>, fallback: F) -> Vec<PoolMember>
where
    F: Fn(&str) -> Duration,
{
    let mut keyed: Vec<(PoolMember, Duration)> = members
        .into_iter()
        .map(|member| {
            let latency = if member.latency.is_zero() {
                fallback(&member.host)
            } else {
                member.latency
            };
            (member, latency)
        })
        .collect();
    keyed.sort_by_key(|(_, latency)| (latency.is_zero(), *latency));
    keyed.into_iter().map(|(member, _)| member).collect()
}

/// Unknown (zero) samples sort before measured samples; measured samples sort
/// by latency. Equal samples retain their input order.
pub fn best_by_latency(members: &[PoolMember]) -> Option<PoolMember> {
    let mut sorted = members.to_vec();
    sorted.sort_by(|a, b| match (a.latency.is_zero(), b.latency.is_zero()) {
        (true, false) => std::cmp::Ordering::Less,
        (false, true) => std::cmp::Ordering::Greater,
        _ => a.latency.cmp(&b.latency),
    });
    sorted.into_iter().next()
}

/// Performs the host-only parsing done by Go's net.SplitHostPort, without DNS
/// resolution or numeric-port validation.
pub fn target_key(addr: &str) -> String {
    if let Some(rest) = addr.strip_prefix('[') {
        let Some(end) = rest.find(']') else {
            return addr.to_string();
        };
        let after = &rest[end + 1..];
        if after.starts_with(':') && !after[1..].contains(':') {
            return rest[..end].to_string();
        }
        return addr.to_string();
    }

    match addr.rsplit_once(':') {
        Some((host, port)) if !host.contains(':') && !port.contains(':') => host.to_string(),
        _ => addr.to_string(),
    }
}

pub fn ewma_latency(previous: Duration, sample: Duration) -> Duration {
    if previous.is_zero() {
        return sample;
    }
    let nanos = POOL_EWMA_ALPHA * sample.as_nanos() as f64
        + (1.0 - POOL_EWMA_ALPHA) * previous.as_nanos() as f64;
    Duration::from_nanos(nanos as u64)
}

/// The Go implementation shifts the base by the failure count, so the first
/// failure cools for 20 seconds; the result is capped at three minutes.
pub fn cooldown_for_failures(failures: u32) -> Duration {
    let multiplier = 1u32 << failures.min(5);
    POOL_COOL_BASE.saturating_mul(multiplier).min(POOL_COOL_MAX)
}

#[derive(Clone, Debug, Default)]
pub struct MemberStat {
    pub latency: Duration,
    pub failures: u32,
    pub cooling_until: Option<DateTime<Utc>>,
    pub probed_at: Option<DateTime<Utc>>,
}

impl MemberStat {
    pub fn note_ok(&mut self, sample: Duration, now: DateTime<Utc>) {
        self.latency = ewma_latency(self.latency, sample);
        self.failures = self.failures.saturating_sub(1);
        self.cooling_until = None;
        self.probed_at = Some(now);
    }

    pub fn note_fail(&mut self, now: DateTime<Utc>) {
        self.failures = self.failures.saturating_add(1);
        self.cooling_until =
            Some(now + ChronoDuration::from_std(cooldown_for_failures(self.failures)).unwrap());
    }

    pub fn is_cooling(&self, now: DateTime<Utc>) -> bool {
        self.failures > 0 && self.cooling_until.is_some_and(|until| now < until)
    }

    pub fn is_stale(&self, now: DateTime<Utc>) -> bool {
        self.latency.is_zero()
            || self.probed_at.is_none_or(|probed| {
                now.signed_duration_since(probed)
                    > ChronoDuration::from_std(POOL_PROBE_STALE).unwrap()
            })
    }
}

/// Pure per-pool runtime state. Network dialing, probing, and locking remain
/// the responsibility of the later listener/service integration.
#[derive(Clone, Debug)]
pub struct PoolRuntimeState {
    pub policy: PoolPolicy,
    pub stats: HashMap<String, MemberStat>,
    pub stable: StableState,
    pub steady: crate::steady_pick::SteadyPick,
    target_stats: HashMap<(String, String), Duration>,
    outlier: HashMap<String, OutlierHealth>,
}

/// Envoy 式离群检测的成员健康：窗口成功率 + 连续失败 + 指数退避驱逐。
#[derive(Clone, Debug, Default)]
pub struct OutlierHealth {
    outcomes: VecDeque<bool>,
    consecutive_failures: u32,
    consecutive_successes: u32,
    times_ejected: u32,
    ejected_until: Option<DateTime<Utc>>,
}

impl OutlierHealth {
    fn push_outcome(&mut self, ok: bool) {
        if self.outcomes.len() >= POOL_OUTLIER_WINDOW {
            self.outcomes.pop_front();
        }
        self.outcomes.push_back(ok);
    }

    fn success_rate_bad(&self) -> bool {
        if self.outcomes.len() < POOL_OUTLIER_MIN_SAMPLES {
            return false;
        }
        let successes = self.outcomes.iter().filter(|ok| **ok).count();
        (successes as f64) < self.outcomes.len() as f64 * POOL_OUTLIER_SR_MIN
    }

    fn eject(&mut self, now: DateTime<Utc>) {
        self.times_ejected = self.times_ejected.saturating_add(1);
        let factor = 1_u32 << self.times_ejected.saturating_sub(1).min(4);
        let duration = POOL_OUTLIER_BASE_EJECT
            .saturating_mul(factor)
            .min(POOL_OUTLIER_MAX_EJECT);
        self.ejected_until = Some(now + ChronoDuration::from_std(duration).unwrap());
        self.consecutive_failures = 0;
        self.outcomes.clear();
    }

    fn record_ok(&mut self, now: DateTime<Utc>) {
        self.consecutive_failures = 0;
        self.consecutive_successes = self.consecutive_successes.saturating_add(1);
        if self.consecutive_successes >= POOL_OUTLIER_DECAY_SUCCESSES {
            // 持续健康一段时间后，下一次驱逐的退避减半恢复。
            self.times_ejected = self.times_ejected.saturating_sub(1);
            self.consecutive_successes = 0;
        }
        self.push_outcome(true);
        let _ = now;
    }

    fn record_fail(&mut self, now: DateTime<Utc>) {
        self.consecutive_successes = 0;
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        self.push_outcome(false);
        if self.consecutive_failures >= POOL_OUTLIER_CONSECUTIVE || self.success_rate_bad() {
            self.eject(now);
        }
    }

    fn is_ejected(&self, now: DateTime<Utc>) -> bool {
        self.ejected_until.is_some_and(|until| now < until)
    }
}

impl PoolRuntimeState {
    pub fn new(mode: &str, step: usize) -> Self {
        Self::with_steady(mode, step, crate::steady_pick::SteadyConfig::default())
    }

    pub fn with_steady(mode: &str, step: usize, steady: crate::steady_pick::SteadyConfig) -> Self {
        Self {
            policy: PoolPolicy::new(mode, step),
            stats: HashMap::new(),
            stable: StableState::default(),
            steady: crate::steady_pick::SteadyPick::new(steady),
            target_stats: HashMap::new(),
            outlier: HashMap::new(),
        }
    }

    pub fn set_steady_config(&mut self, config: crate::steady_pick::SteadyConfig) {
        self.steady.reconfigure(config);
    }

    pub fn reconfigure(&mut self, mode: &str, step: usize) {
        let entering_stable = mode == POOL_MODE_STABLE && self.policy.mode != POOL_MODE_STABLE;
        let entering_steady = mode == POOL_MODE_STEADY && self.policy.mode != POOL_MODE_STEADY;
        self.policy.reconfigure(mode, step);
        if mode != POOL_MODE_STABLE || entering_stable {
            self.stable.reset();
        }
        if entering_steady {
            let config = self.steady.config().clone();
            self.steady = crate::steady_pick::SteadyPick::new(config);
        }
    }

    pub fn note_success(&mut self, host: &str, sample: Duration, now: DateTime<Utc>) {
        self.stats
            .entry(host.to_string())
            .or_default()
            .note_ok(sample, now);
        self.outlier
            .entry(host.to_string())
            .or_default()
            .record_ok(now);
        if canonical_pool_mode(&self.policy.mode) == Some(POOL_MODE_STEADY) {
            let rtt_ms = sample.as_secs_f64() * 1000.0;
            self.steady.observe(
                host,
                crate::steady_pick::SteadySample::success(rtt_ms),
                std::time::Instant::now(),
            );
        }
    }

    pub fn note_target_success(
        &mut self,
        target: &str,
        host: &str,
        sample: Duration,
        now: DateTime<Utc>,
    ) {
        self.note_success(host, sample, now);
        if self.target_stats.len() >= POOL_TARGET_STATS_MAX {
            self.target_stats.clear();
        }
        let key = (target.to_string(), host.to_string());
        let previous = self.target_stats.get(&key).copied().unwrap_or_default();
        self.target_stats
            .insert(key, ewma_latency(previous, sample));
    }

    pub fn apply_target_state(&self, target: &str, members: &mut [PoolMember]) {
        for member in members {
            if let Some(latency) = self
                .target_stats
                .get(&(target.to_string(), member.host.clone()))
            {
                member.latency = *latency;
            }
        }
    }

    pub fn note_failure(&mut self, host: &str, now: DateTime<Utc>) {
        self.note_failure_timed(host, true, now);
    }

    pub fn note_failure_timed(&mut self, host: &str, timeout: bool, now: DateTime<Utc>) {
        self.stats
            .entry(host.to_string())
            .or_default()
            .note_fail(now);
        self.outlier
            .entry(host.to_string())
            .or_default()
            .record_fail(now);
        if canonical_pool_mode(&self.policy.mode) == Some(POOL_MODE_STEADY) {
            self.steady.observe(
                host,
                crate::steady_pick::SteadySample::failure(timeout),
                std::time::Instant::now(),
            );
        }
        self.target_stats.retain(|(_, tracked), _| tracked != host);
        self.policy.forget_member(host);
    }

    /// SteadyPick 的选择结果转成出口组标准返回：首选优先，其余按分数顺延。
    pub fn steady_pick(&mut self, members: &[PoolMember]) -> PoolChoice {
        let choice = self.steady.pick(members, std::time::Instant::now());
        let order = choice
            .order
            .iter()
            .filter_map(|host| member_of(members, host))
            .cloned()
            .collect();
        PoolChoice {
            order,
            concurrent: false,
        }
    }

    pub fn steady_dispatch(&mut self, host: &str) {
        self.steady.on_dispatch(host);
    }

    pub fn apply_state(&self, members: &mut [PoolMember], now: DateTime<Utc>) {
        for member in members.iter_mut() {
            if let Some(stat) = self.stats.get(&member.host) {
                member.latency = stat.latency;
                member.cooling = stat.is_cooling(now);
            } else {
                member.latency = Duration::ZERO;
                member.cooling = false;
            }
        }
        // Envoy 式驱逐状态：上限裁剪 + panic 全放。
        let total = members.len();
        if total == 0 {
            return;
        }
        let mut ejected: Vec<(String, DateTime<Utc>)> = members
            .iter()
            .filter_map(|member| {
                self.outlier
                    .get(&member.host)
                    .and_then(|health| health.ejected_until)
                    .filter(|until| *until > now)
                    .map(|until| (member.host.clone(), until))
            })
            .collect();
        let healthy = total.saturating_sub(ejected.len());
        let panic = (healthy as u64) * 100 < (total as u64) * POOL_OUTLIER_PANIC_PERCENT;
        if panic {
            for member in members.iter_mut() {
                member.ejected = false;
            }
            return;
        }
        let max_eject = ((total as u64) * POOL_OUTLIER_MAX_EJECT_PERCENT / 100) as usize;
        // 超出上限时保留惩罚最重的（剩余驱逐时间最长的）。
        ejected.sort_by(|a, b| b.1.cmp(&a.1));
        let allowed: HashSet<String> = ejected
            .into_iter()
            .take(max_eject)
            .map(|(host, _)| host)
            .collect();
        for member in members.iter_mut() {
            member.ejected = allowed.contains(&member.host);
        }
    }

    pub fn needs_probe(&self, mode: &str, member: &PoolMember, now: DateTime<Utc>) -> bool {
        if !matches!(
            canonical_pool_mode(mode),
            Some(POOL_MODE_SINGLE)
                | Some(POOL_MODE_ROUND_ROBIN)
                | Some(POOL_MODE_BALANCE)
                | Some(POOL_MODE_STABLE)
                | Some(POOL_MODE_OUTLIER)
                | Some(POOL_MODE_STEADY)
        ) || !member.up
            || member.namespace.is_empty()
        {
            return false;
        }
        self.stats
            .get(&member.host)
            .is_none_or(|stat| stat.is_stale(now))
    }

    pub fn stable_probe_due(&self, member: &PoolMember, now: Instant) -> bool {
        self.policy.mode == POOL_MODE_STABLE
            && member.up
            && !member.namespace.is_empty()
            && self.stable.probe_due(&member.host, now)
    }
}

pub fn pool_member_view(member: &PoolMember, aead: bool, stable_role: &str) -> PoolMemberView {
    let latency_ms = u64::try_from(member.latency.as_millis())
        .unwrap_or(i64::MAX as u64)
        .min(i64::MAX as u64) as i64;
    PoolMemberView {
        host: member.host.clone(),
        slot: member.slot,
        status: if member.status.is_empty() {
            "missing".to_string()
        } else {
            member.status.clone()
        },
        exit_ip: member.exit_ip.clone(),
        latency_ms,
        cooling: member.cooling,
        aead,
        stable_role: stable_role.to_string(),
    }
}

/// Projects a pool and resolved member snapshots into the existing UI model.
/// Panel inbounds can be attached to the returned view by the integration.
pub fn auto_pool_mode(pool: &Pool, members: &[PoolMember], current: &str) -> &'static str {
    if pool.mode == POOL_MODE_STABLE || pool.mode == POOL_MODE_OUTLIER {
        return canonical_pool_mode(&pool.mode).unwrap_or(POOL_MODE_SINGLE);
    }
    if pool.mode == POOL_MODE_STEADY {
        return POOL_MODE_STEADY;
    }
    if !pool.auto_strategy {
        return canonical_pool_mode(&pool.mode).unwrap_or(POOL_MODE_SINGLE);
    }
    let up: Vec<_> = members.iter().filter(|member| member.up).collect();
    if up.len() <= 1 {
        return POOL_MODE_SINGLE;
    }
    let measured: Vec<_> = up
        .iter()
        .filter_map(|member| (!member.latency.is_zero()).then_some(member.latency))
        .collect();
    let unknown = 1.0 - measured.len() as f64 / up.len() as f64;
    let spread = if measured.is_empty() {
        1.0
    } else {
        let best = measured.iter().min().copied().unwrap_or_default();
        let worst = measured.iter().max().copied().unwrap_or_default();
        ((worst.saturating_sub(best)).as_millis() as f64 / 300.0).clamp(0.0, 1.0)
    };
    let cooling = up.iter().filter(|member| member.cooling).count() as f64 / up.len() as f64;
    let current = canonical_pool_mode(current).unwrap_or(POOL_MODE_SINGLE);
    let mut scores = [
        (POOL_MODE_SINGLE, 0.35 - spread * 0.2 - cooling * 0.3),
        (
            POOL_MODE_ROUND_ROBIN,
            0.45 + (1.0 - spread) * 0.35 - cooling * 0.4 - unknown * 0.1,
        ),
        (
            POOL_MODE_BALANCE,
            0.45 + spread * 0.35 - cooling * 0.25 - unknown * 0.05,
        ),
        (
            POOL_MODE_CONCURRENT,
            0.25 + cooling * 0.65 + spread * 0.2 + unknown * 0.1,
        ),
    ];
    for (mode, score) in &mut scores {
        if *mode == current {
            *score += 0.12;
        }
    }
    scores
        .into_iter()
        .max_by(|a, b| a.1.total_cmp(&b.1))
        .map(|(mode, _)| mode)
        .unwrap_or(POOL_MODE_SINGLE)
}

pub fn pool_view(
    pool: &Pool,
    members: &[PoolMember],
    running: bool,
    fill_note: Option<&str>,
    aead_hosts: &HashSet<String>,
    effective_mode: &str,
    stable: Option<&StableState>,
) -> PoolView {
    let ui_mode = match canonical_pool_mode(effective_mode) {
        Some(POOL_MODE_BALANCE) => POOL_MODE_LATENCY,
        Some(POOL_MODE_CONCURRENT) => POOL_MODE_RACE,
        _ => effective_mode,
    };
    let stable_status = stable
        .map(|state| state.status(members, Instant::now()))
        .unwrap_or_default();
    let up = members
        .iter()
        .filter(|member| {
            member.up
                && (!pool.strict_country
                    || country_is_preferred(&member.country_code, &pool.preferred_countries))
        })
        .count();
    let ready = running
        && if pool.mode == POOL_MODE_STABLE {
            stable_status.ready
        } else {
            up > 0
        };
    PoolView {
        id: pool.id.clone(),
        identity: pool.identity(),
        name: pool.name.clone(),
        mode: pool.mode.clone(),
        effective_mode: ui_mode.to_string(),
        mode_label: models::pool_mode_label(ui_mode).to_string(),
        mode_desc: models::pool_mode_desc(ui_mode).to_string(),
        rr_step: pool.rr_step,
        port: pool.port,
        running,
        ready,
        up,
        total: members.len(),
        socks_user: pool.cred.user.clone(),
        socks_pass: pool.cred.pass.clone(),
        cred: pool.cred.clone(),
        members: members
            .iter()
            .map(|member| {
                let role = stable.map(|state| state.role(&member.host)).unwrap_or("");
                pool_member_view(member, aead_hosts.contains(&member.host), role)
            })
            .collect(),
        inbounds: Vec::new(),
        auto_fill: pool.auto_fill,
        size: pool.size,
        preferred_countries: pool.preferred_countries.clone(),
        strict_country: pool.strict_country,
        fill_note: fill_note.unwrap_or("").to_string(),
        stable_phase: stable_status.phase,
        stable_active: stable_status.active,
        stable_standby: stable_status.standby,
        stable_preflight: stable_status.preflight,
        stable_switch_from: stable_status.switch_from,
        stable_switch_to: stable_status.switch_to,
        stable_rollback: stable_status.rollback,
        steady: pool.steady.clone(),
    }
}

fn elapsed_at_least(start: DateTime<Utc>, now: DateTime<Utc>, after: Duration) -> bool {
    now.signed_duration_since(start)
        .to_std()
        .is_ok_and(|elapsed| elapsed >= after)
}

/// Classifies members and updates the per-group first-failure ledger in place.
/// `gone` retains configured member order so replacements stay in place.
pub fn pool_gone_hosts(
    members: &[PoolMember],
    first_dead: &mut HashMap<String, DateTime<Utc>>,
    after: Duration,
    now: DateTime<Utc>,
) -> (usize, Vec<String>) {
    let mut live = 0;
    let mut gone = Vec::new();
    for member in members {
        if member.up {
            first_dead.remove(&member.host);
            live += 1;
            continue;
        }
        if member.namespace.is_empty() || member.status == "failed" || member.status == "stopped" {
            gone.push(member.host.clone());
            first_dead.remove(&member.host);
            continue;
        }
        match first_dead.get(&member.host).copied() {
            Some(first) if elapsed_at_least(first, now, after) => gone.push(member.host.clone()),
            Some(_) => {}
            None => {
                first_dead.insert(member.host.clone(), now);
            }
        }
    }
    (live, gone)
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PoolFillCand {
    pub host: String,
    pub country_code: String,
    pub online: bool,
    pub shared: bool,
}

/// Prefers online spares, then online members shared with other pools.
pub fn pool_reuse_pick(candidates: &[PoolFillCand], need: usize) -> Vec<String> {
    if need == 0 {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(need.min(candidates.len()));
    for want_spare in [true, false] {
        for candidate in candidates {
            if out.len() >= need {
                return out;
            }
            if candidate.online && candidate.shared != want_spare {
                out.push(candidate.host.clone());
            }
        }
    }
    out
}

/// Builds reuse candidates while excluding this pool's members and nodes
/// still serving an autofill failure penalty. Offline exits remain in the
/// result with `online=false`, matching the Go candidate snapshot.
pub fn fill_candidates(
    pools: &[Pool],
    id: &str,
    tunnels: &[TunnelState],
    bad_until: &HashMap<String, DateTime<Utc>>,
    now: DateTime<Utc>,
) -> Vec<PoolFillCand> {
    let mut in_pool = HashSet::new();
    let mut shared = HashSet::new();
    for pool in pools {
        for host in &pool.hosts {
            shared.insert(host.clone());
            if pool.id == id {
                in_pool.insert(host.clone());
            }
        }
    }

    tunnels
        .iter()
        .filter_map(|tunnel| {
            let host = tunnel.node.hostname.clone();
            if host.is_empty()
                || in_pool.contains(&host)
                || bad_until.get(&host).is_some_and(|until| now < *until)
            {
                return None;
            }
            Some(PoolFillCand {
                host,
                country_code: tunnel.node.country_code.clone(),
                online: tunnel.status == "up",
                shared: shared.contains(&tunnel.node.hostname),
            })
        })
        .collect()
}

pub fn fill_avoid(
    members: &[PoolMember],
    bad_until: &HashMap<String, DateTime<Utc>>,
    now: DateTime<Utc>,
) -> HashSet<String> {
    let mut avoid: HashSet<String> = bad_until
        .iter()
        .filter_map(|(host, until)| (now < *until).then(|| host.clone()))
        .collect();
    avoid.extend(members.iter().map(|member| member.host.clone()));
    avoid
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FillAssessment {
    pub live: usize,
    pub short: usize,
    /// Number of replacements/additions allowed this round. Members still in
    /// their reconnect window never contribute a replacement slot.
    pub need: usize,
    pub gone: Vec<String>,
    pub note: Option<String>,
}

/// Computes the pure decision made before any reuse/create side effects.
/// Call this only for AutoFill-enabled pools. Pass a per-pool ledger snapshot
/// and replace that ledger after this call.
pub fn assess_pool_fill(
    pool: &Pool,
    members: &[PoolMember],
    first_dead: &mut HashMap<String, DateTime<Utc>>,
    now: DateTime<Utc>,
) -> FillAssessment {
    let (live, gone) = pool_gone_hosts(members, first_dead, POOL_FILL_DEAD_AFTER, now);
    let short = pool.size.saturating_sub(live);
    if short == 0 {
        return FillAssessment {
            live,
            short,
            need: 0,
            gone,
            note: None,
        };
    }
    let growth = pool.size.saturating_sub(members.len());
    let need = short.min(gone.len().saturating_add(growth));
    FillAssessment {
        live,
        short,
        need,
        note: if need == 0 {
            Some(waiting_note(short))
        } else {
            None
        },
        gone,
    }
}

pub fn waiting_note(count: usize) -> String {
    format!(
        "另有 {count} 条正在自动重连，等满 {} 秒没回来才顶替",
        POOL_FILL_DEAD_AFTER.as_secs()
    )
}

/// `None` means this is a net-new slot rather than a replacement.
pub fn fill_slot(gone: &[String], index: usize) -> Option<&str> {
    gone.get(index).map(String::as_str)
}

/// Number of new exits this round may create while preserving the slot floor.
pub fn creation_room(slot_headroom: usize) -> usize {
    slot_headroom.saturating_sub(POOL_FILL_SLOT_FLOOR)
}

pub fn fill_failure_reason(host: &str) -> String {
    format!(
        "试了 {host} 还是连不上（冷却 {} 分钟）",
        POOL_FILL_PENALTY.as_secs() / 60
    )
}

/// Produces the final UI note after reuse/create attempts. `reused` and
/// `created` count successes only; failed attempts must be penalized and
/// supply a reason through `PoolFillState` / `fill_failure_reason`.
pub fn fill_completion_note(
    pool: &Pool,
    assessment: &FillAssessment,
    reused: usize,
    created: usize,
    reason: Option<String>,
) -> Option<String> {
    let filled = reused.saturating_add(created);
    let leftover = pool
        .size
        .saturating_sub(assessment.live)
        .saturating_sub(filled);
    if leftover == 0 {
        return None;
    }
    let creation_need = assessment.need.saturating_sub(reused);
    let reason = reason
        .filter(|reason| !reason.is_empty())
        .unwrap_or_else(|| {
            if created < creation_need {
                format!("在线出口都用上了，新建又受槽位限制（要留 {POOL_FILL_SLOT_FLOOR} 个余量）")
            } else {
                String::new()
            }
        });
    if reason.is_empty() {
        Some(waiting_note(leftover))
    } else {
        Some(format!("已顶回 {filled} 条，还差 {leftover} 条：{reason}"))
    }
}

/// Persistent-in-memory ledgers needed by the future autofill service.
#[derive(Clone, Debug, Default)]
pub struct PoolFillState {
    pub first_dead: HashMap<String, HashMap<String, DateTime<Utc>>>,
    pub bad_until: HashMap<String, DateTime<Utc>>,
    pub notes: HashMap<String, String>,
    pub filling: bool,
}

impl PoolFillState {
    pub fn begin_fill(&mut self) -> bool {
        if self.filling {
            false
        } else {
            self.filling = true;
            true
        }
    }

    pub fn finish_fill(&mut self) {
        self.filling = false;
    }

    pub fn dead_snapshot(&self, id: &str) -> HashMap<String, DateTime<Utc>> {
        self.first_dead.get(id).cloned().unwrap_or_default()
    }

    pub fn merge_dead(
        &mut self,
        id: &str,
        mut ledger: HashMap<String, DateTime<Utc>>,
        store: &PoolStore,
    ) {
        if let Some(pool) = store.get(id) {
            let members: HashSet<&str> = pool.hosts.iter().map(String::as_str).collect();
            ledger.retain(|host, _| members.contains(host.as_str()));
            self.first_dead.insert(id.to_string(), ledger);
        } else {
            self.first_dead.remove(id);
        }
    }

    pub fn forget_dead(&mut self, id: &str, host: &str) {
        if host.is_empty() {
            return;
        }
        if let Some(ledger) = self.first_dead.get_mut(id) {
            ledger.remove(host);
        }
    }

    pub fn drop_ledger(&mut self, id: &str) {
        self.first_dead.remove(id);
        self.notes.remove(id);
    }

    pub fn set_note(&mut self, id: &str, note: Option<String>) {
        match note.filter(|note| !note.is_empty()) {
            Some(note) => {
                self.notes.insert(id.to_string(), note);
            }
            None => {
                self.notes.remove(id);
            }
        }
    }

    pub fn notes(&self) -> HashMap<String, String> {
        self.notes.clone()
    }

    pub fn mark_bad(&mut self, host: &str, now: DateTime<Utc>) {
        self.bad_until.insert(
            host.to_string(),
            now + ChronoDuration::from_std(POOL_FILL_PENALTY).unwrap(),
        );
    }

    pub fn prune_bad(&mut self, now: DateTime<Utc>) {
        self.bad_until.retain(|_, until| now <= *until);
    }
}

pub fn host_in_pool(pools: &[Pool], host: &str) -> bool {
    pools
        .iter()
        .any(|pool| pool.hosts.iter().any(|member| member == host))
}

/// Pure retirement safeguard. `inbound_bound=None` means the backend could
/// not answer, which must keep the tunnel just like a positive binding.
pub fn retire_slot(
    host: &str,
    tunnel: Option<&TunnelState>,
    used_by_pool: bool,
    inbound_bound: Option<bool>,
) -> Option<usize> {
    if host.is_empty() || used_by_pool || inbound_bound != Some(false) {
        return None;
    }
    let tunnel = tunnel?;
    if tunnel.status == "up" {
        return None;
    }
    Some(tunnel.slot)
}

#[cfg(test)]
#[path = "pools_logic_test.rs"]
mod tests;
