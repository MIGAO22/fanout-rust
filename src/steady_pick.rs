//! SteadyPick「稳态择优」调度：滞环状态机 + 独立断路器 + Peak EWMA 质量分 +
//! PID 权重闭环 + P2C 双随机择优 + 自适应并发配额。
//!
//! 纯逻辑，不含 I/O：探测数据由出口组标准回调喂入，选择结果交回监听器。
//! 设计优先级固定为 安全边界 > 抑制震荡/防虹吸 > 长尾延迟。

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

pub const STEADY_MODE: &str = "steadypick";

const AUDIT_LIMIT: usize = 256;
/// PID 死区：误差小于该值不调权，抑制权重来回摆动。
const PID_DEADBAND: f64 = 5.0;
/// 抬权只走半速，降权走全速，抑制流量虹吸。
const WEIGHT_UP_FACTOR: f64 = 0.5;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub enum LinkState {
    Healthy,
    Degraded,
    Unhealthy,
    Unknown,
}

impl LinkState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::Degraded => "degraded",
            Self::Unhealthy => "unhealthy",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct SteadySample {
    pub rtt_ms: Option<f64>,
    pub ok: bool,
    pub timeout: bool,
}

impl SteadySample {
    pub fn success(rtt_ms: f64) -> Self {
        Self {
            rtt_ms: Some(rtt_ms),
            ok: true,
            timeout: false,
        }
    }

    pub fn failure(timeout: bool) -> Self {
        Self {
            rtt_ms: None,
            ok: false,
            timeout,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct SteadyThresholds {
    pub rtt_ms: f64,
    pub p95_ms: f64,
    pub success_rate: f64,
    pub queue: f64,
    pub timeout_rate: f64,
}

impl Default for SteadyThresholds {
    fn default() -> Self {
        Self {
            rtt_ms: 400.0,
            p95_ms: 600.0,
            success_rate: 0.97,
            queue: 8.0,
            timeout_rate: 0.05,
        }
    }
}

impl SteadyThresholds {
    fn fault_default() -> Self {
        Self {
            rtt_ms: 900.0,
            p95_ms: 1500.0,
            success_rate: 0.85,
            queue: 24.0,
            timeout_rate: 0.20,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct PidConfig {
    pub kp: f64,
    pub ki: f64,
    pub kd: f64,
    pub integral_clamp: f64,
}

impl Default for PidConfig {
    fn default() -> Self {
        Self {
            kp: 0.02,
            ki: 0.002,
            kd: 0.005,
            integral_clamp: 50.0,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct BreakerConfig {
    pub consecutive_failures: u32,
    pub backoff_base_secs: u64,
    pub backoff_max_secs: u64,
    pub half_open_probes: u32,
}

impl Default for BreakerConfig {
    fn default() -> Self {
        Self {
            consecutive_failures: 3,
            backoff_base_secs: 10,
            backoff_max_secs: 300,
            half_open_probes: 2,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct AdaptiveConfig {
    pub initial_limit: f64,
    pub min_limit: f64,
    pub max_limit: f64,
    pub congestion_p95_ms: f64,
    pub congestion_queue: f64,
    pub congestion_samples: u32,
    pub decrease_factor: f64,
    pub increase_step: f64,
    pub recovery_samples: u32,
}

impl Default for AdaptiveConfig {
    fn default() -> Self {
        Self {
            initial_limit: 8.0,
            min_limit: 1.0,
            max_limit: 64.0,
            congestion_p95_ms: 800.0,
            congestion_queue: 12.0,
            congestion_samples: 2,
            decrease_factor: 0.5,
            increase_step: 1.0,
            recovery_samples: 3,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ScoreWeights {
    pub p95: f64,
    pub success: f64,
    pub load: f64,
}

impl Default for ScoreWeights {
    fn default() -> Self {
        Self {
            p95: 0.5,
            success: 0.35,
            load: 0.15,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct SteadyConfig {
    pub ewma_alpha: f64,
    pub window: usize,
    pub stale_after_secs: u64,
    pub pid: PidConfig,
    pub weight_max_step: f64,
    pub weight_floor: f64,
    pub weight_ceiling: f64,
    pub health: SteadyThresholds,
    pub fault: SteadyThresholds,
    pub breaker: BreakerConfig,
    pub degraded_weight_factor: f64,
    pub max_ejection_percent: f64,
    pub min_available: usize,
    pub adaptive: AdaptiveConfig,
    pub score_weights: ScoreWeights,
    pub target_score: f64,
    pub seed: u64,
}

impl Default for SteadyConfig {
    fn default() -> Self {
        Self {
            ewma_alpha: 0.3,
            window: 32,
            stale_after_secs: 120,
            pid: PidConfig::default(),
            weight_max_step: 0.05,
            weight_floor: 0.2,
            weight_ceiling: 2.0,
            health: SteadyThresholds::default(),
            fault: SteadyThresholds::fault_default(),
            breaker: BreakerConfig::default(),
            degraded_weight_factor: 0.6,
            max_ejection_percent: 20.0,
            min_available: 2,
            adaptive: AdaptiveConfig::default(),
            score_weights: ScoreWeights::default(),
            target_score: 70.0,
            seed: 0x5EED_5EED_5EED_5EED,
        }
    }
}

impl SteadyConfig {
    pub fn normalized(mut self) -> Self {
        self.ewma_alpha = self.ewma_alpha.clamp(0.05, 0.95);
        self.window = self.window.clamp(8, 128);
        self.stale_after_secs = self.stale_after_secs.clamp(10, 3600);
        self.pid.integral_clamp = self.pid.integral_clamp.max(1.0);
        for value in [&mut self.pid.kp, &mut self.pid.ki, &mut self.pid.kd] {
            *value = value.clamp(0.0, 1.0);
        }
        self.weight_max_step = self.weight_max_step.clamp(0.001, 0.5);
        self.weight_floor = self.weight_floor.clamp(0.05, 1.0);
        self.weight_ceiling = self.weight_ceiling.clamp(self.weight_floor, 4.0);
        normalize_thresholds(&mut self.health, &mut self.fault);
        self.breaker.consecutive_failures = self.breaker.consecutive_failures.clamp(1, 100);
        self.breaker.backoff_base_secs = self.breaker.backoff_base_secs.clamp(1, 3600);
        self.breaker.backoff_max_secs = self
            .breaker
            .backoff_max_secs
            .clamp(self.breaker.backoff_base_secs, 86_400);
        self.breaker.half_open_probes = self.breaker.half_open_probes.clamp(1, 10);
        self.degraded_weight_factor = self.degraded_weight_factor.clamp(0.05, 1.0);
        self.max_ejection_percent = self.max_ejection_percent.clamp(0.0, 100.0);
        self.min_available = self.min_available.clamp(1, 32);
        self.adaptive.initial_limit = self.adaptive.initial_limit.clamp(1.0, 512.0);
        self.adaptive.min_limit = self
            .adaptive
            .min_limit
            .clamp(1.0, self.adaptive.initial_limit);
        self.adaptive.max_limit = self
            .adaptive
            .max_limit
            .clamp(self.adaptive.initial_limit, 1024.0);
        self.adaptive.congestion_p95_ms = self.adaptive.congestion_p95_ms.max(1.0);
        self.adaptive.congestion_queue = self.adaptive.congestion_queue.max(1.0);
        self.adaptive.congestion_samples = self.adaptive.congestion_samples.clamp(1, 32);
        self.adaptive.decrease_factor = self.adaptive.decrease_factor.clamp(0.1, 0.95);
        self.adaptive.increase_step = self.adaptive.increase_step.clamp(0.1, 64.0);
        self.adaptive.recovery_samples = self.adaptive.recovery_samples.clamp(1, 64);
        normalize_weights(&mut self.score_weights);
        self.target_score = self.target_score.clamp(0.0, 100.0);
        self
    }
}

fn normalize_thresholds(health: &mut SteadyThresholds, fault: &mut SteadyThresholds) {
    for bound in [&mut health.rtt_ms, &mut health.p95_ms, &mut health.queue] {
        *bound = bound.max(0.0);
    }
    health.success_rate = health.success_rate.clamp(0.0, 1.0);
    health.timeout_rate = health.timeout_rate.clamp(0.0, 1.0);
    fault.rtt_ms = fault.rtt_ms.max(health.rtt_ms);
    fault.p95_ms = fault.p95_ms.max(health.p95_ms);
    fault.queue = fault.queue.max(health.queue);
    fault.success_rate = fault.success_rate.clamp(0.0, health.success_rate);
    fault.timeout_rate = fault.timeout_rate.clamp(health.timeout_rate, 1.0);
}

fn normalize_weights(weights: &mut ScoreWeights) {
    for value in [&mut weights.p95, &mut weights.success, &mut weights.load] {
        *value = value.max(0.0);
    }
    let sum = weights.p95 + weights.success + weights.load;
    if sum <= f64::EPSILON {
        *weights = ScoreWeights::default();
        return;
    }
    weights.p95 /= sum;
    weights.success /= sum;
    weights.load /= sum;
}

#[derive(Clone, Debug, Serialize)]
pub struct SteadyEvent {
    pub at: DateTime<Utc>,
    pub host: String,
    pub kind: String,
    pub old: String,
    pub new: String,
}

#[derive(Clone, Debug, Default)]
pub struct SteadyChoice {
    pub order: Vec<String>,
}

#[derive(Clone, Debug)]
struct Obs {
    rtt: Option<f64>,
    ok: bool,
    timeout: bool,
}

#[derive(Clone, Debug)]
struct Smoothed {
    rtt: Option<f64>,
    p95: Option<f64>,
    success: f64,
    timeout: f64,
}

impl Default for Smoothed {
    fn default() -> Self {
        Self {
            rtt: None,
            p95: None,
            success: 1.0,
            timeout: 0.0,
        }
    }
}

#[derive(Clone, Debug)]
enum Breaker {
    Closed { failures: u32 },
    Open { until: Instant, ejections: u32 },
    HalfOpen { remaining: u32, ejections: u32 },
}

impl Default for Breaker {
    fn default() -> Self {
        Self::Closed { failures: 0 }
    }
}

#[derive(Clone, Debug)]
struct Link {
    window: VecDeque<Obs>,
    last_sample: Option<Instant>,
    smoothed: Smoothed,
    state: LinkState,
    breaker: Breaker,
    weight: f64,
    pid_integral: f64,
    pid_prev_error: f64,
    limit: f64,
    inflight: u32,
    active: u32,
    congestion_streak: u32,
    calm_streak: u32,
}

impl Link {
    fn new(limit: f64) -> Self {
        Self {
            window: VecDeque::new(),
            last_sample: None,
            smoothed: Smoothed::default(),
            state: LinkState::Unknown,
            breaker: Breaker::default(),
            weight: 1.0,
            pid_integral: 0.0,
            pid_prev_error: 0.0,
            limit,
            inflight: 0,
            active: 0,
            congestion_streak: 0,
            calm_streak: 0,
        }
    }

    fn queue(&self) -> u32 {
        self.inflight.max(self.active)
    }

    fn breaker_open(&self) -> bool {
        matches!(self.breaker, Breaker::Open { .. })
    }

    fn advance(&mut self, cfg: &SteadyConfig, now: Instant) -> bool {
        if let Breaker::Open { until, ejections } = &self.breaker {
            if now >= *until {
                self.breaker = Breaker::HalfOpen {
                    remaining: cfg.breaker.half_open_probes,
                    ejections: *ejections,
                };
                return true;
            }
        }
        false
    }

    fn classify(&self, cfg: &SteadyConfig, now: Instant) -> LinkState {
        let Some(last) = self.last_sample else {
            return LinkState::Unknown;
        };
        if now.saturating_duration_since(last) > Duration::from_secs(cfg.stale_after_secs) {
            return LinkState::Unknown;
        }
        let p95 = self.smoothed.p95.unwrap_or(0.0);
        let rtt = self.smoothed.rtt.unwrap_or(0.0);
        if breaches(
            p95,
            rtt,
            self.smoothed.success,
            self.smoothed.timeout,
            self.queue(),
            &cfg.fault,
        ) {
            LinkState::Unhealthy
        } else if breaches(
            p95,
            rtt,
            self.smoothed.success,
            self.smoothed.timeout,
            self.queue(),
            &cfg.health,
        ) {
            LinkState::Degraded
        } else {
            LinkState::Healthy
        }
    }

    fn quality(&self, cfg: &SteadyConfig, state: LinkState) -> f64 {
        let p95 = self.smoothed.p95.unwrap_or(cfg.health.p95_ms);
        let latency = scale_down(p95, cfg.health.p95_ms, cfg.fault.p95_ms);
        let success = scale_up(
            self.smoothed.success,
            cfg.fault.success_rate,
            cfg.health.success_rate.max(0.999),
        );
        let ratio = (self.queue() as f64 / self.limit.max(1.0)).clamp(0.0, 1.0);
        let load = 100.0 * (1.0 - ratio);
        let weights = &cfg.score_weights;
        let score = latency * weights.p95 + success * weights.success + load * weights.load;
        let score = if state == LinkState::Unknown {
            0.0
        } else {
            score
        };
        score.clamp(0.0, 100.0)
    }

    fn effective_weight(&self, cfg: &SteadyConfig, state: LinkState) -> f64 {
        let base = self.weight.clamp(cfg.weight_floor, cfg.weight_ceiling);
        let factor = if state == LinkState::Degraded {
            cfg.degraded_weight_factor
        } else {
            1.0
        };
        (base * factor).max(0.0)
    }

    fn score(&self, cfg: &SteadyConfig, state: LinkState) -> f64 {
        self.quality(cfg, state) * self.effective_weight(cfg, state)
    }
}

fn breaches(
    p95: f64,
    rtt: f64,
    success: f64,
    timeout: f64,
    inflight: u32,
    thresholds: &SteadyThresholds,
) -> bool {
    p95 > thresholds.p95_ms
        || rtt > thresholds.rtt_ms
        || success < thresholds.success_rate
        || timeout > thresholds.timeout_rate
        || inflight as f64 > thresholds.queue
}

fn scale_down(value: f64, good: f64, bad: f64) -> f64 {
    if value <= good {
        100.0
    } else if value >= bad {
        0.0
    } else {
        100.0 * (bad - value) / (bad - good)
    }
}

fn scale_up(value: f64, bad: f64, good: f64) -> f64 {
    if value >= good {
        100.0
    } else if value <= bad {
        0.0
    } else {
        100.0 * (value - bad) / (good - bad)
    }
}

fn summarize(window: &VecDeque<Obs>) -> (Option<f64>, f64, f64) {
    if window.is_empty() {
        return (None, 1.0, 0.0);
    }
    let total = window.len() as f64;
    let ok = window.iter().filter(|sample| sample.ok).count() as f64 / total;
    let timeout = window.iter().filter(|sample| sample.timeout).count() as f64 / total;
    let mut rtts: Vec<f64> = window.iter().filter_map(|sample| sample.rtt).collect();
    rtts.sort_by(|a, b| a.total_cmp(b));
    let p95 = if rtts.is_empty() {
        None
    } else {
        let rank = ((rtts.len() as f64) * 0.95).ceil() as usize;
        Some(rtts[rank.saturating_sub(1).min(rtts.len() - 1)])
    };
    (p95, ok, timeout)
}

fn smooth(smoothed: &mut Smoothed, p95: Option<f64>, ok: f64, timeout: f64, alpha: f64) {
    let ema = |previous: Option<f64>, sample: f64| match previous {
        Some(previous) => Some(previous + (sample - previous) * alpha),
        None => Some(sample),
    };
    let previous_rtt = smoothed.rtt;
    let previous_p95 = smoothed.p95;
    smoothed.rtt = p95.and_then(|value| ema(previous_rtt, value));
    smoothed.p95 = p95.and_then(|value| ema(previous_p95, value));
    smoothed.success = smoothed.success + (ok - smoothed.success) * alpha;
    smoothed.timeout = smoothed.timeout + (timeout - smoothed.timeout) * alpha;
}

fn breaker_backoff(cfg: &SteadyConfig, ejections: u32) -> u64 {
    let shift = ejections.saturating_sub(1).min(20);
    cfg.breaker
        .backoff_base_secs
        .saturating_mul(1u64 << shift)
        .min(cfg.breaker.backoff_max_secs)
}

fn open_breaker(cfg: &SteadyConfig, _now: Instant, ejections: u32) -> (String, String) {
    let seconds = breaker_backoff(cfg, ejections);
    (
        "closed".into(),
        format!("open(backoff={seconds}s,ejections={ejections})"),
    )
}

#[derive(Clone, Debug, Default)]
struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    fn next(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
}

#[derive(Clone, Debug)]
struct LinkInfo {
    host: String,
    state: LinkState,
    breaker_open: bool,
    half_open: bool,
    half_remaining: u32,
    score: f64,
    queue: u32,
    limit: f64,
    cooling: bool,
}

/// 驱逐上限裁剪的决策指纹：只有 open_count/allowed 或被裁剪的 host 集合
/// 变化时才重新记审计，避免稳态下每次 pick 都刷重复日志。
#[derive(Clone, Debug, PartialEq)]
struct CapMemo {
    open_count: usize,
    allowed: usize,
    hosts: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct SteadyPick {
    cfg: SteadyConfig,
    links: HashMap<String, Link>,
    rng: SplitMix64,
    audit: VecDeque<SteadyEvent>,
    cap_memo: Option<CapMemo>,
}

impl SteadyPick {
    pub fn new(cfg: SteadyConfig) -> Self {
        let cfg = cfg.normalized();
        let mut rng = SplitMix64::default();
        rng.state = cfg.seed;
        Self {
            cfg,
            links: HashMap::new(),
            rng,
            audit: VecDeque::new(),
            cap_memo: None,
        }
    }

    pub fn config(&self) -> &SteadyConfig {
        &self.cfg
    }

    pub fn reconfigure(&mut self, cfg: SteadyConfig) {
        self.cfg = cfg.normalized();
        let floor = self.cfg.weight_floor;
        let ceiling = self.cfg.weight_ceiling;
        let min_limit = self.cfg.adaptive.min_limit;
        let max_limit = self.cfg.adaptive.max_limit;
        let clamp = self.cfg.pid.integral_clamp;
        for link in self.links.values_mut() {
            link.weight = link.weight.clamp(floor, ceiling);
            link.limit = link.limit.clamp(min_limit, max_limit);
            link.pid_integral = link.pid_integral.clamp(-clamp, clamp);
        }
    }

    fn link_mut(&mut self, host: &str) -> &mut Link {
        let limit = self.cfg.adaptive.initial_limit;
        self.links
            .entry(host.to_string())
            .or_insert_with(|| Link::new(limit))
    }

    pub fn observe(&mut self, host: &str, sample: SteadySample, now: Instant) {
        let cfg = self.cfg.clone();
        let mut events: Vec<(&'static str, String, String)> = Vec::new();
        {
            let link = self.link_mut(host);
            link.inflight = link.inflight.saturating_sub(1);
            link.window.push_back(Obs {
                rtt: sample
                    .rtt_ms
                    .filter(|value| value.is_finite() && *value > 0.0),
                ok: sample.ok,
                timeout: sample.timeout,
            });
            while link.window.len() > cfg.window {
                link.window.pop_front();
            }
            link.last_sample = Some(now);

            let (p95, ok_rate, timeout_rate) = summarize(&link.window);
            smooth(
                &mut link.smoothed,
                p95,
                ok_rate,
                timeout_rate,
                cfg.ewma_alpha,
            );

            let previous = link.breaker.clone();
            let mut breaker = previous.clone();
            let mut just_closed = false;
            match &previous {
                Breaker::Closed { failures } => {
                    if sample.ok {
                        breaker = Breaker::Closed { failures: 0 };
                    } else {
                        let failures = failures.saturating_add(1);
                        if failures >= cfg.breaker.consecutive_failures {
                            let (old, new) = open_breaker(&cfg, now, 1);
                            breaker = Breaker::Open {
                                until: now + Duration::from_secs(breaker_backoff(&cfg, 1)),
                                ejections: 1,
                            };
                            events.push(("breaker_open", old, new));
                        } else {
                            breaker = Breaker::Closed { failures };
                        }
                    }
                }
                Breaker::HalfOpen {
                    remaining,
                    ejections,
                } => {
                    if sample.ok {
                        let remaining = remaining.saturating_sub(1);
                        if remaining == 0 {
                            breaker = Breaker::Closed { failures: 0 };
                            just_closed = true;
                            events.push(("breaker_closed", "half_open".into(), "closed".into()));
                        } else {
                            breaker = Breaker::HalfOpen {
                                remaining,
                                ejections: *ejections,
                            };
                        }
                    } else {
                        let next = ejections.saturating_add(1);
                        let (old, new) = open_breaker(&cfg, now, next);
                        breaker = Breaker::Open {
                            until: now + Duration::from_secs(breaker_backoff(&cfg, next)),
                            ejections: next,
                        };
                        events.push(("breaker_open", old, new));
                    }
                }
                Breaker::Open { .. } => {}
            }

            let state = link.classify(&cfg, now);
            // 只有当前样本失败时才把 Unhealthy 交给断路器；成功样本不能
            // 触发重新打开，否则半开探测刚关闭就会被陈旧窗口再次弹开。
            if state == LinkState::Unhealthy
                && !sample.ok
                && !just_closed
                && matches!(breaker, Breaker::Closed { .. })
            {
                let (old, new) = open_breaker(&cfg, now, 1);
                breaker = Breaker::Open {
                    until: now + Duration::from_secs(breaker_backoff(&cfg, 1)),
                    ejections: 1,
                };
                events.push(("breaker_open", old, new));
            }
            link.breaker = breaker;
            if state != link.state {
                events.push((
                    "state_change",
                    link.state.as_str().into(),
                    state.as_str().into(),
                ));
                link.state = state;
            }

            if let Some((old, new)) = tune_weight(link, &cfg, state) {
                events.push(("weight_shift", old, new));
            }
            if let Some((old, new)) = adapt_limit(link, &cfg) {
                events.push(("concurrency_change", old, new));
            }
        }
        for (kind, old, new) in events {
            self.emit(host, kind, old, new);
        }
    }

    pub fn on_dispatch(&mut self, host: &str) {
        let link = self.link_mut(host);
        link.inflight = link.inflight.saturating_add(1);
    }

    pub fn pick(
        &mut self,
        members: &[crate::pools_logic::PoolMember],
        now: Instant,
    ) -> SteadyChoice {
        let cfg = self.cfg.clone();
        let mut events: Vec<(String, &'static str, String, String)> = Vec::new();
        let mut infos: Vec<LinkInfo> = Vec::new();
        let limit0 = cfg.adaptive.initial_limit;

        for member in members.iter().filter(|member| member.up) {
            let link = self
                .links
                .entry(member.host.clone())
                .or_insert_with(|| Link::new(limit0));
            link.active = member.connections.min(u64::from(u32::MAX)) as u32;
            if link.advance(&cfg, now) {
                events.push((
                    member.host.clone(),
                    "breaker_half_open",
                    "open".into(),
                    format!("probe(remaining={})", cfg.breaker.half_open_probes),
                ));
            }
            let state = link.classify(&cfg, now);
            let (breaker_open, half_open, half_remaining) = match link.breaker {
                Breaker::Closed { .. } => (false, false, 0),
                Breaker::Open { .. } => (true, false, 0),
                Breaker::HalfOpen { remaining, .. } => (false, true, remaining),
            };
            infos.push(LinkInfo {
                host: member.host.clone(),
                state,
                breaker_open,
                half_open,
                half_remaining,
                score: link.score(&cfg, state),
                queue: link.queue(),
                limit: link.limit,
                cooling: member.cooling,
            });
        }

        let total = infos.len();
        let open_count = infos.iter().filter(|info| info.breaker_open).count();
        let percent_cap = ((total as f64) * cfg.max_ejection_percent / 100.0).floor() as usize;
        let floor_cap = total.saturating_sub(cfg.min_available.max(1));
        let allowed_open = percent_cap.min(floor_cap);
        let mut un_eject = vec![false; infos.len()];
        let mut capped_hosts: Vec<String> = Vec::new();
        if open_count > allowed_open {
            let mut candidates: Vec<usize> = (0..infos.len())
                .filter(|&index| infos[index].breaker_open)
                .collect();
            candidates.sort_by(|&a, &b| {
                infos[b]
                    .score
                    .total_cmp(&infos[a].score)
                    .then_with(|| infos[a].host.cmp(&infos[b].host))
            });
            for &index in candidates.iter().take(open_count - allowed_open) {
                un_eject[index] = true;
                capped_hosts.push(infos[index].host.clone());
            }
        }
        capped_hosts.sort_unstable();
        // 稳态下 pick 每次都会算出同样的 cap 结果，审计只在决策变化时记录，
        // 否则每次拨号都会为所有被 cap 的 host 重复刷日志。
        if capped_hosts.is_empty() {
            self.cap_memo = None;
        } else {
            let memo = CapMemo {
                open_count,
                allowed: allowed_open,
                hosts: capped_hosts.clone(),
            };
            if self.cap_memo.as_ref() != Some(&memo) {
                for host in capped_hosts {
                    events.push((
                        host,
                        "ejection_capped",
                        format!("open_count={open_count}"),
                        format!("allowed={allowed_open}"),
                    ));
                }
                self.cap_memo = Some(memo);
            }
        }

        let mut pool: Vec<usize> = Vec::new();
        for (index, info) in infos.iter().enumerate() {
            if info.state == LinkState::Unknown {
                continue;
            }
            if info.breaker_open && !un_eject[index] {
                continue;
            }
            if info.half_open && info.half_remaining == 0 {
                continue;
            }
            if !info.breaker_open
                && !info.half_open
                && info.state == LinkState::Unhealthy
                && !un_eject[index]
            {
                continue;
            }
            pool.push(index);
        }

        let warm: Vec<usize> = pool
            .iter()
            .copied()
            .filter(|&index| !infos[index].cooling)
            .collect();
        if !warm.is_empty() {
            pool = warm;
        }

        let limited: Vec<usize> = pool
            .iter()
            .copied()
            .filter(|&index| (infos[index].queue as f64) < infos[index].limit.max(1.0))
            .collect();
        if !limited.is_empty() {
            pool = limited;
        }

        if pool.is_empty() {
            pool = (0..infos.len())
                .filter(|&index| !infos[index].breaker_open)
                .collect();
            if pool.is_empty() {
                pool = (0..infos.len()).collect();
            }
        }

        let chosen = if pool.is_empty() {
            None
        } else {
            let half: Vec<usize> = pool
                .iter()
                .copied()
                .filter(|&index| infos[index].half_open)
                .collect();
            if !half.is_empty() {
                half.into_iter().max_by(|&a, &b| {
                    infos[a]
                        .score
                        .total_cmp(&infos[b].score)
                        .then_with(|| infos[b].host.cmp(&infos[a].host))
                })
            } else if pool.len() == 1 {
                Some(pool[0])
            } else {
                let a_index = (self.rng.next() as usize) % pool.len();
                let mut b_index = (self.rng.next() as usize) % (pool.len() - 1);
                if b_index >= a_index {
                    b_index += 1;
                }
                let a = pool[a_index];
                let b = pool[b_index];
                Some(match infos[a].score.total_cmp(&infos[b].score) {
                    std::cmp::Ordering::Greater => a,
                    std::cmp::Ordering::Less => b,
                    std::cmp::Ordering::Equal => {
                        if infos[a].host <= infos[b].host {
                            a
                        } else {
                            b
                        }
                    }
                })
            }
        };

        for (host, kind, old, new) in events {
            self.emit(&host, kind, old, new);
        }

        let Some(chosen) = chosen else {
            return SteadyChoice::default();
        };
        let chosen_host = infos[chosen].host.clone();
        let mut rest: Vec<usize> = pool.into_iter().filter(|&index| index != chosen).collect();
        rest.sort_by(|&a, &b| {
            infos[b]
                .score
                .total_cmp(&infos[a].score)
                .then_with(|| infos[a].host.cmp(&infos[b].host))
        });
        let mut order = Vec::with_capacity(rest.len() + 1);
        order.push(chosen_host);
        order.extend(rest.into_iter().map(|index| infos[index].host.clone()));
        SteadyChoice { order }
    }

    fn emit(&mut self, host: &str, kind: &str, old: String, new: String) {
        tracing::info!(
            target: "fanout::steadypick",
            host,
            kind,
            old = %old,
            new = %new,
            "steady pick audit"
        );
        self.audit.push_back(SteadyEvent {
            at: Utc::now(),
            host: host.to_string(),
            kind: kind.to_string(),
            old,
            new,
        });
        while self.audit.len() > AUDIT_LIMIT {
            self.audit.pop_front();
        }
    }

    pub fn events(&self) -> &VecDeque<SteadyEvent> {
        &self.audit
    }

    pub fn state(&mut self, host: &str, now: Instant) -> LinkState {
        let cfg = self.cfg.clone();
        let link = self.link_mut(host);
        link.advance(&cfg, now);
        link.classify(&cfg, now)
    }

    pub fn quality(&self, host: &str) -> f64 {
        let Some(link) = self.links.get(host) else {
            return 0.0;
        };
        let now = link.last_sample.unwrap_or_else(Instant::now);
        let state = link.classify(&self.cfg, now);
        link.quality(&self.cfg, state)
    }

    pub fn weight(&self, host: &str) -> f64 {
        self.links.get(host).map(|link| link.weight).unwrap_or(1.0)
    }

    pub fn limit(&self, host: &str) -> f64 {
        self.links
            .get(host)
            .map(|link| link.limit)
            .unwrap_or(self.cfg.adaptive.initial_limit)
    }

    pub fn breaker(&self, host: &str) -> &'static str {
        match self.links.get(host).map(|link| &link.breaker) {
            Some(Breaker::Closed { .. }) => "closed",
            Some(Breaker::Open { .. }) => "open",
            Some(Breaker::HalfOpen { .. }) => "half_open",
            None => "closed",
        }
    }
}

fn breaker_ejections(breaker: &Breaker) -> u32 {
    match breaker {
        Breaker::Open { ejections, .. } | Breaker::HalfOpen { ejections, .. } => *ejections,
        Breaker::Closed { .. } => 0,
    }
}

fn tune_weight(link: &mut Link, cfg: &SteadyConfig, state: LinkState) -> Option<(String, String)> {
    let quality = link.quality(cfg, state);
    let error = quality - cfg.target_score;
    let previous_error = link.pid_prev_error;
    link.pid_prev_error = error;
    if error.abs() < PID_DEADBAND {
        return None;
    }
    link.pid_integral =
        (link.pid_integral + error).clamp(-cfg.pid.integral_clamp, cfg.pid.integral_clamp);
    let derivative = error - previous_error;
    let output = cfg.pid.kp * error + cfg.pid.ki * link.pid_integral + cfg.pid.kd * derivative;
    let desired = (1.0 + output).clamp(cfg.weight_floor, cfg.weight_ceiling);
    let delta = desired - link.weight;
    let step = if delta >= 0.0 {
        delta.min(cfg.weight_max_step * WEIGHT_UP_FACTOR)
    } else {
        delta.max(-cfg.weight_max_step)
    };
    let before = link.weight;
    link.weight = (before + step).clamp(cfg.weight_floor, cfg.weight_ceiling);
    let moved = link.weight - before;
    // 只有整步级变动才进审计，半步升权不刷日志。
    if moved.abs() >= cfg.weight_max_step - f64::EPSILON {
        Some((format!("{before:.4}"), format!("{:.4}", link.weight)))
    } else {
        None
    }
}

fn adapt_limit(link: &mut Link, cfg: &SteadyConfig) -> Option<(String, String)> {
    let congested = link.smoothed.p95.unwrap_or(0.0) > cfg.adaptive.congestion_p95_ms
        || link.queue() as f64 > cfg.adaptive.congestion_queue;
    if congested {
        link.calm_streak = 0;
        link.congestion_streak += 1;
        if link.congestion_streak >= cfg.adaptive.congestion_samples {
            link.congestion_streak = 0;
            let before = link.limit;
            link.limit = (link.limit * cfg.adaptive.decrease_factor).max(cfg.adaptive.min_limit);
            if (link.limit - before).abs() > f64::EPSILON {
                return Some((format!("{before:.2}"), format!("{:.2}", link.limit)));
            }
        }
    } else {
        link.congestion_streak = 0;
        link.calm_streak += 1;
        if link.calm_streak >= cfg.adaptive.recovery_samples {
            link.calm_streak = 0;
            let before = link.limit;
            link.limit = (link.limit + cfg.adaptive.increase_step).min(cfg.adaptive.max_limit);
            if (link.limit - before).abs() > f64::EPSILON {
                return Some((format!("{before:.2}"), format!("{:.2}", link.limit)));
            }
        }
    }
    None
}

#[cfg(test)]
#[path = "steady_pick_test.rs"]
mod tests;
