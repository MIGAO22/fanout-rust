use super::*;
use crate::pools_logic::PoolMember;

fn member(host: &str) -> PoolMember {
    PoolMember {
        host: host.to_string(),
        slot: 1,
        up: true,
        ..PoolMember::default()
    }
}

fn picked(order: &[String]) -> Vec<&str> {
    order.iter().map(String::as_str).collect()
}

fn fast_config(alpha: f64) -> SteadyConfig {
    let mut cfg = SteadyConfig::default();
    cfg.ewma_alpha = alpha;
    cfg.window = 8;
    cfg
}

fn feed(pick: &mut SteadyPick, host: &str, count: usize, sample: SteadySample, now: Instant) {
    for _ in 0..count {
        pick.observe(host, sample, now);
    }
}

#[test]
fn hysteresis_zone_keeps_link_degraded_without_flapping() {
    let mut pick = SteadyPick::new(fast_config(0.5));
    let now = Instant::now();
    feed(&mut pick, "a", 4, SteadySample::success(300.0), now);
    assert_eq!(pick.state("a", now), LinkState::Healthy);

    feed(&mut pick, "a", 8, SteadySample::success(500.0), now);
    assert_eq!(pick.state("a", now), LinkState::Degraded);

    feed(&mut pick, "a", 8, SteadySample::success(450.0), now);
    assert_eq!(pick.state("a", now), LinkState::Degraded);

    let changes: Vec<String> = pick
        .events()
        .iter()
        .filter(|event| event.kind == "state_change")
        .map(|event| format!("{}->{}", event.old, event.new))
        .collect();
    assert_eq!(changes, vec!["unknown->healthy", "healthy->degraded"]);

    feed(&mut pick, "a", 8, SteadySample::success(1000.0), now);
    assert_eq!(pick.state("a", now), LinkState::Unhealthy);
    feed(&mut pick, "a", 12, SteadySample::success(350.0), now);
    assert_eq!(pick.state("a", now), LinkState::Healthy);
}

#[test]
fn unknown_links_are_not_dispatched_when_known_candidates_exist() {
    let mut pick = SteadyPick::new(SteadyConfig::default());
    let now = Instant::now();
    pick.observe("a", SteadySample::success(80.0), now);

    let order = pick.pick(&[member("a"), member("b")], now).order;
    assert_eq!(picked(&order), vec!["a"]);

    // 只有未知成员时不能返回空池：安全兜底仍给出尝试顺序。
    let order = pick.pick(&[member("b")], now).order;
    assert_eq!(picked(&order), vec!["b"]);
}

#[test]
fn stale_samples_make_link_unknown() {
    let mut cfg = fast_config(0.9);
    cfg.stale_after_secs = 30;
    let mut pick = SteadyPick::new(cfg);
    let now = Instant::now();
    pick.observe("stale", SteadySample::success(50.0), now);
    pick.observe("fresh", SteadySample::success(90.0), now);

    let later = now + Duration::from_secs(31);
    pick.observe("fresh", SteadySample::success(90.0), later);
    assert_eq!(pick.state("stale", later), LinkState::Unknown);
    let order = pick.pick(&[member("stale"), member("fresh")], later).order;
    assert_eq!(picked(&order), vec!["fresh"]);
}

fn breaker_config() -> SteadyConfig {
    let mut cfg = SteadyConfig::default();
    cfg.window = 32;
    cfg.max_ejection_percent = 100.0;
    cfg.min_available = 1;
    cfg.breaker.backoff_base_secs = 10;
    cfg.breaker.backoff_max_secs = 300;
    cfg.breaker.consecutive_failures = 3;
    cfg.breaker.half_open_probes = 2;
    cfg
}

fn healthy_history(pick: &mut SteadyPick, host: &str, now: Instant) {
    feed(pick, host, 40, SteadySample::success(100.0), now);
}

#[test]
fn breaker_opens_after_consecutive_failures_and_recovers_via_half_open() {
    let mut pick = SteadyPick::new(breaker_config());
    let now = Instant::now();
    healthy_history(&mut pick, "bad", now);
    healthy_history(&mut pick, "ok", now);
    feed(&mut pick, "bad", 3, SteadySample::failure(true), now);

    assert_eq!(pick.breaker("bad"), "open");
    let members = [member("bad"), member("ok")];
    assert_eq!(picked(&pick.pick(&members, now).order), vec!["ok"]);
    let still_open = now + Duration::from_secs(9);
    assert_eq!(picked(&pick.pick(&members, still_open).order), vec!["ok"]);

    let probe_at = now + Duration::from_secs(10);
    let order = pick.pick(&members, probe_at).order;
    assert_eq!(picked(&order).first().copied(), Some("bad"));
    assert!(pick
        .events()
        .iter()
        .any(|event| event.kind == "breaker_half_open"));

    pick.observe("bad", SteadySample::success(100.0), probe_at);
    pick.observe("bad", SteadySample::success(100.0), probe_at);
    assert_eq!(pick.breaker("bad"), "closed");
    assert!(pick
        .events()
        .iter()
        .any(|event| event.kind == "breaker_closed"));
}

#[test]
fn half_open_failure_reopens_with_longer_backoff() {
    let mut pick = SteadyPick::new(breaker_config());
    let now = Instant::now();
    healthy_history(&mut pick, "bad", now);
    feed(&mut pick, "bad", 3, SteadySample::failure(true), now);

    let probe_at = now + Duration::from_secs(10);
    pick.pick(&[member("bad")], probe_at);
    assert_eq!(pick.breaker("bad"), "half_open");

    pick.observe("bad", SteadySample::success(100.0), probe_at);
    pick.observe("bad", SteadySample::failure(true), probe_at);
    assert_eq!(pick.breaker("bad"), "open");
    assert!(pick
        .events()
        .iter()
        .any(|event| event.kind == "breaker_open" && event.new.contains("backoff=20s")));

    pick.pick(&[member("bad")], probe_at + Duration::from_secs(19));
    assert_eq!(pick.breaker("bad"), "open");
    pick.pick(&[member("bad")], probe_at + Duration::from_secs(20));
    assert_eq!(pick.breaker("bad"), "half_open");
}

#[test]
fn ejection_cap_and_min_available_never_empty_the_pool() {
    let mut cfg = breaker_config();
    cfg.max_ejection_percent = 25.0;
    cfg.min_available = 2;
    let mut pick = SteadyPick::new(cfg);
    let now = Instant::now();
    let members: Vec<PoolMember> = ["a", "b", "c", "d"]
        .iter()
        .map(|host| member(host))
        .collect();
    for host in ["a", "b", "c", "d"] {
        healthy_history(&mut pick, host, now);
    }
    for host in ["a", "b", "c", "d"] {
        feed(&mut pick, host, 3, SteadySample::failure(true), now);
    }

    let order = pick.pick(&members, now).order;
    assert!(order.len() >= 2, "min_available 必须保留候选: {order:?}");
    let capped = pick
        .events()
        .iter()
        .filter(|event| event.kind == "ejection_capped")
        .count();
    assert_eq!(capped, 3);
}

#[test]
fn repeated_picks_do_not_repeat_ejection_capped_audit() {
    let mut cfg = breaker_config();
    cfg.max_ejection_percent = 25.0;
    cfg.min_available = 2;
    let mut pick = SteadyPick::new(cfg);
    let now = Instant::now();
    let members: Vec<PoolMember> = ["a", "b", "c", "d"]
        .iter()
        .map(|host| member(host))
        .collect();
    for host in ["a", "b", "c", "d"] {
        healthy_history(&mut pick, host, now);
    }
    for host in ["a", "b", "c", "d"] {
        feed(&mut pick, host, 3, SteadySample::failure(true), now);
    }

    for _ in 0..5 {
        pick.pick(&members, now);
    }
    let capped = pick
        .events()
        .iter()
        .filter(|event| event.kind == "ejection_capped")
        .count();
    assert_eq!(capped, 3, "重复 pick 不应重复记录 ejection_capped");
}

#[test]
fn pid_weight_rises_slowly_falls_quickly_and_stays_bounded() {
    let mut cfg = fast_config(0.9);
    cfg.target_score = 95.0;
    let now = Instant::now();

    let mut riser = SteadyPick::new(cfg.clone());
    feed(&mut riser, "a", 4, SteadySample::success(100.0), now);
    let risen = riser.weight("a");
    assert!(risen > 1.0);
    assert!(risen <= 1.0 + cfg.weight_max_step * WEIGHT_UP_FACTOR * 4.0 + 1e-9);

    let mut faller = SteadyPick::new(cfg.clone());
    feed(&mut faller, "a", 4, SteadySample::success(850.0), now);
    let fallen = faller.weight("a");
    assert!(1.0 - fallen >= cfg.weight_max_step * 4.0 - 1e-9);
    assert!(1.0 - fallen > risen - 1.0);

    let mut floored = SteadyPick::new({
        let mut cfg = fast_config(0.9);
        cfg.target_score = 100.0;
        cfg
    });
    // 质量分足够低时 PID 目标落到权重下限以下，权重被 floor 挡住而不是清零。
    feed(&mut floored, "a", 20, SteadySample::success(1400.0), now);
    let weight = floored.weight("a");
    assert!((weight - 0.2).abs() < 1e-9, "weight={weight}");
    assert!(floored.quality("a") > 0.0);
    assert_eq!(floored.state("a", now), LinkState::Unhealthy);
}

#[test]
fn degraded_links_stay_in_the_candidate_pool() {
    let mut pick = SteadyPick::new(fast_config(0.9));
    let now = Instant::now();
    feed(&mut pick, "slow", 8, SteadySample::success(500.0), now);
    feed(&mut pick, "fast", 8, SteadySample::success(100.0), now);
    assert_eq!(pick.state("slow", now), LinkState::Degraded);

    let order = pick.pick(&[member("slow"), member("fast")], now).order;
    assert_eq!(order.len(), 2);
    assert!(order.contains(&"slow".to_string()));
    assert!(pick.weight("slow") >= pick.config().weight_floor);
}

#[test]
fn p2c_is_deterministic_for_same_seed_and_samples() {
    let cfg = fast_config(0.9);
    let mut first = SteadyPick::new(cfg.clone());
    let mut second = SteadyPick::new(cfg);
    let now = Instant::now();
    let members = [member("a"), member("b"), member("c")];
    for host in ["a", "b", "c"] {
        feed(&mut first, host, 4, SteadySample::success(100.0), now);
        feed(&mut second, host, 4, SteadySample::success(100.0), now);
    }
    for _ in 0..12 {
        let left = first.pick(&members, now).order;
        let right = second.pick(&members, now).order;
        assert_eq!(left, right);
        assert!(members.iter().any(|member| member.host == left[0]));
    }
}

#[test]
fn adaptive_limit_shrinks_under_congestion_and_recovers_when_calm() {
    let mut cfg = fast_config(0.9);
    cfg.adaptive.congestion_samples = 2;
    cfg.adaptive.recovery_samples = 2;
    cfg.adaptive.decrease_factor = 0.5;
    cfg.adaptive.increase_step = 1.0;
    let mut pick = SteadyPick::new(cfg);
    let now = Instant::now();

    feed(&mut pick, "a", 4, SteadySample::success(900.0), now);
    assert!(pick.limit("a") <= 2.0);
    assert!(pick
        .events()
        .iter()
        .any(|event| event.kind == "concurrency_change"));

    let shrunk = pick.limit("a");
    // P95 窗口要等旧的 900ms 样本滚出窗口，恢复才会开始。
    feed(&mut pick, "a", 16, SteadySample::success(100.0), now);
    assert!(pick.limit("a") > shrunk, "limit={}", pick.limit("a"));
}

#[test]
fn audit_events_record_transitions_and_stay_bounded() {
    let mut cfg = fast_config(0.9);
    cfg.target_score = 95.0;
    let mut pick = SteadyPick::new(cfg);
    let now = Instant::now();

    // 整步降权（0.05）才进入审计，半步升权不刷日志。
    feed(&mut pick, "a", 4, SteadySample::success(850.0), now);
    assert!(pick
        .events()
        .iter()
        .any(|event| event.kind == "weight_shift"));

    for index in 0..300 {
        let sample = if index % 2 == 0 { 100.0 } else { 1000.0 };
        pick.observe("a", SteadySample::success(sample), now);
    }
    assert!(pick.events().len() <= AUDIT_LIMIT);
    assert!(pick
        .events()
        .iter()
        .all(|event| !event.host.is_empty() && !event.kind.is_empty()));
}

#[test]
fn config_normalization_keeps_fault_bounds_farther_than_health() {
    let mut cfg = SteadyConfig::default();
    cfg.health.rtt_ms = 1000.0;
    cfg.health.p95_ms = 2000.0;
    cfg.health.success_rate = 0.99;
    cfg.fault.rtt_ms = 100.0;
    cfg.fault.p95_ms = 100.0;
    cfg.fault.success_rate = 0.5;
    cfg.score_weights = ScoreWeights {
        p95: 2.0,
        success: 2.0,
        load: 2.0,
    };
    let pick = SteadyPick::new(cfg);
    let cfg = pick.config();
    assert!(cfg.fault.rtt_ms >= cfg.health.rtt_ms);
    assert!(cfg.fault.p95_ms >= cfg.health.p95_ms);
    assert!(cfg.fault.success_rate <= cfg.health.success_rate);
    let sum = cfg.score_weights.p95 + cfg.score_weights.success + cfg.score_weights.load;
    assert!((sum - 1.0).abs() < 1e-9);
}

#[test]
fn steady_mode_plugs_into_the_pool_runtime_interface() {
    let mut runtime =
        crate::pools_logic::PoolRuntimeState::with_steady("steadypick", 5, SteadyConfig::default());
    let now = Utc::now();
    runtime.note_success("a", Duration::from_millis(60), now);
    runtime.note_success("a", Duration::from_millis(60), now);

    let members = vec![member("a"), member("b")];
    let choice = runtime.steady_pick(&members);
    assert!(!choice.concurrent);
    assert_eq!(
        choice.order.first().map(|item| item.host.as_str()),
        Some("a")
    );

    assert_eq!(
        crate::pools_logic::canonical_pool_mode("steadypick"),
        Some("steadypick")
    );
    let mut pool = crate::models::Pool {
        mode: "steadypick".into(),
        ..crate::models::Pool::default()
    };
    pool.normalize();
    assert_eq!(
        crate::pools_logic::auto_pool_mode(&pool, &members, "steadypick"),
        "steadypick"
    );
}
