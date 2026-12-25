use super::*;
use crate::{
    config::ConnSettings,
    factory::UnavailableDialer,
    ipquality::IpQuality,
    runtime::{TunnelFactory, TunnelRuntime},
    socks5::SocksDialer,
};
use async_trait::async_trait;
use std::{
    path::Path,
    sync::atomic::{AtomicUsize, Ordering},
};
use tokio::sync::Notify;

struct MockRuntime {
    cred: RwLock<SocksCred>,
    starts: AtomicUsize,
    stops: AtomicUsize,
    start_entered: Notify,
    start_release: Notify,
    delay: bool,
}

impl MockRuntime {
    fn new(cred: SocksCred, delay: bool) -> Self {
        Self {
            cred: RwLock::new(cred),
            starts: AtomicUsize::new(0),
            stops: AtomicUsize::new(0),
            start_entered: Notify::new(),
            start_release: Notify::new(),
            delay,
        }
    }
}

#[async_trait]
impl TunnelRuntime for MockRuntime {
    async fn start(&self, _node: &Node) -> Result<String> {
        self.starts.fetch_add(1, Ordering::SeqCst);
        self.start_entered.notify_one();
        if self.delay {
            self.start_release.notified().await;
        }
        Ok("203.0.113.10".into())
    }

    async fn stop(&self) -> Result<()> {
        self.stops.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    async fn set_cred(&self, cred: SocksCred) -> Result<()> {
        *self.cred.write().await = cred;
        Ok(())
    }

    async fn probe_exit_ip(&self) -> Result<String> {
        Ok("203.0.113.10".into())
    }

    fn dead_reason(&self) -> Option<String> {
        None
    }

    async fn healthy(&self) -> bool {
        true
    }

    fn socks_dialer(&self) -> Arc<dyn SocksDialer> {
        Arc::new(UnavailableDialer)
    }
}

struct MockFactory;

impl TunnelFactory for MockFactory {
    fn create(
        &self,
        _slot: usize,
        _port: u16,
        cred: SocksCred,
        _dir: &Path,
    ) -> Arc<dyn TunnelRuntime> {
        Arc::new(MockRuntime::new(cred, false))
    }
}

fn node(name: &str) -> Node {
    Node {
        hostname: name.into(),
        country_code: "JP".into(),
        country: "Japan".into(),
        residential: true,
        ..Node::default()
    }
}

fn manager(dir: &Path) -> Arc<Manager> {
    Manager::new(
        dir.to_path_buf(),
        MAX_EXITS,
        Arc::new(RwLock::new(WebSettings::default())),
        JobStore::new(),
        Arc::new(MockFactory),
        Arc::new(crate::observability::ObservabilityStore::default()),
    )
}

#[tokio::test]
async fn tunnel_lease_defers_stop_until_the_last_connection_releases() {
    let temporary = tempfile::tempdir().unwrap();
    let manager = manager(temporary.path());
    let runtime = Arc::new(MockRuntime::new(new_socks_cred(), false));
    let tunnel = Tunnel::new(1, 30_001, new_socks_cred(), node("node-1"), runtime.clone());
    manager.tunnels.lock().await.insert(1, tunnel.clone());

    let first = manager.lease_tunnel(&tunnel).unwrap();
    let second = manager.lease_tunnel(&tunnel).unwrap();
    manager.stop_if_idle(&tunnel).await.unwrap();
    assert_eq!(runtime.stops.load(Ordering::SeqCst), 0);
    assert!(manager.is_current(&tunnel).await);
    assert!(manager.lease_tunnel(&tunnel).is_none());

    drop(first);
    assert_eq!(runtime.stops.load(Ordering::SeqCst), 0);
    drop(second);
    tokio::time::timeout(Duration::from_secs(2), async {
        while manager.is_current(&tunnel).await {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(runtime.stops.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn concurrent_starts_reserve_unique_slots_and_ports() {
    let temporary = tempfile::tempdir().unwrap();
    let manager = manager(temporary.path());
    manager.nodes.replace(Vec::new()).await;
    let mut tasks = Vec::new();
    for index in 0..MAX_EXITS {
        let manager = manager.clone();
        tasks.push(tokio::spawn(async move {
            manager.start(node(&format!("node-{index}"))).await
        }));
    }
    let mut tunnels = Vec::new();
    for task in tasks {
        tunnels.push(task.await.unwrap().unwrap());
    }
    let slots: HashSet<_> = tunnels.iter().map(|tunnel| tunnel.slot).collect();
    let ports: HashSet<_> = tunnels.iter().map(|tunnel| tunnel.port).collect();
    assert_eq!(slots.len(), MAX_EXITS);
    assert_eq!(ports.len(), MAX_EXITS);
    for tunnel in tunnels {
        manager.stop(tunnel.slot).await.unwrap();
    }
}

#[tokio::test]
async fn strict_exit_count_caps_new_starts_and_trims_the_excess() {
    let temporary = tempfile::tempdir().unwrap();
    let manager = manager(temporary.path());
    let nodes = (1..=4)
        .map(|index| node(&format!("node-{index}")))
        .collect();
    manager.nodes.replace(nodes).await;
    manager
        .update_settings(web_settings_with_count(3))
        .await
        .unwrap();
    assert_eq!(manager.exit_limit().await, 3);
    let first = manager.start(node("node-1")).await.unwrap();
    manager.start(node("node-2")).await.unwrap();
    manager.start(node("node-3")).await.unwrap();
    assert!(manager.start(node("node-4")).await.is_err());
    assert_eq!(manager.strict_room().await, Some(0));

    // 数量写小必须真的降下来，而且停的是槽位号大的那几条。
    manager
        .update_settings(web_settings_with_count(1))
        .await
        .unwrap();
    for _ in 0..120 {
        if manager.tunnels().await.len() <= 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let left = manager.tunnels().await;
    assert_eq!(left.len(), 1);
    assert_eq!(left[0].slot, first.slot);
}

fn web_settings_with_count(count: usize) -> WebSettings {
    WebSettings {
        conn: ConnSettings {
            strict_exit_count: count,
            ..ConnSettings::defaults()
        },
        ..WebSettings::default()
    }
    .normalized()
}

#[test]
fn strict_exit_cap_treats_zero_as_disabled() {
    assert_eq!(crate::config::strict_exit_cap(0, 20), 20);
    assert_eq!(crate::config::strict_exit_cap(5, 20), 5);
    assert_eq!(crate::config::strict_exit_cap(50, 20), 20);
}

#[tokio::test]
async fn stale_bring_up_cannot_mark_tunnel_up() {
    let temporary = tempfile::tempdir().unwrap();
    let manager = manager(temporary.path());
    manager.nodes.replace(vec![node("node-1")]).await;
    let runtime = Arc::new(MockRuntime::new(new_socks_cred(), true));
    let tunnel = Tunnel::new(1, 30_001, new_socks_cred(), node("node-1"), runtime.clone());
    manager.tunnels.lock().await.insert(1, tunnel.clone());
    let task_manager = manager.clone();
    let task_tunnel = tunnel.clone();
    let generation = tunnel.generation();
    let task = tokio::spawn(async move {
        task_manager
            .bring_up(task_tunnel, false, false, generation)
            .await;
    });
    runtime.start_entered.notified().await;
    tunnel.bump_generation();
    runtime.start_release.notify_one();
    task.await.unwrap();
    assert_ne!(tunnel.status().await, "up");
    assert_eq!(runtime.starts.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn shutdown_stops_current_tunnels_and_rejects_new_starts() {
    let temporary = tempfile::tempdir().unwrap();
    let manager = manager(temporary.path());
    manager.nodes.replace(vec![node("node-1")]).await;
    let tunnel = manager.start(node("node-1")).await.unwrap();
    manager.shutdown().await;
    assert_eq!(tunnel.status().await, "stopped");
    assert!(manager.start(node("node-2")).await.is_err());
}

#[tokio::test]
async fn queued_bring_up_keeps_its_own_generation() {
    let temporary = tempfile::tempdir().unwrap();
    let manager = manager(temporary.path());
    manager.nodes.replace(vec![node("node-1")]).await;
    let runtime = Arc::new(MockRuntime::new(new_socks_cred(), true));
    let tunnel = Tunnel::new(1, 30_001, new_socks_cred(), node("node-1"), runtime.clone());
    manager.tunnels.lock().await.insert(1, tunnel.clone());

    let first_manager = manager.clone();
    let first_tunnel = tunnel.clone();
    let first_generation = tunnel.generation();
    let first = tokio::spawn(async move {
        first_manager
            .bring_up(first_tunnel, false, false, first_generation)
            .await;
    });
    runtime.start_entered.notified().await;
    let second_generation = tunnel.bump_generation();
    let second_manager = manager.clone();
    let second_tunnel = tunnel.clone();
    let second = tokio::spawn(async move {
        second_manager
            .bring_up(second_tunnel, false, false, second_generation)
            .await;
    });
    runtime.start_release.notify_one();
    runtime.start_entered.notified().await;
    runtime.start_release.notify_one();
    first.await.unwrap();
    second.await.unwrap();
    assert_eq!(runtime.starts.load(Ordering::SeqCst), 2);
    assert_eq!(tunnel.status().await, "up");
}

#[tokio::test]
async fn failed_status_records_timeout_origin_and_recovery_clears_it() {
    let runtime = Arc::new(MockRuntime::new(new_socks_cred(), false));
    let tunnel = Tunnel::new(1, 30_001, new_socks_cred(), node("node-1"), runtime);
    assert!(tunnel.failed_since().await.is_none());

    tunnel
        .set_status("failed", "openvpn 退出: exit status 1")
        .await;
    let first_failure = tunnel.failed_since().await.unwrap();
    tunnel
        .set_status("failed", "openvpn 退出: exit status 1")
        .await;
    assert_eq!(tunnel.failed_since().await, Some(first_failure));

    tunnel.set_status("starting", "正在换节点重连").await;
    assert!(tunnel.failed_since().await.is_none());
    tunnel
        .set_status("failed", "openvpn 退出: exit status 1")
        .await;
    tunnel.set_up("203.0.113.10".into()).await;
    assert!(tunnel.failed_since().await.is_none());
}

#[test]
fn warp_check_window_has_floor_and_scales_with_interval() {
    assert_eq!(warp_check_window(10), Duration::from_secs(45));
    assert_eq!(warp_check_window(30), Duration::from_secs(120));
    assert_eq!(warp_check_window(0), Duration::from_secs(45));
}

#[test]
fn failed_exit_retry_requires_warp_failure_and_elapsed_timeout() {
    let timeout = Duration::from_secs(60);
    let fresh = std::time::Instant::now();
    let expired = fresh - Duration::from_secs(61);

    assert!(!failed_exit_retry_due("failed", true, None, timeout));
    assert!(!failed_exit_retry_due("failed", true, Some(fresh), timeout));
    assert!(failed_exit_retry_due(
        "failed",
        true,
        Some(expired),
        timeout
    ));
    assert!(!failed_exit_retry_due(
        "failed",
        false,
        Some(expired),
        timeout
    ));
    assert!(!failed_exit_retry_due(
        "starting",
        true,
        Some(expired),
        timeout
    ));
    assert!(!failed_exit_retry_due("up", true, Some(expired), timeout));
}

#[tokio::test]
async fn automatic_switch_respects_dwell_and_cooldown_but_not_hard_failure() {
    let temporary = tempfile::tempdir().unwrap();
    let manager = manager(temporary.path());
    *manager.settings.write().await = WebSettings {
        conn: crate::config::ConnSettings {
            smart_selection: true,
            min_dwell_secs: 60,
            switch_cooldown_secs: 30,
            ..crate::config::ConnSettings::defaults()
        },
        ..WebSettings::default()
    }
    .normalized();
    let runtime = Arc::new(MockRuntime::new(new_socks_cred(), false));
    let tunnel = Tunnel::new(1, 30_001, new_socks_cred(), node("node-1"), runtime);
    tunnel.set_up("203.0.113.10".into()).await;
    assert!(!manager.automatic_switch_allowed(&tunnel, false).await);
    assert!(manager.automatic_switch_allowed(&tunnel, true).await);
    {
        let mut inner = tunnel.inner.lock().await;
        inner.up_since = Some(Instant::now() - Duration::from_secs(61));
        inner.last_switch_at = Some(Instant::now() - Duration::from_secs(31));
    }
    assert!(manager.automatic_switch_allowed(&tunnel, false).await);
}

#[tokio::test]
async fn exits_prefer_live_vpn_gate_node_stats() {
    let temporary = tempfile::tempdir().unwrap();
    let manager = manager(temporary.path());
    manager
        .nodes
        .replace(vec![Node {
            hostname: "node-1".into(),
            sessions: 12,
            speed_mbps: 300.0,
            stats_updated: Some(Utc::now()),
            ..Node::default()
        }])
        .await;

    let runtime = Arc::new(MockRuntime::new(new_socks_cred(), false));
    let tunnel = Tunnel::new(1, 30_001, new_socks_cred(), node("node-1"), runtime);
    manager.tunnels.lock().await.insert(1, tunnel);

    let exit = manager.exits().await.remove(0);
    assert_eq!(exit.node_sessions, 12);
    assert!((exit.node_speed - 300.0).abs() < f64::EPSILON);
    assert_eq!(exit.node_stats_source, "live");
    assert!(exit.node_stats_at.is_some());
}

#[tokio::test]
async fn exits_keep_last_known_node_stats_when_gate_list_changes() {
    let temporary = tempfile::tempdir().unwrap();
    let manager = manager(temporary.path());
    let stored = Node {
        hostname: "node-old".into(),
        speed_mbps: 200.0,
        sessions: 9,
        stats_updated: Some(Utc::now()),
        ..Node::default()
    };
    let runtime = Arc::new(MockRuntime::new(new_socks_cred(), false));
    let tunnel = Tunnel::new(1, 30_001, new_socks_cred(), stored, runtime);
    manager.tunnels.lock().await.insert(1, tunnel);
    manager
        .nodes
        .replace(vec![Node {
            hostname: "node-other".into(),
            ..Node::default()
        }])
        .await;

    let exit = manager.exits().await.remove(0);
    assert_eq!(exit.node_sessions, 9);
    assert_eq!(exit.node_stats_source, "last_known");
}

fn verdict(ip: &str, line: &str, quality: &str, address: &str) -> IpQuality {
    let pass = line == "家庭宽带" && quality == "原生 IP" && address == "单播 IP";
    IpQuality {
        ip: ip.into(),
        line_type: line.into(),
        quality_type: quality.into(),
        address_type: address.into(),
        score: if pass { 90 } else { 40 },
        hosting: !pass,
        proxy_type: String::new(),
        checked_at: Utc::now(),
        classified: true,
        pass,
    }
}

async fn quality_manager(dir: &Path, strict: bool) -> Arc<Manager> {
    let manager = manager(dir);
    *manager.settings.write().await = WebSettings {
        conn: ConnSettings {
            ip_quality_strict: strict,
            ..ConnSettings::defaults()
        },
        ..WebSettings::default()
    }
    .normalized();
    manager
}

fn node_at(name: &str, ip: &str) -> Node {
    Node {
        hostname: name.into(),
        ip: ip.into(),
        country_code: "JP".into(),
        country: "Japan".into(),
        residential: true,
        ..Node::default()
    }
}

#[tokio::test]
async fn strict_quality_refuses_a_data_center_exit_and_keeps_trying() {
    let temporary = tempfile::tempdir().unwrap();
    let manager = quality_manager(temporary.path(), true).await;
    manager
        .nodes
        .replace(vec![node("node-1"), node("node-2")])
        .await;
    let runtime = Arc::new(MockRuntime::new(new_socks_cred(), false));
    let tunnel = Tunnel::new(1, 30_001, new_socks_cred(), node("node-1"), runtime.clone());
    manager.tunnels.lock().await.insert(1, tunnel.clone());
    manager
        .quality
        .remember(verdict("203.0.113.10", "IDC 机房", "原生 IP", "单播 IP"))
        .await;

    let (ok, why) = manager
        .try_candidates(&tunnel, false, false, tunnel.generation())
        .await;
    assert!(!ok, "机房出口不能算建立成功");
    assert!(why.contains("IDC 机房"), "{why}");
    assert_eq!(runtime.starts.load(Ordering::SeqCst), 2);
    assert_eq!(runtime.stops.load(Ordering::SeqCst), 2);
    assert_ne!(tunnel.status().await, "up");
}

#[tokio::test]
async fn strict_quality_accepts_a_verified_home_broadband_exit() {
    let temporary = tempfile::tempdir().unwrap();
    let manager = quality_manager(temporary.path(), true).await;
    manager.nodes.replace(vec![node("node-1")]).await;
    let runtime = Arc::new(MockRuntime::new(new_socks_cred(), false));
    let tunnel = Tunnel::new(1, 30_001, new_socks_cred(), node("node-1"), runtime.clone());
    manager.tunnels.lock().await.insert(1, tunnel.clone());
    manager
        .quality
        .remember(verdict("203.0.113.10", "家庭宽带", "原生 IP", "单播 IP"))
        .await;

    let (ok, why) = manager
        .try_candidates(&tunnel, false, false, tunnel.generation())
        .await;
    assert!(ok, "{why}");
    assert_eq!(tunnel.status().await, "up");
    assert_eq!(runtime.starts.load(Ordering::SeqCst), 1);
    assert_eq!(runtime.stops.load(Ordering::SeqCst), 0);

    let exit = manager.exits().await.remove(0);
    assert!(exit.ip_quality.as_ref().unwrap().pass);
}

#[tokio::test]
async fn quality_gate_is_skipped_when_the_switch_is_off() {
    let temporary = tempfile::tempdir().unwrap();
    let manager = quality_manager(temporary.path(), false).await;
    manager.nodes.replace(vec![node("node-1")]).await;
    let runtime = Arc::new(MockRuntime::new(new_socks_cred(), false));
    let tunnel = Tunnel::new(1, 30_001, new_socks_cred(), node("node-1"), runtime.clone());
    manager.tunnels.lock().await.insert(1, tunnel.clone());
    manager
        .quality
        .remember(verdict("203.0.113.10", "IDC 机房", "原生 IP", "单播 IP"))
        .await;

    let (ok, _) = manager
        .try_candidates(&tunnel, false, false, tunnel.generation())
        .await;
    assert!(ok, "开关关掉就不该拦出口");
    assert_eq!(tunnel.status().await, "up");
}

#[tokio::test]
async fn strict_quality_excludes_rejected_node_ips_before_dialing() {
    let temporary = tempfile::tempdir().unwrap();
    let manager = quality_manager(temporary.path(), true).await;
    manager
        .nodes
        .replace(vec![
            node_at("node-a", "1.1.1.1"),
            node_at("node-b", "2.2.2.2"),
        ])
        .await;
    let runtime = Arc::new(MockRuntime::new(new_socks_cred(), false));
    let tunnel = Tunnel::new(
        1,
        30_001,
        new_socks_cred(),
        node_at("node-a", "1.1.1.1"),
        runtime,
    );
    manager.tunnels.lock().await.insert(1, tunnel.clone());
    manager
        .quality
        .remember(verdict("2.2.2.2", "IDC 机房", "原生 IP", "单播 IP"))
        .await;

    let hosts: Vec<_> = manager
        .candidates_for(&tunnel, false)
        .await
        .into_iter()
        .map(|candidate| candidate.hostname)
        .collect();
    assert!(!hosts.contains(&"node-b".to_string()), "{hosts:?}");
}

#[tokio::test]
async fn enforce_exit_quality_switches_away_from_a_rejected_exit() {
    let temporary = tempfile::tempdir().unwrap();
    let manager = quality_manager(temporary.path(), true).await;
    manager.nodes.replace(vec![node("node-1")]).await;
    let runtime = Arc::new(MockRuntime::new(new_socks_cred(), false));
    let tunnel = Tunnel::new(1, 30_001, new_socks_cred(), node("node-1"), runtime);
    tunnel.set_up("203.0.113.10".into()).await;
    manager.tunnels.lock().await.insert(1, tunnel.clone());
    manager
        .quality
        .remember(verdict("203.0.113.10", "静态 ISP", "原生 IP", "单播 IP"))
        .await;

    manager.enforce_exit_quality().await;
    assert_eq!(tunnel.status().await, "starting");
    assert!(tunnel.exit_ip().await.is_empty());
    manager.shutdown().await;
}

#[test]
fn chain_peer_prefers_other_country_then_other_host() {
    let hop1 = node("a");
    let peer = node("b"); // 同属 JP
    let far = Node {
        hostname: "c".into(),
        country_code: "US".into(),
        ..node("c")
    };
    let pool = [hop1.clone(), peer.clone(), far.clone()];
    let picked = chain_peer(&hop1, &pool).expect("should find a peer");
    assert_eq!(picked.hostname, "c", "优先不同国家的节点当第二跳");

    let pool = [peer.clone(), hop1.clone()];
    let picked = chain_peer(&hop1, &pool).expect("should fall back to another host");
    assert_eq!(picked.hostname, "b");

    let pool = [hop1.clone()];
    assert!(chain_peer(&hop1, &pool).is_none());
}

#[test]
fn node_fetch_source_allows_direct_bootstrap_only_without_online_exits() {
    // 0 条在线出口 = 首次引导，必须允许母机直连，否则新装机器永远拿不到节点列表。
    assert!(!proxy_first_for_nodes(0));
    // 只要有在线出口就先走隧道，母机真实 IP 不该出现在 vpngate 的访问日志里。
    assert!(proxy_first_for_nodes(1));
    assert!(proxy_first_for_nodes(MAX_EXITS));
}

#[tokio::test]
async fn online_exit_count_only_counts_exits_that_are_up() {
    let temporary = tempfile::tempdir().unwrap();
    let manager = manager(temporary.path());
    assert_eq!(manager.online_exit_count().await, 0);
    assert!(!proxy_first_for_nodes(manager.online_exit_count().await));

    let up = Tunnel::new(
        1,
        30_001,
        new_socks_cred(),
        node("node-up"),
        Arc::new(MockRuntime::new(new_socks_cred(), false)),
    );
    up.set_status("up", "").await;
    let down = Tunnel::new(
        2,
        30_002,
        new_socks_cred(),
        node("node-down"),
        Arc::new(MockRuntime::new(new_socks_cred(), false)),
    );
    down.set_status("failed", "连不上").await;
    manager.tunnels.lock().await.insert(1, up);
    manager.tunnels.lock().await.insert(2, down);

    assert_eq!(manager.online_exit_count().await, 1);
    assert!(proxy_first_for_nodes(manager.online_exit_count().await));
}

#[tokio::test]
async fn strict_countries_keep_replacement_inside_selected_regions() {
    let temporary = tempfile::tempdir().unwrap();
    let manager = manager(temporary.path());
    let mut us = node("node-us");
    us.country_code = "US".into();
    let mut jp = node("node-jp");
    jp.country_code = "JP".into();
    manager.nodes.replace(vec![us.clone(), jp]).await;
    manager
        .update_settings(WebSettings {
            conn: ConnSettings {
                strict_countries: vec!["JP".to_string()],
                ..ConnSettings::defaults()
            },
            ..WebSettings::default()
        })
        .await
        .unwrap();
    let runtime = Arc::new(MockRuntime::new(new_socks_cred(), false));
    let tunnel = Tunnel::new(1, 30_101, new_socks_cred(), us, runtime);
    manager.tunnels.lock().await.insert(1, tunnel.clone());

    let picks = manager.candidates_for(&tunnel, true).await;
    let codes: Vec<_> = picks.iter().map(|n| n.country_code.clone()).collect();
    assert!(
        codes.iter().all(|code| code == "JP"),
        "补位出现别国节点: {codes:?}"
    );
    assert!(
        !picks.iter().any(|n| n.hostname == "node-us"),
        "当前节点在别国时不能被塞回候选，严格国家会绕过去"
    );
    assert!(
        !picks.is_empty(),
        "同区优先要让位给国家闸门，否则一条候选都排不出来"
    );
}
