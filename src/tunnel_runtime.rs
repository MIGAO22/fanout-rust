use anyhow::{anyhow, bail, Context, Result};
use async_trait::async_trait;
use std::sync::Mutex as StdMutex;
use std::{
    collections::HashMap,
    net::{Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, OnceLock,
    },
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    sync::{watch, Mutex, RwLock},
    time::sleep,
};
use tokio_util::sync::CancellationToken;

use crate::{
    config::WebSettings,
    instance::Instance,
    models::{Node, SocksCred},
    netns::{
        netns_has_default, route_has_default, tun0_up, tun_up, wait_device_up, wait_tun_up, Netns,
        NetnsDialer,
    },
    nodes::{compression_off_args, data_cipher_args, node_supports_aead},
    observability::{ObservabilityStore, TrafficCounters},
    process::{
        openvpn_paths, output_command, ovpn_log_hint, ovpn_tuning, spawn_openvpn_in_netns, OvpnProc,
    },
    runtime::{TunnelFactory, TunnelRuntime},
    socks5::{DialGuard, DialNetwork, DialSocket, SocksDialer},
    util::{one_line, write_file},
    warp_logic::{
        warp_budget, warp_exit_is_transit_only, warp_gate_ips, warp_gate_names, warp_openvpn_args,
        warp_path_mtu, warp_pull_filters, WarpAccount,
    },
    warp_runtime::WarpService,
};

const EXIT_IP_ORACLES: &[&str] = &[
    "http://api.ipify.org",
    "http://ipv4.icanhazip.com",
    "http://4.ident.me",
    "http://ifconfig.me/ip",
    "http://ipecho.net/plain",
];
/// 把 `http://host/path` 拆成 (host, path)，只接受明文 http。
/// 用 `find` 而不是 `split_once`，否则前导斜杠会被吃掉，请求行变成非法的 `GET ip HTTP/1.0`。
fn split_oracle(url: &str) -> Option<(&str, &str)> {
    let rest = url.strip_prefix("http://")?;
    match rest.find('/') {
        Some(at) => Some((&rest[..at], &rest[at..])),
        None => Some((rest, "/")),
    }
}

/// 在指定网络命名空间里做一次明文 HTTP/1.0 GET，取响应体里的 IPv4。
/// 替代 `ip netns exec <ns> curl ...`：后者每轮每条隧道都要 fork 两个进程、
/// 加载 CA bundle 并做完整握手，在单核低配机器上是最大的探测开销。
async fn probe_http_in_netns(namespace: &str, host: &str, path: &str) -> Option<Ipv4Addr> {
    let dialer = NetnsDialer::new(namespace);
    let mut stream = dialer.dial_tcp_host(host.to_string(), 80).await.ok()?;
    let request = format!(
        "GET {path} HTTP/1.0\r\nHost: {host}\r\nUser-Agent: curl/8.5.0\r\nAccept: */*\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).await.ok()?;
    let mut body = Vec::new();
    stream.read_to_end(&mut body).await.ok()?;
    let text = String::from_utf8_lossy(&body).into_owned();
    let payload = text.rsplit("\r\n\r\n").next().unwrap_or("");
    payload
        .trim()
        .lines()
        .next()?
        .trim()
        .parse::<Ipv4Addr>()
        .ok()
}

const DNS_CACHE_TTL: Duration = Duration::from_secs(60);
const DNS_CACHE_LIMIT: usize = 4096;

type DnsCacheKey = (String, String, u16);
type DnsCache = StdMutex<HashMap<DnsCacheKey, (Vec<SocketAddr>, Instant)>>;

type DnsInflightResult = std::result::Result<Vec<SocketAddr>, String>;
type DnsInflight = StdMutex<HashMap<DnsCacheKey, Arc<watch::Sender<Option<DnsInflightResult>>>>>;

static DNS_CACHE: OnceLock<DnsCache> = OnceLock::new();
static DNS_INFLIGHT: OnceLock<DnsInflight> = OnceLock::new();

fn dns_cache() -> &'static DnsCache {
    DNS_CACHE.get_or_init(|| StdMutex::new(HashMap::new()))
}

fn dns_inflight() -> &'static DnsInflight {
    DNS_INFLIGHT.get_or_init(|| StdMutex::new(HashMap::new()))
}

struct DnsOwnerGuard {
    key: DnsCacheKey,
    sender: Arc<watch::Sender<Option<DnsInflightResult>>>,
    completed: bool,
}

impl DnsOwnerGuard {
    fn complete(mut self) {
        self.completed = true;
    }
}

impl Drop for DnsOwnerGuard {
    fn drop(&mut self) {
        if self.completed {
            return;
        }
        let mut inflight = lock_unpoisoned(dns_inflight());
        if inflight
            .get(&self.key)
            .is_some_and(|current| Arc::ptr_eq(current, &self.sender))
        {
            inflight.remove(&self.key);
        }
        drop(inflight);
        let _ = self.sender.send(Some(Err("DNS 解析任务已取消".into())));
    }
}

fn cached_ipv4_targets(key: &DnsCacheKey) -> Option<Vec<SocketAddr>> {
    lock_unpoisoned(dns_cache())
        .get(key)
        .filter(|(_, at)| at.elapsed() < DNS_CACHE_TTL)
        .map(|(addresses, _)| addresses.clone())
}

/// 清空域名解析缓存：切换 DoH 开关后让后续连接重新按新路径解析。
pub fn flush_dns_cache() {
    lock_unpoisoned(dns_cache()).clear();
}

const DOH_ENDPOINTS: &[&str] = &[
    // Cloudflare：JSON 需要 accept 头；Google：JSON 直接可用。
    "https://1.1.1.1/dns-query",
    "https://8.8.8.8/resolve",
];

fn doh_client() -> &'static reqwest::Client {
    static CLIENT: OnceLock<reqwest::Client> = OnceLock::new();
    CLIENT.get_or_init(|| {
        reqwest::Client::builder()
            .timeout(Duration::from_secs(4))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new())
    })
}

/// 从 DoH JSON 响应里取 A 记录。Cloudflare/Google 的 JSON 结构一致。
fn parse_doh_answers(body: &str) -> Vec<Ipv4Addr> {
    let Ok(value) = serde_json::from_str::<serde_json::Value>(body) else {
        return Vec::new();
    };
    value
        .get("Answer")
        .and_then(|answers| answers.as_array())
        .map(|answers| {
            answers
                .iter()
                .filter(|answer| answer.get("type").and_then(|kind| kind.as_u64()) == Some(1))
                .filter_map(|answer| answer.get("data").and_then(|data| data.as_str()))
                .filter_map(|data| data.parse::<Ipv4Addr>().ok())
                .collect()
        })
        .unwrap_or_default()
}

async fn doh_resolve(host: &str, port: u16) -> Result<Vec<SocketAddr>> {
    let encoded = urlencoding::encode(host);
    let mut last = "DoH 解析失败".to_string();
    for endpoint in DOH_ENDPOINTS {
        let url = format!("{endpoint}?name={encoded}&type=A");
        let response = doh_client()
            .get(&url)
            .header(reqwest::header::ACCEPT, "application/dns-json")
            .send()
            .await;
        match response {
            Ok(response) => match response.error_for_status() {
                Ok(response) => match response.text().await {
                    Ok(body) => {
                        let addresses: Vec<SocketAddr> = parse_doh_answers(&body)
                            .into_iter()
                            .map(|ip| SocketAddr::from((ip, port)))
                            .collect();
                        if !addresses.is_empty() {
                            return Ok(addresses);
                        }
                        last = format!("DoH 没有返回 A 记录（{endpoint}）");
                    }
                    Err(error) => last = format!("DoH 响应读取失败: {error}"),
                },
                Err(error) => last = format!("DoH 状态异常: {error}"),
            },
            Err(error) => last = format!("DoH 请求失败: {error}"),
        }
    }
    anyhow::bail!("{last}")
}

async fn resolve_ipv4_targets(
    dialer: &NetnsDialer,
    addr: &str,
    doh: bool,
) -> Result<Vec<SocketAddr>> {
    let (host, port) = addr
        .rsplit_once(':')
        .ok_or_else(|| anyhow!("目标地址格式错误: {addr}"))?;
    let port = port
        .parse::<u16>()
        .map_err(|_| anyhow!("目标端口无效: {addr}"))?;
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        return Ok(vec![SocketAddr::from((ip, port))]);
    }
    let key = (dialer.namespace().to_string(), host.to_string(), port);
    loop {
        if let Some(cached) = cached_ipv4_targets(&key) {
            return Ok(cached);
        }
        let (sender, owner) = {
            let mut inflight = lock_unpoisoned(dns_inflight());
            if let Some(sender) = inflight.get(&key) {
                (Arc::clone(sender), false)
            } else {
                let (sender, _) = watch::channel(None);
                let sender = Arc::new(sender);
                inflight.insert(key.clone(), Arc::clone(&sender));
                (sender, true)
            }
        };
        if !owner {
            let mut receiver = sender.subscribe();
            loop {
                if let Some(result) = receiver.borrow().clone() {
                    return match result {
                        Ok(addresses) => Ok(addresses),
                        Err(message) => Err(anyhow!(message)),
                    };
                }
                if receiver.changed().await.is_err() {
                    return Err(anyhow!("DNS 解析任务已取消"));
                }
            }
        }
        let guard = DnsOwnerGuard {
            key: key.clone(),
            sender: Arc::clone(&sender),
            completed: false,
        };
        // DoH 开关打开时域名解析走加密 DNS（出口志愿者看不到明文查询）；
        // DoH 全部端点失败才回退隧道内解析，保证可用性。
        let result = if doh {
            match doh_resolve(host, port).await {
                Ok(addresses) => Ok(addresses),
                Err(error) => {
                    tracing::debug!("DoH 解析 {host} 失败，回退隧道内解析: {error:#}");
                    dialer.resolve_ipv4(host, port).await
                }
            }
        } else {
            dialer.resolve_ipv4(host, port).await
        };
        let stored = match &result {
            Ok(addresses) => Ok(addresses.clone()),
            Err(error) => Err(format!("解析目标 {addr} 失败: {error:#}")),
        };
        if result.is_ok() {
            let mut cache = lock_unpoisoned(dns_cache());
            if cache.len() >= DNS_CACHE_LIMIT {
                cache.clear();
            }
            cache.insert(
                key.clone(),
                (stored.as_ref().unwrap().clone(), Instant::now()),
            );
        }
        {
            let mut inflight = lock_unpoisoned(dns_inflight());
            if inflight
                .get(&key)
                .is_some_and(|current| Arc::ptr_eq(current, &sender))
            {
                inflight.remove(&key);
            }
        }
        let _ = sender.send(Some(stored.clone()));
        guard.complete();
        return match result {
            Ok(addresses) => Ok(addresses),
            Err(error) => Err(error.context(format!("解析目标 {addr} 失败"))),
        };
    }
}

fn lock_unpoisoned<T>(mutex: &StdMutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// 明文端口：这些端口上的流量不交给 VPN Gate 公共节点。
pub const PLAINTEXT_PORTS: &[u16] = &[80];

/// 明文流量专用的 WARP 命名空间占用的槽位，全进程只建一个。
const TRANSIT_SLOT: usize = 250;

fn is_plaintext_port(port: u16) -> bool {
    PLAINTEXT_PORTS.contains(&port)
}

/// 建好只挂 WARP、不起 openvpn 的命名空间，流量从 Cloudflare 出口；已存在就复用。
async fn ensure_transit(instance: &Instance, warp: &WarpService) -> Result<NetnsDialer> {
    static CELL: OnceLock<Mutex<Option<NetnsDialer>>> = OnceLock::new();
    let cell = CELL.get_or_init(|| Mutex::new(None));
    let mut guard = cell.lock().await;
    if let Some(dialer) = guard.as_ref() {
        return Ok(dialer.clone());
    }
    let netns = Netns::new(instance.clone(), TRANSIT_SLOT);
    netns.setup(&["8.8.8.8".to_string()])?;
    if let Err(error) = warp.setup_transit(&netns).await {
        netns.teardown();
        return Err(error);
    }
    let dialer = NetnsDialer::new(netns.name());
    *guard = Some(dialer.clone());
    Ok(dialer)
}

pub struct NetnsSocksDialer {
    dialer: NetnsDialer,
    traffic: Arc<TrafficCounters>,
    settings: Arc<RwLock<WebSettings>>,
    instance: Instance,
    warp: Option<Arc<WarpService>>,
}

impl NetnsSocksDialer {
    /// 明文流量按设置走 VPS 直连，或走只挂 WARP 的专用命名空间。
    async fn dial_plaintext(
        &self,
        network: DialNetwork,
        addr: &str,
        doh: bool,
        mode: &str,
    ) -> Result<DialSocket> {
        if mode == "warp" {
            let warp = self
                .warp
                .as_ref()
                .ok_or_else(|| anyhow!("明文流量交给 WARP 需要 WARP 服务已加载"))?;
            let transit = ensure_transit(&self.instance, warp).await?;
            let targets = resolve_ipv4_targets(&transit, addr, doh).await?;
            if network == DialNetwork::Udp {
                let target = targets
                    .first()
                    .copied()
                    .ok_or_else(|| anyhow!("目标 {addr} 没有 IPv4 地址"))?;
                return transit
                    .dial_udp(target)
                    .await
                    .map(DialSocket::Udp)
                    .map_err(Into::into);
            }
            let mut last_error = None;
            for target in targets {
                match transit.dial_tcp(target).await {
                    Ok(stream) => return Ok(DialSocket::Tcp(stream)),
                    Err(error) => last_error = Some(error),
                }
            }
            return Err(last_error.unwrap_or_else(|| anyhow!("目标 {addr} 没有 IPv4 地址")));
        }
        let (host, port_text) = addr
            .rsplit_once(':')
            .ok_or_else(|| anyhow!("目标地址格式错误: {addr}"))?;
        let port: u16 = port_text
            .parse()
            .map_err(|_| anyhow!("目标端口无效: {addr}"))?;
        let targets: Vec<SocketAddr> = if let Ok(ip) = host.parse::<Ipv4Addr>() {
            vec![SocketAddr::from((ip, port))]
        } else if doh {
            doh_resolve(host, port).await?
        } else {
            tokio::net::lookup_host((host, port))
                .await?
                .filter(|address| address.is_ipv4())
                .collect()
        };
        if network == DialNetwork::Udp {
            let target = targets
                .first()
                .copied()
                .ok_or_else(|| anyhow!("目标 {addr} 没有 IPv4 地址"))?;
            let socket = tokio::net::UdpSocket::bind("0.0.0.0:0").await?;
            socket.connect(target).await?;
            return Ok(DialSocket::Udp(socket));
        }
        let mut last_error = None;
        for target in targets {
            match tokio::net::TcpStream::connect(target).await {
                Ok(stream) => return Ok(DialSocket::Tcp(stream)),
                Err(error) => last_error = Some(anyhow!(error)),
            }
        }
        Err(last_error.unwrap_or_else(|| anyhow!("目标 {addr} 没有 IPv4 地址")))
    }
}

#[async_trait]
impl SocksDialer for NetnsSocksDialer {
    async fn dial(&self, network: DialNetwork, addr: &str) -> Result<DialSocket> {
        let (doh, escape, mode) = {
            let settings = self.settings.read().await;
            (
                settings.dns.doh,
                settings.conn.plaintext_escape,
                settings.conn.plaintext_escape_mode.clone(),
            )
        };
        let port = addr
            .rsplit_once(':')
            .and_then(|(_, port)| port.parse::<u16>().ok())
            .unwrap_or(0);
        if escape && is_plaintext_port(port) {
            return self.dial_plaintext(network, addr, doh, &mode).await;
        }
        let targets = resolve_ipv4_targets(&self.dialer, addr, doh).await?;
        if network == DialNetwork::Udp {
            let target = targets
                .first()
                .copied()
                .ok_or_else(|| anyhow!("目标 {addr} 没有 IPv4 地址"))?;
            return self
                .dialer
                .dial_udp(target)
                .await
                .map(DialSocket::Udp)
                .map_err(Into::into);
        }
        let mut last_error = None;
        for target in targets {
            match self.dialer.dial_tcp(target).await {
                Ok(stream) => return Ok(DialSocket::Tcp(stream)),
                Err(error) => last_error = Some(error),
            }
        }
        Err(last_error.unwrap_or_else(|| anyhow!("目标 {addr} 没有 IPv4 地址")))
    }

    async fn dial_guarded(
        &self,
        network: DialNetwork,
        addr: &str,
    ) -> Result<(DialSocket, DialGuard)> {
        let socket = self.dial(network, addr).await?;
        Ok((socket, DialGuard::counted(Arc::clone(&self.traffic))))
    }
}

pub struct LinuxTunnelRuntime {
    slot: usize,
    port: u16,
    dir: PathBuf,
    instance: Instance,
    netns: Netns,
    socks_dialer: OnceLock<Arc<dyn SocksDialer>>,
    traffic: Arc<TrafficCounters>,
    settings: Arc<RwLock<WebSettings>>,
    warp: Option<Arc<WarpService>>,
    node: RwLock<Option<Node>>,
    cred: Arc<RwLock<SocksCred>>,
    proc: Mutex<Option<OvpnProc>>,
    /// 双跳模式下第二跳（tun1）的 openvpn 进程。
    chain_proc: Mutex<Option<OvpnProc>>,
    chain_active: AtomicBool,
    listener: Mutex<Option<Arc<TcpListener>>>,
    accepting: AtomicBool,
    lifecycle: Mutex<()>,
    stop: Mutex<CancellationToken>,
    dead: Arc<StdMutex<Option<String>>>,
}

impl LinuxTunnelRuntime {
    fn new(
        slot: usize,
        port: u16,
        cred: SocksCred,
        dir: &Path,
        instance: Instance,
        settings: Arc<RwLock<WebSettings>>,
        warp: Option<Arc<WarpService>>,
        traffic: Arc<TrafficCounters>,
    ) -> Self {
        let netns = Netns::new(instance.clone(), slot);
        Self {
            slot,
            port,
            dir: dir.to_path_buf(),
            instance,
            netns,
            socks_dialer: OnceLock::new(),
            traffic,
            settings,
            warp,
            node: RwLock::new(None),
            cred: Arc::new(RwLock::new(cred)),
            proc: Mutex::new(None),
            chain_proc: Mutex::new(None),
            chain_active: AtomicBool::new(false),
            listener: Mutex::new(None),
            accepting: AtomicBool::new(false),
            lifecycle: Mutex::new(()),
            stop: Mutex::new(CancellationToken::new()),
            dead: Arc::new(StdMutex::new(None)),
        }
    }

    async fn stop_old(&self) {
        self.accepting.store(false, Ordering::Release);
        {
            let mut stop = self.stop.lock().await;
            stop.cancel();
            *stop = CancellationToken::new();
        }
        self.listener.lock().await.take();
        if let Some(p) = self.chain_proc.lock().await.take() {
            p.kill();
            let _ = tokio::time::timeout(Duration::from_secs(3), p.wait_for_exit()).await;
        }
        self.chain_active.store(false, Ordering::Release);
        if let Some(p) = self.proc.lock().await.take() {
            p.kill();
            let _ = tokio::time::timeout(Duration::from_secs(3), p.wait_for_exit()).await;
        }
        self.netns.teardown();
    }

    async fn resolve_direct_ips(&self, node: &Node) -> Vec<String> {
        let mut ips = warp_gate_ips(&node.config, &node.ip);
        for host in warp_gate_names(&node.config) {
            if let Ok(addrs) = tokio::net::lookup_host((host.as_str(), 0)).await {
                for a in addrs.filter(|a| matches!(a, SocketAddr::V4(_))) {
                    let ip = a.ip().to_string();
                    if !ips.contains(&ip) {
                        ips.push(ip);
                    }
                }
            }
        }
        ips
    }

    fn openvpn_binary(&self) -> String {
        if let Ok(v) = std::env::var("FANOUT_OPENVPN_BIN") {
            return v;
        }
        "openvpn".into()
    }

    async fn start_listener(&self) -> Result<()> {
        let listener = TcpListener::bind(("0.0.0.0", self.port))
            .await
            .with_context(|| format!("监听 SOCKS5 0.0.0.0:{} 失败", self.port))?;
        let listener = Arc::new(listener);
        *self.listener.lock().await = Some(listener.clone());
        self.accepting.store(true, Ordering::Release);
        let ns = self.netns.name();
        let dialer = Arc::new(NetnsSocksDialer {
            dialer: NetnsDialer::new(ns),
            traffic: self.traffic.clone(),
            settings: Arc::clone(&self.settings),
            instance: self.instance.clone(),
            warp: self.warp.clone(),
        });
        let cred = self.cred.clone();
        let accepting = Arc::new(AtomicBool::new(true));
        self.accepting.store(true, Ordering::Release);
        let stop = self.stop.lock().await.clone();
        let port = self.port;
        tokio::spawn(async move {
            loop {
                if !accepting.load(Ordering::Acquire) {
                    break;
                }
                tokio::select! {
                    accepted = listener.accept() => {
                        match accepted {
                            Ok((stream, _)) => {
                                let c = cred.read().await.clone();
                                let d = dialer.clone();
                                let stop = stop.clone();
                                tokio::spawn(async move {
                                    tokio::select! {
                                        _ = crate::socks5::serve_socks(stream, Some(&c), d.as_ref()) => {}
                                        _ = stop.cancelled() => {}
                                    }
                                });
                            }
                            Err(error)
                                if matches!(
                                    error.kind(),
                                    std::io::ErrorKind::ConnectionAborted
                                        | std::io::ErrorKind::Interrupted
                                        | std::io::ErrorKind::WouldBlock
                                ) => continue,
                            Err(error) => {
                                tracing::warn!("SOCKS5 {port} 接受连接失败，稍后重试: {error}");
                                sleep(Duration::from_millis(100)).await;
                            }
                        }
                    }
                    _ = stop.cancelled() => break,
                }
            }
        });
        Ok(())
    }

    async fn start_inner(&self, node: &Node, chain: Option<&Node>) -> Result<String> {
        let _lifecycle = self.lifecycle.lock().await;
        self.stop_old().await;
        *self.dead.lock().unwrap_or_else(|p| p.into_inner()) = None;
        let direct = self.resolve_direct_ips(node).await;
        self.netns.setup(&direct)?;
        *self.node.write().await = Some(node.clone());
        let settings = self.settings.read().await.clone();
        let acc: Option<WarpAccount> = if settings.warp().enabled {
            let svc = self
                .warp
                .as_ref()
                .ok_or_else(|| anyhow!("WARP 中转已开启，但注册服务未加载"))?;
            let account = match svc.setup(&self.netns, node).await {
                Ok(account) => account,
                Err(error) => {
                    self.netns.teardown();
                    return Err(error);
                }
            };
            if !svc
                .wait(
                    &self.netns,
                    self.slot,
                    crate::warp_runtime::WARP_HANDSHAKE_BUDGET,
                )
                .await
            {
                self.netns.teardown();
                return Err(anyhow!("WARP 握手超时"));
            }
            Some(account)
        } else {
            None
        };
        let (cfg, auth, log) = openvpn_paths(&self.dir, &self.netns.name());
        write_file(&cfg, node.config.as_bytes(), 0o600)?;
        write_file(&auth, b"vpn\nvpn\n", 0o600)?;

        let bin = self.openvpn_binary();
        let version_bin = bin.clone();
        let version_out = tokio::task::spawn_blocking(move || {
            output_command(&version_bin, &["--version".into()])
        })
        .await??;
        let version_text = String::from_utf8_lossy(&version_out.stdout);
        let version = version_text
            .lines()
            .next()
            .unwrap_or("")
            .split_whitespace()
            .find(|p| p.chars().next().is_some_and(|c| c.is_ascii_digit()))
            .unwrap_or("")
            .to_string();
        let on = acc.is_some();
        let budget = warp_budget(Duration::from_secs(settings.conn.connect_budget), on);
        let (_, tun_mtu, mssfix) = warp_path_mtu(on, 1500);
        let aead_only = settings.conn.aead_only && node_supports_aead(&node.config);
        let mut args = vec![
            "--config".into(),
            cfg.to_string_lossy().to_string(),
            "--auth-user-pass".into(),
            auth.to_string_lossy().to_string(),
            "--auth-nocache".into(),
            "--dev".into(),
            "tun0".into(),
            "--verb".into(),
            "3".into(),
            "--log".into(),
            log.to_string_lossy().to_string(),
        ];
        args.extend(data_cipher_args(&version, aead_only));
        if aead_only {
            args.extend(compression_off_args(&version));
        }
        args.extend(warp_openvpn_args(on, tun_mtu));
        args.extend(warp_pull_filters(on, &version));
        args.extend(ovpn_tuning(budget, mssfix));

        let proc = spawn_openvpn_in_netns(&self.netns.name(), &bin, &args).await?;
        *self.proc.lock().await = Some(proc.clone());
        let ready = wait_tun_up(&proc, &self.netns.name(), budget).await;
        if let Err(e) = ready {
            let hint = ovpn_log_hint(&log);
            let why = if hint.is_empty() {
                e.to_string()
            } else {
                format!("{e}；{hint}")
            };
            self.stop_old().await;
            return Err(anyhow!(one_line(&why, 500)));
        }
        if let (Some(svc), Some(a)) = (&self.warp, &acc) {
            if let Err(error) = svc.split(&self.netns, node, a).await {
                self.stop_old().await;
                return Err(error);
            }
        }
        let watch = proc.clone();
        let watch_log = log.clone();
        let dead = self.dead.clone();
        tokio::spawn(async move {
            watch.watch_ovpn_exit(&watch_log).await;
            if let Some(why) = watch.dead_reason() {
                *dead.lock().unwrap_or_else(|p| p.into_inner()) = Some(why);
            }
        });
        self.chain_active.store(false, Ordering::Release);
        if let Some(chain_node) = chain {
            // 第二跳：OpenVPN 跑在第一跳的 netns 里（tun1），
            // 默认路由切到 tun1，而跳到跳2服务器的流量钉回 tun0。
            let chain_tag = format!("{}-chain", self.netns.name());
            let (chain_cfg, _, chain_log) = openvpn_paths(&self.dir, &chain_tag);
            write_file(&chain_cfg, chain_node.config.as_bytes(), 0o600)?;
            let mut chain_args = vec![
                "--config".into(),
                chain_cfg.to_string_lossy().to_string(),
                "--auth-user-pass".into(),
                auth.to_string_lossy().to_string(),
                "--auth-nocache".into(),
                "--dev".into(),
                "tun1".into(),
                "--verb".into(),
                "3".into(),
                "--log".into(),
                chain_log.to_string_lossy().to_string(),
            ];
            chain_args.extend(data_cipher_args(&version, aead_only));
            if aead_only {
                chain_args.extend(compression_off_args(&version));
            }
            chain_args.extend(warp_openvpn_args(on, tun_mtu));
            chain_args.extend(warp_pull_filters(on, &version));
            chain_args.extend(ovpn_tuning(budget, mssfix));
            let chain_proc =
                match spawn_openvpn_in_netns(&self.netns.name(), &bin, &chain_args).await {
                    Ok(proc) => proc,
                    Err(error) => {
                        self.stop_old().await;
                        return Err(anyhow!(
                            "第二跳 openvpn 启动失败（{}）: {error}",
                            chain_node.hostname
                        ));
                    }
                };
            *self.chain_proc.lock().await = Some(chain_proc.clone());
            let ready = wait_device_up(&chain_proc, &self.netns.name(), "tun1", budget).await;
            if let Err(error) = ready {
                let hint = ovpn_log_hint(&chain_log);
                let why = if hint.is_empty() {
                    error.to_string()
                } else {
                    format!("{error}；{hint}")
                };
                self.stop_old().await;
                return Err(anyhow!(one_line(
                    &format!("第二跳 {} 未就绪：{why}", chain_node.hostname),
                    500
                )));
            }
            for gate in warp_gate_ips(&chain_node.config, &chain_node.ip) {
                let args = vec![
                    "netns".into(),
                    self.netns.name(),
                    "ip".into(),
                    "route".into(),
                    "replace".into(),
                    format!("{gate}/32"),
                    "dev".into(),
                    "tun0".into(),
                ];
                if let Err(error) = output_command("ip", &args) {
                    self.stop_old().await;
                    return Err(anyhow!(
                        "第二跳服务器路由配置失败（{}）: {error}",
                        chain_node.hostname
                    ));
                }
            }
            let args = vec![
                "netns".into(),
                self.netns.name(),
                "ip".into(),
                "route".into(),
                "replace".into(),
                "default".into(),
                "dev".into(),
                "tun1".into(),
            ];
            if let Err(error) = output_command("ip", &args) {
                self.stop_old().await;
                return Err(anyhow!("第二跳默认路由配置失败: {error}"));
            }
            self.chain_active.store(true, Ordering::Release);
            let watch = chain_proc;
            let watch_log = chain_log;
            let dead = self.dead.clone();
            tokio::spawn(async move {
                watch.watch_ovpn_exit(&watch_log).await;
                if let Some(why) = watch.dead_reason() {
                    *dead.lock().unwrap_or_else(|p| p.into_inner()) = Some(format!("第二跳 {why}"));
                }
            });
            tracing::info!(
                "隧道 {} 双跳启用：{} -> {}",
                self.slot,
                node.hostname,
                chain_node.hostname
            );
        }
        if let Err(error) = self.start_listener().await {
            self.stop_old().await;
            return Err(error);
        }
        match self.probe_exit_ip().await {
            Ok(ip) => Ok(ip),
            Err(error) => {
                self.stop_old().await;
                Err(error)
            }
        }
    }
}

#[async_trait]
impl TunnelRuntime for LinuxTunnelRuntime {
    async fn start(&self, node: &Node) -> Result<String> {
        self.start_inner(node, None).await
    }

    async fn start_chain(&self, node: &Node, chain: Option<&Node>) -> Result<String> {
        self.start_inner(node, chain).await
    }

    async fn stop(&self) -> Result<()> {
        let _lifecycle = self.lifecycle.lock().await;
        self.stop_old().await;
        Ok(())
    }

    async fn set_cred(&self, cred: SocksCred) -> Result<()> {
        *self.cred.write().await = cred;
        Ok(())
    }

    async fn probe_exit_ip(&self) -> Result<String> {
        let timeout = self
            .settings
            .read()
            .await
            .conn
            .health_timeout
            .saturating_mul(2);
        let deadline = std::time::Instant::now() + Duration::from_secs(timeout);
        let mut reason = "没有可用探测源".to_string();
        // 先走进程内 HTTP 探测；拿不到再退回原来的 curl 子进程路径。
        for url in EXIT_IP_ORACLES {
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            if left.is_zero() {
                reason = "探测超时".into();
                break;
            }
            let Some((host, path)) = split_oracle(url) else {
                continue;
            };
            match tokio::time::timeout(left, probe_http_in_netns(&self.netns.name(), host, path))
                .await
            {
                Ok(Some(v4)) => {
                    let ip = v4.to_string();
                    if self.settings.read().await.warp().enabled && warp_exit_is_transit_only(&ip) {
                        reason = format!("出口只走到了 Cloudflare 中转（{ip}），没走节点");
                        continue;
                    }
                    return Ok(ip);
                }
                Ok(None) => reason = format!("进程内探测 {host} 没有拿到 IPv4"),
                Err(_) => {
                    reason = "探测超时".into();
                    break;
                }
            }
        }
        for url in EXIT_IP_ORACLES {
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            if left.is_zero() {
                reason = "探测超时".into();
                break;
            }
            let secs = left.as_secs().min(15).max(1);
            let args = vec![
                "netns".into(),
                "exec".into(),
                self.netns.name(),
                "curl".into(),
                "-s".into(),
                "--max-time".into(),
                secs.to_string(),
                (*url).into(),
            ];
            let probe = tokio::task::spawn_blocking(move || output_command("ip", &args)).await;
            match probe {
                Ok(Ok(out)) => {
                    let ip = String::from_utf8_lossy(&out.stdout).trim().to_string();
                    if let Ok(v4) = ip.parse::<Ipv4Addr>() {
                        if self.settings.read().await.warp().enabled
                            && warp_exit_is_transit_only(&ip)
                        {
                            reason = format!("出口只走到了 Cloudflare 中转（{ip}），没走节点");
                            continue;
                        }
                        return Ok(v4.to_string());
                    }
                    reason = format!("返回不是 IPv4: {}", one_line(&ip, 120));
                }
                Ok(Err(e)) => reason = e.to_string(),
                Err(e) => reason = format!("出口探测任务失败: {e}"),
            }
        }
        bail!("查询出口 IP 失败: {}", one_line(&reason, 300))
    }

    fn dead_reason(&self) -> Option<String> {
        self.dead.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }

    fn socks_dialer(&self) -> Arc<dyn SocksDialer> {
        self.socks_dialer
            .get_or_init(|| {
                Arc::new(NetnsSocksDialer {
                    dialer: NetnsDialer::new(self.netns.name()),
                    traffic: self.traffic.clone(),
                    settings: Arc::clone(&self.settings),
                    instance: self.instance.clone(),
                    warp: self.warp.clone(),
                })
            })
            .clone()
    }

    async fn healthy(&self) -> bool {
        if !tun0_up(&self.netns.name()) {
            return false;
        }
        if self.chain_active.load(Ordering::Acquire) && !tun_up(&self.netns.name(), "tun1") {
            return false;
        }
        if self.settings.read().await.warp().enabled {
            return self.transit_status().await.1;
        }
        netns_has_default(&self.netns.name())
    }

    async fn local_ready(&self) -> Result<()> {
        if let Some(reason) = self.dead_reason() {
            anyhow::bail!("OpenVPN 已退出：{reason}");
        }
        if !self.accepting.load(Ordering::Acquire) || self.listener.lock().await.is_none() {
            anyhow::bail!("SOCKS5 监听未就绪");
        }
        if !self.healthy().await {
            anyhow::bail!("隧道路由或 WARP 握手未就绪");
        }
        Ok(())
    }

    async fn guard_transit(&self) -> Result<()> {
        if !self.settings.read().await.warp().enabled {
            return Ok(());
        }
        let node = self.node.read().await.clone();
        let Some(svc) = &self.warp else {
            return Ok(());
        };
        let Some(acc) = svc.get(self.slot).await else {
            return Ok(());
        };
        if let Some(node) = node {
            svc.guard(&self.netns, &node, &acc).await?;
        }
        Ok(())
    }

    async fn transit_status(&self) -> (String, bool) {
        if !self.settings.read().await.warp().enabled {
            return (String::new(), false);
        }
        let Some(svc) = &self.warp else {
            return (String::new(), false);
        };
        svc.status(&self.netns, self.slot).await
    }
}

pub struct LinuxTunnelFactory {
    pub instance: Instance,
    pub settings: Arc<RwLock<WebSettings>>,
    pub warp: Option<Arc<WarpService>>,
    pub observability: Arc<ObservabilityStore>,
}

impl TunnelFactory for LinuxTunnelFactory {
    fn create(
        &self,
        slot: usize,
        port: u16,
        cred: SocksCred,
        dir: &Path,
    ) -> Arc<dyn TunnelRuntime> {
        let traffic = Arc::new(TrafficCounters::default());
        self.observability
            .reset_slot(slot, String::new(), 0, traffic.clone());
        Arc::new(LinuxTunnelRuntime::new(
            slot,
            port,
            cred,
            dir,
            self.instance.clone(),
            self.settings.clone(),
            self.warp.clone(),
            traffic,
        ))
    }
}

pub fn has_default_route(output: &str) -> bool {
    route_has_default(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_listed_ports_count_as_plaintext() {
        assert!(is_plaintext_port(80));
        assert!(!is_plaintext_port(443));
        assert!(!is_plaintext_port(8080));
        assert!(!is_plaintext_port(0));
    }

    #[test]
    fn oracle_urls_split_into_host_and_path() {
        assert_eq!(
            split_oracle("http://api.ipify.org"),
            Some(("api.ipify.org", "/"))
        );
        assert_eq!(
            split_oracle("http://ifconfig.me/ip"),
            Some(("ifconfig.me", "/ip"))
        );
        assert_eq!(split_oracle("https://api.ipify.org"), None);
    }

    #[tokio::test]
    async fn numeric_targets_skip_dns_and_reject_bad_ports() {
        let dialer = NetnsDialer::new("missing-test-netns");
        let targets = resolve_ipv4_targets(&dialer, "1.2.3.4:443", false)
            .await
            .unwrap();
        assert_eq!(
            targets,
            vec![SocketAddr::from((Ipv4Addr::new(1, 2, 3, 4), 443))]
        );
        assert!(resolve_ipv4_targets(&dialer, "1.2.3.4:not-a-port", false)
            .await
            .is_err());
    }

    #[test]
    fn doh_answers_extract_only_a_records() {
        let body = r#"{"Status":0,"Answer":[
            {"name":"example.com","type":5,"data":"example.com."},
            {"name":"example.com","type":1,"data":"93.184.216.34"},
            {"name":"example.com","type":1,"data":"not-an-ip"}
        ]}"#;
        assert_eq!(
            parse_doh_answers(body),
            vec![Ipv4Addr::new(93, 184, 216, 34)]
        );
        assert!(parse_doh_answers("<html>bad</html>").is_empty());
        assert!(parse_doh_answers(r#"{"Status":3}"#).is_empty());
    }

    #[tokio::test]
    async fn dns_inflight_replays_results_and_wakes_waiters_on_cancel() {
        let key = ("cancel-test-netns".into(), "example.invalid".into(), 443);
        let (sender, _) = watch::channel(None);
        let sender = Arc::new(sender);
        lock_unpoisoned(dns_inflight()).insert(key.clone(), Arc::clone(&sender));
        let mut first = sender.subscribe();
        let mut second = sender.subscribe();
        let guard = DnsOwnerGuard {
            key: key.clone(),
            sender: Arc::clone(&sender),
            completed: false,
        };
        drop(guard);
        first.changed().await.unwrap();
        second.changed().await.unwrap();
        assert!(matches!(first.borrow().clone(), Some(Err(_))));
        assert!(matches!(second.borrow().clone(), Some(Err(_))));
        assert!(!lock_unpoisoned(dns_inflight()).contains_key(&key));

        let addresses = vec![SocketAddr::from((Ipv4Addr::new(192, 0, 2, 1), 443))];
        sender.send(Some(Ok(addresses.clone()))).unwrap();
        assert_eq!(first.borrow().clone(), Some(Ok(addresses.clone())));
        assert_eq!(second.borrow().clone(), Some(Ok(addresses)));
    }

    #[test]
    fn dns_cache_separates_namespaces_and_ports() {
        let key = (
            "cache-test-netns".to_string(),
            "example.invalid".to_string(),
            443,
        );
        let addresses = vec![SocketAddr::from((Ipv4Addr::new(192, 0, 2, 1), 443))];
        {
            let mut cache = lock_unpoisoned(dns_cache());
            cache.insert(key.clone(), (addresses.clone(), Instant::now()));
        }
        assert_eq!(cached_ipv4_targets(&key), Some(addresses));
        assert!(cached_ipv4_targets(&(key.0.clone(), key.1.clone(), 80)).is_none());
        assert!(
            cached_ipv4_targets(&("other-test-netns".to_string(), key.1.clone(), key.2)).is_none()
        );
        lock_unpoisoned(dns_cache()).remove(&key);
    }
}
