//! 进程级看门狗：向 systemd 的 NOTIFY_SOCKET 发送 READY/WATCHDOG 心跳。
//!
//! 喂点由健康巡检的心跳计数控制：巡检持续前进才喂狗；巡检停摆超过
//! `stale_limit` 后停止喂狗，systemd 在 WatchdogSec 到期后强杀并重启进程。
//! 不在 systemd 下运行时（没有 NOTIFY_SOCKET）本模块完全静默。

#[cfg(target_os = "linux")]
use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::{SocketAddr, UnixDatagram};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tracing::debug;

use crate::manager::Manager;

const PING_INTERVAL: Duration = Duration::from_secs(10);
const STALE_FLOOR: Duration = Duration::from_secs(90);

/// 巡检心跳允许落后的上限：至少覆盖「一个巡检间隔 + 单轮巡检预算」再加
/// 一个喂狗周期的余量。预算取自健康巡检的硬上限，慢巡检（预算内）不会被误判成停摆。
pub fn stale_limit(health_interval_secs: u64, health_timeout_secs: u64) -> Duration {
    let pass = crate::manager::health_pass_budget_secs(health_timeout_secs);
    Duration::from_secs(health_interval_secs.saturating_mul(3).saturating_add(30))
        .max(Duration::from_secs(
            health_interval_secs.saturating_add(pass).saturating_add(30),
        ))
        .max(STALE_FLOOR)
}

pub struct Watchdog {
    socket: Option<UnixDatagram>,
    target: Option<SocketAddr>,
}

impl Watchdog {
    pub fn from_env() -> Self {
        let Some(raw) = std::env::var_os("NOTIFY_SOCKET") else {
            return Self {
                socket: None,
                target: None,
            };
        };
        let raw = raw.to_string_lossy();
        let target = if let Some(name) = raw.strip_prefix('@') {
            #[cfg(target_os = "linux")]
            {
                SocketAddr::from_abstract_name(name.as_bytes()).ok()
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = name;
                None
            }
        } else {
            SocketAddr::from_pathname(PathBuf::from(raw.as_ref())).ok()
        };
        Self {
            socket: UnixDatagram::unbound().ok(),
            target,
        }
    }

    pub fn notify(&self, message: &str) {
        if let (Some(socket), Some(target)) = (&self.socket, &self.target) {
            let _ = socket.send_to_addr(message.as_bytes(), target);
        }
    }
}

/// 每 10 秒评估一次巡检心跳，决定本轮是否喂狗。
pub async fn watchdog_loop(manager: Arc<Manager>) {
    let dog = Watchdog::from_env();
    dog.notify("READY=1");
    let started = Instant::now();
    let mut last_seen = 0_u64;
    let mut last_beat_at = Instant::now();
    loop {
        tokio::time::sleep(PING_INTERVAL).await;
        let beats = manager.health_beats();
        if beats != last_seen {
            last_seen = beats;
            last_beat_at = Instant::now();
        }
        let settings = manager.settings().await;
        let interval = settings.conn.health_interval;
        let enabled = settings.watchdog.enabled;
        // 开关关闭：保留纯心跳（进程活着即可），巡检停摆不触发重启。
        let fresh = if !enabled {
            true
        } else {
            let stale = stale_limit(interval, settings.conn.health_timeout);
            // 首轮巡检完成前给足启动宽限（interval + stale），之后按心跳新鲜度喂狗。
            if beats == 0 {
                started.elapsed() <= stale + Duration::from_secs(interval)
            } else {
                last_beat_at.elapsed() <= stale
            }
        };
        if fresh {
            dog.notify("WATCHDOG=1");
        } else {
            debug!(
                "看门狗：健康巡检已停摆 {} 秒，暂停喂狗等 systemd 重启",
                last_beat_at.elapsed().as_secs()
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stale_limit_follows_interval_with_floor() {
        assert_eq!(stale_limit(10, 6), Duration::from_secs(220));
        assert_eq!(stale_limit(2, 6), Duration::from_secs(212));
        assert_eq!(stale_limit(60, 6), Duration::from_secs(270));
        assert_eq!(stale_limit(3600, 60), Duration::from_secs(10_830));
    }

    #[test]
    fn stale_limit_covers_full_health_cycle() {
        let stale = stale_limit(10, 6);
        let cycle = Duration::from_secs(10 + crate::manager::health_pass_budget_secs(6));
        assert!(
            stale > cycle,
            "看门狗宽限必须覆盖一个完整巡检周期: stale={stale:?} cycle={cycle:?}"
        );
    }
}
