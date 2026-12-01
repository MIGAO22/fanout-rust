use chrono::{DateTime, Utc};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::{HashMap, HashSet},
    time::Duration,
};
use tokio::sync::RwLock;

pub const DEFAULT_IP_QUALITY_URL: &str = "https://ipi6.com/api/ip";
pub const PASS_TTL: Duration = Duration::from_secs(24 * 3600);
pub const REJECT_TTL: Duration = Duration::from_secs(6 * 3600);
pub const UNKNOWN_TTL: Duration = Duration::from_secs(3600);
pub const LOOP_INTERVAL: Duration = Duration::from_secs(60);
const FETCH_TIMEOUT: Duration = Duration::from_secs(12);

pub fn endpoint_url() -> String {
    let configured = std::env::var("FANOUT_IPQUALITY_URL").unwrap_or_default();
    let configured = configured.trim();
    if configured.is_empty() {
        DEFAULT_IP_QUALITY_URL.to_owned()
    } else {
        configured.to_owned()
    }
}

fn norm(value: &str) -> String {
    value.split_whitespace().collect::<String>().to_lowercase()
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct IpQuality {
    pub ip: String,
    pub line_type: String,
    pub quality_type: String,
    pub address_type: String,
    pub score: i64,
    pub hosting: bool,
    pub proxy_type: String,
    pub checked_at: DateTime<Utc>,
    /// ipi6 是否真的给出了可判读的类型；没有判读时不能把出口当成机房剔除。
    pub classified: bool,
    pub pass: bool,
}

impl IpQuality {
    pub fn label(&self) -> String {
        format!(
            "{}/{}/{}",
            self.line_type, self.quality_type, self.address_type
        )
    }
}

pub fn passes(line: &str, quality: &str, address: &str) -> bool {
    norm(line) == "家庭宽带" && norm(quality) == "原生ip" && norm(address) == "单播ip"
}

fn text(data: &Value, key: &str) -> String {
    match data.get(key) {
        Some(Value::String(value)) => value.trim().to_owned(),
        Some(Value::Number(value)) => value.to_string(),
        _ => String::new(),
    }
}

fn number(data: &Value, key: &str) -> i64 {
    data.get(key)
        .and_then(|value| match value {
            Value::Number(n) => n.as_i64(),
            Value::String(s) => s.trim().parse::<i64>().ok(),
            _ => None,
        })
        .unwrap_or(-1)
}

fn yes(data: &Value, key: &str) -> bool {
    norm(&text(data, key)) == "yes"
}

/// ipi6 用 `--` 表示查不到，内网地址也没有线路类型；这些都只能算「没判读」。
fn usable(value: &str) -> bool {
    let value = norm(value);
    !value.is_empty() && value != "--" && value != "内网地址" && value != "未知"
}

pub fn parse_ipi6(body: &Value, ip: &str) -> Option<IpQuality> {
    if body.get("ok").and_then(Value::as_bool) != Some(true) {
        return None;
    }
    let data = body.get("data")?;
    let line = text(data, "ip6_line_type");
    let quality = text(data, "ip6_quality_type");
    let address = text(data, "ip6_address_type_text");
    if line.is_empty() || address.is_empty() {
        return None;
    }
    let classified = usable(&line) && usable(&quality) && usable(&address);
    let reported = text(data, "ip6_ip");
    Some(IpQuality {
        ip: if reported.is_empty() {
            ip.to_owned()
        } else {
            reported
        },
        line_type: line.clone(),
        quality_type: quality.clone(),
        address_type: address.clone(),
        score: number(data, "ip6_quality_score"),
        hosting: yes(data, "ip6_core_is_hosting"),
        proxy_type: text(data, "ip6_proxy_type"),
        checked_at: Utc::now(),
        classified,
        pass: classified && passes(&line, &quality, &address),
    })
}

pub async fn fetch_ip_quality(ip: &str) -> anyhow::Result<IpQuality> {
    let client = Client::builder()
        .timeout(FETCH_TIMEOUT)
        .user_agent(concat!("fanout-rust/", env!("CARGO_PKG_VERSION")))
        .build()?;
    let url = format!("{}?ip={}&observe=0", endpoint_url(), ip);
    let resp = client.get(&url).send().await?;
    if !resp.status().is_success() {
        anyhow::bail!("出口类型检测返回 HTTP {}", resp.status().as_u16());
    }
    let body: Value = resp.json().await?;
    parse_ipi6(&body, ip).ok_or_else(|| anyhow::anyhow!("出口类型检测返回格式异常"))
}

struct Entry {
    quality: Option<IpQuality>,
    expires_at: std::time::Instant,
    error_expires_at: std::time::Instant,
}

#[derive(Default)]
pub struct IpQualityStore {
    entries: RwLock<HashMap<String, Entry>>,
}

impl IpQualityStore {
    pub async fn cached(&self, ip: &str) -> Option<IpQuality> {
        let entries = self.entries.read().await;
        entries
            .get(ip)
            .filter(|entry| entry.expires_at > std::time::Instant::now())
            .and_then(|entry| entry.quality.clone())
    }

    pub async fn recently_failed(&self, ip: &str) -> bool {
        let entries = self.entries.read().await;
        entries
            .get(ip)
            .is_some_and(|entry| entry.error_expires_at > std::time::Instant::now())
    }

    pub async fn rejected_ips(&self) -> HashSet<String> {
        let now = std::time::Instant::now();
        let entries = self.entries.read().await;
        entries
            .iter()
            .filter(|(_, entry)| entry.expires_at > now)
            .filter_map(|(ip, entry)| {
                entry
                    .quality
                    .as_ref()
                    .filter(|quality| quality.classified && !quality.pass)
                    .map(|_| ip.clone())
            })
            .collect()
    }

    pub async fn remember(&self, quality: IpQuality) {
        let ttl = if !quality.classified {
            UNKNOWN_TTL
        } else if quality.pass {
            PASS_TTL
        } else {
            REJECT_TTL
        };
        let now = std::time::Instant::now();
        self.entries.write().await.insert(
            quality.ip.clone(),
            Entry {
                quality: Some(quality),
                expires_at: now + ttl,
                error_expires_at: now,
            },
        );
    }

    /// `None` means the detector could not be reached: callers must keep the
    /// exit rather than treating an outage as a disqualification.
    pub async fn check(&self, ip: &str) -> Option<IpQuality> {
        if let Some(cached) = self.cached(ip).await {
            return Some(cached);
        }
        if self.recently_failed(ip).await {
            return None;
        }
        match fetch_ip_quality(ip).await {
            Ok(quality) => {
                self.remember(quality.clone()).await;
                Some(quality)
            }
            Err(error) => {
                let now = std::time::Instant::now();
                self.entries.write().await.insert(
                    ip.to_owned(),
                    Entry {
                        quality: None,
                        expires_at: now,
                        error_expires_at: now + Duration::from_secs(300),
                    },
                );
                tracing::warn!("出口 {ip} 类型检测失败，暂不剔除：{error}");
                None
            }
        }
    }
}

#[cfg(test)]
#[path = "ipquality_test.rs"]
mod tests;
