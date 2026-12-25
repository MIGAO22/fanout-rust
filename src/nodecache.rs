use crate::{
    models::Node,
    nodes::{fetch_nodes_scored, selectable_nodes},
};
use anyhow::Result;
use chrono::{DateTime, Utc};
use std::{collections::HashMap, sync::Arc, time::Duration};
use tokio::sync::{Mutex, Semaphore};

pub const SESSION_REFRESH_SECONDS: u64 = 60;

struct State {
    nodes: Vec<Node>,
    fetched_at: Option<std::time::Instant>,
    fetched_at_utc: Option<DateTime<Utc>>,
}

#[derive(Clone)]
pub struct NodeCache {
    inner: Arc<Mutex<State>>,
    fetch_lock: Arc<Semaphore>,
}

impl Default for NodeCache {
    fn default() -> Self {
        Self {
            inner: Arc::new(Mutex::new(State {
                nodes: Vec::new(),
                fetched_at: None,
                fetched_at_utc: None,
            })),
            fetch_lock: Arc::new(Semaphore::new(1)),
        }
    }
}

impl NodeCache {
    pub async fn nodes(&self, residential_only: bool) -> Vec<Node> {
        let s = self.inner.lock().await;
        selectable_nodes(&s.nodes, residential_only)
    }

    pub async fn all_nodes(&self) -> Vec<Node> {
        self.inner.lock().await.nodes.clone()
    }

    pub async fn fetched(&self) -> bool {
        self.inner.lock().await.fetched_at.is_some()
    }

    /// 缓存是否在 ttl 秒内有效；只看时间戳，不产生任何网络请求。
    /// 调用方用它来决定"要不要去拉列表"，避免面板每轮轮询都下载一遍完整节点列表。
    pub async fn is_fresh(&self, ttl: u64) -> bool {
        let s = self.inner.lock().await;
        s.fetched_at
            .is_some_and(|at| at.elapsed() < Duration::from_secs(ttl))
    }

    pub async fn live_node_stats(
        &self,
    ) -> (
        HashMap<String, (i64, f64, Option<DateTime<Utc>>)>,
        Option<DateTime<Utc>>,
    ) {
        let s = self.inner.lock().await;
        let stats = s
            .nodes
            .iter()
            .map(|node| {
                (
                    node.hostname.clone(),
                    (node.sessions, node.speed_mbps, node.stats_updated),
                )
            })
            .collect();
        (stats, s.fetched_at_utc)
    }

    pub async fn ensure(
        &self,
        ttl: u64,
        score_mode: &str,
        residential_only: bool,
    ) -> Result<usize> {
        let _permit = self
            .fetch_lock
            .acquire()
            .await
            .map_err(|_| anyhow::anyhow!("节点缓存已关闭"))?;
        {
            let s = self.inner.lock().await;
            if let Some(at) = s.fetched_at {
                if at.elapsed() < Duration::from_secs(ttl) {
                    return Ok(selectable_nodes(&s.nodes, residential_only).len());
                }
            }
        }
        let nodes = fetch_nodes_scored(Duration::from_secs(120), score_mode).await?;
        self.replace(nodes).await;
        let s = self.inner.lock().await;
        Ok(selectable_nodes(&s.nodes, residential_only).len())
    }

    pub async fn replace(&self, nodes: Vec<Node>) {
        let mut state = self.inner.lock().await;
        state.fetched_at = Some(std::time::Instant::now());
        state.fetched_at_utc = Some(Utc::now());
        state.nodes = nodes;
    }

    pub async fn refresh(&self, score_mode: &str, residential_only: bool) -> Result<usize> {
        // 先拉再换，不能先清：这台机器到 vpngate 只有 30KB/s 且会打嗝，
        // 一旦「清空 + 拉取失败」，面板就变成空列表，所有掉线的出口都换不到节点。
        // 旧清单哪怕过期也比没有强，`is_fresh` 会自己决定什么时候再试。
        let nodes = fetch_nodes_scored(Duration::from_secs(120), score_mode).await?;
        self.replace(nodes).await;
        let s = self.inner.lock().await;
        Ok(selectable_nodes(&s.nodes, residential_only).len())
    }
}

#[cfg(test)]
#[path = "nodecache_test.rs"]
mod tests;
