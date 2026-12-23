use super::*;
use crate::models::Node;
use chrono::Utc;

#[tokio::test]
async fn is_fresh_gates_refetch_without_touching_the_network() {
    let cache = NodeCache::default();
    assert!(!cache.is_fresh(SESSION_REFRESH_SECONDS).await);

    cache.replace(Vec::new()).await;
    assert!(cache.is_fresh(SESSION_REFRESH_SECONDS).await);
    // ttl = 0 表示强制过期（面板上的手动刷新走这条）。
    assert!(!cache.is_fresh(0).await);
}

#[tokio::test]
async fn live_node_stats_follow_replaced_snapshot() {
    let cache = NodeCache::default();
    let (stats, at) = cache.live_node_stats().await;
    assert!(stats.is_empty());
    assert!(at.is_none());

    cache
        .replace(vec![Node {
            hostname: "vpn-live".into(),
            sessions: 7,
            speed_mbps: 300.0,
            stats_updated: Some(Utc::now()),
            ..Node::default()
        }])
        .await;

    let (stats, at) = cache.live_node_stats().await;
    let live = stats.get("vpn-live").copied().unwrap();
    assert_eq!(live.0, 7);
    assert!((live.1 - 300.0).abs() < f64::EPSILON);
    assert!(live.2.is_some());
    assert!(at.is_some());
}
