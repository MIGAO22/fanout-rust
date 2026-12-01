use super::*;
use crate::models::Node;
use chrono::Utc;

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
