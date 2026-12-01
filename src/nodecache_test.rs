use super::*;
use crate::models::Node;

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
            ..Node::default()
        }])
        .await;

    let (stats, at) = cache.live_node_stats().await;
    assert_eq!(stats.get("vpn-live").copied(), Some((7, 300.0)));
    assert!(at.is_some());
}
