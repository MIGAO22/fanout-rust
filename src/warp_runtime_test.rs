use super::*;
use crate::config::WebSettings;
use tokio::sync::RwLock;

#[tokio::test]
async fn warp_store_read_errors_are_not_treated_as_empty() {
    let temporary = tempfile::tempdir().unwrap();
    std::fs::write(temporary.path().join("warp.json"), "{bad json").unwrap();
    let result = WarpService::load(
        temporary.path(),
        Instance::default(),
        Arc::new(RwLock::new(WebSettings::default())),
    );
    assert!(result.is_err());
}

#[tokio::test]
async fn missing_warp_store_is_empty() {
    let temporary = tempfile::tempdir().unwrap();
    let service = WarpService::load(
        temporary.path(),
        Instance::default(),
        Arc::new(RwLock::new(WebSettings::default())),
    )
    .unwrap();
    assert!(service.all().await.is_empty());
}

fn prune_account(slot: usize, state: WarpAccountState, created_at: &str, id: &str) -> WarpAccount {
    WarpAccount {
        slot,
        state,
        id: id.into(),
        token: format!("token-{id}"),
        created_at: created_at.into(),
        ..WarpAccount::default()
    }
}

#[test]
fn prune_targets_collapse_duplicate_slots_and_skip_active_leases() {
    let expired = "2020-01-01T00:00:00Z";
    let fresh = chrono::Utc::now().to_rfc3339();
    let accounts = vec![
        prune_account(0, WarpAccountState::Ready, expired, "expired-a"),
        prune_account(0, WarpAccountState::Ready, expired, "expired-b"),
        prune_account(0, WarpAccountState::Ready, &fresh, "fresh-c"),
        prune_account(0, WarpAccountState::Retiring, expired, "retiring-d"),
        prune_account(3, WarpAccountState::Leased, expired, "active-e"),
        prune_account(4, WarpAccountState::Leased, expired, "inactive-f"),
    ];
    let active_slots: HashSet<usize> = [3].into_iter().collect();
    let targets = prune_targets(&accounts, true, &active_slots, 1800);
    let ids: Vec<&str> = targets.iter().map(|account| account.id.as_str()).collect();
    assert_eq!(ids, ["expired-a", "expired-b", "retiring-d", "inactive-f"]);
    // slot 0 有多个待清理账号，但加锁列表必须只有一把锁：
    // 重复加锁同一槽位会自锁，这正是清理挂起的根因。
    assert_eq!(prune_slots(&targets), vec![0, 4]);
}

#[test]
fn prune_targets_cap_each_pass() {
    let expired = "2020-01-01T00:00:00Z";
    let accounts: Vec<WarpAccount> = (0..12)
        .map(|index| {
            prune_account(
                0,
                WarpAccountState::Ready,
                expired,
                &format!("bulk-{index}"),
            )
        })
        .collect();
    let targets = prune_targets(&accounts, true, &HashSet::new(), 1800);
    assert_eq!(targets.len(), WARP_PRUNE_LIMIT);
}
