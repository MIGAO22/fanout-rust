use super::*;
use serde_json::json;

fn payload(data: serde_json::Value) -> Value {
    json!({"ok": true, "build": "ipi6-core-v81", "rule_version": "9", "data": data})
}

#[test]
fn real_residential_payload_passes_all_three_axes() {
    let body = payload(json!({
        "ip6_ip": "118.156.137.250",
        "ip6_line_type": "家庭宽带",
        "ip6_quality_type": "原生 IP",
        "ip6_address_type_text": "单播 IP",
        "ip6_quality_score": "90",
        "ip6_core_is_hosting": "no",
        "ip6_proxy_type": "VPN"
    }));
    let got = parse_ipi6(&body, "118.156.137.250").unwrap();
    assert!(got.pass);
    assert_eq!(got.score, 90);
    assert!(!got.hosting);
    assert_eq!(got.label(), "家庭宽带/原生 IP/单播 IP");
}

#[test]
fn hosting_and_non_native_axes_each_disqualify() {
    let cases = [
        ("IDC 机房", "原生 IP", "单播 IP"),
        ("静态 ISP", "原生 IP", "单播 IP"),
        ("家庭宽带", "非原生 IP", "单播 IP"),
        ("家庭宽带", "原生 IP", "任播 IP"),
        ("内网地址", "--", "内网地址"),
    ];
    for (line, quality, address) in cases {
        let body = payload(json!({
            "ip6_ip": "203.0.113.9",
            "ip6_line_type": line,
            "ip6_quality_type": quality,
            "ip6_address_type_text": address,
            "ip6_core_is_hosting": "yes"
        }));
        let got = parse_ipi6(&body, "203.0.113.9").unwrap();
        assert!(!got.pass, "{line} / {quality} / {address} 不应达标");
        assert!(got.hosting);
    }
}

#[test]
fn whitespace_and_case_variants_still_match() {
    assert!(passes("家庭宽带", "原生IP", "单播IP"));
    assert!(passes(" 家庭宽带 ", "原生  IP", "单播 ip"));
    assert!(!passes("家庭宽带", "原生 IP", "任播 IP"));
}

#[test]
fn unusable_payloads_are_not_classified() {
    assert!(parse_ipi6(&json!({"ok": false}), "1.2.3.4").is_none());
    assert!(parse_ipi6(&json!({"ok": true}), "1.2.3.4").is_none());
    assert!(
        parse_ipi6(&payload(json!({"ip6_ip": "1.2.3.4"})), "1.2.3.4").is_none(),
        "缺少类型字段时不能当作达标"
    );
}

#[tokio::test]
async fn store_reports_rejects_and_keeps_unknown_ips_unjudged() {
    let store = IpQualityStore::default();
    assert!(store.cached("198.51.100.7").await.is_none());
    assert!(store.rejected_ips().await.is_empty());
    assert!(!store.recently_failed("198.51.100.7").await);

    store
        .remember(IpQuality {
            ip: "198.51.100.7".into(),
            line_type: "IDC 机房".into(),
            quality_type: "原生 IP".into(),
            address_type: "单播 IP".into(),
            score: 41,
            hosting: true,
            proxy_type: String::new(),
            checked_at: Utc::now(),
            classified: true,
            pass: false,
        })
        .await;
    assert!(store.rejected_ips().await.contains("198.51.100.7"));
    assert!(!store.cached("198.51.100.7").await.unwrap().pass);

    store
        .remember(IpQuality {
            ip: "198.51.100.7".into(),
            line_type: "家庭宽带".into(),
            quality_type: "原生 IP".into(),
            address_type: "单播 IP".into(),
            score: 91,
            hosting: false,
            proxy_type: String::new(),
            checked_at: Utc::now(),
            classified: true,
            pass: true,
        })
        .await;
    assert!(store.rejected_ips().await.is_empty());
    assert_eq!(store.cached("198.51.100.7").await.unwrap().score, 91);
}

#[tokio::test]
async fn unclassified_payloads_never_reject_an_exit() {
    let body = payload(json!({
        "ip6_ip": "203.0.113.66",
        "ip6_line_type": "内网地址",
        "ip6_quality_type": "--",
        "ip6_address_type_text": "内网地址"
    }));
    let got = parse_ipi6(&body, "203.0.113.66").unwrap();
    assert!(!got.classified, "ipi6 没判读出来时不能当成机房");
    assert!(!got.pass);

    let store = IpQualityStore::default();
    store.remember(got).await;
    assert!(
        store.rejected_ips().await.is_empty(),
        "未判读的出口只能标成待检测，不能进剔除名单"
    );
    assert!(store.cached("203.0.113.66").await.is_some());
}
