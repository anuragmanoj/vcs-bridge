#![forbid(unsafe_code)]

use vcs_bridge::app::{
    base64url_encode, AppManifestSpec, InstallationTokenCache, JwtClaims, PermissionPreset,
    DEFAULT_REFRESH_MARGIN_SECS, JWT_CLOCK_SKEW_SECS, JWT_MAX_LIFETIME_SECS,
};
use vcs_bridge::crypto::{
    sign_github_webhook, verify_github_webhook, verify_github_webhook_with_replay, ReplayCache,
};
use vcs_bridge::error::BridgeError;
use vcs_bridge::json::{parse_json, parse_json_with_limits, JsonLimits, JsonValue};
use vcs_bridge::pagination::{parse_link_header, Paginator};
use vcs_bridge::types::{OwnerPolicy, RedactedToken, RepoId};

#[test]
fn rejects_malformed_json_and_depth_bombs() {
    for bad in [
        "",
        "{",
        "[1, 2,]",
        "{\"a\": 1} trailing",
        "\"unterminated",
        "{\"k\": 01}",
        "\"\\uD800\"",
        "\"\\uDC00\"",
        "\"raw\nnewline\"",
    ] {
        assert!(
            matches!(parse_json(bad), Err(BridgeError::JsonError(_))),
            "expected JsonError for {bad:?}"
        );
    }

    // Depth bomb: 64 nested arrays exceeds default depth limit of 32.
    let bomb = format!("{}{}", "[".repeat(64), "]".repeat(64));
    assert!(matches!(parse_json(&bomb), Err(BridgeError::JsonError(_))));

    // Oversized payload rejected before recursion.
    let huge = format!("\"{}\"", "a".repeat(2048));
    let res = parse_json_with_limits(
        &huge,
        JsonLimits {
            max_bytes: 1024,
            max_depth: 16,
        },
    );
    assert!(matches!(res, Err(BridgeError::JsonError(_))));

    // Valid nested JSON round-trips cleanly.
    let ok = parse_json("{\"ok\":true,\"items\":[1,2,\"hi\\n\"]}").unwrap();
    assert!(matches!(ok, JsonValue::Object(_)));
    assert_eq!(
        ok.to_json_string(),
        "{\"items\":[1,2,\"hi\\n\"],\"ok\":true}"
    );
}

#[test]
fn preserves_finite_float_variants_across_round_trip() {
    for val in [1.0_f64, -0.0_f64, 1e20_f64] {
        let encoded = JsonValue::Float(val).to_json_string();
        let decoded = parse_json(&encoded).unwrap();
        assert!(
            matches!(decoded, JsonValue::Float(f) if f == val),
            "expected Float({val}) from {encoded:?}, got {decoded:?}"
        );
    }
}

#[test]
fn rejects_cross_origin_scheme_downgrade_and_cycle_links() {
    let origin = "https://api.github.com";
    let attacks = [
        "<https://attacker.example/repos?page=2>; rel=\"next\"",
        "<http://api.github.com/repos?page=2>; rel=\"next\"",
        "<https://api.github.com:8443/repos?page=2>; rel=\"next\"",
        "<https://api.github.com@attacker.example/repos?page=2>; rel=\"next\"",
        "<javascript:alert(1)>; rel=\"next\"",
        "<https://api.github.com/repos?page=2; rel=\"next\"",
    ];
    for hdr in attacks {
        assert!(
            parse_link_header(hdr, origin).is_err(),
            "expected error for malicious Link header: {hdr}"
        );
    }

    // Cycle detection across pages.
    let mut paginator = Paginator::new(origin, 10).unwrap();
    let p1 = "https://api.github.com/items?page=1";
    let p2 = "https://api.github.com/items?page=2";
    paginator
        .advance(p1, Some(&format!("<{p2}>; rel=\"next\"")))
        .unwrap();
    assert!(matches!(
        paginator.advance(p2, Some(&format!("<{p1}>; rel=\"next\""))),
        Err(BridgeError::PaginationCycleDetected(_))
    ));
}

#[test]
fn rejects_invalid_hex_huge_tampered_payloads_and_replays() {
    let secret = b"top-secret-webhook-key";
    let huge_body = vec![b'x'; 256 * 1024];
    let valid_sig = sign_github_webhook(secret, &huge_body).unwrap();
    assert!(verify_github_webhook(&valid_sig, secret, &huge_body).is_ok());

    // Flip 1 bit in a 256 KiB payload.
    let mut tampered = huge_body.clone();
    tampered[123_456] ^= 0x01;
    assert!(matches!(
        verify_github_webhook(&valid_sig, secret, &tampered),
        Err(BridgeError::InvalidSignature(_))
    ));

    for bad_sig in [
        "",
        "sha256=",
        "sha256=not-hex-at-all",
        "sha256=deadbeef",
        "sha1=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17",
    ] {
        assert!(matches!(
            verify_github_webhook(bad_sig, secret, &huge_body),
            Err(BridgeError::InvalidSignature(_))
        ));
    }

    let mut cache = ReplayCache::new(4).unwrap();
    verify_github_webhook_with_replay(&valid_sig, "d-1", secret, &huge_body, &mut cache).unwrap();
    assert!(matches!(
        verify_github_webhook_with_replay(&valid_sig, "d-2", secret, &huge_body, &mut cache),
        Err(BridgeError::ReplayDetected(_))
    ));
}

#[test]
fn enforces_token_redaction_and_fail_closed_owner_guard() {
    let tok = RedactedToken::new("ghs_fake_test_token_0000000000").unwrap();
    let dbg = format!("{tok:?}");
    let disp = format!("{tok}");
    assert_eq!(dbg, "[REDACTED]");
    assert_eq!(disp, "[REDACTED]");
    assert!(!dbg.contains("ghs_"));
    assert!(!disp.contains("ghs_"));

    let mut policy = OwnerPolicy::allow_only(["anuragmanoj"]);
    policy.deny("frozen-owner");
    assert!(policy
        .check_repo(&RepoId::parse("anuragmanoj/vcs-bridge").unwrap())
        .is_ok());
    assert!(policy
        .check_repo(&RepoId::parse("frozen-owner/legacy").unwrap())
        .is_err());
    assert!(policy
        .check_repo(&RepoId::parse("unlisted/repo").unwrap())
        .is_err());
}

#[test]
fn base64url_and_jwt_claims_enforce_strict_github_bounds() {
    assert_eq!(base64url_encode(b""), "");
    assert_eq!(base64url_encode(b"f"), "Zg");
    assert_eq!(base64url_encode(b"fo"), "Zm8");
    assert_eq!(base64url_encode(b"foo"), "Zm9v");
    assert_eq!(base64url_encode(&[0xFB, 0xEF, 0xFF]), "--__");

    // Reject > 600s lifetime, 0s lifetime, and exp <= iat.
    assert!(matches!(
        JwtClaims::for_now("123456", 1_700_000_000, JWT_MAX_LIFETIME_SECS + 1),
        Err(BridgeError::InvalidSpec(_))
    ));
    assert!(matches!(
        JwtClaims::for_now("123456", 1_700_000_000, 0),
        Err(BridgeError::InvalidSpec(_))
    ));
    assert!(matches!(
        JwtClaims::new("123456", 1_000, 1_000),
        Err(BridgeError::InvalidSpec(_))
    ));
    assert!(matches!(
        JwtClaims::new("123456", 1_000, 1_601),
        Err(BridgeError::InvalidSpec(_))
    ));

    // Reject clock-skew underflow and timestamp overflow.
    assert!(matches!(
        JwtClaims::for_now("123456", JWT_CLOCK_SKEW_SECS - 1, 300),
        Err(BridgeError::InvalidSpec(_))
    ));
    assert!(matches!(
        JwtClaims::for_now("123456", u64::MAX, 300),
        Err(BridgeError::InvalidSpec(_))
    ));
    assert!(matches!(
        JwtClaims::for_now("123456", i64::MAX as u64, 300),
        Err(BridgeError::InvalidSpec(_))
    ));

    // Reject invalid issuers.
    for bad_iss in ["", " ", "123 456", "123\n456", "app\t1"] {
        assert!(matches!(
            JwtClaims::for_now(bad_iss, 1_700_000_000, 300),
            Err(BridgeError::InvalidSpec(_))
        ));
    }

    // Valid claims encode deterministic header.payload and assemble compact JWS.
    let claims = JwtClaims::for_now("424242", 1_700_000_000, 600).unwrap();
    assert_eq!(claims.iat(), 1_699_999_940);
    assert_eq!(claims.exp(), 1_700_000_540);
    assert_eq!(
        claims.payload_json(),
        r#"{"exp":1700000540,"iat":1699999940,"iss":"424242"}"#
    );
    let signing_input = claims.signing_input();
    assert_eq!(signing_input.split('.').count(), 2);
    assert!(!signing_input.contains('='));
    assert!(claims.assemble_jwt(b"").is_err());
    let jwt = claims.assemble_jwt(&[0xDE, 0xAD, 0xBE, 0xEF]).unwrap();
    assert_eq!(jwt.split('.').count(), 3);
}

#[test]
fn app_manifest_enforces_https_only_and_json_escaping() {
    let valid = AppManifestSpec {
        name: "vcs \"bridge\" bot".to_string(),
        url: "https://example.org/vcs-bridge".to_string(),
        hook_url: "https://hooks.example.org/github".to_string(),
        redirect_url: Some("https://example.org/callback".to_string()),
        public: false,
        preset: PermissionPreset::IssuesAndPrs,
    };
    let encoded = valid.to_json_string().unwrap();
    let parsed = parse_json(&encoded).unwrap();
    assert!(matches!(parsed, JsonValue::Object(_)));
    assert!(encoded.contains(r#"\"bridge\""#));
    assert!(encoded.contains(r#""issues":"write""#));
    assert!(encoded.contains(r#""pull_requests":"write""#));

    for bad_url in [
        "http://example.org/hook",
        "https://user:pass@example.org/hook",
        "https://:443/hook",
        "https://example.org/bad path",
    ] {
        let mut bad = valid.clone();
        bad.hook_url = bad_url.to_string();
        assert!(
            bad.to_json_string().is_err(),
            "expected error for {bad_url}"
        );
    }
}

#[test]
fn installation_token_cache_evicts_expiring_tokens_and_redacts_secrets() {
    let mut policy = OwnerPolicy::allow_only(["anuragmanoj", "mykalkiai"]);
    policy.deny("blocked-owner");
    let mut cache = InstallationTokenCache::with_default_margin(policy, 2).unwrap();
    assert_eq!(cache.refresh_margin_secs(), DEFAULT_REFRESH_MARGIN_SECS);

    let tok_a = RedactedToken::new("ghs_fake_install_token_alpha_001").unwrap();
    let tok_b = RedactedToken::new("ghs_fake_install_token_beta_002").unwrap();

    // Reject denied owner and already-within-margin token.
    assert!(matches!(
        cache.insert(1, "blocked-owner", tok_a.clone(), 2_000, 1_000),
        Err(BridgeError::OwnerDenied { .. })
    ));
    assert!(matches!(
        cache.insert(1, "anuragmanoj", tok_a.clone(), 1_120, 1_000),
        Err(BridgeError::InvalidToken(_))
    ));

    // Insert fresh token, verify retrieval before margin and eviction at margin boundary.
    cache
        .insert(10, "anuragmanoj", tok_a.clone(), 1_500, 1_000)
        .unwrap();
    let dbg = format!("{cache:?}");
    assert!(!dbg.contains("ghs_fake_install_token_alpha_001"));
    assert!(dbg.contains("[REDACTED]"));

    assert_eq!(cache.get(10, "anuragmanoj", 1_379).unwrap(), Some(tok_a));
    // Cross-owner lookup for same installation_id is rejected.
    assert!(matches!(
        cache.get(10, "mykalkiai", 1_379),
        Err(BridgeError::OwnerDenied { .. })
    ));
    // At 1380 (= 1500 - 120), proactive refresh margin evicts the token.
    assert_eq!(cache.get(10, "anuragmanoj", 1_380).unwrap(), None);
    assert!(cache.is_empty());

    // Capacity bound (max_entries = 2) evicts LRU entry.
    cache
        .insert(11, "anuragmanoj", tok_b.clone(), 3_000, 1_000)
        .unwrap();
    cache
        .insert(12, "mykalkiai", tok_b.clone(), 3_000, 1_000)
        .unwrap();
    let _ = cache.get(11, "anuragmanoj", 1_001).unwrap();
    cache
        .insert(13, "anuragmanoj", tok_b.clone(), 3_000, 1_002)
        .unwrap();
    assert_eq!(cache.len(), 2);
    assert_eq!(cache.get(12, "mykalkiai", 1_003).unwrap(), None);
    assert_eq!(cache.get(11, "anuragmanoj", 1_003).unwrap(), Some(tok_b));
}
