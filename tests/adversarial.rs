#![forbid(unsafe_code)]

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
