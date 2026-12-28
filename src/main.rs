#![forbid(unsafe_code)]
//! Zero-dependency JSON CLI for `vcs-bridge`.

use std::collections::BTreeMap;
use std::env;
use std::process::ExitCode;
use std::time::Instant;

use vcs_bridge::app::{AppManifestSpec, JwtClaims, PermissionPreset, JWT_MAX_LIFETIME_SECS};
use vcs_bridge::crypto::{hmac_sha256, sign_github_webhook, verify_github_webhook};
use vcs_bridge::etag::{CacheOutcome, EtagCache};
use vcs_bridge::json::JsonValue;
use vcs_bridge::pagination::parse_link_header;
use vcs_bridge::ratelimit::{
    HttpMethod, RateLimitConfig, RateLimitGovernor, RateLimitHeaders, ScheduleDecision, WaitReason,
};

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() {
        eprintln!(
            "usage: vcs-bridge <verify-webhook|parse-link|plan-request|app-manifest|jwt-claims|bench> [flags]"
        );
        return ExitCode::from(2);
    }

    match args[0].as_str() {
        "verify-webhook" => cmd_verify_webhook(&args[1..]),
        "parse-link" => cmd_parse_link(&args[1..]),
        "plan-request" => cmd_plan_request(&args[1..]),
        "app-manifest" => cmd_app_manifest(&args[1..]),
        "jwt-claims" => cmd_jwt_claims(&args[1..]),
        "bench" => cmd_bench(&args[1..]),
        other => {
            eprintln!("unknown subcommand: {other}");
            ExitCode::from(2)
        }
    }
}

fn flag_value<'a>(args: &'a [String], flag: &str) -> Option<&'a str> {
    args.windows(2)
        .find(|w| w[0] == flag)
        .map(|w| w[1].as_str())
}

fn cmd_verify_webhook(args: &[String]) -> ExitCode {
    let Some(sig) = flag_value(args, "--sig") else {
        eprintln!("missing --sig");
        return ExitCode::from(2);
    };
    let Some(secret) = flag_value(args, "--secret") else {
        eprintln!("missing --secret");
        return ExitCode::from(2);
    };
    let Some(body) = flag_value(args, "--body") else {
        eprintln!("missing --body");
        return ExitCode::from(2);
    };

    let mut map = BTreeMap::new();
    match verify_github_webhook(sig, secret.as_bytes(), body.as_bytes()) {
        Ok(()) => {
            map.insert("valid".to_string(), JsonValue::Bool(true));
            println!("{}", JsonValue::Object(map).to_json_string());
            ExitCode::SUCCESS
        }
        Err(err) => {
            map.insert("valid".to_string(), JsonValue::Bool(false));
            map.insert("error".to_string(), JsonValue::Str(err.to_string()));
            println!("{}", JsonValue::Object(map).to_json_string());
            ExitCode::from(1)
        }
    }
}

fn cmd_parse_link(args: &[String]) -> ExitCode {
    let Some(header) = flag_value(args, "--header") else {
        eprintln!("missing --header");
        return ExitCode::from(2);
    };
    let origin = flag_value(args, "--origin").unwrap_or("https://api.github.com");

    let mut map = BTreeMap::new();
    match parse_link_header(header, origin) {
        Ok(links) => {
            map.insert("ok".to_string(), JsonValue::Bool(true));
            map.insert(
                "next".to_string(),
                links.next.map_or(JsonValue::Null, JsonValue::Str),
            );
            map.insert(
                "last".to_string(),
                links.last.map_or(JsonValue::Null, JsonValue::Str),
            );
            println!("{}", JsonValue::Object(map).to_json_string());
            ExitCode::SUCCESS
        }
        Err(err) => {
            map.insert("ok".to_string(), JsonValue::Bool(false));
            map.insert("error".to_string(), JsonValue::Str(err.to_string()));
            println!("{}", JsonValue::Object(map).to_json_string());
            ExitCode::from(1)
        }
    }
}

fn cmd_plan_request(args: &[String]) -> ExitCode {
    let method_str = flag_value(args, "--method").unwrap_or("GET");
    let method = match HttpMethod::parse(method_str) {
        Ok(m) => m,
        Err(err) => {
            eprintln!("{err}");
            return ExitCode::from(2);
        }
    };
    let now_ms: u64 = flag_value(args, "--now-ms")
        .and_then(|s| s.parse().ok())
        .unwrap_or(1_000_000);
    let reserve_floor: u32 = flag_value(args, "--reserve-floor")
        .and_then(|s| s.parse().ok())
        .unwrap_or(100);

    let mut gov = match RateLimitGovernor::new(RateLimitConfig {
        reserve_floor,
        ..RateLimitConfig::default()
    }) {
        Ok(g) => g,
        Err(err) => {
            eprintln!("{err}");
            return ExitCode::from(2);
        }
    };

    if let Some(last_mut_ms) = flag_value(args, "--last-mutation-ms").and_then(|s| s.parse().ok()) {
        let _ = gov.plan_request(HttpMethod::Post, last_mut_ms);
        gov.finish_request();
    }

    let hdrs = RateLimitHeaders {
        limit: flag_value(args, "--limit").and_then(|s| s.parse().ok()),
        remaining: flag_value(args, "--remaining").and_then(|s| s.parse().ok()),
        reset_epoch_secs: flag_value(args, "--reset").and_then(|s| s.parse().ok()),
        retry_after_secs: flag_value(args, "--retry-after").and_then(|s| s.parse().ok()),
    };
    gov.record_response_headers(now_ms, hdrs);

    let mut map = BTreeMap::new();
    match gov.plan_request(method, now_ms) {
        ScheduleDecision::Proceed => {
            map.insert(
                "decision".to_string(),
                JsonValue::Str("proceed".to_string()),
            );
            map.insert("wait_ms".to_string(), JsonValue::Int(0));
            map.insert("reason".to_string(), JsonValue::Null);
        }
        ScheduleDecision::Wait { wait_ms, reason } => {
            let reason_str = match reason {
                WaitReason::RetryAfter => "retry_after",
                WaitReason::PrimaryReserveFloor => "primary_reserve_floor",
                WaitReason::SecondaryMutationSpacing => "secondary_mutation_spacing",
                WaitReason::ConcurrencyCap => "concurrency_cap",
            };
            map.insert("decision".to_string(), JsonValue::Str("wait".to_string()));
            map.insert("wait_ms".to_string(), JsonValue::Int(wait_ms as i64));
            map.insert("reason".to_string(), JsonValue::Str(reason_str.to_string()));
        }
    }
    println!("{}", JsonValue::Object(map).to_json_string());
    ExitCode::SUCCESS
}

fn cmd_app_manifest(args: &[String]) -> ExitCode {
    let Some(name) = flag_value(args, "--name") else {
        eprintln!("missing --name");
        return ExitCode::from(2);
    };
    let Some(url) = flag_value(args, "--url") else {
        eprintln!("missing --url");
        return ExitCode::from(2);
    };
    let Some(hook_url) = flag_value(args, "--hook-url") else {
        eprintln!("missing --hook-url");
        return ExitCode::from(2);
    };
    let preset_raw = flag_value(args, "--preset").unwrap_or("read-only");
    let preset = match PermissionPreset::parse(preset_raw) {
        Ok(p) => p,
        Err(err) => {
            let mut map = BTreeMap::new();
            map.insert("ok".to_string(), JsonValue::Bool(false));
            map.insert("error".to_string(), JsonValue::Str(err.to_string()));
            println!("{}", JsonValue::Object(map).to_json_string());
            return ExitCode::from(1);
        }
    };
    let spec = AppManifestSpec {
        name: name.to_string(),
        url: url.to_string(),
        hook_url: hook_url.to_string(),
        redirect_url: flag_value(args, "--redirect-url").map(ToString::to_string),
        public: args.iter().any(|a| a == "--public"),
        preset,
    };
    match spec.to_json_string() {
        Ok(json) => {
            println!("{json}");
            ExitCode::SUCCESS
        }
        Err(err) => {
            let mut map = BTreeMap::new();
            map.insert("ok".to_string(), JsonValue::Bool(false));
            map.insert("error".to_string(), JsonValue::Str(err.to_string()));
            println!("{}", JsonValue::Object(map).to_json_string());
            ExitCode::from(1)
        }
    }
}

fn cmd_jwt_claims(args: &[String]) -> ExitCode {
    let Some(app_id) = flag_value(args, "--app-id") else {
        eprintln!("missing --app-id");
        return ExitCode::from(2);
    };
    let Some(now_epoch_secs) = flag_value(args, "--now").and_then(|s| s.parse::<u64>().ok()) else {
        eprintln!("missing or invalid --now");
        return ExitCode::from(2);
    };
    let lifetime_secs = match flag_value(args, "--lifetime") {
        Some(raw) => match raw.parse::<u64>() {
            Ok(v) => v,
            Err(_) => {
                eprintln!("invalid --lifetime");
                return ExitCode::from(2);
            }
        },
        None => JWT_MAX_LIFETIME_SECS,
    };

    let mut map = BTreeMap::new();
    match JwtClaims::for_now(app_id, now_epoch_secs, lifetime_secs) {
        Ok(claims) => {
            map.insert("ok".to_string(), JsonValue::Bool(true));
            map.insert("iss".to_string(), JsonValue::Str(claims.iss().to_string()));
            map.insert("iat".to_string(), JsonValue::Int(claims.iat() as i64));
            map.insert("exp".to_string(), JsonValue::Int(claims.exp() as i64));
            map.insert(
                "signing_input".to_string(),
                JsonValue::Str(claims.signing_input()),
            );
            println!("{}", JsonValue::Object(map).to_json_string());
            ExitCode::SUCCESS
        }
        Err(err) => {
            map.insert("ok".to_string(), JsonValue::Bool(false));
            map.insert("error".to_string(), JsonValue::Str(err.to_string()));
            println!("{}", JsonValue::Object(map).to_json_string());
            ExitCode::from(1)
        }
    }
}

fn cmd_bench(args: &[String]) -> ExitCode {
    let webhooks: usize = flag_value(args, "--webhooks")
        .and_then(|s| s.parse().ok())
        .unwrap_or(10_000);
    let ops: usize = flag_value(args, "--ops")
        .and_then(|s| s.parse().ok())
        .unwrap_or(50_000);

    let t0 = Instant::now();
    let mut webhooks_verified: u64 = 0;
    let mut webhook_checksum: u64 = 0;

    for i in 0..webhooks {
        let secret = format!("bench-secret-{}", i % 16);
        let body =
            format!("{{\"event\":\"push\",\"seq\":{i},\"repo\":\"anuragmanoj/vcs-bridge\"}}");
        let sig =
            sign_github_webhook(secret.as_bytes(), body.as_bytes()).expect("non-empty secret");
        if verify_github_webhook(&sig, secret.as_bytes(), body.as_bytes()).is_ok() {
            webhooks_verified += 1;
            let digest = hmac_sha256(secret.as_bytes(), body.as_bytes());
            let mut prefix = [0u8; 8];
            prefix.copy_from_slice(&digest[..8]);
            webhook_checksum ^= u64::from_be_bytes(prefix);
        }
    }
    let webhook_ms = t0.elapsed().as_secs_f64() * 1_000.0;

    let t1 = Instant::now();
    let mut cache = EtagCache::new(128, 1024 * 1024).expect("valid cache");
    let mut gov = RateLimitGovernor::new(RateLimitConfig::default()).expect("valid governor");
    let mut etag_304_hits: u64 = 0;
    let mut links_parsed: u64 = 0;
    let mut rl_proceed: u64 = 0;
    let mut rl_wait: u64 = 0;

    for i in 0..ops {
        let page_key = format!("/repos/anuragmanoj/vcs-bridge/issues?page={}", i % 64);
        if i >= 64 && i % 3 != 0 && cache.get(&page_key).is_some() {
            if let Ok(CacheOutcome::NotModifiedHit { .. }) =
                cache.handle_response(&page_key, 304, None, None, Vec::new())
            {
                etag_304_hits += 1;
            }
        } else {
            let etag = format!("W/\"v-{}\"", i / 64);
            let body = format!("{{\"page\":{}}}", i % 64).into_bytes();
            let _ = cache.handle_response(&page_key, 200, Some(etag), None, body);
        }

        let next_page = (i % 99) + 2;
        let hdr = format!(
            "<https://api.github.com/repos/anuragmanoj/vcs-bridge/issues?page={next_page}>; rel=\"next\", \
             <https://api.github.com/repos/anuragmanoj/vcs-bridge/issues?page=100>; rel=\"last\""
        );
        if let Ok(links) = parse_link_header(&hdr, "https://api.github.com") {
            if links.next.is_some() && links.last.is_some() {
                links_parsed += 1;
            }
        }

        let method = if i % 5 == 0 {
            HttpMethod::Post
        } else {
            HttpMethod::Get
        };
        let now_ms = 1_000_000u64 + (i as u64) * 150;
        match gov.plan_request(method, now_ms) {
            ScheduleDecision::Proceed => {
                rl_proceed += 1;
                gov.finish_request();
            }
            ScheduleDecision::Wait { .. } => {
                rl_wait += 1;
            }
        }
    }
    let ops_ms = t1.elapsed().as_secs_f64() * 1_000.0;

    let mut map = BTreeMap::new();
    map.insert(
        "webhooks_verified".to_string(),
        JsonValue::Int(webhooks_verified as i64),
    );
    map.insert(
        "webhook_checksum".to_string(),
        JsonValue::Str(format!("{webhook_checksum:016x}")),
    );
    map.insert("webhook_ms".to_string(), JsonValue::Float(webhook_ms));
    map.insert("ops_total".to_string(), JsonValue::Int(ops as i64));
    map.insert(
        "etag_304_hits".to_string(),
        JsonValue::Int(etag_304_hits as i64),
    );
    map.insert(
        "links_parsed".to_string(),
        JsonValue::Int(links_parsed as i64),
    );
    map.insert("rl_proceed".to_string(), JsonValue::Int(rl_proceed as i64));
    map.insert("rl_wait".to_string(), JsonValue::Int(rl_wait as i64));
    map.insert("ops_ms".to_string(), JsonValue::Float(ops_ms));
    println!("{}", JsonValue::Object(map).to_json_string());
    ExitCode::SUCCESS
}
