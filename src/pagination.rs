//! Strict RFC 8288 `Link` header parser and origin-locked, cycle-safe paginator.

use std::collections::HashSet;

use crate::error::{BridgeError, BridgeResult};

/// Extracted pagination links from an RFC 8288 `Link` header.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PageLinks {
    pub next: Option<String>,
    pub last: Option<String>,
}

/// Extracts and normalizes the `https://host[:port]` origin from an HTTPS URL.
///
/// Rejects non-HTTPS schemes, userinfo (`@`), whitespace/control bytes, and empty hosts.
pub fn extract_https_origin(url: &str) -> BridgeResult<String> {
    if url.is_empty() || !url.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(BridgeError::InvalidLinkHeader(
            "URL contains invalid or control characters".to_string(),
        ));
    }
    let rest = url.strip_prefix("https://").ok_or_else(|| {
        BridgeError::InvalidLinkHeader("only https:// URLs are permitted".to_string())
    })?;

    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty() {
        return Err(BridgeError::InvalidLinkHeader(
            "missing URL host".to_string(),
        ));
    }
    if authority.contains('@') {
        return Err(BridgeError::InvalidLinkHeader(
            "userinfo '@' is not permitted in pagination URLs".to_string(),
        ));
    }

    let (host, port_opt) = if let Some(stripped) = authority.strip_prefix('[') {
        let close = stripped
            .find(']')
            .ok_or_else(|| BridgeError::InvalidLinkHeader("unclosed IPv6 host".to_string()))?;
        let host_part = &authority[..=close + 1];
        let after = &stripped[close + 1..];
        let port = if after.is_empty() {
            None
        } else if let Some(p) = after.strip_prefix(':') {
            Some(parse_port(p)?)
        } else {
            return Err(BridgeError::InvalidLinkHeader(
                "invalid authority suffix after IPv6 host".to_string(),
            ));
        };
        (host_part, port)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        if h.is_empty() {
            return Err(BridgeError::InvalidLinkHeader(
                "empty host before port".to_string(),
            ));
        }
        (h, Some(parse_port(p)?))
    } else {
        (authority, None)
    };

    if !host
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'[' | b']' | b':'))
    {
        return Err(BridgeError::InvalidLinkHeader(
            "invalid characters in host".to_string(),
        ));
    }

    let host_lower = host.to_ascii_lowercase();
    match port_opt {
        None | Some(443) => Ok(format!("https://{host_lower}")),
        Some(port) => Ok(format!("https://{host_lower}:{port}")),
    }
}

fn parse_port(raw: &str) -> BridgeResult<u16> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(BridgeError::InvalidLinkHeader(
            "invalid port number".to_string(),
        ));
    }
    let port: u16 = raw
        .parse()
        .map_err(|_| BridgeError::InvalidLinkHeader("port out of range".to_string()))?;
    if port == 0 {
        return Err(BridgeError::InvalidLinkHeader(
            "port cannot be 0".to_string(),
        ));
    }
    Ok(port)
}

/// Parses an RFC 8288 `Link` header and validates every `next`/`last` target against
/// `expected_origin` (exact HTTPS scheme + host + port match).
pub fn parse_link_header(header: &str, expected_origin: &str) -> BridgeResult<PageLinks> {
    let expected = extract_https_origin(expected_origin)?;
    let mut links = PageLinks::default();

    for entry in split_link_entries(header)? {
        let entry = entry.trim();
        if entry.is_empty() {
            continue;
        }
        let Some(rest) = entry.strip_prefix('<') else {
            return Err(BridgeError::InvalidLinkHeader(
                "link entry must start with '<'".to_string(),
            ));
        };
        let Some((url_raw, params_raw)) = rest.split_once('>') else {
            return Err(BridgeError::InvalidLinkHeader(
                "unclosed '<...>' target URI".to_string(),
            ));
        };
        let url = url_raw.trim();
        let rels = parse_rel_tokens(params_raw)?;
        let want_next = rels.iter().any(|r| r.eq_ignore_ascii_case("next"));
        let want_last = rels.iter().any(|r| r.eq_ignore_ascii_case("last"));

        if !want_next && !want_last {
            continue;
        }

        let actual = extract_https_origin(url)?;
        if actual != expected {
            return Err(BridgeError::CrossOriginLink { expected, actual });
        }

        if want_next && links.next.is_none() {
            links.next = Some(url.to_string());
        }
        if want_last && links.last.is_none() {
            links.last = Some(url.to_string());
        }
    }

    Ok(links)
}

fn split_link_entries(header: &str) -> BridgeResult<Vec<&str>> {
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut in_angles = false;
    let mut in_quotes = false;
    let mut escaped = false;

    for (idx, ch) in header.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_quotes => escaped = true,
            '"' if !in_angles => in_quotes = !in_quotes,
            '<' if !in_quotes => in_angles = true,
            '>' if !in_quotes => in_angles = false,
            ',' if !in_angles && !in_quotes => {
                parts.push(&header[start..idx]);
                start = idx + 1;
            }
            _ => {}
        }
    }

    if in_angles || in_quotes {
        return Err(BridgeError::InvalidLinkHeader(
            "unterminated angle bracket or quoted parameter".to_string(),
        ));
    }
    parts.push(&header[start..]);
    Ok(parts)
}

fn parse_rel_tokens(params_raw: &str) -> BridgeResult<Vec<String>> {
    let mut rels = Vec::new();
    for param in params_raw.split(';') {
        let trimmed = param.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((name, value)) = trimmed.split_once('=') else {
            continue;
        };
        if !name.trim().eq_ignore_ascii_case("rel") {
            continue;
        }
        let val = value.trim();
        let unquoted = if let Some(inner) = val.strip_prefix('"').and_then(|s| s.strip_suffix('"'))
        {
            inner
        } else {
            val
        };
        for tok in unquoted.split_whitespace() {
            rels.push(tok.to_string());
        }
    }
    Ok(rels)
}

/// Stateful paginator enforcing origin lock, maximum page cap, and cycle detection.
#[derive(Debug, Clone)]
pub struct Paginator {
    expected_origin: String,
    max_pages: usize,
    pages_fetched: usize,
    visited: HashSet<String>,
}

impl Paginator {
    /// Creates a paginator locked to `expected_origin` and bounded by `max_pages`.
    pub fn new(expected_origin: &str, max_pages: usize) -> BridgeResult<Self> {
        if max_pages == 0 {
            return Err(BridgeError::InvalidSpec(
                "max_pages must be greater than zero".to_string(),
            ));
        }
        let origin = extract_https_origin(expected_origin)?;
        Ok(Self {
            expected_origin: origin,
            max_pages,
            pages_fetched: 0,
            visited: HashSet::new(),
        })
    }

    /// Registers a visited page URL and resolves the next safe page URL from `link_header`.
    pub fn advance(
        &mut self,
        current_url: &str,
        link_header: Option<&str>,
    ) -> BridgeResult<Option<String>> {
        let actual_current = extract_https_origin(current_url)?;
        if actual_current != self.expected_origin {
            return Err(BridgeError::CrossOriginLink {
                expected: self.expected_origin.clone(),
                actual: actual_current,
            });
        }
        if !self.visited.insert(current_url.to_string()) {
            return Err(BridgeError::PaginationCycleDetected(
                current_url.to_string(),
            ));
        }
        self.pages_fetched += 1;

        let Some(header) = link_header else {
            return Ok(None);
        };
        let parsed = parse_link_header(header, &self.expected_origin)?;
        let Some(next_url) = parsed.next else {
            return Ok(None);
        };

        if self.visited.contains(&next_url) {
            return Err(BridgeError::PaginationCycleDetected(next_url));
        }
        if self.pages_fetched >= self.max_pages {
            return Err(BridgeError::PaginationLimitExceeded(self.max_pages));
        }
        Ok(Some(next_url))
    }

    /// Number of pages processed so far.
    pub fn pages_fetched(&self) -> usize {
        self.pages_fetched
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_github_link_header_with_same_origin() {
        let hdr = concat!(
            "<https://api.github.com/repositories/1/issues?page=2&per_page=100>; rel=\"next\", ",
            "<https://api.github.com/repositories/1/issues?page=5&per_page=100>; rel=\"last\""
        );
        let parsed = parse_link_header(hdr, "https://api.github.com:443").unwrap();
        assert_eq!(
            parsed.next.as_deref(),
            Some("https://api.github.com/repositories/1/issues?page=2&per_page=100")
        );
        assert_eq!(
            parsed.last.as_deref(),
            Some("https://api.github.com/repositories/1/issues?page=5&per_page=100")
        );
    }

    #[test]
    fn rejects_http_cross_origin_and_userinfo_links() {
        let http_hdr = "<http://api.github.com/issues?page=2>; rel=\"next\"";
        assert!(matches!(
            parse_link_header(http_hdr, "https://api.github.com"),
            Err(BridgeError::InvalidLinkHeader(_))
        ));

        let evil_hdr = "<https://evil.example.com/issues?page=2>; rel=\"next\"";
        assert!(matches!(
            parse_link_header(evil_hdr, "https://api.github.com"),
            Err(BridgeError::CrossOriginLink { .. })
        ));

        let userinfo_hdr = "<https://api.github.com@evil.example.com/p2>; rel=\"next\"";
        assert!(matches!(
            parse_link_header(userinfo_hdr, "https://api.github.com"),
            Err(BridgeError::InvalidLinkHeader(_))
        ));

        assert!(matches!(
            extract_https_origin(" https://api.github.com/issues"),
            Err(BridgeError::InvalidLinkHeader(_))
        ));
        assert!(matches!(
            extract_https_origin("https://api.github.com/issues\n"),
            Err(BridgeError::InvalidLinkHeader(_))
        ));
    }

    #[test]
    fn paginator_enforces_cycle_detection_and_max_page_cap() {
        let mut paginator = Paginator::new("https://api.github.com", 2).unwrap();
        let p1 = "https://api.github.com/issues?page=1";
        let p2 = "https://api.github.com/issues?page=2";
        let p3 = "https://api.github.com/issues?page=3";

        let next = paginator
            .advance(p1, Some(&format!("<{p2}>; rel=\"next\"")))
            .unwrap();
        assert_eq!(next.as_deref(), Some(p2));

        // Reaching page 2 with a link to page 3 exceeds max_pages=2.
        assert!(matches!(
            paginator.advance(p2, Some(&format!("<{p3}>; rel=\"next\""))),
            Err(BridgeError::PaginationLimitExceeded(2))
        ));

        // Cycle back to p1 is rejected.
        let mut cyc = Paginator::new("https://api.github.com", 5).unwrap();
        cyc.advance(p1, Some(&format!("<{p2}>; rel=\"next\"")))
            .unwrap();
        assert!(matches!(
            cyc.advance(p2, Some(&format!("<{p1}>; rel=\"next\""))),
            Err(BridgeError::PaginationCycleDetected(_))
        ));
    }
}
