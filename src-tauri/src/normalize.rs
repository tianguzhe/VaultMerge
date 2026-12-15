use crate::models::LoginUri;
use std::net::IpAddr;
use url::Url;

/// Normalizes a site into `(site_key, site_display)` using PSL-aware rules:
/// - Preserves `androidapp://` and `iosapp://` package identifiers.
/// - Preserves IP addresses and `localhost`/`.local` hostnames together with ports.
/// - Preserves explicit non-default ports on domains (e.g. self-hosted services).
/// - Uses the Public Suffix List (PSL) to extract registrable domains (`example.co.uk`,
///   `foo.github.io`, `google.com`) while collapsing `www.` / `m.` / `/login`.
/// - Falls back to normalized item name when no valid URI exists.
pub fn normalize_site(uris: &[LoginUri], fallback_name: &str) -> (String, String) {
    for entry in uris {
        let raw = entry.uri.trim();
        if raw.is_empty() {
            continue;
        }
        if let Some(pair) = normalize_single_uri(raw) {
            return pair;
        }
    }

    let trimmed = fallback_name.trim();
    if trimmed.is_empty() {
        return ("name:__unnamed__".to_string(), "（未命名条目）".to_string());
    }
    let normalized = collapse_whitespace_lower(trimmed);
    (format!("name:{normalized}"), format!("{trimmed} (无网址)"))
}

pub fn normalize_single_uri(raw: &str) -> Option<(String, String)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    let lower = trimmed.to_ascii_lowercase();

    // Preserve mobile app URI schemes
    if let Some(pkg) = lower.strip_prefix("androidapp://") {
        let pkg = pkg.trim_matches('/').trim();
        if !pkg.is_empty() {
            let key = format!("androidapp://{pkg}");
            return Some((key.clone(), key));
        }
    }
    if let Some(pkg) = lower.strip_prefix("iosapp://") {
        let pkg = pkg.trim_matches('/').trim();
        if !pkg.is_empty() {
            let key = format!("iosapp://{pkg}");
            return Some((key.clone(), key));
        }
    }

    // Parse URL (prepending https:// if scheme is omitted)
    let parsed = if trimmed.contains("://") {
        Url::parse(trimmed).ok()
    } else {
        Url::parse(&format!("https://{trimmed}")).ok()
    }?;

    let host_raw = parsed.host_str()?;
    let host = host_raw.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() {
        return None;
    }

    let explicit_port = parsed.port();

    // 1. IP address (IPv4 or bracketed IPv6): always preserve host + explicit port
    let unbracketed = host.trim_start_matches('[').trim_end_matches(']');
    if unbracketed.parse::<IpAddr>().is_ok() {
        let display = match explicit_port {
            Some(p) => format!("{host}:{p}"),
            None => host.clone(),
        };
        return Some((format!("ip:{display}"), display));
    }

    // 2. Local / intranet single-label or .local / .lan / .internal hostnames: keep full host + port
    if host == "localhost"
        || !host.contains('.')
        || host.ends_with(".local")
        || host.ends_with(".lan")
        || host.ends_with(".internal")
        || host.ends_with(".home.arpa")
    {
        let display = match explicit_port {
            Some(p) => format!("{host}:{p}"),
            None => host.clone(),
        };
        return Some((format!("local:{display}"), display));
    }

    // 3. Standard domain: extract PSL registrable domain (eTLD+1)
    let registrable = psl::domain(host.as_bytes())
        .and_then(|d| std::str::from_utf8(d.as_bytes()).ok())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_else(|| host.clone());

    if let Some(port) = explicit_port.filter(|&p| p != 80 && p != 443) {
        // Preserve full host + custom port for self-hosted services on non-standard ports
        let display = format!("{host}:{port}");
        return Some((format!("domain:{display}"), display));
    }

    Some((format!("domain:{registrable}"), registrable))
}

/// Normalizes a username for duplicate/conflict grouping (trim + lowercase).
/// Returns an empty string if the username is blank.
pub fn normalize_username(username: &str) -> String {
    username.trim().to_lowercase()
}

/// Normalizes a TOTP value (`otpauth://totp/...` or raw Base32 secret) to its canonical
/// uppercase Base32 secret without whitespace, hyphens, or `=` padding.
pub fn normalize_totp_secret(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    let secret = if trimmed.to_ascii_lowercase().starts_with("otpauth://") {
        let parsed = Url::parse(trimmed).ok()?;
        parsed
            .query_pairs()
            .find(|(k, _)| k.eq_ignore_ascii_case("secret"))
            .map(|(_, v)| v.into_owned())?
    } else {
        trimmed.to_string()
    };

    let cleaned: String = secret
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-' && *c != '=')
        .map(|c| c.to_ascii_uppercase())
        .collect();

    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned)
    }
}

/// Canonical URI comparison key for lossless URI list deduplication.
pub fn canonical_uri_key(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if let Ok(mut parsed) = Url::parse(trimmed) {
        if parsed.path() == "/" && parsed.query().is_none() && parsed.fragment().is_none() {
            parsed.set_path("");
        }
        return parsed.as_str().trim_end_matches('/').to_string();
    }
    trimmed.trim_end_matches('/').to_ascii_lowercase()
}

fn collapse_whitespace_lower(input: &str) -> String {
    input
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase()
}
