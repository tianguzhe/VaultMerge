use crate::models::{SecretString, VaultLoginItem};
use crate::normalize::{normalize_totp_secret, normalize_username};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::path::Path;
use uuid::Uuid;
use zeroize::Zeroize;

/// Internal pending TOTP import stored strictly in Rust backend memory (`ZeroizeOnDrop`).
#[derive(Debug, Clone)]
pub struct PendingTotpImport {
    pub id: String,
    pub raw_uri: SecretString,
    pub normalized_secret: SecretString,
    pub issuer: String,
    pub account: String,
    pub inferred_domains: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TotpMatchStatus {
    ExactAttach,
    AlreadySame,
    Conflict,
    Ambiguous,
    Unmatched,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TotpMatchCandidateDto {
    pub item_id: String,
    pub name: String,
    pub site_display: String,
    pub username: String,
    pub has_totp: bool,
    pub score: u32,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TotpImportRowDto {
    pub import_id: String,
    pub issuer: String,
    pub account: String,
    pub inferred_domain: Option<String>,
    pub masked_secret: String,
    pub status: TotpMatchStatus,
    pub recommended_target_id: Option<String>,
    pub candidates: Vec<TotpMatchCandidateDto>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TotpImportPreviewDto {
    pub source_label: String,
    pub total_lines: usize,
    pub parsed_count: usize,
    pub skipped_duplicates: usize,
    pub skipped_unsupported: usize,
    pub invalid_lines: usize,
    pub rows: Vec<TotpImportRowDto>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TotpImportActionKind {
    Attach,
    AttachBackup,
    AttachOverwrite,
    CreateNew,
    Skip,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TotpImportDecisionDto {
    pub import_id: String,
    pub action: TotpImportActionKind,
    pub target_item_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TotpImportApplySummaryDto {
    pub attached_count: usize,
    pub backup_added_count: usize,
    pub overwritten_count: usize,
    pub created_count: usize,
    pub skipped_count: usize,
}

pub struct ParsedTotpBatch {
    pub source_label: String,
    pub total_lines: usize,
    pub skipped_duplicates: usize,
    pub skipped_unsupported: usize,
    pub invalid_lines: usize,
    pub entries: Vec<PendingTotpImport>,
}

pub fn parse_totp_file(path: &Path) -> Result<ParsedTotpBatch, String> {
    let mut raw = std::fs::read_to_string(path)
        .map_err(|e| format!("读取 TOTP 文本文件失败: {e}"))?;
    let label = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("otpauth-export.txt")
        .to_string();
    let batch = parse_totp_lines(&raw, &label);
    raw.zeroize();
    Ok(batch)
}

/// Parses plain-text lines exported by Aegis or other authenticators (`otpauth://totp/...`).
pub fn parse_totp_lines(content: &str, source_label: &str) -> ParsedTotpBatch {
    let mut entries = Vec::new();
    let mut seen_secret_digests: HashSet<[u8; 32]> = HashSet::new();
    let mut total_lines = 0usize;
    let mut skipped_duplicates = 0usize;
    let mut skipped_unsupported = 0usize;
    let mut invalid_lines = 0usize;

    for raw_line in content.lines() {
        let line = raw_line.trim().trim_start_matches('\u{feff}');
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        total_lines += 1;

        let Ok(parsed_url) = url::Url::parse(line) else {
            invalid_lines += 1;
            continue;
        };

        if !parsed_url.scheme().eq_ignore_ascii_case("otpauth") {
            invalid_lines += 1;
            continue;
        }

        let otp_type = parsed_url
            .host_str()
            .unwrap_or("")
            .to_ascii_lowercase();
        let is_steam_host = otp_type == "steam";
        if otp_type != "totp" && !is_steam_host {
            // e.g. hotp / motp / yandex — Bitwarden login.totp does not support counter-based HOTP
            skipped_unsupported += 1;
            continue;
        }

        let mut secret_raw: Option<String> = None;
        let mut query_issuer: Option<String> = None;

        for (k, v) in parsed_url.query_pairs() {
            if k.eq_ignore_ascii_case("secret") {
                let s = v.trim();
                if !s.is_empty() {
                    secret_raw = Some(s.to_string());
                }
            } else if k.eq_ignore_ascii_case("issuer") {
                let s = v.trim();
                if !s.is_empty() {
                    query_issuer = Some(s.to_string());
                }
            }
        }

        let Some(mut secret_val) = secret_raw else {
            invalid_lines += 1;
            continue;
        };

        let norm_secret_opt = normalize_totp_secret(&secret_val);
        secret_val.zeroize();
        let Some(norm_secret) = norm_secret_opt else {
            invalid_lines += 1;
            continue;
        };

        let secret_digest: [u8; 32] = Sha256::digest(norm_secret.as_bytes()).into();
        if !seen_secret_digests.insert(secret_digest) {
            skipped_duplicates += 1;
            continue;
        }

        let decoded_path = percent_decode(parsed_url.path().trim_start_matches('/'));
        let (label_issuer, label_account) = split_otp_label(&decoded_path, query_issuer.as_deref());
        let issuer = query_issuer
            .filter(|s| !s.is_empty())
            .or(label_issuer)
            .unwrap_or_default()
            .trim()
            .to_string();
        let account = label_account.trim().to_string();

        let inferred_domains = infer_domains_for_totp(&issuer, &account);

        // Preserve exact otpauth:// URI (for Bitwarden compatibility; Steam uses steam://SECRET if host=steam)
        let stored_uri = if is_steam_host {
            format!("steam://{norm_secret}")
        } else {
            line.to_string()
        };

        entries.push(PendingTotpImport {
            id: Uuid::new_v4().to_string(),
            raw_uri: SecretString::from(stored_uri),
            normalized_secret: SecretString::from(norm_secret),
            issuer,
            account,
            inferred_domains,
        });
    }

    ParsedTotpBatch {
        source_label: source_label.to_string(),
        total_lines,
        skipped_duplicates,
        skipped_unsupported,
        invalid_lines,
        entries,
    }
}

/// Builds a masked preview DTO matching every pending TOTP entry against the current vault logins.
pub fn build_totp_preview(
    source_label: &str,
    total_lines: usize,
    skipped_duplicates: usize,
    skipped_unsupported: usize,
    invalid_lines: usize,
    pending: &[PendingTotpImport],
    logins: &[VaultLoginItem],
) -> TotpImportPreviewDto {
    let mut rows = Vec::with_capacity(pending.len());

    // Pre-index logins by site_key for fast lookup of site-wide counts
    let mut site_counts: HashMap<&str, usize> = HashMap::new();
    for item in logins {
        *site_counts.entry(item.site_key.as_str()).or_insert(0) += 1;
    }

    for entry in pending {
        let mut candidates = score_candidates(entry, logins, &site_counts);
        candidates.truncate(8);

        let (status, recommended_target_id) = classify_match(entry, &candidates, logins);

        rows.push(TotpImportRowDto {
            import_id: entry.id.clone(),
            issuer: entry.issuer.clone(),
            account: entry.account.clone(),
            inferred_domain: entry.inferred_domains.first().cloned(),
            masked_secret: mask_secret(entry.normalized_secret.as_str()),
            status,
            recommended_target_id,
            candidates,
        });
    }

    TotpImportPreviewDto {
        source_label: source_label.to_string(),
        total_lines,
        parsed_count: pending.len(),
        skipped_duplicates,
        skipped_unsupported,
        invalid_lines,
        rows,
    }
}

fn classify_match(
    entry: &PendingTotpImport,
    candidates: &[TotpMatchCandidateDto],
    logins: &[VaultLoginItem],
) -> (TotpMatchStatus, Option<String>) {
    // 1. Check if any item already holds the exact same TOTP secret
    if let Some(exact_same) = logins.iter().find(|l| {
        l.normalized_totp_secret
            .as_ref()
            .is_some_and(|s| s.as_str() == entry.normalized_secret.as_str())
    }) {
        return (TotpMatchStatus::AlreadySame, Some(exact_same.id.clone()));
    }

    let Some(top) = candidates.first() else {
        return (TotpMatchStatus::Unmatched, None);
    };

    let second_score = candidates.get(1).map(|c| c.score).unwrap_or(0);
    let clear_winner = top.score >= 85 && (top.score >= second_score + 20 || second_score < 60);

    if clear_winner {
        if top.has_totp {
            (TotpMatchStatus::Conflict, Some(top.item_id.clone()))
        } else {
            (TotpMatchStatus::ExactAttach, Some(top.item_id.clone()))
        }
    } else if top.score >= 45 {
        // Prefer recommending the top candidate without TOTP if available
        let preferred = candidates
            .iter()
            .find(|c| c.score == top.score && !c.has_totp)
            .unwrap_or(top);
        (TotpMatchStatus::Ambiguous, Some(preferred.item_id.clone()))
    } else {
        (TotpMatchStatus::Unmatched, None)
    }
}

fn score_candidates(
    entry: &PendingTotpImport,
    logins: &[VaultLoginItem],
    site_counts: &HashMap<&str, usize>,
) -> Vec<TotpMatchCandidateDto> {
    let norm_account = normalize_username(&entry.account);
    let account_local = norm_account.split('@').next().unwrap_or("");
    let norm_issuer = normalize_issuer_token(&entry.issuer);

    let mut out = Vec::new();

    for item in logins {
        // Exact same secret already attached
        if item
            .normalized_totp_secret
            .as_ref()
            .is_some_and(|s| s.as_str() == entry.normalized_secret.as_str())
        {
            out.push(TotpMatchCandidateDto {
                item_id: item.id.clone(),
                name: item.name.clone(),
                site_display: item.site_display.clone(),
                username: item.username.clone(),
                has_totp: true,
                score: 1000,
                reason: "已存在相同 TOTP 密钥".to_string(),
            });
            continue;
        }

        let mut score = 0u32;
        let mut reasons: Vec<&'static str> = Vec::new();

        // Site / issuer matching
        let item_site_lower = item.site_display.to_ascii_lowercase();
        let item_name_norm = normalize_issuer_token(&item.name);
        let item_base_label = item_site_lower.split('.').next().unwrap_or("");

        let domain_hit = entry.inferred_domains.iter().any(|d| {
            item_site_lower == *d
                || item.site_key.eq_ignore_ascii_case(d)
                || item_site_lower.ends_with(&format!(".{d}"))
        });

        let site_matched = if domain_hit {
            score += 60;
            reasons.push("主域名命中");
            true
        } else if norm_issuer.len() >= 3
            && (item_base_label == norm_issuer
                || item_name_norm == norm_issuer
                || item_name_norm.contains(&norm_issuer)
                || item_site_lower.contains(&norm_issuer))
        {
            score += 48;
            reasons.push("服务名命中");
            true
        } else {
            false
        };

        // Account / username matching
        if !norm_account.is_empty() && !item.normalized_username.is_empty() {
            if item.normalized_username == norm_account {
                score += 50;
                reasons.push("登录名一致");
            } else if site_matched {
                let item_local = item.normalized_username.split('@').next().unwrap_or("");
                if account_local.len() >= 3 && item_local == account_local {
                    score += 30;
                    reasons.push("账号前缀一致");
                }
            }
        } else if site_matched && site_counts.get(item.site_key.as_str()).copied().unwrap_or(0) == 1
        {
            // Unique account for this site in the entire vault
            score += 30;
            reasons.push("该站点唯一账号");
        }

        // Small tie-breaker preference for items missing TOTP
        if site_matched && item.totp.is_none() {
            score += 5;
        }

        if score >= 45 {
            out.push(TotpMatchCandidateDto {
                item_id: item.id.clone(),
                name: item.name.clone(),
                site_display: item.site_display.clone(),
                username: item.username.clone(),
                has_totp: item.totp.is_some(),
                score,
                reason: reasons.join(" + "),
            });
        }
    }

    out.sort_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then_with(|| a.has_totp.cmp(&b.has_totp))
            .then_with(|| a.site_display.cmp(&b.site_display))
    });
    out
}

fn split_otp_label(decoded_path: &str, query_issuer: Option<&str>) -> (Option<String>, String) {
    let trimmed = decoded_path.trim();
    if let Some((left, right)) = trimmed.split_once(':') {
        let l = left.trim();
        let r = right.trim();
        let issuer = if l.is_empty() {
            None
        } else {
            Some(l.to_string())
        };
        return (issuer, r.to_string());
    }

    if query_issuer.is_some_and(|q| !q.is_empty()) {
        return (None, trimmed.to_string());
    }

    if trimmed.contains('@') {
        (None, trimmed.to_string())
    } else if !trimmed.is_empty() {
        (Some(trimmed.to_string()), String::new())
    } else {
        (None, String::new())
    }
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn mask_secret(secret: &str) -> String {
    let chars: Vec<char> = secret.chars().collect();
    if chars.len() <= 8 {
        return "••••".to_string();
    }
    let head: String = chars.iter().take(4).collect();
    let tail: String = chars[chars.len() - 3..].iter().collect();
    format!("{head}••••{tail}")
}

fn normalize_issuer_token(raw: &str) -> String {
    raw.trim()
        .to_ascii_lowercase()
        .chars()
        .filter(|c| c.is_alphanumeric() || !c.is_ascii())
        .collect()
}

/// Maps an authenticator `issuer` (and optionally an account email/domain) to candidate registrable domains.
pub fn infer_domains_for_totp(issuer: &str, account: &str) -> Vec<String> {
    let mut domains: Vec<String> = Vec::new();
    let issuer_trimmed = issuer.trim();

    // 1. Direct domain extraction if issuer already contains a dot (e.g. `github.com`, `id.docker.com`)
    if issuer_trimmed.contains('.') && !issuer_trimmed.contains(' ') {
        let candidate = issuer_trimmed
            .trim_start_matches("https://")
            .trim_start_matches("http://")
            .split('/')
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();
        if let Some(reg) = psl::domain_str(&candidate) {
            domains.push(reg.to_string());
        } else if !candidate.is_empty() {
            domains.push(candidate);
        }
    }

    // 2. Curated authenticator issuer -> domain table (supports multi-domain aliases)
    let token = normalize_issuer_token(issuer_trimmed);
    let mapped: &[&str] = match token.as_str() {
        "google" | "gmail" | "googleaccount" | "googlecloud" => &["google.com"],
        "github" => &["github.com"],
        "gitlab" => &["gitlab.com"],
        "microsoft" | "msft" | "azure" | "office365" | "microsoftaccount" | "outlook" | "live" => {
            &["microsoft.com", "live.com", "outlook.com", "office.com"]
        }
        "apple" | "appleid" | "icloud" => &["apple.com", "icloud.com"],
        "amazon" | "aws" | "amazonwebservices" => &["amazon.com", "amazon.co.jp"],
        "cloudflare" => &["cloudflare.com"],
        "discord" => &["discord.com"],
        "openai" | "chatgpt" => &["openai.com", "chatgpt.com"],
        "anthropic" | "claude" => &["anthropic.com", "claude.ai"],
        "x" | "twitter" => &["x.com", "twitter.com"],
        "steam" | "steampowered" => &["steampowered.com", "steamcommunity.com"],
        "epicgames" | "epic" => &["epicgames.com"],
        "twitch" => &["twitch.tv"],
        "docker" | "dockerhub" => &["docker.com"],
        "digitalocean" => &["digitalocean.com"],
        "hetzner" => &["hetzner.com"],
        "vultr" => &["vultr.com"],
        "linode" | "akamai" => &["linode.com"],
        "oracle" | "oraclecloud" => &["oracle.com"],
        "vercel" => &["vercel.com"],
        "netlify" => &["netlify.com"],
        "supabase" => &["supabase.com"],
        "heroku" => &["heroku.com"],
        "render" => &["render.com"],
        "flyio" | "fly" => &["fly.io"],
        "tailscale" => &["tailscale.com"],
        "namecheap" => &["namecheap.com"],
        "porkbun" => &["porkbun.com"],
        "godaddy" => &["godaddy.com"],
        "npm" | "npmjs" => &["npmjs.com"],
        "pypi" => &["pypi.org"],
        "bitwarden" | "vaultwarden" => &["bitwarden.com"],
        "1password" => &["1password.com"],
        "paypal" => &["paypal.com"],
        "stripe" => &["stripe.com"],
        "binance" => &["binance.com"],
        "okx" | "okex" => &["okx.com"],
        "bybit" => &["bybit.com"],
        "coinbase" => &["coinbase.com"],
        "kraken" => &["kraken.com"],
        "proton" | "protonmail" | "protonme" => &["proton.me", "protonmail.com"],
        "fastmail" => &["fastmail.com"],
        "tuta" | "tutanota" => &["tuta.com"],
        "notion" => &["notion.so"],
        "figma" => &["figma.com"],
        "linear" => &["linear.app"],
        "slack" => &["slack.com"],
        "zoom" => &["zoom.us"],
        "atlassian" | "jira" | "bitbucket" => &["atlassian.com"],
        "dropbox" => &["dropbox.com"],
        "adobe" => &["adobe.com"],
        "linkedin" => &["linkedin.com"],
        "facebook" | "meta" => &["facebook.com"],
        "instagram" => &["instagram.com"],
        "tiktok" => &["tiktok.com"],
        "reddit" => &["reddit.com"],
        "shopify" => &["shopify.com"],
        "ebay" => &["ebay.com"],
        "uber" => &["uber.com"],
        "airbnb" => &["airbnb.com"],
        "nintendo" => &["nintendo.com"],
        "sony" | "playstation" | "psn" => &["playstation.com", "sony.com"],
        "synology" | "群晖" => &["synology.com"],
        "wordpress" => &["wordpress.com"],
        "sentry" => &["sentry.io"],
        "huggingface" => &["huggingface.co"],
        "telegram" => &["telegram.org", "telegram.me"],
        "aliyun" | "alibabacloud" | "阿里云" => &["aliyun.com", "alibabacloud.com"],
        "taobao" | "淘宝" => &["taobao.com"],
        "alipay" | "支付宝" => &["alipay.com"],
        "tencent" | "tencentcloud" | "腾讯云" => &["tencent.com", "qq.com"],
        "qq" => &["qq.com"],
        "wechat" | "weixin" | "微信" => &["wechat.com"],
        "bilibili" | "b站" => &["bilibili.com"],
        "weibo" | "微博" => &["weibo.com"],
        "jd" | "jingdong" | "京东" => &["jd.com"],
        "baidu" | "百度" => &["baidu.com"],
        "netease" | "163" | "网易" => &["163.com", "126.com"],
        "zhihu" | "知乎" => &["zhihu.com"],
        "douban" | "豆瓣" => &["douban.com"],
        "feishu" | "飞书" => &["feishu.cn", "larksuite.com"],
        "lark" => &["larksuite.com", "feishu.cn"],
        "gitee" | "码云" => &["gitee.com"],
        "coding" => &["coding.net"],
        "huawei" | "华为" => &["huawei.com"],
        "xiaomi" | "mi" | "小米" => &["xiaomi.com", "mi.com"],
        "evernote" => &["evernote.com", "yinxiang.com"],
        "yinxiang" | "印象笔记" => &["yinxiang.com", "evernote.com"],
        "v2ex" => &["v2ex.com"],
        "linuxdo" => &["linux.do"],
        "dmit" => &["dmit.io"],
        "bandwagonhost" | "bwh" | "搬瓦工" => &["bandwagonhost.com", "bwh81.net"],
        "wise" | "transferwise" => &["wise.com"],
        "revolut" => &["revolut.com"],
        "interactivebrokers" | "ibkr" => &["interactivebrokers.com"],
        "futu" | "futunn" | "富途" => &["futunn.com"],
        "moomoo" => &["moomoo.com"],
        _ => &[],
    };

    for d in mapped {
        let s = (*d).to_string();
        if !domains.contains(&s) {
            domains.push(s);
        }
    }

    // 3. If issuer was completely empty but account is a corporate/custom-domain email, keep empty
    // (avoid falsely matching gmail.com for every Gmail address used on third-party sites)
    let _ = account;
    domains
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_aegis_plain_text_totp_lines() {
        let sample = "\
# Aegis export\n\
otpauth://totp/GitHub:alice%40gmail.com?secret=JBSWY3DPEHPK3PXP&issuer=GitHub&digits=6&period=30\n\
otpauth://totp/GitHub:alice%40gmail.com?secret=jbswy3dpehpk3pxp&issuer=GitHub\n\
otpauth://totp/Cloudflare%3Aops%40example.com?secret=MFRGGZDFMZTWQ2LK&issuer=Cloudflare\n\
otpauth://hotp/Legacy:alice?secret=KRUGS4ZANFZSAYJA&counter=1\n\
not-a-valid-uri\n";

        let batch = parse_totp_lines(sample, "aegis.txt");
        assert_eq!(batch.total_lines, 5);
        assert_eq!(batch.entries.len(), 2);
        assert_eq!(batch.skipped_duplicates, 1);
        assert_eq!(batch.skipped_unsupported, 1);
        assert_eq!(batch.invalid_lines, 1);

        assert_eq!(batch.entries[0].issuer, "GitHub");
        assert_eq!(batch.entries[0].account, "alice@gmail.com");
        assert_eq!(batch.entries[0].inferred_domains, vec!["github.com"]);
        assert_eq!(batch.entries[0].normalized_secret.as_str(), "JBSWY3DPEHPK3PXP");

        assert_eq!(batch.entries[1].issuer, "Cloudflare");
        assert_eq!(batch.entries[1].account, "ops@example.com");
        assert_eq!(batch.entries[1].inferred_domains, vec!["cloudflare.com"]);
    }
}
