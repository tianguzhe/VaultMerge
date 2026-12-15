use crate::models::SecretString;
use reqwest::Client;
use std::collections::{HashMap, HashSet};
use zeroize::Zeroize;

const HIBP_RANGE_API: &str = "https://api.pwnedpasswords.com/range";
const CONCURRENCY_BATCH_SIZE: usize = 10;

/// Pure-Rust RFC 3174 SHA-1 returning uppercase 40-char hex wrapped in `SecretString`
/// (guaranteed `ZeroizeOnDrop`, used strictly for HIBP k-Anonymity).
pub fn sha1_upper_hex(data: &[u8]) -> SecretString {
    let mut h0: u32 = 0x6745_2301;
    let mut h1: u32 = 0xEFCD_AB89;
    let mut h2: u32 = 0x98BA_DCFE;
    let mut h3: u32 = 0x1032_5476;
    let mut h4: u32 = 0xC3D2_E1F0;

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(data.len() + 72);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    let mut w = [0u32; 80];
    for chunk in padded.as_chunks::<64>().0 {
        for (i, word) in w.iter_mut().take(16).enumerate() {
            let off = i * 4;
            *word = u32::from_be_bytes([
                chunk[off],
                chunk[off + 1],
                chunk[off + 2],
                chunk[off + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }

        let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                _ => (b ^ c ^ d, 0xCA62_C1D6),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }

        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    padded.zeroize();
    w.zeroize();

    SecretString::from(format!("{h0:08X}{h1:08X}{h2:08X}{h3:08X}{h4:08X}"))
}

/// Parses an HIBP `/range/{prefix}` response body (`SUFFIX:COUNT\r\n`) into a suffix->count map.
/// Padding entries have `count == 0` and are ignored.
pub fn parse_hibp_range_body(body: &str) -> HashMap<String, u64> {
    let mut counts = HashMap::new();
    for line in body.lines() {
        let trimmed = line.trim();
        if let Some((suffix, count_str)) = trimmed.split_once(':') {
            if let Ok(count) = count_str.trim().parse::<u64>() {
                if count > 0 {
                    counts.insert(suffix.trim().to_ascii_uppercase(), count);
                }
            }
        }
    }
    counts
}

async fn fetch_hibp_prefix(client: &Client, prefix: &str) -> Result<HashMap<String, u64>, String> {
    let url = format!("{HIBP_RANGE_API}/{prefix}");
    let mut last_err = String::new();

    for attempt in 0..2 {
        match client
            .get(&url)
            .header("Add-Padding", "true")
            .send()
            .await
        {
            Ok(resp) => {
                let status = resp.status();
                if status.is_success() {
                    let body = resp
                        .text()
                        .await
                        .map_err(|e| format!("读取 HIBP 响应失败: {e}"))?;
                    return Ok(parse_hibp_range_body(&body));
                }
                let retryable = status.as_u16() == 429 || status.is_server_error();
                last_err = format!("HIBP 接口返回异常状态 (HTTP {status})");
                if !retryable || attempt == 1 {
                    return Err(last_err);
                }
            }
            Err(e) => {
                last_err = format!("连接 HIBP 泄露检测服务失败: {e}");
                if attempt == 1 {
                    return Err(last_err);
                }
            }
        }
        let _ = tauri::async_runtime::spawn_blocking(|| {
            std::thread::sleep(std::time::Duration::from_millis(400));
        })
        .await;
    }

    Err(last_err)
}

/// Checks a deduplicated list of `(salted_token, sha1_upper_hex)` candidates against the
/// HIBP Pwned Passwords k-Anonymity API (`Add-Padding: true`).
/// ONLY the 5-character SHA-1 prefix ever leaves this machine; full matching happens locally.
/// Using `SecretString` guarantees SHA-1 digests are zeroized even on early network errors.
pub async fn check_passwords_hibp(
    candidates: Vec<(String, SecretString)>,
) -> Result<HashMap<String, u64>, String> {
    if candidates.is_empty() {
        return Ok(HashMap::new());
    }

    let unique_prefixes: Vec<String> = candidates
        .iter()
        .filter(|(_, h)| h.as_str().len() == 40)
        .map(|(_, h)| h.as_str()[..5].to_string())
        .collect::<HashSet<_>>()
        .into_iter()
        .collect();

    let client = Client::builder()
        .timeout(std::time::Duration::from_secs(20))
        .user_agent("VaultMerge/0.1.0")
        .build()
        .map_err(|e| format!("初始化 HTTP 客户端失败: {e}"))?;

    let mut prefix_tables: HashMap<String, HashMap<String, u64>> =
        HashMap::with_capacity(unique_prefixes.len());

    for batch in unique_prefixes.chunks(CONCURRENCY_BATCH_SIZE) {
        let mut handles = Vec::with_capacity(batch.len());
        for prefix in batch {
            let cli = client.clone();
            let p = prefix.clone();
            handles.push(tauri::async_runtime::spawn(async move {
                let res = fetch_hibp_prefix(&cli, &p).await;
                (p, res)
            }));
        }

        for handle in handles {
            let (prefix, res) = handle
                .await
                .map_err(|e| format!("并发检测任务异常: {e}"))?;
            let table = res?;
            prefix_tables.insert(prefix, table);
        }
    }

    let mut breached_by_token: HashMap<String, u64> = HashMap::new();
    for (token, sha1_hex) in candidates {
        let hex_str = sha1_hex.as_str();
        if hex_str.len() == 40 {
            let prefix = &hex_str[..5];
            let suffix = &hex_str[5..];
            if let Some(count) = prefix_tables.get(prefix).and_then(|t| t.get(suffix)) {
                if *count > 0 {
                    breached_by_token.insert(token, *count);
                }
            }
        }
    }

    Ok(breached_by_token)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sha1_fips_and_hibp_vectors() {
        // Official FIPS 180-4 & HIBP vectors
        assert_eq!(
            sha1_upper_hex(b"").as_str(),
            "DA39A3EE5E6B4B0D3255BFEF95601890AFD80709"
        );
        assert_eq!(
            sha1_upper_hex(b"abc").as_str(),
            "A9993E364706816ABA3E25717850C26C9CD0D89D"
        );
        assert_eq!(
            sha1_upper_hex(b"password").as_str(),
            "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8"
        );
        assert_eq!(
            sha1_upper_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq").as_str(),
            "84983E441C3BD26EBAAE4AA1F95129E5E54670F1"
        );
    }

    #[test]
    fn test_parse_hibp_range_body_ignores_zero_padding() {
        let sample = "\
003D68EB55068C33ACE09247EE4C639306B:3\r\n\
1E4C9B93F3F0682250B6CF8331B7EE68FD8:9545824\r\n\
FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF:0\r\n";

        let map = parse_hibp_range_body(sample);
        assert_eq!(map.get("003D68EB55068C33ACE09247EE4C639306B"), Some(&3));
        assert_eq!(
            map.get("1E4C9B93F3F0682250B6CF8331B7EE68FD8"),
            Some(&9_545_824)
        );
        // Zero-count padding rows must NOT be treated as breached
        assert!(!map.contains_key("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"));
    }
}
