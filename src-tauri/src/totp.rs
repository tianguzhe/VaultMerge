//! On-demand RFC 6238 codes. Never return the configured seed in a code response.
use ring::hmac;
use url::Url;
use zeroize::Zeroizing;

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Code {
    pub value: String,
    pub expires_at: u64,
}

fn decode(raw: &str) -> Option<Zeroizing<Vec<u8>>> {
    let mut bytes = Zeroizing::new(Vec::new());
    let (mut bits, mut buffer) = (0, 0u16);
    let mut padding = false;
    for c in raw.bytes().map(|b| b.to_ascii_uppercase()) {
        if c.is_ascii_whitespace() || c == b'-' {
            continue;
        }
        if c == b'=' {
            padding = true;
            continue;
        }
        if padding {
            return None;
        }
        let n = match c {
            b'A'..=b'Z' => c - b'A',
            b'2'..=b'7' => c - b'2' + 26,
            _ => return None,
        };
        buffer = (buffer << 5) | u16::from(n);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            bytes.push((buffer >> bits) as u8);
            buffer &= (1 << bits) - 1;
        }
    }
    (!bytes.is_empty() && bits < 5 && buffer == 0).then_some(bytes)
}

pub fn generate(raw: &str, now: u64) -> Result<Code, &'static str> {
    let raw = raw.trim();
    let mut period = 30u64;
    let mut digits = 6usize;
    let mut algorithm = hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY;
    let mut key = None;
    if raw.contains("://") {
        let uri = Url::parse(raw).map_err(|_| "验证码配置格式无效")?;
        if uri.scheme() != "otpauth" || uri.host_str() != Some("totp") {
            return Err("仅支持标准 TOTP，无法生成此类型的验证码");
        }
        let mut seen = std::collections::HashSet::new();
        for (name, value) in uri.query_pairs() {
            let name = name.to_ascii_lowercase();
            if !matches!(name.as_str(), "secret" | "algorithm" | "period" | "digits") {
                continue;
            }
            if !seen.insert(name.clone()) {
                return Err("验证码参数重复");
            }
            match name.as_str() {
                "secret" => key = decode(&value),
                "algorithm" => {
                    algorithm = match value.to_ascii_uppercase().replace('-', "").as_str() {
                        "SHA1" => hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY,
                        "SHA256" => hmac::HMAC_SHA256,
                        "SHA512" => hmac::HMAC_SHA512,
                        _ => return Err("不支持此验证码算法"),
                    }
                }
                "period" => period = value.parse().map_err(|_| "验证码周期无效")?,
                "digits" => digits = value.parse().map_err(|_| "验证码位数无效")?,
                _ => unreachable!(),
            }
        }
    } else {
        key = decode(raw);
    }
    if !(1..=3600).contains(&period) || !(6..=8).contains(&digits) {
        return Err("仅支持 6 至 8 位、周期为 1 至 3600 秒的 TOTP");
    }
    let seed = key.ok_or("请检查 TOTP 密钥格式")?;
    let counter = now / period;
    let tag = hmac::sign(&hmac::Key::new(algorithm, &seed), &counter.to_be_bytes());
    let bytes = tag.as_ref();
    let offset = (bytes[bytes.len() - 1] & 15) as usize;
    let binary = u32::from_be_bytes(bytes[offset..offset + 4].try_into().unwrap()) & 0x7fff_ffff;
    let number = binary % 10u32.pow(digits as u32);
    Ok(Code {
        value: format!("{number:0digits$}"),
        expires_at: (counter + 1) * period,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc6238_vectors_and_rollover() {
        let seed = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        let uri = format!("otpauth://totp/demo?secret={seed}&digits=8");
        for (now, expected) in [
            (59, "94287082"),
            (1111111109, "07081804"),
            (20000000000, "65353130"),
        ] {
            assert_eq!(generate(&uri, now).unwrap().value, expected);
        }
        let code = generate(seed, 59).unwrap();
        assert_eq!(code.value, "287082");
        assert_eq!(code.expires_at, 60);
        assert_eq!(generate(seed, 60).unwrap().expires_at, 90);
        assert_eq!(
            generate(&format!("{uri}&period=60"), 119).unwrap().value,
            "94287082"
        );
        assert!(!serde_json::to_string(&code).unwrap().contains(seed));
    }

    #[test]
    fn alternate_algorithms() {
        let vectors = [
            ("SHA256", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA====", "46119246"),
            ("SHA512", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNA=", "90693936"),
        ];
        for (algorithm, key, expected) in vectors {
            let uri = format!("otpauth://totp/demo?secret={key}&digits=8&algorithm={algorithm}");
            assert_eq!(generate(&uri, 59).unwrap().value, expected);
        }
    }

    #[test]
    fn rejects_invalid_or_unsupported_configuration() {
        for raw in [
            "",
            "A",
            "AB=CD",
            "bad!",
            "otpauth://hotp/demo?secret=MY",
            "otpauth://totp/demo?secret=MY&period=0",
            "otpauth://totp/demo?secret=MY&digits=19",
            "otpauth://totp/demo?secret=MY&algorithm=other",
            "otpauth://totp/demo?secret=MY&secret=MY",
        ] {
            assert!(generate(raw, 59).is_err());
        }
    }
}
