use crate::models::{
    CustomField, FolderRecord, ImportSource, LoginUri, NonLoginItem, PasskeyCredential,
    PasswordHistoryEntry, SecretString, SourceKind, VaultLoginItem, ZeroizeJsonOnDrop,
};
use crate::normalize::{normalize_site, normalize_totp_secret, normalize_username};
use chrono::{DateTime, Utc};
use serde_json::{Map, Value};
use std::collections::HashMap;
use std::fs::File;
use std::io::{Cursor, Read};
use std::path::Path;
use thiserror::Error;
use uuid::Uuid;
use zeroize::Zeroizing;
use zip::ZipArchive;

#[derive(Debug, Error)]
pub enum ParseError {
    #[error("无法读取文件: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON 解析失败: {0}")]
    Json(#[from] serde_json::Error),
    #[error("CSV 解析失败: {0}")]
    Csv(#[from] csv::Error),
    #[error("1PUX 压缩包解析失败: {0}")]
    Zip(#[from] zip::result::ZipError),
    #[error("{0}")]
    Format(String),
}

pub struct ParsedVaultFile {
    pub source: ImportSource,
    pub folders: Vec<FolderRecord>,
    pub logins: Vec<VaultLoginItem>,
    pub non_logins: Vec<NonLoginItem>,
}

/// Reads and parses a vault export directly from disk so plaintext never enters WebView.
pub fn parse_vault_file(
    path: &Path,
    explicit_kind: Option<SourceKind>,
    is_primary: bool,
) -> Result<ParsedVaultFile, ParseError> {
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("unknown")
        .to_string();

    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();

    let source_id = Uuid::new_v4().to_string();

    // `Zeroizing` wipes the plaintext file contents on every exit path, including `?` errors.
    if explicit_kind == Some(SourceKind::OnePassword1Pux) || ext == "1pux" {
        let mut bytes = Zeroizing::new(Vec::new());
        File::open(path)?.read_to_end(&mut bytes)?;
        return parse_onepassword_1pux_bytes(&bytes, &source_id, &file_name, is_primary);
    }

    let content = Zeroizing::new(std::fs::read_to_string(path)?);
    let kind = match explicit_kind {
        Some(k) => k,
        None => detect_text_source_kind(&ext, &content)?,
    };

    match kind {
        SourceKind::BitwardenJson => {
            parse_bitwarden_json_str(&content, &source_id, &file_name, is_primary)
        }
        SourceKind::AppleCsv => parse_csv_str(&content, SourceKind::AppleCsv, &source_id, &file_name, is_primary),
        SourceKind::OnePasswordCsv => {
            parse_csv_str(&content, SourceKind::OnePasswordCsv, &source_id, &file_name, is_primary)
        }
        SourceKind::OnePassword1Pux => Err(ParseError::Format(
            "1Password .1pux 文件必须是 ZIP 格式的 .1pux 压缩包".to_string(),
        )),
    }
}

fn detect_text_source_kind(ext: &str, content: &str) -> Result<SourceKind, ParseError> {
    let trimmed = content.trim_start_matches('\u{feff}').trim_start();
    if ext == "json" || trimmed.starts_with('{') {
        return Ok(SourceKind::BitwardenJson);
    }

    // Inspect first line CSV header
    let first_line = trimmed.lines().next().unwrap_or("").to_ascii_lowercase();
    if first_line.is_empty() {
        return Err(ParseError::Format("文件内容为空，无法识别格式".to_string()));
    }

    // 1Password CSV typically includes Type / Website / Favorite / Archived / Tags / One-Time Password
    if first_line.contains("website")
        || first_line.contains("favorite")
        || first_line.contains("archived")
        || first_line.contains("tags")
        || first_line.contains(",type")
        || first_line.starts_with("type,")
        || first_line.contains("one-time password")
    {
        return Ok(SourceKind::OnePasswordCsv);
    }

    // Apple Passwords CSV: Title,URL,Username,Password,Notes,OTPAuth
    if first_line.contains("title")
        && first_line.contains("username")
        && first_line.contains("password")
    {
        return Ok(SourceKind::AppleCsv);
    }

    if ext == "csv" {
        return Ok(SourceKind::AppleCsv);
    }

    Err(ParseError::Format(
        "无法自动识别文件格式，支持 Bitwarden 未加密 .json、Apple 密码 .csv、1Password .csv / .1pux"
            .to_string(),
    ))
}

pub fn parse_bitwarden_json_str(
    content: &str,
    source_id: &str,
    file_name: &str,
    is_primary: bool,
) -> Result<ParsedVaultFile, ParseError> {
    let trimmed = content.trim_start_matches('\u{feff}');
    let root = ZeroizeJsonOnDrop(serde_json::from_str(trimmed)?);
    let obj = root
        .0
        .as_object()
        .ok_or_else(|| ParseError::Format("Bitwarden JSON 根节点必须为 JSON 对象".to_string()))?;

    if obj.get("encrypted").and_then(Value::as_bool) == Some(true) {
        return Err(ParseError::Format(
            "检测到加密的 Bitwarden 导出文件。离线 MVP 仅支持未加密的 .json 导出（导出时请选择 .json 非加密格式）。"
                .to_string(),
        ));
    }

    let mut folders = Vec::new();
    let mut folder_name_by_id: HashMap<String, String> = HashMap::new();
    if let Some(arr) = obj.get("folders").and_then(Value::as_array) {
        for f in arr {
            if let (Some(id), Some(name)) = (
                f.get("id").and_then(Value::as_str),
                f.get("name").and_then(Value::as_str),
            ) {
                folder_name_by_id.insert(id.to_string(), name.to_string());
                folders.push(FolderRecord {
                    id: id.to_string(),
                    name: name.to_string(),
                    source_id: source_id.to_string(),
                });
            }
        }
    }

    let items_arr = obj.get("items").and_then(Value::as_array).ok_or_else(|| {
        ParseError::Format("Bitwarden JSON 缺少 items 数组字段".to_string())
    })?;

    let mut logins = Vec::new();
    let mut non_logins = Vec::new();

    for raw_item in items_arr {
        let Some(item_obj) = raw_item.as_object() else {
            continue;
        };

        let item_type = item_obj.get("type").and_then(Value::as_u64).unwrap_or(1) as u8;
        let name = item_obj
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let folder_id = item_obj
            .get("folderId")
            .and_then(Value::as_str)
            .map(ToString::to_string);
        let folder_name = folder_id
            .as_ref()
            .and_then(|fid| folder_name_by_id.get(fid).cloned());

        if item_type != 1 {
            non_logins.push(NonLoginItem {
                id: Uuid::new_v4().to_string(),
                source_id: source_id.to_string(),
                item_type,
                name,
                folder_name,
                raw: raw_item.clone(),
            });
            continue;
        }

        let original_id = item_obj
            .get("id")
            .and_then(Value::as_str)
            .map(ToString::to_string);
        let notes = item_obj
            .get("notes")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(SecretString::from);
        let favorite = item_obj
            .get("favorite")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let reprompt = item_obj
            .get("reprompt")
            .and_then(Value::as_u64)
            .map(|v| v as u8);
        let organization_id = item_obj
            .get("organizationId")
            .and_then(Value::as_str)
            .map(ToString::to_string);
        let collection_ids = item_obj
            .get("collectionIds")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(ToString::to_string)
                    .collect()
            });
        let creation_date = item_obj
            .get("creationDate")
            .and_then(Value::as_str)
            .map(ToString::to_string);
        let revision_date = item_obj
            .get("revisionDate")
            .and_then(Value::as_str)
            .map(ToString::to_string);

        // Custom fields
        let mut fields = Vec::new();
        if let Some(fields_arr) = item_obj.get("fields").and_then(Value::as_array) {
            for f in fields_arr {
                if let Some(f_obj) = f.as_object() {
                    let mut extra = Map::new();
                    for (k, v) in f_obj {
                        if !matches!(k.as_str(), "name" | "value" | "type" | "linkedId") {
                            extra.insert(k.clone(), v.clone());
                        }
                    }
                    fields.push(CustomField {
                        name: f_obj
                            .get("name")
                            .and_then(Value::as_str)
                            .map(ToString::to_string),
                        value: f_obj
                            .get("value")
                            .and_then(Value::as_str)
                            .map(SecretString::from),
                        field_type: f_obj.get("type").and_then(Value::as_u64).unwrap_or(0) as u8,
                        linked_id: f_obj
                            .get("linkedId")
                            .and_then(Value::as_u64)
                            .map(|v| v as u32),
                        extra,
                    });
                }
            }
        }

        // Password history
        let mut password_history = Vec::new();
        if let Some(hist_arr) = item_obj.get("passwordHistory").and_then(Value::as_array) {
            for h in hist_arr {
                if let (Some(date), Some(pwd)) = (
                    h.get("lastUsedDate").and_then(Value::as_str),
                    h.get("password").and_then(Value::as_str),
                ) {
                    password_history.push(PasswordHistoryEntry {
                        last_used_date: date.to_string(),
                        password: SecretString::from(pwd),
                    });
                }
            }
        }

        // Login details
        let login_obj = item_obj.get("login").and_then(Value::as_object);
        let username = login_obj
            .and_then(|l| l.get("username"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let password = SecretString::from(
            login_obj
                .and_then(|l| l.get("password"))
                .and_then(Value::as_str)
                .unwrap_or(""),
        );
        let totp_raw = login_obj
            .and_then(|l| l.get("totp"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        let normalized_totp_secret = totp_raw
            .as_deref()
            .and_then(normalize_totp_secret)
            .map(SecretString::from);
        let totp = totp_raw.map(SecretString::from);

        let mut uris = Vec::new();
        if let Some(uris_arr) = login_obj
            .and_then(|l| l.get("uris"))
            .and_then(Value::as_array)
        {
            for u in uris_arr {
                if let Some(u_obj) = u.as_object() {
                    if let Some(uri_str) = u_obj.get("uri").and_then(Value::as_str) {
                        let trimmed_uri = uri_str.trim();
                        if trimmed_uri.is_empty() {
                            continue;
                        }
                        let mut extra = Map::new();
                        for (k, v) in u_obj {
                            if !matches!(k.as_str(), "uri" | "match") {
                                extra.insert(k.clone(), v.clone());
                            }
                        }
                        uris.push(LoginUri {
                            uri: trimmed_uri.to_string(),
                            match_type: u_obj.get("match").cloned(),
                            extra,
                        });
                    }
                }
            }
        }

        let mut fido2_credentials = Vec::new();
        if let Some(fido_arr) = login_obj
            .and_then(|l| l.get("fido2Credentials"))
            .and_then(Value::as_array)
        {
            for cred in fido_arr {
                if let Some(c_obj) = cred.as_object() {
                    let credential_id = c_obj
                        .get("credentialId")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    if credential_id.is_empty() {
                        continue;
                    }
                    let mut extra = Map::new();
                    for (k, v) in c_obj {
                        if !matches!(
                            k.as_str(),
                            "credentialId"
                                | "keyType"
                                | "keyAlgorithm"
                                | "keyCurve"
                                | "keyValue"
                                | "rpId"
                                | "userHandle"
                                | "userName"
                                | "counter"
                                | "rpName"
                                | "userDisplayName"
                                | "discoverable"
                                | "creationDate"
                        ) {
                            extra.insert(k.clone(), v.clone());
                        }
                    }
                    fido2_credentials.push(PasskeyCredential {
                        credential_id,
                        key_type: c_obj.get("keyType").and_then(Value::as_str).map(ToString::to_string),
                        key_algorithm: c_obj.get("keyAlgorithm").and_then(Value::as_str).map(ToString::to_string),
                        key_curve: c_obj.get("keyCurve").and_then(Value::as_str).map(ToString::to_string),
                        key_value: c_obj.get("keyValue").and_then(Value::as_str).map(SecretString::from),
                        rp_id: c_obj.get("rpId").and_then(Value::as_str).map(ToString::to_string),
                        user_handle: c_obj.get("userHandle").and_then(Value::as_str).map(ToString::to_string),
                        user_name: c_obj.get("userName").and_then(Value::as_str).map(ToString::to_string),
                        counter: c_obj.get("counter").and_then(Value::as_str).map(ToString::to_string),
                        rp_name: c_obj.get("rpName").and_then(Value::as_str).map(ToString::to_string),
                        user_display_name: c_obj.get("userDisplayName").and_then(Value::as_str).map(ToString::to_string),
                        discoverable: c_obj.get("discoverable").and_then(Value::as_str).map(ToString::to_string),
                        creation_date: c_obj.get("creationDate").and_then(Value::as_str).map(ToString::to_string),
                        extra,
                    });
                }
            }
        }

        // Preserve any unknown fields at item and login level for lossless round-trip
        let mut raw_extra = Map::new();
        for (k, v) in item_obj {
            if !matches!(
                k.as_str(),
                "id" | "organizationId"
                    | "folderId"
                    | "type"
                    | "reprompt"
                    | "name"
                    | "notes"
                    | "favorite"
                    | "fields"
                    | "login"
                    | "collectionIds"
                    | "passwordHistory"
                    | "creationDate"
                    | "revisionDate"
            ) {
                raw_extra.insert(k.clone(), v.clone());
            }
        }

        let mut raw_login_extra = Map::new();
        if let Some(l_obj) = login_obj {
            for (k, v) in l_obj {
                if !matches!(
                    k.as_str(),
                    "uris" | "username" | "password" | "totp" | "fido2Credentials"
                ) {
                    raw_login_extra.insert(k.clone(), v.clone());
                }
            }
        }

        let (site_key, site_display) = normalize_site(&uris, &name);
        let normalized_username = normalize_username(&username);

        logins.push(VaultLoginItem {
            id: Uuid::new_v4().to_string(),
            original_id,
            source_id: source_id.to_string(),
            source_kind: SourceKind::BitwardenJson,
            is_from_primary: is_primary,
            name,
            site_key,
            site_display,
            username,
            normalized_username,
            password,
            totp,
            normalized_totp_secret,
            uris,
            notes,
            folder_id,
            folder_name,
            favorite,
            reprompt,
            organization_id,
            collection_ids,
            fields,
            fido2_credentials,
            password_history,
            creation_date,
            revision_date,
            raw_extra,
            raw_login_extra,
        });
    }

    let source = ImportSource {
        id: source_id.to_string(),
        label: format!("{} · {}", SourceKind::BitwardenJson.display_name(), file_name),
        file_name: file_name.to_string(),
        kind: SourceKind::BitwardenJson,
        is_primary,
        imported_at: Utc::now().to_rfc3339(),
        login_count: logins.len(),
        non_login_count: non_logins.len(),
        cloud_account: None,
    };

    Ok(ParsedVaultFile {
        source,
        folders,
        logins,
        non_logins,
    })
}

pub fn parse_csv_str(
    content: &str,
    kind: SourceKind,
    source_id: &str,
    file_name: &str,
    is_primary: bool,
) -> Result<ParsedVaultFile, ParseError> {
    let cleaned = content.trim_start_matches('\u{feff}');
    let mut reader = csv::ReaderBuilder::new()
        .flexible(true)
        .from_reader(cleaned.as_bytes());

    let headers: Vec<String> = reader
        .headers()?
        .iter()
        .map(|h| h.trim().to_ascii_lowercase())
        .collect();

    let find_col = |candidates: &[&str]| -> Option<usize> {
        candidates
            .iter()
            .find_map(|cand| headers.iter().position(|h| h == cand))
    };

    let idx_title = find_col(&["title", "name", "item"]);
    let idx_url = find_col(&["url", "website", "urls", "login_uri"]);
    let idx_username = find_col(&["username", "login_username", "user", "email"]);
    let idx_password = find_col(&["password", "login_password"]);
    let idx_notes = find_col(&["notes", "note"]);
    let idx_totp = find_col(&["otpauth", "one-time password", "totp", "login_totp", "otp"]);
    let idx_favorite = find_col(&["favorite", "favourite"]);
    let idx_tags = find_col(&["tags", "folder", "vault"]);
    let idx_type = find_col(&["type", "category"]);

    let mut logins = Vec::new();
    let mut non_logins = Vec::new();
    let mut folders: Vec<FolderRecord> = Vec::new();
    let mut seen_folders: HashMap<String, String> = HashMap::new();

    for rec in reader.records() {
        let record = rec?;
        let get = |idx: Option<usize>| -> String {
            idx.and_then(|i| record.get(i))
                .map(|s| s.trim().to_string())
                .unwrap_or_default()
        };

        let title = get(idx_title);
        let url_raw = get(idx_url);
        let username = get(idx_username);
        let password_raw = idx_password
            .and_then(|i| record.get(i))
            .map(ToString::to_string)
            .unwrap_or_default();
        let notes_raw = idx_notes
            .and_then(|i| record.get(i))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        let totp_raw = get(idx_totp);
        let item_type_str = get(idx_type).to_ascii_lowercase();

        // Skip completely empty rows
        if title.is_empty()
            && url_raw.is_empty()
            && username.is_empty()
            && password_raw.is_empty()
            && notes_raw.is_none()
        {
            continue;
        }

        // Preserve non-login 1Password CSV rows (e.g. Secure Note) as Bitwarden Secure Notes
        if !item_type_str.is_empty()
            && item_type_str != "login"
            && item_type_str != "password"
            && username.is_empty()
            && password_raw.is_empty()
            && url_raw.is_empty()
        {
            let note_json = serde_json::json!({
                "id": Uuid::new_v4().to_string(),
                "organizationId": Value::Null,
                "folderId": Value::Null,
                "type": 2,
                "reprompt": 0,
                "name": if title.is_empty() { "未命名笔记".to_string() } else { title.clone() },
                "notes": notes_raw.unwrap_or_default(),
                "favorite": false,
                "secureNote": { "type": 0 }
            });
            non_logins.push(NonLoginItem {
                id: Uuid::new_v4().to_string(),
                source_id: source_id.to_string(),
                item_type: 2,
                name: title,
                folder_name: None,
                raw: note_json,
            });
            continue;
        }

        let uris: Vec<LoginUri> = url_raw
            .split(['\n', ';'])
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|u| LoginUri {
                uri: u.to_string(),
                match_type: None,
                extra: Map::new(),
            })
            .collect();

        let favorite = matches!(
            get(idx_favorite).to_ascii_lowercase().as_str(),
            "true" | "1" | "yes"
        );

        let folder_name = get(idx_tags)
            .split([',', ';'])
            .map(str::trim)
            .find(|s| !s.is_empty())
            .map(ToString::to_string);

        let folder_id = folder_name.as_ref().map(|fname| {
            if let Some(existing_id) = seen_folders.get(fname) {
                existing_id.clone()
            } else {
                let fid = Uuid::new_v4().to_string();
                seen_folders.insert(fname.clone(), fid.clone());
                folders.push(FolderRecord {
                    id: fid.clone(),
                    name: fname.clone(),
                    source_id: source_id.to_string(),
                });
                fid
            }
        });

        let name = if title.is_empty() {
            uris.first()
                .map(|u| u.uri.clone())
                .unwrap_or_else(|| "未命名条目".to_string())
        } else {
            title
        };

        let (site_key, site_display) = normalize_site(&uris, &name);
        let normalized_username = normalize_username(&username);
        let normalized_totp_secret = if totp_raw.is_empty() {
            None
        } else {
            normalize_totp_secret(&totp_raw).map(SecretString::from)
        };
        let totp = if totp_raw.is_empty() {
            None
        } else {
            Some(SecretString::from(totp_raw))
        };

        logins.push(VaultLoginItem {
            id: Uuid::new_v4().to_string(),
            original_id: None,
            source_id: source_id.to_string(),
            source_kind: kind,
            is_from_primary: is_primary,
            name,
            site_key,
            site_display,
            username,
            normalized_username,
            password: SecretString::from(password_raw),
            totp,
            normalized_totp_secret,
            uris,
            notes: notes_raw.map(SecretString::from),
            folder_id,
            folder_name,
            favorite,
            reprompt: Some(0),
            organization_id: None,
            collection_ids: None,
            fields: Vec::new(),
            fido2_credentials: Vec::new(),
            password_history: Vec::new(),
            creation_date: None,
            revision_date: None,
            raw_extra: Map::new(),
            raw_login_extra: Map::new(),
        });
    }

    let source = ImportSource {
        id: source_id.to_string(),
        label: format!("{} · {}", kind.display_name(), file_name),
        file_name: file_name.to_string(),
        kind,
        is_primary,
        imported_at: Utc::now().to_rfc3339(),
        login_count: logins.len(),
        non_login_count: non_logins.len(),
        cloud_account: None,
    };

    Ok(ParsedVaultFile {
        source,
        folders,
        logins,
        non_logins,
    })
}

pub fn parse_onepassword_1pux_bytes(
    bytes: &[u8],
    source_id: &str,
    file_name: &str,
    is_primary: bool,
) -> Result<ParsedVaultFile, ParseError> {
    let cursor = Cursor::new(bytes);
    let mut archive = ZipArchive::new(cursor)?;

    let mut data_str = Zeroizing::new(String::new());
    {
        let mut entry = archive.by_name("export.data").map_err(|_| {
            ParseError::Format(".1pux 文件中缺少 export.data".to_string())
        })?;
        entry.read_to_string(&mut data_str)?;
    }

    let root_guard = ZeroizeJsonOnDrop(serde_json::from_str(&data_str)?);
    drop(data_str);
    let root = &root_guard.0;

    let mut logins = Vec::new();
    let mut non_logins = Vec::new();
    let mut folders = Vec::new();
    let mut seen_folders: HashMap<String, String> = HashMap::new();

    let accounts = root
        .get("accounts")
        .and_then(Value::as_array)
        .ok_or_else(|| ParseError::Format(".1pux export.data 缺少 accounts 数组".to_string()))?;

    for acc in accounts {
        let Some(vaults) = acc.get("vaults").and_then(Value::as_array) else {
            continue;
        };
        for vault in vaults {
            let vault_name = vault
                .get("attrs")
                .and_then(|a| a.get("name"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string);

            let Some(items) = vault.get("items").and_then(Value::as_array) else {
                continue;
            };

            for item in items {
                // Skip trashed items
                if item.get("state").and_then(Value::as_str) == Some("archived")
                    || item.get("trashed").and_then(Value::as_bool) == Some(true)
                {
                    continue;
                }

                let category = item
                    .get("categoryUuid")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let overview = item.get("overview").and_then(Value::as_object);
                let details = item.get("details").and_then(Value::as_object);

                let title = overview
                    .and_then(|o| o.get("title"))
                    .and_then(Value::as_str)
                    .unwrap_or("未命名条目")
                    .to_string();

                let notes_plain = details
                    .and_then(|d| d.get("notesPlain"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string);

                let favorite = item.get("favIndex").and_then(Value::as_u64).unwrap_or(0) > 0;

                let created_at = item
                    .get("createdAt")
                    .and_then(Value::as_i64)
                    .and_then(|ts| DateTime::<Utc>::from_timestamp(ts, 0))
                    .map(|dt| dt.to_rfc3339());
                let updated_at = item
                    .get("updatedAt")
                    .and_then(Value::as_i64)
                    .and_then(|ts| DateTime::<Utc>::from_timestamp(ts, 0))
                    .map(|dt| dt.to_rfc3339());

                // Category "001" = Login, "005" = Password
                if category != "001" && category != "005" {
                    if let Some(note_text) = notes_plain {
                        let note_json = serde_json::json!({
                            "id": Uuid::new_v4().to_string(),
                            "organizationId": Value::Null,
                            "folderId": Value::Null,
                            "type": 2,
                            "reprompt": 0,
                            "name": title.clone(),
                            "notes": note_text,
                            "favorite": favorite,
                            "secureNote": { "type": 0 }
                        });
                        non_logins.push(NonLoginItem {
                            id: Uuid::new_v4().to_string(),
                            source_id: source_id.to_string(),
                            item_type: 2,
                            name: title,
                            folder_name: vault_name.clone(),
                            raw: note_json,
                        });
                    }
                    continue;
                }

                let mut username = String::new();
                let mut password_raw = String::new();
                let mut totp_raw: Option<String> = None;
                let mut fields = Vec::new();
                let mut password_history = Vec::new();

                if let Some(det) = details {
                    if let Some(login_fields) = det.get("loginFields").and_then(Value::as_array) {
                        for lf in login_fields {
                            let desig = lf
                                .get("designation")
                                .and_then(Value::as_str)
                                .unwrap_or("");
                            let val = lf.get("value").and_then(Value::as_str).unwrap_or("");
                            match desig {
                                "username" if username.is_empty() => username = val.to_string(),
                                "password" if password_raw.is_empty() => {
                                    password_raw = val.to_string()
                                }
                                _ => {}
                            }
                        }
                    }

                    // Password category ("005") stores password directly in details.password
                    if password_raw.is_empty() {
                        if let Some(p) = det.get("password").and_then(Value::as_str) {
                            password_raw = p.to_string();
                        }
                    }

                    if let Some(sections) = det.get("sections").and_then(Value::as_array) {
                        for sec in sections {
                            let Some(sec_fields) = sec.get("fields").and_then(Value::as_array)
                            else {
                                continue;
                            };
                            for sf in sec_fields {
                                let label = sf
                                    .get("title")
                                    .and_then(Value::as_str)
                                    .unwrap_or("")
                                    .to_string();
                                let val_obj = sf.get("value").and_then(Value::as_object);
                                if let Some(v_obj) = val_obj {
                                    if let Some(otp) = v_obj.get("totp").and_then(Value::as_str) {
                                        if totp_raw.is_none() && !otp.trim().is_empty() {
                                            totp_raw = Some(otp.trim().to_string());
                                        }
                                        continue;
                                    }
                                    if let Some(concealed) =
                                        v_obj.get("concealed").and_then(Value::as_str)
                                    {
                                        fields.push(CustomField {
                                            name: Some(label),
                                            value: Some(SecretString::from(concealed)),
                                            field_type: 1,
                                            linked_id: None,
                                            extra: Map::new(),
                                        });
                                        continue;
                                    }
                                    if let Some(text) = v_obj.get("string").and_then(Value::as_str)
                                    {
                                        if !text.is_empty() {
                                            fields.push(CustomField {
                                                name: Some(label),
                                                value: Some(SecretString::from(text)),
                                                field_type: 0,
                                                linked_id: None,
                                                extra: Map::new(),
                                            });
                                        }
                                    }
                                }
                            }
                        }
                    }

                    if let Some(hist) = det.get("passwordHistory").and_then(Value::as_array) {
                        for h in hist {
                            if let Some(val) = h.get("value").and_then(Value::as_str) {
                                let dt = h
                                    .get("time")
                                    .and_then(Value::as_i64)
                                    .and_then(|ts| DateTime::<Utc>::from_timestamp(ts, 0))
                                    .map(|d| d.to_rfc3339())
                                    .unwrap_or_else(|| Utc::now().to_rfc3339());
                                password_history.push(PasswordHistoryEntry {
                                    last_used_date: dt,
                                    password: SecretString::from(val),
                                });
                            }
                        }
                    }
                }

                let mut uris = Vec::new();
                if let Some(ov) = overview {
                    if let Some(primary_url) = ov
                        .get("url")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        uris.push(LoginUri {
                            uri: primary_url.to_string(),
                            match_type: None,
                            extra: Map::new(),
                        });
                    }
                    if let Some(url_arr) = ov.get("urls").and_then(Value::as_array) {
                        for u in url_arr {
                            if let Some(us) = u
                                .get("url")
                                .and_then(Value::as_str)
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                            {
                                if !uris.iter().any(|existing| existing.uri == us) {
                                    uris.push(LoginUri {
                                        uri: us.to_string(),
                                        match_type: None,
                                        extra: Map::new(),
                                    });
                                }
                            }
                        }
                    }
                }

                let folder_name = overview
                    .and_then(|o| o.get("tags"))
                    .and_then(Value::as_array)
                    .and_then(|arr| arr.first())
                    .and_then(Value::as_str)
                    .map(ToString::to_string)
                    .or_else(|| vault_name.clone());

                let folder_id = folder_name.as_ref().map(|fname| {
                    if let Some(existing_id) = seen_folders.get(fname) {
                        existing_id.clone()
                    } else {
                        let fid = Uuid::new_v4().to_string();
                        seen_folders.insert(fname.clone(), fid.clone());
                        folders.push(FolderRecord {
                            id: fid.clone(),
                            name: fname.clone(),
                            source_id: source_id.to_string(),
                        });
                        fid
                    }
                });

                let (site_key, site_display) = normalize_site(&uris, &title);
                let normalized_username = normalize_username(&username);
                let normalized_totp_secret = totp_raw
                    .as_deref()
                    .and_then(normalize_totp_secret)
                    .map(SecretString::from);

                logins.push(VaultLoginItem {
                    id: Uuid::new_v4().to_string(),
                    original_id: None,
                    source_id: source_id.to_string(),
                    source_kind: SourceKind::OnePassword1Pux,
                    is_from_primary: is_primary,
                    name: title,
                    site_key,
                    site_display,
                    username,
                    normalized_username,
                    password: SecretString::from(password_raw),
                    totp: totp_raw.map(SecretString::from),
                    normalized_totp_secret,
                    uris,
                    notes: notes_plain.map(SecretString::from),
                    folder_id,
                    folder_name,
                    favorite,
                    reprompt: Some(0),
                    organization_id: None,
                    collection_ids: None,
                    fields,
                    fido2_credentials: Vec::new(),
                    password_history,
                    creation_date: created_at,
                    revision_date: updated_at,
                    raw_extra: Map::new(),
                    raw_login_extra: Map::new(),
                });
            }
        }
    }

    let source = ImportSource {
        id: source_id.to_string(),
        label: format!("{} · {}", SourceKind::OnePassword1Pux.display_name(), file_name),
        file_name: file_name.to_string(),
        kind: SourceKind::OnePassword1Pux,
        is_primary,
        imported_at: Utc::now().to_rfc3339(),
        login_count: logins.len(),
        non_login_count: non_logins.len(),
        cloud_account: None,
    };

    Ok(ParsedVaultFile {
        source,
        folders,
        logins,
        non_logins,
    })
}
