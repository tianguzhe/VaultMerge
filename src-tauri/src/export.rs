use crate::dedup::VaultSession;
use crate::models::{ExportSummaryDto, VaultLoginItem};
use serde_json::{Map, Value};
use std::collections::HashMap;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;
use uuid::Uuid;
use zeroize::Zeroize;

/// Serializes the current session into a standard unencrypted Bitwarden JSON document,
/// preserving non-login items, Passkeys, custom fields, password history, unknown fields,
/// and deduplicated folder UUID references.
pub fn build_bitwarden_export_json(session: &VaultSession) -> (Value, usize) {
    // 1. Deduplicate folders by name (preferring primary-source folder IDs)
    let mut folder_id_by_name: HashMap<String, String> = HashMap::new();
    let mut folder_entries: Vec<Value> = Vec::new();

    let mut ensure_folder = |name: &str, preferred_id: Option<&str>| -> String {
        let trimmed = name.trim();
        if let Some(existing) = folder_id_by_name.get(trimmed) {
            return existing.clone();
        }
        let id = preferred_id
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .unwrap_or_else(|| Uuid::new_v4().to_string());
        folder_id_by_name.insert(trimmed.to_string(), id.clone());
        folder_entries.push(serde_json::json!({
            "id": id,
            "name": trimmed,
        }));
        id
    };

    for f in &session.folders {
        if !f.name.trim().is_empty() {
            ensure_folder(&f.name, Some(&f.id));
        }
    }

    // 2. Serialize login items losslessly
    let mut items_json: Vec<Value> = Vec::with_capacity(session.logins.len() + session.non_logins.len());

    for login in &session.logins {
        let mapped_folder_id = login
            .folder_name
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(|fname| ensure_folder(fname, login.folder_id.as_deref()));
        items_json.push(serialize_login_item(login, mapped_folder_id));
    }

    // 3. Serialize preserved non-login items verbatim (remapping folderId if needed)
    for non_login in &session.non_logins {
        let mut raw = non_login.raw.clone();
        if let Some(fname) = non_login
            .folder_name
            .as_deref()
            .filter(|s| !s.trim().is_empty())
        {
            let fid = ensure_folder(fname, None);
            if let Some(obj) = raw.as_object_mut() {
                obj.insert("folderId".to_string(), Value::String(fid));
            }
        }
        items_json.push(raw);
    }

    let folder_count = folder_entries.len();
    let root = serde_json::json!({
        "encrypted": false,
        "folders": folder_entries,
        "items": items_json,
    });

    (root, folder_count)
}

fn serialize_login_item(item: &VaultLoginItem, folder_id: Option<String>) -> Value {
    let mut obj = item.raw_extra.clone();

    let export_id = item
        .original_id
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or(&item.id)
        .to_string();

    obj.insert("id".to_string(), Value::String(export_id));
    obj.insert(
        "organizationId".to_string(),
        item.organization_id
            .clone()
            .map(Value::String)
            .unwrap_or(Value::Null),
    );
    obj.insert(
        "folderId".to_string(),
        folder_id.map(Value::String).unwrap_or(Value::Null),
    );
    obj.insert("type".to_string(), Value::Number(1.into()));
    obj.insert(
        "reprompt".to_string(),
        Value::Number(item.reprompt.unwrap_or(0).into()),
    );
    obj.insert("name".to_string(), Value::String(item.name.clone()));
    obj.insert(
        "notes".to_string(),
        item.notes
            .as_ref()
            .filter(|n| !n.is_empty())
            .map(|n| Value::String(n.as_str().to_string()))
            .unwrap_or(Value::Null),
    );
    obj.insert("favorite".to_string(), Value::Bool(item.favorite));

    if !item.fields.is_empty() {
        let fields_val: Vec<Value> = item
            .fields
            .iter()
            .map(|f| {
                let mut f_obj = f.extra.clone();
                f_obj.insert(
                    "name".to_string(),
                    f.name.clone().map(Value::String).unwrap_or(Value::Null),
                );
                f_obj.insert(
                    "value".to_string(),
                    f.value
                        .as_ref()
                        .map(|v| Value::String(v.as_str().to_string()))
                        .unwrap_or(Value::Null),
                );
                f_obj.insert("type".to_string(), Value::Number(f.field_type.into()));
                if let Some(lid) = f.linked_id {
                    f_obj.insert("linkedId".to_string(), Value::Number(lid.into()));
                } else {
                    f_obj.insert("linkedId".to_string(), Value::Null);
                }
                Value::Object(f_obj)
            })
            .collect();
        obj.insert("fields".to_string(), Value::Array(fields_val));
    }

    if !item.password_history.is_empty() {
        let hist_val: Vec<Value> = item
            .password_history
            .iter()
            .map(|h| {
                serde_json::json!({
                    "lastUsedDate": h.last_used_date,
                    "password": h.password.as_str(),
                })
            })
            .collect();
        obj.insert("passwordHistory".to_string(), Value::Array(hist_val));
    }

    if let Some(c) = &item.creation_date {
        obj.insert("creationDate".to_string(), Value::String(c.clone()));
    }
    if let Some(r) = &item.revision_date {
        obj.insert("revisionDate".to_string(), Value::String(r.clone()));
    }
    if let Some(cols) = &item.collection_ids {
        obj.insert(
            "collectionIds".to_string(),
            Value::Array(cols.iter().cloned().map(Value::String).collect()),
        );
    }

    // Login block
    let mut login_obj: Map<String, Value> = item.raw_login_extra.clone();

    let uris_val: Vec<Value> = item
        .uris
        .iter()
        .map(|u| {
            let mut u_obj = u.extra.clone();
            u_obj.insert(
                "match".to_string(),
                u.match_type.clone().unwrap_or(Value::Null),
            );
            u_obj.insert("uri".to_string(), Value::String(u.uri.clone()));
            Value::Object(u_obj)
        })
        .collect();
    login_obj.insert("uris".to_string(), Value::Array(uris_val));

    login_obj.insert(
        "username".to_string(),
        if item.username.is_empty() {
            Value::Null
        } else {
            Value::String(item.username.clone())
        },
    );
    login_obj.insert(
        "password".to_string(),
        if item.password.is_empty() {
            Value::Null
        } else {
            Value::String(item.password.as_str().to_string())
        },
    );
    login_obj.insert(
        "totp".to_string(),
        item.totp
            .as_ref()
            .filter(|t| !t.is_empty())
            .map(|t| Value::String(t.as_str().to_string()))
            .unwrap_or(Value::Null),
    );

    if !item.fido2_credentials.is_empty() {
        let creds_val: Vec<Value> = item
            .fido2_credentials
            .iter()
            .map(|c| {
                let mut c_obj = c.extra.clone();
                c_obj.insert(
                    "credentialId".to_string(),
                    Value::String(c.credential_id.clone()),
                );
                insert_opt_str(&mut c_obj, "keyType", c.key_type.as_deref());
                insert_opt_str(&mut c_obj, "keyAlgorithm", c.key_algorithm.as_deref());
                insert_opt_str(&mut c_obj, "keyCurve", c.key_curve.as_deref());
                insert_opt_str(
                    &mut c_obj,
                    "keyValue",
                    c.key_value.as_ref().map(|v| v.as_str()),
                );
                insert_opt_str(&mut c_obj, "rpId", c.rp_id.as_deref());
                insert_opt_str(&mut c_obj, "userHandle", c.user_handle.as_deref());
                insert_opt_str(&mut c_obj, "userName", c.user_name.as_deref());
                insert_opt_str(&mut c_obj, "counter", c.counter.as_deref());
                insert_opt_str(&mut c_obj, "rpName", c.rp_name.as_deref());
                insert_opt_str(&mut c_obj, "userDisplayName", c.user_display_name.as_deref());
                insert_opt_str(&mut c_obj, "discoverable", c.discoverable.as_deref());
                insert_opt_str(&mut c_obj, "creationDate", c.creation_date.as_deref());
                Value::Object(c_obj)
            })
            .collect();
        login_obj.insert("fido2Credentials".to_string(), Value::Array(creds_val));
    }

    obj.insert("login".to_string(), Value::Object(login_obj));
    Value::Object(obj)
}

fn insert_opt_str(map: &mut Map<String, Value>, key: &str, val: Option<&str>) {
    if let Some(s) = val {
        map.insert(key.to_string(), Value::String(s.to_string()));
    }
}

/// Writes the exported Bitwarden JSON to disk atomically with `0600` permissions on Unix.
pub fn write_bitwarden_export_file(
    session: &VaultSession,
    output_path: &Path,
) -> Result<ExportSummaryDto, String> {
    let (mut doc, folder_count) = build_bitwarden_export_json(session);
    let mut json_string =
        serde_json::to_string_pretty(&doc).map_err(|e| format!("序列化 Bitwarden JSON 失败: {e}"))?;
    crate::models::zeroize_json_value(&mut doc);

    let write_res = write_file_atomically(output_path, json_string.as_bytes());
    json_string.zeroize();
    write_res.map_err(|e| format!("写入导出文件失败: {e}"))?;

    Ok(ExportSummaryDto {
        output_path: output_path.to_string_lossy().to_string(),
        exported_logins: session.logins.len(),
        exported_non_logins: session.non_logins.len(),
        exported_folders: folder_count,
        permissions_restricted: cfg!(unix),
    })
}

/// Writes `data` to a fresh temp file in the target directory, fsyncs it, then renames it over
/// `path`. A crash or full disk mid-write therefore never leaves a truncated export (or a
/// half-overwritten earlier export) at `path`. The temp file is created with `0600` on Unix
/// (`create_new` also refuses to follow a pre-planted symlink) and is removed on any failure.
pub(crate) fn write_file_atomically(path: &Path, data: &[u8]) -> std::io::Result<()> {
    let dir = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let file_name = path.file_name().unwrap_or_default().to_string_lossy();
    let tmp_path = dir.join(format!(".{file_name}.{}.tmp", Uuid::new_v4()));

    let mut open_opts = OpenOptions::new();
    open_opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open_opts.mode(0o600);
    }

    let result = (|| {
        let mut file = open_opts.open(&tmp_path)?;
        file.write_all(data)?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&tmp_path, path)?;
        // Persist the rename itself; directories cannot be opened for fsync on Windows.
        #[cfg(unix)]
        std::fs::File::open(dir)?.sync_all()?;
        Ok(())
    })();

    if result.is_err() {
        let _ = std::fs::remove_file(&tmp_path);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parsers::parse_bitwarden_json_str;

    #[test]
    fn test_export_roundtrip_and_unix_0600_permissions() {
        let input = r#"{
            "encrypted": false,
            "folders": [{ "id": "folder-a", "name": "Finance" }],
            "items": [
                {
                    "id": "item-1",
                    "folderId": "folder-a",
                    "type": 1,
                    "name": "Bank",
                    "notes": "Pin note",
                    "favorite": true,
                    "customUnknownField": "keep-me",
                    "login": {
                        "uris": [{ "uri": "https://bank.example.com", "match": 1 }],
                        "username": "alice",
                        "password": "SuperStrong#Password!2026",
                        "totp": "otpauth://totp/Bank?secret=JBSWY3DPEHPK3PXP",
                        "fido2Credentials": [{
                            "credentialId": "cred-xyz",
                            "keyValue": "secret-key-bytes",
                            "rpId": "bank.example.com"
                        }]
                    }
                },
                {
                    "id": "card-1",
                    "folderId": "folder-a",
                    "type": 3,
                    "name": "Visa Card",
                    "card": { "brand": "Visa", "number": "4111" }
                }
            ]
        }"#;

        let mut session = VaultSession::new();
        session.add_parsed_file(
            parse_bitwarden_json_str(input, "s1", "bw.json", true).unwrap(),
        );

        let tmp_path = std::env::temp_dir().join(format!("vaultmerge_test_{}.json", Uuid::new_v4()));
        let summary = write_bitwarden_export_file(&session, &tmp_path).unwrap();
        assert_eq!(summary.exported_logins, 1);
        assert_eq!(summary.exported_non_logins, 1);
        assert_eq!(summary.exported_folders, 1);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&tmp_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Re-parse exported JSON to ensure lossless fidelity
        let content = std::fs::read_to_string(&tmp_path).unwrap();
        let reparsed = parse_bitwarden_json_str(&content, "s2", "out.json", true).unwrap();
        assert_eq!(reparsed.logins.len(), 1);
        assert_eq!(reparsed.non_logins.len(), 1);
        assert_eq!(reparsed.logins[0].fido2_credentials.len(), 1);
        assert_eq!(
            reparsed.logins[0].raw_extra.get("customUnknownField"),
            Some(&Value::String("keep-me".to_string()))
        );

        let _ = std::fs::remove_file(&tmp_path);
    }

    fn temp_dir_for_test() -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("vaultmerge_atomic_{}", Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        dir
    }

    fn dir_entries(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn test_export_replaces_existing_file_atomically_without_leftovers() {
        let dir = temp_dir_for_test();
        let target = dir.join("export.json");
        std::fs::write(&target, "previous export").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o644)).unwrap();
        }

        write_bitwarden_export_file(&VaultSession::new(), &target).unwrap();

        let content = std::fs::read_to_string(&target).unwrap();
        assert!(content.contains("\"encrypted\": false"));
        assert_eq!(dir_entries(&dir), vec!["export.json".to_string()]);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&target).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn test_export_failure_keeps_original_and_cleans_temp_file() {
        let dir = temp_dir_for_test();
        // A non-empty directory at the target path makes the final rename fail
        let target = dir.join("export.json");
        std::fs::create_dir(&target).unwrap();
        std::fs::write(target.join("keep.txt"), "original").unwrap();

        assert!(write_bitwarden_export_file(&VaultSession::new(), &target).is_err());

        assert_eq!(dir_entries(&dir), vec!["export.json".to_string()]);
        assert_eq!(
            std::fs::read_to_string(target.join("keep.txt")).unwrap(),
            "original"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
