//! Match only stable, unique export IDs. Never infer identity from a username or domain.
use crate::{bitwarden, dedup::VaultSession, models::VaultLoginItem};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum Field {
    Password,
    Totp,
    Username,
    Notes,
    Folder,
    Favorite,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Comparison {
    pub digest: String,
    pub unchanged: usize,
    pub rows: Vec<Change>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Change {
    pub kind: &'static str,
    pub item_id: Option<String>,
    pub revision: Option<String>,
    pub name: String,
    pub username: String,
    pub site: String,
    pub changes: Vec<String>,
    pub warning: Option<String>,
    pub fields: Vec<Field>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Restore {
    digest: String,
    item_id: String,
    revision: Option<String>,
    field: Field,
}

fn stable_id(item: &VaultLoginItem) -> &str {
    item.original_id
        .as_deref()
        .filter(|id| !id.is_empty())
        .unwrap_or(&item.id)
}

fn fields(old: &VaultLoginItem, current: &VaultLoginItem) -> Vec<Field> {
    let mut result = Vec::new();
    if !old.password.is_empty() && old.password.as_str() != current.password.as_str() {
        result.push(Field::Password);
    }
    if old.totp.as_ref().is_some_and(|v| !v.is_empty())
        && old.totp.as_ref().map(|t| t.as_str()) != current.totp.as_ref().map(|t| t.as_str())
    {
        result.push(Field::Totp);
    }
    if !old.username.is_empty() && old.username != current.username {
        result.push(Field::Username);
    }
    if old.notes.as_ref().is_some_and(|v| !v.is_empty())
        && old.notes.as_ref().map(|t| t.as_str()) != current.notes.as_ref().map(|t| t.as_str())
    {
        result.push(Field::Notes);
    }
    if old.folder_name != current.folder_name {
        result.push(Field::Folder);
    }
    if old.favorite != current.favorite {
        result.push(Field::Favorite);
    }
    result
}

pub fn compare(session: &VaultSession, backup: &[VaultLoginItem], digest: String) -> Comparison {
    let mut groups = BTreeMap::<&str, (Vec<&VaultLoginItem>, Vec<&VaultLoginItem>)>::new();
    for item in backup {
        groups.entry(stable_id(item)).or_default().0.push(item);
    }
    for item in &session.logins {
        groups.entry(stable_id(item)).or_default().1.push(item);
    }
    let mut result = Comparison {
        digest,
        unchanged: 0,
        rows: Vec::new(),
    };
    for (before, after) in groups.into_values() {
        let item = after.first().or(before.first()).unwrap();
        let mut row = Change {
            kind: "ambiguous",
            item_id: None,
            revision: item.revision_date.clone(),
            name: item.name.clone(),
            username: item.username.clone(),
            site: item.site_display.clone(),
            changes: Vec::new(),
            warning: None,
            fields: Vec::new(),
        };
        match (before.as_slice(), after.as_slice()) {
            ([old], [current]) if old.organization_id == current.organization_id => {
                row.changes = bitwarden::login_sync_changes(old, current);
                if row.changes.is_empty() {
                    result.unchanged += 1;
                    continue;
                }
                for change in &mut row.changes {
                    if change == "修改用户名" {
                        *change = format!("用户名 {} → {}", old.username, current.username);
                    } else if change.starts_with("文件夹 →") {
                        *change = format!(
                            "文件夹 {} → {}",
                            old.folder_name.as_deref().unwrap_or("无"),
                            current.folder_name.as_deref().unwrap_or("无")
                        );
                    }
                }
                row.kind = "changed";
                row.item_id = Some(current.id.clone());
                row.fields = fields(old, current);
                row.warning = bitwarden::login_loss_warning(old, current);
                if old.site_key != current.site_key {
                    row.warning = Some(format!(
                        "主站点变化：{} → {} {}",
                        old.site_display,
                        current.site_display,
                        row.warning.unwrap_or_default()
                    ));
                }
            }
            ([_], []) => row.kind = "backupOnly",
            ([], [_]) => row.kind = "currentOnly",
            _ => row.warning = Some("标识重复或归属不一致，已禁用恢复".into()),
        }
        result.rows.push(row);
    }
    result.rows.sort_by(|a, b| {
        b.warning
            .is_some()
            .cmp(&a.warning.is_some())
            .then_with(|| b.fields.len().cmp(&a.fields.len()))
            .then_with(|| a.name.cmp(&b.name))
    });
    result
}

pub fn restore(
    session: &mut VaultSession,
    backup: &[VaultLoginItem],
    digest: &str,
    request: Restore,
) -> Result<(), String> {
    let stale = "备份或当前记录已更改，请重新对比";
    if request.digest != digest {
        return Err(stale.into());
    }
    let index = session
        .logins
        .iter()
        .position(|i| i.id == request.item_id)
        .ok_or(stale)?;
    let current = &session.logins[index];
    let id = stable_id(current);
    let mut candidates = backup.iter().filter(|i| stable_id(i) == id);
    let old = candidates.next().ok_or(stale)?;
    if candidates.next().is_some()
        || session.logins.iter().filter(|i| stable_id(i) == id).count() != 1
        || current.organization_id != old.organization_id
        || current.revision_date != request.revision
        || !fields(old, current).contains(&request.field)
    {
        return Err(stale.into());
    }
    session.restore_field(index, old, request.field);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parsers::parse_bitwarden_json_str;
    fn fixture() -> (VaultSession, Vec<VaultLoginItem>) {
        let old = r#"{"items":[{"type":1,"id":"shared","name":"Example","notes":"original-note","login":{"username":"alice","password":"original-secret","totp":"JBSWY3DPEHPK3PXP"}},{"type":1,"id":"old","name":"previous","login":{}}]}"#;
        let new = r#"{"items":[{"type":1,"id":"shared","name":"Example","notes":"new-note","login":{"username":"bob","password":"new-secret"}},{"type":1,"id":"new","name":"latest","login":{}}]}"#;
        let mut session = VaultSession::new();
        session.add_parsed_file(parse_bitwarden_json_str(new, "new", "new", true).unwrap());
        (
            session,
            parse_bitwarden_json_str(old, "old", "old", true)
                .unwrap()
                .logins,
        )
    }

    #[test]
    fn compare_and_restore_is_selective_masked_and_undoable() {
        let (mut session, backup) = fixture();
        let result = compare(&session, &backup, "digest".into());
        assert_eq!(result.rows.len(), 3);
        for kind in ["changed", "backupOnly", "currentOnly"] {
            assert!(result.rows.iter().any(|row| row.kind == kind));
        }
        let wire = serde_json::to_string(&result).unwrap();
        for secret in [
            "original-secret",
            "original-note",
            "new-note",
            "new-secret",
            "JBSWY3DPEHPK3PXP",
        ] {
            assert!(!wire.contains(secret));
        }
        let row = &result.rows[0];
        let request = |field| Restore {
            digest: "digest".into(),
            revision: row.revision.clone(),
            item_id: row.item_id.clone().unwrap(),
            field,
        };
        assert!(restore(&mut session, &backup, "other", request(Field::Password)).is_err());
        assert!(!session.undo());
        restore(&mut session, &backup, "digest", request(Field::Password)).unwrap();
        assert_eq!(session.logins[0].password.as_str(), "original-secret");
        assert_eq!(
            session.logins[0].password_history[0].password.as_str(),
            "new-secret"
        );
        assert_eq!(session.logins[0].username, "bob");
        assert!(session.logins[0].totp.is_none());
        assert!(restore(&mut session, &backup, "digest", request(Field::Totp)).is_err());
        assert!(session.undo());
        assert_eq!(session.logins[0].password.as_str(), "new-secret");
        restore(&mut session, &backup, "digest", request(Field::Totp)).unwrap();
        assert!(session.logins[0].normalized_totp_secret.is_some());
    }

    #[test]
    fn history_rotation_is_visible_without_values() {
        use crate::models::PasswordHistoryEntry;
        let (mut session, _) = fixture();
        session.logins[0]
            .password_history
            .push(PasswordHistoryEntry {
                last_used_date: "2026-01-01".into(),
                password: "history-secret".into(),
            });
        let mut backup = session.logins.clone();
        backup[0].password_history[0].password = "history-previous".into();
        let report = compare(&session, &backup, "digest".into());
        assert_eq!(report.rows[0].changes, ["更新密码历史"]);
        assert!(report.rows[0].fields.is_empty());
        assert!(!serde_json::to_string(&report).unwrap().contains("history-"));
    }

    #[test]
    fn duplicate_ids_never_restore() {
        let (mut session, mut backup) = fixture();
        let id = session.logins[0].id.clone();
        backup.push(backup[0].clone());
        let result = compare(&session, &backup, "digest".into());
        assert!(result
            .rows
            .iter()
            .any(|row| row.kind == "ambiguous" && row.fields.is_empty()));
        let request = Restore {
            digest: "digest".into(),
            revision: None,
            item_id: id,
            field: Field::Notes,
        };
        assert!(restore(&mut session, &backup, "digest", request).is_err());
        assert!(!session.undo());
    }
}
