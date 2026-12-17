//! Folder CRUD (`Mailbox/set`) and chunked bulk move with per-ID failure reporting.

use crate::error::AppError;
use crate::jmap::JmapClient;
use crate::jmap::mail::{JMAP_MAX_OBJECTS, MailboxInfo};
use crate::jmap::raw::{SetResponse, describe_error};
use serde::Serialize;
use serde_json::{Map, Value, json};

const JMAP_MAIL: &str = "urn:ietf:params:jmap:mail";
const MAILBOX_SET: &str = "Mailbox/set";
const EMAIL_SET: &str = "Email/set";

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BulkMoveFailure {
    pub id: String,
    pub reason: String,
}

#[derive(Debug, Default, PartialEq, Eq, Serialize)]
pub struct BulkMoveResult {
    pub moved: usize,
    pub failed: Vec<BulkMoveFailure>,
}

/// Whether a folder rename also changes its parent mailbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParentChange<'a> {
    Keep,
    MoveToRoot,
    MoveUnder(&'a str),
}

/// Guardrails checked before deleting a mailbox.
///
/// Refuses system-role folders, non-empty folders (protecting user folders such
/// as `Archive` whose JMAP role may be unset), and mismatched `confirm_name`.
pub fn validate_folder_delete(folder: &MailboxInfo, confirm_name: &str) -> Result<(), AppError> {
    if folder.role != "None" && !folder.role.is_empty() {
        return Err(AppError::Refused(format!(
            "Cannot delete special-role folder '{}' (role: {})",
            folder.name, folder.role
        )));
    }
    if folder.total_emails > 0 {
        return Err(AppError::Refused(format!(
            "Folder '{}' still contains {} email(s); move or delete them before deleting the folder",
            folder.name, folder.total_emails
        )));
    }
    if confirm_name.trim() != folder.name {
        return Err(AppError::Refused(format!(
            "Confirmation name '{}' does not match folder name '{}'",
            confirm_name.trim(),
            folder.name
        )));
    }
    Ok(())
}

/// Accumulate `updated` counts and `notUpdated` reasons from one `Email/set` chunk.
pub fn accumulate_bulk_move(resp: &SetResponse, out: &mut BulkMoveResult) {
    if let Some(updated) = resp.updated.as_ref() {
        out.moved += updated.len();
    }
    if let Some(not_updated) = resp.not_updated.as_ref() {
        for (id, err) in not_updated {
            out.failed.push(BulkMoveFailure {
                id: id.clone(),
                reason: describe_error(err),
            });
        }
    }
}

impl JmapClient {
    /// Create a new mailbox via `Mailbox/set` and return its server ID.
    pub async fn create_folder(
        &self,
        name: &str,
        parent_id: Option<&str>,
    ) -> Result<String, AppError> {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return Err(AppError::Refused("Folder name cannot be empty".into()));
        }
        let raw = self.raw()?;
        let mut obj = Map::new();
        obj.insert("name".into(), Value::String(trimmed.to_string()));
        if let Some(pid) = parent_id {
            obj.insert("parentId".into(), Value::String(pid.to_string()));
        }
        let args = json!({
            "accountId": raw.account_id(),
            "create": { "mb0": Value::Object(obj) }
        });
        let mut resp: SetResponse = raw.call_as(&[JMAP_MAIL], MAILBOX_SET, args).await?;
        let created = resp.created_one(MAILBOX_SET, "mb0")?;
        Ok(created
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string())
    }

    /// Rename and/or reparent an existing mailbox via `Mailbox/set`.
    pub async fn rename_folder(
        &self,
        folder_id: &str,
        new_name: Option<&str>,
        parent_change: ParentChange<'_>,
    ) -> Result<(), AppError> {
        let mut patch = Map::new();
        if let Some(name) = new_name {
            let trimmed = name.trim();
            if trimmed.is_empty() {
                return Err(AppError::Refused("New folder name cannot be empty".into()));
            }
            patch.insert("name".into(), Value::String(trimmed.to_string()));
        }
        match parent_change {
            ParentChange::Keep => {}
            ParentChange::MoveToRoot => {
                patch.insert("parentId".into(), Value::Null);
            }
            ParentChange::MoveUnder(pid) => {
                patch.insert("parentId".into(), Value::String(pid.to_string()));
            }
        }
        if patch.is_empty() {
            return Err(AppError::Refused(
                "Provide at least 'new_name' or 'new_parent' to update a folder".into(),
            ));
        }

        let raw = self.raw()?;
        let mut update = Map::new();
        update.insert(folder_id.to_string(), Value::Object(patch));
        let args = json!({
            "accountId": raw.account_id(),
            "update": Value::Object(update),
        });
        let resp: SetResponse = raw.call_as(&[JMAP_MAIL], MAILBOX_SET, args).await?;
        resp.updated_one(MAILBOX_SET, folder_id)
    }

    /// Delete an empty, non-special-role mailbox via `Mailbox/set` with
    /// `onDestroyRemoveEmails: false`.
    pub async fn delete_folder(
        &self,
        folder_ref: &str,
        confirm_name: &str,
    ) -> Result<String, AppError> {
        let mailboxes = self.list_mailboxes().await?;
        let trimmed = folder_ref.trim();
        let folder = mailboxes
            .iter()
            .find(|mb| mb.id == trimmed)
            .or_else(|| {
                mailboxes
                    .iter()
                    .find(|mb| mb.name.eq_ignore_ascii_case(trimmed))
            })
            .or_else(|| {
                mailboxes
                    .iter()
                    .find(|mb| mb.role != "None" && mb.role.eq_ignore_ascii_case(trimmed))
            })
            .ok_or_else(|| AppError::UnknownFolder {
                folder: folder_ref.to_string(),
                known: None,
            })?;

        validate_folder_delete(folder, confirm_name)?;

        let raw = self.raw()?;
        let args = json!({
            "accountId": raw.account_id(),
            "destroy": [folder.id],
            "onDestroyRemoveEmails": false,
        });
        let resp: SetResponse = raw.call_as(&[JMAP_MAIL], MAILBOX_SET, args).await?;
        resp.destroyed_one(MAILBOX_SET, &folder.id)?;
        Ok(folder.name.clone())
    }

    /// Move `email_ids` to `target_mailbox_id` in JMAP-safe chunks (`<= 500`),
    /// returning moved count and per-ID failure reasons.
    pub async fn bulk_move_detailed(
        &self,
        email_ids: &[String],
        target_mailbox_id: &str,
    ) -> Result<BulkMoveResult, AppError> {
        let raw = self.raw()?;
        let mut out = BulkMoveResult::default();
        for chunk in email_ids.chunks(JMAP_MAX_OBJECTS) {
            let mut update = Map::new();
            for id in chunk {
                update.insert(
                    id.clone(),
                    json!({ "mailboxIds": { target_mailbox_id: true } }),
                );
            }
            let args = json!({
                "accountId": raw.account_id(),
                "update": Value::Object(update),
            });
            let resp: SetResponse = raw.call_as(&[JMAP_MAIL], EMAIL_SET, args).await?;
            accumulate_bulk_move(&resp, &mut out);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mb(name: &str, role: &str, total_emails: usize) -> MailboxInfo {
        MailboxInfo {
            id: "mb1".into(),
            name: name.into(),
            role: role.into(),
            total_emails,
            unread_emails: 0,
            parent_id: None,
        }
    }

    #[test]
    fn delete_guard_blocks_special_roles_non_empty_and_wrong_confirm() {
        assert!(validate_folder_delete(&mb("Inbox", "Inbox", 0), "Inbox").is_err());
        assert!(validate_folder_delete(&mb("Archive", "None", 79), "Archive").is_err());
        assert!(validate_folder_delete(&mb("Temp", "None", 0), "Wrong").is_err());
        assert!(validate_folder_delete(&mb("Temp", "None", 0), "Temp").is_ok());
    }

    #[test]
    fn bulk_move_accumulates_partial_failures() {
        let resp: SetResponse = serde_json::from_value(json!({
            "updated": { "m1": null, "m2": null },
            "notUpdated": {
                "m3": { "type": "notFound", "description": "email gone" }
            }
        }))
        .expect("resp");
        let mut out = BulkMoveResult::default();
        accumulate_bulk_move(&resp, &mut out);
        assert_eq!(out.moved, 2);
        assert_eq!(out.failed.len(), 1);
        assert_eq!(out.failed[0].id, "m3");
        assert!(out.failed[0].reason.contains("email gone"));
    }
}
