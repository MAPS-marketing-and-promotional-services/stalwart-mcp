//! Attachment ownership verification, safe download, and collision-free local
//! storage for coding agents.

use crate::error::AppError;
use crate::jmap::JmapClient;
use crate::jmap::mail::{AttachmentInfo, extract_attachments};
use base64::Engine;
use jmap_client::email;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

/// Default maximum attachment size downloaded (50 MB).
pub const DEFAULT_MAX_ATTACHMENT_BYTES: usize = 50 * 1024 * 1024;
/// Hard ceiling for `max_bytes` parameter (100 MB).
pub const HARD_MAX_ATTACHMENT_BYTES: usize = 100 * 1024 * 1024;
/// Maximum bytes returned inline in `text` mode (256 KB).
pub const MAX_INLINE_TEXT_BYTES: usize = 256 * 1024;
/// Maximum raw bytes returned inline in `base64` mode (512 KB).
pub const MAX_INLINE_BASE64_BYTES: usize = 512 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DownloadMode {
    File,
    Text,
    Base64,
}

impl DownloadMode {
    pub fn parse(raw: Option<&str>, is_http: bool) -> Result<Self, AppError> {
        match raw.map(str::trim) {
            None | Some("") => Ok(if is_http { Self::Base64 } else { Self::File }),
            Some(s) if s.eq_ignore_ascii_case("file") => Ok(Self::File),
            Some(s) if s.eq_ignore_ascii_case("text") => Ok(Self::Text),
            Some(s) if s.eq_ignore_ascii_case("base64") => Ok(Self::Base64),
            Some(other) => Err(AppError::Refused(format!(
                "Unknown download mode '{other}'. Use: file, text, base64"
            ))),
        }
    }
}

#[derive(Debug, Serialize)]
pub struct DownloadedAttachment {
    pub name: String,
    pub content_type: String,
    pub size: usize,
    pub sha256: String,
    pub blob_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub part_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub base64: Option<String>,
}

/// Sanitize a single path segment (account name, email id, part id, or filename).
/// Never returns empty, `.`, or `..`.
pub fn sanitize_segment(raw: &str, fallback: &str) -> String {
    let mut cleaned: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_control()
                || matches!(c, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|')
            {
                '_'
            } else {
                c
            }
        })
        .collect();
    while cleaned.contains("..") {
        cleaned = cleaned.replace("..", "_");
    }
    let trimmed = cleaned.trim().trim_matches('.');
    if trimmed.is_empty() || trimmed.bytes().all(|b| b == b'_') {
        fallback.to_string()
    } else {
        trimmed.chars().take(180).collect()
    }
}

/// Derive a fallback extension from a MIME content type when the attachment has no filename.
pub fn extension_for_content_type(content_type: &str) -> &'static str {
    let ct = content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    match ct.as_str() {
        "application/pdf" => "pdf",
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet" => "xlsx",
        "application/vnd.ms-excel" => "xls",
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document" => "docx",
        "application/msword" => "doc",
        "text/plain" => "txt",
        "text/csv" => "csv",
        "text/html" => "html",
        "application/json" => "json",
        "application/xml" | "text/xml" => "xml",
        "image/png" => "png",
        "image/jpeg" => "jpg",
        "image/gif" => "gif",
        "image/webp" => "webp",
        "message/rfc822" => "eml",
        "application/zip" => "zip",
        _ => "bin",
    }
}

/// Build a collision-free sanitized filename prefixed with the parent `.eml`
/// part (if nested) and the part/blob key so duplicate attachment names within
/// the same email or across two forwarded `.eml` attachments never overwrite
/// each other.
pub fn collision_safe_filename(
    parent_email_part_id: Option<&str>,
    part_id: Option<&str>,
    blob_id: &str,
    name: Option<&str>,
    content_type: &str,
) -> String {
    let part_key = part_id
        .filter(|p| !p.trim().is_empty())
        .map(|p| sanitize_segment(p, "part"))
        .unwrap_or_else(|| sanitize_segment(&blob_id.chars().take(12).collect::<String>(), "blob"));
    let prefix = match parent_email_part_id.filter(|p| !p.trim().is_empty()) {
        Some(parent) => format!("{}-{part_key}", sanitize_segment(parent, "eml")),
        None => part_key,
    };
    let base = match name.map(str::trim).filter(|n| !n.is_empty()) {
        Some(n) => sanitize_segment(n, "attachment"),
        None => format!("attachment.{}", extension_for_content_type(content_type)),
    };
    format!("{prefix}-{base}")
}

/// Default local cache directory for `Stdio` attachment downloads:
/// `$XDG_CACHE_HOME/stalwart-mcp/attachments` or `$HOME/.cache/stalwart-mcp/attachments`
/// (falling back to the system temp dir).
pub fn default_cache_dir() -> PathBuf {
    if let Ok(xdg) = std::env::var("XDG_CACHE_HOME")
        && !xdg.trim().is_empty()
    {
        return PathBuf::from(xdg).join("stalwart-mcp").join("attachments");
    }
    if let Ok(home) = std::env::var("HOME")
        && !home.trim().is_empty()
    {
        return PathBuf::from(home)
            .join(".cache")
            .join("stalwart-mcp")
            .join("attachments");
    }
    std::env::temp_dir()
        .join("stalwart-mcp")
        .join("attachments")
}

/// Compute lowercase hex SHA-256 of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

/// Effective download byte cap for `mode`, ensuring oversized inline modes
/// fail before downloading bytes from the server.
pub fn effective_max_bytes(mode: DownloadMode, requested_max: usize) -> usize {
    match mode {
        DownloadMode::File => requested_max,
        DownloadMode::Text => requested_max.min(MAX_INLINE_TEXT_BYTES),
        DownloadMode::Base64 => requested_max.min(MAX_INLINE_BASE64_BYTES),
    }
}

fn is_sensitive_path(canon: &Path) -> bool {
    const BLOCKED_SYSTEM_ROOTS: &[&str] = &["/etc", "/proc", "/sys", "/dev", "/root"];
    for root in BLOCKED_SYSTEM_ROOTS {
        if canon.starts_with(root) {
            return true;
        }
    }
    const BLOCKED_COMPONENTS: &[&str] = &[
        ".ssh",
        ".gnupg",
        ".aws",
        ".kube",
        ".config",
        ".t3",
        ".docker",
        ".npmrc",
        ".netrc",
        ".git-credentials",
        ".env",
    ];
    for comp in canon.components() {
        if let std::path::Component::Normal(os) = comp
            && let Some(name) = os.to_str()
        {
            let lower = name.to_ascii_lowercase();
            if BLOCKED_COMPONENTS.contains(&lower.as_str()) || lower.starts_with(".env.") {
                return true;
            }
        }
    }
    false
}

/// Validate a local `file_path` for stdio attachment upload.
///
/// Canonicalizes symlinks, enforces `attachment_roots` when configured, and
/// always refuses sensitive credential/system paths.
pub fn validate_upload_path(
    path: &Path,
    attachment_roots: &[PathBuf],
) -> Result<PathBuf, AppError> {
    let canon = std::fs::canonicalize(path).map_err(|e| {
        AppError::Refused(format!(
            "Cannot access attachment path '{}': {e}",
            path.display()
        ))
    })?;
    if !canon.is_file() {
        return Err(AppError::Refused(format!(
            "Attachment path '{}' is not a regular file",
            path.display()
        )));
    }
    if is_sensitive_path(&canon) {
        return Err(AppError::Refused(format!(
            "Refusing to read attachment from sensitive path '{}'",
            path.display()
        )));
    }
    if !attachment_roots.is_empty() {
        let allowed = attachment_roots.iter().any(|root| {
            std::fs::canonicalize(root)
                .map(|cr| canon.starts_with(&cr))
                .unwrap_or(false)
        });
        if !allowed {
            return Err(AppError::Refused(format!(
                "Attachment path '{}' is outside configured capabilities.attachment_roots",
                path.display()
            )));
        }
    }
    Ok(canon)
}

/// Canonicalize `path` even if its leaf directories do not exist yet by
/// canonicalizing the nearest existing ancestor and re-appending remaining
/// normal components. Rejects `..` components.
fn normalize_future_path(path: &Path) -> Result<PathBuf, AppError> {
    let mut abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|e| AppError::LocalIo(format!("Failed to resolve current directory: {e}")))?
            .join(path)
    };
    for comp in abs.components() {
        if matches!(comp, std::path::Component::ParentDir) {
            return Err(AppError::Refused(
                "save_dir must not contain '..' path traversal components".into(),
            ));
        }
    }
    let mut tail = Vec::new();
    while !abs.exists() {
        let Some(name) = abs.file_name() else {
            return Err(AppError::Refused(
                "save_dir has no existing ancestor directory".into(),
            ));
        };
        tail.push(name.to_os_string());
        if !abs.pop() {
            return Err(AppError::Refused(
                "save_dir has no existing ancestor directory".into(),
            ));
        }
    }
    let mut canon = std::fs::canonicalize(&abs).map_err(|e| {
        AppError::Refused(format!(
            "Cannot resolve save_dir ancestor '{}': {e}",
            abs.display()
        ))
    })?;
    for seg in tail.into_iter().rev() {
        canon.push(seg);
    }
    Ok(canon)
}

/// Confine custom `save_dir` to the default cache directory or configured
/// `attachment_roots`, preventing arbitrary filesystem writes via prompt injection.
pub fn validate_save_dir(
    save_dir: &Path,
    attachment_roots: &[PathBuf],
) -> Result<PathBuf, AppError> {
    let normalized = normalize_future_path(save_dir)?;
    let cache_dir = default_cache_dir();
    ensure_private_dir(&cache_dir)?;

    let mut allowed_roots = Vec::with_capacity(1 + attachment_roots.len());
    if let Ok(canon_cache) = std::fs::canonicalize(&cache_dir) {
        allowed_roots.push(canon_cache);
    }
    for root in attachment_roots {
        if let Ok(canon_root) = std::fs::canonicalize(root) {
            allowed_roots.push(canon_root);
        }
    }

    if allowed_roots
        .iter()
        .any(|root| normalized.starts_with(root))
    {
        Ok(normalized)
    } else {
        Err(AppError::Refused(format!(
            "save_dir '{}' must be inside the attachment cache directory or capabilities.attachment_roots",
            save_dir.display()
        )))
    }
}

fn ensure_private_dir(dir: &Path) -> Result<(), AppError> {
    std::fs::create_dir_all(dir)
        .map_err(|e| AppError::LocalIo(format!("Failed to create directory: {e}")))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| AppError::LocalIo(format!("Failed to set directory permissions: {e}")))?;
    }
    Ok(())
}

/// Ensure `target` (even if its leaf directories do not exist yet) resolves inside
/// `root`, catching symlinks planted beneath `root` such as `<root>/<account>`.
fn ensure_within_root(target: &Path, root: &Path) -> Result<PathBuf, AppError> {
    let norm_root = normalize_future_path(root)?;
    let norm_target = normalize_future_path(target)?;
    if !norm_target.starts_with(&norm_root) {
        return Err(AppError::Refused(format!(
            "Download destination '{}' resolves outside allowed root '{}'",
            target.display(),
            root.display()
        )));
    }
    Ok(norm_target)
}

/// Write `bytes` atomically to `dest` (creating parent directories as needed).
pub fn write_atomic(dest: &Path, bytes: &[u8]) -> Result<(), AppError> {
    let parent = dest
        .parent()
        .ok_or_else(|| AppError::LocalIo("Destination path has no parent directory".into()))?;
    std::fs::create_dir_all(parent)
        .map_err(|e| AppError::LocalIo(format!("Failed to create download directory: {e}")))?;
    let nonce: u64 = rand::random();
    let tmp_name = format!(
        ".{}.tmp-{}-{}",
        dest.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("attachment"),
        std::process::id(),
        nonce
    );
    let tmp_path = parent.join(tmp_name);
    std::fs::write(&tmp_path, bytes)
        .map_err(|e| AppError::LocalIo(format!("Failed to write attachment file: {e}")))?;
    if let Err(e) = std::fs::rename(&tmp_path, dest) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(AppError::LocalIo(format!(
            "Failed to finalize attachment file: {e}"
        )));
    }
    Ok(())
}

/// Shape downloaded bytes into a [`DownloadedAttachment`] according to `mode`.
pub fn build_download_result(
    att: &AttachmentInfo,
    blob_id: &str,
    bytes: &[u8],
    mode: DownloadMode,
    account_label: &str,
    email_id: &str,
    save_dir: Option<&Path>,
) -> Result<DownloadedAttachment, AppError> {
    let content_type = att
        .content_type
        .clone()
        .unwrap_or_else(|| "application/octet-stream".to_string());
    let name = att
        .name
        .clone()
        .filter(|n| !n.trim().is_empty())
        .unwrap_or_else(|| format!("attachment.{}", extension_for_content_type(&content_type)));
    let hash = sha256_hex(bytes);
    let size = bytes.len();

    match mode {
        DownloadMode::File => {
            let root = match save_dir {
                Some(dir) => dir.to_path_buf(),
                None => {
                    let cache = default_cache_dir();
                    ensure_private_dir(&cache)?;
                    cache
                }
            };
            let raw_dir = root
                .join(sanitize_segment(account_label, "default"))
                .join(sanitize_segment(email_id, "email"));
            let dir = ensure_within_root(&raw_dir, &root)?;
            let file_name = collision_safe_filename(
                att.parent_email_part_id.as_deref(),
                att.part_id.as_deref(),
                blob_id,
                att.name.as_deref(),
                &content_type,
            );
            let dest = dir.join(file_name);
            write_atomic(&dest, bytes)?;
            Ok(DownloadedAttachment {
                name,
                content_type,
                size,
                sha256: hash,
                blob_id: blob_id.to_string(),
                part_id: att.part_id.clone(),
                path: Some(dest.to_string_lossy().into_owned()),
                text: None,
                base64: None,
            })
        }
        DownloadMode::Text => {
            if size > MAX_INLINE_TEXT_BYTES {
                return Err(AppError::Refused(format!(
                    "Attachment is {size} bytes, exceeding text mode cap of {MAX_INLINE_TEXT_BYTES} bytes; use mode 'file'"
                )));
            }
            let text = String::from_utf8(bytes.to_vec()).map_err(|_| {
                AppError::Refused(
                    "Attachment is not valid UTF-8 text; use mode 'file' or 'base64'".into(),
                )
            })?;
            Ok(DownloadedAttachment {
                name,
                content_type,
                size,
                sha256: hash,
                blob_id: blob_id.to_string(),
                part_id: att.part_id.clone(),
                path: None,
                text: Some(text),
                base64: None,
            })
        }
        DownloadMode::Base64 => {
            if size > MAX_INLINE_BASE64_BYTES {
                return Err(AppError::Refused(format!(
                    "Attachment is {size} bytes, exceeding base64 mode cap of {MAX_INLINE_BASE64_BYTES} bytes; use mode 'file'"
                )));
            }
            let encoded = base64::engine::general_purpose::STANDARD.encode(bytes);
            Ok(DownloadedAttachment {
                name,
                content_type,
                size,
                sha256: hash,
                blob_id: blob_id.to_string(),
                part_id: att.part_id.clone(),
                path: None,
                text: None,
                base64: Some(encoded),
            })
        }
    }
}

impl JmapClient {
    /// Resolve an attachment owned by `email_id` (including one-level
    /// `message/rfc822` nested emails) by `blob_id` or `part_id`.
    pub async fn resolve_email_attachment(
        &self,
        email_id: &str,
        blob_id: Option<&str>,
        part_id: Option<&str>,
    ) -> Result<AttachmentInfo, AppError> {
        let mut request = self.client.build();
        request
            .get_email()
            .account_id(&self.account_id)
            .ids([email_id])
            .properties([email::Property::Id, email::Property::Attachments]);

        let response = request
            .send_get_email()
            .await
            .map_err(|e| AppError::JmapRequest(e.to_string()))?;

        let email = response
            .list()
            .first()
            .ok_or_else(|| AppError::NotFound(format!("Email {email_id} not found")))?;

        let mut all_parts = extract_attachments(email);
        let nested = self.expand_attached_email_parts(&all_parts, true).await;
        all_parts.extend(nested);

        let matched = if let Some(bid) = blob_id {
            all_parts
                .into_iter()
                .find(|a| a.blob_id.as_deref() == Some(bid))
        } else if let Some(pid) = part_id {
            all_parts
                .into_iter()
                .find(|a| a.part_id.as_deref() == Some(pid))
        } else {
            None
        };

        matched.ok_or_else(|| {
            AppError::NotFound(format!(
                "Attachment not found on email {email_id} (check blob_id or part_id)"
            ))
        })
    }

    /// Download attachment bytes through the same-origin JMAP download endpoint,
    /// enforcing `max_bytes`.
    pub async fn download_attachment_bytes(
        &self,
        att: &AttachmentInfo,
        max_bytes: usize,
    ) -> Result<Vec<u8>, AppError> {
        let blob_id = att
            .blob_id
            .as_deref()
            .ok_or_else(|| AppError::NotFound("Attachment has no blob_id".into()))?;
        if att.size > max_bytes {
            return Err(AppError::Refused(format!(
                "Attachment size ({} bytes) exceeds limit ({max_bytes} bytes)",
                att.size
            )));
        }
        let content_type = att
            .content_type
            .as_deref()
            .unwrap_or("application/octet-stream");
        let name = att.name.as_deref().unwrap_or("attachment");
        self.raw()?
            .download_capped(
                &self.download_url_template(),
                blob_id,
                content_type,
                name,
                max_bytes,
            )
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duplicate_filenames_get_distinct_part_prefixed_paths() {
        let f1 = collision_safe_filename(
            None,
            Some("3"),
            "blob-aaa",
            Some("MAS 6060 Quote.pdf"),
            "application/pdf",
        );
        let f2 = collision_safe_filename(
            None,
            Some("4"),
            "blob-bbb",
            Some("MAS 6060 Quote.pdf"),
            "application/pdf",
        );
        assert_ne!(f1, f2);
        assert_eq!(f1, "3-MAS 6060 Quote.pdf");
        assert_eq!(f2, "4-MAS 6060 Quote.pdf");

        // Two forwarded .eml attachments each containing part 2 named invoice.pdf must not collide.
        let n1 = collision_safe_filename(
            Some("5"),
            Some("2"),
            "blob-ccc",
            Some("invoice.pdf"),
            "application/pdf",
        );
        let n2 = collision_safe_filename(
            Some("6"),
            Some("2"),
            "blob-ddd",
            Some("invoice.pdf"),
            "application/pdf",
        );
        assert_ne!(n1, n2);
        assert_eq!(n1, "5-2-invoice.pdf");
        assert_eq!(n2, "6-2-invoice.pdf");
    }

    #[test]
    fn unnamed_and_traversal_filenames_are_sanitized() {
        assert_eq!(
            collision_safe_filename(None, Some("7"), "b1", None, "application/pdf"),
            "7-attachment.pdf"
        );
        let weird = sanitize_segment("../../etc/passwd", "fallback");
        assert!(!weird.contains('/'));
        assert!(!weird.contains(".."));
        assert_eq!(sanitize_segment("...", "fallback"), "fallback");
    }

    #[test]
    fn file_text_and_base64_modes_produce_sha256_and_enforce_caps() {
        let tmp = tempfile::tempdir().expect("tmp");
        let att = AttachmentInfo {
            name: Some("quote.txt".into()),
            content_type: Some("text/plain".into()),
            size: 5,
            blob_id: Some("b1".into()),
            part_id: Some("2".into()),
            disposition: Some("attachment".into()),
            cid: None,
            is_inline: false,
            sha256: None,
            parent_email_part_id: None,
        };
        let expected_hash = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824";

        let file_res = build_download_result(
            &att,
            "b1",
            b"hello",
            DownloadMode::File,
            "nat",
            "m1",
            Some(tmp.path()),
        )
        .expect("file");
        assert_eq!(file_res.sha256, expected_hash);
        let saved = PathBuf::from(file_res.path.expect("path"));
        assert_eq!(std::fs::read(&saved).expect("read"), b"hello");

        let text_res =
            build_download_result(&att, "b1", b"hello", DownloadMode::Text, "nat", "m1", None)
                .expect("text");
        assert_eq!(text_res.text.as_deref(), Some("hello"));

        let b64_res = build_download_result(
            &att,
            "b1",
            b"hello",
            DownloadMode::Base64,
            "nat",
            "m1",
            None,
        )
        .expect("base64");
        assert_eq!(b64_res.base64.as_deref(), Some("aGVsbG8="));

        // Oversized text mode is rejected
        let big = vec![b'a'; MAX_INLINE_TEXT_BYTES + 1];
        assert!(
            build_download_result(&att, "b1", &big, DownloadMode::Text, "nat", "m1", None).is_err()
        );
    }

    #[test]
    fn effective_max_bytes_caps_inline_modes() {
        assert_eq!(
            effective_max_bytes(DownloadMode::File, DEFAULT_MAX_ATTACHMENT_BYTES),
            DEFAULT_MAX_ATTACHMENT_BYTES
        );
        assert_eq!(
            effective_max_bytes(DownloadMode::Text, DEFAULT_MAX_ATTACHMENT_BYTES),
            MAX_INLINE_TEXT_BYTES
        );
        assert_eq!(
            effective_max_bytes(DownloadMode::Base64, DEFAULT_MAX_ATTACHMENT_BYTES),
            MAX_INLINE_BASE64_BYTES
        );
        assert_eq!(effective_max_bytes(DownloadMode::Text, 1024), 1024);
    }

    #[test]
    fn validate_upload_path_enforces_roots_and_blocks_sensitive_paths() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let allowed_dir = tmp.path().join("docs");
        let ssh_dir = tmp.path().join(".ssh");
        let outside_dir = tmp.path().join("other");
        std::fs::create_dir_all(&allowed_dir).unwrap();
        std::fs::create_dir_all(&ssh_dir).unwrap();
        std::fs::create_dir_all(&outside_dir).unwrap();

        let good_file = allowed_dir.join("quote.pdf");
        let secret_file = ssh_dir.join("id_ed25519");
        let env_file = allowed_dir.join(".env.local");
        let outside_file = outside_dir.join("notes.txt");
        std::fs::write(&good_file, b"pdf").unwrap();
        std::fs::write(&secret_file, b"key").unwrap();
        std::fs::write(&env_file, b"SECRET=1").unwrap();
        std::fs::write(&outside_file, b"hi").unwrap();

        // Default (no roots): regular file allowed, .ssh and .env blocked
        assert!(validate_upload_path(&good_file, &[]).is_ok());
        assert!(matches!(
            validate_upload_path(&secret_file, &[]),
            Err(AppError::Refused(_))
        ));
        assert!(matches!(
            validate_upload_path(&env_file, &[]),
            Err(AppError::Refused(_))
        ));

        // With explicit attachment_roots: inside allowed, outside refused
        let roots = vec![allowed_dir.clone()];
        assert!(validate_upload_path(&good_file, &roots).is_ok());
        assert!(matches!(
            validate_upload_path(&outside_file, &roots),
            Err(AppError::Refused(_))
        ));

        // Symlink inside allowed root pointing outside is refused
        #[cfg(unix)]
        {
            let link = allowed_dir.join("escape.txt");
            std::os::unix::fs::symlink(&outside_file, &link).unwrap();
            assert!(matches!(
                validate_upload_path(&link, &roots),
                Err(AppError::Refused(_))
            ));
        }
    }

    #[test]
    fn validate_save_dir_confines_downloads_to_allowed_roots() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let allowed_root = tmp.path().join("downloads");
        let outside_dir = tmp.path().join("autostart");
        std::fs::create_dir_all(&allowed_root).unwrap();
        std::fs::create_dir_all(&outside_dir).unwrap();

        let roots = vec![allowed_root.clone()];
        let nested_new = allowed_root.join("job-6242");
        assert!(validate_save_dir(&nested_new, &roots).is_ok());
        assert!(matches!(
            validate_save_dir(&outside_dir, &roots),
            Err(AppError::Refused(_))
        ));
        assert!(matches!(
            validate_save_dir(&allowed_root.join("../autostart"), &roots),
            Err(AppError::Refused(_))
        ));

        // Planted symlink at <root>/<account> escaping outside root is refused
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&outside_dir, allowed_root.join("nat")).unwrap();
            let att = AttachmentInfo {
                name: Some("hello.txt".into()),
                content_type: Some("text/plain".into()),
                size: 5,
                blob_id: Some("b1".into()),
                part_id: Some("2".into()),
                disposition: None,
                cid: None,
                is_inline: false,
                sha256: None,
                parent_email_part_id: None,
            };
            let err = build_download_result(
                &att,
                "b1",
                b"hello",
                DownloadMode::File,
                "nat",
                "m1",
                Some(&allowed_root),
            )
            .unwrap_err();
            assert!(matches!(err, AppError::Refused(_)));
        }
    }
}
