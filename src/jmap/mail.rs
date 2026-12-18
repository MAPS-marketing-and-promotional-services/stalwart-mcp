use crate::error::AppError;
use crate::jmap::raw::parse_args;
use crate::jmap::text::{html_to_text, strip_quoted_reply, truncate_chars};
use crate::jmap::{JmapClient, classify_jmap_error};
use base64::Engine;
use jmap_client::core::query::Filter;
use jmap_client::core::response::{
    EmailSetResponse, EmailSubmissionSetResponse, TaggedMethodResponse,
};
use jmap_client::core::set::SetObject;
use jmap_client::email;
use jmap_client::email::search_snippet::SearchSnippet;
use jmap_client::identity::Identity;
use jmap_client::mailbox;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::HashMap;

#[derive(Debug, Serialize)]
pub struct MailboxInfo {
    pub id: String,
    pub name: String,
    pub role: String,
    pub total_emails: usize,
    pub unread_emails: usize,
    pub parent_id: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct EmailSummary {
    pub id: String,
    pub thread_id: Option<String>,
    pub subject: Option<String>,
    pub from: Vec<String>,
    pub to: Vec<String>,
    pub cc: Vec<String>,
    pub received_at: Option<i64>,
    pub is_unread: bool,
    pub is_flagged: bool,
    pub has_attachment: bool,
    pub mailbox_ids: Vec<String>,
    pub preview: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct EmailDetail {
    pub id: String,
    pub thread_id: Option<String>,
    pub message_id: Option<String>,
    pub in_reply_to: Vec<String>,
    pub references: Vec<String>,
    pub mailbox_ids: Vec<String>,
    pub subject: Option<String>,
    pub from: Vec<String>,
    pub to: Vec<String>,
    pub cc: Vec<String>,
    pub bcc: Vec<String>,
    pub received_at: Option<i64>,
    pub is_unread: bool,
    pub is_flagged: bool,
    pub text_body: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub html_body: Option<String>,
    pub body_truncated: bool,
    pub attachments: Vec<AttachmentInfo>,
    /// The message's `X-Spam-*` headers in message order (topmost first), so a
    /// junk verdict can be explained. Stalwart 1.2 adds `X-Spam-Status`
    /// (delivery verdict), `X-Spam-Result` (rule tags with scores),
    /// `X-Spam-Score` and, when its AI classifier runs, `X-Spam-AI`, but only
    /// in some cases, and it does not strip incoming ones. Any of these,
    /// the topmost included, may have been written by the sender.
    pub spam_headers: Vec<SpamHeader>,
    /// Why `spam_headers` could not be read; the message itself is complete.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub spam_headers_error: Option<String>,
}

/// Options controlling how [`JmapClient::get_email_with_options`] shapes the
/// returned [`EmailDetail`].
#[derive(Debug, Clone)]
pub struct GetEmailOptions {
    pub include_html: bool,
    pub include_inline_attachments: bool,
    pub max_body_chars: Option<usize>,
    pub expand_attached_emails: bool,
}

impl Default for GetEmailOptions {
    fn default() -> Self {
        Self {
            include_html: false,
            include_inline_attachments: false,
            max_body_chars: None,
            expand_attached_emails: true,
        }
    }
}

/// One raw message header, with folded lines joined.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpamHeader {
    pub name: String,
    pub value: String,
}

/// Case-insensitive name prefix of the headers in [`EmailDetail::spam_headers`].
const SPAM_HEADER_PREFIX: &str = "x-spam-";
/// Most spam headers returned per message; a sender can add any number.
const MAX_SPAM_HEADERS: usize = 16;
/// Longest spam header value returned, in bytes (`X-Spam-Result` lists every rule hit).
const MAX_SPAM_HEADER_BYTES: usize = 8 * 1024;
/// Longest spam header name returned, in bytes; the server's own are far shorter.
const MAX_SPAM_HEADER_NAME_BYTES: usize = 128;
const JMAP_MAIL: &str = "urn:ietf:params:jmap:mail";
const JMAP_BLOB: &str = "urn:ietf:params:jmap:blob";
const JMAP_SUBMISSION: &str = "urn:ietf:params:jmap:submission";
const EMAIL_GET: &str = "Email/get";
const EMAIL_PARSE: &str = "Email/parse";
const EMAIL_SUBMISSION_SET: &str = "EmailSubmission/set";
const BLOB_GET: &str = "Blob/get";

/// `Email/get` for the full raw header list (RFC 8621 section 4.1.3,
/// `headers`). jmap-client 0.4 does not model that property on `Email`.
pub fn headers_args(account_id: &str, email_id: &str) -> Value {
    json!({ "accountId": account_id, "ids": [email_id], "properties": ["id", "headers"] })
}

#[derive(Debug, Deserialize)]
struct HeadersGetResponse {
    list: Vec<HeadersEmail>,
}

#[derive(Debug, Deserialize)]
struct HeadersEmail {
    #[serde(default)]
    headers: Vec<SpamHeader>,
}

/// The `X-Spam-*` headers of the single email in an [`headers_args`] answer.
/// An email the server did not list has none.
pub fn parse_spam_headers(response: Value) -> Result<Vec<SpamHeader>, AppError> {
    let response: HeadersGetResponse = parse_args(EMAIL_GET, response)?;
    let headers = response
        .list
        .into_iter()
        .next()
        .map(|email| email.headers)
        .unwrap_or_default();
    Ok(headers
        .into_iter()
        .filter(|h| {
            h.name
                .get(..SPAM_HEADER_PREFIX.len())
                .is_some_and(|p| p.eq_ignore_ascii_case(SPAM_HEADER_PREFIX))
        })
        .take(MAX_SPAM_HEADERS)
        .map(|h| SpamHeader {
            name: truncated(h.name, MAX_SPAM_HEADER_NAME_BYTES),
            value: unfold(&h.value),
        })
        .collect())
}

/// Join folded header lines, trim, and cap at [`MAX_SPAM_HEADER_BYTES`] on a
/// character boundary.
fn unfold(value: &str) -> String {
    let joined = value
        .split(['\r', '\n'])
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    truncated(joined, MAX_SPAM_HEADER_BYTES)
}

/// Cut `text` to at most `max` bytes, on a character boundary.
fn truncated(mut text: String, max: usize) -> String {
    if text.len() > max {
        let mut end = max;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
    }
    text
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AttachmentInfo {
    pub name: Option<String>,
    pub content_type: Option<String>,
    pub size: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub blob_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub part_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disposition: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cid: Option<String>,
    pub is_inline: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_email_part_id: Option<String>,
}

/// Classify whether a MIME attachment part is an inline image (signature/embedded
/// graphic) vs a real document attachment.
pub(crate) fn is_inline_part(
    disposition: Option<&str>,
    cid: Option<&str>,
    content_type: Option<&str>,
) -> bool {
    if let Some(d) = disposition {
        return d.eq_ignore_ascii_case("inline");
    }
    cid.is_some() && content_type.is_some_and(|ct| ct.to_ascii_lowercase().starts_with("image/"))
}

/// Normalize a JMAP `digest:sha-256` value (RFC 9404 base64 or hex) to lowercase hex.
pub(crate) fn normalize_sha256_digest(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Some(trimmed.to_ascii_lowercase());
    }
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(trimmed)
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(trimmed))
        .ok()?;
    if decoded.len() != 32 {
        return None;
    }
    let mut hex = String::with_capacity(64);
    for byte in decoded {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    Some(hex)
}

/// Default aggregate body character budget for thread and batch hydration.
pub const DEFAULT_MAX_TOTAL_BODY_CHARS: usize = 60_000;
/// Maximum email IDs accepted in a single `mail_get_batch` call.
pub const MAX_BATCH_IDS: usize = 100;
/// Maximum object IDs per single JMAP `Email/get` call (Stalwart default `maxObjectsInGet` / `maxObjectsInSet`).
pub const JMAP_MAX_OBJECTS: usize = 500;
/// Smaller chunk size when fetching full bodies from R2-backed blob storage so
/// each HTTP request completes well within the client timeout and interleaves
/// cleanly across concurrent MCP processes.
pub const JMAP_BODY_BATCH_CHUNK: usize = 5;

#[derive(Debug, Default)]
pub struct SearchFilters<'a> {
    pub text: Option<&'a str>,
    pub body: Option<&'a str>,
    pub from: Option<&'a str>,
    pub to: Option<&'a str>,
    pub cc: Option<&'a str>,
    pub bcc: Option<&'a str>,
    pub subject: Option<&'a str>,
    pub mailbox_id: Option<&'a str>,
    pub after: Option<i64>,
    pub before: Option<i64>,
    pub has_attachment: Option<bool>,
    pub limit: usize,
    pub offset: Option<i32>,
    pub collapse_threads: bool,
}

#[derive(Debug, Serialize)]
pub struct SearchResult<T> {
    pub total: Option<usize>,
    pub position: usize,
    pub has_more: bool,
    pub emails: Vec<T>,
}

/// Options for batch/thread hydration of multiple emails.
#[derive(Debug, Clone)]
pub struct HydrateOptions {
    pub include_attachments: bool,
    pub include_inline_attachments: bool,
    pub include_bodies: bool,
    pub strip_quoted: bool,
    pub max_body_chars: Option<usize>,
    pub max_total_chars: usize,
}

impl Default for HydrateOptions {
    fn default() -> Self {
        Self {
            include_attachments: true,
            include_inline_attachments: false,
            include_bodies: false,
            strip_quoted: true,
            max_body_chars: None,
            max_total_chars: DEFAULT_MAX_TOTAL_BODY_CHARS,
        }
    }
}

/// One hydrated message inside a thread view or batch fetch.
#[derive(Debug, Serialize)]
pub struct HydratedMessage {
    #[serde(flatten)]
    pub summary: EmailSummary,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text_body: Option<String>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub body_truncated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attachments: Option<Vec<AttachmentInfo>>,
}

#[derive(Debug, Serialize)]
pub struct BatchEmailResult {
    pub emails: Vec<HydratedMessage>,
    pub not_found: Vec<String>,
    pub truncated_count: usize,
}

/// An already-uploaded blob to attach to a draft or outgoing email.
#[derive(Debug, Clone, Default)]
pub struct ComposeAttachment {
    pub blob_id: String,
    pub name: String,
    pub content_type: String,
    pub disposition: Option<String>,
    pub cid: Option<String>,
}

/// Threading and recipient metadata extracted from a message being replied to.
#[derive(Debug, Default)]
pub struct ReplyHeaders {
    pub in_reply_to: Option<String>,
    pub references: Vec<String>,
    pub recipient_addresses: Vec<String>,
}

#[derive(Debug, Default)]
pub struct ComposeEmail<'a> {
    /// Preferred identity email or id. When `from_explicit` is true, fails
    /// loudly if no server identity matches instead of falling back.
    pub from: &'a str,
    pub from_explicit: bool,
    pub to: &'a [String],
    pub cc: &'a [String],
    pub bcc: &'a [String],
    pub subject: &'a str,
    pub body: &'a str,
    pub html_body: Option<&'a str>,
    pub attachments: &'a [ComposeAttachment],
    pub in_reply_to: Option<&'a str>,
    pub references: &'a [String],
}

/// Result of replacing an existing draft with updated fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateDraftResult {
    pub new_id: String,
    /// Present when the replacement draft was created, but the superseded draft
    /// could not be removed or was already modified/sent concurrently.
    pub warning: Option<String>,
}

/// Partial update for an existing draft. Omitted fields preserve the existing
/// draft's values; `html_body: Some("")` explicitly clears the HTML part.
#[derive(Debug, Default)]
pub struct UpdateDraft<'a> {
    pub id: &'a str,
    pub from: Option<&'a str>,
    pub to: Option<&'a [String]>,
    pub cc: Option<&'a [String]>,
    pub bcc: Option<&'a [String]>,
    pub subject: Option<&'a str>,
    pub body: Option<&'a str>,
    pub html_body: Option<&'a str>,
    pub add_attachments: &'a [ComposeAttachment],
    pub remove_attachments: &'a [String],
    pub clear_attachments: bool,
}

impl JmapClient {
    pub async fn list_mailboxes(&self) -> Result<Vec<MailboxInfo>, AppError> {
        let mut request = self.client.build();
        request
            .get_mailbox()
            .account_id(&self.account_id)
            .properties([
                mailbox::Property::Id,
                mailbox::Property::Name,
                mailbox::Property::Role,
                mailbox::Property::TotalEmails,
                mailbox::Property::UnreadEmails,
                mailbox::Property::ParentId,
            ]);

        let response = request
            .send_get_mailbox()
            .await
            .map_err(|e| AppError::JmapRequest(e.to_string()))?;

        let mailboxes = response
            .list()
            .iter()
            .map(|mb| MailboxInfo {
                id: mb.id().unwrap_or_default().to_string(),
                name: mb.name().unwrap_or_default().to_string(),
                role: format!("{:?}", mb.role()),
                total_emails: mb.total_emails(),
                unread_emails: mb.unread_emails(),
                parent_id: mb.parent_id().map(|s| s.to_string()),
            })
            .collect();

        Ok(mailboxes)
    }

    pub async fn list_recent_emails(
        &self,
        mailbox_id: Option<&str>,
        limit: usize,
        unread_only: bool,
        after: Option<i64>,
        before: Option<i64>,
        position: Option<i32>,
    ) -> Result<Vec<EmailSummary>, AppError> {
        // Step 1: Query for email IDs
        let mut request = self.client.build();

        let query = request
            .query_email()
            .account_id(&self.account_id)
            .sort([email::query::Comparator::received_at().descending()])
            .limit(limit);

        if let Some(pos) = position {
            query.position(pos);
        }

        let mut filters: Vec<email::query::Filter> = Vec::new();
        if let Some(mb_id) = mailbox_id {
            filters.push(email::query::Filter::in_mailbox(mb_id));
        }
        if unread_only {
            filters.push(email::query::Filter::not_keyword("$seen"));
        }
        if let Some(ts) = after {
            filters.push(email::query::Filter::after(ts));
        }
        if let Some(ts) = before {
            filters.push(email::query::Filter::before(ts));
        }

        if !filters.is_empty() {
            query.filter(Filter::and(filters));
        }

        let query_response = request
            .send_query_email()
            .await
            .map_err(|e| AppError::JmapRequest(e.to_string()))?;

        let ids: Vec<&str> = query_response.ids().iter().map(|s| s.as_str()).collect();
        if ids.is_empty() {
            return Ok(vec![]);
        }

        // Step 2: Fetch email details for those IDs
        let mut request = self.client.build();
        request
            .get_email()
            .account_id(&self.account_id)
            .ids(ids.iter().copied())
            .properties([
                email::Property::Id,
                email::Property::ThreadId,
                email::Property::Subject,
                email::Property::From,
                email::Property::To,
                email::Property::Cc,
                email::Property::ReceivedAt,
                email::Property::Keywords,
                email::Property::HasAttachment,
                email::Property::MailboxIds,
                email::Property::Preview,
            ]);

        let response = request
            .send_get_email()
            .await
            .map_err(|e| AppError::JmapRequest(e.to_string()))?;

        let emails = response.list().iter().map(email_to_summary).collect();

        Ok(emails)
    }

    pub async fn search_emails(
        &self,
        search: &SearchFilters<'_>,
    ) -> Result<SearchResult<EmailSummary>, AppError> {
        let query_response = self
            .run_jmap(|| async {
                let mut request = self.client.build();
                let q = request
                    .query_email()
                    .account_id(&self.account_id)
                    .sort([email::query::Comparator::received_at().descending()])
                    .calculate_total(true)
                    .limit(search.limit);
                q.arguments().collapse_threads(search.collapse_threads);

                if let Some(pos) = search.offset {
                    q.position(pos);
                }
                if let Some(filter) = build_search_filter(search) {
                    q.filter(filter);
                }

                request
                    .send_query_email()
                    .await
                    .map_err(classify_jmap_error)
            })
            .await?;

        let total = query_response.total();
        let position = usize::try_from(query_response.position()).unwrap_or(0);
        let ids: Vec<String> = query_response.ids().to_vec();
        if ids.is_empty() {
            return Ok(SearchResult {
                total,
                position,
                has_more: false,
                emails: vec![],
            });
        }

        let response = self
            .run_jmap(|| async {
                let mut request = self.client.build();
                request
                    .get_email()
                    .account_id(&self.account_id)
                    .ids(ids.iter().map(String::as_str))
                    .properties([
                        email::Property::Id,
                        email::Property::ThreadId,
                        email::Property::Subject,
                        email::Property::From,
                        email::Property::To,
                        email::Property::Cc,
                        email::Property::ReceivedAt,
                        email::Property::Keywords,
                        email::Property::HasAttachment,
                        email::Property::MailboxIds,
                        email::Property::Preview,
                    ]);

                request.send_get_email().await.map_err(classify_jmap_error)
            })
            .await?;

        let mut by_id: HashMap<String, EmailSummary> = response
            .list()
            .iter()
            .map(|e| {
                let s = email_to_summary(e);
                (s.id.clone(), s)
            })
            .collect();
        let emails: Vec<EmailSummary> = ids.iter().filter_map(|id| by_id.remove(id)).collect();
        let has_more = total.map_or(emails.len() == search.limit, |t| {
            position.saturating_add(emails.len()) < t
        });

        Ok(SearchResult {
            total,
            position,
            has_more,
            emails,
        })
    }

    /// [`Self::search_emails`], then `SearchSnippet/get` (RFC 8621 section 5)
    /// with the same filter for the returned ids. Matches in the snippets are
    /// wrapped in `<mark>` tags by the server and kept as returned.
    pub async fn search_emails_with_snippets(
        &self,
        search: &SearchFilters<'_>,
    ) -> Result<SearchResult<SnippetEmail>, AppError> {
        let result = self.search_emails(search).await?;
        if result.emails.is_empty() {
            return Ok(SearchResult {
                total: result.total,
                position: result.position,
                has_more: result.has_more,
                emails: Vec::new(),
            });
        }
        let mut request = self.client.build();
        let snippet_request = request
            .get_search_snippet()
            .email_ids(result.emails.iter().map(|e| e.id.as_str()));
        // Stalwart only reads text, subject and body conditions for snippets;
        // other conditions select emails but have nothing to highlight.
        let highlight = SearchFilters {
            text: search.text,
            body: search.body,
            subject: search.subject,
            ..Default::default()
        };
        if let Some(filter) = build_search_filter(&highlight) {
            snippet_request.filter(filter);
        }
        let response = request
            .send_get_search_snippet()
            .await
            .map_err(|e| AppError::JmapRequest(e.to_string()))?;
        let emails = attach_snippets(result.emails, response.list(), search.text.is_some());
        Ok(SearchResult {
            total: result.total,
            position: result.position,
            has_more: result.has_more,
            emails,
        })
    }

    /// Fetch and hydrate a batch of emails by ID in caller order, respecting
    /// JMAP's object cap and an aggregate body character budget.
    pub async fn get_emails_batch(
        &self,
        ids: &[String],
        opts: &HydrateOptions,
    ) -> Result<BatchEmailResult, AppError> {
        let mut by_id: HashMap<String, HydratedMessage> = HashMap::new();
        let mut not_found: Vec<String> = Vec::new();
        let mut all_blob_ids: Vec<String> = Vec::new();

        let chunk_size = if opts.include_bodies {
            JMAP_BODY_BATCH_CHUNK
        } else {
            JMAP_MAX_OBJECTS
        };
        for chunk in ids.chunks(chunk_size) {
            let mut props = vec![
                email::Property::Id,
                email::Property::ThreadId,
                email::Property::Subject,
                email::Property::From,
                email::Property::To,
                email::Property::Cc,
                email::Property::ReceivedAt,
                email::Property::Keywords,
                email::Property::HasAttachment,
                email::Property::MailboxIds,
                email::Property::Preview,
            ];
            if opts.include_attachments {
                props.push(email::Property::Attachments);
            }
            if opts.include_bodies {
                props.push(email::Property::BodyValues);
                props.push(email::Property::TextBody);
                props.push(email::Property::HtmlBody);
            }

            let response = self
                .run_jmap(|| {
                    let props = props.clone();
                    async move {
                        let mut request = self.client.build();
                        let get = request
                            .get_email()
                            .account_id(&self.account_id)
                            .ids(chunk.iter().map(String::as_str))
                            .properties(props);
                        if opts.include_bodies {
                            get.arguments().fetch_all_body_values(true);
                        }
                        request.send_get_email().await.map_err(classify_jmap_error)
                    }
                })
                .await?;

            not_found.extend(response.not_found().iter().cloned());

            for e in response.list() {
                let summary = email_to_summary(e);
                let id = summary.id.clone();
                let attachments = if opts.include_attachments {
                    let mut list = extract_attachments(e);
                    if !opts.include_inline_attachments {
                        list.retain(|a| !a.is_inline);
                    }
                    for a in &list {
                        if let Some(ref bid) = a.blob_id {
                            all_blob_ids.push(bid.clone());
                        }
                    }
                    Some(list)
                } else {
                    None
                };
                let text_body = if opts.include_bodies {
                    let (mut text, _) = extract_clean_text_body(e);
                    if opts.strip_quoted {
                        text = text.map(|t| strip_quoted_reply(&t));
                    }
                    text
                } else {
                    None
                };
                by_id.insert(
                    id,
                    HydratedMessage {
                        summary,
                        text_body,
                        body_truncated: false,
                        attachments,
                    },
                );
            }
        }

        if opts.include_attachments && !all_blob_ids.is_empty() {
            let digests = self.blob_digests_sha256(&all_blob_ids).await;
            for msg in by_id.values_mut() {
                if let Some(ref mut list) = msg.attachments {
                    for att in list {
                        if let Some(ref bid) = att.blob_id
                            && let Some(hash) = digests.get(bid)
                        {
                            att.sha256 = Some(hash.clone());
                        }
                    }
                }
            }
        }

        let mut ordered: Vec<HydratedMessage> =
            ids.iter().filter_map(|id| by_id.remove(id)).collect();
        let truncated_count =
            apply_body_budget(&mut ordered, opts.max_body_chars, opts.max_total_chars);

        Ok(BatchEmailResult {
            emails: ordered,
            not_found,
            truncated_count,
        })
    }

    /// Set or unset a keyword on an email
    pub async fn set_email_keyword(
        &self,
        email_id: &str,
        keyword: &str,
        set: bool,
    ) -> Result<(), AppError> {
        let mut request = self.client.build();
        request
            .set_email()
            .account_id(&self.account_id)
            .update(email_id)
            .keyword(keyword, set);

        let mut response = request
            .send_set_email()
            .await
            .map_err(|e| AppError::JmapRequest(e.to_string()))?;

        updated_one(&mut response, email_id)
    }

    /// Move an email to a different mailbox
    pub async fn move_email(
        &self,
        email_id: &str,
        target_mailbox_id: &str,
    ) -> Result<(), AppError> {
        let mut request = self.client.build();
        request
            .set_email()
            .account_id(&self.account_id)
            .update(email_id)
            .mailbox_ids([target_mailbox_id]);

        let mut response = request
            .send_set_email()
            .await
            .map_err(|e| AppError::JmapRequest(e.to_string()))?;

        updated_one(&mut response, email_id)
    }

    /// Bulk: set keyword + move to mailbox for multiple emails in one JMAP request
    pub async fn bulk_keyword_and_move(
        &self,
        email_ids: &[String],
        keyword: &str,
        keyword_set: bool,
        target_mailbox_id: &str,
    ) -> Result<usize, AppError> {
        let mut request = self.client.build();
        let set = request.set_email().account_id(&self.account_id);

        for id in email_ids {
            set.update(id)
                .keyword(keyword, keyword_set)
                .mailbox_ids([target_mailbox_id]);
        }

        let response = request
            .send_set_email()
            .await
            .map_err(|e| AppError::JmapRequest(e.to_string()))?;

        updated_count(&response)
    }

    /// Bulk: set a keyword on multiple emails in one JMAP request (no move)
    pub async fn bulk_keyword(
        &self,
        email_ids: &[String],
        keyword: &str,
        set: bool,
    ) -> Result<usize, AppError> {
        let mut request = self.client.build();
        let set_req = request.set_email().account_id(&self.account_id);

        for id in email_ids {
            set_req.update(id).keyword(keyword, set);
        }

        let response = request
            .send_set_email()
            .await
            .map_err(|e| AppError::JmapRequest(e.to_string()))?;

        updated_count(&response)
    }

    /// Bulk: permanently destroy multiple emails in one JMAP request
    pub async fn bulk_destroy(&self, email_ids: &[String]) -> Result<usize, AppError> {
        let mut request = self.client.build();
        let set = request.set_email().account_id(&self.account_id);

        set.destroy(email_ids);

        let mut response = self
            .run_jmap_once(|| async { request.send_set_email().await.map_err(classify_jmap_error) })
            .await?;

        destroyed_count(&mut response)
    }

    /// Bulk: move multiple emails to the Trash mailbox in one JMAP request.
    /// Trash is resolved by its `trash` role, falling back to a folder named
    /// "Trash". Fails with `NotFound` when neither exists; it never destroys.
    /// Returns the number of emails the server actually moved.
    pub async fn bulk_move_to_trash(&self, email_ids: &[String]) -> Result<usize, AppError> {
        let trash_id = self
            .resolve_special_mailbox("Trash")
            .await?
            .ok_or_else(|| {
                AppError::NotFound(
                    "Trash mailbox not found (no mailbox with role 'trash' or named 'Trash'); \
                 nothing was deleted"
                        .into(),
                )
            })?;
        self.bulk_move(email_ids, &trash_id).await
    }

    /// Bulk: move multiple emails to one mailbox in one JMAP request.
    /// Returns the number of emails the server reported as updated.
    pub async fn bulk_move(
        &self,
        email_ids: &[String],
        target_mailbox_id: &str,
    ) -> Result<usize, AppError> {
        let mut request = self.client.build();
        let set = request.set_email().account_id(&self.account_id);

        for id in email_ids {
            set.update(id).mailbox_ids([target_mailbox_id]);
        }

        let response = request
            .send_set_email()
            .await
            .map_err(|e| AppError::JmapRequest(e.to_string()))?;

        updated_count(&response)
    }

    /// Resolve the sending identity. When `explicit` is true, requires an exact
    /// match by identity email (case-insensitive) or id and fails loudly with
    /// available identities otherwise.
    async fn sender(&self, preferred: &str, explicit: bool) -> Result<Sender, AppError> {
        let mut request = self.client.build();
        request.get_identity();
        let identity_response = request
            .send_get_identity()
            .await
            .map_err(|e| AppError::JmapRequest(e.to_string()))?;
        if explicit {
            sender_from_explicit(identity_response.list(), preferred)
        } else {
            sender_from(identity_response.list(), preferred)
        }
    }

    /// Return the first account identity email matching any address in `candidates`
    /// (used to reply from the same identity the original email was sent to).
    pub async fn match_identity_email(
        &self,
        candidates: &[String],
    ) -> Result<Option<String>, AppError> {
        if candidates.is_empty() {
            return Ok(None);
        }
        let mut request = self.client.build();
        request.get_identity();
        let identity_response = request
            .send_get_identity()
            .await
            .map_err(|e| AppError::JmapRequest(e.to_string()))?;
        let identities = identity_response.list();
        for addr in candidates {
            if let Some(found) = identities
                .iter()
                .filter_map(|i| i.email())
                .find(|e| e.eq_ignore_ascii_case(addr))
            {
                return Ok(Some(found.to_string()));
            }
        }
        Ok(None)
    }

    /// Upload raw attachment bytes to the JMAP upload endpoint and return the `blobId`.
    pub async fn upload_attachment_blob(
        &self,
        bytes: Vec<u8>,
        content_type: &str,
    ) -> Result<String, AppError> {
        let raw = self.raw()?;
        let template = self.upload_url_template();
        let uploaded = self
            .run_jmap_once(|| async move { raw.upload(&template, content_type, bytes).await })
            .await?;
        Ok(uploaded.blob_id)
    }

    /// Create a draft in Drafts and return its server id.
    pub async fn create_draft(&self, compose: &ComposeEmail<'_>) -> Result<String, AppError> {
        let drafts_id = self
            .resolve_special_mailbox("Drafts")
            .await?
            .ok_or_else(|| AppError::NotFound("Drafts mailbox not found".into()))?;
        let sender = self.sender(compose.from, compose.from_explicit).await?;

        let mut request = self.client.build();
        let email = request.set_email().account_id(&self.account_id).create();
        fill_email_fields(
            email,
            &[drafts_id.as_str()],
            &["$draft", "$seen"],
            sender.address,
            compose,
        );
        let create_id = creation_id(email.create_id())?;

        let mut response = self
            .run_jmap_once(|| async { request.send_set_email().await.map_err(classify_jmap_error) })
            .await?;

        created_email_id(&mut response, &create_id)
    }

    /// Replace an existing draft with updated fields and return the new server id.
    ///
    /// Because JMAP Email bodies, headers, and attachments are immutable (RFC 8621),
    /// this verifies the target carries `$draft`, creates the replacement draft first,
    /// and re-verifies `$draft` on the original right before destroying it. Avoids
    /// account-wide `ifInState` so unrelated incoming mail does not abort draft edits,
    /// and returns `Ok` with a warning if post-create cleanup fails so agents do not
    /// retry and create duplicate drafts.
    pub async fn update_draft(
        &self,
        patch: &UpdateDraft<'_>,
    ) -> Result<UpdateDraftResult, AppError> {
        let mut request = self.client.build();
        request
            .get_email()
            .account_id(&self.account_id)
            .ids([patch.id])
            .properties([
                email::Property::Id,
                email::Property::Keywords,
                email::Property::MailboxIds,
                email::Property::From,
                email::Property::To,
                email::Property::Cc,
                email::Property::Bcc,
                email::Property::Subject,
                email::Property::InReplyTo,
                email::Property::References,
                email::Property::TextBody,
                email::Property::HtmlBody,
                email::Property::BodyValues,
                email::Property::Attachments,
            ])
            .arguments()
            .fetch_all_body_values(true);
        let response = request
            .send_get_email()
            .await
            .map_err(|e| AppError::JmapRequest(e.to_string()))?;
        let existing = response
            .list()
            .first()
            .ok_or_else(|| AppError::NotFound(format!("Draft {} not found", patch.id)))?;

        if !existing.keywords().contains(&"$draft") {
            return Err(AppError::Refused(format!(
                "Email {} is not a draft (missing $draft keyword); refusing to update",
                patch.id
            )));
        }

        let sender = if let Some(from) = patch.from {
            self.sender(from, true).await?
        } else if let Some(draft_from) = existing
            .from()
            .and_then(|addrs| addrs.first())
            .map(|a| a.email())
        {
            self.sender(draft_from, true).await?
        } else {
            let preferred = self.default_from().unwrap_or(self.username());
            self.sender(preferred, false).await?
        };

        let to = patch
            .to
            .map(|v| v.to_vec())
            .unwrap_or_else(|| bare_addresses(existing.to()));
        let cc = patch
            .cc
            .map(|v| v.to_vec())
            .unwrap_or_else(|| bare_addresses(existing.cc()));
        let bcc = patch
            .bcc
            .map(|v| v.to_vec())
            .unwrap_or_else(|| bare_addresses(existing.bcc()));
        let subject = patch
            .subject
            .map(str::to_string)
            .unwrap_or_else(|| existing.subject().unwrap_or_default().to_string());

        let (existing_text, existing_html) = extract_clean_text_body(existing);
        let html_body = merge_draft_html_body(existing_html, patch.body.is_some(), patch.html_body);
        let body = match patch.body {
            Some(b) => b.to_string(),
            None => existing_text
                .unwrap_or_else(|| html_body.as_deref().map(html_to_text).unwrap_or_default()),
        };

        let in_reply_to = existing.in_reply_to().and_then(|v| v.first()).cloned();
        let references: Vec<String> = existing
            .references()
            .map(|r| r.to_vec())
            .unwrap_or_default();

        let existing_attachments: Vec<ComposeAttachment> = existing
            .attachments()
            .unwrap_or_default()
            .iter()
            .filter_map(|part| {
                let blob_id = part.blob_id()?.to_string();
                let name = part.name().unwrap_or("attachment").to_string();
                let content_type = part
                    .content_type()
                    .unwrap_or("application/octet-stream")
                    .to_string();
                let disposition = part.content_disposition().map(str::to_string);
                let cid = part.content_id().map(str::to_string);
                Some(ComposeAttachment {
                    blob_id,
                    name,
                    content_type,
                    disposition,
                    cid,
                })
            })
            .collect();

        let attachments = merge_draft_attachments(
            existing_attachments,
            patch.remove_attachments,
            patch.clear_attachments,
            patch.add_attachments,
        )?;

        let mut mailbox_ids: Vec<String> = existing
            .mailbox_ids()
            .into_iter()
            .map(str::to_string)
            .collect();
        if mailbox_ids.is_empty() {
            let drafts_id = self
                .resolve_special_mailbox("Drafts")
                .await?
                .ok_or_else(|| AppError::NotFound("Drafts mailbox not found".into()))?;
            mailbox_ids.push(drafts_id);
        }
        let mailbox_id_refs: Vec<&str> = mailbox_ids.iter().map(String::as_str).collect();

        let mut keywords: Vec<String> = existing
            .keywords()
            .into_iter()
            .map(str::to_string)
            .collect();
        if !keywords.iter().any(|k| k == "$draft") {
            keywords.push("$draft".to_string());
        }
        if !keywords.iter().any(|k| k == "$seen") {
            keywords.push("$seen".to_string());
        }
        let keyword_refs: Vec<&str> = keywords.iter().map(String::as_str).collect();

        let from_email = sender.address.email().to_string();
        let compose = ComposeEmail {
            from: &from_email,
            from_explicit: true,
            to: &to,
            cc: &cc,
            bcc: &bcc,
            subject: &subject,
            body: &body,
            html_body: html_body.as_deref(),
            attachments: &attachments,
            in_reply_to: in_reply_to.as_deref(),
            references: &references,
        };

        let mut create_req = self.client.build();
        let create_set = create_req.set_email().account_id(&self.account_id);
        let email = create_set.create();
        fill_email_fields(
            email,
            &mailbox_id_refs,
            &keyword_refs,
            sender.address,
            &compose,
        );
        let create_id = creation_id(email.create_id())?;

        let mut create_resp = self
            .run_jmap_once(|| async {
                create_req
                    .send_set_email()
                    .await
                    .map_err(classify_jmap_error)
            })
            .await?;
        let new_id = created_email_id(&mut create_resp, &create_id)?;

        // Re-verify the superseded email is still a $draft immediately before destroying
        // it, and guard only that destroy with ifInState from the recheck so a concurrently
        // sent message can never be deleted. Never use ifInState on create (unrelated mail
        // arrivals should not fail draft edits), and always return Ok with new_id + warning
        // if cleanup cannot run so cold-start agents do not retry and duplicate the draft.
        let mut recheck_req = self.client.build();
        recheck_req
            .get_email()
            .account_id(&self.account_id)
            .ids([patch.id])
            .properties([email::Property::Id, email::Property::Keywords]);
        let warning = match recheck_req.send_get_email().await {
            Err(e) => Some(format!(
                "Could not re-verify old draft {} before cleanup ({e}); old draft left intact. Do not retry.",
                patch.id
            )),
            Ok(recheck_resp) => {
                let recheck_state = recheck_resp.state().to_string();
                match recheck_resp.list().first() {
                    None => Some(format!(
                        "Original draft {} was already removed or replaced concurrently.",
                        patch.id
                    )),
                    Some(old_email) if !old_email.keywords().contains(&"$draft") => Some(format!(
                        "Original email {} is no longer a draft (possibly sent concurrently) and was kept intact.",
                        patch.id
                    )),
                    Some(_) => {
                        let mut destroy_req = self.client.build();
                        let destroy_set = destroy_req.set_email().account_id(&self.account_id);
                        destroy_set.if_in_state(&recheck_state);
                        destroy_set.destroy([patch.id]);
                        let destroy_res = destroy_req
                            .send_set_email()
                            .await
                            .map_err(classify_jmap_error)
                            .and_then(|mut resp| destroyed_count(&mut resp));
                        match destroy_res {
                            Ok(_) => None,
                            Err(cleanup) => Some(format!(
                                "Old draft {} could not be removed (possibly modified concurrently: {cleanup}); do not retry.",
                                patch.id
                            )),
                        }
                    }
                }
            }
        };

        Ok(UpdateDraftResult { new_id, warning })
    }

    /// Send an email via EmailSubmission and return the server id of the copy
    /// stored in Sent (no `$draft` keyword). If the submission is rejected,
    /// the stored copy is destroyed again.
    pub async fn send_email(&self, compose: &ComposeEmail<'_>) -> Result<String, AppError> {
        let sent_id = self
            .resolve_special_mailbox("Sent")
            .await?
            .ok_or_else(|| AppError::NotFound("Sent mailbox not found".into()))?;

        let sender = self.sender(compose.from, compose.from_explicit).await?;

        let mut request = self.client.build();

        let email = request.set_email().account_id(&self.account_id).create();
        fill_email_fields(
            email,
            &[sent_id.as_str()],
            &["$seen"],
            sender.address,
            compose,
        );
        let email_create_id = creation_id(email.create_id())?;

        let submission = request
            .set_email_submission()
            .account_id(&self.account_id)
            .create();

        submission
            .identity_id(sender.identity_id)
            .email_id(format!("#{email_create_id}"));
        let submission_create_id = creation_id(submission.create_id())?;

        let response = self
            .run_jmap_once(|| async { request.send().await.map_err(classify_jmap_error) })
            .await?;
        let (email_id, submitted) = split_send_responses(
            response.unwrap_method_responses(),
            &email_create_id,
            &submission_create_id,
        );
        let email_id = email_id?;

        if let Err(e) = submitted {
            return Err(
                match self.bulk_destroy(std::slice::from_ref(&email_id)).await {
                    Ok(_) => e,
                    Err(cleanup) => AppError::JmapRequest(format!(
                        "{e}; the unsent copy {email_id} could not be removed from Sent: {cleanup}"
                    )),
                },
            );
        }

        Ok(email_id)
    }

    /// Submit an existing draft via `EmailSubmission/set` and atomically move it
    /// from Drafts to Sent (removing `$draft`) via `onSuccessUpdateEmail`.
    pub async fn send_draft(
        &self,
        draft_id: &str,
        explicit_from: Option<&str>,
    ) -> Result<String, AppError> {
        let mut request = self.client.build();
        request
            .get_email()
            .account_id(&self.account_id)
            .ids([draft_id])
            .properties([
                email::Property::Id,
                email::Property::Keywords,
                email::Property::From,
            ]);
        let response = request
            .send_get_email()
            .await
            .map_err(|e| AppError::JmapRequest(e.to_string()))?;
        let email = response
            .list()
            .first()
            .ok_or_else(|| AppError::NotFound(format!("Draft {draft_id} not found")))?;

        if !email.keywords().contains(&"$draft") {
            return Err(AppError::Refused(format!(
                "Email {draft_id} is not a draft (missing $draft keyword); refusing to send"
            )));
        }

        let draft_from = email
            .from()
            .and_then(|addrs| addrs.first())
            .map(|a| a.email());
        let sender = if let Some(from) = explicit_from {
            let resolved = self.sender(from, true).await?;
            validate_send_draft_from(draft_from, resolved.address.email())?;
            resolved
        } else if let Some(df) = draft_from {
            self.sender(df, true).await?
        } else {
            let preferred = self.default_from().unwrap_or(self.username());
            self.sender(preferred, false).await?
        };

        let sent_id = self
            .resolve_special_mailbox("Sent")
            .await?
            .ok_or_else(|| AppError::NotFound("Sent mailbox not found".into()))?;

        let raw = self.raw()?;
        let args = json!({
            "accountId": raw.account_id(),
            "create": {
                "s0": {
                    "identityId": sender.identity_id,
                    "emailId": draft_id,
                }
            },
            "onSuccessUpdateEmail": {
                "#s0": {
                    "mailboxIds": { sent_id: true },
                    "keywords/$draft": null,
                    "keywords/$seen": true,
                }
            }
        });
        let mut set_resp: crate::jmap::raw::SetResponse = self
            .run_jmap_once(|| async {
                raw.call_as(&[JMAP_MAIL, JMAP_SUBMISSION], EMAIL_SUBMISSION_SET, args)
                    .await
            })
            .await?;
        let created = set_resp.created_one(EMAIL_SUBMISSION_SET, "s0")?;
        let submission_id = created
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        Ok(submission_id)
    }

    /// Fetch threading headers (`Message-ID`, `References`) and recipient
    /// addresses (`To`, `Cc`) of an email being replied to.
    pub async fn get_reply_headers(&self, email_id: &str) -> Result<ReplyHeaders, AppError> {
        let mut request = self.client.build();
        request
            .get_email()
            .account_id(&self.account_id)
            .ids([email_id])
            .properties([
                email::Property::MessageId,
                email::Property::References,
                email::Property::To,
                email::Property::Cc,
            ]);

        let response = request
            .send_get_email()
            .await
            .map_err(|e| AppError::JmapRequest(e.to_string()))?;

        let Some(email) = response.list().first() else {
            return Ok(ReplyHeaders::default());
        };

        let msg_id = email.message_id().and_then(|ids| ids.first()).cloned();
        let mut refs: Vec<String> = email.references().map(|r| r.to_vec()).unwrap_or_default();
        if let Some(ref mid) = msg_id
            && !refs.iter().any(|r| r == mid)
        {
            refs.push(mid.clone());
        }

        let mut recipients: Vec<String> = Vec::new();
        for addrs in [email.to(), email.cc()].into_iter().flatten() {
            for a in addrs {
                recipients.push(a.email().to_string());
            }
        }

        Ok(ReplyHeaders {
            in_reply_to: msg_id,
            references: refs,
            recipient_addresses: recipients,
        })
    }

    /// Get the Message-ID header of an email (for reply threading)
    pub async fn get_message_id(&self, email_id: &str) -> Result<Option<String>, AppError> {
        Ok(self.get_reply_headers(email_id).await?.in_reply_to)
    }

    pub async fn get_email(&self, email_id: &str) -> Result<EmailDetail, AppError> {
        self.get_email_with_options(email_id, &GetEmailOptions::default())
            .await
    }

    pub async fn get_email_with_options(
        &self,
        email_id: &str,
        opts: &GetEmailOptions,
    ) -> Result<EmailDetail, AppError> {
        let response = self
            .run_jmap(|| async {
                let mut request = self.client.build();
                request
                    .get_email()
                    .account_id(&self.account_id)
                    .ids([email_id])
                    .properties([
                        email::Property::Id,
                        email::Property::ThreadId,
                        email::Property::MessageId,
                        email::Property::InReplyTo,
                        email::Property::References,
                        email::Property::MailboxIds,
                        email::Property::Subject,
                        email::Property::From,
                        email::Property::To,
                        email::Property::Cc,
                        email::Property::Bcc,
                        email::Property::ReceivedAt,
                        email::Property::Keywords,
                        email::Property::BodyValues,
                        email::Property::TextBody,
                        email::Property::HtmlBody,
                        email::Property::Attachments,
                    ])
                    .arguments()
                    .fetch_all_body_values(true);
                request.send_get_email().await.map_err(classify_jmap_error)
            })
            .await?;
        let spam_headers = self.get_spam_headers(email_id).await;

        let email = response.list().first().ok_or_else(|| {
            tracing::debug!(email_id = %email_id, "Email not found");
            AppError::NotFound("Email not found".into())
        })?;

        let mut detail = email_to_detail_with_options(email, opts);
        apply_spam_headers(&mut detail, spam_headers);

        if opts.expand_attached_emails {
            let nested = self
                .expand_attached_email_parts(&detail.attachments, opts.include_inline_attachments)
                .await;
            detail.attachments.extend(nested);
        }

        if !opts.include_inline_attachments {
            detail.attachments.retain(|a| !a.is_inline);
        }

        let blob_ids: Vec<String> = detail
            .attachments
            .iter()
            .filter_map(|a| a.blob_id.clone())
            .collect();
        if !blob_ids.is_empty() {
            let digests = self.blob_digests_sha256(&blob_ids).await;
            for att in &mut detail.attachments {
                if let Some(ref bid) = att.blob_id
                    && let Some(hash) = digests.get(bid)
                {
                    att.sha256 = Some(hash.clone());
                }
            }
        }

        Ok(detail)
    }

    /// Best-effort SHA-256 lookup via RFC 9404 `Blob/get` (`digest:sha-256`).
    /// Returns an empty map if the server does not support the blob capability.
    pub(crate) async fn blob_digests_sha256(&self, blob_ids: &[String]) -> HashMap<String, String> {
        let Ok(raw) = self.raw() else {
            return HashMap::new();
        };
        let mut unique: Vec<&str> = Vec::new();
        for id in blob_ids {
            if !unique.contains(&id.as_str()) {
                unique.push(id.as_str());
            }
        }
        let mut out = HashMap::new();
        for chunk in unique.chunks(500) {
            let args = json!({
                "accountId": raw.account_id(),
                "ids": chunk,
                "properties": ["digest:sha-256"],
            });
            let Ok(resp) = raw.call(&[JMAP_BLOB], BLOB_GET, args).await else {
                break;
            };
            if let Some(list) = resp.get("list").and_then(Value::as_array) {
                for item in list {
                    let Some(id) = item.get("id").and_then(Value::as_str) else {
                        continue;
                    };
                    if let Some(raw_digest) = item.get("digest:sha-256").and_then(Value::as_str)
                        && let Some(hex) = normalize_sha256_digest(raw_digest)
                    {
                        out.insert(id.to_string(), hex);
                    }
                }
            }
        }
        out
    }

    /// Expand one level of `message/rfc822` attached emails via `Email/parse`.
    pub(crate) async fn expand_attached_email_parts(
        &self,
        attachments: &[AttachmentInfo],
        include_inline: bool,
    ) -> Vec<AttachmentInfo> {
        let rfc822_parts: Vec<(&str, String)> = attachments
            .iter()
            .filter(|a| {
                a.content_type
                    .as_deref()
                    .is_some_and(|ct| ct.eq_ignore_ascii_case("message/rfc822"))
            })
            .filter_map(|a| {
                let bid = a.blob_id.as_deref()?;
                let parent_ref = a.part_id.clone().unwrap_or_else(|| bid.to_string());
                Some((bid, parent_ref))
            })
            .collect();

        if rfc822_parts.is_empty() {
            return Vec::new();
        }
        let Ok(raw) = self.raw() else {
            return Vec::new();
        };
        let blob_ids: Vec<&str> = rfc822_parts.iter().map(|(bid, _)| *bid).collect();
        let args = json!({
            "accountId": raw.account_id(),
            "blobIds": blob_ids,
            "properties": ["attachments"],
        });
        let Ok(resp) = raw.call(&[JMAP_MAIL], EMAIL_PARSE, args).await else {
            return Vec::new();
        };
        let Some(parsed) = resp.get("parsed").and_then(Value::as_object) else {
            return Vec::new();
        };

        let mut nested = Vec::new();
        for (bid, parent_ref) in rfc822_parts {
            let Some(child_parts) = parsed
                .get(bid)
                .and_then(|e| e.get("attachments"))
                .and_then(Value::as_array)
            else {
                continue;
            };
            for part in child_parts {
                let disposition = part
                    .get("disposition")
                    .and_then(Value::as_str)
                    .map(str::to_string);
                let cid = part.get("cid").and_then(Value::as_str).map(str::to_string);
                let content_type = part.get("type").and_then(Value::as_str).map(str::to_string);
                let inline = is_inline_part(
                    disposition.as_deref(),
                    cid.as_deref(),
                    content_type.as_deref(),
                );
                if inline && !include_inline {
                    continue;
                }
                nested.push(AttachmentInfo {
                    name: part.get("name").and_then(Value::as_str).map(str::to_string),
                    content_type,
                    size: part.get("size").and_then(Value::as_u64).unwrap_or(0) as usize,
                    blob_id: part
                        .get("blobId")
                        .and_then(Value::as_str)
                        .map(str::to_string),
                    part_id: part
                        .get("partId")
                        .and_then(Value::as_str)
                        .map(str::to_string),
                    disposition,
                    cid,
                    is_inline: inline,
                    sha256: None,
                    parent_email_part_id: Some(parent_ref.clone()),
                });
            }
        }
        nested
    }

    /// The `X-Spam-*` headers of one email (see [`EmailDetail::spam_headers`]).
    pub async fn get_spam_headers(&self, email_id: &str) -> Result<Vec<SpamHeader>, AppError> {
        let raw = self.raw()?;
        let response = self
            .run_jmap(|| async {
                raw.call(
                    &[JMAP_MAIL],
                    EMAIL_GET,
                    headers_args(raw.account_id(), email_id),
                )
                .await
            })
            .await?;
        parse_spam_headers(response)
    }

    /// Download raw RFC 5322 email bytes by email ID (via blob download)
    pub async fn get_email_raw(&self, email_id: &str) -> Result<Vec<u8>, AppError> {
        // First get the blob ID for this email
        let mut request = self.client.build();
        request
            .get_email()
            .account_id(&self.account_id)
            .ids([email_id])
            .properties([email::Property::BlobId]);

        let response = request
            .send_get_email()
            .await
            .map_err(|e| AppError::JmapRequest(e.to_string()))?;

        let blob_id = response
            .list()
            .first()
            .and_then(|e| e.blob_id())
            .ok_or_else(|| AppError::NotFound(format!("Email {email_id} not found")))?
            .to_string();

        // Download the raw email via JMAP blob download
        self.client
            .download(&blob_id)
            .await
            .map_err(|e| AppError::JmapRequest(format!("Blob download failed: {e}")))
    }

    /// Prefer the standard role so localized or renamed folders work too.
    async fn resolve_special_mailbox(&self, role: &str) -> Result<Option<String>, AppError> {
        let mailboxes = self.list_mailboxes().await?;
        Ok(special_mailbox_id(&mailboxes, role).map(str::to_owned))
    }

    /// Fetch blob IDs for a batch of email IDs in a single Email/get call.
    /// Returns (email_id, blob_id) pairs in the order returned by the server.
    /// Emails that can't be resolved are silently omitted from the result.
    pub async fn get_email_blob_ids(
        &self,
        email_ids: &[String],
    ) -> Result<Vec<(String, String)>, AppError> {
        let mut request = self.client.build();
        request
            .get_email()
            .account_id(&self.account_id)
            .ids(email_ids.iter().map(String::as_str))
            .properties([email::Property::Id, email::Property::BlobId]);

        let response = request
            .send_get_email()
            .await
            .map_err(|e| AppError::JmapRequest(e.to_string()))?;

        Ok(response
            .list()
            .iter()
            .filter_map(|e| {
                let id = e.id()?.to_string();
                let blob = e.blob_id()?.to_string();
                Some((id, blob))
            })
            .collect())
    }

    /// Resolve a folder argument (name, role or mailbox ID) to a mailbox ID.
    ///
    /// Stalwart 1.2 rejects an `inMailbox` filter whose value is not a valid
    /// id with `invalidArguments`, so an unknown folder is reported here with
    /// the known names instead of being passed through as an id. For tools
    /// with the read scope; others use [`Self::resolve_folder_unlisted`].
    pub async fn resolve_folder(&self, folder: &str) -> Result<String, AppError> {
        folder_id(&self.list_mailboxes().await?, folder, true)
    }

    /// [`Self::resolve_folder`] for tools without the read scope: the error
    /// does not list the account's folders.
    pub async fn resolve_folder_unlisted(&self, folder: &str) -> Result<String, AppError> {
        folder_id(&self.list_mailboxes().await?, folder, false)
    }

    /// Resolve a mailbox by its JMAP role (e.g. "Inbox", "Junk", "Trash") to its ID
    pub async fn resolve_mailbox_by_role(&self, role: &str) -> Result<Option<String>, AppError> {
        let mailboxes = self.list_mailboxes().await?;
        Ok(mailboxes
            .into_iter()
            .find(|mb| mb.role.eq_ignore_ascii_case(role))
            .map(|mb| mb.id))
    }
}

/// The id of `folder`, or an error that names the known folders only when
/// `list_known` is set.
fn folder_id(
    mailboxes: &[MailboxInfo],
    folder: &str,
    list_known: bool,
) -> Result<String, AppError> {
    find_folder(mailboxes, folder).ok_or_else(|| AppError::UnknownFolder {
        folder: folder.to_string(),
        known: list_known.then(|| mailboxes.iter().map(|mb| mb.name.clone()).collect()),
    })
}

/// Match a folder argument against the mailboxes: exact id first, then the
/// name (case-insensitive), then the JMAP role ("Junk" finds "Junk Mail").
/// `role` is the `Debug` form of the role, "None" for mailboxes without one.
fn find_folder(mailboxes: &[MailboxInfo], folder: &str) -> Option<String> {
    let folder = folder.trim();
    mailboxes
        .iter()
        .find(|mb| mb.id == folder)
        .or_else(|| {
            mailboxes
                .iter()
                .find(|mb| mb.name.eq_ignore_ascii_case(folder))
        })
        .or_else(|| {
            mailboxes
                .iter()
                .find(|mb| mb.role != "None" && mb.role.eq_ignore_ascii_case(folder))
        })
        .map(|mb| mb.id.clone())
}

/// The `Email/query` filter for `search`: none, a single condition, or an AND.
fn build_search_filter(search: &SearchFilters<'_>) -> Option<Filter<email::query::Filter>> {
    let mut filters: Vec<email::query::Filter> = Vec::new();
    if let Some(text) = search.text {
        filters.push(email::query::Filter::text(text));
    }
    if let Some(body) = search.body {
        filters.push(email::query::Filter::body(body));
    }
    if let Some(from) = search.from {
        filters.push(email::query::Filter::from(from));
    }
    if let Some(to) = search.to {
        filters.push(email::query::Filter::to(to));
    }
    if let Some(cc) = search.cc {
        filters.push(email::query::Filter::cc(cc));
    }
    if let Some(bcc) = search.bcc {
        filters.push(email::query::Filter::bcc(bcc));
    }
    if let Some(subject) = search.subject {
        filters.push(email::query::Filter::subject(subject));
    }
    if let Some(mb_id) = search.mailbox_id {
        filters.push(email::query::Filter::in_mailbox(mb_id));
    }
    if let Some(ts) = search.after {
        filters.push(email::query::Filter::after(ts));
    }
    if let Some(ts) = search.before {
        filters.push(email::query::Filter::before(ts));
    }
    if let Some(true) = search.has_attachment {
        filters.push(email::query::Filter::has_attachment(true));
    }
    match filters.len() {
        0 => None,
        1 => filters.into_iter().next().map(Filter::from),
        _ => Some(Filter::and(filters)),
    }
}

/// Apply per-message and aggregate character budgets to hydrated messages.
/// Returns the number of messages whose `text_body` was truncated.
pub(crate) fn apply_body_budget(
    messages: &mut [HydratedMessage],
    max_body_chars: Option<usize>,
    max_total_chars: usize,
) -> usize {
    let mut remaining = max_total_chars;
    let mut truncated_count = 0usize;

    for msg in messages.iter_mut() {
        let Some(ref text) = msg.text_body else {
            continue;
        };
        let cap = match max_body_chars {
            Some(per_msg) => per_msg.min(remaining),
            None => remaining,
        };
        let (cut, truncated) = truncate_chars(text, cap);
        let used = cut.chars().count();
        remaining = remaining.saturating_sub(used);
        msg.text_body = Some(cut);
        msg.body_truncated = truncated;
        if truncated {
            truncated_count += 1;
        }
    }
    truncated_count
}

/// Highlighted excerpts of one search result; `<mark>` tags kept as returned.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Snippet {
    pub subject: Option<String>,
    pub preview: Option<String>,
}

/// A search result with its snippet (`None` when the server returned none).
#[derive(Debug, Serialize)]
pub struct SnippetEmail {
    #[serde(flatten)]
    pub email: EmailSummary,
    pub snippet: Option<Snippet>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub snippet_note: Option<String>,
}

/// Pair each email with the snippet of the same id, keeping the email order.
fn attach_snippets(
    emails: Vec<EmailSummary>,
    snippets: &[SearchSnippet],
    has_text_query: bool,
) -> Vec<SnippetEmail> {
    emails
        .into_iter()
        .map(|email| {
            let snippet = snippets
                .iter()
                .find(|s| s.email_id() == email.id)
                .map(|s| Snippet {
                    subject: s.subject().map(str::to_string),
                    preview: s.preview().map(str::to_string),
                });
            let snippet_note = if has_text_query
                && snippet
                    .as_ref()
                    .is_some_and(|s| s.subject.is_none() && s.preview.is_none())
            {
                Some("Matched outside subject/preview (likely inside an attachment)".to_string())
            } else {
                None
            };
            SnippetEmail {
                email,
                snippet,
                snippet_note,
            }
        })
        .collect()
}

pub(crate) fn email_to_summary(e: &email::Email) -> EmailSummary {
    let keywords = e.keywords();
    let mut mailbox_ids: Vec<String> = e.mailbox_ids().into_iter().map(str::to_string).collect();
    mailbox_ids.sort();
    EmailSummary {
        id: e.id().unwrap_or_default().to_string(),
        thread_id: e.thread_id().map(str::to_string),
        subject: e.subject().map(|s| s.to_string()),
        from: extract_addresses(e.from()),
        to: extract_addresses(e.to()),
        cc: extract_addresses(e.cc()),
        received_at: e.received_at(),
        is_unread: !keywords.contains(&"$seen"),
        is_flagged: keywords.contains(&"$flagged"),
        has_attachment: e.has_attachment(),
        mailbox_ids,
        preview: e.preview().map(|s| s.to_string()),
    }
}

pub(crate) fn extract_attachments(e: &email::Email) -> Vec<AttachmentInfo> {
    e.attachments()
        .unwrap_or_default()
        .iter()
        .map(|part| {
            let disposition = part.content_disposition().map(str::to_string);
            let cid = part.content_id().map(str::to_string);
            let content_type = part.content_type().map(str::to_string);
            let is_inline = is_inline_part(
                disposition.as_deref(),
                cid.as_deref(),
                content_type.as_deref(),
            );
            AttachmentInfo {
                name: part.name().map(str::to_string),
                content_type,
                size: part.size(),
                blob_id: part.blob_id().map(str::to_string),
                part_id: part.part_id().map(str::to_string),
                disposition,
                cid,
                is_inline,
                sha256: None,
                parent_email_part_id: None,
            }
        })
        .collect()
}

pub(crate) fn extract_clean_text_body(e: &email::Email) -> (Option<String>, Option<String>) {
    let raw_html = e
        .html_body()
        .and_then(|parts| parts.first())
        .and_then(|part| part.part_id())
        .and_then(|id| e.body_value(id))
        .map(|bv| bv.value().to_string());

    let text_part = e.text_body().and_then(|parts| parts.first());
    let text_body = match text_part {
        Some(part) => part.part_id().and_then(|id| e.body_value(id)).map(|bv| {
            let raw = bv.value();
            if part
                .content_type()
                .is_some_and(|ct| ct.eq_ignore_ascii_case("text/html"))
            {
                html_to_text(raw)
            } else {
                raw.to_string()
            }
        }),
        None => raw_html.as_deref().map(html_to_text),
    };

    (text_body, raw_html)
}

fn email_to_detail_with_options(e: &email::Email, opts: &GetEmailOptions) -> EmailDetail {
    let keywords = e.keywords();
    let mut mailbox_ids: Vec<String> = e.mailbox_ids().into_iter().map(str::to_string).collect();
    mailbox_ids.sort();

    let (mut text_body, raw_html) = extract_clean_text_body(e);
    let mut body_truncated = false;
    if let (Some(max_chars), Some(text)) = (opts.max_body_chars, text_body.as_deref()) {
        let (cut, truncated) = truncate_chars(text, max_chars);
        text_body = Some(cut);
        body_truncated = truncated;
    }

    let html_body = if opts.include_html { raw_html } else { None };
    let attachments = extract_attachments(e);

    EmailDetail {
        id: e.id().unwrap_or_default().to_string(),
        thread_id: e.thread_id().map(str::to_string),
        message_id: e.message_id().and_then(|ids| ids.first()).cloned(),
        in_reply_to: e
            .in_reply_to()
            .map(|ids| ids.iter().map(ToString::to_string).collect())
            .unwrap_or_default(),
        references: e
            .references()
            .map(|ids| ids.iter().map(ToString::to_string).collect())
            .unwrap_or_default(),
        mailbox_ids,
        subject: e.subject().map(|s| s.to_string()),
        from: extract_addresses(e.from()),
        to: extract_addresses(e.to()),
        cc: extract_addresses(e.cc()),
        bcc: extract_addresses(e.bcc()),
        received_at: e.received_at(),
        is_unread: !keywords.contains(&"$seen"),
        is_flagged: keywords.contains(&"$flagged"),
        text_body,
        html_body,
        body_truncated,
        attachments,
        spam_headers: Vec::new(),
        spam_headers_error: None,
    }
}

/// Fill in the spam headers. They come from a second request, so failing to
/// read them is logged and reported in the detail, never fatal for the message.
/// Only a server refusal is reported with its reason; other errors can carry
/// the internal JMAP URL, so their detail stays in the log.
fn apply_spam_headers(detail: &mut EmailDetail, headers: Result<Vec<SpamHeader>, AppError>) {
    match headers {
        Ok(headers) => detail.spam_headers = headers,
        Err(e) => {
            tracing::warn!(email_id = %detail.id, error = %e, "Could not read spam headers");
            detail.spam_headers = Vec::new();
            detail.spam_headers_error = Some(match e {
                AppError::Rejected(_) => e.to_string(),
                _ => "Upstream request failed".to_string(),
            });
        }
    }
}

fn extract_addresses(addrs: Option<&[email::EmailAddress]>) -> Vec<String> {
    addrs
        .unwrap_or_default()
        .iter()
        .map(|a| match a.name() {
            Some(name) => format!("{name} <{}>", a.email()),
            None => a.email().to_string(),
        })
        .collect()
}

fn special_mailbox_id<'a>(mailboxes: &'a [MailboxInfo], role: &str) -> Option<&'a str> {
    mailboxes
        .iter()
        .find(|mb| mb.role.eq_ignore_ascii_case(role))
        .or_else(|| {
            mailboxes
                .iter()
                .find(|mb| mb.name.eq_ignore_ascii_case(role))
        })
        .map(|mb| mb.id.as_str())
}

fn creation_id(create_id: Option<String>) -> Result<String, AppError> {
    create_id.ok_or_else(|| AppError::JmapRequest("create request has no creation id".into()))
}

fn set_error(e: jmap_client::Error) -> AppError {
    AppError::JmapRequest(e.to_string())
}

/// Server-assigned id of an email created under `create_id`. The keys of the
/// `created` map are the client's creation ids (`c0`), not email ids.
fn created_email_id(response: &mut EmailSetResponse, create_id: &str) -> Result<String, AppError> {
    let id = response.created(create_id).map_err(set_error)?.take_id();
    non_empty_id(id, "Email/set")
}

/// Server-assigned id of an email submission created under `create_id`.
fn created_submission_id(
    response: &mut EmailSubmissionSetResponse,
    create_id: &str,
) -> Result<String, AppError> {
    let id = response.created(create_id).map_err(set_error)?.take_id();
    non_empty_id(id, "EmailSubmission/set")
}

/// A sending identity from `Identity/get`, reduced to what `send_email` needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SendingIdentity<'a> {
    id: &'a str,
    email: &'a str,
    name: Option<&'a str>,
}

impl SendingIdentity<'_> {
    /// The From address: the identity's email, with its display name if set.
    fn sender_address(&self) -> email::EmailAddress {
        match self.name.filter(|n| !n.trim().is_empty()) {
            Some(name) => (name, self.email).into(),
            None => self.email.into(),
        }
    }
}

/// The identity whose email matches `preferred` (case-insensitive), else the
/// first one. `preferred` is often a login name, which matches no identity.
fn pick_identity<'a>(
    identities: &[SendingIdentity<'a>],
    preferred: &str,
) -> Option<SendingIdentity<'a>> {
    identities
        .iter()
        .find(|i| i.email.eq_ignore_ascii_case(preferred))
        .or_else(|| identities.first())
        .copied()
}

/// Who a draft or a sent email comes from.
#[derive(Debug)]
struct Sender {
    identity_id: String,
    address: email::EmailAddress,
}

fn validate_send_draft_from(draft_from: Option<&str>, resolved_from: &str) -> Result<(), AppError> {
    if let Some(df) = draft_from
        && !df.eq_ignore_ascii_case(resolved_from)
    {
        return Err(AppError::Refused(format!(
            "Draft From header ({df}) does not match requested 'from' ({resolved_from}); update the draft with mail_update_draft first"
        )));
    }
    Ok(())
}

fn bare_addresses(addrs: Option<&[email::EmailAddress]>) -> Vec<String> {
    addrs
        .unwrap_or_default()
        .iter()
        .map(|a| a.email().to_string())
        .collect()
}

fn merge_draft_html_body(
    existing_html: Option<String>,
    body_replaced: bool,
    patch_html: Option<&str>,
) -> Option<String> {
    match patch_html {
        Some("") => None,
        Some(html) => Some(html.to_string()),
        None if body_replaced => None,
        None => existing_html,
    }
}

fn merge_draft_attachments(
    existing: Vec<ComposeAttachment>,
    remove: &[String],
    clear: bool,
    added: &[ComposeAttachment],
) -> Result<Vec<ComposeAttachment>, AppError> {
    let mut kept = if clear {
        Vec::new()
    } else if !remove.is_empty() {
        for target in remove {
            let found = existing
                .iter()
                .any(|att| att.blob_id == *target || att.name.eq_ignore_ascii_case(target));
            if !found {
                return Err(AppError::NotFound(format!(
                    "Attachment '{target}' not found on draft"
                )));
            }
        }
        existing
            .into_iter()
            .filter(|att| {
                !remove
                    .iter()
                    .any(|target| att.blob_id == *target || att.name.eq_ignore_ascii_case(target))
            })
            .collect()
    } else {
        existing
    };

    kept.extend(added.iter().cloned());
    Ok(kept)
}

fn compose_attachment_to_part(att: &ComposeAttachment) -> email::EmailBodyPart<jmap_client::Get> {
    if att.disposition.is_some() {
        let mut obj = serde_json::Map::new();
        obj.insert(
            "blobId".into(),
            serde_json::Value::String(att.blob_id.clone()),
        );
        obj.insert("name".into(), serde_json::Value::String(att.name.clone()));
        obj.insert(
            "type".into(),
            serde_json::Value::String(att.content_type.clone()),
        );
        if let Some(ref disp) = att.disposition {
            obj.insert(
                "disposition".into(),
                serde_json::Value::String(disp.clone()),
            );
        }
        if let Some(ref cid) = att.cid {
            obj.insert("cid".into(), serde_json::Value::String(cid.clone()));
        }
        if let Ok(part) = serde_json::from_value::<email::EmailBodyPart<jmap_client::Get>>(
            serde_json::Value::Object(obj),
        ) {
            return part;
        }
    }
    let mut part = email::EmailBodyPart::new()
        .blob_id(att.blob_id.as_str())
        .name(att.name.as_str())
        .content_type(att.content_type.as_str());
    if let Some(cid) = att.cid.as_deref() {
        part = part.content_id(cid);
    }
    part.into()
}

fn fill_email_fields(
    email: &mut email::Email<jmap_client::Set>,
    mailbox_ids: &[&str],
    keywords: &[&str],
    from: email::EmailAddress,
    compose: &ComposeEmail<'_>,
) {
    email
        .mailbox_ids(mailbox_ids.iter().copied())
        .keywords(keywords.iter().copied())
        .from([from])
        .to(compose.to.iter().map(|a| a.as_str()))
        .subject(compose.subject)
        .body_value("1".to_string(), compose.body)
        .text_body(email::EmailBodyPart::new().part_id("1"));

    if let Some(html) = compose.html_body {
        email.body_value("2".to_string(), html).html_body(
            email::EmailBodyPart::new()
                .part_id("2")
                .content_type("text/html"),
        );
    }
    if !compose.cc.is_empty() {
        email.cc(compose.cc.iter().map(|a| a.as_str()));
    }
    if !compose.bcc.is_empty() {
        email.bcc(compose.bcc.iter().map(|a| a.as_str()));
    }
    for att in compose.attachments {
        email.attachment(compose_attachment_to_part(att));
    }
    if let Some(irt) = compose.in_reply_to {
        email.in_reply_to([irt]);
    }
    if !compose.references.is_empty() {
        email.references(compose.references.iter().map(String::as_str));
    }
}

fn sending_identities(identities: &[Identity]) -> Vec<SendingIdentity<'_>> {
    identities
        .iter()
        .filter_map(|i| {
            Some(SendingIdentity {
                id: i.id()?,
                email: i.email()?,
                name: i.name(),
            })
        })
        .collect()
}

/// Resolve an explicit `from` (email or identity id). Fails loudly with the
/// known identity emails when nothing matches so callers never silently send
/// from the wrong address.
fn sender_from_explicit(identities: &[Identity], requested: &str) -> Result<Sender, AppError> {
    let trimmed = requested.trim();
    let available = sending_identities(identities);
    let matched = available
        .iter()
        .find(|i| i.email.eq_ignore_ascii_case(trimmed) || i.id == trimmed)
        .copied();
    match matched {
        Some(identity) => Ok(Sender {
            identity_id: identity.id.to_string(),
            address: identity.sender_address(),
        }),
        None => {
            let known: Vec<&str> = available.iter().map(|i| i.email).collect();
            Err(AppError::Refused(format!(
                "Sending identity '{trimmed}' not found. Available identities: {}",
                if known.is_empty() {
                    "(none)".to_string()
                } else {
                    known.join(", ")
                }
            )))
        }
    }
}

/// The sender for `preferred` from an `Identity/get` list (see `pick_identity`).
/// Identities without an id or email are skipped.
fn sender_from(identities: &[Identity], preferred: &str) -> Result<Sender, AppError> {
    let identities = sending_identities(identities);
    let identity = pick_identity(&identities, preferred)
        .ok_or_else(|| AppError::JmapRequest("No identity found for sending".into()))?;
    Ok(Sender {
        identity_id: identity.id.to_string(),
        address: identity.sender_address(),
    })
}

/// Split the `[Email/set, EmailSubmission/set]` responses of a send into the
/// created email id and the created submission id.
fn split_send_responses(
    responses: Vec<TaggedMethodResponse>,
    email_create_id: &str,
    submission_create_id: &str,
) -> (Result<String, AppError>, Result<String, AppError>) {
    let mut responses = responses.into_iter();
    let email_id = responses
        .next()
        .ok_or_else(|| AppError::JmapRequest("Email/set returned no response".into()))
        .and_then(|r| r.unwrap_set_email().map_err(set_error))
        .and_then(|mut r| created_email_id(&mut r, email_create_id));
    let submitted = responses
        .next()
        .ok_or_else(|| AppError::JmapRequest("EmailSubmission/set returned no response".into()))
        .and_then(|r| r.unwrap_set_email_submission().map_err(set_error))
        .and_then(|mut r| created_submission_id(&mut r, submission_create_id));
    (email_id, submitted)
}

fn non_empty_id(id: String, method: &str) -> Result<String, AppError> {
    if id.is_empty() {
        Err(AppError::JmapRequest(format!(
            "{method} created the object but returned no id"
        )))
    } else {
        Ok(id)
    }
}

/// Fail when the server rejected the update of `id` (`notUpdated`).
fn updated_one(response: &mut EmailSetResponse, id: &str) -> Result<(), AppError> {
    response.updated(id).map(|_| ()).map_err(set_error)
}

/// Number of emails updated; an error when none were and the server reported why.
fn updated_count(response: &EmailSetResponse) -> Result<usize, AppError> {
    let count = response.updated_ids().map_or(0, Iterator::count);
    if count == 0 {
        response.unwrap_update_errors().map_err(set_error)?;
    }
    Ok(count)
}

/// Number of emails destroyed; an error when none were and the server reported why.
fn destroyed_count(response: &mut EmailSetResponse) -> Result<usize, AppError> {
    let count = response.destroyed_ids().map_or(0, Iterator::count);
    if count == 0 {
        let rejected = response
            .not_destroyed_ids()
            .and_then(|mut ids| ids.next().cloned());
        if let Some(id) = rejected {
            response.destroyed(&id).map_err(|e| {
                AppError::JmapRequest(format!("Email/set destroy of {id} failed: {e}"))
            })?;
        }
    }
    Ok(count)
}

#[cfg(test)]
mod set_response_tests {
    use super::*;

    fn email_set(json: &str) -> EmailSetResponse {
        serde_json::from_str(json).expect("valid Email/set response")
    }

    #[test]
    fn created_email_id_is_the_server_id_not_the_creation_id() {
        let mut response = email_set(
            r#"{"accountId":"a","newState":"s1",
                "created":{"c0":{"id":"oueaaadvb","blobId":"b1","threadId":"t1","size":120}}}"#,
        );
        assert_eq!(
            created_email_id(&mut response, "c0").expect("created"),
            "oueaaadvb"
        );
    }

    #[test]
    fn created_email_id_reports_not_created() {
        let mut response = email_set(
            r#"{"accountId":"a","newState":"s1","created":null,
                "notCreated":{"c0":{"type":"invalidProperties","description":"bad from"}}}"#,
        );
        let err = created_email_id(&mut response, "c0").expect_err("not created");
        assert!(err.to_string().contains("bad from"), "{err}");
    }

    #[test]
    fn created_email_id_rejects_missing_id() {
        let mut response = email_set(r#"{"accountId":"a","newState":"s1","created":{"c0":{}}}"#);
        assert!(created_email_id(&mut response, "c0").is_err());
    }

    #[test]
    fn created_submission_id_is_the_server_id() {
        let mut response: EmailSubmissionSetResponse = serde_json::from_str(
            r#"{"accountId":"a","newState":"s1","created":{"c0":{"id":"sub-7"}}}"#,
        )
        .expect("valid EmailSubmission/set response");
        assert_eq!(
            created_submission_id(&mut response, "c0").expect("created"),
            "sub-7"
        );
    }

    fn send_responses(json: &str) -> Vec<TaggedMethodResponse> {
        serde_json::from_str::<jmap_client::core::response::Response<TaggedMethodResponse>>(json)
            .expect("valid JMAP response")
            .unwrap_method_responses()
    }

    const SENT: &str = r#"{"sessionState":"x","methodResponses":[
        ["Email/set",{"accountId":"a","newState":"s1",
            "created":{"c0":{"id":"m42","blobId":"b1","threadId":"t1","size":120}}},"s0"],
        ["EmailSubmission/set",{"accountId":"a","newState":"s2",
            "created":{"c0":{"id":"sub-7"}}},"s1"]]}"#;

    #[test]
    fn send_returns_the_email_id_not_the_submission_id() {
        let (email_id, submitted) = split_send_responses(send_responses(SENT), "c0", "c0");
        assert_eq!(email_id.expect("email"), "m42");
        assert_eq!(submitted.expect("submission"), "sub-7");
    }

    #[test]
    fn send_surfaces_a_rejected_submission() {
        let json = r#"{"sessionState":"x","methodResponses":[
            ["Email/set",{"accountId":"a","newState":"s1",
                "created":{"c0":{"id":"m42","blobId":"b1","threadId":"t1","size":120}}},"s0"],
            ["EmailSubmission/set",{"accountId":"a","newState":"s2","created":null,
                "notCreated":{"c0":{"type":"forbidden","description":"sender mismatch"}}},"s1"]]}"#;
        let (email_id, submitted) = split_send_responses(send_responses(json), "c0", "c0");
        assert_eq!(email_id.expect("email"), "m42");
        let err = submitted.expect_err("rejected");
        assert!(err.to_string().contains("sender mismatch"), "{err}");
    }

    #[test]
    fn send_surfaces_a_rejected_email_and_missing_responses() {
        let json = r#"{"sessionState":"x","methodResponses":[
            ["Email/set",{"accountId":"a","newState":"s1","created":null,
                "notCreated":{"c0":{"type":"invalidProperties","description":"bad from"}}},"s0"],
            ["error",{"type":"invalidArguments","description":"unresolved #c0"},"s1"]]}"#;
        let (email_id, submitted) = split_send_responses(send_responses(json), "c0", "c0");
        assert!(
            email_id
                .expect_err("rejected")
                .to_string()
                .contains("bad from")
        );
        assert!(submitted.is_err());

        let (email_id, submitted) = split_send_responses(Vec::new(), "c0", "c0");
        assert!(email_id.is_err() && submitted.is_err());
    }

    const ALICE: SendingIdentity<'static> = SendingIdentity {
        id: "i1",
        email: "alice@example.com",
        name: Some("Alice"),
    };
    const SALES: SendingIdentity<'static> = SendingIdentity {
        id: "i2",
        email: "sales@example.com",
        name: Some(" "),
    };

    #[test]
    fn identity_matches_the_preferred_address_else_the_first() {
        let ids = [ALICE, SALES];
        assert_eq!(pick_identity(&ids, "Sales@Example.com"), Some(SALES));
        // A plain login name matches no identity: fall back to the first.
        assert_eq!(pick_identity(&ids, "alice"), Some(ALICE));
        assert_eq!(pick_identity(&[], "alice"), None);
    }

    #[test]
    fn sender_address_is_the_identity_email() {
        let json = |a: email::EmailAddress| serde_json::to_value(a).expect("serializable");
        assert_eq!(
            json(ALICE.sender_address()),
            serde_json::json!({"name": "Alice", "email": "alice@example.com"})
        );
        assert_eq!(
            json(SALES.sender_address())["email"],
            serde_json::json!("sales@example.com")
        );
        assert!(json(SALES.sender_address())["name"].is_null());
    }

    #[test]
    fn sender_from_identity_get_uses_the_identity_address() {
        let identities: Vec<Identity> = serde_json::from_str(
            r#"[{"id":"i0","name":"No email"},
                {"id":"i1","name":"Alice","email":"alice@example.com"},
                {"id":"i2","name":"","email":"sales@example.com"}]"#,
        )
        .expect("valid Identity/get list");
        let json = |a: email::EmailAddress| serde_json::to_value(a).expect("serializable");

        // A plain login name: the first identity with an email, never the login.
        let sender = sender_from(&identities, "alice").expect("sender");
        assert_eq!(sender.identity_id, "i1");
        assert_eq!(
            json(sender.address),
            serde_json::json!({"name": "Alice", "email": "alice@example.com"})
        );

        let sender = sender_from(&identities, "SALES@example.com").expect("sender");
        assert_eq!(sender.identity_id, "i2");
        assert_eq!(
            json(sender.address)["email"],
            serde_json::json!("sales@example.com")
        );

        assert!(sender_from(&[], "alice").is_err());
    }

    #[test]
    fn explicit_sender_fails_loudly_on_unknown_identity() {
        let identities: Vec<Identity> = serde_json::from_str(
            r#"[{"id":"i1","name":"Nat Test","email":"nat@mailtest.binadasar.com"},
                {"id":"i2","name":"Nathaniel Soon","email":"nat@mapsww-asia.com"}]"#,
        )
        .expect("identities");

        let by_email = sender_from_explicit(&identities, "NAT@MAPSWW-ASIA.COM").expect("by email");
        assert_eq!(by_email.identity_id, "i2");

        let by_id = sender_from_explicit(&identities, "i1").expect("by id");
        assert_eq!(by_id.identity_id, "i1");

        let err = sender_from_explicit(&identities, "wrong@example.com").expect_err("unknown");
        let msg = err.to_string();
        assert!(msg.contains("nat@mapsww-asia.com"), "{msg}");
        assert!(msg.contains("nat@mailtest.binadasar.com"), "{msg}");
    }

    #[test]
    fn creation_id_is_required() {
        assert_eq!(creation_id(Some("c0".into())).expect("id"), "c0");
        assert!(creation_id(None).is_err());
    }

    const REJECTED: &str = r#"{"accountId":"a","newState":"s1",
        "notUpdated":{"m1":{"type":"notFound"}},
        "notDestroyed":{"m1":{"type":"notFound","description":"no such email"}}}"#;

    const ACCEPTED: &str = r#"{"accountId":"a","newState":"s1",
        "updated":{"m1":null,"m2":null},"destroyed":["m3"]}"#;

    #[test]
    fn update_and_destroy_surface_server_rejections() {
        assert!(updated_one(&mut email_set(REJECTED), "m1").is_err());
        assert!(updated_count(&email_set(REJECTED)).is_err());
        let err = destroyed_count(&mut email_set(REJECTED)).expect_err("rejected");
        assert!(err.to_string().contains("m1"), "{err}");
    }

    #[test]
    fn update_and_destroy_count_what_the_server_accepted() {
        assert!(updated_one(&mut email_set(ACCEPTED), "m1").is_ok());
        assert_eq!(updated_count(&email_set(ACCEPTED)).expect("count"), 2);
        assert_eq!(destroyed_count(&mut email_set(ACCEPTED)).expect("count"), 1);
    }
}

#[cfg(test)]
mod snippet_tests {
    use super::*;
    use serde_json::json;

    fn summary(id: &str) -> EmailSummary {
        EmailSummary {
            id: id.into(),
            thread_id: Some("t1".into()),
            subject: Some("Plans".into()),
            from: vec![],
            to: vec![],
            cc: vec![],
            received_at: Some(1_700_000_000),
            is_unread: true,
            is_flagged: false,
            has_attachment: false,
            mailbox_ids: vec!["mb1".into()],
            preview: Some("Lunch plans".into()),
        }
    }

    fn snippets() -> Vec<SearchSnippet> {
        serde_json::from_value(json!([
            {"emailId": "m1", "subject": "<mark>Plans</mark>", "preview": "Lunch <mark>plans</mark>"},
            {"emailId": "m3", "subject": null, "preview": null}
        ]))
        .expect("snippets")
    }

    #[test]
    fn snippets_attach_by_email_id_and_keep_marks() {
        let out = attach_snippets(
            vec![summary("m1"), summary("m2"), summary("m3")],
            &snippets(),
            true,
        );
        assert_eq!(
            out[0].snippet,
            Some(Snippet {
                subject: Some("<mark>Plans</mark>".into()),
                preview: Some("Lunch <mark>plans</mark>".into()),
            })
        );
        assert!(out[0].snippet_note.is_none());
        assert_eq!(out[1].snippet, None, "no snippet returned for m2");
        assert!(out[1].snippet_note.is_none());
        assert_eq!(
            out[2].snippet,
            Some(Snippet {
                subject: None,
                preview: None
            })
        );
        assert!(
            out[2]
                .snippet_note
                .as_deref()
                .is_some_and(|n| n.contains("attachment"))
        );
        let ids: Vec<&str> = out.iter().map(|e| e.email.id.as_str()).collect();
        assert_eq!(ids, ["m1", "m2", "m3"]);
    }

    #[test]
    fn snippet_result_flattens_the_summary() {
        let out = attach_snippets(vec![summary("m1")], &snippets(), true);
        let value = serde_json::to_value(&out).expect("json");
        assert_eq!(value[0]["id"], "m1");
        assert_eq!(value[0]["subject"], "Plans");
        assert_eq!(value[0]["snippet"]["preview"], "Lunch <mark>plans</mark>");
    }

    #[test]
    fn summary_output_without_snippets_is_unchanged() {
        let value = serde_json::to_value(summary("m1")).expect("json");
        assert!(value.get("snippet").is_none());
        assert_eq!(value.as_object().map(|o| o.len()), Some(12));
    }

    #[test]
    fn filter_shapes() {
        let none = SearchFilters::default();
        assert!(build_search_filter(&none).is_none());
        let one = SearchFilters {
            text: Some("plans"),
            ..Default::default()
        };
        assert_eq!(
            serde_json::to_value(build_search_filter(&one)).expect("json"),
            json!({"text": "plans"})
        );
    }
}

#[cfg(test)]
mod spam_header_tests {
    use super::*;

    #[test]
    fn headers_request_asks_for_the_raw_header_list() {
        assert_eq!(
            headers_args("a1", "m1"),
            json!({"accountId": "a1", "ids": ["m1"], "properties": ["id", "headers"]})
        );
    }

    #[test]
    fn only_spam_headers_are_kept_in_order_and_unfolded() {
        // Header shapes from Stalwart 1.2.4 (crates/spam-filter/src/analysis/score.rs,
        // crates/email/src/message/ingest.rs).
        let response = json!({"accountId": "a1", "state": "s1", "list": [{"id": "m1", "headers": [
            {"name": "X-Spam-Status", "value": " Yes"},
            {"name": "Received", "value": " from mx.example.com"},
            {"name": "X-Spam-Result", "value": " DMARC_POLICY_REJECT (5.00),\r\n\tRCVD_IN_DNSBL (3.10)"},
            {"name": "x-spam-score", "value": " spam, score=8.10"},
            {"name": "X-Spammy", "value": " not a spam header"},
            {"name": "Subject", "value": " hello"}
        ]}], "notFound": []});
        let headers = parse_spam_headers(response).expect("headers");
        assert_eq!(
            headers,
            vec![
                SpamHeader {
                    name: "X-Spam-Status".into(),
                    value: "Yes".into()
                },
                SpamHeader {
                    name: "X-Spam-Result".into(),
                    value: "DMARC_POLICY_REJECT (5.00), RCVD_IN_DNSBL (3.10)".into()
                },
                SpamHeader {
                    name: "x-spam-score".into(),
                    value: "spam, score=8.10".into()
                },
            ]
        );
    }

    fn bare_detail() -> EmailDetail {
        EmailDetail {
            id: "m1".into(),
            thread_id: None,
            message_id: None,
            in_reply_to: Vec::new(),
            references: Vec::new(),
            mailbox_ids: Vec::new(),
            subject: None,
            from: Vec::new(),
            to: Vec::new(),
            cc: Vec::new(),
            bcc: Vec::new(),
            received_at: None,
            is_unread: false,
            is_flagged: false,
            text_body: None,
            html_body: None,
            body_truncated: false,
            attachments: Vec::new(),
            spam_headers: Vec::new(),
            spam_headers_error: None,
        }
    }

    #[test]
    fn spam_header_failure_does_not_fail_the_message() {
        let mut detail = bare_detail();
        apply_spam_headers(
            &mut detail,
            Err(AppError::JmapRequest(
                "Email/get request failed: timeout for url (http://10.0.0.1:8080/jmap)".into(),
            )),
        );
        assert!(detail.spam_headers.is_empty());
        assert_eq!(
            detail.spam_headers_error.as_deref(),
            Some("Upstream request failed")
        );
        let out = serde_json::to_value(&detail).expect("json");
        assert!(out.get("spam_headers_error").is_some(), "{out}");

        let mut refused = bare_detail();
        apply_spam_headers(
            &mut refused,
            Err(AppError::Rejected("Email/get: forbidden".into())),
        );
        let error = refused.spam_headers_error.as_deref().expect("error");
        assert!(error.contains("Email/get: forbidden"), "{error}");

        let mut ok = bare_detail();
        let header = SpamHeader {
            name: "X-Spam-Status".into(),
            value: "No".into(),
        };
        apply_spam_headers(&mut ok, Ok(vec![header.clone()]));
        assert_eq!(ok.spam_headers, vec![header]);
        let out = serde_json::to_value(&ok).expect("json");
        assert!(out.get("spam_headers_error").is_none(), "{out}");
    }

    #[test]
    fn missing_email_or_headers_yield_none() {
        let empty = json!({"accountId": "a1", "list": [], "notFound": ["m1"]});
        assert!(parse_spam_headers(empty).expect("empty").is_empty());
        let no_headers = json!({"accountId": "a1", "list": [{"id": "m1"}]});
        assert!(parse_spam_headers(no_headers).expect("none").is_empty());
    }

    #[test]
    fn spam_headers_are_capped_in_count_and_size() {
        let many: Vec<Value> = (0..40)
            .map(|i| json!({"name": "X-Spam-Status", "value": format!("{i}")}))
            .collect();
        let response = json!({"list": [{"id": "m1", "headers": many}]});
        assert_eq!(
            parse_spam_headers(response).expect("many").len(),
            MAX_SPAM_HEADERS
        );

        let long = unfold(&"é".repeat(MAX_SPAM_HEADER_BYTES));
        assert!(long.len() <= MAX_SPAM_HEADER_BYTES);
        assert!(long.len() > MAX_SPAM_HEADER_BYTES - 2);
    }

    #[test]
    fn spam_header_names_are_capped() {
        let name = format!("X-Spam-{}", "é".repeat(MAX_SPAM_HEADER_NAME_BYTES));
        let response = json!({"list": [{"id": "m1", "headers": [{"name": name, "value": "1"}]}]});
        let headers = parse_spam_headers(response).expect("headers");
        assert_eq!(headers.len(), 1);
        assert!(headers[0].name.starts_with("X-Spam-"));
        assert!(headers[0].name.len() <= MAX_SPAM_HEADER_NAME_BYTES);
        assert!(headers[0].name.len() > MAX_SPAM_HEADER_NAME_BYTES - 2);
    }
}

#[cfg(test)]
mod special_mailbox_tests {
    use super::*;

    fn mailbox(id: &str, name: &str, role: &str) -> MailboxInfo {
        MailboxInfo {
            id: id.into(),
            name: name.into(),
            role: role.into(),
            total_emails: 0,
            unread_emails: 0,
            parent_id: None,
        }
    }

    #[test]
    fn folder_matches_id_then_name_then_role() {
        let mailboxes = vec![
            mailbox("a", "Inbox", "Inbox"),
            mailbox("c", "Junk Mail", "Junk"),
            mailbox("d", "Archive", "None"),
        ];
        assert_eq!(find_folder(&mailboxes, "c").as_deref(), Some("c"));
        assert_eq!(find_folder(&mailboxes, "junk mail").as_deref(), Some("c"));
        // Stalwart names the junk folder "Junk Mail"; "Junk" must find it by role.
        assert_eq!(find_folder(&mailboxes, "Junk").as_deref(), Some("c"));
        assert_eq!(find_folder(&mailboxes, " INBOX ").as_deref(), Some("a"));
        // No role is not a role.
        assert_eq!(find_folder(&mailboxes, "None"), None);
        // Unknown names are not passed through as ids.
        assert_eq!(find_folder(&mailboxes, "Spam"), None);

        let named = vec![mailbox("x", "Junk", "None"), mailbox("y", "Spam", "Junk")];
        assert_eq!(find_folder(&named, "junk").as_deref(), Some("x"));
    }

    #[test]
    fn unknown_folder_lists_known_folders_only_when_asked() {
        let mailboxes = [
            mailbox("a", "Inbox", "Inbox"),
            mailbox("p", "Private", "None"),
        ];
        assert_eq!(folder_id(&mailboxes, "inbox", false).expect("known"), "a");

        let message = |list_known| {
            let err = folder_id(&mailboxes, "Spam", list_known).expect_err("unknown");
            rmcp::ErrorData::from(err).message.to_string()
        };
        assert_eq!(message(false), "Unknown folder 'Spam'");
        assert_eq!(
            message(true),
            "Unknown folder 'Spam'. Known folders: Inbox, Private"
        );
    }

    #[test]
    fn role_precedes_name_for_drafts_and_sent() {
        for role in ["Drafts", "Sent"] {
            let mailboxes = vec![
                mailbox("name", role, "None"),
                mailbox("role", "Localized folder", &role.to_lowercase()),
            ];
            assert_eq!(special_mailbox_id(&mailboxes, role), Some("role"));
            assert_eq!(
                special_mailbox_id(&mailboxes[..1], &role.to_lowercase()),
                Some("name")
            );
            assert_eq!(special_mailbox_id(&[], role), None);
        }
    }

    #[test]
    fn trash_resolves_by_role_then_name() {
        let mailboxes = vec![
            mailbox("inbox", "Inbox", "inbox"),
            mailbox("named", "Trash", "None"),
            mailbox("role", "Prullenbak", "trash"),
        ];
        assert_eq!(special_mailbox_id(&mailboxes, "Trash"), Some("role"));
        assert_eq!(special_mailbox_id(&mailboxes[..2], "Trash"), Some("named"));
        assert_eq!(special_mailbox_id(&mailboxes[..1], "Trash"), None);
    }

    #[test]
    fn updated_count_reports_only_accepted_moves() {
        let response: EmailSetResponse = serde_json::from_str(
            r#"{"accountId":"a","newState":"s1","updated":{"m1":null},
                "notUpdated":{"m2":{"type":"notFound"}}}"#,
        )
        .expect("valid Email/set response");
        assert_eq!(updated_count(&response).expect("count"), 1);

        let response: EmailSetResponse = serde_json::from_str(
            r#"{"accountId":"a","newState":"s1","updated":null,
                "notUpdated":{"m2":{"type":"notFound","description":"gone"}}}"#,
        )
        .expect("valid Email/set response");
        assert!(updated_count(&response).is_err());
    }
}

#[cfg(test)]
mod enrichment_tests {
    use super::*;

    #[test]
    fn inline_classification_distinguishes_images_from_pdfs_with_cid() {
        assert!(is_inline_part(Some("inline"), None, Some("image/png")));
        assert!(is_inline_part(
            None,
            Some("img001@outlook"),
            Some("image/jpeg")
        ));
        // PDFs attached by Outlook often carry a Content-ID with disposition=attachment or null.
        assert!(!is_inline_part(
            Some("attachment"),
            Some("pdf-cid"),
            Some("application/pdf")
        ));
        assert!(!is_inline_part(
            None,
            Some("pdf-cid"),
            Some("application/pdf")
        ));
        assert!(!is_inline_part(Some("attachment"), None, Some("image/png")));
    }

    #[test]
    fn sha256_digest_normalizes_base64_and_hex() {
        let hex = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824";
        assert_eq!(normalize_sha256_digest(hex).as_deref(), Some(hex));
        // base64 of sha256("hello")
        let b64 = "LPJNul+wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ=";
        assert_eq!(normalize_sha256_digest(b64).as_deref(), Some(hex));
        assert_eq!(normalize_sha256_digest("not-a-digest"), None);
    }

    #[test]
    fn html_only_email_converts_to_plain_text_without_duplication() {
        let email: email::Email = serde_json::from_value(json!({
            "id": "m9",
            "threadId": "t9",
            "mailboxIds": {"e": true, "a": true},
            "subject": "MAS 6136",
            "textBody": [{"partId": "1", "type": "text/html"}],
            "htmlBody": [{"partId": "1", "type": "text/html"}],
            "bodyValues": {
                "1": {"value": "<html><body><p>Hi team,</p><p>Quote RM 1,929.96</p></body></html>"}
            },
            "attachments": [
                {"partId": "2", "blobId": "b-sig", "name": "sig.png", "type": "image/png", "size": 1200, "disposition": "inline"},
                {"partId": "3", "blobId": "b-pdf", "name": "R2.pdf", "type": "application/pdf", "size": 45000, "disposition": "attachment"}
            ]
        }))
        .expect("email");

        let detail = email_to_detail_with_options(
            &email,
            &GetEmailOptions {
                include_html: false,
                include_inline_attachments: false,
                max_body_chars: Some(15),
                expand_attached_emails: false,
            },
        );
        assert_eq!(detail.thread_id.as_deref(), Some("t9"));
        assert_eq!(detail.mailbox_ids, vec!["a", "e"]);
        assert!(detail.html_body.is_none());
        assert!(detail.body_truncated);
        let text = detail.text_body.as_deref().expect("text");
        assert!(!text.contains("<html>"), "{text}");
        assert!(text.starts_with("Hi team,"), "{text}");
        assert_eq!(detail.attachments.len(), 2);
        assert!(detail.attachments[0].is_inline);
        assert!(!detail.attachments[1].is_inline);
        assert_eq!(detail.attachments[1].blob_id.as_deref(), Some("b-pdf"));
    }

    #[test]
    fn body_budget_caps_per_message_and_total_characters() {
        let mut msgs = vec![
            HydratedMessage {
                summary: EmailSummary {
                    id: "m1".into(),
                    thread_id: None,
                    subject: None,
                    from: vec![],
                    to: vec![],
                    cc: vec![],
                    received_at: None,
                    is_unread: false,
                    is_flagged: false,
                    has_attachment: false,
                    mailbox_ids: vec![],
                    preview: None,
                },
                text_body: Some("abcdefghij".into()),
                body_truncated: false,
                attachments: None,
            },
            HydratedMessage {
                summary: EmailSummary {
                    id: "m2".into(),
                    thread_id: None,
                    subject: None,
                    from: vec![],
                    to: vec![],
                    cc: vec![],
                    received_at: None,
                    is_unread: false,
                    is_flagged: false,
                    has_attachment: false,
                    mailbox_ids: vec![],
                    preview: None,
                },
                text_body: Some("0123456789".into()),
                body_truncated: false,
                attachments: None,
            },
        ];
        let truncated = apply_body_budget(&mut msgs, Some(8), 10);
        assert_eq!(truncated, 2);
        assert_eq!(msgs[0].text_body.as_deref(), Some("abcdefgh"));
        assert!(msgs[0].body_truncated);
        assert_eq!(msgs[1].text_body.as_deref(), Some("01"));
        assert!(msgs[1].body_truncated);
    }

    #[test]
    fn merge_draft_html_body_handles_preserve_clear_and_stale_drop() {
        assert_eq!(
            merge_draft_html_body(Some("<p>old</p>".into()), false, None).as_deref(),
            Some("<p>old</p>")
        );
        assert_eq!(
            merge_draft_html_body(Some("<p>old</p>".into()), true, None),
            None
        );
        assert_eq!(
            merge_draft_html_body(Some("<p>old</p>".into()), false, Some("")),
            None
        );
        assert_eq!(
            merge_draft_html_body(Some("<p>old</p>".into()), true, Some("<p>new</p>")).as_deref(),
            Some("<p>new</p>")
        );
    }

    #[test]
    fn merge_draft_attachments_preserves_removes_and_appends() {
        let existing = vec![
            ComposeAttachment {
                blob_id: "b1".into(),
                name: "Quote.pdf".into(),
                content_type: "application/pdf".into(),
                disposition: Some("attachment".into()),
                cid: None,
            },
            ComposeAttachment {
                blob_id: "b2".into(),
                name: "logo.png".into(),
                content_type: "image/png".into(),
                disposition: Some("inline".into()),
                cid: Some("logo@maps".into()),
            },
        ];
        let added = vec![ComposeAttachment {
            blob_id: "b3".into(),
            name: "Quote-v2.pdf".into(),
            content_type: "application/pdf".into(),
            disposition: None,
            cid: None,
        }];

        // Remove by case-insensitive name and append new attachment; inline metadata preserved
        let merged =
            merge_draft_attachments(existing.clone(), &["quote.pdf".into()], false, &added)
                .unwrap();
        assert_eq!(merged.len(), 2);
        assert_eq!(merged[0].blob_id, "b2");
        assert_eq!(merged[0].disposition.as_deref(), Some("inline"));
        assert_eq!(merged[0].cid.as_deref(), Some("logo@maps"));
        assert_eq!(merged[1].blob_id, "b3");

        // Remove by blob_id
        let by_blob =
            merge_draft_attachments(existing.clone(), &["b2".into()], false, &[]).unwrap();
        assert_eq!(by_blob.len(), 1);
        assert_eq!(by_blob[0].blob_id, "b1");

        // Clear all existing then add new
        let cleared = merge_draft_attachments(existing.clone(), &[], true, &added).unwrap();
        assert_eq!(cleared.len(), 1);
        assert_eq!(cleared[0].blob_id, "b3");

        // Unknown removal target fails loudly
        let err =
            merge_draft_attachments(existing, &["missing.pdf".into()], false, &[]).unwrap_err();
        assert!(matches!(err, AppError::NotFound(_)));
    }

    #[test]
    fn compose_attachment_to_part_preserves_inline_disposition_and_cid() {
        let att = ComposeAttachment {
            blob_id: "b-inline".into(),
            name: "logo.png".into(),
            content_type: "image/png".into(),
            disposition: Some("inline".into()),
            cid: Some("logo@maps".into()),
        };
        let part = compose_attachment_to_part(&att);
        assert_eq!(part.blob_id(), Some("b-inline"));
        assert_eq!(part.name(), Some("logo.png"));
        assert_eq!(part.content_type(), Some("image/png"));
        assert_eq!(part.content_disposition(), Some("inline"));
        assert_eq!(part.content_id(), Some("logo@maps"));
    }

    #[test]
    fn validate_send_draft_from_refuses_header_mismatch() {
        assert!(validate_send_draft_from(None, "nat@mapsww-asia.com").is_ok());
        assert!(
            validate_send_draft_from(Some("Nat@mapsww-asia.com"), "nat@mapsww-asia.com").is_ok()
        );
        let err =
            validate_send_draft_from(Some("nat@mailtest.binadasar.com"), "nat@mapsww-asia.com")
                .unwrap_err();
        assert!(matches!(err, AppError::Refused(_)));
        assert!(err.to_string().contains("mail_update_draft"));
    }
}
