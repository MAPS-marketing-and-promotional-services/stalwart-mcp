//! Read a whole conversation: `Thread/get` (RFC 8621 section 3) for a
//! message's `threadId`, then `Email/get` for the thread's messages.
//!
//! Checked against Stalwart 1.1.1 (`crates/jmap/src/thread/get.rs`):
//! `Thread/get` returns `list` of `{id, emailIds}` and puts an unknown thread
//! in `notFound`; `emailIds` come in the server's own order, which is kept.

use crate::error::AppError;
use crate::jmap::mail::{HydrateOptions, HydratedMessage};
use crate::jmap::{JmapClient, classify_jmap_error};
use jmap_client::email;
use serde::Serialize;

/// Messages returned when `limit` is omitted.
pub const DEFAULT_LIMIT: usize = 20;
/// Most messages one call returns; a larger `limit` is lowered to this.
pub const MAX_LIMIT: usize = 50;

/// Options for [`JmapClient::get_thread_with_options`].
#[derive(Debug, Clone)]
pub struct ThreadOptions {
    pub limit: usize,
    /// 0-based oldest-first offset into the thread. When `None`, returns the
    /// most recent `limit` messages (tail).
    pub offset: Option<usize>,
    pub hydrate: HydrateOptions,
}

impl Default for ThreadOptions {
    fn default() -> Self {
        Self {
            limit: DEFAULT_LIMIT,
            offset: None,
            hydrate: HydrateOptions::default(),
        }
    }
}

/// A conversation, oldest message first (the server's thread order).
#[derive(Debug, Serialize)]
pub struct ThreadView {
    pub thread_id: String,
    /// Messages in the thread, including omitted ones.
    pub total: usize,
    /// 0-based index of the first returned message within the thread.
    pub offset: usize,
    /// Messages left out of this page (older messages when `offset` was omitted;
    /// newer messages remaining after this page when `offset` was set).
    pub omitted: usize,
    /// True when more messages can be fetched by passing a different `offset`.
    pub has_more: bool,
    pub truncated_count: usize,
    pub messages: Vec<HydratedMessage>,
}

/// The effective limit: [`DEFAULT_LIMIT`] when absent, at least 1, at most
/// [`MAX_LIMIT`].
pub fn effective_limit(limit: Option<usize>) -> usize {
    limit.unwrap_or(DEFAULT_LIMIT).clamp(1, MAX_LIMIT)
}

/// Slice `ids` according to `offset` and `limit`.
///
/// When `offset` is `None`, returns the tail (most recent `limit` messages)
/// and sets `has_more = start > 0` so callers can fetch older messages with
/// `offset: 0`. When `offset` is `Some(start)`, slices forward from `start`
/// and sets `has_more = end < ids.len()`.
pub fn slice_thread_ids(
    ids: &[String],
    offset: Option<usize>,
    limit: usize,
) -> (&[String], usize, usize, bool) {
    let total = ids.len();
    match offset {
        None => {
            let start = total.saturating_sub(limit);
            (&ids[start..], start, start, start > 0)
        }
        Some(off) => {
            let start = off.min(total);
            let end = start.saturating_add(limit).min(total);
            let omitted = total.saturating_sub(end);
            (&ids[start..end], start, omitted, end < total)
        }
    }
}

impl JmapClient {
    /// The thread of message `email_id`, at most `limit` most recent messages.
    pub async fn get_thread(&self, email_id: &str, limit: usize) -> Result<ThreadView, AppError> {
        self.get_thread_with_options(
            email_id,
            &ThreadOptions {
                limit,
                ..Default::default()
            },
        )
        .await
    }

    /// The thread of message `email_or_thread_id` (accepts either an email ID
    /// or a thread ID directly), with pagination and optional hydration.
    pub async fn get_thread_with_options(
        &self,
        email_or_thread_id: &str,
        opts: &ThreadOptions,
    ) -> Result<ThreadView, AppError> {
        let thread_id = match self.thread_id_of(email_or_thread_id).await {
            Ok(tid) => tid,
            Err(AppError::NotFound(_)) => email_or_thread_id.to_string(),
            Err(err) => return Err(err),
        };

        let response = self
            .run_jmap(|| async {
                let mut request = self.client.build();
                request
                    .get_thread()
                    .account_id(&self.account_id)
                    .ids([thread_id.as_str()]);
                request.send_get_thread().await.map_err(classify_jmap_error)
            })
            .await?;
        let all_ids: Vec<String> = response
            .list()
            .first()
            .ok_or_else(|| AppError::NotFound("Thread not found".into()))?
            .email_ids()
            .to_vec();

        let (slice, start, omitted, has_more) = slice_thread_ids(&all_ids, opts.offset, opts.limit);
        let batch = self.get_emails_batch(slice, &opts.hydrate).await?;

        Ok(ThreadView {
            thread_id,
            total: all_ids.len(),
            offset: start,
            omitted,
            has_more,
            truncated_count: batch.truncated_count,
            messages: batch.emails,
        })
    }

    async fn thread_id_of(&self, email_id: &str) -> Result<String, AppError> {
        let response = self
            .run_jmap(|| async {
                let mut request = self.client.build();
                request
                    .get_email()
                    .account_id(&self.account_id)
                    .ids([email_id])
                    .properties([email::Property::Id, email::Property::ThreadId]);
                request.send_get_email().await.map_err(classify_jmap_error)
            })
            .await?;
        response
            .list()
            .first()
            .and_then(|e| e.thread_id())
            .map(str::to_string)
            .ok_or_else(|| AppError::NotFound("Email not found".into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::jmap::mail::EmailSummary;

    fn ids(n: usize) -> Vec<String> {
        (1..=n).map(|i| format!("m{i}")).collect()
    }

    fn hydrated(id: &str) -> HydratedMessage {
        HydratedMessage {
            summary: EmailSummary {
                id: id.into(),
                thread_id: Some("t1".into()),
                subject: Some("Re: Plans".into()),
                from: vec!["Ada <ada@example.org>".into()],
                to: vec!["bob@example.org".into()],
                cc: vec![],
                received_at: Some(1_700_000_000),
                is_unread: false,
                is_flagged: false,
                has_attachment: false,
                mailbox_ids: vec!["mb1".into()],
                preview: Some("See you at noon".into()),
            },
            text_body: None,
            body_truncated: false,
            attachments: None,
        }
    }

    #[test]
    fn limit_defaults_and_is_capped() {
        assert_eq!(effective_limit(None), DEFAULT_LIMIT);
        assert_eq!(effective_limit(Some(5)), 5);
        assert_eq!(effective_limit(Some(0)), 1);
        assert_eq!(effective_limit(Some(MAX_LIMIT + 1)), MAX_LIMIT);
    }

    #[test]
    fn tail_and_offset_pagination_cover_full_thread() {
        let all = ids(5);
        // Default tail mode
        let (kept, start, omitted, has_more) = slice_thread_ids(&all, None, 3);
        assert_eq!(kept, ["m3", "m4", "m5"]);
        assert_eq!((start, omitted, has_more), (2, 2, true));

        // Explicit offset mode reaches the oldest messages
        let (kept, start, omitted, has_more) = slice_thread_ids(&all, Some(0), 2);
        assert_eq!(kept, ["m1", "m2"]);
        assert_eq!((start, omitted, has_more), (0, 3, true));

        let (kept, start, omitted, has_more) = slice_thread_ids(&all, Some(4), 5);
        assert_eq!(kept, ["m5"]);
        assert_eq!((start, omitted, has_more), (4, 0, false));

        // Out-of-bounds offset returns empty safely
        let (kept, start, omitted, has_more) = slice_thread_ids(&all, Some(99), 5);
        assert!(kept.is_empty());
        assert_eq!((start, omitted, has_more), (5, 0, false));
    }

    #[test]
    fn thread_response_shape_parses() {
        let response: jmap_client::core::response::ThreadGetResponse =
            serde_json::from_value(serde_json::json!({
                "accountId": "a1", "state": "s1",
                "list": [{"id": "t1", "emailIds": ["m1", "m2"]}],
                "notFound": []
            }))
            .expect("thread response");
        let thread = response.list().first().expect("thread");
        assert_eq!(thread.email_ids(), ["m1", "m2"]);
    }

    #[test]
    fn view_serializes_counts_and_messages() {
        let view = ThreadView {
            thread_id: "t1".into(),
            total: 3,
            offset: 2,
            omitted: 2,
            has_more: true,
            truncated_count: 0,
            messages: vec![hydrated("m3")],
        };
        let out = serde_json::to_value(&view).expect("json");
        assert_eq!(out["total"], 3);
        assert_eq!(out["offset"], 2);
        assert_eq!(out["omitted"], 2);
        assert_eq!(out["has_more"], true);
        assert_eq!(out["messages"][0]["subject"], "Re: Plans");
        assert_eq!(out["messages"][0]["preview"], "See you at noon");
    }
}
