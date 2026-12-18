pub mod account;
pub mod attachment;
pub mod contacts;
pub mod folder;
pub mod mail;
pub mod masked_email;
pub mod raw;
pub mod sender_list;
pub mod sieve;
pub mod spam_filter;
pub mod spam_samples;
pub mod text;
pub mod thread;

use crate::config::AccountConfig;
use crate::error::AppError;
use crate::secret::Secret;
use jmap_client::client::Client;
use reqwest::header::{AUTHORIZATION, HeaderMap};
use reqwest::redirect::Policy;
use std::collections::HashMap;
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;

use raw::RawJmap;
use spam_filter::SpamFilterClient;

/// Timeout for JMAP API calls (large R2-backed body batches need >10s).
const JMAP_REQUEST_TIMEOUT: Duration = Duration::from_secs(60);
/// Base backoff delays for transient concurrency/rate-limit retries (~10s total).
const RETRY_BACKOFF_MS: [u64; 4] = [500, 1500, 3000, 5000];

pub struct JmapClient {
    client: Client,
    /// Shared by [`Self::raw`] and [`Self::spam_filter`]; carries the credentials.
    api_http: reqwest::Client,
    /// Per-account in-process concurrency cap derived from the server's
    /// `maxConcurrentRequests` capability so parallel tool calls queue locally
    /// instead of tripping HTTP 400 limit errors.
    concurrency: Arc<Semaphore>,
    account_id: String,
    username: String,
    default_from: Option<String>,
}

/// A copy of jmap-client's default headers with the Authorization value marked
/// sensitive, so it is never printed by `Debug`.
pub(crate) fn api_headers(headers: &HeaderMap) -> HeaderMap {
    let mut headers = headers.clone();
    if let Some(value) = headers.get_mut(AUTHORIZATION) {
        value.set_sensitive(true);
    }
    headers
}

/// HTTP client for JMAP API posts. Redirects are never followed, so a 307 or
/// 308 cannot re-post a JMAP body (with its credentials) to another host.
pub(crate) fn api_http_client(headers: HeaderMap) -> Result<reqwest::Client, AppError> {
    reqwest::Client::builder()
        .timeout(JMAP_REQUEST_TIMEOUT)
        .redirect(Policy::none())
        .default_headers(headers)
        .build()
        .map_err(|e| AppError::JmapConnection(format!("Failed to build JMAP HTTP client: {e}")))
}

/// Classify a `jmap-client` error into an actionable `AppError` without leaking
/// internal URLs or credentials.
pub(crate) fn classify_jmap_error(err: jmap_client::Error) -> AppError {
    let msg = err.to_string();
    let lower = msg.to_ascii_lowercase();
    if lower.contains("concurrent")
        || lower.contains("too many requests")
        || lower.contains("rate limit")
        || lower.contains("429")
        || lower.contains("urn:ietf:params:jmap:error:limit")
    {
        return AppError::UpstreamBusy(
            "Stalwart concurrent request limit reached; retry sequentially".into(),
        );
    }
    if lower.contains("timed out") || lower.contains("timeout") {
        return AppError::UpstreamTimeout;
    }
    AppError::JmapRequest(msg)
}

fn is_retryable_jmap_error(err: &AppError) -> bool {
    match err {
        AppError::UpstreamBusy(_) => true,
        AppError::Rejected(msg) => {
            let lower = msg.to_ascii_lowercase();
            lower.contains("concurrent")
                || lower.contains("too many requests")
                || lower.contains("rate limit")
                || lower.contains("429")
                || lower.contains("503")
        }
        _ => false,
    }
}

impl JmapClient {
    /// Resolve the account's password (environment variable or
    /// `password_command`) and connect.
    pub async fn connect(config: &AccountConfig) -> Result<Self, AppError> {
        let password = config.resolve_password().await?;
        Self::connect_with_password(config, &password).await
    }

    /// Connect with a password the caller already holds (for example one typed
    /// in by `account add`, verified before it is stored anywhere).
    pub async fn connect_with_password(
        config: &AccountConfig,
        password: &Secret,
    ) -> Result<Self, AppError> {
        let url_parsed = url::Url::parse(&config.url)
            .map_err(|e| AppError::JmapConnection(format!("Invalid URL: {e}")))?;
        let host = url_parsed
            .host_str()
            .ok_or_else(|| AppError::JmapConnection("No host in URL".into()))?
            .to_string();

        let client = Client::new()
            .credentials((config.username.as_str(), password.expose()))
            .timeout(JMAP_REQUEST_TIMEOUT)
            .follow_redirects([host])
            .connect(&config.url)
            .await
            .map_err(|e| AppError::JmapConnection(e.to_string()))?;

        let account_id = client.default_account_id().to_string();
        let username = client.session().username().to_string();
        let api_http = api_http_client(api_headers(client.headers()))?;
        let max_concurrent = client
            .session()
            .core_capabilities()
            .map(|c| c.max_concurrent_requests())
            .unwrap_or(4);
        let permits = max_concurrent.saturating_sub(1).clamp(1, 8);

        tracing::info!(
            name = %config.name,
            url = %config.url,
            account_id = %account_id,
            max_concurrent_requests = max_concurrent,
            local_concurrency_permits = permits,
            "Connected to Stalwart via JMAP"
        );

        Ok(Self {
            client,
            api_http,
            concurrency: Arc::new(Semaphore::new(permits)),
            account_id,
            username,
            default_from: config.default_from.clone(),
        })
    }

    /// Execute a non-idempotent JMAP write under the per-account concurrency
    /// semaphore WITHOUT retrying, so parallel writes do not double-execute
    /// (e.g. double-send or duplicate draft) while still respecting Stalwart's
    /// concurrent request cap.
    pub(crate) async fn run_jmap_once<T, F, Fut>(&self, op: F) -> Result<T, AppError>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<T, AppError>>,
    {
        let _permit = self
            .concurrency
            .acquire()
            .await
            .map_err(|_| AppError::JmapRequest("concurrency semaphore closed".into()))?;
        op().await
    }

    /// Execute a JMAP call under the per-account concurrency semaphore with
    /// jittered retry on transient concurrency/rate-limit rejections.
    pub(crate) async fn run_jmap<T, F, Fut>(&self, mut op: F) -> Result<T, AppError>
    where
        F: FnMut() -> Fut,
        Fut: Future<Output = Result<T, AppError>>,
    {
        let mut attempt = 0usize;
        loop {
            let result = {
                let _permit =
                    self.concurrency.acquire().await.map_err(|_| {
                        AppError::JmapRequest("concurrency semaphore closed".into())
                    })?;
                op().await
            };
            match result {
                Ok(val) => return Ok(val),
                Err(err) if is_retryable_jmap_error(&err) => {
                    let Some(&base_ms) = RETRY_BACKOFF_MS.get(attempt) else {
                        return Err(err);
                    };
                    attempt += 1;
                    let jitter: u64 = rand::random::<u64>() % 150;
                    let delay = Duration::from_millis(base_ms + jitter);
                    tracing::warn!(
                        attempt,
                        delay_ms = delay.as_millis() as u64,
                        error = %err,
                        "Transient JMAP limit error; retrying"
                    );
                    tokio::time::sleep(delay).await;
                }
                Err(err) => return Err(err),
            }
        }
    }

    pub fn account_id(&self) -> &str {
        &self.account_id
    }

    pub fn username(&self) -> &str {
        &self.username
    }

    pub fn default_from(&self) -> Option<&str> {
        self.default_from.as_deref()
    }

    pub fn download_url_template(&self) -> String {
        self.client.session().download_url().to_string()
    }

    pub fn upload_url_template(&self) -> String {
        self.client.session().upload_url().to_string()
    }

    /// Build a Stalwart spam-filter client that shares this account's JMAP
    /// endpoint and Basic-auth credentials. Used by the `spam_train` tool to
    /// call `x:SpamTrainingSample/set` (Stalwart 1.1+).
    ///
    /// Shares the HTTP client built at connect time (no redirects followed).
    pub fn spam_filter(&self) -> Result<SpamFilterClient, AppError> {
        Ok(SpamFilterClient {
            http: self.api_http.clone(),
            api_url: self.client.session().api_url().to_string(),
            account_id: self.account_id.clone(),
        })
    }

    /// Build an untyped JMAP caller that shares this account's API URL and
    /// Basic-auth credentials. Used for masked email, vacation response, quota
    /// and identity calls. Shares the HTTP client built at connect time (no
    /// redirects followed).
    pub fn raw(&self) -> Result<RawJmap, AppError> {
        Ok(RawJmap::new(
            self.api_http.clone(),
            self.client.session().api_url().to_string(),
            self.account_id.clone(),
        ))
    }

    /// Start an EventSource stream for real-time change notifications.
    /// Uses our own reqwest client with HTTP/1.1 forced, because jmap-client's
    /// built-in event_source() may use HTTP/2 which doesn't stream SSE correctly
    /// with some servers.
    pub async fn event_source(
        &self,
        ping_interval: u32,
    ) -> Result<
        impl futures::Stream<Item = jmap_client::Result<jmap_client::event_source::PushNotification>>
        + Unpin,
        AppError,
    > {
        use jmap_client::core::session::URLPart;
        use jmap_client::event_source::parser::EventParser;
        use reqwest::header::{ACCEPT, HeaderValue};

        // Build the EventSource URL from the JMAP session
        let mut url = String::new();
        for part in self.client.event_source_url() {
            match part {
                URLPart::Value(value) => url.push_str(value),
                URLPart::Parameter(param) => match param {
                    jmap_client::event_source::URLParameter::Types => {
                        url.push_str("Email,Mailbox,EmailDelivery");
                    }
                    jmap_client::event_source::URLParameter::CloseAfter => {
                        url.push_str("no");
                    }
                    jmap_client::event_source::URLParameter::Ping => {
                        url.push_str(&ping_interval.to_string());
                    }
                },
            }
        }

        // Build HTTP/1.1-only client: critical for SSE streaming
        let headers = api_headers(self.client.headers());
        let http_client = reqwest::Client::builder()
            .connect_timeout(std::time::Duration::from_secs(30))
            .http1_only()
            .default_headers(headers)
            .build()
            .map_err(|e| AppError::JmapConnection(format!("Failed to build HTTP client: {e}")))?;

        let response = http_client
            .get(&url)
            .header(ACCEPT, HeaderValue::from_static("text/event-stream"))
            .send()
            .await
            .map_err(|e| AppError::JmapConnection(format!("EventSource request failed: {e}")))?;

        if !response.status().is_success() {
            return Err(AppError::JmapConnection(format!(
                "EventSource returned HTTP {}",
                response.status()
            )));
        }

        tracing::debug!(url = %url, "EventSource SSE connection established");

        let mut stream = response.bytes_stream();
        let mut parser = EventParser::default();

        Ok(Box::pin(async_stream::stream! {
            loop {
                if let Some(notification) = parser.filter_notification() {
                    yield notification;
                    continue;
                }
                if let Some(result) = futures::StreamExt::next(&mut stream).await {
                    match result {
                        Ok(bytes) => {
                            parser.push_bytes(bytes.to_vec());
                            continue;
                        }
                        Err(err) => {
                            yield Err(err.into());
                            break;
                        }
                    }
                } else {
                    break;
                }
            }
        }))
    }
}

pub struct AccountManager {
    accounts: HashMap<String, Arc<JmapClient>>,
    default: String,
}

impl AccountManager {
    pub async fn connect_all(
        configs: &[AccountConfig],
        default_account: Option<&str>,
    ) -> Result<Self, AppError> {
        if configs.is_empty() {
            return Err(AppError::Config("No accounts configured".into()));
        }

        // Concurrently, so slow password commands (a Touch ID prompt) and slow
        // servers do not add up across accounts.
        let results = futures::future::join_all(
            configs
                .iter()
                .map(|config| async move { (config, JmapClient::connect(config).await) }),
        )
        .await;

        let mut accounts = HashMap::new();
        let mut first_connected = None;
        for (config, result) in results {
            match result {
                Ok(client) => {
                    first_connected.get_or_insert_with(|| config.name.clone());
                    accounts.insert(config.name.clone(), Arc::new(client));
                }
                Err(e) => {
                    tracing::warn!(
                        account = %config.name,
                        error = %e,
                        "Skipping account, connection failed"
                    );
                }
            }
        }

        // The configured default if it connected, else the first account (in
        // config order) that did.
        let default = default_account
            .filter(|name| accounts.contains_key(*name))
            .map(String::from)
            .or(first_connected)
            .ok_or_else(|| AppError::Config("No accounts could be connected".into()))?;

        Ok(Self { accounts, default })
    }

    /// Get a client by account name. Returns an error if the account doesn't exist.
    /// This enforces account isolation: only accounts configured at startup are accessible,
    /// and each request is validated against the known account list.
    pub fn get(&self, name: Option<&str>) -> Result<&Arc<JmapClient>, AppError> {
        let name = name.unwrap_or(&self.default);
        self.accounts
            .get(name)
            .ok_or_else(|| AppError::NotFound(format!("Account '{}' not found", name)))
    }

    pub fn list(&self) -> Vec<(&str, &Arc<JmapClient>)> {
        self.accounts
            .iter()
            .map(|(name, client)| (name.as_str(), client))
            .collect()
    }

    pub fn default_name(&self) -> &str {
        &self.default
    }
}
