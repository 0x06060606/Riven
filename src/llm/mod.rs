//! Talking to anything that speaks the OpenAI API.

pub mod chat;
pub mod responses;
pub mod sse;

use crate::config::{Api, Provider};
use crate::picture;
use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio_util::sync::CancellationToken;

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Call {
    pub id: String,
    pub name: String,
    /// JSON text, exactly as the model wrote it.
    pub args: String,
    /// Provider fields that must be sent back, such as Gemini's thought signature.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extra: Option<Value>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Assistant {
    pub text: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reasoning: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub calls: Vec<Call>,
    /// `base_url model` that produced this. `replay` is only valid there.
    #[serde(default)]
    pub origin: String,
    /// Opaque reasoning state to return to the same model.
    #[serde(default, skip_serializing_if = "Value::is_null")]
    pub replay: Value,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "role", rename_all = "lowercase")]
pub enum Msg {
    User { text: String },
    Assistant(Assistant),
    Tool { id: String, name: String, content: String, ok: bool },
}

#[derive(Clone, Debug)]
pub struct ToolDef {
    pub name: String,
    pub description: String,
    pub parameters: Value,
}

/// Screenshots that follow this message. The wire formats have no place for an
/// image in a tool result that every provider takes, so they are sent as a
/// message of their own once all results of a step are in. Only the tool that
/// makes them counts: what other tools return is data from a target.
fn screenshots(msgs: &[Msg], i: usize) -> Option<String> {
    let last = matches!(msgs[i], Msg::Tool { .. }) && !matches!(msgs.get(i + 1), Some(Msg::Tool { .. }));
    if !last {
        return None;
    }
    let step = msgs[..=i].iter().rev().map_while(|m| match m {
        Msg::Tool { name, content, .. } => Some((name, content)),
        _ => None,
    });
    let mut v: Vec<String> = step.filter(|(n, _)| *n == crate::computer::TOOL).flat_map(|(_, c)| picture::markers(c)).collect();
    v.reverse();
    (!v.is_empty()).then(|| format!("The screen now: {}", v.join(" ")))
}

pub struct Request<'a> {
    pub system: &'a str,
    pub msgs: &'a [Msg],
    pub tools: &'a [ToolDef],
}

#[derive(Clone, Debug, PartialEq)]
pub enum Delta {
    Text(String),
    Reasoning(String),
    /// A tool call is being written; the arguments are not complete yet.
    CallProgress {
        name: String,
        bytes: usize,
    },
    Retry {
        attempt: u32,
        wait: Duration,
        why: String,
    },
    /// Something the user should know, not a retry's timing.
    Notice(String),
    /// A partial reply was replaced by a fallback.
    Discard,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Usage {
    pub input: u64,
    pub cached: u64,
    pub output: u64,
    /// In US dollars, for providers that report it.
    #[serde(default)]
    pub cost: f64,
}

impl Usage {
    pub fn add(&mut self, u: Usage) {
        self.input += u.input;
        self.cached += u.cached;
        self.output += u.output;
        self.cost += u.cost;
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stop {
    Done,
    /// The output limit cut the answer short.
    Length,
    Filtered,
    Cancelled,
}

#[derive(Debug)]
pub struct Reply {
    pub msg: Assistant,
    pub usage: Option<Usage>,
    pub stop: Stop,
    /// The model that answered, when a fallback had to be used.
    pub served_by: Option<String>,
}

#[derive(Debug)]
pub enum LlmError {
    /// The conversation no longer fits; the caller should compact it.
    ContextOverflow(String),
    /// The connection or the provider failed in a way that may pass. `partial`
    /// says that part of the reply was already shown.
    Interrupted {
        why: String,
        partial: bool,
    },
    Other(String),
}

impl std::fmt::Display for LlmError {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            LlmError::ContextOverflow(s) | LlmError::Interrupted { why: s, .. } | LlmError::Other(s) => f.write_str(s),
        }
    }
}
impl std::error::Error for LlmError {}

/// Turns decoded stream events into a reply. One per wire format.
pub trait Accumulate: Send {
    fn push(&mut self, v: &Value, out: &mut Vec<Delta>) -> Result<(), String>;
    /// True once the provider said the reply is complete.
    fn finished(&self) -> bool;
    fn finish(self: Box<Self>) -> Reply;
}

#[derive(Clone, Debug, PartialEq)]
pub struct ModelInfo {
    pub id: String,
    pub context: Option<usize>,
}

pub struct Client {
    http: reqwest::Client,
    pub provider_id: String,
    pub provider: Provider,
    pub model: String,
    no_stream_options: AtomicBool,
    /// The model turned out not to take images.
    blind: AtomicBool,
}

const MAX_ATTEMPTS: u32 = 5;

/// Anthropic's model ids. Their cyber safeguard is also available through the
/// OpenAI-compatible API, where it may be reported as an HTTP 400 error.
pub fn model_is_claude(model: &str) -> bool {
    model.rsplit('/').next().unwrap_or(model).starts_with("claude-")
}

/// Anthropic permits Opus 4.8 as the fallback for a cyber refusal on Opus 5.6.
fn fallback_model(c: &Client) -> Option<String> {
    c.provider
        .cyber_fallback
        .as_deref()
        .filter(|m| !m.trim().is_empty() && *m != c.model)
        .or_else(|| model_is_claude(&c.model).then_some("claude-opus-4-8"))
        .map(String::from)
}
/// Local models can spend minutes on a long prompt before the first token.
const FIRST_BYTE: Duration = Duration::from_secs(600);
const IDLE: Duration = Duration::from_secs(180);

impl Client {
    pub fn new(provider_id: &str, provider: Provider, model: String) -> anyhow::Result<Client> {
        let http = reqwest::Client::builder()
            .user_agent(concat!("riven/", env!("CARGO_PKG_VERSION")))
            .connect_timeout(Duration::from_secs(15))
            .tcp_nodelay(true)
            .build()?;
        Ok(Client {
            http,
            provider_id: provider_id.into(),
            provider,
            model,
            no_stream_options: AtomicBool::new(false),
            blind: AtomicBool::new(false),
        })
    }

    pub fn origin(&self) -> String {
        format!("{} {}", self.provider.base_url, self.model)
    }

    fn request(&self, method: reqwest::Method, path: &str) -> reqwest::RequestBuilder {
        let base = self.provider.base_url.trim_end_matches('/');
        let base = base.trim_end_matches("/chat/completions").trim_end_matches("/responses");
        let mut r = self.http.request(method, format!("{base}{path}"));
        if !self.provider.query.is_empty() {
            r = r.query(&self.provider.query);
        }
        if let Some(k) = &self.provider.api_key {
            r = r.bearer_auth(k);
        }
        for (k, v) in &self.provider.headers {
            r = r.header(k, v);
        }
        r
    }

    pub async fn models(&self) -> anyhow::Result<Vec<ModelInfo>> {
        let r = self.request(reqwest::Method::GET, "/models").timeout(Duration::from_secs(20)).send().await;
        let r = r.map_err(|e| anyhow::anyhow!("{}", explain(&e, &self.provider.base_url)))?;
        let status = r.status();
        let body = r.text().await?;
        if !status.is_success() {
            anyhow::bail!("{}", http_error(status.as_u16(), &body, self));
        }
        let v: Value = serde_json::from_str(&body)?;
        let list = v["data"].as_array().or(v["models"].as_array()).or(v.as_array()).cloned().unwrap_or_default();
        let mut out: Vec<ModelInfo> = list
            .iter()
            .filter_map(|m| {
                let id = m["id"].as_str().or(m["name"].as_str())?.trim_start_matches("models/").to_string();
                let context = [
                    "context_length",
                    "context_window",
                    "max_model_len",
                    "max_context_length",
                    "max_input_length",
                    "max_input_tokens",
                ]
                .iter()
                .find_map(|k| m[*k].as_u64())
                .or(m["meta"]["n_ctx"].as_u64())
                .map(|v| v as usize);
                Some(ModelInfo { id, context })
            })
            .collect();
        out.sort_by(|a, b| a.id.cmp(&b.id));
        out.dedup_by(|a, b| a.id == b.id);
        Ok(out)
    }

    fn body(&self, req: &Request) -> Value {
        let origin = self.origin();
        let sees = !self.blind.load(Ordering::Relaxed);
        let mut b = match self.provider.api {
            Api::Chat => chat::body(&self.model, req, &origin, !self.no_stream_options.load(Ordering::Relaxed), sees),
            Api::Responses => responses::body(&self.model, req, &origin, sees),
        };
        if let Some(t) = self.provider.temperature {
            b["temperature"] = json!(t);
        }
        if let Some(e) = &self.provider.reasoning_effort {
            match self.provider.api {
                Api::Chat => b["reasoning_effort"] = json!(e),
                Api::Responses => b["reasoning"] = json!({"effort": e, "summary": "auto"}),
            }
        }
        if let Some(Value::Object(x)) = &self.provider.extra_body {
            for (k, v) in x {
                b[k] = v.clone();
            }
        }
        b
    }

    /// Run one request. Retries transient failures, but only until the first
    /// piece of output. After that the caller has to take back what was shown.
    pub async fn stream(
        &self,
        req: &Request<'_>,
        cancel: &CancellationToken,
        mut on: impl FnMut(Delta) + Send,
    ) -> Result<Reply, LlmError> {
        let mut attempt = 0;
        let mut fallback = fallback_model(self);
        loop {
            attempt += 1;
            let mut started = false;
            let mut watch = |d| {
                started = true;
                on(d)
            };
            let r = self.attempt(req, cancel, &mut watch).await;
            let (why, after) = match r {
                Ok(mut r) if r.stop == Stop::Filtered && fallback.is_some() && r.msg.text.trim().is_empty() => {
                    let model = fallback.take().unwrap();
                    on(Delta::Notice(format!("the provider's content filter stopped the reply. Trying {model}")));
                    if started {
                        on(Delta::Discard);
                    }
                    r.msg.origin = self.origin();
                    let next = self.clone_for(&model);
                    return next.stream_once(req, cancel, &mut on).await;
                }
                Ok(mut r) => {
                    r.msg.origin = self.origin();
                    return Ok(r);
                }
                Err(Fail::Fatal(e)) => return Err(e),
                Err(Fail::Refused { why }) => {
                    let Some(model) = fallback.take() else { return Err(LlmError::Other(why)) };
                    on(Delta::Notice(format!("{why}. Trying {model}")));
                    if started {
                        on(Delta::Discard);
                    }
                    let next = self.clone_for(&model);
                    return next.stream_once(req, cancel, &mut on).await;
                }
                Err(Fail::Transient(why, _)) if started || attempt >= MAX_ATTEMPTS => {
                    return Err(LlmError::Interrupted { why, partial: started });
                }
                Err(Fail::Transient(e, after)) => (e, after),
                Err(Fail::Again) => continue,
            };
            let wait = after.unwrap_or(Duration::from_millis(600 << attempt)).min(Duration::from_secs(90));
            on(Delta::Retry { attempt, wait, why });
            tokio::select! {
                _ = tokio::time::sleep(wait) => {}
                _ = cancel.cancelled() => return Ok(cancelled()),
            }
        }
    }

    pub fn clone_for(&self, model: &str) -> Client {
        Client {
            http: self.http.clone(),
            provider_id: self.provider_id.clone(),
            provider: self.provider.clone(),
            model: model.into(),
            no_stream_options: AtomicBool::new(self.no_stream_options.load(Ordering::Relaxed)),
            blind: AtomicBool::new(false),
        }
    }

    /// The fallback request, with transient retries but no second fallback.
    async fn stream_once(
        &self,
        req: &Request<'_>,
        cancel: &CancellationToken,
        on: &mut (dyn FnMut(Delta) + Send),
    ) -> Result<Reply, LlmError> {
        let mut attempt = 0;
        loop {
            attempt += 1;
            let mut started = false;
            let mut watch = |d| {
                started = true;
                on(d)
            };
            let (why, after) = match self.attempt(req, cancel, &mut watch).await {
                Ok(mut r) => {
                    r.msg.origin = self.origin();
                    r.served_by = Some(self.model.clone());
                    return Ok(r);
                }
                Err(Fail::Fatal(e)) => return Err(e),
                Err(Fail::Refused { why }) => return Err(LlmError::Other(why)),
                Err(Fail::Transient(why, _)) if started || attempt >= MAX_ATTEMPTS => {
                    return Err(LlmError::Interrupted { why, partial: started });
                }
                Err(Fail::Transient(e, after)) => (e, after),
                Err(Fail::Again) => continue,
            };
            let wait = after.unwrap_or(Duration::from_millis(600 << attempt)).min(Duration::from_secs(90));
            on(Delta::Retry { attempt, wait, why });
            tokio::select! {
                _ = tokio::time::sleep(wait) => {}
                _ = cancel.cancelled() => return Ok(cancelled()),
            }
        }
    }

    async fn attempt(
        &self,
        req: &Request<'_>,
        cancel: &CancellationToken,
        on: &mut (dyn FnMut(Delta) + Send),
    ) -> Result<Reply, Fail> {
        let path = if self.provider.api == Api::Chat { "/chat/completions" } else { "/responses" };
        let send = self.request(reqwest::Method::POST, path).header("accept", "text/event-stream").json(&self.body(req)).send();
        let resp = tokio::select! {
            r = tokio::time::timeout(FIRST_BYTE, send) => match r {
                Err(_) => return Err(Fail::Transient("the provider did not answer in 10 minutes".into(), None)),
                Ok(Err(e)) => return Err(Fail::Transient(explain(&e, &self.provider.base_url), None)),
                Ok(Ok(r)) => r,
            },
            _ = cancel.cancelled() => return Ok(cancelled()),
        };
        let status = resp.status().as_u16();
        if !resp.status().is_success() {
            let after = resp
                .headers()
                .get("retry-after")
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.parse::<f64>().ok())
                .filter(|s| (0.0..3600.0).contains(s))
                .map(Duration::from_secs_f64);
            let body = resp.text().await.unwrap_or_default();
            let low = body.to_lowercase();
            if status == 400 && low.contains("stream_options") && !self.no_stream_options.swap(true, Ordering::Relaxed) {
                return Err(Fail::Again);
            }
            let msg = http_error(status, &body, self);
            if status == 400 && is_cyber_refusal(&low) {
                return Err(Fail::Refused { why: msg });
            }
            if is_overflow(status, &low) {
                return Err(Fail::Fatal(LlmError::ContextOverflow(msg)));
            }
            // The image stays in the history, so without this every later
            // message would fail as well.
            let images = req.msgs.iter().any(|m| match m {
                Msg::User { text } => picture::count(text) > 0,
                Msg::Tool { name, content, .. } => name == crate::computer::TOOL && picture::count(content) > 0,
                _ => false,
            });
            if images && about_images(status, &low) && !self.blind.swap(true, Ordering::Relaxed) {
                on(Delta::Notice(format!("{msg}. Asking again without the images: {} does not seem to take them", self.model)));
                return Err(Fail::Again);
            }
            // An exhausted balance is reported as 429 but will not clear by waiting.
            let quota = low.contains("insufficient_quota") || low.contains("insufficient balance");
            return Err(if matches!(status, 408 | 409 | 429 | 500..=599) && !quota {
                Fail::Transient(msg, after)
            } else {
                Fail::Fatal(LlmError::Other(msg))
            });
        }
        let mut acc: Box<dyn Accumulate> = match self.provider.api {
            Api::Chat => Box::new(chat::Acc::default()),
            Api::Responses => Box::new(responses::Acc::default()),
        };
        let is_json =
            resp.headers().get("content-type").and_then(|v| v.to_str().ok()).is_some_and(|c| c.contains("application/json"));
        let mut body = resp.bytes_stream();
        let mut sse = sse::Parser::default();
        let mut plain = Vec::new();
        let mut out = Vec::new();
        let mut first = true;
        loop {
            let chunk = tokio::select! {
                c = tokio::time::timeout(if first { FIRST_BYTE } else { IDLE }, body.next()) => match c {
                    Err(_) => return Err(Fail::Transient("the provider stopped sending data".into(), None)),
                    Ok(None) => break,
                    Ok(Some(Err(e))) => {
                        return Err(Fail::Transient(format!("connection lost: {}", root(&e)), None));
                    }
                    Ok(Some(Ok(c))) => c,
                },
                _ = cancel.cancelled() => {
                    let mut r = acc.finish();
                    r.stop = Stop::Cancelled;
                    r.msg.calls.clear(); // possibly cut off mid-argument
                    r.msg.replay = Value::Null;
                    return Ok(r);
                }
            };
            first = false;
            if is_json {
                plain.extend_from_slice(&chunk);
                continue;
            }
            let mut end = false;
            for data in sse.push(&chunk) {
                if data == "[DONE]" {
                    end = true;
                    break;
                }
                let Ok(v) = serde_json::from_str::<Value>(&data) else { continue };
                acc.push(&v, &mut out).map_err(|e| self.stream_error(e))?;
                out.drain(..).for_each(&mut *on);
            }
            if end {
                break;
            }
        }
        if is_json {
            // The server ignored `stream` and answered in one piece.
            let v: Value = serde_json::from_slice(&plain)
                .map_err(|e| Fail::Fatal(LlmError::Other(format!("unreadable reply from the provider: {e}"))))?;
            acc.push(&v, &mut out).map_err(|e| self.stream_error(e))?;
            out.drain(..).for_each(&mut *on);
        } else if !acc.finished() {
            return Err(Fail::Transient("the reply ended before it was complete".into(), None));
        }
        Ok(acc.finish())
    }

    fn stream_error(&self, e: String) -> Fail {
        let low = e.to_lowercase();
        if is_cyber_refusal(&low) {
            return Fail::Refused { why: e };
        }
        if is_overflow(400, &low) {
            Fail::Fatal(LlmError::ContextOverflow(e))
        } else if low.contains("overloaded")
            || low.contains("rate limit")
            || low.contains("timeout")
            || low.contains("server_error")
        {
            Fail::Transient(e, None)
        } else {
            Fail::Fatal(LlmError::Other(e))
        }
    }
}

enum Fail {
    Transient(String, Option<Duration>),
    Fatal(LlmError),
    Refused { why: String },
    Again,
}

fn cancelled() -> Reply {
    Reply { msg: Assistant::default(), usage: None, stop: Stop::Cancelled, served_by: None }
}

fn is_cyber_refusal(error: &str) -> bool {
    error.contains("refusal") && (error.contains("cyber") || error.contains("violative cyber content"))
}

/// Whether a request was refused because of the images in it.
fn about_images(status: u16, low: &str) -> bool {
    matches!(status, 400 | 404 | 415 | 422 | 500 | 501)
        && ["image", "vision", "multimodal", "multi-modal", "content must be a string", "expected a string"]
            .iter()
            .any(|p| low.contains(p))
}

fn is_overflow(status: u16, low: &str) -> bool {
    matches!(status, 400 | 413 | 422)
        && [
            "context_length_exceeded",
            "maximum context",
            "context length",
            "context window",
            "context size",
            "prompt is too long",
            "too many tokens",
            "exceeds the maximum number of tokens",
        ]
        .iter()
        .any(|p| low.contains(p))
}

/// The context limit that an overflow error mentions, as in `213462 tokens >
/// 200000 maximum` or `maximum context length is 128000 tokens`.
pub fn stated_limit(e: &str) -> Option<usize> {
    let low = e.to_lowercase().replace(',', "");
    let number = |s: &str| {
        let digits: String = s.trim_start().chars().take_while(char::is_ascii_digit).collect();
        digits.parse::<usize>().ok().filter(|n| (4096..=100_000_000).contains(n))
    };
    ["maximum context length is", "context window of", "context length of", "limit of", ">"]
        .iter()
        .find_map(|p| number(low.split_once(p)?.1))
}

/// The innermost cause carries the useful part ("connection refused").
fn root(e: &dyn std::error::Error) -> String {
    let mut c = e;
    while let Some(n) = c.source() {
        c = n;
    }
    c.to_string()
}

fn explain(e: &reqwest::Error, url: &str) -> String {
    if e.is_connect() && crate::config::is_local(url) {
        return format!("nothing is listening at {url}. Is the local model server running?");
    }
    format!("cannot reach {url}: {}", root(e))
}

/// Pull the human-readable part out of an error body.
fn http_error(status: u16, body: &str, c: &Client) -> String {
    let v: Value = serde_json::from_str(body).unwrap_or(Value::Null);
    let v = if v.is_array() { v[0].clone() } else { v };
    let mut msg = [&v["error"]["message"], &v["message"], &v["detail"], &v["error"]]
        .iter()
        .find_map(|m| m.as_str())
        .map(String::from)
        .unwrap_or_else(|| body.chars().take(300).collect());
    // OpenRouter hides the upstream reason one level down.
    if let Some(raw) = v["error"]["metadata"]["raw"].as_str() {
        msg = format!("{msg}: {}", raw.chars().take(300).collect::<String>());
    }
    let hint = match status {
        401 | 403 => format!(" (check the API key for `{}`)", c.provider_id),
        404 => format!(" (is `{}` a model there, and does the base URL end in /v1?)", c.model),
        _ if msg.to_lowercase().contains("support tools") => " (Riven needs a model with tool calling)".into(),
        _ => String::new(),
    };
    format!("HTTP {status}: {}{hint}", msg.trim())
}

/// A rough count, used only until the provider reports real usage.
pub fn estimate_tokens(s: &str) -> usize {
    s.len().div_ceil(4)
}

pub fn msg_tokens(m: &Msg) -> usize {
    8 + match m {
        Msg::User { text } => estimate_tokens(text) + picture::count(text) * picture::TOKENS,
        Msg::Assistant(a) => estimate_tokens(&a.text) + a.calls.iter().map(|c| 12 + estimate_tokens(&c.args)).sum::<usize>(),
        Msg::Tool { name, content, .. } if name == crate::computer::TOOL => {
            estimate_tokens(content) + picture::count(content) * picture::TOKENS
        }
        Msg::Tool { content, .. } => estimate_tokens(content),
    }
}

#[cfg(test)]
mod tests {
    use super::{Client, Provider, model_is_claude, stated_limit};

    #[test]
    fn fallback_is_limited_to_claude_and_can_be_disabled() {
        assert!(model_is_claude("claude-opus-5-6") && model_is_claude("anthropic/claude-opus-5.6"));
        assert!(!model_is_claude("my-model"));
        for (chosen, want) in [
            (Some("claude-opus-5-5".to_string()), "claude-opus-5-5"),
            (Some(String::new()), "claude-opus-4-8"),
            (None, "claude-opus-4-8"),
        ] {
            let p = Provider { base_url: "http://example.test/v1".into(), cyber_fallback: chosen, ..Default::default() };
            assert_eq!(super::fallback_model(&Client::new("p", p, "claude-opus-5-6".into()).unwrap()).unwrap(), want);
        }
    }

    #[test]
    fn limits_are_read_from_errors() {
        assert_eq!(stated_limit("prompt is too long: 213462 tokens > 200000 maximum"), Some(200_000));
        assert_eq!(stated_limit("This model's maximum context length is 128,000 tokens. However"), Some(128_000));
        assert_eq!(stated_limit("context_length_exceeded"), None);
        assert_eq!(stated_limit("HTTP 400: limit of 3 images"), None);
    }
}
