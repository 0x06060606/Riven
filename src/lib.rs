//! Riven: an AI harness for reverse engineering.

pub mod agent;
pub mod config;
pub mod goal;
pub mod llm;
pub mod mcp;
pub mod re;
pub mod session;
pub mod tools;
pub mod tui;
pub mod workspace;

use config::{Config, Provider, State};

/// The model to use with a provider. A remembered model only counts for the
/// provider it was chosen with.
pub fn pick_model(cfg: &Config, state: &State, id: &str, p: &Provider, cli: Option<&str>) -> Option<String> {
    let mine = cfg.provider.as_deref().is_none_or(|c| c == id);
    cli.map(String::from)
        .or_else(|| state.model.clone().filter(|_| state.provider.as_deref() == Some(id)))
        .or_else(|| p.model.clone())
        .or_else(|| cfg.model.clone().filter(|_| mine))
}

/// Context window: configured, reported by the provider, or a safe default.
pub async fn window(c: &llm::Client) -> usize {
    if let Some(n) = c.provider.context {
        return n;
    }
    let list = tokio::time::timeout(std::time::Duration::from_secs(6), c.models()).await;
    list.ok()
        .and_then(Result::ok)
        .and_then(|l| l.into_iter().find(|m| m.id == c.model))
        .and_then(|m| m.context)
        .unwrap_or(agent::DEFAULT_CONTEXT)
}
