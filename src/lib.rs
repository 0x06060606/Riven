//! Riven: an AI harness for reverse engineering.

pub mod agent;
pub mod budget;
pub mod computer;
pub mod config;
pub mod debug;
pub mod goal;
pub mod llm;
pub mod mcp;
pub mod picture;
pub mod re;
pub mod session;
pub mod swarm;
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

/// Context windows of common models, for providers that do not report them,
/// such as proxies. Where plans or sources differ, this is the smaller size. The
/// first match counts.
const WINDOWS: &[(&str, usize)] = &[
    ("abliterated-model-large-flash", 1_000_000),
    ("arlen-1", 1_000_000),
    ("claude-fable-", 1_000_000),
    ("claude-mythos-", 1_000_000),
    ("claude-opus-5", 1_000_000),
    ("claude-opus-4-6-thinking", 200_000),
    ("claude-opus-4-6", 1_000_000),
    ("claude-opus-4-7", 1_000_000),
    ("claude-opus-4-8", 1_000_000),
    ("claude-sonnet-5", 1_000_000),
    ("claude-haiku-5", 1_000_000),
    ("claude-opus-4", 200_000),
    ("claude-sonnet-4", 200_000),
    ("claude-haiku-4", 144_000),
    ("gemini-2-5-", 1_000_000),
    ("gemini-3-", 1_000_000),
    ("gemini-4-", 1_000_000),
    ("gpt-5", 272_000),
    ("gpt-6", 272_000),
    ("grok-4-", 500_000),
    ("kimi-k2-5", 262_144),
    ("kimi-k2-6", 262_144),
    ("kimi-k2-7", 262_144),
    ("kimi-k2-8", 1_000_000),
    ("kimi-k3-256k", 262_144),
    ("kimi-k3", 1_000_000),
];

/// The context window a model is known to have, going by its name.
pub fn known_window(model: &str) -> Option<usize> {
    // `anthropic/claude-opus-5.6` and `claude-opus-5-6` are the same model.
    let name = model.rsplit('/').next().unwrap_or(model).to_lowercase().replace('.', "-");
    WINDOWS.iter().find(|w| name.starts_with(w.0)).map(|w| w.1)
}

/// Context window: configured, reported by the provider, known for the model,
/// or a safe default.
pub async fn window(c: &llm::Client, state: &State) -> usize {
    if let Some(n) = state.context(&c.provider_id, &c.model).or(c.provider.context) {
        return n;
    }
    let list = tokio::time::timeout(std::time::Duration::from_secs(6), c.models()).await;
    list.ok()
        .and_then(Result::ok)
        .and_then(|l| l.into_iter().find(|m| m.id == c.model))
        .and_then(|m| m.context)
        .or_else(|| known_window(&c.model))
        .unwrap_or(agent::DEFAULT_CONTEXT)
}

#[cfg(test)]
mod tests {
    use super::known_window;

    #[test]
    fn windows_go_by_the_name() {
        for m in ["claude-opus-5-6", "anthropic/claude-opus-5.6", "claude-opus-5-6-high", "Claude-Fable-5-2"] {
            assert_eq!(known_window(m), Some(1_000_000), "{m}");
        }
        assert_eq!(known_window("claude-opus-4-5-20251101"), Some(200_000));
        assert_eq!(known_window("claude-opus-4-6-thinking"), Some(200_000));
        assert_eq!(known_window("gpt-6.2-sol"), Some(272_000));
        assert_eq!(known_window("arlen-1"), Some(1_000_000));
        assert_eq!(known_window("my-own-model"), None);
    }
}
