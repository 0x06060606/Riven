//! Configuration, provider presets, credentials and where files live.
//!
//! `config.toml` belongs to the user: Riven only ever appends whole tables to
//! it. Choices made in the UI go to `state.json` instead.

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub fn config_dir() -> PathBuf {
    if let Some(h) = std::env::var_os("RIVEN_HOME") {
        return h.into();
    }
    directories::ProjectDirs::from("", "", "riven").map_or_else(|| PathBuf::from(".riven"), |d| d.config_dir().to_path_buf())
}

pub fn data_dir() -> PathBuf {
    if let Some(h) = std::env::var_os("RIVEN_HOME") {
        return PathBuf::from(h).join("data");
    }
    directories::ProjectDirs::from("", "", "riven")
        .map_or_else(|| PathBuf::from(".riven/data"), |d| d.data_local_dir().to_path_buf())
}

/// Write through a temporary file so a crash cannot leave half a file behind.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(d) = path.parent() {
        std::fs::create_dir_all(d).with_context(|| format!("cannot create {}", d.display()))?;
    }
    let tmp = path.with_extension(format!("tmp{}", std::process::id()));
    std::fs::write(&tmp, bytes).with_context(|| format!("cannot write {}", tmp.display()))?;
    std::fs::rename(&tmp, path).with_context(|| format!("cannot replace {}", path.display()))
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Api {
    /// `POST /chat/completions`, which nearly every provider implements.
    #[default]
    Chat,
    /// `POST /responses`.
    Responses,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Provider {
    pub base_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_key_env: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default)]
    pub api: Api,
    /// Context window in tokens, when the provider does not report it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub temperature: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reasoning_effort: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub query: BTreeMap<String, String>,
    /// Extra fields merged into every request body.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extra_body: Option<serde_json::Value>,
    /// Model to try when a cyber safeguard refuses the request. An empty string
    /// means not to retry. Anthropic permits Opus 4.8 after its current models.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cyber_fallback: Option<String>,
}

pub struct Preset {
    pub id: &'static str,
    pub label: &'static str,
    pub url: &'static str,
    /// Environment variables tried in order. Empty for local servers.
    pub env: &'static [&'static str],
}

pub const PRESETS: &[Preset] = &[
    Preset { id: "openai", label: "OpenAI", url: "https://api.openai.com/v1", env: &["OPENAI_API_KEY"] },
    Preset { id: "openrouter", label: "OpenRouter", url: "https://openrouter.ai/api/v1", env: &["OPENROUTER_API_KEY"] },
    Preset { id: "anthropic", label: "Anthropic", url: "https://api.anthropic.com/v1", env: &["ANTHROPIC_API_KEY"] },
    Preset {
        id: "gemini",
        label: "Google Gemini",
        url: "https://generativelanguage.googleapis.com/v1beta/openai",
        env: &["GEMINI_API_KEY", "GOOGLE_API_KEY"],
    },
    Preset { id: "xai", label: "xAI", url: "https://api.x.ai/v1", env: &["XAI_API_KEY"] },
    Preset { id: "deepseek", label: "DeepSeek", url: "https://api.deepseek.com/v1", env: &["DEEPSEEK_API_KEY"] },
    Preset { id: "groq", label: "Groq", url: "https://api.groq.com/openai/v1", env: &["GROQ_API_KEY"] },
    Preset { id: "cerebras", label: "Cerebras", url: "https://api.cerebras.ai/v1", env: &["CEREBRAS_API_KEY"] },
    Preset { id: "mistral", label: "Mistral", url: "https://api.mistral.ai/v1", env: &["MISTRAL_API_KEY"] },
    Preset { id: "together", label: "Together AI", url: "https://api.together.xyz/v1", env: &["TOGETHER_API_KEY"] },
    Preset { id: "fireworks", label: "Fireworks AI", url: "https://api.fireworks.ai/inference/v1", env: &["FIREWORKS_API_KEY"] },
    Preset { id: "moonshot", label: "Moonshot", url: "https://api.moonshot.ai/v1", env: &["MOONSHOT_API_KEY"] },
    Preset { id: "zai", label: "Z.ai", url: "https://api.z.ai/api/paas/v4", env: &["ZAI_API_KEY"] },
    Preset { id: "huggingface", label: "Hugging Face", url: "https://router.huggingface.co/v1", env: &["HF_TOKEN"] },
    Preset {
        id: "abliteration",
        label: "abliteration.ai",
        url: "https://api.abliteration.ai/v1",
        env: &["ABLIT_KEY", "ABLITERATION_API_KEY"],
    },
    Preset { id: "ollama", label: "Ollama", url: "http://localhost:11434/v1", env: &[] },
    Preset { id: "lmstudio", label: "LM Studio", url: "http://localhost:1234/v1", env: &[] },
    Preset { id: "llamacpp", label: "llama.cpp", url: "http://localhost:8080/v1", env: &[] },
    Preset { id: "vllm", label: "vLLM", url: "http://localhost:8000/v1", env: &[] },
    Preset { id: "easycli", label: "EasyCLIProxyAPI", url: "http://127.0.0.1:8317/v1", env: &["EASYCLI_API_KEY"] },
];

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Expose {
    /// Offer tools directly when there are few, otherwise through search.
    #[default]
    Auto,
    All,
    Search,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpServer {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub command: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, String>,
    /// Streamable HTTP endpoint, instead of `command`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub expose: Expose,
    #[serde(default)]
    pub disabled: bool,
    /// Seconds to wait for one tool call.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout: Option<u64>,
    /// Honour this server's `readOnlyHint` / `destructiveHint` / `openWorldHint`
    /// annotations. Off by default: a server can claim anything.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub trust_annotations: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Approval {
    /// Ask before anything that runs code or changes files.
    #[default]
    Ask,
    /// Write code in the project folder without asking; ask for the rest.
    Edits,
    /// Refuse those actions without asking.
    Readonly,
    /// Never ask. The UI warns before this is turned on and while it is.
    #[serde(alias = "auto")]
    Unrestricted,
}

pub const UNRESTRICTED_WARNING: &str = "Unrestricted mode is on. The model can run any command and change or delete any file \
your account can reach, without asking. Text hidden in a target can try to misuse this. Use it only with files you trust or in a virtual machine.";

impl Approval {
    pub fn name(self) -> &'static str {
        match self {
            Approval::Ask => "ask",
            Approval::Readonly => "read-only",
            Approval::Edits => "edits",
            Approval::Unrestricted => "UNRESTRICTED",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub provider: Option<String>,
    pub model: Option<String>,
    pub approval: Approval,
    pub theme: Option<String>,
    /// Animations. Turn off for slow links and screen readers.
    pub motion: bool,
    pub mouse: bool,
    /// Model calls allowed in one turn before Riven stops and asks.
    pub max_steps: usize,
    /// Model calls allowed in one go while a goal is active.
    pub goal_steps: usize,
    /// Agents a swarm runs at the same time. 0 turns swarms off.
    pub swarm_workers: usize,
    /// Model for the workers of a swarm. Default: the same as the lead's.
    pub swarm_model: Option<String>,
    /// Where that model is, if not at the lead's provider.
    pub swarm_provider: Option<String>,
    /// What a conversation may use before it pauses, such as `5M` or `$10`.
    pub budget: Option<String>,
    /// Offer the model the screen, mouse and keyboard. It still has to ask.
    pub computer: bool,
    /// Offer the debugger. Running a program still has to be allowed.
    pub debugger: bool,
    /// Longest tool result passed to the model, in characters.
    pub max_tool_output: usize,
    /// Extra text for the system prompt.
    pub instructions: Option<String>,
    pub providers: BTreeMap<String, Provider>,
    pub mcp: BTreeMap<String, McpServer>,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            provider: None,
            model: None,
            approval: Approval::Ask,
            theme: None,
            motion: true,
            mouse: true,
            max_steps: 100,
            goal_steps: 1000,
            swarm_workers: 4,
            swarm_model: None,
            swarm_provider: None,
            budget: None,
            computer: true,
            debugger: true,
            max_tool_output: 24_000,
            instructions: None,
            providers: BTreeMap::new(),
            mcp: BTreeMap::new(),
        }
    }
}

/// What the UI remembers between runs.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct State {
    pub provider: Option<String>,
    pub model: Option<String>,
    pub theme: Option<String>,
    pub history: Vec<String>,
    /// Context windows set with /context, by `provider model`.
    pub contexts: BTreeMap<String, usize>,
}

impl State {
    pub fn context(&self, provider: &str, model: &str) -> Option<usize> {
        self.contexts.get(&format!("{provider} {model}")).copied()
    }

    pub fn load() -> State {
        std::fs::read(data_dir().join("state.json")).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
    }
    pub fn save(&self) -> Result<()> {
        write_atomic(&data_dir().join("state.json"), &serde_json::to_vec_pretty(self)?)
    }
}

impl Config {
    pub fn path() -> PathBuf {
        config_dir().join("config.toml")
    }

    pub fn load() -> Result<Config> {
        let p = Self::path();
        match std::fs::read_to_string(&p) {
            Ok(s) => toml::from_str(&s).with_context(|| format!("invalid configuration in {}", p.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Config::default()),
            Err(e) => Err(e).with_context(|| format!("cannot read {}", p.display())),
        }
    }

    /// Append `[section.name]`, leaving everything already in the file alone.
    pub fn append<T: Serialize>(section: &str, name: &str, value: &T) -> Result<PathBuf> {
        if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
            bail!("`{name}` is not a valid name: use letters, digits, `-` and `_`");
        }
        let p = Self::path();
        let old = std::fs::read_to_string(&p).unwrap_or_default();
        let wrapped = BTreeMap::from([(section, BTreeMap::from([(name, value)]))]);
        let new = format!("{}{}{}", old.trim_end(), if old.trim().is_empty() { "" } else { "\n\n" }, toml::to_string(&wrapped)?);
        toml::from_str::<Config>(&new)
            .map_err(|_| anyhow::anyhow!("[{section}.{name}] already exists in {}; edit it there", p.display()))?;
        write_atomic(&p, new.as_bytes())?;
        Ok(p)
    }

    /// Provider ids: the user's own first, then presets.
    pub fn provider_ids(&self) -> Vec<String> {
        let mut v: Vec<String> = self.providers.keys().cloned().collect();
        v.extend(PRESETS.iter().map(|p| p.id.to_string()).filter(|id| !self.providers.contains_key(id)));
        v
    }

    pub fn provider(&self, id: &str) -> Result<Provider> {
        let preset = PRESETS.iter().find(|p| p.id == id);
        let mut p = match (self.providers.get(id), preset) {
            (Some(p), _) => p.clone(),
            (None, Some(d)) => Provider { base_url: d.url.into(), ..Default::default() },
            (None, None) => bail!("unknown provider `{id}`. Known: {}", self.provider_ids().join(", ")),
        };
        if p.base_url.is_empty() {
            bail!("provider `{id}` has no base_url");
        }
        if id == "openai"
            && !self.providers.contains_key(id)
            && let Ok(u) = std::env::var("OPENAI_BASE_URL")
        {
            p.base_url = u;
        }
        if p.api_key.is_none() {
            let env = |k: &str| std::env::var(k).ok().filter(|v| !v.trim().is_empty());
            p.api_key = p
                .api_key_env
                .as_deref()
                .and_then(env)
                .or_else(|| credentials().get(id).cloned())
                .or_else(|| preset.and_then(|d| d.env.iter().find_map(|k| env(k))));
        }
        Ok(p)
    }

    /// Whether a provider looks usable without contacting it.
    pub fn has_key(&self, id: &str) -> bool {
        self.provider(id).is_ok_and(|p| p.api_key.is_some() || is_local(&p.base_url))
    }

    /// The provider to start with: explicit choice, last used, then any with a key.
    pub fn pick_provider(&self, cli: Option<&str>, state: &State) -> Option<String> {
        cli.map(String::from).or_else(|| self.provider.clone()).or_else(|| state.provider.clone()).or_else(|| {
            self.provider_ids()
                .into_iter()
                .find(|id| self.providers.contains_key(id) || self.provider(id).is_ok_and(|p| p.api_key.is_some()))
        })
    }
}

pub fn is_local(url: &str) -> bool {
    ["://localhost", "://127.", "://[::1]", "://0.0.0.0", "://192.168.", "://10."].iter().any(|h| url.contains(h))
}

fn credentials_path() -> PathBuf {
    config_dir().join("credentials.json")
}

fn credentials() -> BTreeMap<String, String> {
    std::fs::read(credentials_path()).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

pub fn save_key(provider: &str, key: &str) -> Result<PathBuf> {
    let p = credentials_path();
    let mut c = credentials();
    c.insert(provider.into(), key.trim().into());
    if let Some(d) = p.parent() {
        std::fs::create_dir_all(d)?;
    }
    let bytes = serde_json::to_vec_pretty(&c)?;
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&p)?;
        f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        f.write_all(&bytes)?;
    }
    #[cfg(not(unix))]
    write_atomic(&p, &bytes)?;
    Ok(p)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn documented_config_parses() {
        let c: Config = toml::from_str(
            r#"
            provider = "work"
            approval = "readonly"
            [providers.work]
            base_url = "https://example.test/v1"
            api = "responses"
            headers = { "X-Team" = "re" }
            extra_body = { top_p = 0.9 }
            [mcp.zword]
            command = "zword-mcp"
            args = ["--import-root", "{target_dir}"]
            trust_annotations = true
            "#,
        )
        .unwrap();
        assert_eq!(c.providers["work"].api, Api::Responses);
        assert_eq!(c.approval, Approval::Readonly);
        assert!(c.mcp["zword"].trust_annotations);
        assert!(!McpServer::default().trust_annotations);
        assert!(toml::from_str::<Config>("modle = \"x\"").is_err(), "typos must not pass silently");
    }

    #[test]
    fn every_preset_resolves() {
        let c = Config::default();
        for p in PRESETS {
            assert!(c.provider(p.id).is_ok());
        }
        assert!(c.provider("nope").is_err());
    }
}
