# Riven

**Split binaries open.** Riven is an AI harness for reverse engineering: an agent, a native analysis engine and a fast terminal UI in one Rust program. It works with any provider that speaks the OpenAI API.

![Riven explaining how a program saves files, with the code it read beside the answer](assets/session.svg)

- **Useful on its own.** Riven parses PE, ELF and Mach-O and disassembles x86, x64 and arm64 without any other tool installed. `shell32.dll`, with 1.9 million instructions, takes about 30 ms to analyse on a desktop PC.
- **Stronger with engines.** Connect [zword](https://github.com/sai2fast/zword), [REA](https://github.com/morluto/rea) or any other MCP server for decompilation, .NET, Android, firmware and more.
- **Shows its work.** The code view follows the agent, and the strip at the top marks where in the file it has looked. Click any address to go there.
- **Remembers.** Names, comments and findings are saved per file hash, and appear in every later disassembly.
- **Asks first.** Nothing that runs a command or changes a file happens without your approval.

## Install

You need a recent stable [Rust](https://rustup.rs) toolchain and a C compiler.

```sh
cargo install --path .
```

## Start

Set your provider's API key, then open a binary:

```powershell
$env:OPENAI_API_KEY = "..."
riven C:\samples\app.exe
```

Riven asks for a model the first time and remembers it. You can also browse a binary with no provider at all.

![The inspector showing sections, entropy, hardening and imports](assets/start.svg)

| Key | Action |
|---|---|
| Enter | Send. While Riven is working, your message is delivered at the next step |
| Tab | Move to the inspector |
| `/` and `@` | Commands, and mentioning a function |
| Ctrl+P | Command palette, with ready-made questions |
| Ctrl+O | Expand tool output |
| Shift+Tab | Switch approval mode |
| Esc | Interrupt |
| F1 | All keys and commands |

Drag to select and copy. Drop a file on the terminal and press Enter to open it.

## Providers

These work as soon as their key is in the environment, or after you enter it with `/provider`:

`openai` · `openrouter` · `anthropic` · `gemini` · `xai` · `deepseek` · `groq` · `cerebras` · `mistral` · `together` · `fireworks` · `moonshot` · `zai` · `huggingface` · `abliteration`

Local servers need no key: `ollama` · `lmstudio` · `llamacpp` · `vllm`

Add any other endpoint:

```sh
riven provider add work https://llm.example.com/v1 --key-env WORK_API_KEY --model some-model
```

The model must support tool calling. With Ollama, raise the context length (`num_ctx`) to at least 32k, because its default can silently drop the start of a conversation.

## Engines

Engines are MCP servers. To add zword with access to the folder of the file you open:

```sh
riven mcp add zword -- zword-mcp --store "{data_dir}/zword" --import-root "{target_dir}" --tools compact
riven mcp add rea -- npx -y rea-agents mcp
```

`{target_dir}`, `{target}`, `{cwd}` and `{data_dir}` are filled in when Riven starts. `riven mcp list` also shows servers you already use in Claude Code or Cursor, and `riven mcp import <name>` copies one.

An engine with more than 32 tools, such as REA, is offered to the model through search instead of all at once, so it does not fill the context window.

## Without the UI

```sh
riven run "Where does this program check its licence?" -t app.exe   # answer on standard output
riven analyze app.exe                                               # overview, no model
riven tool xrefs '{"target": "CreateFileW"}' -t app.exe             # one tool, no model
riven doctor                                                        # check providers and engines
```

## Configuration

`riven doctor` prints where `config.toml` lives. Everything in it is optional:

```toml
provider = "work"
approval = "ask"            # ask, readonly or auto
theme = "rift"              # rift, abyss, phosphor or bone
motion = true               # animations
max_steps = 100             # model calls per turn before pausing
instructions = "Prefer short answers."

[providers.work]
base_url = "https://llm.example.com/v1"
api_key_env = "WORK_API_KEY"
model = "some-model"
api = "chat"                # or "responses"
context = 200000            # when the provider does not report it
reasoning_effort = "high"
headers = { "X-Team" = "re" }
extra_body = { top_p = 0.9 }

[mcp.zword]
command = "zword-mcp"
args = ["--import-root", "{target_dir}"]
expose = "auto"             # auto, all or search
```

Set `RIVEN_HOME` to keep configuration and data in one folder.

## Safety

- Riven never runs the target by itself. Commands, file writes and patches need your approval, and patches always go to a new file.
- An engine's tools run without asking only if the engine declares them read-only, or non-destructive and local.
- Text inside a target can try to give the model instructions. Riven tells the model to treat it as data, and removes control characters before showing it. That lowers the risk but does not remove it, so read a command before you approve it.
- Approved commands run with your own permissions, not in a sandbox. Use a virtual machine for malware.
- What the agent reads from a target, including its path, is sent to your model provider. Use a local model for confidential files.
- Keys entered in the UI are stored as plain text in `credentials.json`. Environment variables avoid that.

Only analyse software you own or are authorised to examine.

## Limits of the built-in engine

- It disassembles but does not decompile. Use an engine for pseudocode.
- References through computed addresses are not found, so "no references" is not proof that something is unused.
- Pointers in arm64e and other Mach-O files with chained fixups are not resolved.
- Strings are ASCII and UTF-16 with Latin text only.

## Development

```sh
cargo test
cargo run --release --example shot -- out.svg --open app.exe
```

The tests run the agent against a scripted provider and drive the real program in a pseudo-terminal. `shot` draws the interface to an SVG, which is how the pictures above were made.
