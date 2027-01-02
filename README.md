# Riven

**Split binaries open.** Riven is an AI harness for reverse engineering: an agent, a native analysis engine and a fast terminal UI in one Rust program. It works with any provider that speaks the OpenAI API.

![Riven explaining how a program saves files, with the code it read beside the answer](assets/session.svg)

- **Useful on its own.** Riven parses PE, ELF and Mach-O and disassembles x86, x64 and arm64 without any other tool installed. `shell32.dll`, with 1.9 million instructions, takes about 30 ms to analyse on a desktop PC.
- **Stronger with engines.** Connect [zword](https://github.com/sai2fast/zword), [REA](https://github.com/morluto/rea) or any other MCP server for decompilation, .NET, Android, firmware and more.
- **Shows its work.** The code view follows the agent, and the strip at the top marks where in the file it has looked. Click any address to go there.
- **Works on whole folders.** Open every binary of a program at once. The agent searches across them, and calls lead from one file into the next.
- **Writes code.** It can rewrite a function, a library or a program in Rust or any other language, with diffs, undo and progress tracking, and [compare the result with the original](#proving-a-rewrite).
- **Works in parallel.** A [swarm](#swarms) of agents can divide the functions of a binary between them.
- **Keeps up with updates.** [Notes carry over](#new-versions-and-structs) to the next version of a file, and structs are followed through the code.
- **Debugs.** On Windows it can [run a program under a debugger](#debugging), and find out which functions a click runs.
- **Uses the computer.** On Windows it can [see the screen and work the mouse and keyboard](#using-the-computer), with an overlay that shows what it does.
- **Remembers.** Names, comments and findings are saved per file hash, and appear in every later disassembly.
- **Asks first.** By default, nothing that runs a command or changes a file happens without your approval.

## Install

Download the archive for your system from the [latest release](https://github.com/0x06060606/Riven/releases/latest) and put `riven` somewhere on your `PATH`. There are builds for Windows (x64), Linux (x64 and arm64, glibc 2.35 or later) and macOS (Apple silicon and Intel). They are not signed, so Windows and macOS may warn about them. `SHA256SUMS` lets you check a download.

Every push to `main` that passes CI publishes a new build of that commit, tagged `v<version>-build.<n>` from the version in `Cargo.toml` and the GitHub Actions run number, for example `v0.1.0-build.42`. The title includes the short commit SHA. That release is marked latest, so the link above always has the newest green build.

To build it yourself you need a recent stable [Rust](https://rustup.rs) toolchain and a C compiler:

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
| Ctrl+V or Alt+V | Paste, also an [image](#images) |
| Ctrl+O | Expand tool output |
| Shift+Tab | Switch [approval mode](#approval-modes) |
| Esc | Interrupt |
| F1 | All keys and commands |

Drag to select and copy. Drop a file on the terminal and press Enter to open it.

## Images

Paste a screenshot into the message box to ask about it: an error message, a hex view, a dialog you want to find in the code. Alt+V always works. Ctrl+V works too where the terminal passes it on; Windows Terminal, for one, can keep it for itself. You can also drop an image file on the terminal, or use `/image` with or without a path.

The image appears as `[image 1280x720]`, wherever the cursor is, and Backspace removes it as a whole. PNG, JPEG, GIF, WebP and BMP work, and anything over 2048 pixels is scaled down. Images are kept in Riven's data folder, so that a resumed session still has them, and are sent to your model provider with every request of that conversation.

The model must be able to see images. If the provider refuses them, Riven says so and goes on without. Over SSH the clipboard is the remote computer's, so use `/image <path>` there.

## Workspaces

Open several files, or a folder. Riven finds the PE, ELF and Mach-O binaries in it and analyses them in parallel:

```sh
riven C:\samples\game\bin          # a folder
riven app.exe core.dll render.dll   # several files
```

The agent also opens files by itself. If you give it only `game.exe` and the trail leads to `bin\win64\launcher.dll`, it finds that file on disk, adds it to the workspace and carries on, without asking. It looks in the program's own folder. It does not search your home folder, Downloads or Windows on its own, though it can open any program or library on this computer whose full path it knows. Reading anything else outside what you opened [needs your approval](#approval-modes).

`/open` adds more at any time. The **Files** view lists the binaries and your code: Enter opens one, `/` filters, and Del removes a binary from the workspace without touching the file. In the Code view, Enter on an imported function continues in the file that implements it, and `b` comes back.

![The Files view next to a finished rewrite](assets/workspace.svg)

Very large folders are fine: all of `System32` (about 2,800 binaries) takes a few seconds and about 2 GB of memory. The largest files beyond that are analysed only when something asks for them.

## Writing code

Ask for what you want, for example:

> Rewrite core.dll in Rust as a cdylib with the same exports, with unit tests.

Code goes to the **project folder**: the first folder you open, or the one you choose with `/project` or `--project`. Each change is shown as a diff. `/undo` takes back the file changes of the last turn, though not the effects of commands.

Riven records which functions have been rewritten and where, and shows the share per binary. This is kept with the binary, so a long rewrite can continue in later sessions.

### Proving a rewrite

With an engine that can emulate functions, such as zword, `verified` is not the model's to give. Riven runs the original function in the emulator on the model's test cases and on variations of its own, runs the rewrite on the same inputs without telling it what is expected, and compares return values and every byte written to the buffers. Only when all of that agrees, on at least eight cases, is a function marked as verified. Running the rewrite needs the same approval as any command.

It is strong evidence, not a proof for every input. What a function writes to globals is not compared, calls into the system have to be replaced by stubs, and functions that work on large linked structures are hard to feed. Without such an engine, `verified` is only what the model says.

## New versions and structs

Names, comments, findings and structs belong to one exact file. When a program is updated, Riven recognises the earlier version by its name and offers to take the notes along: ask it to *carry the notes over*, or what changed since the last version. It matches functions by their code, strings and calls, and says which notes sit on code that changed. For this it saves a fingerprint of every function with your first note, so the old file need not exist any more. Between monthly builds of Windows libraries about 99% of the named functions are matched correctly. After a change of compiler it is far less.

**Structs** are shared by everyone who works on a file, swarms included. Once Riven knows that a register points at a `Player`, the disassembly shows `Player.health` beside `[rbx + 0x14]`, also after the pointer was copied, kept on the stack, or passed to another function. Offsets that are used but not explained yet are listed, which is how a layout is worked out step by step.

`/export ida` and `/export ghidra`, or `riven export app.exe --to ghidra`, write all of this as a script for those tools. The Ghidra one also types the arguments of functions, so its decompiler shows fields by name.

## Goals

For longer jobs, set an objective. Riven then keeps working until it is met, instead of stopping at each milestone:

```text
/goal Rewrite core.dll in Rust with the same exports, until all tests pass
```

The agent turns the objective into a checklist, and its progress shows above the message box. It cannot close the goal while an item is open, and the first time it reports the goal as met it is sent back to check the result with tools. That catches a lot, but it is still the model judging its own work, so look at the evidence it gives.

| Command | Action |
|---|---|
| `/goal <objective>` | Set a goal, replacing the current one |
| `/goal` | Show the goal and its checklist |
| `/goal pause`, `/goal resume` | Stop pursuing it, and go on |
| `/goal clear` | Drop it |

You can still send messages while it works. If the provider or your connection fails, a goal keeps trying for about an hour. It pauses when you press Esc, when any other error stops the turn, when the model stops three times in a row without getting on with it, and after 1,000 model calls (`goal_steps`). If the agent needs something only you can give, it says so and waits for your answer. The goal is saved with the session, and a reopened session waits for `/goal resume`.

A goal does not change what needs approval. In `ask` mode Riven waits for you at every edit and command, so `edits` suits most goals better. Long goals can use a lot of tokens.

In scripts, `riven run "..." --goal` does the same, and exits with status 2 if the goal is not met.

## Using the computer

On Windows, Riven can look at the screen and use mouse and keyboard, for programs that can only be operated or observed that way:

```text
/computer Open the settings of the program in front and tell me which options are greyed out
```

While it does, the edges of the screen glow, the pointer carries a Riven tag, and a bar at the bottom says what it is doing. **Esc stops it at once, whichever program is in front.** The overlay takes no clicks and is not in the screenshots the model gets.

- Riven asks before it first looks at the screen, and again before it first uses mouse or keyboard. A request it cannot parse is treated as control, not as safe. "Always" covers the rest of the conversation. `readonly` mode refuses control, and `unrestricted` does not ask.
- Screenshots show everything on that monitor and go to your model provider. Close what they should not show. Only the latest few are sent, and the files are deleted within about a day.
- Riven cannot click or type into the program its own terminal runs in, so it cannot answer its own questions. Everything else you can do with mouse and keyboard, it can do too. Use a virtual machine for anything risky.
- Text on the screen can try to give the model instructions. Riven tells it to treat that as data, but keep an eye on it.
- It cannot control programs that run as administrator unless Riven does too, and never the lock screen or administrator prompts.

The model must be able to see images, and should be good at finding its way around a screen. `computer = false` turns all of this off.

## Debugging

On 64-bit Windows, Riven can start a program under its debugger or attach to one that runs:

```text
/debug Find the function behind the Save button
/debug stop
```

It can set breakpoints, step, read registers and memory, show a struct with its values, log the arguments of calls, and trace which functions run while you do something. Addresses and names are those of the file, as everywhere else.

> [!WARNING]
> This really runs the program, with your rights. Debug malware only in a virtual machine.

- Riven asks for each program, and again for other arguments, before it starts or attaches, and again before continue, step, or any other debug action. A start it cannot resolve, or a request it cannot parse, still asks. `readonly` mode refuses it, and `unrestricted` does not ask.
- A program stands still while it is stopped at a breakpoint. `/debug stop` lets go: a program that Riven started ends, and one that it attached to goes on. The same happens when you leave Riven.
- 32-bit programs, and programs that run as administrator unless Riven does too, are out of reach. Programs that defend themselves against debuggers will notice it.

`debugger = false` turns this off.

## Swarms

For a job with many independent parts, let several agents work at the same time:

```text
/swarm Name every function in this binary
/swarm Rewrite the remaining functions of core.dll in Rust
```

The agent you talk to leads. It writes a brief, and either divides the work itself or has Riven split a binary's functions into batches, which keeps callers and callees together. Each worker then has a conversation of its own, so it reads its batch without filling up the others' context, and sends back a short report. The conversation shows what every worker is doing. The agent can also start a swarm on its own when a job is large enough.

- Four workers run at once and the rest of the batches wait. `swarm_workers` changes that, up to 32, and `0` turns swarms off. If your provider limits requests, use fewer.
- Workers share names, comments and findings as they make them. A project file belongs to the first worker that writes it, so that they do not overwrite each other.
- The [approval mode](#approval-modes) applies to workers too. The card says which one is asking, and "always" covers them all.
- Esc stops the whole swarm. What the workers named, recorded and wrote is kept, and `/undo` takes back their files together. Their conversations are not saved, only the reports.

A swarm is faster, not cheaper: every worker reads the brief and the overview again, and pays for its own context. `swarm_model` gives the workers a cheaper model than the one that leads, and `swarm_provider` says where it is if that is elsewhere.

## Budgets

`/budget 2M` lets the conversation use two million more new tokens, and `/budget $5` five dollars, if the provider reports prices. Swarms count as well. Input that the provider had cached does not count, because it is most of a long conversation and costs little. Riven says when 80% is used and pauses at the limit, goals included; `/budget 2M` again allows that much more, and `/budget off` removes it. Requests that are already running are finished, so it can go a little over.

`budget = "5M"` in the configuration gives every new conversation one, and `riven run --budget 2M` a single run.

## Approval modes

| Mode | Project code | Commands and other files |
|---|---|---|
| `ask` (default) | asks | asks |
| `edits` | writes without asking | asks |
| `readonly` | refuses | refuses |
| `unrestricted` | writes without asking | **runs without asking** |

Switch with Shift+Tab or `/approval`, or start with `--allow-edits` or `--unrestricted`.

> [!WARNING]
> In unrestricted mode the model can run any command and change or delete any file your account can reach. Text hidden in a target can try to misuse that. Use it only with files you trust or in a virtual machine. Riven asks you to confirm it, and shows a red marker while it is on.

Reading is free inside the project folder and whatever you opened. Anywhere else, for hidden files such as `.env`, and for network paths, Riven asks first in every mode except `unrestricted`. In `riven run`, which cannot ask, anything that would prompt is refused, including engine tools (unless that server has `trust_annotations = true`) and debug actions. Open the folder with `-t`, pass `--allow-edits` for project writes, or `--unrestricted` to allow the rest.

Files in hidden folders such as `.git`, and anything outside the project folder, are never covered by `edits`. The binaries under analysis are never overwritten in any mode by the file tools, but a command could still change them.

## Providers

These work as soon as their key is in the environment, or after you enter it with `/provider`:

`openai` · `openrouter` · `anthropic` · `gemini` · `xai` · `deepseek` · `groq` · `cerebras` · `mistral` · `together` · `fireworks` · `moonshot` · `zai` · `huggingface` · `abliteration`

Local servers need no key: `ollama` · `lmstudio` · `llamacpp` · `vllm`

Add any other endpoint:

```sh
riven provider add work https://llm.example.com/v1 --key-env WORK_API_KEY --model some-model
```

Riven compacts the conversation before it outgrows the model. If a provider does not report how much a model holds, as many proxies do not, Riven goes by the model's name, or assumes 128k. It says so when the size is only assumed. `/context` shows the size in use and why, and `/context 200k` sets it, for that model at that provider only.

When Anthropic's cyber safeguard declines a request, Riven tries `claude-opus-4-8` once. Its OpenAI-compatible endpoint can report that as an HTTP 400 or a content filter, not an API error. Ordinary dual-use work such as DLL injection, process inspection and game cheats is also covered by the system prompt, so the model need not refuse it merely for being a security technique. Set `cyber_fallback` on a provider to choose another model, or to an empty string to turn the retry off.

The model must support tool calling. With Ollama, raise the context length (`num_ctx`) to at least 32k, because its default can silently drop the start of a conversation.

## Engines

Engines are MCP servers. To add zword with access to the binaries you open:

```sh
riven mcp add zword -- zword-mcp --store "{data_dir}/zword" --import-root "{files}" --tools compact
riven mcp add rea -- npx -y rea-agents mcp
```

`{files}` is for engines that may only read one folder, as zword does. Riven copies a binary of the workspace there when a call names it, also one that was opened later, and points the call at the copy. Nothing else in your folders becomes readable. Copies are removed after a week.

`{target_dir}`, `{target}`, `{cwd}` and `{data_dir}` are filled in when Riven starts, and do not follow files you open later. `riven mcp list` also shows servers you already use in Claude Code or Cursor, and `riven mcp import <name>` copies one.

Riven gives the model each engine's own instructions, says when an engine is not available, and tells it to prefer a decompiler for longer functions. How much it uses an engine still depends on the model.

If an engine crashes, the next call to it starts it again. `/engines` shows the state of each one, and `/engines restart` starts those that failed.

An engine with more than 32 tools, such as REA, is offered to the model through search instead of all at once, so it does not fill the context window.

## Without the UI

```sh
riven run "Where does this program check its licence?" -t app.exe   # answer on standard output
riven run "Rewrite core.dll in Rust" -t . --allow-edits             # a folder, writing code
riven analyze app.exe                                               # overview, no model
riven export app.exe --to ida                                       # names and structs as a script
riven tool xrefs '{"target": "CreateFileW"}' -t app.exe             # one tool, no model
riven doctor                                                        # check providers and engines
```

## Configuration

`riven doctor` prints where `config.toml` lives. Everything in it is optional:

```toml
provider = "work"
approval = "ask"            # ask, edits, readonly or unrestricted
theme = "rift"              # rift, abyss, phosphor or bone
motion = true               # animations
max_steps = 100             # model calls per turn before pausing
goal_steps = 1000           # the same while a goal is active
swarm_workers = 4           # agents a swarm runs at once; 0 turns swarms off
swarm_model = "small-model" # model for the workers; default: the lead's
swarm_provider = "openai"   # where that is, if elsewhere
budget = "5M"               # what a new conversation may use
computer = true             # offer the screen, mouse and keyboard (Windows)
debugger = true             # offer the debugger (Windows)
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
cyber_fallback = "claude-opus-4-8"

[mcp.zword]
command = "zword-mcp"
args = ["--import-root", "{files}"]
expose = "auto"             # auto, all or search
# trust_annotations = true  # honour this server's read-only hints; default false
```

Set `RIVEN_HOME` to keep configuration and data in one folder.

## Safety

- Riven tells the model never to run the target unless you ask. Commands, file writes and patches follow the [approval mode](#approval-modes), and patches always go to a new file.
- An engine's tools need approval like any other action. Set `trust_annotations = true` on that server if you want its `readOnlyHint` (or non-destructive and local) annotations to skip the prompt. Off by default, because a server can claim anything. Swarm workers use the same classification as the lead.
- Text inside a target can try to give the model instructions. Riven tells the model to treat it as data, and removes control characters before showing it. That lowers the risk but does not remove it, so read a command before you approve it.
- Commands run with your own permissions, not in a sandbox. Use a virtual machine for malware.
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

The tests run the agent against a scripted provider and drive the real program in a pseudo-terminal. The analysis engine is checked against small programs in `tests/samples`, built from one C file for each platform; `build.sh` there rebuilds them with LLVM. `shot` draws the interface to an SVG, which is how the pictures above were made.

Each successful CI run on `main` already publishes a `v<version>-build.<n>` build of that commit. To cut a numbered version of its own, set it in `Cargo.toml`, run `cargo check` so that `Cargo.lock` follows, commit both, and push a tag with the same number:

```sh
git tag v0.2.0
git push origin v0.2.0
```

GitHub then runs all checks, builds every platform and publishes that tag. A tag with a suffix, such as `v0.2.0-beta.1`, becomes a pre-release. Starting the Release workflow by hand builds everything without publishing.
