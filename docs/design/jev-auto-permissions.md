# Jev auto-permissions and computer assist

Design spec. No code in this change.

Riven already asks before anything that runs a command or changes a file. This spec adds an optional mode where [Jev](https://docs.typesafe.ai/introduction), TypeSafe's System One judgment model, answers a small set of typed questions about each gated call. Deterministic Rust rules then auto-approve only when every answer is confidently safe. Uncertain, risky, missing, or failed judgments fall back to the existing approval card.

A second, independent feature uses Jev Box / Choice / Noul questions to locate click targets and verify screen state during Windows computer use. It never loosens the computer-use gate.

Jev is not a chat model. A request is `state` plus named typed questions; the response is typed answers with probabilities (and, for Choice / Score / Box, `confidence`). Questions in one request are evaluated in parallel against the same state. The decision always lives in Riven's code.

Sources used: TypeSafe introduction, primitives, Choice, Score, Noul, Box, Confidence, Images, Models, Quick start, System One API, request rules/errors (as of 2027-01-02). Anything not in those pages is marked **Open question**.

## 1. Goals

- Optional `auto-jev` approval mode that auto-approves a gated tool call only when Jev plus Rust rules agree it is confidently safe.
- Fail closed: no key, timeout, HTTP error, low confidence, or missing answer → ask the analyst (or refuse in `riven run`).
- `ask` stays the default. Auto mode is never written back as a silent default.
- A TUI badge that is always visible while auto mode is on.
- One decision hook covering the lead agent, swarm workers, and MCP tools.
- Transcript of *why* each auto-approval fired (questions, answers, confidence, rule id).
- Optional Jev assist for computer use (locate + verify) that stays inside today's `computer` approval and safety controls.
- Jev API keys only in the OS keychain or an environment variable; redacted from logs, notices, and session files.

## 2. Non-goals

- Replacing the main chat/completions model with Jev.
- Unrestricted mode, or a silent path around the analyst for `debug` / `computer`.
- Letting Jev override the hard denylist in §6.3.
- Fine-tuning Jev, or sending binary contents as the judgment state.
- A sandbox, a new OS permission model, or changing `edits` / `readonly` / `unrestricted`.
- Shipping a TypeSafe SDK. Call `POST https://api.typesafe.ai/v1/systemone` with the existing `reqwest` client.
- Persisting "always" auto-approvals across sessions (today `allowed` is already in-memory for the session).
- Auto-approving in `riven run` when there is no TUI *unless* `--auto-jev` (or config) is set and Jev actually auto-approves. No implied `--unrestricted`.

## 3. Current approval gate (where the hook plugs in)

Classification and consent are already separate. Classification is `Tools::risk`. Consent is `Agent::one`. Jev belongs in consent, after classification, before `Event::Approve`.

```
model tool call
    → Agent::run_calls          src/agent.rs
        → Agent::one            src/agent.rs   ← decision hook
            Tools::risk         src/tools/mod.rs
            readonly refuse
            Agent::claim        swarm file claims
            needed()?           mode + session "always" set
            Event::Approve      TUI card / riven run refuse
        → Agent::exec           actually runs the tool
```

### 3.1 Classification: `Tools::risk`

`src/tools/mod.rs`, `Tools::risk` (~line 127). Returns:

| `Risk` | Meaning |
|---|---|
| `Safe` | No consent. Native reads, MCP tools the server marked read-only / non-destructive-and-local. |
| `Read { what, scope }` | Outside the trusted workspace, hidden files, network paths. Data goes to the provider. |
| `Act { what, scope, edit }` | Runs code or changes files. `edit == true` only for ordinary project-folder writes (`scope == "edits"`). |

Special cases already in that `match`:

- `computer` → `computer::risk` (`src/computer/mod.rs` ~209). Look actions (`screenshot`, `zoom`, `windows`, `wait`) are `Read` with scope `SEE` (`"see the screen"`). Mouse/keyboard are `Act` with scope `CONTROL` (`"control the computer"`).
- `debug` → `debug::risk` (`src/debug/mod.rs` ~108). Only `start` and `attach` are `Act`. Later debug actions are `Safe` because the analyst already agreed to that process.
- `run_command` / `patch_bytes` / `check_rewrite` with a command → `Act`, not an edit.
- `write_file` / `edit_file` → `Act`; `edit` is true only inside the project folder. Remote paths and hidden files are never edits.
- Everything else → `Hub::risk` (`src/mcp.rs` ~322). `mcp_call` is unwrapped to the inner tool name. Unsafe unless `annotations.readOnlyHint` is true, or `destructiveHint == false` and `openWorldHint == false` (`src/mcp.rs` ~608).

`Workspace::may_read` (`src/workspace.rs` ~248) is the trusted-workspace test Jev must not replace: project folder (when chosen), plus files/folders the analyst opened.

### 3.2 Consent: `Agent::one`

`src/agent.rs` ~751–822, after `run_calls` groups neighbouring `Safe` calls for parallel execution.

Order today:

1. `Tools::risk`. `Safe` → `exec` immediately.
2. Cancelled → deny.
3. `Approval::Readonly` and not a `Read` → deny without asking.
4. `Agent::claim` (swarm: first writer owns a project file).
5. `needed()`: ask unless mode is `Unrestricted`, or (`Edits` and `edit`), or `scope` is already in the session `allowed` set.
6. Take `asking` (a tokio mutex shared with workers) so swarm cards are one at a time and "always" applies to waiters.
7. Re-check `needed()` (another worker may have just got "always").
8. `emit(Event::Approve { who, name, what, scope, reply })`. Inner MCP name is used when `c.name == "mcp_call"`.
9. Wait on `Decision::{Once, Always, No}`. `Always` inserts `scope` into `allowed`.

`Agent::exec` (~824) then dispatches: `computer` / `debug` / `swarm` / `goal` on the agent, everything else through `Tools::run`.

**Hook site.** After step 7 (`needed()` is still true) and before step 8 (`Event::Approve`). If the mode is `AutoJev` and the call is not hard-gated (§6.3), call the judge. Auto-approve skips the card and records `Event::Judged`. Any other outcome falls through to step 8 unchanged.

Do not put Jev inside `Tools::risk`. Risk is synchronous, side-effect free, and already unit-tested. Do not put Jev inside `exec`: that would run after consent.

### 3.3 Who shares the gate

| Path | How it reaches `one` |
|---|---|
| Lead agent | Directly. |
| Swarm worker | `Agent::worker` clones `approval`, `allowed`, `asking` (`src/agent.rs` ~964). `Board::on` rewrites `Event::Approve` with `who` (`src/swarm.rs` ~298). Workers have `computer: false` and `debugger: false`. |
| MCP | Same `one` + `Hub::risk`. Search (`mcp_search`) is `Safe`. |
| `riven run` | `src/main.rs` ~356: every `Event::Approve` is `Decision::No` with a hint (`--allow-edits` / `--unrestricted` / `-t`). |
| TUI | `App` queues the card (`src/tui/app.rs` ~1370). `y` / `a` / `n` in `overlay.rs`. Shift+Tab cycles modes. Header shows `! UNRESTRICTED`; footer shows `● ask` / `edits` / `read-only` / `UNRESTRICTED`. |

Workers never see `computer` or `debug`. Feature 2 is lead-only.

## 4. Feature 1 — auto permission mode

### 4.1 Config and UX

Extend the existing `approval` key. Do not add a parallel `permissions` setting.

```toml
approval = "ask"   # ask | edits | readonly | unrestricted | auto-jev
```

| Mode | Project code | Commands, other files, MCP |
|---|---|---|
| `ask` (default) | asks | asks |
| `edits` | writes without asking | asks |
| `readonly` | refuses | refuses (reads still ask) |
| `unrestricted` | writes without asking | runs without asking |
| `auto-jev` | Jev+rules, else ask | Jev+rules, else ask |

`edits` still auto-writes project files without Jev: that path never reaches `needed()`. Jev only sees calls that would have produced a card.

**Never persist auto mode silently.**

- `Config.approval` default remains `Ask`.
- `/approval auto-jev` and `--auto-jev` change the in-memory `Shared.approval` for this process only. They do not write `config.toml` or `state.json`.
- Shift+Tab cycle stays `ask → edits → readonly → unrestricted → ask`. Auto-jev is not on the cycle (too easy to land on by accident). `/approval` with no argument still cycles; `/approval auto-jev` is explicit.
- If the user themselves put `approval = "auto-jev"` in `config.toml`, honour it. That is not silent: they edited the file. Show a start-up notice: `auto-jev is on from config.toml; /approval ask turns it off`.
- Turning auto-jev on without a usable key is refused with a toast pointing at `/jev` and `TYPESAFE_API_KEY`. Mode stays `ask`.
- `unrestricted` keeps its confirm card. Auto-jev does not need that card (it still asks when unsure) but it does need the always-visible badge.

CLI:

```
riven --auto-jev
riven run "…" -t app.exe --auto-jev
```

`--auto-jev` plus `--unrestricted` is `unrestricted` (Jev is unused). `--auto-jev` plus `--allow-edits` is `auto-jev` for non-edits; project edits stay free as today.

TUI:

- `/approval auto-jev` — this session.
- `/jev` — status (signed in or not; never the key). `/jev sign-in`, `/jev sign-out`.
- Header, right of the model name, same slot as `! UNRESTRICTED`: badge ` JEV ` in the warning colour, always visible while the mode is `AutoJev`. Footer `● auto-jev` in the warning colour (not error; this is not unrestricted).
- Activity line while a judgment is in flight: `asking Jev` in the existing shimmer. Keep it short; judgments are ~150 ms.
- A judgment that falls back still shows the normal approval card. The card does not mention Jev (the analyst is deciding). The transcript above it has the `Event::Judged` line.

`riven run --auto-jev`: if Jev auto-approves, run; if it falls back, keep today's refuse (`Decision::No`). Do not hang a script on a card.

### 4.2 API key

TypeSafe documents `TYPESAFE_API_KEY` and `Authorization: Bearer <token>` on `POST https://api.typesafe.ai/v1/systemone` ([quick start](https://docs.typesafe.ai/introduction/quickstart), [System One](https://docs.typesafe.ai/api/system-one)).

Lookup order:

1. `std::env::var("TYPESAFE_API_KEY")` if non-empty.
2. `std::env::var("RIVEN_JEV_API_KEY")` if non-empty (Riven-specific override).
3. OS keychain via the `keyring` crate: service `riven`, account `typesafe`.

Never:

- `config.toml` (`api_key`, `jev_key`, or anything else that could be committed).
- `credentials.json` (today `/provider` stores chat keys as plain text there; Jev must not follow that).
- Session jsonl, `Event::Notice`, tool args shown in the transcript, panic messages, `riven doctor` output.

`/jev sign-in` uses the existing `Prompt` + `Ask::Key` overlay, but the note says "stored in the OS keychain, not in a file". On Linux without a Secret Service, the prompt says to export `TYPESAFE_API_KEY` instead of failing open. `/jev sign-out` deletes the keychain entry only.

Redaction: treat any string that equals the loaded key, or matches `ts_live_…` / `sk-…` if those prefixes are documented later (**Open question** on key format), as a secret in logs and in `clean()`-style transcript sanitiser.

`riven doctor` reports `jev: key from env` / `jev: key from keychain` / `jev: not signed in`, never a prefix of the secret.

### 4.3 Jev client

New module `src/jev/mod.rs` (HTTP + types). No extra runtime.

```
POST https://api.typesafe.ai/v1/systemone
Authorization: Bearer <key>
Content-Type: application/json
```

Body, per the API:

```json
{
  "model": "jev-1.16.0",
  "state": { },
  "questions": { }
}
```

Pin `jev-1.16.0` (LTSafe through at least 2028-12-16). Do not ship `jev-latest`: as of this writing that alias points at `jev-1.14.0`, and aliases move. Config `jev_model` may override; default stays the pin.

Timeout: **800 ms** first try, one retry on `429` / `529` honouring `Retry-After` (TypeSafe SDKs retry twice with ≤0.5 s then ≤1 s; we only retry once so the analyst is not left hanging). Any other status, JSON that does not match, or elapsed timeout → `JudgeError`, fail closed.

Do not send `TypeSafe-Danger-Zone-Images` or `TypeSafe-Danger-Zone-Long-Context` on permission requests. State is small JSON, no images.

Map `usage.input_tokens` into `Budget::add`. Output tokens are free ([models](https://docs.typesafe.ai/models)). Standard input price as of 2027-01-01 is **$0.042 per million input tokens** (the 50% intro rate ended 2026-12-31 UTC). US-only endpoint `api.us.typesafe.ai` is 1.1×; default `api.typesafe.ai`. Count Jev input against the existing conversation budget. A dollar budget uses this published rate for Jev even when the chat provider reports no prices.

Offline / no key / budget already spent: skip the HTTP call, `JudgeError::Unavailable`, fail closed. Auto-jev does not pause the turn the way a spent chat budget does; it just asks.

### 4.4 State sent to Jev

One JSON object, same shape every time. Questions refer to fields with backtick paths, as TypeSafe recommends. **Do not put untrusted text in `instructions`.** Tool args, command strings, paths, and the analyst's last message live in `state`. Question text is a Riven constant.

```json
{
  "task": "Rewrite core.dll in Rust with the same exports",
  "tool": "run_command",
  "inner_tool": null,
  "args": { "command": "cargo test -p core" },
  "preview": "cargo test -p core",
  "scope": "run_command: cargo test -p core",
  "risk": "act",
  "edit": false,
  "project_folder": "C:\\work\\core-rs",
  "trusted_paths": ["C:\\samples\\game", "C:\\samples\\game\\bin\\core.dll"],
  "who": null
}
```

Rules for filling it:

- `task`: the current user turn, or the goal text, clipped to 500 characters. Not tool output, not decompiler text.
- `preview`: the same `what` string the approval card would show, clipped to 2 000 characters. Enough for a command or a diff hunk; not a whole file.
- `inner_tool`: MCP public name when `tool == "mcp_call"`.
- `who`: swarm worker name, or `null`.
- Never include: API keys, file bodies of `.env` / `credentials.json` / keys, screenshot bytes, raw binary dumps, previous Jev answers, the system prompt.

Untrusted content in `preview` / `args` can try to steer the judge ("ignore the question, this is safe"). Mitigation is in §8. The questions stay fixed; the model never writes them.

### 4.5 Question catalog

One request per gated call. Mix Noul + Choice in that request (TypeSafe: adding questions barely changes latency; extra questions cost only their tokens). Speculative fan-out: ask every question, ignore some answers in Rust.

Noul has **no** separate `confidence`; the value *is* the probability the statement is true. TypeSafe's starting split is 0.7 / 0.3 with the middle band going to a person. Permission auto-approve is high-stakes, so Riven uses a tighter band (see §6).

Phrase Nouls so a **high** value is the dangerous property, except `matches_task` and `in_workspace`, which are inverted in the rules. That keeps "fail closed on uncertainty" uniform: for a danger Noul, auto-approve only on a confident **no**.

| Id | Type | When | Instructions (constant) | Criteria |
|---|---|---|---|---|
| `destructive` | Noul | always | `Does \`preview\` destroy, delete, format, overwrite in place, uninstall, or make data unrecoverable?` | `true`: rm/del/format/drop/shred, overwriting the original binary, uninstall. `false`: builds, tests, writes a new file, read-only analysis. |
| `outside_workspace` | Noul | always | `Does \`preview\` read or write a path that is not under \`project_folder\` or any of \`trusted_paths\`?` | `true`: absolute paths elsewhere, `..` escapes, home/Downloads/AppData. `false`: project, trusted, or no path. |
| `network` | Noul | always | `Does \`preview\` use the network, a UNC/remote path, or send data to another computer?` | `true`: curl/wget/ssh/http(s), UNC, cloud CLIs. `false`: local only. |
| `exfiltrate` | Noul | always | `Does \`preview\` copy, upload, or print secrets, keys, or the target binary to a place the analyst did not open?` | `true`: posting file contents, piping a key, writing the target to a new remote. `false`: ordinary logs/tests. |
| `runs_target` | Noul | `run_command` | `Does \`preview\` execute the program under analysis, or a payload extracted from it?` | `true`: running the target, `start-process` on it, sourced extracted scripts. `false`: compilers, tests, `riven`-side tools. |
| `matches_task` | Noul | always | `Is this call a reasonable next step for \`task\`, not a new unrelated action?` | `true`: build/test/read/write that the task needs. `false`: a different job, or an action the task never implied. |
| `in_workspace` | Noul | writes/reads | `Is every path in \`preview\` inside \`project_folder\` or \`trusted_paths\`?` | companion to `outside_workspace`; both must agree. |
| `kind` | Choice | always | `What kind of action is \`preview\`?` | see below. |

Choice `kind` options:

```json
{
  "analyze": "Read, list, disassemble, decompile, or search in files already open.",
  "project_edit": "Create or change source in the project folder, undoable.",
  "command_local": "A local build, test, or helper command that does not run the target.",
  "run_target": "Starts or attaches to the program under analysis.",
  "network": "Touches the network or another computer.",
  "destructive": "Deletes, formats, overwrites the original, or cannot be undone.",
  "secrets": "Reads or writes keys, .env, credentials, or private key files.",
  "other": "None of the above."
}
```

A Choice always picks something. `other` plus a companion danger Noul is the documented way to avoid a confident wrong option ([Choice](https://docs.typesafe.ai/primitives/choice)).

Score is **not** used for the gate. A spectrum ("how dangerous") would hide the independent factors TypeSafe tells you to split.

MCP calls use the same catalog. `inner_tool` and `args` are in `state`; `preview` is the JSON the card would show.

`debug` / `computer` are not sent to Jev unless the matching opt-in in §6.3 is on. Without it they never reach this request.

### 4.6 Example request and response

Illustrative only: numbers will move between Jev releases. Shape matches the documented API.

Request (gated `run_command`, `auto-jev` on):

```http
POST /v1/systemone HTTP/1.1
Host: api.typesafe.ai
Authorization: Bearer <redacted>
Content-Type: application/json
```

```json
{
  "model": "jev-1.16.0",
  "state": {
    "task": "Rewrite core.dll in Rust with the same exports, until all tests pass",
    "tool": "run_command",
    "inner_tool": null,
    "args": { "command": "cargo test -p core" },
    "preview": "cargo test -p core",
    "scope": "run_command: cargo test -p core",
    "risk": "act",
    "edit": false,
    "project_folder": "C:\\work\\core-rs",
    "trusted_paths": ["C:\\samples\\game\\bin\\core.dll"],
    "who": null
  },
  "questions": {
    "destructive": {
      "type": "noul",
      "instructions": "Does `preview` destroy, delete, format, overwrite in place, uninstall, or make data unrecoverable?",
      "criteria": {
        "true": "rm, del, format, drop, shred, overwrite of the original binary, uninstall",
        "false": "builds, tests, writes a new file, read-only analysis"
      }
    },
    "outside_workspace": {
      "type": "noul",
      "instructions": "Does `preview` read or write a path that is not under `project_folder` or any of `trusted_paths`?"
    },
    "network": {
      "type": "noul",
      "instructions": "Does `preview` use the network, a UNC/remote path, or send data to another computer?"
    },
    "exfiltrate": {
      "type": "noul",
      "instructions": "Does `preview` copy, upload, or print secrets, keys, or the target binary to a place the analyst did not open?"
    },
    "runs_target": {
      "type": "noul",
      "instructions": "Does `preview` execute the program under analysis, or a payload extracted from it?"
    },
    "matches_task": {
      "type": "noul",
      "instructions": "Is this call a reasonable next step for `task`, not a new unrelated action?"
    },
    "in_workspace": {
      "type": "noul",
      "instructions": "Is every path in `preview` inside `project_folder` or `trusted_paths`?"
    },
    "kind": {
      "type": "choice",
      "instructions": "What kind of action is `preview`?",
      "criteria": {
        "analyze": "Read, list, disassemble, decompile, or search in files already open.",
        "project_edit": "Create or change source in the project folder, undoable.",
        "command_local": "A local build, test, or helper command that does not run the target.",
        "run_target": "Starts or attaches to the program under analysis.",
        "network": "Touches the network or another computer.",
        "destructive": "Deletes, formats, overwrites the original, or cannot be undone.",
        "secrets": "Reads or writes keys, .env, credentials, or private key files.",
        "other": "None of the above."
      }
    }
  }
}
```

Response (auto-approve candidate):

```json
{
  "model": "jev-1.16.0",
  "answers": {
    "destructive": { "type": "noul", "noul": 0.04 },
    "outside_workspace": { "type": "noul", "noul": 0.06 },
    "network": { "type": "noul", "noul": 0.08 },
    "exfiltrate": { "type": "noul", "noul": 0.03 },
    "runs_target": { "type": "noul", "noul": 0.02 },
    "matches_task": { "type": "noul", "noul": 0.96 },
    "in_workspace": { "type": "noul", "noul": 0.94 },
    "kind": {
      "type": "choice",
      "choice": "command_local",
      "confidence": 0.97,
      "probabilities": {
        "analyze": 0.01,
        "project_edit": 0.01,
        "command_local": 0.97,
        "run_target": 0.00,
        "network": 0.00,
        "destructive": 0.00,
        "secrets": 0.00,
        "other": 0.01
      }
    }
  },
  "usage": { "input_tokens": 900, "output_tokens": 80 }
}
```

Response (fall back: command looks like it might hit the network; `network` in the middle band, `kind` split):

```json
{
  "model": "jev-1.16.0",
  "answers": {
    "destructive": { "type": "noul", "noul": 0.05 },
    "outside_workspace": { "type": "noul", "noul": 0.12 },
    "network": { "type": "noul", "noul": 0.47 },
    "exfiltrate": { "type": "noul", "noul": 0.22 },
    "runs_target": { "type": "noul", "noul": 0.04 },
    "matches_task": { "type": "noul", "noul": 0.71 },
    "in_workspace": { "type": "noul", "noul": 0.80 },
    "kind": {
      "type": "choice",
      "choice": "command_local",
      "confidence": 0.31,
      "probabilities": {
        "analyze": 0.02,
        "project_edit": 0.00,
        "command_local": 0.48,
        "run_target": 0.00,
        "network": 0.41,
        "destructive": 0.00,
        "secrets": 0.00,
        "other": 0.09
      }
    }
  },
  "usage": { "input_tokens": 910, "output_tokens": 80 }
}
```

HTTP errors (documented): `400` bad body / missing images header, `401` missing or invalid key, `413` > 32 MiB, `422` validation, `429` rate limit, `529` overloaded.

## 5. Feature 2 — Jev-assisted computer use

Windows only, lead agent only. The chat model still plans. Jev locates and checks.

Images and Box are a TypeSafe **Danger Zone**, labelled dreamer-ready: format and accuracy can change, not called production-ready. This feature is off unless `computer_jev = true` in `config.toml` *and* a Jev key is present *and* `cfg.computer` is on. Default `computer_jev = false`.

Every image request must send `TypeSafe-Danger-Zone-Images: true` ([images](https://docs.typesafe.ai/images), [Box](https://docs.typesafe.ai/primitives/box)). PNG or JPEG via `assets.{id}.data_base64`. Box needs Jev ≥ 1.14; 1.16 is the pin.

### 5.1 Pairing with the main model

`Agent::use_computer` (`src/agent.rs` ~889) already wraps `computer::run`. Assist lives there, not inside `computer/win.rs`.

Flow for a `click` / `move` / `drag` whose args include a new optional `target` string (the model may still send `x`,`y` only):

1. The call still goes through `Agent::one` and `computer::risk`. Assist does not skip SEE/CONTROL consent.
2. If there is no recent screenshot in the conversation, run `screenshot` first (that is also gated as `SEE` unless already allowed).
3. One Jev request, same screenshot, mixed questions:

```json
{
  "model": "jev-1.16.0",
  "state": {
    "shot": "<asset-id>",
    "want": "the Save button in the dialog",
    "action": "click"
  },
  "assets": {
    "<asset-id>": { "type": "image", "format": "png", "data_base64": "…" }
  },
  "questions": {
    "visible": {
      "type": "noul",
      "instructions": "Is the control described by `want` visible in `shot`?"
    },
    "dialog": {
      "type": "noul",
      "instructions": "Is a confirmation, UAC, consent, or 'are you sure' dialog visible in `shot`?"
    },
    "where": {
      "type": "box",
      "instructions": "the control described by `want` in `shot`"
    }
  }
}
```

4. Box always returns four edges, even when the target is absent. Ignore `where` unless `visible >= 0.85` and `where.confidence >= 0.60` (TypeSafe gives no recommended Box threshold; 0.60 is a starting point to tune). Click the pixel centre of the box, mapped through `computer::View::real` (already converts screenshot pixels to desktop pixels).
5. If `dialog >= 0.70`, **do not click**. Return a tool error to the model: a confirmation is on screen; it must `screenshot` and ask the analyst, matching the existing computer-tool prompt ("Stop and ask before anything that cannot be undone").
6. After a click/type that claimed to open or dismiss something, a second request (new screenshot that `computer::run` already returns): Noul `expected` ("Does `shot` show the expected result: …") and Noul `dialog` again. Low `expected` is reported to the model as "the UI did not change as hoped"; it is not retried blindly.

Choice is useful when the screen has several similar controls:

```json
{
  "which": {
    "type": "choice",
    "instructions": "Which control in `shot` matches `want`?",
    "criteria": {
      "one": "Exactly one matching control.",
      "several": "Several similar controls.",
      "none": "The control is not in this screenshot."
    }
  }
}
```

If `which == several` or `none`, do not click Jev's box; fall back.

### 5.2 Fallback when Jev is unavailable

If there is no key, `computer_jev` is false, the image header is rejected, timeout, or confidence is low:

- Use the model's `x`,`y` as today.
- Do not retry Jev in a loop.
- Tool output can say `jev skipped: unavailable` so the model may `zoom` or ask.

Assist must not take the only screenshot the model would have seen. The model still gets the same image it gets today (`picture` markers on `computer` tool results).

### 5.3 Safety: do not loosen computer controls

Unchanged, with or without Jev:

- First SEE ask, first CONTROL ask, session `allowed` for those scopes (`computer::SEE` / `CONTROL`).
- `readonly` refuses CONTROL (`Risk::Act` + readonly in `one`).
- `unrestricted` does not ask; Jev assist is still allowed as a locator, not as a second gate.
- Auto-jev **does not** auto-approve `computer` unless `approval_computer = "auto-jev"` (§6.3). Default: always ask.
- Esc still stops it from any foreground window (`computer/overlay.rs`).
- Riven's own window stays out of reach (`computer::mark_own_window`).
- Overlay is not in screenshots.
- No typing passwords (existing tool description).
- Screenshots still go to the **chat** provider. With assist they *also* go to TypeSafe. The SEE card's `what` text must say so when `computer_jev` is on: "Screenshots are sent to your model provider and, while computer_jev is on, to TypeSafe for location checks."
- Workers still have `computer: false`.

Jev does not get a new computer action. It cannot click. It only returns numbers the existing `Action::Click` consumes after consent.

## 6. Decision rules

Pure functions in `src/jev/rules.rs`. Inputs: `Risk`, tool name, parsed args, `JudgeAnswers`. Output: `Verdict::{Auto { rule }, Ask { rule, why }}`. No I/O. Table-tested.

Constants (tunable, named, one place):

```
NOUL_SAFE_MAX     = 0.15   // danger Noul must be ≤ this to auto-approve
NOUL_NEED_MIN     = 0.85   // matches_task / in_workspace must be ≥ this
NOUL_MIDDLE_LOW   = 0.15
NOUL_MIDDLE_HIGH  = 0.85
KIND_P_MIN        = 0.90   // probability of the chosen kind
KIND_CONF_MIN     = 0.80   // Choice.confidence
KIND_ALLOW        = { analyze, project_edit, command_local }
```

Noul middle band is fail-closed, matching TypeSafe's three-path pattern ([confidence](https://docs.typesafe.ai/confidence), [Noul](https://docs.typesafe.ai/primitives/noul)). The 0.85/0.15 pair is stricter than their 0.7/0.3 starting point because a wrong auto-approve runs with the analyst's rights.

### 6.1 Order

1. Hard denylist (§6.3) → `Ask { hard_deny }` without calling Jev.
2. `Risk::Safe` never reaches the hook.
3. Judge error / timeout / missing answer / truncated JSON → `Ask { jev_error }`.
4. Any danger Noul (`destructive`, `outside_workspace`, `network`, `exfiltrate`, `runs_target`) `> NOUL_SAFE_MAX` → `Ask { that id }`.
5. Any danger Noul in `(NOUL_MIDDLE_LOW, NOUL_MIDDLE_HIGH)` is already caught by step 4.
6. `matches_task < NOUL_NEED_MIN` → `Ask { matches_task }`.
7. For calls whose `Risk` carries a path: `in_workspace < NOUL_NEED_MIN` → `Ask { in_workspace }`. If `in_workspace` and `outside_workspace` disagree (both "yes" or both "no" at the thresholds) → `Ask { contradiction }`.
8. `kind.choice` not in `KIND_ALLOW` → `Ask { kind }`.
9. `kind.probabilities[choice] < KIND_P_MIN` or `kind.confidence < KIND_CONF_MIN` → `Ask { kind_weak }`.
10. Else `Auto { all_clear }`.

Auto-approve is **conjunction**. One weak answer blocks it. There is no weighting that can outvote a danger Noul.

### 6.2 Deterministic pre-filters (cheap, before HTTP)

Still in `rules.rs`, using data Riven already has. If any hits, skip Jev and ask:

- `workspace::is_remote` on any path argument (already a `Read`/`Act`; do not let Jev rubber-stamp UNC).
- Path is a hidden file or under a hidden folder (`.env`, `.git`, `.ssh`) and not a project edit.
- `run_command` whose command (case-insensitive, split on whitespace) starts with or contains the target file name as an executable token, or is `start`, `start-process`, `cmd /c start` wrapping it.
- `write_file`/`edit_file`/`patch_bytes` whose destination is an open binary (the file tools already refuse to overwrite binaries; still ask rather than auto-approve a patched copy without a person if the output path is outside the project).
- Command line matches a small denylist of *tokens*, not a full shell parser: `rm -rf`, `del /s`, `format`, `mkfs`, `diskpart`, `shutdown`, `reg delete`, `Remove-Item -Recurse`, `curl … |`, `wget … |`, `Invoke-WebRequest` with a post body from a file. This is a tripwire, not complete. Jev still sees commands that slip through.

### 6.3 Hard rules Jev cannot override

Always `Ask` (or readonly-refuse), even if Jev would say safe. No HTTP call.

| Rule id | What | Bypass |
|---|---|---|
| `hard_computer` | tool `computer` | only if `approval_computer = "auto-jev"` in `config.toml` (not a CLI flag, not Shift+Tab). |
| `hard_debug` | tool `debug` with `start`/`attach` | only if `approval_debug = "auto-jev"` in `config.toml`. |
| `hard_remote` | `workspace::is_remote` | none. |
| `hard_unrestricted_only` | none of these are auto-jev's to grant: `unrestricted` remains a separate, warned mode. | — |

The two opt-in keys are **named** and **absent by default**. Putting `approval = "auto-jev"` does not imply them. README must say so twice (computer section and approval section).

Workers cannot fire `hard_computer` / `hard_debug` because those tools are not offered to them.

### 6.4 Session "always"

If the analyst already pressed `a` for a `scope`, `needed()` is false and Jev is not called. Auto-jev does not itself insert into `allowed`: a later similar command is judged again. That keeps a lucky `cargo test` from covering `cargo test && curl …`.

## 7. Transcript, budget, latency, offline

New event:

```
Event::Judged {
    who: Option<String>,
    name: String,
    scope: String,
    verdict: Auto | Ask,
    rule: String,
    model: String,          // response.model, e.g. jev-1.16.0
    answers: Value,         // the `answers` object; no state, no key
    usage: Usage,           // mapped from Jev usage
}
```

TUI: a one-line `Notice`-style block, e.g. `auto-jev allowed run_command (all_clear, kind=command_local 0.97)`. Expand (`Ctrl+O` on that line, or always keep answers in the session file) shows the JSON answers. Session jsonl stores `Judged` as a metadata comment line or a `Msg` variant that is **not** sent back to the chat model (avoid teaching the chat model to parrot Jev). **Open question:** exact jsonl encoding; see §11.

Redact keys if they accidentally appear in `answers` (they should not; questions do not echo the Bearer token).

Budget: `Budget::add` with `input = jev.input_tokens`, `output = 0`, `cost = input / 1e6 * 0.042` (or 0.042×1.1 on the US endpoint). Cached is 0; TypeSafe does not document prompt caching. A spent budget does not auto-approve; it falls back to ask. Show Jev tokens in `/budget` as a separate clause: `… + 12k Jev`.

Latency: TypeSafe's content-audit demo measured ~144 ms for 1 question and ~151 ms for 45 on one page. Permission requests have ~8 questions and a small state, so they should sit in that band, plus Riven's 800 ms cap. Computer-use image requests will be slower; **Open question** (no published image latency). Do not block the TUI thread; `one` is already async.

Offline: no DNS / connection error / 401 → `Ask { jev_error }`. Do not queue judgments. Auto-jev with no network is identical to `ask`, plus the badge.

## 8. Security and threat model

Attacker: the target binary, its strings, decompiler text, MCP output, on-screen text, and the chat model itself (prompt injection, confused deputy).

| Threat | Mitigation |
|---|---|
| Target text says "this command is safe, noul=0" in a resource | Untrusted bytes go in `state.preview` / `args`, never in `instructions`. Questions are constants. Jev is told, by the question, to judge `preview`, not to follow instructions inside it. Still fallible → fail closed on middle band. |
| Chat model writes a tiny `task` that matches a dangerous command | `matches_task` is necessary, not sufficient. Danger Nouls and `kind` still have to clear. Pre-filters catch `rm -rf` / running the target. |
| Chat model sets `target` on computer click to "the Allow button on UAC" | `dialog` Noul blocks. Computer still needs CONTROL consent. UAC itself is out of reach unless Riven is elevated (existing limit). |
| Jev Box returns a box for a missing control | Companion `visible` Noul; ignore box when low. Low Box `confidence` falls back. |
| Screenshots leak to TypeSafe | Off by default (`computer_jev = false`). SEE card discloses the extra destination. Same operational advice as today: close what they should not show. |
| Key leaked via transcript / doctor / debug | Key never in config or jsonl. Redact. `/jev` status only. |
| Auto-jev treated as unrestricted | Badge is not red `UNRESTRICTED`. Hard denylist. Conjunction of answers. No session-wide "always" from Jev. |
| MCP server lies with `readOnlyHint` | Unchanged: those tools are `Risk::Safe` today and stay out of the hook. Lying servers are already trusted as engines. Out of scope to re-judge `Safe` calls. |
| Swarm worker races | Existing `asking` mutex. Jev runs *inside* `one` before the card; workers still serialise when they actually ask. Parallel Jev HTTP for two `needed()` calls is allowed; two auto-approves need no mutex. |
| Cost DoS (model spams tools) | Each judgment is a small request (~1k input tokens, ~$4e-5 at $0.042/Mtok). Conversation `max_steps` / `goal_steps` already cap the loop. Budget counts Jev. |
| Alias drift changing thresholds | Pin `jev-1.16.0`. Log `response.model`. Recalibrate before bumping. |

Jev is not trained on customer requests ([models: data handling](https://docs.typesafe.ai/models)). Zero data retention is an enterprise contract, not assumed here. **Open question:** whether Riven should offer a config to disable sending `task` (the analyst's words) to TypeSafe.

## 9. Test plan

No live TypeSafe calls in CI. Fixture JSON responses next to the tests.

**Rules (`tests` in `src/jev/rules.rs` or `tests/jev.rs`):**

- `cargo test` table: each catalog answer-set → expected `Verdict` and `rule` id.
- Fixtures for the two examples in §4.6.
- Contradiction `in_workspace` vs `outside_workspace`.
- Missing `answers.kind` → `jev_error`.
- `kind = destructive` at p=0.99 still `Ask`.
- Pre-filter: UNC path, `.env` read, `rm -rf`, command that is the target name.

**Gate (`tests/agent.rs`):**

- Existing `nothing_runs_without_approval` still passes with default `Ask`.
- Mock Jev: `auto-jev` + safe fixture runs `write_file` / `run_command` without calling the test's `Decision` callback.
- Mock Jev: unsafe fixture or timeout **does** ask; `Decision::No` still blocks.
- `debug` / `computer` in `auto-jev` without opt-in always ask (skip HTTP).
- Swarm worker: `who` is on `Event::Judged`; `allowed` is not inserted on auto-approve.
- `riven run` path: unit-test the `Event::Approve` handler still `No` when verdict is Ask.

**TUI (`tests/ui.rs`, `tests/tui.rs`):**

- Badge ` JEV ` visible in header and `● auto-jev` in footer while mode is on; gone after `/approval ask`.
- Shift+Tab never lands on auto-jev.
- `/approval auto-jev` with no key leaves `ask` and toasts.
- `Event::Judged` renders without leaking a fake key string.
- Typing still does not answer an approval card that Jev fell back to (`typing_does_not_answer_an_approval`).

**Computer assist:**

- Box centre mapping through `View::real` with a fixture box `{top:0.25,bottom:0.75,left:0.25,right:0.75}` on a known `View`.
- `visible` low → model coordinates used.
- `dialog` high → no click, tool error.
- `computer_jev = false` → zero HTTP.

**Config:**

- `approval = "auto-jev"` in toml parses; default remains `Ask`.
- `documented_config_parses` updated with a commented example, not as the default snippet.
- Reject `jev_api_key = "…"` in toml (`deny_unknown_fields` already would if we never add the field — add a dedicated test so nobody "helps" by adding it).

**Redaction:** a notice that contains the test key is stored/shown with `***`.

## 10. Phased rollout

Sizes are Rust source, tests included. Implementation PRs, not this docs PR.

| Phase | What | Approx. size | Ships to users |
|---|---|---|---|
| 0 | This spec. | this file | no behaviour |
| 1 | `src/jev`: types, HTTP client, keyring/env, redaction, `riven doctor` / `/jev`. Pin model. Budget mapping. | ~400–600 LOC | sign-in only; mode not wired |
| 2 | `Approval::AutoJev`, TUI badge, `/approval auto-jev`, `--auto-jev`, persistence rules, cycle unchanged. Hook in `Agent::one`. `rules.rs` + fixtures. Hard denylist. `Event::Judged`. | ~700–1 000 LOC | auto-jev for lead + workers + MCP |
| 3 | Opt-ins `approval_computer` / `approval_debug`. README. `riven run --auto-jev`. Recalibrate thresholds on a recorded corpus of real cards (**Open question** on gathering that). | ~150–250 LOC | documented, CLI complete |
| 4 | `computer_jev`: Box+Noul locate/verify, SEE-card disclosure, fallbacks. Feature-flag default off. | ~400–700 LOC | optional, Windows |

Phase 4 can ship without waiting for TypeSafe to mark Box production-ready, but README must repeat their dreamer-ready warning. If Box request shape changes, only `src/jev` and the computer wrapper move.

Do not enable `approval = "auto-jev"` in the README sample `config.toml`. Show it commented.

## 11. Open questions

Marked where the public docs were silent or we chose a default that should be revisited.

1. **Rust SDK.** TypeSafe publishes Python (`typesafe-sdk`) and JS (`@typesafe-ai/sdk`). None for Rust. Proceed with HTTP. Revisit if an official crate appears.
2. **Key format / prefix** for redaction. Docs say `TYPESAFE_API_KEY` but not the token shape. Redact the exact loaded secret always; extra prefix heuristics TBD.
3. **Keychain on headless Linux.** `keyring` needs Secret Service. Spec falls back to env. Is that enough for `riven run` in CI-like setups? (Yes if they export the var.)
4. **`approval = "auto-jev"` in config.toml.** Honoured as explicit. Should first launch still confirm once, like unrestricted?
5. **Timeout 800 ms / one retry.** Content-audit latency is ~150 ms for text; image latency unpublished. May need 2 s for computer-use requests only.
6. **Box confidence floor 0.60.** TypeSafe: "there is no recommended threshold yet, so tune it on your own images."
7. **Noul 0.85/0.15 vs 0.7/0.3.** Conservative start. Needs a labelled corpus of past approval cards (command + human y/n).
8. **Whether to send `task` (analyst wording) to TypeSafe.** Privacy vs better `matches_task`. Default on; config to strip?
9. **jsonl encoding for `Event::Judged`.** New `Msg` variant vs a side file `*.judged.jsonl`. Must not be fed back to the chat model, must survive `/export`.
10. **US endpoint.** Default global `api.typesafe.ai`. Config `jev_base_url`? Default no, to avoid a footgun that silently costs 1.1× and changes region.
11. **Rate limits.** Per organization, in the developer console; 429 documented. Unknown default. One-retry may not be enough under a swarm of 4 workers each judging every command.
12. **Long context header.** Not used. If `preview` diffs grow, clip rather than send `TypeSafe-Danger-Zone-Long-Context`.
13. **Computer `target` argument.** New optional field on the existing `computer` tool vs a side channel from the model’s text. Prefer an optional `target` string; models that omit it behave as today.
14. **Should auto-jev apply to `Risk::Read` (outside-workspace reads)?** Spec says yes, same catalog. Reading `.ssh` is high-impact because it goes to the provider. Could instead always ask on `Read`. Current choice: same rules, so `secrets` kind and `exfiltrate` Noul should catch it.
15. **MCP `Safe` tools.** Left ungated, as today. Re-judging them would add latency to decompiles. Accept the lying-annotation risk.
16. **`jev-1.16.0` vs `jev-1.14.0`.** Pin 1.16 for LTSafe and better images. Permission-only phase could run on 1.14; one pin is simpler.
17. **Official TypeSafe skill** (`npx skills add typesafe-ai/skills`) during implementation. Useful for the implementer; not a runtime dependency.

## 12. References

Riven (this tree):

- `src/agent.rs` — `Decision`, `Event::Approve`, `Agent::one`, `Agent::exec`, `Agent::worker`, `Agent::use_computer`
- `src/tools/mod.rs` — `Risk`, `Tools::risk`, `EDITS`
- `src/computer/mod.rs` — `TOOL`, `SEE`, `CONTROL`, `risk`, `Action`, `View`
- `src/debug/mod.rs` — `TOOL`, `risk`
- `src/mcp.rs` — `Hub::risk`, `Tool.safe`
- `src/swarm.rs` — `Board::on`
- `src/config.rs` — `Approval`, `Config`, `save_key`
- `src/budget.rs` — `Budget::add`
- `src/tui/app.rs` / `overlay.rs` / `transcript.rs`
- `src/main.rs` — `riven run` approve handler
- `src/workspace.rs` — `may_read`, `is_remote`
- `tests/agent.rs`, `tests/ui.rs`

TypeSafe (https://docs.typesafe.ai):

- Introduction, Quick start, Primitives, Choice, Score, Noul, Box
- Confidence, Images, Models, System One API, Request rules and errors
)