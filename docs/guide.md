# Airlock Guide

[Quick start](../README.md) · [Install](#install-update-and-uninstall) · [Diagnostics](#environment-diagnostics) · [Sign in](#sign-in) · [Models](#models) · [Autonomous goals](#autonomous-goal-mode) · [Sessions & TUI](#sessions-and-tui) · [Permissions & Policy](#permissions-and-policy) · [MCP](#mcp-integration) · [Development](#development-and-benchmarking)

## Install, update and uninstall

Run `sh install.sh` (or `.\install.ps1` on Windows) in a terminal for an interactive setup, install, and uninstall screen with keyboard navigation and live progress. Installers verify SHA-256 checksums and smoke-test the downloaded executable before activating it. Prebuilt releases cover Linux and macOS (`x86_64`, `aarch64`) and Windows (`x86_64`).

| Task | Linux and macOS | Windows PowerShell |
| --- | --- | --- |
| Check for updates | `airlock update --check` | `airlock update --check` |
| Update | `airlock update` | `airlock update` |
| Open menu | `sh install.sh --menu` | `powershell -ExecutionPolicy Bypass -File .\install.ps1 -Menu` |
| Unattended install | `sh install.sh --install` | `powershell -ExecutionPolicy Bypass -File .\install.ps1 -Install` |
| Uninstall | `sh install.sh --uninstall` | `powershell -ExecutionPolicy Bypass -File .\install.ps1 -Uninstall` |
| Installer help | `sh install.sh --help` | `.\install.ps1 -Help` |

Set `AIRLOCK_VERSION` to a release tag (such as `v1.6.0`) or `main` to compile from source with Cargo (including ARM64 Windows). Set `AIRLOCK_INSTALL_DIR` to override the target binary directory. Uninstall keeps user credentials and session history on disk.

On Windows, `airlock update` prefers `%SystemRoot%\System32\tar.exe` (falling back to PowerShell `Expand-Archive`) so Git/MSYS GNU `tar` on `PATH` never interferes with `.zip` extraction, enforces a 128 MiB extracted binary cap, and keeps one previous release for rollback.

## Environment diagnostics

Run `airlock doctor` (or `airlock doctor --json`) to inspect:

- Airlock version, OS, and CPU architecture
- `git` availability (needed for snapshots and Git tools)
- Linux `bwrap` (Bubblewrap) availability for offline shell confinement
- Vault path and active default provider (`airlock providers --json`)
- Workspace trust status and discovered `AGENTS.md` / `.harness.toml` / `.airlock/config.toml`

## Sign in

Run `airlock login` to pick a provider interactively, or specify one directly (`airlock login openai`, `airlock login sub:codex`):

| Subscription | Required CLI | Command |
| --- | --- | --- |
| ChatGPT | [Codex](https://developers.openai.com/codex/auth/) | `airlock login sub:codex` |
| Claude | [Claude Code](https://code.claude.com/docs/en/quickstart) | `airlock login sub:claude` |
| Gemini | [Antigravity](https://antigravity.google/docs/cli/) | `airlock login sub:gemini` |

Airlock disables vendor built-in file/shell tools and isolates vendor sessions so workspace reads, edits, and commands remain inside Airlock's security boundary and approval policy.

For API keys, store credentials via `airlock login` or export standard environment variables (`OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `GEMINI_API_KEY`, `OPENROUTER_API_KEY`). Environment variables take precedence over vault storage. Remove credentials or clear defaults with `airlock logout <provider>`.

Override defaults with `--provider` (repeat `--provider` for API fallback chains, or use `provider:model:base-url` for compatible endpoints; remote endpoints require HTTPS, while `localhost`/loopback permits HTTP).

## Models

Use `/model` or `/models` in a session (or `airlock models` in a shell):

| In a session | CLI | Result |
| --- | --- | --- |
| `/models` | `airlock models` | Curated shortlist for active provider |
| `/models all` | `airlock models --full` | All models for active provider |
| `/models refresh` | `airlock models --refresh` | Refresh public catalog cache |
| `/models refresh codex` | `airlock models --refresh codex` | Sync ChatGPT subscription models |
| `/models refresh gemini` | `airlock models --refresh gemini` | Sync Antigravity Gemini models |
| — | `airlock models --all` | Browse entire public catalog |

The TUI `/model` picker opens with a compact shortlist (3–5 flagship, balanced, fast, favorite, and recent models) for your active provider. When multiple providers are configured, press `Tab` / `Shift+Tab` to switch provider tabs, type to search across the full catalog of the active provider, press `Ctrl+L` (or `F3`) to expand all models, and press `Ctrl+F` to star favorites (`★`).

Open `/effort` to override reasoning effort (`auto`, `low`, `medium`, `high`, `xhigh`, `max`) or `/tier` (`auto`, `workhorse`, `heavy`, `bulk`). Request lower-latency endpoints with `--speed fast` where supported.

The footer shows the selected model and updates when a provider reports the model that answered. If a subscription leaves the choice to its CLI, the footer says `default`. On resume, `(last reply)` identifies the model from session history. That label never changes the provider for the next request.

## Autonomous goal mode

Run long-horizon, multi-round tasks until verified or until diminishing returns:

```sh
# In TUI or REPL
/goal --max-rounds 8 --check "cargo test --locked" Refactor auth and keep tests green
/goal status
/goal stop

# From CLI / scripts (exits 0 only when goal reaches Completed)
airlock goal --max-rounds 6 --turns-per-round 25 --check "pytest" "Fix integration failures"
```

How goal execution works:

1. Runs bounded rounds (`--max-rounds`, default `8`, up to `--turns-per-round` model turns per round, default `25`) on a single session so conversation context carries forward across `turn_limit` / `deadline` boundaries.
2. When the model signals completion (or submits a valid structured handoff), Airlock runs `--check CMD` if supplied; if `--check` fails, its exit code and output are fed directly into the next round.
3. Stops cleanly on explicit completion (`<!-- GOAL_COMPLETE -->`), explicit blocker/clarification (`<!-- GOAL_BLOCKED -->`), user cancellation (`/goal stop` / `Ctrl+C`), `--max-rounds`, or **diminishing returns** (two consecutive rounds with no workspace diff and no mutating tool calls).

## Sessions and TUI

Running `airlock` in an interactive terminal launches the cached TUI (`airlock repl` starts the line-oriented REPL; piping stdin runs one-shot mode cleanly):

- **Composer editing**: `Left`/`Right`/`Home`/`End`, `Delete`/`Backspace`, `Ctrl+A`/`Ctrl+E` line bounds, `Ctrl+W` word erase, `Ctrl+U` clear, `Shift+Enter` or `Ctrl+J` newline, and `//...` to send a prompt that literally starts with `/` (e.g. `//etc/hosts`).
- **Navigation & performance**: Cached O(viewport) rendering with `usize` scroll offsets (`PageUp`/`PageDown`/`End`), collapsible tool cards (`F2`), adaptive idle polling, and clean `SIGTERM`/`SIGHUP` teardown.
- **Multiline / piped prompts**: Positional prompts and piped stdin combine (`git diff | airlock "Check for bugs"`), bounded at 4 MiB on stdin.
- **Cross-terminal steering**: Send instructions from another shell with `airlock steer "Focus on tests"` (or `--socket <path>` with a daemon).
- **Snapshots & rewind**: Before the first approved write/shell action in an `exec`, Airlock captures a Git tree snapshot without modifying your staging area. Restore with `/rewind <turn>` or `airlock rewind <turn>`.
- **Session management**: `airlock --new`, `airlock sessions --json`, `airlock resume <id> "<prompt>"`, and `airlock run` (`--verbose` prints sanitized tool progress on stderr).

### Context and usage limits

Airlock compacts old tool results and archives older messages locally when approaching model context windows (triggering near ~92% of the effective window while keeping active plans, steering notes, and recent failures). Set `AIRLOCK_IDLE_CACHE=on` or `1h` for Anthropic direct endpoints.

When a rate/usage limit occurs in the TUI, press **Space** to arm **Resume after reset** (or type a duration like `30m`, `2h`, `1d` + **Enter** when reset timestamps are omitted) to pause deadlines and retry once automatically on reset.

### Run controls inside `exec(code)`

The model can check a budget and act on it in one script without printing the full report. For example, before a routine read it can reclaim stale output and request less reasoning for the next response.

```js
const { run } = await tools.harness.status({})
if (run && run.contextTokens > 0.75 * run.contextWindow) {
  const { pruned } = await tools.harness.request({ compact: true })
  text(`Compacted ${pruned} old results`)
}
if (run?.efforts.includes("low") && !run.ceilings.pinned) {
  await tools.harness.request({ effort: "low" })
}
```

- `status({})` reports the current boundary, taint, remaining deadline, checkpoint and sandbox limits. The main model also sees the turn, total budgets, context estimate, cache and cost when available, model, supported routing choices and original ceilings. Standalone scripts and subagents see `run: null` and cannot change the parent run.
- `request({ maxTurns: 8, deadlineMs: 120000 })` sets totals measured from the start of this prompt or goal round. Repeating a request adds no time or turns. Zero milliseconds disables the deadline. After a successful script, pacing lasts for this prompt and `effort` or `speed` applies to the next primary model response, including retries. Fallback providers keep their own settings. A new prompt restores the CLI settings.
- `compact: true` immediately replaces eligible old tool outputs with recoverable `load("context/t…")` references. The latest plan, recent results and recent failures stay protected. Use `tools.context.list({})` and `tools.context.prune({ turnIds })` for specific results.
- `await tools.harness.snapshot({})` saves the current session's Git checkpoint before edits. Further calls and automatic snapshots in the same script reuse it. Only the user can rewind.

Rust checks the whole request before applying any field. A longer run, a higher effort than the starting budget, a change to pinned effort or an upgrade to fast speed goes through the existing approval policy, even with full or external access. In the TUI, **Y** approves once, **N** denies, **A** remembers the exact action for this session, and **E** denies and sends steering. The command line respects `--hitl prompt|allow|deny`. Unsupported routes and unknown fields fail validation. Scripts cannot change the boundary, approval policy, sandbox limits or automatic checkpoint protection.

## Permissions and policy

- **Host boundary (default)**: File tools are workspace-confined (`fs.read`, `fs.write`, `fs.edit`, `fs.list`, `fs.glob`, `fs.grep`, `fs.delete`, `fs.rename`, plus `git.*`) and skip protected paths/symlinks/hardlinks. Offline shell commands use Linux **Bubblewrap (`bwrap`)** with private `/workspace` bind, private `$HOME`, and no network. On **macOS and Windows**, Bubblewrap is absent, so `sh.run` requires `--full-access`, `--boundary external`, or approved network shell commands.
- **`--full-access` (`/access full`)** grants full host file and network access for the current process and skips workspace approvals.
- **`--boundary external`** delegates isolation to an outer container/VM and skips workspace approvals. CLI `--boundary host --full-access` conflicts explicitly, whereas `AIRLOCK_BOUNDARY=host` in your shell env is overridden by `--full-access`.

### Trust and repo configuration

Workspace configuration files (`.harness.toml`, `.airlock/config.toml`, `AGENTS.md`) are **ignored until trusted**:

```sh
airlock trust           # trust current workspace (or pass path)
airlock trust --list    # list trusted directories
airlock untrust         # revoke trust for workspace
```

Trusting a directory allows loading:

1. **Model profiles** (`[models."<name>"]` in `~/.config/airlock/config.toml` on Unix, `%APPDATA%\airlock\config.toml` on Windows, or trusted workspace configs): `thinking_mode`, `default_effort`, `prompt_profile` (`minimal`|`guided`), `allow_subagents`, `auto_compact`, `context_window` (`4096..=2000000`), and token pricing (`input_per_mtok`, `output_per_mtok`).
2. **Tool policy** (`[policy]` in `.harness.toml` / `.airlock/config.toml` or headings in `AGENTS.md` matching `Pre-authorized`, `Independent`, `HITL Required`):

```toml
[policy]
pre_authorized = ["fs.read", "fs.list", "fs.glob", "fs.grep", "git.status", "git.diff", "sh.run"]
independent = ["fs.write", "fs.edit"]
hitl_required = ["sh.run:network", "git.push"]
```

## MCP integration

Airlock supports external MCP servers both as a **client** (`[mcp.<name>]`) and as a **one-tool server** (`airlock __mcp-serve`):

Configure `[mcp.<name>]` in user config or trusted workspace `.harness.toml` / `.airlock/config.toml`:

```toml
# Stdio MCP server (logs silenced, clean shutdown + Windows Job Object isolation)
[mcp.filesystem]
command = "npx"
args = ["-y", "@modelcontextprotocol/server-filesystem", "."]

# Streamable HTTP MCP server (HTTPS remote or loopback HTTP, SSE 2025-11-25)
[mcp.github]
url = "https://api.githubcopilot.com/mcp/"
auth_env = "GITHUB_TOKEN"
auth_header = "Authorization"
```

All MCP tools remain untrusted by default and respect MCP `readOnlyHint`/`openWorldHint` annotations when escalating tainted sessions for HITL approval.

## Development and benchmarking

Requires **Rust 1.91+** and a C toolchain:

```sh
cargo build --release --locked
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
```

Analyze session efficiency or replay recorded tasks in isolated copies (`--live` consumes provider quota):

```sh
airlock bench --all --json
airlock bench --session <id> --live --compare-profiles --check "cargo test --locked"
```

## Environment variables

| Variable | Purpose |
| --- | --- |
| `AIRLOCK_ROOT` | Override workspace root directory (`--root`) |
| `AIRLOCK_HITL` | Default approval mode: `prompt`, `allow`, or `deny` |
| `AIRLOCK_BOUNDARY` | Default sandbox boundary: `host` or `external` |
| `AIRLOCK_TIER` | Default routing tier: `heavy`, `workhorse`, or `bulk` |
| `AIRLOCK_SPEED` | Default speed: `standard` or `fast` |
| `AIRLOCK_DEADLINE_SECS` | Per-prompt/round deadline in seconds (`0` disables; default `1800`) |
| `AIRLOCK_CONFIG` | Explicit TOML config file path (takes precedence) |
| `AIRLOCK_TRUST_FILE` | Override trusted directories store path |
| `AIRLOCK_IDLE_CACHE` | Anthropic prompt-cache warming: `on` or `1h` |
| `AIRLOCK_RELEASE_API_URL` | Override release metadata URL for `airlock update` |
| `NO_COLOR` | Disable ANSI colors in TUI, CLI, and installers |

Airlock is licensed under the [MIT + NO CLAUDE License (MITNC-1.0)](../LICENSE), a source-available license.
