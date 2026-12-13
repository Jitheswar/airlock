# Airlock

**Airlock** is a fast, security-first Rust coding agent harness for your terminal. Use your ChatGPT, Claude, or Gemini subscription or bring your own API keys—behind a single QuickJS `exec(code)` sandbox with path-confined file tools, Bubblewrap shell isolation, Git snapshots, autonomous `/goal` loops, and an O(viewport) cached TUI.

## Highlights

- **Single `exec(code)` Sandbox Tool**: The model chains workspace reads, atomic edits, searches, Git inspections, subagents, and external MCP calls inside an isolated QuickJS runtime with resource metering.
- **Autonomous `/goal` Mode**: Run bounded multi-round loops (`airlock goal` or `/goal [--max-rounds N] [--check CMD] <objective>`) with automatic turn-limit continuation, optional shell verification gates, and diminishing-returns stopping.
- **Fast Cached TUI & Scriptable CLI**: O(viewport) cached transcript rendering, unlimited scrolling, full cursor/multiline composer editing (`Shift+Enter`), `/model`, `/rewind`, `/diff`, `/doctor`, plus line-oriented REPL and non-interactive pipe workflows.
- **Security by Default**: Three-bucket HITL approval policy, secret/credential redaction in logs and sessions, Linux Bubblewrap offline command isolation, and explicit directory trust (`airlock trust`) for repo configs.
- **Subscriptions & APIs**: Works with ChatGPT ([Codex](https://developers.openai.com/codex/auth/)), Claude ([Claude Code](https://code.claude.com/docs/en/quickstart)), Gemini ([Antigravity](https://antigravity.google/docs/cli/)), OpenAI, Anthropic, Google Gemini, OpenRouter, Ollama, or custom OpenAI-compatible endpoints.

## Install

**Linux and macOS**

```sh
curl --proto '=https' --tlsv1.2 -fsSLO https://raw.githubusercontent.com/Jitheswar/airlock/main/install.sh && sh install.sh
```

Already downloaded the script? Run `sh install.sh` to open the install and uninstall menu.

**Windows PowerShell**

```powershell
Invoke-WebRequest https://raw.githubusercontent.com/Jitheswar/airlock/main/install.ps1 -OutFile install.ps1
powershell -ExecutionPolicy Bypass -File .\install.ps1
```

Or build from source with Rust 1.91+:

```sh
cargo install --locked --git https://github.com/Jitheswar/airlock
```

## Quick start

Run in your project directory:

```sh
airlock doctor
airlock login
airlock
```

Common workflows:

```sh
# Interactive TUI (default on a terminal)
airlock

# Single-shot prompt or piped diff + instruction
airlock "Review src/ for race conditions"
git diff | airlock "Review this diff for regressions"

# Autonomous multi-round goal with verification command
airlock goal --max-rounds 6 --check "cargo test --locked" "Fix the flaky parser tests"
```

## In a session

| Command / Key | What it does |
| --- | --- |
| `/goal <objective>` | Start an autonomous multi-round loop (`/goal status`, `/goal stop`, `--check CMD`) |
| `/model` (`/models`) | Curated tabbed model picker (`Tab` provider, `Ctrl+L` all, `Ctrl+F` ★), or `/models refresh [public\|codex\|gemini]` |
| `/login` | Switch subscription or save an API key |
| `/providers` | Show subscriptions, API key sources, and active default |
| `/tier` / `/effort` | Set starting routing tier (`auto`, `heavy`, `workhorse`, `bulk`) or pin effort |
| `/access` | Switch between `host` (confined) and `full` (unrestricted) for this process |
| `/rewind [turn]` | Restore workspace files to a pre-mutation Git snapshot |
| `/diff` / `/status` | Show Git diffstat or branch status |
| `/sessions` / `/resume` / `/new` | List, switch, or create workspace sessions |
| `/trust [path]` | Trust repo config (`AGENTS.md`, `.harness.toml`, `.airlock/config.toml`) |
| `Ctrl+P` / `F2` / `Shift+Enter` | Command palette / toggle tool details / insert newline |
| `Ctrl+C` | Cancel active turn gracefully (press twice to force-exit), or quit when idle |

> **Platform sandboxing note:** On **Linux**, `host` mode runs offline shell commands inside Bubblewrap (`bwrap`) with user namespaces. On **macOS and Windows**, Bubblewrap is unavailable, so offline shell commands require `--full-access`, `--boundary external` (inside your own container/VM), or explicitly approved network commands (`sh.run({..., network: true})`). Built-in workspace file and Git tools work everywhere.

## Tiers

| Tier | What it does |
| --- | --- |
| `auto` | Uses your profile or the provider's default. |
| `workhorse` | Normal effort balanced for everyday edits and tests. |
| `heavy` | Starts at `high` (or higher) for complex bugs and refactors. |
| `bulk` | Starts at `medium` (or lower) for fast, repetitive tasks. |

[User guide](docs/guide.md) · [Releases](https://github.com/Jitheswar/airlock/releases) · [License](LICENSE)
