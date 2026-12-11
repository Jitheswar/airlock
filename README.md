# 🔒 airlock

**An AI coding agent that lives in your terminal — like Claude Code, Codex, or Pi, in one small binary.**

You run it inside your project, ask for what you want, and watch it read
files, make edits, and run commands — with you approving anything risky,
and a one-command undo if it goes sideways.

Under the hood there's a twist: instead of giving the model dozens of
tools, airlock gives it exactly **one** — `exec(code)`, JavaScript in a
locked-down sandbox. Everything the model does crosses a host-side
broker that validates requests, blocks secrets, and asks you first when
something looks dangerous. Small prompt, small bill, same power.

---

## 🚀 Install (60 seconds)

**macOS / Linux:**

```sh
curl --proto '=https' --tlsv1.2 -sSf https://raw.githubusercontent.com/Jitheswar/airlock/main/install.sh | sh
```

**Windows (PowerShell):**

```powershell
irm https://raw.githubusercontent.com/Jitheswar/airlock/main/install.ps1 | iex
```

Both download the prebuilt binary for your platform from the latest
[release](https://github.com/Jitheswar/airlock/releases), put it on your
PATH, and fall back to building from source with cargo if no prebuilt
binary matches. Prefer building yourself?
`git clone https://github.com/Jitheswar/airlock.git && cd airlock && cargo install --path . --locked`
does the same thing.

Update any time (also just reports with `--check`):

```sh
airlock update
```

Then log in once (stored in your OS keychain):

```sh
airlock login anthropic     # or: openai · grok · glm · minimax · openrouter · gemini · muse
```

…or just set the provider's env var, e.g. `ANTHROPIC_API_KEY=…`, and skip
the login entirely.

## 👋 Use it

Just like the agents you already know:

```sh
cd your-project
airlock                        # opens an interactive session, right here
```

```
🔒 airlock
  session s1712… · workspace /home/you/your-project
  ask for anything — edits are snapshotted, /rewind undoes them. /help lists commands.

❯ fix the failing test in src/parser.rs and run cargo test
  › exec   const t = await tools.fs.read({path:"src/parser.rs"}); …
    [DONE] fs.edit
changed files:
  M src/parser.rs
  (snapshot taken — /rewind <turn> to undo)
```

Prefer one-shot mode? Same thing, no REPL:

```sh
airlock "add a --json flag to the CLI and update the README"
```

It continues your most recent session by default; add `--new` for a fresh
one. You can also pick/failover providers mid-flight:
`airlock --provider anthropic --provider openrouter:gpt-5-mini "…"`.

### Inside the session

| Type this | What happens |
|---|---|
| anything else | sent to the model as your prompt |
| `/help` | list commands |
| `/new` | start a fresh session |
| `/sessions` · `/resume <id>` | browse / jump back into a conversation |
| `/rewind <turn>` | undo the workspace to that turn's snapshot |
| `/status` · `/diff` | git status / diffstat, right here |
| `/providers` · `/model <provider>` | see configured providers / switch |
| `/login <provider>` | save an API key without leaving the session |
| `/exec <js>` | run sandbox JS directly, no LLM involved |
| `/clear` · `/quit` | clear screen · exit (or Ctrl-D) |

Up-arrow recalls your prompt history. End a line with `\` to keep typing
on the next line. Ctrl-C cancels the current prompt and keeps you in the
session.

## 🛡️ Safety, in plain English

- The sandbox has **no filesystem, no network, no env vars, no `import`** —
  the model can only act through brokered tools, and only what it
  explicitly prints with `text()` reaches the chat.
- `.env` files, SSH keys, `*.pem`/`*.key`, and vault paths are
  **hard-blocked**. File tools can't escape your workspace.
- Shell commands run **network-jailed** by default.
- If the model reads untrusted content (a web page, an email-style MCP
  server), the session is "tainted" and every later mutation or send-out
  stops for **your approval** first.
- Every mutating turn is snapshotted with git before it runs:
  `/rewind <turn>` puts the workspace back, instantly.
- API keys live in your OS keychain (AES-256-GCM file fallback) and never
  enter the sandbox.
- Un-awaited tool calls simply never happen. Infinite loops get cut off
  by CPU/wall-clock limits — time spent waiting for *your* approval
  doesn't count against them.

## 💸 Why it's cheap

- One tool schema, a locked ~120-token system prompt, and a stable tool
  prefix — so provider prompt caches actually hit.
- Tool signatures are one-liners; with many tools the model searches for
  them on demand instead of carrying them all.
- Long outputs spill to disk and come back as `load("key")` references.
  Old outputs are *masked* to disk refs above a context high-water mark —
  never lossily summarised by another LLM call.
- Sub-agents run on your cheap/fast model; reasoning effort adapts per turn.

## 🔌 Providers & other ways in

API keys (above), GitHub Copilot via `airlock copilot-login` (OAuth device
flow), or your existing subscription: `airlock bridge claude "…"` spawns
`claude` / `codex` / `opencode` pointed at airlock's single
`exec` MCP tool with their own built-in tools disabled — your
subscription runs entirely through this sandbox. `airlock providers`
shows what's configured.

## 🧑‍💻 Develop

```sh
cargo test             # 44 tests — sandbox, taint/HITL, masking, failover,
                       # snapshots/rewind, MCP bridge, daemon, e2e, REPL parsing
cargo clippy --all-targets
cargo build --release  # → target/release/airlock (that's the whole install)
```

| File | What's in it |
|---|---|
| `src/main.rs` | The CLI: interactive REPL, one-shot mode, approvals UI |
| `src/sandbox.rs` | QuickJS isolate, lazy calls, limits, turn ledger |
| `src/tools.rs` | Broker: fs/sh/git tools, taint, HITL, secret blocking |
| `src/schema.rs` | JSON Schema validation + one-line TS signatures |
| `src/ir.rs` | Provider-agnostic messages + Anthropic/OpenAI/Gemini compilers |
| `src/provider.rs` | Provider chains + 429 failover, vault, device flow, CLI bridge |
| `src/mcp.rs` | MCP clients (stdio + HTTP/SSE) and the one-tool MCP server |
| `src/kv.rs` | Disk KV spill, session log, observation masking |
| `src/session.rs` | Turn loop, git snapshots/rewind, subagents |
| `src/daemon.rs` | Internal Unix-socket daemon (auto-started when needed) |

Sessions live in `.airlock/sessions/<id>/` inside your project — delete
that folder and airlock forgets everything.

Status: v1.0.0, actively usable today.

## 📄 License

MIT — do whatever you like with it.
