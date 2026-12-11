# 🔒 airlock

**An AI coding agent that lives in your terminal — like Claude Code or Codex, in one small binary.**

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

Both installers follow the same careful recipe:

1. run preflight checks (platform, tar, download tool) and show them to you,
2. if airlock is already installed, offer **install / reinstall / uninstall**
   right in your terminal (single keypress — no Enter needed),
3. download the prebuilt binary for your platform from the latest
   [release](https://github.com/Jitheswar/airlock/releases), **verify its
   SHA-256 checksum**, and smoke-test it with `--version` *before* it goes live,
4. install it as a **managed release** — versioned binaries live under
   `~/.local/share/airlock/install/releases/<version>/` (Windows:
   `%LOCALAPPDATA%\Programs\airlock\releases\<version>\`), a tiny launcher
   reads `current-version` to pick the active one, and `~/.local/bin/airlock`
   symlinks to that launcher,
5. put the launcher's directory on your PATH (it'll offer to add it to your
   shell profile), and ask if you want to start airlock right away.

No prebuilt binary for your platform? The installer falls back to building
from source with cargo (and offers to install Rust via rustup if needed).
Prefer building yourself?
`git clone https://github.com/Jitheswar/airlock.git && cd airlock && cargo install --path . --locked`
does the same thing.

Uninstall anytime: re-run the installer and press `u` — one keypress, no
Enter — and each removal step animates with a spinner and a ✓, just like
install. (`AIRLOCK_UNINSTALL=1` on macOS/Linux; the `Uninstall-Airlock`
function in the same PowerShell session on Windows.) Your config and
workspace sessions are left untouched.

## 🔄 Updating

```sh
airlock update           # download the newest release and switch to it
airlock update --check   # just tell me if there's a newer version
```

…or type `/update` inside the interactive session. Because installs are
managed by version, updating downloads the new binary, smoke-tests it, and
flips `current-version` — the previous release stays on disk, so a bad
update is one file-flip away from rolled back. If you installed via
`cargo install`, `airlock update` rebuilds from the latest source instead.
(Windows note: the optional internal socket daemon is Unix-only, so on
Windows airlock simply runs in-process — same CLI, same everything else.)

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
        ·········
      ··       ··
     ·           ·
        ·········
      ·············
     ·   ···       ·
        ·         ·
     ·············

✓ New session started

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

In a terminal the session opens Claude-Code style: a centered splash, the
transcript scrolling above a pinned input box, and a `model • effort`
status line at bottom-right. It continues your most recent session by
default; add `--new` for a fresh one. You can also pick/failover providers mid-flight:
`airlock --provider anthropic --provider openrouter:gpt-5-mini "…"`.

### Inside the session

| Type this | What happens |
|---|---|
| anything else | sent to the model as your prompt |
| `/help` (or just `/`) | just type `/`: a navigable command menu opens above the input (↑/↓ + Enter; `/model` then offers providers, `/resume` your sessions) |
| `/new` | start a fresh session |
| `/sessions` · `/resume <id>` | browse / jump back into a conversation |
| `/rewind <turn>` | undo the workspace to that turn's snapshot |
| `/status` · `/diff` | git status / diffstat, right here |
| `/providers` · `/model <provider>` | see configured providers / switch **and log in inline** (no credential? it prompts for the key right there) |
| `/login <provider>` | save an API key without leaving the session |
| `/exec <js>` | run sandbox JS directly, no LLM involved |
| `/clear` · `/quit` | clear screen · exit (or press Ctrl-C twice) |

Up-arrow recalls your prompt history. End a line with `\` to keep typing
on the next line. Ctrl-C cancels the current line or prompt (including login and
approval prompts) and keeps you in the session; press it twice to exit. And if you just start typing requests with no provider logged in
yet, airlock doesn't error out — it walks you through picking a provider
and pasting its key right there, then sends your request.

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
- **Stale files can't be silently clobbered:** the broker remembers the
  hash of every file this session read. If a file changed underneath the
  model (your editor, a formatter, a shell command it ran), `fs.edit`/
  `fs.write` reject with a catchable, retryable `STALE_FILE` error — the
  script re-reads and patches again in the same turn instead of writing
  over your change.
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
- Sub-agents run on your cheap/fast model; reasoning depth is set by
  native API parameters per model (below), never by nagging prose.
- Every `exec` result ends with a compact **resource meter** —
  `[turn 3 | ctx: 42k/117k | cache: 67% | cost: $0.12 | elapsed: 12.4s/1800.0s]` —
  appended to the latest tool result only, never to the cached static prefix.
  No token countdowns or urgency words in the prompt; context masking is a
  silent edge-of-window backstop.

## 🎚️ Per-model profiles & `airlock bench`

Scaffolding scales with the model, not one global setting. Each model
resolves a profile — `thinking_mode` (native `adaptive` thinking or
`off`), `default_effort` (`low|medium|high`, sent as a real API
parameter), `prompt_profile` (`minimal` ~120 tokens for frontier models,
`guided` for smaller tiers), and `allow_subagents` — from
`[models.<id>]` config, falling back to per-tier defaults:

```toml
# ~/.config/airlock/config.toml  or  <project>/.airlock/config.toml
[models.gpt-5]
thinking_mode = "adaptive"
default_effort = "medium"
prompt_profile = "minimal"
allow_subagents = true
input_per_mtok = 1.25      # optional: enables $ cost in bench reports
output_per_mtok = 10.0
```

Tool contracts stay progressive: one-line signatures in the cached
prefix, and `tools.describe(name)` returns the full 3–4 sentence
contract (semantics, edge cases, caveats, when to use/skip) only when
the model asks. Security boundaries — sandbox isolation, secret
blocking, taint/HITL, schema validation, snapshots — are identical
under every profile.

```sh
airlock bench --session <id> --json                 # analyze a recorded session
airlock bench --all --check "cargo test"            # + deterministic ground-truth check
airlock bench --live --session <id> --check "cargo test"
airlock bench --live --prompt-profile guided --effort low --no-subagents …
```

Bench reports **cost per completed task** (tokens, or $ when pricing is
configured — spanning retries, failover hops, and subagent calls),
completion rate, turns, cache-hit estimate, and check pass/fail. `--live`
replays the recorded prompts in a copy of your workspace, and the
ablation flags change exactly one variable at a time — so you only prune
a scaffold after measuring that the model recovers natively without it.
`airlock bench --compare-profiles --json` A/Bs `minimal` + model-managed
pruning against `guided` + automatic compaction (score, $/task, wall speed,
cache-hit rate) on frontier and smaller models.

## 🧭 Routing, steering & boundaries

- **3-axis routing** — `--tier heavy|workhorse|bulk`, `--effort`, and an
  independent `--speed standard|fast|ultrafast`. Effort is dialled per turn
  (low on mechanical reads, high on crash recovery) only when the model's
  capability matrix confirms a cache-safe switch; each provider adapter
  emits only the fields it actually supports, so strict endpoints never 400.
- **Live steering** — `airlock steer "note"` (or `/steer` in the REPL) queues
  a note into a running daemon without cancelling in-flight tools; it is
  injected at the next turn boundary (or pushed over the Responses socket).
  `sh.run("cmd", {timeoutMs, async})` returns a job handle immediately —
  block only with `await wait(handle)`. `clarify(question, background)` asks
  without stopping allowed background jobs. `context.list()` /
  `context.prune(ids)` replace stale outputs with `load()` refs; the last two
  turns and the cache prefix stay intact.
- **Trust gate** — repo-local `AGENTS.md` / `.harness.toml` are ignored until
  `airlock trust [path]` records the workspace in `~/.harness/trusted_dirs.json`.
  Untrusted folders run the default-safe policy and print one startup notice.
- **Boundaries** — `--boundary host` (default) keeps full isolation, CaMeL
  taint, net jail and HITL; `--boundary external` trusts an ephemeral
  container, skipping internal prompts while retaining snapshots, crash
  ledgers and the resource meter. Decisions live in three explicit buckets:
  pre-authorized, independent, and HITL-required. Completion carries a short
  structured `HANDOFF` (changed / checked / attention); optional browser MCP
  screenshots pipe straight into `image(b64, mime)`.

## 🔌 Providers & other ways in

Three ways in, all shown in the picker and `/model`:

- **API key** — `airlock login <provider>` (or env var). Direct HTTP to
  the provider, stored in your OS keychain.
- **Subscription (no API key)** — `/model sub:claude`, `sub:codex`, or
  `sub:opencode` (also in the first-run picker). Uses that CLI's own
  login: airlock spawns it pointed at its single `exec` MCP tool with its
  built-in tools disabled, so your subscription runs entirely through
  this sandbox. One-shot equivalent: `airlock bridge claude "…"`.
- **Muse** — `airlock copilot-login` runs the OAuth device flow.

`airlock providers` shows what's configured (keys, and which
subscription CLIs are installed).

## 🧑‍💻 Develop

```sh
cargo test             # 70+ tests — sandbox, taint/HITL, masking, failover,
                       # snapshots/rewind, MCP bridge, daemon, e2e, REPL parsing,
                       # stale-file, profiles, timing signals, bench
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
| `src/session.rs` | Turn loop, git snapshots/rewind, subagents, timing clock |
| `src/profiles.rs` | Per-model profiles (`[models.<id>]`), ablation overrides |
| `src/bench.rs` | Session replay/analysis, cost metrics, deterministic checks |
| `src/daemon.rs` | Internal Unix-socket daemon (auto-started when needed; Unix only) |
| `src/update.rs` | `airlock update`: release check, download, managed version flip |
| `install.sh` / `install.ps1` | curl/irm installers (managed releases, checksums, PATH setup) |
| `.github/workflows/release.yml` | Builds Linux/macOS/Windows binaries + SHA256SUMS on tag |

Sessions live in `.airlock/sessions/<id>/` inside your project — delete
that folder and airlock forgets everything.

Status: v1.2.1, actively usable today.

## 📄 License

MIT — do whatever you like with it.
