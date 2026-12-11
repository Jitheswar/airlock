# 🔒 airlock

**One tool. Total control. A much smaller token bill.**

Most AI coding agents hand the model dozens of tools — read, write, edit,
shell, search, git, browser… — each with a long schema the model has to carry
in every single prompt. It works, but it's expensive, noisy, and it puts a
lot of power in places it doesn't belong.

**airlock flips that.** The model gets exactly **one** tool:

```
exec(code)   →   JavaScript, running in a locked-down sandbox
```

From inside that sandbox, the model calls real capabilities (`tools.fs.read`,
`tools.git.diff`, `tools.sh.run`, MCP servers…) through a host-side broker
that validates everything, blocks secrets, and asks you before anything
risky. Small prompt, small bill, same capability — and the dangerous stuff
never touches the model directly.

---

## 👋 Quick start

You need Rust. That's basically it.

```sh
# build
cargo build --release

# try the sandbox — no API key needed
./target/release/airlock --root . exec 'const f = await tools.fs.read({path: "README.md"}); text(f.content.slice(0, 200));'

# add your key once (stored in your OS keychain)
./target/release/airlock login anthropic

# chat with it
./target/release/airlock run "summarise this repo and list the biggest files"
```

Want it to survive a 429 from your main provider? Chain providers — it fails
over automatically, mid-conversation:

```sh
./target/release/airlock run "fix the failing tests" \
  --provider anthropic \
  --provider openrouter:gpt-5-mini
```

Made a mess? Every mutating turn is snapshotted with git, so you can rewind:

```sh
./target/release/airlock rewind 3        # back to turn 3, instantly
./target/release/airlock sessions        # see your saved sessions
./target/release/airlock resume <id> "now update the docs"
```

That's really all there is to using it. The rest of this README explains
*why* it's built the way it is.

---

## 💡 Why one tool?

Think of `exec(code)` like giving the model a tiny, safe workshop instead of
a giant toolbox:

```js
const file = await tools.fs.read({path: "src/main.rs"});
const hits = await tools.fs.grep({pattern: "TODO|FIXME"});

setPlan(`reading ${hits.matches.length} flagged spots`);
text(file.content.slice(0, 2000));   // only what you text() shows up in chat
```

- **Nothing leaks by accident.** Only what the code explicitly emits with
  `text()` / `image()` / `audio()` reaches the model. The sandbox has no
  filesystem, no network, no environment variables, not even `import`.
- **Tool calls are lazy.** `tools.fs.edit(...)` only *registers* a call; it
  runs when the code actually `await`s it. Forgot to await? The call is
  cancelled before it does anything, and reported as `[ABORTED_ORPHAN]`.
  Calls that did run are reported as `[DONE]` in a little ledger each turn.
- **It can't run forever.** CPU, memory, stack and wall-clock limits are
  enforced inside the sandbox — and time spent waiting for *your* approval
  doesn't count against the clock.
- **Errors are friendly.** Tool failures come back as catchable JS errors
  (`{code, message, retryable, details}`) with line numbers mapped 1:1 to
  the model's own code. No host stack traces, ever.

## 🛡️ Safety, in plain English

The model is smart, but it shouldn't be trusted with your SSH keys. So:

- `.env` files, SSH keys, `*.pem`/`*.key` files and vault paths are
  **hard-blocked** — tools can't even see them.
- File tools can only touch your workspace; `../` escapes are refused.
- `sh.run` runs with **no network** by default (`unshare --net`), unless a
  call explicitly asks for it.
- If the model reads something from an untrusted source (a web page, an
  email-style MCP server…), the session gets "tainted": from then on,
  anything that *changes* files or *sends* data stops and asks **you** first.
  That's the CaMeL idea — poisoned input can't quietly turn into actions.
- API keys live in your OS keychain (or an AES-256-GCM encrypted file if no
  keychain is available) and **never** enter the sandbox.

## 💸 Why it's cheap

- A locked ~120-token system prompt and a stable tool prefix, so providers'
  prompt caches actually hit.
- Tool schemas are compiled to one-line signatures like
  `tools.fs.read({path:string}):Promise<...>` — and when there are more than
  20 tools, the model just searches for them on demand (`tools.search()`).
- Long outputs spill to disk instead of clogging the context; the model gets
  a `load("key")` reference and fetches details only when needed.
- When a conversation grows past a high-water mark, old tool outputs are
  *masked* into disk references — never summarised away by another LLM call.
  Errors and your instructions are always kept, word for word.
- Sub-agents (`tools.agent.run`) run on your cheap/fast model with strict
  bounds, and reasoning effort adapts per turn instead of always maxing out.

## 🔌 Providers & logins

Three ways in, pick your favourite:

| Lane | How | Notes |
|---|---|---|
| **API keys** | `airlock login <provider>` | Anthropic, OpenAI, Grok, GLM, MiniMax, Muse, OpenRouter, Gemini |
| **OAuth** | `airlock copilot-login` | GitHub device flow for Copilot |
| **Your subscription** | `airlock bridge claude "…"` | Spawns `claude` / `codex` / `opencode` pointed at airlock's one-tool MCP server, with *their* built-in tools disabled — your subscription runs entirely through this sandbox |

`airlock providers` shows what's configured. Provider env vars
(`ANTHROPIC_API_KEY`, …) work too — no login needed.

## 🧰 Command cheat sheet

```sh
airlock run "<prompt>" [--provider p[:model] ...] [--session id] [--max-turns 25]
airlock resume <id|latest> "<prompt>"
airlock exec "<js code>" [--session id] [--daemon <sock>]   # sandbox, no LLM
airlock rewind <turn> [--session id]
airlock sessions | providers
airlock login <provider> [--api-key …] | logout <provider> | copilot-login
airlock bridge <claude|codex|opencode> "<prompt>"
airlock mcp-serve                     # serve exec() as an MCP server (stdio)
airlockd serve --socket <path>        # the daemon (Unix socket)
airlockd mcp-serve                    # same MCP server, via the daemon binary
```

Global flags: `--root <dir>` (workspace, default `.`) and
`--hitl prompt|allow|deny` (how approvals are handled).

## 🗺️ How it fits together

```
   you ──► airlock (CLI) ──► provider ──► model ──► exec(code)
                                                        │
                              ┌─────────────────────────▼────────────────────┐
                              │  QuickJS sandbox: no fs · no net · no env    │
                              │  tools.*  text()  store()/load()  setPlan()  │
                              └─────────────────────────┬────────────────────┘
                                                        │  brokered calls only
                              ┌─────────────────────────▼────────────────────┐
                              │  host broker: schema checks · taint/HITL     │
                              │  fs · sh · git · MCP servers · subagents     │
                              └──────────────────────────────────────────────┘
```

Sessions live in `.airlock/sessions/<id>/` as an append-only
`events.jsonl` plus a small disk KV — `resume` and `rewind` are just reading
that back (rewind uses `git write-tree` snapshots taken before mutating turns).

## 🧑‍💻 For developers

```sh
cargo test            # 44 tests: sandbox, taint/HITL, KV spill, masking,
                      # failover, snapshots, MCP bridge, daemon, e2e…
cargo clippy --all-targets
cargo build --release # → target/release/airlock + airlockd
```

| File | What's in it |
|---|---|
| `src/sandbox.rs` | The QuickJS isolate, lazy calls, limits, ledger |
| `src/tools.rs` | The broker: built-in tools, taint, HITL, secret blocking |
| `src/schema.rs` | JSON Schema validation + TS micro-signatures |
| `src/ir.rs` | Provider-agnostic message format + per-provider compilers |
| `src/provider.rs` | Provider chains, failover, vault, device flow, CLI bridge |
| `src/mcp.rs` | MCP clients (stdio + HTTP/SSE) and the one-tool MCP server |
| `src/kv.rs` | Disk KV, session log, observation masking |
| `src/session.rs` | The turn loop, git snapshots/rewind, subagents |
| `src/daemon.rs` | Unix-socket daemon + client, HITL relay |

Status: v1.0.0, actively usable today. Built with Rust, QuickJS
(`rquickjs`), and a stubborn belief that agents should be *small*.

## 📄 License

MIT — do whatever you like with it.
