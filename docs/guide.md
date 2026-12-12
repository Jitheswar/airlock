# Airlock guide

[Quick start](../README.md) · [Sign in](#sign-in) · [Models](#models) · [Sessions](#sessions) · [Permissions](#permissions) · [Development](#development)

## Install, update and uninstall

The [installers](../README.md#install) verify the download and check the binary version. Releases support Linux and macOS on x86-64 and ARM64, and Windows on x86-64.

| Task | Linux and macOS | Windows PowerShell |
| --- | --- | --- |
| Check for updates | `airlock update --check` | `airlock update --check` |
| Update | `airlock update` | `airlock update` |
| Open the menu | `sh install.sh --menu` | `.\install.ps1 -Menu` |
| Install without prompts | `sh install.sh --install` | `.\install.ps1 -Install` |
| Uninstall | `sh install.sh --uninstall` | `.\install.ps1 -Uninstall` |
| Installer help | `sh install.sh --help` | `.\install.ps1 -Help` |

Reopen your terminal after installing. If it can't find `airlock`, add the directory printed by the installer to your `PATH`.

Set `AIRLOCK_VERSION` to a release tag to pin a version, or to `main` to build from source. Set `AIRLOCK_INSTALL_DIR` to choose a different location. Use the same directory when uninstalling. Settings and sessions stay on disk.

Both installers show a menu in a terminal. Redirected input or output defaults to an unattended install.

## Sign in

Run `airlock login` to choose a provider. Your choice becomes the default. Use `/login` inside a session to switch.

| Subscription | Required program | Direct sign-in |
| --- | --- | --- |
| ChatGPT | [Codex](https://developers.openai.com/codex/auth/) | `airlock login sub:codex` |
| Claude | [Claude Code](https://code.claude.com/docs/en/quickstart) | `airlock login sub:claude` |
| Gemini | [Antigravity](https://antigravity.google/docs/cli/) | `airlock login sub:gemini` |

The provider's CLI handles sign-in and receives the conversation. Airlock restricts the CLI’s built-in tools and runs it in a temporary directory. Workspace requests go through Airlock’s permission checks. Gemini uses a separate Antigravity profile under Airlock's config directory.

For API access, save a key through `airlock login` or set the provider's environment variable, such as `OPENAI_API_KEY`. Environment variables take precedence. Airlock uses Linux Secret Service when available and an encrypted file otherwise.

Run `airlock providers` to check your setup. Override the default with `--provider`. You can repeat the flag for API fallback or specify a compatible endpoint as `provider:model:base-url`. Custom endpoints receive your API key and conversation. Use HTTPS for remote services. HTTP works on `localhost` and loopback addresses. Subscription sessions use one provider.

## Models

Open `/models`, type to filter and press Enter. You can also enter a name directly, such as `/model opus` in Claude Code. The picker works offline. Your account determines what you can run.

| In a session | In the shell | Result |
| --- | --- | --- |
| `/models` | `airlock models` | Current provider |
| `/models refresh` | `airlock models --refresh` | Latest public catalog |
| `/models refresh codex` | `airlock models --refresh codex` | Signed-in ChatGPT models |
| `/models refresh gemini` | `airlock models --refresh gemini` | Signed-in Gemini models |

Use `airlock models --all` to browse the public catalog, including Claude models. The [bundled list](../data/models.json) comes from [Models.dev](https://models.dev/) under [its license](../data/LICENSE.models.dev). A failed refresh keeps the last working list.

Open `/effort` to see the levels your model supports. Try `/effort low` for a routine task or `/effort auto` to restore the default. Switching to a model that lacks your selected level resets it to auto. A manual level takes precedence over your profile and routing tier.

## Sessions

Run `airlock` in a project to resume the most recently active conversation. Empty sessions appear last in `/resume`. Use `airlock --new` to start fresh or `--root ./project` to change directories.

Airlock saves prompts and tool results in `.airlock/sessions/`. It adds a local `.gitignore` there if one is missing. Git still tracks files you already added. On Unix, new session directories and files are accessible only to your account. Check older sessions before sharing a workspace.

Airlock filters known credentials and common secret formats from tool results and new session data. Child commands omit credential variables unless you explicitly supply them to an MCP server. Keep secrets out of prompts and project files. Filtering can miss unfamiliar or encoded values, and it does not rewrite older files.

- Press **Ctrl+P** for commands, **F2** for tool details and **End** to follow new output.
- Send a note during a task to guide the next step. From a second terminal, run `airlock steer "Focus on the parser"`.
- At an approval, press **Y** to allow once, **N** to decline, **A** to allow the same action for this session or **E** to give new instructions.
- Press **Ctrl+C** to cancel the active turn. Pending approvals and queued notes are dismissed. Changes already made remain.
- Use `/new` or `/resume` to switch conversations. Use `/rewind` to restore a Git snapshot.

For scripts, pass a prompt or pipe text to Airlock. The answer goes to stdout. Add `--verbose` for progress on stderr. Use `airlock repl` for line-oriented commands.

```sh
git diff | airlock
airlock --provider sub:claude:opus --effort medium "Review this diff"
```

## Context

Airlock budgets up to 400,000 tokens, using smaller input or context limits from the selected models. The meter uses provider counts when available and estimates new text locally.

1. Old reads and searches shrink first. Each marker shows what ran, how large it was and how to recall it with `load()`. Recent failures stay visible longer.
2. If that is insufficient, Airlock archives older messages locally. It reserves at least one twelfth of the window or space for a reply and overhead. On a 400k window the trigger is about 367k. The current request, steering notes, active plan and recent tool pairs stay together. Compaction makes no model call.

Use `context_window = 128000` in a model profile to lower the limit. Set `auto_compact = false` to turn off both automatic passes for that profile. Earlier archives remain available. Airlock disables Claude Code’s automatic compaction and Codex’s post-turn compaction only for the requests it manages.

For long interactive sessions on direct Anthropic API endpoints (`anthropic` with Claude models), prompt cache warming is opt-in via `AIRLOCK_IDLE_CACHE`. Set `AIRLOCK_IDLE_CACHE=on` to send at most two zero-output cache refreshes while idle when Anthropic confirms at least 32,000 cached tokens; refreshes leave `.airlock/sessions/` untouched, stop on a cache miss or expiry, and cancel immediately on typing, steering or exit. Set `AIRLOCK_IDLE_CACHE=1h` to request Anthropic’s 1-hour cache TTL instead of background refreshes. Subscriptions (`sub:*`), custom endpoints and multi-provider chains are skipped.

## Usage limits

When your provider reports a limit, Airlock pauses the turn. The screen shows the local reset time and a countdown. If the provider omits the reset time, type a delay like `30m`, `5h` or `2d` and press **Enter**.

- **Space** checks or unchecks **Resume after reset**. It starts unchecked.
- **Esc** or **Ctrl+C** cancels the turn. Closing Airlock stops the timer.
- Keep Airlock open. If your computer sleeps through the reset, Airlock retries when it wakes up.

Airlock retries the pending model request once with the same context and permissions. It keeps completed tool results and pauses the prompt deadline while waiting. A second limit needs a new confirmation. The timer makes no polling requests.

This works in the interactive screen. Scripts receive an error, and API fallback chains still try the next provider.

## Permissions

**Host** is the default. Airlock's file tools stay in the workspace and block sensitive paths. Offline shell commands use Linux Bubblewrap (`bwrap`) and user namespaces. They see the project at `/workspace`, read-only system tools and libraries, a private home, and no host network. If isolation is unavailable, the command fails. A network-enabled command runs with your host filesystem and network access and normally requires approval.

**Full access** lets the agent edit files anywhere your user can and run commands with network access without approval. Use `airlock --full-access` or `/access full`. Switch back with `/access host`. This affects future actions in the current process.

Use `--boundary external` only when a container or VM already provides isolation. This mode skips internal approvals. Use `airlock trust` only for projects whose configuration you have reviewed. Trust includes child directories.

In a Git workspace, Airlock takes one snapshot before the first approved write or shell command in each `exec`. If a later step fails, use `/rewind` or the `airlock rewind <turn> --session <id>` command printed by local `exec`. Airlock checks for conflicts, restores eligible files and verifies the result. It keeps your staging area intact. Rewind can remove new files and later edits. It cannot undo external actions or restore ignored and protected files.

## Development

Source builds need Rust 1.91 or newer and a C toolchain.

```sh
cargo build --release --locked
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
```

After a CLI upgrade, run `cargo test --locked --lib installed_cli_flags -- --ignored` with `claude`, `codex` and `agy` on your PATH. This checks their help output in temporary profiles without signing in. The regular test suite replays subscription responses offline.

The model has one tool, `exec(code)`. It can combine searches, reads, edits and tests in one JavaScript call. QuickJS runs the code and Airlock checks each operation. Try it without a model in this repository.

```sh
airlock exec 'const file = await tools.fs.read({path:"README.md", max_bytes:512}); text(file.content)'
```

Use `tools.search("fs")` to find tools and `tools.describe("fs.read")` to inspect arguments.

Set model defaults in `~/.config/airlock/config.toml` on Unix or in a trusted project's `.harness.toml` or `.airlock/config.toml`. The file selected by `AIRLOCK_CONFIG` takes precedence.

```toml
[models."gpt-6.1-terra"]
thinking_mode = "adaptive"
default_effort = "medium"
prompt_profile = "minimal"
allow_subagents = true
```

Add `input_per_mtok` and `output_per_mtok` for cost estimates. Run `airlock bench --all --json` to analyze recorded sessions. **Live replay uses your provider quota** and runs prompts in a workspace copy. See `airlock bench --help` for replay and comparison options.

Airlock is licensed under MIT.
