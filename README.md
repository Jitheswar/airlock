# Airlock

Airlock is a terminal coding agent that gives a model one tool: `exec(code)`. The model writes JavaScript to combine file reads, searches, edits, and checks in one call. QuickJS runs the script, and Airlock brokers every workspace operation. Use it interactively, pass a single prompt, or run JavaScript directly without a model.

[Download a release](https://github.com/Jitheswar/airlock/releases) · [CI](https://github.com/Jitheswar/airlock/actions/workflows/ci.yml)

## Install

**Linux and macOS**

```sh
curl --proto '=https' --tlsv1.2 -fsSLO https://raw.githubusercontent.com/Jitheswar/airlock/main/install.sh && sh install.sh
```

The `curl` command silently downloads the installer. If you already downloaded it, run `sh install.sh` to open the menu. Choose **1** to install or update, **2** to uninstall, or **3** to exit. Uninstall asks for confirmation and keeps settings and sessions.

Use `sh install.sh --install` to skip the menu. With redirected input or output the installer defaults to a noninteractive install. Use `--menu` to force the menu. Add the printed install directory to your `PATH` if needed.

**Windows PowerShell**

```powershell
Invoke-WebRequest https://raw.githubusercontent.com/Jitheswar/airlock/main/install.ps1 -OutFile install.ps1
.\install.ps1
```

Open a new terminal after installation. Release builds target x86-64 and ARM64 on Linux and macOS, and x86-64 on Windows. The installers verify the archive's SHA-256 and check the binary's version before activation.

This README follows `main`. Set `AIRLOCK_VERSION=main` before running the installer to build this branch, or set it to a tag such as `v1.2.2` to pin a release. Source builds require Rust 1.91 or newer and a C toolchain.

| Task | Command or setting |
| --- | --- |
| Check for or apply an update | `airlock update --check` or `airlock update` |
| Install to a different directory | Set `AIRLOCK_INSTALL_DIR` before installation |
| Show installer help | `sh install.sh --help` or `.\install.ps1 -Help` |

### Uninstall

Run the same installer you downloaded above.

| Platform | Command |
| --- | --- |
| Linux and macOS | `sh install.sh --uninstall` |
| Windows PowerShell | `.\install.ps1 -Uninstall` |

If you installed with `AIRLOCK_INSTALL_DIR`, set it to the same directory before uninstalling. The installer removes managed binaries and keeps your settings and sessions.

## Quick start

Try the sandbox in a project containing a README. It prints a JSON result with your observations in `texts`.

```sh
airlock exec 'const file = await tools.fs.read({path:"README.md", max_bytes:512}); text(file.content)'
```

Use `tools.search("fs")` to discover file tools and `tools.describe("fs.read")` to inspect a tool's arguments.

For a model session, save a credential or set its environment variable, then start Airlock from the project directory.

```sh
airlock login openai
airlock --provider openai:gpt-6.1-terra
```

For a single request, pass a prompt on the command line or pipe one into Airlock. The final response goes to stdout. Add `--verbose` to see tool progress on stderr.

```sh
airlock --provider openai:gpt-6.1-terra "Review the pending changes and point out risky assumptions."
git diff | airlock --provider openai:gpt-6.1-terra
```

Run `airlock providers` to see available providers and credential status. Set the corresponding environment variable, such as `OPENAI_API_KEY` or `ANTHROPIC_API_KEY`, to override a stored credential. Airlock uses Linux Secret Service when available and an encrypted file otherwise. Repeat `--provider` to set failover order. A compatible endpoint can use the `provider:model:base-url` form.

### Subscription sign-in

Run `airlock login` in the shell and enter a number, or open `/login` in a session. Entering `/login openai`, `/login anthropic`, or `/login gemini` shows both sign-in methods for that provider. Choose a subscription to open its official sign-in flow. A successful login sets the default provider for future prompts. Pass `--provider` to override it. The provider CLI keeps the credentials. Airlock checks the login method and removes inherited API keys before requesting a response.

| Subscription | Shell command | Required CLI |
| --- | --- | --- |
| Claude | `airlock login sub:claude` | [Claude Code](https://code.claude.com/docs/en/quickstart) |
| ChatGPT | `airlock login sub:codex` | [Codex](https://developers.openai.com/codex/auth/) |
| Google account for Gemini | `airlock login sub:gemini` | [Antigravity CLI (`agy`)](https://antigravity.google/docs/cli/) |

Gemini uses Google sign-in through Antigravity. Its CLI profile is kept under Airlock’s config directory to isolate customizations. Google decides which models and quotas your account can use. The `gemini` API provider remains available separately.

For a previously connected account, use `airlock --provider sub:codex` or run one prompt with `airlock bridge claude "Summarize this project"`. Use one subscription per session. Failover chains are for API providers.

Use `/models` to filter model names for the active provider. Choose a row or enter a name such as `/model gpt-6.3-astra`. Use `/login` to change providers or sign-in methods. Installing a CLI alone never selects it. In the shell, `airlock models` lists names for the active provider and `airlock models --all` lists the public catalog by provider. Use `/model provider:model-id` to enter an unlisted model directly.

The ChatGPT picker uses the local Codex catalog when available. Claude Code also accepts aliases such as `/model opus`. For Gemini, select a model such as `/model gemini-4-neon` and adjust its reasoning level with `/effort`. Opening the picker makes no network requests. Availability depends on your account.

Use `airlock models --refresh` or `/models refresh` to update the API list from [Models.dev](https://models.dev/). This public request sends no API keys, account details, prompts or project files. Airlock keeps only model IDs with text and tool support. A failed download leaves the last list intact. The release includes an [offline list](data/models.json) under the [Models.dev license](data/LICENSE.models.dev).

For an account-specific refresh, run `airlock models --refresh codex` or `airlock models --refresh gemini`. Inside a session use `/models refresh codex` or `/models refresh gemini`. These commands require a subscription login. They ask the corresponding CLI for available models and save only model IDs and supported effort levels. Claude Code uses aliases and the public Claude list.

Subscription CLIs receive a text transcript in a temporary directory with native workspace tools restricted. They return a reply or request one Airlock `exec` call. Airlock handles approvals, workspace policy, snapshots, context pruning and the turn limit, just as it does for API sessions.

### Reasoning effort

Use `/effort` to see levels for the current model. Set one with `/effort low`, or restore automatic selection with `/effort auto`. In scripts, use `airlock --provider sub:claude:opus --effort medium "Review this diff"`. An unsupported manual choice fails before a request. Switching to a model that cannot use the pinned level resets it to auto.

Automatic effort follows your model profile. Subscription sessions leave the choice to the vendor CLI until you set a profile effort or a routing tier. The heavy tier raises the initial level to at least high, and bulk caps it at medium. A manual effort takes precedence. APIs that support changing effort between turns can spend less on routine file reads.

The available levels range from `low` through `medium`, `high`, `xhigh` and `max`, depending on the model. For the Gemini 2.5 API, Airlock maps low, medium and high to budgets of 512, 2,048 and 6,144 thinking tokens respectively. Newer Gemini models use named levels.

## Sessions and controls

Airlock opens the full-screen session in an interactive terminal and resumes the latest workspace session by default. Pass `--new` for a fresh session or `--root ./project` to work in a different directory. Sessions are stored under `.airlock/sessions/`.

Press `/` or Ctrl+P for commands. Type to filter, use the arrow keys to select, and press Enter to open a picker or run a command.

| Command | Action |
| --- | --- |
| `/access` | Choose host or full access for this process |
| `/model`, `/tier`, `/effort` | Select a model or adjust routing settings |
| `/new`, `/resume` | Start a conversation or pick a saved session |
| `/rewind` | Pick a snapshot and confirm the workspace restore |
| `/login`, `/trust` | Sign in, save a provider key, or load trusted workspace settings |
| `/status`, `/clear`, `/quit` | Inspect the workspace, clear the view, or exit |

Page Up pauses following, End returns to the latest output, and F2 toggles tool details. During a turn, enter a note to steer the next step. Press **Ctrl+C** to stop the active turn and stay in the session. This dismisses pending approvals and discards unsent steering notes. Already applied changes remain. Press Ctrl+C when idle to exit. At an approval, press Y to approve, N to deny, A to allow the same action for the session, or E to send a replacement instruction.

Use `airlock repl` for a line-oriented session or to feed slash commands through redirected input. Run `/help` there for its command list.

From a second terminal in the same workspace, use `airlock steer "Focus on the parser tests"` to queue a note for the latest session. Sessions pick up the note at the next model turn. Use `airlock sessions` to find an ID and `airlock steer --session SESSION_ID "…"` to target a specific conversation. Set `--deadline-secs` to bound a prompt run.

## Full access

Use `airlock --full-access` to start a session, or `airlock --full-access "your prompt"` for a single request. In a session, choose `/access` or type `/access full`. Switch back with `/access host`. The choice lasts for this process. Starting Airlock again uses your normal defaults.

**Full access lets the model run commands as your OS user without approval or network isolation.** File reads, writes and edits accept paths outside the workspace, including protected files. Use this mode only with trusted inputs. Switching back affects future calls. It cannot undo changes or stop previously launched processes. Rewind covers eligible workspace files only.

QuickJS still evaluates the JavaScript tool calls. Shell commands run directly on the host. Timeouts, output limits, atomic file writes and stale-edit checks still apply.

## Workspace boundaries

- **JavaScript and file tools.** QuickJS has no direct filesystem, network, or environment access. In host and external modes, file tools stay within the workspace, skip symlinks in searches, and block protected paths such as `.env`, `.git`, and key files. Writes are atomic and detect changes since the session last read a file.
- **Shell commands.** The default host policy requires a Linux network namespace for offline commands and routes network-enabled calls through approval unless trusted policy pre-authorizes them. Shell commands still run with your OS user's filesystem permissions. When a container or VM provides the isolation, use `--boundary external` to delegate containment and approval to that environment.
- **Git snapshots.** Model tool turns snapshot eligible workspace files in Git. Rewind restores those files while preserving your Git index and session data. It can remove files created since the snapshot. Protected paths and ignored untracked files are excluded.
- **Workspace policy.** Run `airlock trust` to enable workspace profiles and policy. Airlock reads policy buckets from `.harness.toml` and corresponding headings in `AGENTS.md`. Trust also covers child directories.

## Profiles and benchmarks

Set defaults per model in the user config (`~/.config/airlock/config.toml` on Unix), in a trusted workspace's `.harness.toml` or `.airlock/config.toml`, or in the file selected by `AIRLOCK_CONFIG`. The explicit file takes precedence.

```toml
[models."gpt-6.1-terra"]
thinking_mode = "adaptive"
default_effort = "medium"
prompt_profile = "minimal"
allow_subagents = true
```

The turn meter displays elapsed time, context size, and cache usage when reported by the provider. Add `input_per_mtok` and `output_per_mtok` to your model profile for cost estimates.

```sh
airlock bench --all --json
airlock bench --live --session latest --check "cargo test"
airlock bench --compare-profiles --session latest --model openai:gpt-6.1-terra --check "cargo test"
```

Analysis reads existing session logs. Live replay calls the provider again and runs the recorded prompts in a copy of the current workspace. Profile comparison runs the minimal and guided variants against the same prompts in separate copies. `--check` records the verification command's exit status, and `--keep-copy` retains replay workspaces for inspection.

## Develop

```sh
cargo build --locked --release
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --all-targets
```

The [integration suite](tests/e2e.rs) runs the real binary against local provider and MCP fixtures and exercises the REPL, Git rewind, and release installation.

Licensed under MIT.
