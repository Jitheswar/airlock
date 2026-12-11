macro_rules! out {
    ($($arg:tt)*) => { $crate::write_stdout(format_args!($($arg)*)) };
}
macro_rules! outln {
    () => { $crate::write_stdout(format_args!("\n")) };
    ($($arg:tt)*) => { $crate::write_stdout(format_args!("{}\n", format_args!($($arg)*))) };
}

mod models;
mod repl;
mod tui;

use clap::{Parser, Subcommand};
#[cfg(unix)]
use airlock::daemon::{self, DaemonState};
use airlock::error::TResult;
use airlock::ir::Speed;
use airlock::kv::SessionStore;
use airlock::policy::PolicyConfig;
use airlock::routing::Tier;
use airlock::security::Boundary;
use airlock::steering::SteeringQueue;
use airlock::trust::TrustState;
use airlock::provider::{self, Vault};
use airlock::sandbox::{Sandbox, SandboxLimits};
use airlock::session::{apply_exec_meter, git_rewind, install_agent_runner, Runner};
use airlock::tools::Broker;
#[cfg(unix)]
use serde_json::json;
use std::io::{IsTerminal, Read};
use std::path::{Path, PathBuf};
use std::sync::Arc;

const MAX_TURNS: usize = 25;

/// airlock — just run it: `airlock "fix the tests"`, or `airlock` for interactive mode.
#[derive(Parser)]
#[command(name = "airlock", version, about = "airlock: one exec tool for coding tasks. Usage: airlock \"<prompt>\" — or no args for interactive mode.")]
struct Cli {
    /// Workspace root
    #[arg(long, global = true, env = "AIRLOCK_ROOT", default_value = ".")]
    root: PathBuf,
    /// HITL policy: prompt (default) | allow | deny
    #[arg(long, global = true, env = "AIRLOCK_HITL", default_value = "prompt", value_parser = ["prompt", "allow", "deny"])]
    hitl: String,
    /// provider[:model] — repeatable chain with automatic 429 failover
    #[arg(long = "provider")]
    providers: Vec<String>,
    /// Start a fresh session instead of continuing the most recent one
    #[arg(long = "new")]
    new_session: bool,
    /// Deadline in seconds for each prompt run (0 = no deadline); surfaced
    /// to the model on every exec result as the resource meter
    #[arg(long, global = true, env = "AIRLOCK_DEADLINE_SECS", default_value = "1800")]
    deadline_secs: u64,
    /// Security boundary: host (isolated, HITL) or external (container, relaxed)
    #[arg(long, global = true, env = "AIRLOCK_BOUNDARY", default_value = "host", value_parser = parse_boundary)]
    boundary: Boundary,
    /// Run with your OS permissions, unrestricted files and network, and no approval prompts
    #[arg(long, global = true, conflicts_with = "boundary")]
    full_access: bool,
    /// Routing tier: heavy | workhorse | bulk (default: from model profile)
    #[arg(long, global = true, env = "AIRLOCK_TIER", value_parser = parse_tier)]
    tier: Option<Tier>,
    /// Speed axis: standard | fast
    #[arg(long, global = true, env = "AIRLOCK_SPEED", default_value = "standard", value_parser = parse_speed)]
    speed: Speed,
    /// Show tool progress on stderr during a single prompt
    #[arg(long)]
    verbose: bool,
    /// What to do. Omit to read a piped prompt or start an interactive session.
    prompt: Option<String>,
    #[command(subcommand)]
    cmd: Option<Cmd>,
}

#[derive(Subcommand)]
enum Cmd {
    /// Open a session with line-oriented slash commands, including over redirected input
    Repl,
    /// Run JS in the sandbox without an LLM: airlock exec "await tools.fs.read(...)"
    Exec {
        code: String,
        #[arg(long)]
        session: Option<String>,
        /// Route through the internal daemon socket (auto-started)
        #[arg(long)]
        daemon: Option<PathBuf>,
    },
    /// Sign in with a subscription (sub:claude) or save an API key (anthropic)
    Login { provider: Option<String> },
    /// Show providers and which ones are configured
    Providers,
    /// List local model choices for configured providers
    Models {
        /// Include providers without credentials
        #[arg(long)]
        all: bool,
    },
    /// Update airlock to the latest version (--check only reports)
    Update {
        #[arg(long)]
        check: bool,
    },
    /// Replay/analyze recorded sessions: cost per completed task, completion
    /// rate, failover/subagent totals, deterministic checks, ablations
    Bench {
        /// Session id to analyze/replay (default: latest session)
        #[arg(long, conflicts_with_all = ["events", "all"])]
        session: Option<String>,
        /// Replay an exported events.jsonl file instead of a stored session
        #[arg(long, conflicts_with = "all")]
        events: Option<PathBuf>,
        /// Analyze every stored session
        #[arg(long, conflicts_with_all = ["live", "compare_profiles"])]
        all: bool,
        /// Re-run the recorded prompts live in a workspace copy
        #[arg(long)]
        live: bool,
        /// Deterministic ground-truth check command (exit 0 = pass), e.g. "cargo test"
        #[arg(long)]
        check: Option<String>,
        /// Emit the report as JSON
        #[arg(long)]
        json: bool,
        /// provider[:model] for live replay and pricing lookup
        #[arg(long = "model")]
        bench_model: Option<String>,
        /// Ablation: prompt profile override (minimal|guided)
        #[arg(long)]
        prompt_profile: Option<String>,
        /// Ablation: effort override (low|medium|high)
        #[arg(long)]
        effort: Option<String>,
        /// Ablation: thinking override (adaptive|off)
        #[arg(long)]
        thinking: Option<String>,
        /// Ablation: disable tools.agent.run for this run
        #[arg(long)]
        no_subagents: bool,
        /// Keep the replay workspace copy (print its path) instead of deleting it
        #[arg(long)]
        keep_copy: bool,
        /// Replay the same task with both minimal and guided profiles
        #[arg(long)]
        compare_profiles: bool,
    },
    // ---- everything below is internal plumbing / power-user compat (hidden) ----
    #[command(hide = true)]
    Run { prompt: String, #[arg(long = "provider")] providers: Vec<String>, #[arg(long)] session: Option<String>, #[arg(long, default_value = "25")] max_turns: usize },
    /// Send a prompt in an existing session
    Resume { session: String, prompt: String, #[arg(long = "provider")] providers: Vec<String>, #[arg(long, default_value = "25")] max_turns: usize },
    /// Restore the workspace to a session's Git snapshot
    Rewind { turn: u64, #[arg(long)] session: Option<String> },
    /// List sessions in the workspace
    Sessions,
    #[command(hide = true)]
    Logout { provider: String },
    /// Explicitly trust a workspace path so its AGENTS.md/.harness.toml are loaded
    Trust { #[arg(default_value = ".")] path: PathBuf },
    /// Queue a note for a session's next turn
    Steer { note: String, #[arg(long)] session: Option<String>, #[arg(long)] socket: Option<PathBuf> },
    /// Run one prompt through Claude Code over MCP using its existing login
    Bridge { cli: String, prompt: String, #[arg(long)] session: Option<String> },
    /// Internal: one-tool MCP server over stdio (used by the subscription CLI bridge)
    #[command(name = "__mcp-serve", hide = true)]
    McpServe { #[arg(long)] session: Option<String> },
    /// Internal: Unix-socket daemon (auto-started when needed)
    #[command(name = "__daemon", hide = true)]
    Daemon { #[arg(long)] socket: Option<PathBuf> },
}

fn write_stdout(args: std::fmt::Arguments<'_>) {
    use std::io::Write as _;
    if let Err(e) = std::io::stdout().lock().write_fmt(args) {
        if e.kind() == std::io::ErrorKind::BrokenPipe { std::process::exit(0); }
        eprintln!("Could not write command output: {e}");
        std::process::exit(1);
    }
}

fn main() {
    if let Err(e) = run() {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

fn parse_boundary(value: &str) -> Result<Boundary, &'static str> {
    Boundary::parse(value).ok_or("expected host or external")
}

fn parse_tier(value: &str) -> Result<Tier, &'static str> {
    Tier::parse(value).ok_or("expected heavy, workhorse, or bulk")
}

fn parse_speed(value: &str) -> Result<Speed, &'static str> {
    Speed::parse(value).ok_or("expected standard or fast")
}

fn root_path(cli: &Cli) -> anyhow::Result<PathBuf> {
    let root = cli.root.canonicalize()
        .map_err(|e| anyhow::anyhow!("workspace {}: {e}", cli.root.display()))?;
    if !root.is_dir() { anyhow::bail!("workspace {} is not a directory", root.display()); }
    Ok(root)
}

fn latest_session(root: &Path) -> TResult<Option<String>> {
    Ok(airlock::kv::list_sessions(root)?.into_iter().last())
}

fn open_default_session(root: &Path, fresh: bool) -> anyhow::Result<SessionStore> {
    if !fresh {
        if let Some(id) = latest_session(root)? {
            return Ok(SessionStore::resume(root, &id)?);
        }
    }
    Ok(SessionStore::create(root)?)
}

fn provider_configured(vault: &Vault, pid: &str) -> bool {
    provider::provider_info(pid).is_some_and(|info| {
        std::env::var(info.env_var).is_ok_and(|key| !key.trim().is_empty()) || vault.has(pid)
    })
}

/// Subscription CLIs reachable through the bridge (Lane 3): the CLI's
/// own login is the credential — no API key. (id, display label)
const SUBSCRIPTIONS: &[(&str, &str)] = &[(airlock::bridge::CLI, "Claude Code")];

/// Parse a `sub:<cli>` provider spec into its bridge CLI id.
fn subscription_of_spec(spec: &str) -> Option<&'static str> {
    let mut parts = spec.strip_prefix("sub:")?.split(':');
    let cli = parts.next()?;
    if let Some(model) = parts.next() {
        if model.is_empty() || model.starts_with('-') || !model.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)) || parts.next().is_some() {
            return None;
        }
    }
    SUBSCRIPTIONS.iter().find(|(id, _)| *id == cli).map(|(id, _)| *id)
}

fn cli_installed(name: &str) -> bool {
    let exts: &[&str] = if cfg!(windows) { &[".exe", ".cmd", ".bat", ""] } else { &[""] };
    let Some(path) = std::env::var_os("PATH") else { return false };
    std::env::split_paths(&path).any(|dir| {
        exts.iter().any(|ext| dir.join(format!("{name}{ext}")).is_file())
    })
}

fn any_api_configured(vault: &Vault) -> bool {
    provider::catalogue().iter().any(|p| provider_configured(vault, p.id))
}

fn any_subscription_installed() -> bool {
    SUBSCRIPTIONS.iter().any(|(cli, _)| cli_installed(cli))
}

/// Resolve the subscription CLI for a turn: an explicit `sub:<cli>` spec
/// always wins; with no explicit provider and no API key configured, the
/// first installed subscription CLI is the fallback (so a machine with
/// Claude Code signed in works with zero airlock login).
fn subscription_for(providers: &[String], vault: &Vault) -> Option<&'static str> {
    if let Some(first) = providers.first() {
        return subscription_of_spec(first);
    }
    if any_api_configured(vault) { return None; }
    SUBSCRIPTIONS.iter().find(|(cli, _)| cli_installed(cli)).map(|(cli, _)| *cli)
}

fn specs_configured(vault: &Vault, specs: &[String]) -> bool {
    if specs.is_empty() {
        any_api_configured(vault) || any_subscription_installed()
    } else {
        specs.iter().any(|sp| {
            if let Some(cli) = subscription_of_spec(sp) {
                cli_installed(cli)
            } else {
                let pid = sp.split(':').next().unwrap_or("").trim();
                provider_configured(vault, pid)
            }
        })
    }
}

fn select_provider(vault: &Vault, providers: &mut Vec<String>, spec: &str) -> bool {
    let ready = if subscription_of_spec(spec).is_some() {
        if cli_installed(airlock::bridge::CLI) { true }
        else { eprintln!("Install Claude Code and sign in to use sub:claude."); false }
    } else if spec.starts_with("sub:") {
        eprintln!("Unknown subscription {spec:?}. Use sub:claude.");
        false
    } else {
        let id = spec.split(':').next().unwrap_or("");
        match provider::provider_info(id) {
            None => { eprintln!("Unknown provider {id:?}. See /providers."); false }
            Some(_) if provider_configured(vault, id) => true,
            Some(info) => {
                outln!("Enter an API key or set {}.", info.env_var);
                match login(vault, id) {
                    Ok(()) => true,
                    Err(e) => { eprintln!("{e}"); false }
                }
            }
        }
    };
    if ready {
        providers.clear();
        providers.push(spec.to_owned());
        outln!("provider → {spec}");
    }
    ready
}

fn ensure_provider_interactive(vault: &Vault, providers: &mut Vec<String>) -> bool {
    if specs_configured(vault, providers) { return true; }
    if let Some(spec) = providers.first().cloned() {
        return select_provider(vault, providers, &spec);
    }
    print_providers(vault);
    match airlock::prompt_reply("Choose a provider [anthropic]: ", false) {
        Ok(Some(choice)) => select_provider(vault, providers, if choice.is_empty() { "anthropic" } else { &choice }),
        Ok(None) => false,
        Err(e) => { eprintln!("Could not read provider: {e}"); false }
    }
}

fn provider_choices() -> Vec<String> {
    SUBSCRIPTIONS.iter().map(|(cli, _)| format!("sub:{cli}"))
        .chain(provider::catalogue().iter().map(|p| p.id.to_owned())).collect()
}

fn print_providers(vault: &Vault) {
    outln!("Subscriptions");
    for (cli, label) in SUBSCRIPTIONS {
        let state = if cli_installed(cli) { "installed" } else { "not installed" };
        outln!("{:<12} {:<13} {}", format!("sub:{cli}"), state, label);
    }
    outln!("\nAPI keys");
    outln!("{:<12} Credential", "Provider");
    for p in provider::catalogue() {
        let state = if std::env::var(p.env_var).is_ok_and(|key| !key.trim().is_empty()) {
            "environment".to_owned()
        } else {
            match vault.get(p.id) {
                Ok(Some(_)) => "stored".to_owned(),
                Ok(None) => "missing".to_owned(),
                Err(e) => { eprintln!("{}: {e}", p.id); "unavailable".to_owned() }
            }
        };
        outln!("{:<12} {}", p.id, state);
    }

}

/// Resolved run-wide configuration shared by one-shot, resume, and REPL turns.
#[derive(Clone)]
struct RunConfig {
    hitl: String,
    deadline_ms: u64,
    boundary: Boundary,
    tier: Option<Tier>,
    effort: Option<airlock::ir::Effort>,
    stream: bool,
    speed: Speed,
    policy: PolicyConfig,
    profiles: airlock::profiles::Profiles,
}

const FULL_ACCESS_NOTICE: &str = "FULL ACCESS · commands run as you, with unrestricted files and network, without approvals";

impl RunConfig {
    fn access(&mut self, mode: &str) -> anyhow::Result<&'static str> {
        self.boundary = match mode {
            "host" => Boundary::Host,
            "full" => Boundary::FullAccess,
            _ => anyhow::bail!("Use /access host or /access full"),
        };
        Ok(if self.boundary == Boundary::FullAccess {
            FULL_ACCESS_NOTICE
        } else {
            "Host · workspace file tools and host approval policy restored"
        })
    }
}

fn build_run_config(root: &Path, cli: &Cli) -> anyhow::Result<RunConfig> {
    let trust = TrustState::load()?;
    let trusted = trust.is_trusted(root);
    let has_repo_config = root.join("AGENTS.md").exists() || root.join(".harness.toml").exists()
        || root.join(".airlock/config.toml").exists();
    if has_repo_config && !trusted {
        eprintln!("Workspace configuration skipped. Trust {} with airlock trust to load it.", root.display());
    }
    Ok(RunConfig {
        hitl: cli.hitl.clone(),
        deadline_ms: cli.deadline_secs.saturating_mul(1000),
        boundary: cli.boundary,
        tier: cli.tier,
        effort: None,
        stream: false,
        speed: cli.speed,
        policy: airlock::policy::load_policy(root, &trust)?,
        profiles: airlock::profiles::load_profiles_gated(root, trusted).map_err(anyhow::Error::msg)?,
    })
}

#[allow(unreachable_code)] // cfg-gated daemon arms diverge on some platforms
fn run() -> anyhow::Result<()> {
    let mut cli = Cli::parse();
    if cli.full_access {
        cli.boundary = Boundary::FullAccess;
        eprintln!("{FULL_ACCESS_NOTICE}");
    }
    let root = root_path(&cli)?;
    let vault = Vault::new(Vault::default_dir());
    match &cli.cmd {
        Some(Cmd::Update { check }) => {
            outln!("{}", airlock::update::run_update(*check)?);
            Ok(())
        }
        Some(Cmd::Bench { .. }) => bench_cmd(&root, &cli, &vault),
        Some(Cmd::Models { all }) => { models::print(&cli.providers, &vault, *all); Ok(()) }
        Some(Cmd::Providers) => { print_providers(&vault); Ok(()) }
        Some(Cmd::Sessions) => {
            for s in airlock::kv::list_sessions(&root)? { outln!("{s}"); }
            Ok(())
        }
        Some(Cmd::Login { provider }) => {
            if let Some(pid) = provider { return login(&vault, pid); }
            print_providers(&vault);
            if std::io::stdin().is_terminal() {
                let choice = airlock::prompt_reply("Subscription or API provider: ", false)?
                    .ok_or_else(|| anyhow::anyhow!("Login cancelled"))?;
                login(&vault, choice.trim())?;
            } else {
                outln!("Run airlock login <provider>, e.g. airlock login sub:claude");
            }
            Ok(())
        }
        Some(Cmd::Logout { provider: pid }) => {
            vault.delete(pid).map_err(|e| anyhow::anyhow!(e))?;
            outln!("removed {pid} credential");
            Ok(())
        }
        Some(Cmd::Trust { path }) => {
            let target = if path == Path::new(".") { root.clone() } else { path.clone() };
            let state = TrustState::trust(&target).map_err(|e| anyhow::anyhow!(e))?;
            outln!("trusted {} — repo-local AGENTS.md/.harness.toml will now be loaded\ntrusted paths:\n  {}",
                target.display(), state.render());
            Ok(())
        }
        Some(Cmd::Steer { note, session, socket }) => {
            if let Some(socket) = socket {
                #[cfg(unix)]
                {
                    let id = session.as_deref().unwrap_or("cli");
                    let response = daemon::client_request(socket, &json!({"method":"steer","params":{"note":note,"session":id}}), |_| false)?;
                    if response["ok"] != true { anyhow::bail!("{}", response["error"]["message"]); }
                    outln!("Steering note queued for {id}.");
                    return Ok(());
                }
                #[cfg(not(unix))]
                { let _ = socket; anyhow::bail!("Unix sockets are unavailable on Windows"); }
            }
            let id = session.clone().or(latest_session(&root)?).ok_or_else(|| anyhow::anyhow!("no sessions yet"))?;
            let store = SessionStore::resume(&root, &id)?;
            session_steering(&store).submit_text(note)?;
            outln!("Steering note queued for {id}.");
            Ok(())
        }
        Some(Cmd::Exec { code, session, daemon: sock }) => {
            if let Some(sock) = sock {
                #[cfg(not(unix))]
                {
                    let _ = sock;
                    anyhow::bail!("the socket daemon is Unix-only; on Windows airlock runs in-process (drop --daemon)");
                }
                #[cfg(unix)]
                {
                    ensure_daemon(&root, &cli.hitl, cli.boundary, sock)?;
                    let resp = daemon::client_request(sock, &json!({"method":"exec","params":{
                        "code":code,"session":session.as_deref().unwrap_or("cli"),
                        "deadline_ms": cli.deadline_secs.saturating_mul(1000),
                    }}), |request| {
                        eprintln!("[HITL] {} — {}", request["tool"], request["reason"]);
                        airlock::prompt_reply("Approve? [y/N] ", false)
                            .is_ok_and(|line| line.is_some_and(|reply| matches!(reply.to_ascii_lowercase().as_str(), "y" | "yes")))
                    })?;
                    if let Some(message) = resp["error"]["message"].as_str() { anyhow::bail!("{message}"); }
                    outln!("{}", serde_json::to_string_pretty(&resp["result"])?);
                    if resp["ok"] != true { std::process::exit(2); }
                    return Ok(());
                }
            }
            let cfg = build_run_config(&root, &cli)?;
            let store = match session { Some(id) => SessionStore::open(&root, id)?, None => SessionStore::create(&root)? };
            let broker = Broker::new(root.clone(), airlock::approver_from_policy(&cli.hitl))
                .with_boundary(cfg.boundary).with_policy(cfg.policy.clone());
            let _run = store.lock_run()?;
            broker.attach_read_ledger(store.dir().join("read-hashes.json"))?;
            let deadline = airlock::session::TurnClock::new(cfg.deadline_ms).deadline();
            let mut out = Sandbox::new(broker.without_background().with_deadline(deadline), store.kv(), SandboxLimits::default()).run(code);
            apply_exec_meter(&mut out, 1, cfg.deadline_ms, airlock::kv::CONTEXT_HIGH_WATER_CHARS);
            outln!("{}", serde_json::to_string_pretty(&airlock::session::render_ledger_value(&out))?);
            if out.error.is_some() { std::process::exit(2); }
            Ok(())
        }
        Some(Cmd::Run { prompt, providers, session, max_turns }) => {
            let cfg = build_run_config(&root, &cli)?;
            let store = match session { Some(id) => SessionStore::open(&root, id)?, None => open_default_session(&root, cli.new_session)? };
            outln!("{}", run_turns(&root, &cfg, store, prompt, providers, *max_turns, &vault)?);
            Ok(())
        }
        Some(Cmd::Resume { session, prompt, providers, max_turns }) => {
            let cfg = build_run_config(&root, &cli)?;
            let id = if session == "latest" { latest_session(&root)?.ok_or_else(|| anyhow::anyhow!("no sessions yet"))? } else { session.clone() };
            let store = SessionStore::resume(&root, &id)?;
            outln!("{}", run_turns(&root, &cfg, store, prompt, providers, *max_turns, &vault)?);
            Ok(())
        }
        Some(Cmd::Rewind { turn, session }) => {
            let id = session.clone().or(latest_session(&root)?).ok_or_else(|| anyhow::anyhow!("no session"))?;
            let store = SessionStore::resume(&root, &id)?;
            let tree = git_rewind(&root, &store, *turn).map_err(|e| anyhow::anyhow!(e))?;
            outln!("rewound session {id} to turn {turn} (tree {tree})");
            Ok(())
        }
        Some(Cmd::Bridge { cli: which, prompt, session }) => {
            if which != airlock::bridge::CLI { anyhow::bail!("supported bridge: airlock bridge claude <prompt>"); }
            let cfg = build_run_config(&root, &cli)?;
            let store = match session {
                Some(id) => SessionStore::open(&root, id)?,
                None => open_default_session(&root, cli.new_session)?,
            };
            outln!("{}", run_subscription_turn(&root, &cfg, &store, prompt, None)?);
            Ok(())
        }
        Some(Cmd::McpServe { session }) => {
            let cfg = build_run_config(&root, &cli)?;
            let store = match session { Some(id) => SessionStore::open(&root, id)?, None => SessionStore::create(&root)? };
            let approver = if cfg.hitl == "allow" { airlock::allow_approver() } else { airlock::deny_approver() };
            let broker = Broker::new(root, approver).with_boundary(cfg.boundary).with_policy(cfg.policy);
            broker.attach_read_ledger(store.dir().join("read-hashes.json"))?;
            airlock::mcp::serve_stdio(move || (broker.clone(), store.kv(), SandboxLimits::default()))?;
            Ok(())
        }
        Some(Cmd::Daemon { socket }) => {
            #[cfg(not(unix))]
            {
                let _ = socket;
                anyhow::bail!("the socket daemon is Unix-only");
            }
            #[cfg(unix)]
            {
            let cfg = build_run_config(&root, &cli)?;
            let sock = socket.clone().unwrap_or_else(airlock::default_socket_path);
            let state = DaemonState::new(root, cfg.boundary, cli.hitl.clone(), cfg.policy);
            daemon::serve(&sock, Arc::new(state))?;
            }
            Ok(())
        }
        Some(Cmd::Repl) => {
            let cfg = build_run_config(&root, &cli)?;
            repl::run(&root, &cfg, &cli.providers, &vault, cli.new_session)
        }
        None => {
            let stdin = std::io::stdin();
            let piped;
            let prompt = match &cli.prompt {
                Some(prompt) => prompt.as_str(),
                None if stdin.is_terminal() => {
                    let cfg = build_run_config(&root, &cli)?;
                    if std::io::stdout().is_terminal() {
                        return tui::run(&root, &cfg, &cli.providers, &vault, cli.new_session);
                    }
                    return repl::run(&root, &cfg, &cli.providers, &vault, cli.new_session);
                }
                None => {
                    let mut input = String::new();
                    stdin.lock().read_to_string(&mut input)
                        .map_err(|err| anyhow::anyhow!("could not read prompt from stdin: {err}"))?;
                    piped = input;
                    piped.trim_end_matches(['\r', '\n'])
                }
            };
            if prompt.trim().is_empty() {
                anyhow::bail!("empty prompt. Pass a prompt as an argument or pipe one on stdin.");
            }
            let cfg = build_run_config(&root, &cli)?;
            let store = open_default_session(&root, cli.new_session)?;
            let observer: Option<airlock::session::TurnObserver> = if cli.verbose {
                eprintln!("Session {}", store.id);
                Some(Arc::new(print_notice))
            } else {
                None
            };
            let output = run_turns_observed(&root, &cfg, store, prompt, &cli.providers, MAX_TURNS, &vault, observer)?;
            outln!("{output}");
            Ok(())
        }
    }
}

fn subscription_login(spec: &str) -> anyhow::Result<()> {
    anyhow::ensure!(models::split(spec).1.is_empty(), "Use /login sub:claude, then choose a model with /model");
    let cli = subscription_of_spec(spec).ok_or_else(|| anyhow::anyhow!("Unknown subscription {spec}"))?;
    anyhow::ensure!(cli_installed(cli), "Install Claude Code, then run airlock login {spec}");
    let dir = tempfile::tempdir()?;
    let status = airlock::bridge::command().current_dir(dir.path())
        .args(["auth", "login", "--claudeai"]).status()?;
    anyhow::ensure!(status.success(), "{cli} sign-in failed ({status})");
    Ok(())
}

fn login(vault: &Vault, pid: &str) -> anyhow::Result<()> {
    if pid.starts_with("sub:") {
        subscription_login(pid)?;
        outln!("Signed in. Use airlock --provider {pid}");
        return Ok(());
    }
    let info = provider::provider_info(pid).ok_or_else(|| anyhow::anyhow!("unknown provider {pid} — try `airlock providers`"))?;
    let key = if let Ok(key) = std::env::var(info.env_var) {
        key
    } else {
        airlock::prompt_reply(&format!("API key for {pid}: "), true)?
            .ok_or_else(|| anyhow::anyhow!("Login cancelled"))?
    };
    if key.is_empty() { anyhow::bail!("empty API key"); }
    let backend = vault.store(pid, &key).map_err(|e| anyhow::anyhow!(e))?;
    outln!("✓ stored {pid} credential via {backend}");
    Ok(())
}

fn use_color() -> bool {
    use std::io::IsTerminal as _;
    std::env::var_os("NO_COLOR").is_none() && std::io::stderr().is_terminal()
}
fn paint(code: &str, s: &str) -> String {
    if use_color() { format!("\x1b[{code}m{s}\x1b[0m") } else { s.to_string() }
}
fn bold(s: &str) -> String { paint("1", s) }
fn dim(s: &str) -> String { paint("2", s) }

fn print_notice(n: &airlock::session::TurnNotice) {
    match n {
        airlock::session::TurnNotice::ResponseStarted | airlock::session::TurnNotice::TextDelta(_) | airlock::session::TurnNotice::Message(_) | airlock::session::TurnNotice::Meter(_) => {}
        airlock::session::TurnNotice::Exec { code, outcome } => {
            let preview: String = code.lines().take(4).collect::<Vec<_>>().join("\n        ");
            let preview = if preview.chars().count() > 240 { format!("{}…", preview.chars().take(240).collect::<String>()) } else { preview };
            eprintln!("  {} {}", paint("36", "› exec"), dim(&preview.replace('\n', "\n        ")));
            for line in &outcome.ledger {
                let colored = if line.starts_with("[DONE]") { paint("32", line) }
                    else if line.starts_with("[ABORTED_ORPHAN]") { paint("33", line) }
                    else if line.starts_with("[ERROR]") { paint("31", line) }
                    else if line.starts_with("[PLAN]") { paint("36", &format!("✦ {}", &line["[PLAN] ".len()..])) }
                    else { line.clone() };
                eprintln!("    {colored}");
            }
            if !outcome.media.is_empty() {
                eprintln!("    {}", dim(&format!("[media ×{}]", outcome.media.len())));
            }
        }
    }
}

fn run_subscription_turn(root: &Path, cfg: &RunConfig, store: &SessionStore, prompt: &str, model: Option<&str>) -> anyhow::Result<String> {
    let deadline = std::time::Duration::from_millis(if cfg.deadline_ms == 0 { 600_000 } else { cfg.deadline_ms });
    Ok(airlock::bridge::turn(root, store, prompt, &cfg.hitl, cfg.boundary, deadline, model)?)
}

#[allow(clippy::too_many_arguments)]
fn run_turns_observed(root: &Path, cfg: &RunConfig, store: SessionStore, prompt: &str, providers: &[String], max_turns: usize, vault: &Vault, observer: Option<airlock::session::TurnObserver>) -> anyhow::Result<String> {
    run_turns_with_approval(root, cfg, store, prompt, providers, max_turns, vault, observer,
        airlock::approver_from_policy(&cfg.hitl))
}

#[allow(clippy::too_many_arguments)]
fn run_turns_with_approval(root: &Path, cfg: &RunConfig, store: SessionStore, prompt: &str, providers: &[String], max_turns: usize, vault: &Vault, observer: Option<airlock::session::TurnObserver>, approver: airlock::tools::Approver) -> anyhow::Result<String> {
    if subscription_for(providers, vault).is_some() {
        return run_subscription_turn(root, cfg, &store, prompt, providers.first().and_then(|s| models::subscription_model(s)));
    }
    let chain = chain_for(providers, vault, &cfg.profiles).map_err(|e| anyhow::anyhow!(e))?;
    let broker = Broker::new(root.to_path_buf(), approver)
        .with_boundary(cfg.boundary).with_policy(cfg.policy.clone());
    install_agent_runner(&broker, chain.fast_chain(), SandboxLimits::default(), store.kv());
    let profile = chain.primary_profile();
    let caps = chain.primary_caps();
    if cfg.speed != Speed::Standard && !caps.supports_speed {
        anyhow::bail!("the selected provider does not support --speed fast");
    }
    let mut routing = airlock::routing::RoutingPolicy::for_profile(
        profile.prompt_profile, profile.default_effort, caps.may_switch_effort(), cfg.tier, cfg.speed,
    );
    if let Some(effort) = cfg.effort {
        routing.base_effort = effort;
        routing.cache_safe_effort_switch = false;
    }
    let steering = session_steering(&store);
    let runner = Runner {
        root: root.to_path_buf(), store, broker, chain,
        limits: SandboxLimits::default(), max_turns,
        deadline_ms: cfg.deadline_ms, ablation: airlock::profiles::Ablation::default(),
        routing, steering, boundary: cfg.boundary, policy: cfg.policy.clone(),
    };
    runner.run_prompt_with_stream(prompt, observer, cfg.stream).map_err(|e| anyhow::anyhow!(e))
}

fn chain_for(providers: &[String], vault: &Vault, profiles: &airlock::profiles::Profiles) -> TResult<provider::ProviderChain> {
    let specs: Vec<String> = if providers.is_empty() {
        let mut selected = None;
        for info in provider::catalogue() {
            if std::env::var(info.env_var).is_ok_and(|key| !key.trim().is_empty()) || vault.get(info.id)?.is_some() {
                selected = Some(info.id.to_owned());
                break;
            }
        }
        selected.into_iter().collect()
    } else { providers.to_vec() };
    airlock::build_chain_with_profiles(&specs, vault, profiles.clone()).map_err(|e| {
        if e.code == "auth" {
            airlock::error::ToolError::new(e.code.clone(),
                format!("No API key configured{}. Run airlock login <provider> or set its environment variable.",
                    if specs.is_empty() { String::new() } else { format!(" for {}", specs.join(", ")) }))
        } else { e }
    })
}

fn bench_cmd(root: &Path, cli: &Cli, vault: &Vault) -> anyhow::Result<()> {
    use airlock::bench::{aggregate, analyze_events, parse_events_file, replay, ReplayOpts};
    use airlock::profiles::{Ablation, PromptProfile};
    let (session_opt, events_opt, all, live, check, as_json, bench_model,
         prompt_profile, effort_s, thinking_s, no_subagents, keep_copy, compare) = match &cli.cmd {
        Some(Cmd::Bench { session, events, all, live, check, json, bench_model,
                          prompt_profile, effort, thinking, no_subagents, keep_copy, compare_profiles }) =>
            (session.clone(), events.clone(), *all, *live, check.clone(), *json, bench_model.clone(),
             prompt_profile.clone(), effort.clone(), thinking.clone(), *no_subagents, *keep_copy, *compare_profiles),
        _ => unreachable!(),
    };
    let cfg = build_run_config(root, cli)?;
    let live = live || compare;
    if compare && prompt_profile.is_some() { anyhow::bail!("--compare-profiles chooses both prompt profiles; omit --prompt-profile"); }
    if !live && (prompt_profile.is_some() || effort_s.is_some() || thinking_s.is_some() || no_subagents || keep_copy) {
        anyhow::bail!("profile overrides and --keep-copy require --live or --compare-profiles");
    }
    // Single-variable ablation flags.
    let mut ablation = Ablation::default();
    if let Some(v) = &prompt_profile {
        ablation.prompt_profile = Some(PromptProfile::parse(v)
            .ok_or_else(|| anyhow::anyhow!("--prompt-profile {v:?}: expected minimal|guided"))?);
    }
    if let Some(v) = &effort_s {
        ablation.effort = Some(airlock::ir::Effort::parse(v)
            .ok_or_else(|| anyhow::anyhow!("--effort {v:?}: expected low|medium|high"))?);
    }
    if let Some(v) = &thinking_s {
        ablation.thinking_mode = Some(airlock::ir::ThinkingMode::parse(v)
            .ok_or_else(|| anyhow::anyhow!("--thinking {v:?}: expected adaptive|off"))?);
    }
    if no_subagents { ablation.allow_subagents = Some(false); }

    let profiles = cfg.profiles.clone();
    // pricing + profile description from the requested (or first) model
    let (pricing, profile_desc) = match &bench_model {
        Some(spec) => {
            let provider_id = spec.split(':').next().unwrap_or("anthropic");
            let model = spec.split(':').nth(1).filter(|x| !x.is_empty())
                .map(|x| x.to_string())
                .unwrap_or_else(|| provider::provider_info(provider_id)
                    .map(|i| i.default_model.to_string()).unwrap_or_else(|| provider_id.into()));
            let prof = profiles.resolve(&model);
            let pricing = match (prof.input_per_mtok, prof.output_per_mtok) {
                (Some(a), Some(b)) => Some((a, b)), _ => None,
            };
            (pricing, Some(profiles.describe(&model)))
        }
        None => (None, None),
    };

    // gather (session_id, events)
    let mut gathered: Vec<(String, Vec<airlock::kv::Event>)> = Vec::new();
    if let Some(path) = &events_opt {
        let id = path.file_stem().map(|x| x.to_string_lossy().into_owned()).unwrap_or_else(|| "events".into());
        gathered.push((id, parse_events_file(path).map_err(|e| anyhow::anyhow!(e))?));
    } else if all {
        if live { anyhow::bail!("--live replays one session; pass --session <id> or --events <path> (use --all for analysis across sessions)"); }
        for id in airlock::kv::list_sessions(root)? {
            let store = SessionStore::resume(root, &id)?;
            gathered.push((id, store.read_all()?));
        }
        if gathered.is_empty() { anyhow::bail!("no sessions found under {}", root.join(".airlock/sessions").display()); }
    } else {
        let id = match &session_opt {
            Some(x) if x == "latest" => latest_session(root)?
                .ok_or_else(|| anyhow::anyhow!("no sessions yet — run `airlock \"<prompt>\"` once, then bench replays it"))?,
            Some(x) => x.clone(),
            None => latest_session(root)?
                .ok_or_else(|| anyhow::anyhow!("no sessions yet — run `airlock \"<prompt>\"` once, then bench replays it"))?,
        };
        let store = SessionStore::resume(root, &id)?;
        gathered.push((id, store.read_all()?));
    }

    if live {
        let (sid, events) = gathered.into_iter().next().expect("one session");
        let specs: Vec<String> = bench_model.into_iter().collect();
        let specs = if specs.is_empty() { &cli.providers } else { &specs };
        let factory = || chain_for(specs, vault, &profiles);
        let opts = ReplayOpts { ablation: ablation.clone(),
            deadline_ms: cfg.deadline_ms, max_turns: MAX_TURNS,
            check: check.clone(), pricing, routing: Default::default(),
            boundary: cfg.boundary, policy: cfg.policy.clone() };
        let variants: &[Option<PromptProfile>] = if compare {
            &[Some(PromptProfile::Minimal), Some(PromptProfile::Guided)]
        } else {
            &[ablation.prompt_profile]
        };
        let mut reports = Vec::new();
        let approver = airlock::approver_from_policy(&cfg.hitl);
        for variant in variants {
            let mut opts = opts.clone();
            opts.ablation.prompt_profile = *variant;
            let (report, workspace) = replay(root, &sid, &events, &factory, approver.clone(), &opts)?;
            if keep_copy { eprintln!("Replay workspace kept at {}", workspace.keep().display()); }
            reports.push(report);
        }
        let failed = reports.iter().any(|report| report.check.as_ref().is_some_and(|check| !check.passed));
        if as_json {
            if compare { outln!("{}", serde_json::to_string_pretty(&reports)?); }
            else { outln!("{}", serde_json::to_string_pretty(&reports[0])?); }
        } else {
            for report in &reports { out!("{}", airlock::bench::render_text(report)); }
        }
        if failed { anyhow::bail!("benchmark check failed"); }
        return Ok(());
    }

    let sessions: Vec<_> = gathered.iter()
        .map(|(id, events)| analyze_events(events, id, pricing)).collect();
    let check_rep = check.as_deref().map(|c| airlock::bench::run_check(root, c));
    let report = aggregate("analysis", sessions, check_rep, ablation, profile_desc);
    if as_json { outln!("{}", serde_json::to_string_pretty(&report)?); }
    else { out!("{}", airlock::bench::render_text(&report)); }
    if report.check.as_ref().is_some_and(|c| !c.passed) { anyhow::bail!("benchmark check failed"); }
    Ok(())
}

fn run_turns(root: &Path, cfg: &RunConfig, store: SessionStore, prompt: &str, providers: &[String], max_turns: usize, vault: &Vault) -> anyhow::Result<String> {
    run_turns_observed(root, cfg, store, prompt, providers, max_turns, vault, None)
}

fn session_steering(store: &SessionStore) -> SteeringQueue {
    SteeringQueue::file_backed(store.dir().join("steering.jsonl"))
}

#[cfg(unix)]
fn ensure_daemon(root: &Path, hitl: &str, boundary: Boundary, socket: &Path) -> anyhow::Result<()> {
    use std::io::{Read as _, Seek as _};
    use std::os::unix::net::UnixStream;
    use std::time::{Duration, Instant};

    let health = || -> anyhow::Result<()> {
        let response = daemon::client_request(socket, &json!({"method":"health"}), |_| false)?;
        let info = &response["result"];
        if info["root"] != root.to_string_lossy().as_ref() || info["hitl"] != hitl || info["boundary"] != boundary.as_str() {
            anyhow::bail!("daemon at {} uses a different workspace or policy. Choose another --daemon socket.", socket.display());
        }
        Ok(())
    };
    match UnixStream::connect(socket) {
        Ok(_) => return health(),
        Err(e) if matches!(e.kind(), std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused) => {}
        Err(e) => anyhow::bail!("connect {}: {e}", socket.display()),
    }
    let mut stderr = tempfile::tempfile()?;
    let mut child = std::process::Command::new(std::env::current_exe()?)
        .arg("__daemon").arg("--socket").arg(socket).arg("--root").arg(root)
        .args(["--hitl", hitl]).args(boundary.child_args())
        .stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null())
        .stderr(stderr.try_clone()?)
        .spawn()?;
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        if UnixStream::connect(socket).is_ok() { return health(); }
        if let Some(status) = child.try_wait()? {
            stderr.rewind()?;
            let mut reason = String::new();
            stderr.take(4096).read_to_string(&mut reason)?;
            anyhow::bail!("daemon exited with {status}: {}", reason.trim());
        }
        if Instant::now() >= deadline {
            child.kill()?;
            child.wait()?;
            anyhow::bail!("daemon did not start at {}", socket.display());
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn cli_parses() {
        use clap::Parser as _;
        // bare prompt = the one-command path
        let cli = super::Cli::try_parse_from(["airlock", "--root", "/tmp", "fix the tests"]).unwrap();
        assert_eq!(cli.prompt.as_deref(), Some("fix the tests"));
        assert!(cli.cmd.is_none());
        let cli = super::Cli::try_parse_from(["airlock", "--root", "/tmp", "exec", "text(1)"]).unwrap();
        assert!(matches!(cli.cmd, Some(super::Cmd::Exec { .. })));
        // no args = interactive
        let cli = super::Cli::try_parse_from(["airlock"]).unwrap();
        assert!(cli.prompt.is_none() && cli.cmd.is_none());
    }


}
