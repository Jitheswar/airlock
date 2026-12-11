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
#[cfg(unix)]
use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
#[cfg(unix)]
use std::sync::Mutex;

const MAX_TURNS: usize = 25;

/// airlock — just run it: `airlock "fix the tests"`, or `airlock` for interactive mode.
#[derive(Parser)]
#[command(name = "airlock", version, about = "airlock: one exec tool, zero ambient authority. Usage: airlock \"<prompt>\" — or no args for interactive mode.")]
struct Cli {
    /// Workspace root
    #[arg(long, global = true, default_value = ".")]
    root: PathBuf,
    /// HITL policy: prompt (default) | allow | deny
    #[arg(long, global = true, env = "AIRLOCK_HITL", default_value = "prompt")]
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
    #[arg(long, global = true, env = "AIRLOCK_BOUNDARY", default_value = "host")]
    boundary: String,
    /// Routing tier: heavy | workhorse | bulk (default: from model profile)
    #[arg(long, global = true, env = "AIRLOCK_TIER")]
    tier: Option<String>,
    /// Speed axis: standard | fast | ultrafast
    #[arg(long, global = true, env = "AIRLOCK_SPEED", default_value = "standard")]
    speed: String,
    /// What to do. Omit for interactive mode.
    prompt: Option<String>,
    #[command(subcommand)]
    cmd: Option<Cmd>,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run JS in the sandbox without an LLM: airlock exec "await tools.fs.read(...)"
    Exec {
        code: String,
        #[arg(long)]
        session: Option<String>,
        /// Route through the internal daemon socket (auto-started)
        #[arg(long)]
        daemon: Option<PathBuf>,
    },
    /// Save a provider API key (OS keychain): airlock login anthropic
    Login { provider: String },
    /// Show providers and which ones are configured
    Providers,
    /// Update airlock to the latest version (--check only reports)
    Update {
        #[arg(long)]
        check: bool,
    },
    /// Replay/analyze recorded sessions: cost per completed task, completion
    /// rate, failover/subagent totals, deterministic checks, ablations
    Bench {
        /// Session id to analyze/replay (default: latest session)
        #[arg(long)]
        session: Option<String>,
        /// Replay an exported events.jsonl file instead of a stored session
        #[arg(long)]
        events: Option<PathBuf>,
        /// Analyze every stored session (analysis mode only)
        #[arg(long)]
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
        /// A/B compare minimal+self-pruning vs guided profiles across models
        #[arg(long)]
        compare_profiles: bool,
    },
    // ---- everything below is internal plumbing / power-user compat (hidden) ----
    #[command(hide = true)]
    Run { prompt: String, #[arg(long = "provider")] providers: Vec<String>, #[arg(long)] session: Option<String>, #[arg(long, default_value = "25")] max_turns: usize },
    #[command(hide = true)]
    Resume { session: String, prompt: String, #[arg(long = "provider")] providers: Vec<String>, #[arg(long, default_value = "25")] max_turns: usize },
    #[command(hide = true)]
    Rewind { turn: u64, #[arg(long)] session: Option<String> },
    #[command(hide = true)]
    Sessions,
    #[command(hide = true)]
    Logout { provider: String },
    /// Explicitly trust a workspace path so its AGENTS.md/.harness.toml are loaded
    Trust { #[arg(default_value = ".")] path: PathBuf },
    /// Queue a live steering note into a running daemon session (non-blocking)
    Steer { note: String, #[arg(long)] socket: Option<PathBuf> },
    /// Sign in to Muse subscription via OAuth device flow
    CopilotLogin,
    /// Run one prompt through a subscription CLI (claude|codex|opencode) via the one-tool MCP bridge — uses that CLI's own login, no API key
    Bridge { cli: String, prompt: String, #[arg(long)] session: Option<String> },
    /// Internal: one-tool MCP server over stdio (used by the subscription CLI bridge)
    #[command(name = "__mcp-serve", hide = true)]
    McpServe { #[arg(long)] session: Option<String> },
    /// Internal: Unix-socket daemon (auto-started when needed)
    #[command(name = "__daemon", hide = true)]
    Daemon { #[arg(long)] socket: Option<PathBuf> },
}

fn main() {
    if let Err(e) = run() {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

fn root_path(cli: &Cli) -> PathBuf {
    let chosen = if cli.root == Path::new(".") {
        std::env::var("AIRLOCK_ROOT").map(PathBuf::from).unwrap_or_else(|_| cli.root.clone())
    } else { cli.root.clone() };
    std::fs::canonicalize(&chosen).unwrap_or(chosen)
}

fn latest_session(root: &Path) -> Option<String> {
    let mut all = airlock::kv::list_sessions(root);
    all.sort();
    all.into_iter().last()
}

fn open_default_session(root: &Path, fresh: bool) -> anyhow::Result<SessionStore> {
    if !fresh {
        if let Some(id) = latest_session(root) {
            return Ok(SessionStore::open(root, &id)?);
        }
    }
    Ok(SessionStore::create(root)?)
}

fn provider_configured(vault: &Vault, pid: &str) -> bool {
    vault.has(pid) || provider::provider_info(pid)
        .map(|i| std::env::var(i.env_var).is_ok()).unwrap_or(false)
}

/// Subscription CLIs reachable through the bridge (Lane 3): the CLI's
/// own login is the credential — no API key. (id, display label)
const SUBSCRIPTIONS: &[(&str, &str)] = &[
    ("claude", "Claude Code"),
    ("codex", "Codex"),
    ("opencode", "OpenCode"),
];

/// Parse a `sub:<cli>` provider spec into its bridge CLI id.
fn subscription_of_spec(spec: &str) -> Option<&'static str> {
    let cli = spec.strip_prefix("sub:")?;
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

/// Subscription "login": there is no key to store — the CLI carries its
/// own session. Verify the CLI is present and point at its sign-in.
fn login_for_subscription(cli: &str) -> bool {
    if cli_installed(cli) {
        println!("  {} {cli} found on PATH — uses your existing {cli} login, no API key needed (run `{cli}` once if it asks you to sign in).", paint("32", "✓"));
        true
    } else {
        println!("  {} {cli} is not on PATH — install it and sign in there first, then /model sub:{cli} again.", paint("33", "!"));
        false
    }
}

/// Abortable single-line prompt for sub-dialogs (API-key entry, provider
/// choice, /login): on a TTY it reads raw bytes itself so Ctrl-C cancels
/// the prompt instead of echoing as ^C into a cooked-mode line (or
/// killing the process via SIGINT). Returns None when the user aborts
/// (Ctrl-C, or Ctrl-D on an empty line); Some(trimmed) on Enter.
/// Non-TTY falls back to a plain cooked read.
fn prompt_line(prompt: &str) -> Option<String> {
    use std::io::IsTerminal as _;
    #[allow(unused_variables)] // only consumed by the cfg(unix) branch below
    let tty = std::io::stdin().is_terminal() && std::io::stderr().is_terminal();
    #[cfg(unix)]
    if tty {
        if let Some(result) = prompt_line_raw(prompt) { return result; }
    }
    eprint!("{prompt}");
    let _ = std::io::stderr().flush();
    let mut line = String::new();
    match std::io::stdin().read_line(&mut line) {
        Ok(_) => Some(line.trim().to_string()),
        Err(_) => Some(String::new()),
    }
}

#[cfg(unix)]
fn prompt_line_raw(prompt: &str) -> Option<Option<String>> {
    let _raw = RawTerm::enter()?;
    let tty = std::fs::OpenOptions::new().read(true).write(true).open("/dev/tty").ok()?;
    let mut reader = KeyReader { tty, buf: std::collections::VecDeque::new() };
    eprint!("{prompt}");
    let _ = std::io::stderr().flush();
    let mut buf: Vec<char> = Vec::new();
    loop {
        match reader.next_key() {
            Key::Char(c) => { buf.push(c); eprint!("{c}"); let _ = std::io::stderr().flush(); }
            Key::Backspace => {
                if buf.pop().is_some() { eprint!("\u{8} \u{8}"); let _ = std::io::stderr().flush(); }
            }
            Key::Enter => {
                eprint!("\r\n");
                return Some(Some(buf.iter().collect::<String>().trim().to_string()));
            }
            Key::CtrlC => { eprint!("\r\n"); return Some(None); }
            Key::CtrlD => {
                if buf.is_empty() { eprint!("\r\n"); return Some(None); }
            }
            Key::CtrlU => {
                buf.clear();
                eprint!("\r\u{1b}[K{prompt}");
                let _ = std::io::stderr().flush();
            }
            _ => {}
        }
    }
}

/// Guided inline login for one provider: skips if a credential already
/// exists (vault or env var), otherwise prompts for the key and stores it.
/// Returns true when the provider is configured afterwards.
fn login_for_provider(vault: &Vault, pid: &str) -> bool {
    let Some(info) = provider::provider_info(pid) else {
        println!("  {} unknown provider {pid:?} — try /providers", paint("31", "✗"));
        return false;
    };
    if provider_configured(vault, pid) {
        println!("  {} {pid} is already configured", paint("32", "✓"));
        return true;
    }
    println!("  {} to use {pid}, first save its credential (stored in your OS keychain/vault, never shown to the model).", dim("log in:"));
    if pid == "copilot" {
        println!("  {}", dim("tip: `airlock copilot-login` runs the OAuth device flow instead of pasting a token."));
    }
    println!("  {}", dim(&format!("get a key at the provider, then paste it below — or press Enter to skip (Ctrl-C cancels) and set {} yourself.", info.env_var)));
    let key = match prompt_line(&format!("  {} API key: ", pid)) {
        Some(k) => k,
        None => {
            println!("  {} cancelled — nothing saved. Retry anytime with /login {pid} or /model {pid}.", paint("33", "…"));
            return false;
        }
    };
    if key.is_empty() {
        println!("  {} skipped — set {}=… or run /login {pid} later. Nothing is locked; you can switch any time with /model.", paint("33", "…"), info.env_var);
        return false;
    }
    match login(vault, pid, Some(key)) {
        Ok(()) => true,
        Err(e) => { println!("  {} login failed: {e}", paint("31", "✗")); false }
    }
}

/// If no provider is configured yet, walk the user through picking one and
/// logging in — in the REPL, at the moment they first ask for something —
/// instead of dying with an auth error. Returns true when a usable
/// provider exists afterwards. Slash commands always work regardless.
fn ensure_provider_interactive(vault: &Vault, providers: &mut Vec<String>) -> bool {
    if specs_configured(vault, providers) { return true; }
    println!();
    println!("  {}", paint("33", "no provider configured yet — let's fix that now (30 seconds)."));
    println!("  {}", dim("pick a provider; you'll paste its API key next. Ctrl-C at any prompt backs out cleanly."));
    let cat = provider::catalogue();
    for (i, p) in cat.iter().enumerate() {
        let have = if provider_configured(vault, p.id) { paint("32", "key ✓") } else { dim("key —") };
        println!("  {}. {:12} model={:26} {} env={}", i + 1, p.id, p.default_model, have, p.env_var);
    }
    println!("  {}", dim("subscriptions — no API key, uses the CLI's own login:"));
    for (j, (cli, label)) in SUBSCRIPTIONS.iter().enumerate() {
        let have = if cli_installed(cli) { paint("32", "found ✓") } else { dim("not found —") };
        println!("  {}. {:12} {:26} {} (sub:{})", cat.len() + j + 1, cli, label, have, cli);
    }
    let choice = match prompt_line("  choose provider [anthropic]: ") {
        Some(c) => c,
        None => { println!("  {} cancelled — pick a provider anytime with /model.", dim("…")); return false; }
    };
    let total = cat.len() + SUBSCRIPTIONS.len();
    let spec = if choice.is_empty() {
        "anthropic".to_string()
    } else if let Ok(n) = choice.parse::<usize>() {
        if (1..=cat.len()).contains(&n) { cat[n - 1].id.to_string() }
        else if n > cat.len() && n <= total { format!("sub:{}", SUBSCRIPTIONS[n - cat.len() - 1].0) }
        else { println!("  {} number out of range — using anthropic", paint("33", "!")); "anthropic".to_string() }
    } else {
        let tok = choice.split_whitespace().next().unwrap_or("anthropic").to_string();
        if SUBSCRIPTIONS.iter().any(|(cli, _)| *cli == tok) && !tok.starts_with("sub:") { format!("sub:{tok}") }
        else { tok }
    };
    *providers = vec![spec.clone()];
    println!("  provider → {spec}");
    if let Some(cli) = subscription_of_spec(&spec) {
        login_for_subscription(cli)
    } else {
        let pid = spec.split(':').next().unwrap_or("anthropic").to_string();
        login_for_provider(vault, &pid)
    }
}

fn print_providers(vault: &Vault) {
    for p in provider::catalogue() {
        let have = vault.has(p.id) || std::env::var(p.env_var).is_ok();
        println!("{:12} {:16} model={:26} fast={:24} key={} env={}",
            p.id, format!("{:?}", p.kind), p.default_model, p.fast_model,
            if have { "yes" } else { "no" }, p.env_var);
    }
    println!("subscriptions (no API key — the CLI's own login via the bridge; select with /model sub:<cli>):");
    for (cli, label) in SUBSCRIPTIONS {
        println!("{:12} {:16} {:26} installed={}",
            cli, label, "subscription", if cli_installed(cli) { "yes" } else { "no" });
    }
}

/// Resolved run-wide configuration shared by one-shot, resume, and REPL turns.
struct RunConfig {
    hitl: String,
    deadline_ms: u64,
    boundary: Boundary,
    tier: Option<Tier>,
    speed: Speed,
    steering: SteeringQueue,
    policy: PolicyConfig,
    profiles: airlock::profiles::Profiles,
}

fn build_run_config(root: &Path, cli: &Cli) -> RunConfig {
    let trust = TrustState::load();
    let trusted = trust.is_trusted(root);
    let has_repo_config = root.join("AGENTS.md").exists() || root.join(".harness.toml").exists()
        || root.join(".airlock/config.toml").exists();
    if has_repo_config && !trusted {
        eprintln!("airlock: workspace not trusted — repo-local AGENTS.md/.harness.toml were skipped (default-safe policy; run `airlock trust {}` to load them)", root.display());
    }
    RunConfig {
        hitl: cli.hitl.clone(),
        deadline_ms: cli.deadline_secs.saturating_mul(1000),
        boundary: Boundary::parse(&cli.boundary).unwrap_or_else(|| {
            eprintln!("airlock: unknown --boundary {:?}, using host", cli.boundary);
            Boundary::Host
        }),
        tier: cli.tier.as_deref().and_then(Tier::parse),
        speed: Speed::parse(&cli.speed).unwrap_or_else(|| {
            eprintln!("airlock: unknown --speed {:?}, using standard", cli.speed);
            Speed::Standard
        }),
        steering: SteeringQueue::in_memory(),
        policy: airlock::policy::load_policy(root, &trust),
        profiles: airlock::profiles::load_profiles_gated(root, trusted),
    }
}

#[allow(unreachable_code)] // cfg-gated daemon arms diverge on some platforms
fn run() -> anyhow::Result<()> {
    let cli = Cli::parse();
    let root = root_path(&cli);
    let vault = Vault::new(Vault::default_dir());
    match &cli.cmd {
        Some(Cmd::Update { check }) => {
            println!("{}", airlock::update::run_update(*check)?);
            Ok(())
        }
        Some(Cmd::Bench { .. }) => bench_cmd(&root, &cli, &vault),
        Some(Cmd::Providers) => { print_providers(&vault); Ok(()) }
        Some(Cmd::Sessions) => {
            for s in airlock::kv::list_sessions(&root) { println!("{s}"); }
            Ok(())
        }
        Some(Cmd::Login { provider: pid }) => login(&vault, pid, None),
        Some(Cmd::Logout { provider: pid }) => {
            vault.delete(pid).map_err(|e| anyhow::anyhow!(e))?;
            println!("removed {pid} credential");
            Ok(())
        }
        Some(Cmd::Trust { path }) => {
            let target = if path == Path::new(".") { root.clone() } else { path.clone() };
            let state = TrustState::trust(&target).map_err(|e| anyhow::anyhow!(e))?;
            println!("trusted {} — repo-local AGENTS.md/.harness.toml will now be loaded\ntrusted paths:\n  {}",
                target.display(), state.render());
            Ok(())
        }
        Some(Cmd::Steer { note, socket }) => {
            #[cfg(unix)]
            {
                let sock = socket.clone().unwrap_or_else(airlock::default_socket_path);
                if !sock.exists() { anyhow::bail!("no running daemon at {} (start one with `airlock __daemon`)", sock.display()); }
                let resp = daemon::client_request(&sock,
                    &json!({"method":"steer","params":{"note":note,"session":"daemon"}}), |_| false)
                    .map_err(|e| anyhow::anyhow!(e))?;
                println!("{resp}");
                Ok(())
            }
            #[cfg(not(unix))]
            { let _ = (note, socket); anyhow::bail!("live steering requires the Unix-socket daemon") }
        }
        Some(Cmd::CopilotLogin) => {
            let form = provider::ReqwestForm;
            let flow = provider::DeviceFlow::github_copilot(&form);
            let dc = flow.start().map_err(|e| anyhow::anyhow!(e))?;
            println!("Open {} and enter code: {}", dc.verification_uri, dc.user_code);
            let token = flow.wait_for_token(&dc, &|s| std::thread::sleep(std::time::Duration::from_secs(s)))
                .map_err(|e| anyhow::anyhow!(e))?;
            vault.store("copilot", &token).map_err(|e| anyhow::anyhow!(e))?;
            println!("copilot token stored");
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
                    if !sock.exists() { spawn_daemon(&root, &cli.hitl, Boundary::parse(&cli.boundary).unwrap_or_default(), sock); }
                    let resp = daemon::client_request(sock, &json!({"method":"exec","params":{"code":code,"session":session.clone().unwrap_or_else(|| "cli".into())}}),
                        |hitl| {
                            eprintln!("[HITL] {} — {}", hitl["tool"], hitl["reason"]);
                            let mut s = String::new();
                            let _ = std::io::stdin().read_line(&mut s);
                            matches!(s.trim().to_lowercase().as_str(), "y" | "yes")
                        }).map_err(|e| anyhow::anyhow!(e))?;
                    println!("{resp}");
                    return Ok(());
                }
            }
            let cfg = build_run_config(&root, &cli);
            let store = match session { Some(id) => SessionStore::open(&root, id)?, None => SessionStore::create(&root)? };
            let broker = Broker::new(root.clone(), airlock::approver_from_policy(&cli.hitl))
                .with_boundary(cfg.boundary).with_policy(cfg.policy.clone());
            let mut out = Sandbox::new(broker, store.kv(), SandboxLimits::default()).run(code);
            apply_exec_meter(&mut out, 1, cfg.deadline_ms, airlock::kv::CONTEXT_HIGH_WATER_CHARS);
            println!("{}", serde_json::to_string_pretty(&airlock::session::render_ledger_value(&out))?);
            if out.error.is_some() { std::process::exit(2); }
            Ok(())
        }
        Some(Cmd::Run { prompt, providers, session, max_turns }) => {
            let cfg = build_run_config(&root, &cli);
            let store = match session { Some(id) => SessionStore::open(&root, id)?, None => open_default_session(&root, cli.new_session)? };
            println!("{}", run_turns(&root, &cfg, store, prompt, providers, *max_turns, &vault)?);
            Ok(())
        }
        Some(Cmd::Resume { session, prompt, providers, max_turns }) => {
            let cfg = build_run_config(&root, &cli);
            let id = if session == "latest" { latest_session(&root).ok_or_else(|| anyhow::anyhow!("no sessions yet"))? } else { session.clone() };
            let store = SessionStore::open(&root, &id)?;
            println!("{}", run_turns(&root, &cfg, store, prompt, providers, *max_turns, &vault)?);
            Ok(())
        }
        Some(Cmd::Rewind { turn, session }) => {
            let id = session.clone().or_else(|| latest_session(&root)).ok_or_else(|| anyhow::anyhow!("no session"))?;
            let store = SessionStore::open(&root, &id)?;
            let tree = git_rewind(&root, &store, *turn).map_err(|e| anyhow::anyhow!(e))?;
            println!("rewound session {id} to turn {turn} (tree {tree})");
            Ok(())
        }
        Some(Cmd::Bridge { cli: which, prompt, .. }) => {
            let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("airlock"));
            let dir = root.join(".airlock");
            let cfg = provider::write_bridge_mcp_config_with_hitl(&dir, &exe.to_string_lossy(), &root, &cli.hitl)
                .map_err(|e| anyhow::anyhow!(e))?;
            let (prog, args) = provider::bridge_command(which, &cfg, prompt, &exe.to_string_lossy(), &root)
                .map_err(|e| anyhow::anyhow!(e))?;
            eprintln!("bridge: {prog} {}", args.join(" "));
            let out = provider::run_bridge(&prog, &args).map_err(|e| anyhow::anyhow!(e))?;
            println!("{out}");
            Ok(())
        }
        Some(Cmd::McpServe { session }) => {
            let store = match session { Some(id) => SessionStore::open(&root, id)?, None => SessionStore::create(&root)? };
            let root2 = root.clone();
            let hitl = cli.hitl.clone();
            airlock::mcp::serve_stdio(move || {
                let approver = match hitl.as_str() {
                    "allow" => airlock::allow_approver(),
                    "deny" => airlock::deny_approver(),
                    _ => airlock::cli_approver(),
                };
                (Broker::new(root2.clone(), approver), store.kv(), SandboxLimits::default())
            })?;
            Ok(())
        }
        Some(Cmd::Daemon { socket }) => {
            #[cfg(not(unix))]
            {
                let _ = socket;
                eprintln!("airlock __daemon: the socket daemon is Unix-only; airlock runs in-process on Windows");
                return Ok(());
            }
            #[cfg(unix)]
            {
            let approver = match cli.hitl.as_str() {
                "allow" => airlock::allow_approver(),
                "deny" => airlock::deny_approver(),
                _ => daemon::conn_approver(),
            };
            let cfg = build_run_config(&root, &cli);
            let state = Arc::new(DaemonState {
                broker: Broker::new(root.clone(), approver)
                    .with_boundary(cfg.boundary).with_policy(cfg.policy.clone()),
                kvs: Mutex::new(HashMap::new()),
                limits: SandboxLimits::default(),
                root: root.clone(),
                steering: cfg.steering.clone(),
            });
            let sock = socket.clone().unwrap_or_else(airlock::default_socket_path);
            daemon::serve(&sock, state).map_err(|e| anyhow::anyhow!(e))?;
            }
            Ok(())
        }
        None => {
            match &cli.prompt {
                Some(prompt) => {
                    let cfg = build_run_config(&root, &cli);
                    let store = open_default_session(&root, cli.new_session)?;
                    eprintln!("session: {}", store.id);
                    let obs: airlock::session::TurnObserver = Arc::new(print_notice);
                    let spinner = Spinner::start("thinking");
                    let out = run_turns_observed(&root, &cfg, store, prompt, &cli.providers, MAX_TURNS, &vault, Some(obs));
                    spinner.stop();
                    println!("{}", out?);
                    Ok(())
                }
                None => {
                    let cfg = build_run_config(&root, &cli);
                    repl(&root, &cfg, &cli.providers, &vault, cli.new_session)
                }
            }
        }
    }
}

fn login(vault: &Vault, pid: &str, preset: Option<String>) -> anyhow::Result<()> {
    let info = provider::provider_info(pid).ok_or_else(|| anyhow::anyhow!("unknown provider {pid} — try `airlock providers`"))?;
    let key = match preset {
        Some(k) => k,
        None => {
            if let Ok(k) = std::env::var(info.env_var) { k } else {
                eprint!("API key for {pid}: ");
                let _ = std::io::stderr().flush();
                let mut s = String::new();
                std::io::stdin().read_line(&mut s)?;
                s.trim().to_string()
            }
        }
    };
    if key.is_empty() { anyhow::bail!("empty API key"); }
    let backend = vault.store(pid, &key).map_err(|e| anyhow::anyhow!(e))?;
    println!("✓ stored {pid} credential via {backend}");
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

struct Spinner { stop: Arc<std::sync::atomic::AtomicBool>, handle: Option<std::thread::JoinHandle<()>> }
impl Spinner {
    fn start(label: &str) -> Self {
        use std::io::IsTerminal as _;
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        if !std::io::stderr().is_terminal() {
            return Self { stop, handle: None };
        }
        let stop2 = stop.clone();
        let label = label.to_string();
        let handle = std::thread::spawn(move || {
            let frames = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
            let t0 = std::time::Instant::now();
            let mut i = 0usize;
            while !stop2.load(std::sync::atomic::Ordering::Relaxed) {
                eprint!("\r\x1b[K{} {} … {:.0}s", frames[i % frames.len()], label, t0.elapsed().as_secs_f64());
                let _ = std::io::stderr().flush();
                i += 1;
                std::thread::sleep(std::time::Duration::from_millis(90));
            }
        });
        Self { stop, handle: Some(handle) }
    }
    fn stop(mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
        if let Some(h) = self.handle.take() { let _ = h.join(); }
        eprint!("\r\x1b[K");
        let _ = std::io::stderr().flush();
    }
}

fn print_notice(n: &airlock::session::TurnNotice) {
    match n {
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

fn git_porcelain(root: &Path) -> Vec<String> {
    std::process::Command::new("git").args(["status", "--porcelain"]).current_dir(root)
        .env("GIT_CONFIG_NOSYSTEM", "1").output()
        .map(|o| String::from_utf8_lossy(&o.stdout).lines().map(|l| l.to_string()).collect())
        .unwrap_or_default()
}

fn print_git(root: &Path, diff_stat: bool) {
    if diff_stat {
        let out = std::process::Command::new("git").args(["diff", "--stat"]).current_dir(root)
            .env("GIT_CONFIG_NOSYSTEM", "1").output();
        match out {
            Ok(o) => { let t = String::from_utf8_lossy(&o.stdout); if t.trim().is_empty() { println!("(no unstaged changes)"); } else { print!("{t}"); } }
            Err(e) => println!("git diff failed: {e}"),
        }
    } else {
        let files = git_porcelain(root);
        if files.is_empty() { println!("working tree clean ✓"); }
        else { for f in files { println!("  {f}"); } }
    }
}


// ---------------------------------------------------------------------------
// Terminal chrome (Claude-Code-style REPL presentation, TTY only):
// a centered dotted-lock splash on an otherwise empty screen, the
// transcript scrolling inside a DECSTBM region above a pinned bottom
// input box (rule / input / rule / right-aligned `model • effort`).
// Non-TTY (piped/test) sessions skip all of this and keep the plain
// banner + ❯ prompt.
// ---------------------------------------------------------------------------

fn repl_tty_mode() -> bool {
    use std::io::IsTerminal as _;
    std::io::stdin().is_terminal() && std::io::stdout().is_terminal()
        && std::env::var("TERM").map(|t| t != "dumb").unwrap_or(true)
}

/// Parse `stty size` output ("rows cols") into (cols, rows).
fn parse_stty_size(text: &str) -> Option<(u16, u16)> {
    let mut it = text.split_whitespace();
    let rows: u16 = it.next()?.parse().ok()?;
    let cols: u16 = it.next()?.parse().ok()?;
    if cols < 8 || rows < 8 { return None; }
    Some((cols, rows))
}

/// (cols, rows) of the real terminal. `stty size` on /dev/tty does a
/// TIOCGWINSZ ioctl — accurate regardless of TERM/COLUMNS staleness and
/// resize-aware (recomputed per prompt). Falls back to COLUMNS/LINES,
/// then `tput`, then 80x24 (e.g. Windows without stty).
fn term_size() -> (u16, u16) {
    fn parse_env(k: &str) -> Option<u16> {
        std::env::var(k).ok().and_then(|v| v.trim().parse::<u16>().ok()).filter(|n| *n >= 8)
    }
    fn tput(arg: &str) -> Option<u16> {
        let out = std::process::Command::new("tput").arg(arg).output().ok()?;
        String::from_utf8_lossy(&out.stdout).trim().parse::<u16>().ok().filter(|n| *n >= 8)
    }
    fn stty_size() -> Option<(u16, u16)> {
        let tty = std::fs::OpenOptions::new().read(true).write(true).open("/dev/tty").ok()?;
        let out = std::process::Command::new("stty").arg("size").stdin(tty).output().ok()?;
        if !out.status.success() { return None; }
        parse_stty_size(&String::from_utf8_lossy(&out.stdout))
    }
    if let Some(sz) = stty_size() { return (sz.0.max(20), sz.1.max(8)); }
    let cols = parse_env("COLUMNS").or_else(|| tput("cols")).unwrap_or(80).max(20);
    let rows = parse_env("LINES").or_else(|| tput("lines")).unwrap_or(24).max(8);
    (cols, rows)
}

/// (region_bottom, rule_top, input_row, rule_bottom, status_row), 1-based.
fn box_rows(rows: u16) -> (u16, u16, u16, u16, u16) {
    let rows = rows.max(8);
    (rows - 4, rows - 3, rows - 2, rows - 1, rows)
}

fn splash_art() -> Vec<&'static str> {
    vec![
        "      ••••••••••••      ",
        "    •••            •••  ",
        "   ••                •• ",
        "   ••                •• ",
        "    •••            •••  ",
        "      ••••••••••••      ",
        "  ••••••••••••••••••••  ",
        " •••                  •••",
        " •••        ••        •••",
        " •••       ••••       •••",
        " •••        ••        •••",
        " •••        ••        •••",
        " •••                  •••",
        "  ••••••••••••••••••••  ",
    ]
}

fn splash_start_row(region_bottom: u16, art_len: usize) -> u16 {
    let half = (art_len as u16) / 2;
    (region_bottom / 2).saturating_sub(half).max(1)
}

/// Bottom-right status label, Claude-style: `model • effort`.
fn status_label(providers: &[String], vault: &Vault, profiles: &airlock::profiles::Profiles) -> String {
    if let Some(first) = providers.first() {
        if let Some(cli) = subscription_of_spec(first) {
            let effort = profiles.resolve(cli).default_effort.as_str();
            return format!("{cli} subscription • {effort}");
        }
    }
    let model = if providers.is_empty() {
        provider::catalogue().iter()
            .find(|p| provider_configured(vault, p.id))
            .map(|p| p.default_model.to_string())
            .unwrap_or_else(|| "no provider".to_string())
    } else {
        let spec = &providers[0];
        let pid = spec.split(':').next().unwrap_or("");
        spec.split(':').nth(1).filter(|x| !x.is_empty()).map(|x| x.to_string())
            .unwrap_or_else(|| provider::provider_info(pid)
                .map(|i| i.default_model.to_string())
                .unwrap_or_else(|| pid.to_string()))
    };
    let effort = profiles.resolve(&model).default_effort.as_str();
    format!("{model} • {effort}")
}

fn draw_bottom_box(cols: u16, rows: u16, status: &str) {
    let (_, r1, inp, r2, st) = box_rows(rows);
    let rule = "─".repeat(cols as usize);
    let label = format!(" {status} ");
    let pad = (cols as usize).saturating_sub(label.chars().count());
    print!("\u{1b}[{r1};1H\u{1b}[2K{rule}\u{1b}[{inp};1H\u{1b}[2K\u{1b}[{r2};1H\u{1b}[2K{rule}\u{1b}[{st};1H\u{1b}[2K{}{}\u{1b}[{inp};1H",
        " ".repeat(pad), dim(&label));
    let _ = std::io::stdout().flush();
}

/// Park the cursor at the bottom of the scroll region so unconditional
/// println!/eprintln! output (turns, slash commands, HITL) scrolls the
/// transcript above the pinned box.
fn enter_transcript(rows: u16) {
    let (region_bottom, ..) = box_rows(rows);
    print!("\u{1b}[{region_bottom};1H");
    let _ = std::io::stdout().flush();
}

fn print_splash(cols: u16, rows: u16, notice: Option<&str>) {
    let art = splash_art();
    let (region_bottom, ..) = box_rows(rows);
    let start = splash_start_row(region_bottom, art.len());
    let width = art.iter().map(|l| l.chars().count()).max().unwrap_or(0) as u16;
    let pad = (cols.saturating_sub(width) / 2) as usize;
    let mut out = String::new();
    for (i, line) in art.iter().enumerate() {
        out.push_str(&format!("\u{1b}[{};1H{}{}", start + i as u16, " ".repeat(pad), dim(line)));
    }
    if let Some(n) = notice {
        let row = (start + art.len() as u16 + 3).min(region_bottom.saturating_sub(1).max(start + art.len() as u16));
        out.push_str(&format!("\u{1b}[{row};1H  {} {}", paint("32", "✓"), paint("1", n)));
    }
    print!("{out}");
    let _ = std::io::stdout().flush();
}

/// Scroll-region guard: on drop (any repl return path, incl. `?` errors)
/// the bottom box rows are cleared, margins reset, cursor shown.
struct BottomGuard { active: bool }

impl BottomGuard {
    fn enter() -> Self {
        let (_, rows) = term_size();
        let (region_bottom, ..) = box_rows(rows);
        print!("\u{1b}[2J\u{1b}[H\u{1b}[1;{region_bottom}r");
        let _ = std::io::stdout().flush();
        Self { active: true }
    }
}

impl Drop for BottomGuard {
    fn drop(&mut self) {
        if !self.active { return; }
        let (_, rows) = term_size();
        let (_, r1, ..) = box_rows(rows);
        print!("\u{1b}[r\u{1b}[{r1};1H\u{1b}[J\u{1b}[?25h");
        let _ = std::io::stdout().flush();
    }
}


/// All REPL slash commands: (name, usage, one-line description).
/// Drives /help output, Tab completion, and ghost hints so the three
/// can never drift apart.
const SLASH_COMMANDS: &[(&str, &str, &str)] = &[
    ("help", "/help", "show all available commands"),
    ("new", "/new", "start a fresh session"),
    ("sessions", "/sessions", "list stored sessions"),
    ("resume", "/resume <session-id>", "resume a stored session"),
    ("rewind", "/rewind <turn>", "undo workspace to a turn snapshot"),
    ("status", "/status", "git status"),
    ("diff", "/diff", "git diffstat"),
    ("providers", "/providers", "show providers and configured keys"),
    ("model", "/model [provider[:model]]", "switch provider (logs in inline if needed)"),
    ("login", "/login <provider>", "save a provider API key"),
    ("update", "/update", "update airlock to the latest version"),
    ("exec", "/exec <code>", "run sandbox JS directly, no LLM"),
    ("steer", "/steer <note>", "queue a live steering note for the next turn"),
    ("trust", "/trust [path]", "trust a workspace so its AGENTS.md/.harness.toml load"),
    ("clear", "/clear", "clear screen and redraw the splash"),
    ("quit", "/quit", "exit the session"),
];

fn print_slash_help() {
    println!("{}", bold("commands:"));
    for (_, usage, desc) in SLASH_COMMANDS {
        println!("  {:<26} {}", usage, desc);
    }
    println!("  {}", dim("aliases: ? = /help · q, exit = /quit · press Tab after / for completion"));
}

struct SlashHint(String);

impl rustyline::hint::Hint for SlashHint {
    fn display(&self) -> &str { &self.0 }
    fn completion(&self) -> Option<&str> { None }
}

/// rustyline helper: Tab-completion for slash commands (with
/// descriptions), provider names after /model and /login, and session
/// ids after /resume; plus a ghost hint completing the command name.
struct SlashHelper { root: PathBuf }

impl Default for SlashHelper {
    fn default() -> Self { Self { root: PathBuf::from(".") } }
}

impl SlashHelper {
    fn arg_items(&self, cmd: &str) -> Vec<String> { completion_items(&self.root, cmd) }
}

/// Argument completion sources shared by Tab-completion and the popup menu.
fn completion_items(root: &Path, cmd: &str) -> Vec<String> {
    match cmd {
        "model" => {
            let mut v: Vec<String> = provider::catalogue().iter().map(|p| p.id.to_string()).collect();
            v.extend(SUBSCRIPTIONS.iter().map(|(cli, _)| format!("sub:{cli}")));
            v
        }
        "login" => provider::catalogue().iter().map(|p| p.id.to_string()).collect(),
        "resume" => airlock::kv::list_sessions(root),
        _ => Vec::new(),
    }
}

impl rustyline::completion::Completer for SlashHelper {
    type Candidate = rustyline::completion::Pair;
    fn complete(&self, line: &str, pos: usize, _ctx: &rustyline::Context<'_>)
        -> rustyline::Result<(usize, Vec<Self::Candidate>)> {
        let upto = &line[..pos.min(line.len())];
        Ok(slash_complete(&self.root, upto))
    }
}

/// Pure completion logic (unit-testable without a rustyline Context):
/// `/` + fragment completes command names; after a space, completes
/// that command's argument (providers for /model|/login, sessions
/// for /resume). Returns (replacement_start, candidates).
fn slash_complete(root: &Path, upto: &str) -> (usize, Vec<rustyline::completion::Pair>) {
    use rustyline::completion::Pair;
    let Some(rest) = upto.strip_prefix('/') else { return (upto.len(), Vec::new()) };
    if !rest.contains(' ') {
        let cands = SLASH_COMMANDS.iter()
            .filter(|(name, _, _)| name.starts_with(rest))
            .map(|(name, usage, desc)| Pair {
                display: format!("{:<26} {}", usage, desc),
                replacement: name.to_string(),
            })
            .collect();
        return (1, cands);
    }
    let (cmd, frag) = rest.split_once(' ').unwrap();
    let start = upto.len() - frag.len();
    let items: Vec<String> = completion_items(root, cmd);
    let cands = items.into_iter()
        .filter(|i| i.starts_with(frag))
        .map(|i| Pair { display: i.clone(), replacement: i })
        .collect();
    (start, cands)
}

impl rustyline::hint::Hinter for SlashHelper {
    type Hint = SlashHint;
    fn hint(&self, line: &str, pos: usize, _ctx: &rustyline::Context<'_>) -> Option<Self::Hint> {
        if pos < line.len() { return None; }
        let upto = &line[..pos];
        let rest = upto.strip_prefix('/')?;
        if let Some((cmd, frag)) = rest.split_once(' ') {
            let first = self.arg_items(cmd).into_iter()
                .find(|i| i.starts_with(frag) && i.len() > frag.len())?;
            return Some(SlashHint(first[frag.len()..].to_string()));
        }
        if rest.is_empty() {
            return Some(SlashHint("help — show all available commands".to_string()));
        }
        let m: Vec<_> = SLASH_COMMANDS.iter()
            .filter(|(name, _, _)| name.starts_with(rest) && *name != rest).collect();
        if m.len() == 1 {
            Some(SlashHint(format!("{} — {}", &m[0].0[rest.len()..], m[0].2)))
        } else { None }
    }
}

impl rustyline::Helper for SlashHelper {}
impl rustyline::highlight::Highlighter for SlashHelper {}
impl rustyline::validate::Validator for SlashHelper {}


// ---------------------------------------------------------------------------
// Live slash-menu line editor (TTY custom-editor path).
//
// Typing `/` immediately opens a navigable menu above the input box:
// ↑/↓ (or Ctrl-P/Ctrl-N) move, Enter accepts (and runs no-arg commands
// outright; arg-taking commands open their argument menu), Tab accepts
// without running, Esc closes. While the menu is open the scroll region
// shrinks so menu rows never overwrite transcript lines. Raw mode is
// entered via `stty` save/restore on /dev/tty (Unix); elsewhere the
// rustyline path above is used.
// ---------------------------------------------------------------------------

enum LineOutcome { Line(String), Cancelled, Eof }

struct MenuItem { left: String, desc: String, insert: String, submit: bool, trail: bool }

fn needs_arg(cmd: &str) -> bool { matches!(cmd, "resume" | "rewind" | "model" | "login" | "exec" | "steer") }

fn menu_items(root: &Path, line: &str) -> Vec<MenuItem> {
    let Some(rest) = line.strip_prefix('/') else { return Vec::new() };
    if !rest.contains(' ') {
        return SLASH_COMMANDS.iter()
            .filter(|(n, _, _)| n.starts_with(rest))
            .map(|(n, u, d)| MenuItem {
                left: u.to_string(), desc: d.to_string(),
                insert: format!("/{n}"), submit: !needs_arg(n), trail: needs_arg(n),
            })
            .collect();
    }
    let (cmd, frag) = rest.split_once(' ').unwrap();
    completion_items(root, cmd).into_iter()
        .filter(|i| i.starts_with(frag))
        .map(|i| {
            let desc = match cmd {
                "model" | "login" => provider::provider_info(&i)
                    .map(|p| format!("default model {}", p.default_model)).unwrap_or_default(),
                _ => "session".to_string(),
            };
            MenuItem { left: i.clone(), desc, insert: format!("/{cmd} {i}"), submit: true, trail: false }
        })
        .collect()
}

struct RawTerm { saved: String }

impl RawTerm {
    fn available() -> bool { Self::enter().is_some() }
    fn enter() -> Option<Self> {
        #[cfg(unix)]
        {
            let tty = std::fs::OpenOptions::new().read(true).write(true).open("/dev/tty").ok()?;
            let out = std::process::Command::new("stty").arg("-g").stdin(tty.try_clone().ok()?).output().ok()?;
            if !out.status.success() { return None; }
            let saved = String::from_utf8_lossy(&out.stdout).trim().to_string();
            let st = std::process::Command::new("stty")
                .args(["-icanon", "-echo", "-isig", "min", "0", "time", "1"]).stdin(tty).status().ok()?;
            if !st.success() { return None; }
            Some(Self { saved })
        }
        #[cfg(not(unix))]
        {
            None
        }
    }
    fn restore(saved: &str) {
        #[cfg(unix)]
        {
            if let Ok(tty) = std::fs::OpenOptions::new().read(true).write(true).open("/dev/tty") {
                let _ = std::process::Command::new("stty").arg(saved).stdin(tty).status();
            }
        }
        #[cfg(not(unix))]
        { let _ = saved; }
    }
}

impl Drop for RawTerm {
    fn drop(&mut self) { Self::restore(&self.saved); }
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Key { Char(char), Enter, Backspace, Delete, Left, Right, Up, Down, Home, End,
           Tab, Esc, CtrlC, CtrlD, CtrlU, CtrlW, CtrlK, CtrlA, CtrlE, CtrlN, CtrlP, Unknown }

struct KeyReader {
    tty: std::fs::File,
    buf: std::collections::VecDeque<u8>,
}

impl KeyReader {
    fn fill(&mut self) -> bool {
        use std::io::Read as _;
        let mut chunk = [0u8; 128];
        match self.tty.read(&mut chunk) {
            Ok(0) => false, // VTIME timeout (min 0): no input yet
            Ok(n) => { self.buf.extend(&chunk[..n]); true }
            Err(_) => false,
        }
    }
    fn byte(&mut self) -> Option<u8> {
        loop {
            if let Some(b) = self.buf.pop_front() { return Some(b); }
            if !self.fill() { std::thread::sleep(std::time::Duration::from_millis(10)); }
        }
    }
    fn byte_timeout(&mut self) -> Option<u8> {
        if let Some(b) = self.buf.pop_front() { return Some(b); }
        if self.fill() { self.buf.pop_front() } else { None }
    }
    fn next_key(&mut self) -> Key {
        let Some(b) = self.byte() else { return Key::Unknown };
        match b {
            0x0d | 0x0a => Key::Enter,
            0x09 => Key::Tab,
            0x7f | 0x08 => Key::Backspace,
            0x03 => Key::CtrlC,
            0x04 => Key::CtrlD,
            0x01 => Key::CtrlA,
            0x05 => Key::CtrlE,
            0x0b => Key::CtrlK,
            0x0e => Key::CtrlN,
            0x10 => Key::CtrlP,
            0x15 => Key::CtrlU,
            0x17 => Key::CtrlW,
            0x1b => self.escape_key(),
            _ if b < 0x20 => Key::Unknown,
            _ => {
                // UTF-8 sequence (b is the leading byte)
                let need = if b >= 0xf0 { 3 } else if b >= 0xe0 { 2 } else if b >= 0xc0 { 1 } else { 0 };
                let mut bytes = vec![b];
                for _ in 0..need {
                    match self.byte() { Some(x) => bytes.push(x), None => break }
                }
                match std::str::from_utf8(&bytes).ok().and_then(|s| s.chars().next()) {
                    Some(c) => Key::Char(c),
                    None => Key::Unknown,
                }
            }
        }
    }
    fn escape_key(&mut self) -> Key {
        let Some(b2) = self.byte_timeout() else { return Key::Esc };
        match b2 {
            b'[' => {
                // CSI: params until final byte 0x40..=0x7e
                let mut params = String::new();
                let mut fin = 0u8;
                for _ in 0..8 {
                    match self.byte_timeout() {
                        Some(x) if (0x40..=0x7e).contains(&x) => { fin = x; break; }
                        Some(x) => params.push(x as char),
                        None => break,
                    }
                }
                match (fin, params.as_str()) {
                    (b'A', _) => Key::Up,
                    (b'B', _) => Key::Down,
                    (b'C', _) => Key::Right,
                    (b'D', _) => Key::Left,
                    (b'H', _) => Key::Home,
                    (b'F', _) => Key::End,
                    (b'~', "3") => Key::Delete,
                    (b'~', "1") | (b'~', "7") => Key::Home,
                    (b'~', "4") | (b'~', "8") => Key::End,
                    _ => Key::Unknown,
                }
            }
            b'O' => match self.byte_timeout() {
                Some(b'A') => Key::Up,
                Some(b'B') => Key::Down,
                Some(b'C') => Key::Right,
                Some(b'D') => Key::Left,
                Some(b'H') => Key::Home,
                Some(b'F') => Key::End,
                _ => Key::Unknown,
            },
            _ => Key::Unknown, // Alt+key: ignore
        }
    }
}

fn clear_menu_band(rows: u16, prev_menu_h: u16) {
    let (rb, r1, ..) = box_rows(rows);
    let mut out = format!("\u{1b}[1;{rb}r");
    let mut r = r1 - prev_menu_h;
    while r < r1 { out.push_str(&format!("\u{1b}[{r};1H\u{1b}[2K")); r += 1; }
    print!("{out}");
    let _ = std::io::stdout().flush();
}

fn read_line_boxed(root: &Path, status: &str, history: &mut Vec<String>) -> LineOutcome {
    let _raw = match RawTerm::enter() { Some(g) => g, None => return LineOutcome::Eof };
    let tty = match std::fs::OpenOptions::new().read(true).write(true).open("/dev/tty") {
        Ok(f) => f,
        Err(_) => return LineOutcome::Eof,
    };
    let mut reader = KeyReader { tty, buf: std::collections::VecDeque::new() };
    let (cols, rows) = term_size();
    let (_, r1, inp, r2, st_row) = box_rows(rows);
    let mut chars: Vec<char> = Vec::new();
    let mut cursor: usize = 0;
    let mut sel: usize = 0;
    let mut prev_menu_h: u16 = 0;
    let mut menu_suppressed = false;
    let mut hist_idx: Option<usize> = None;
    let mut draft = String::new();

    let line_str = |chars: &Vec<char>| chars.iter().collect::<String>();
    let current_items = |chars: &Vec<char>, cursor: usize, suppressed: bool, root: &Path| -> Vec<MenuItem> {
        if suppressed || cursor != chars.len() { return Vec::new(); }
        menu_items(root, &line_str(chars))
    };

    macro_rules! render {
        () => {{
            let items = current_items(&chars, cursor, menu_suppressed, root);
            if sel >= items.len() { sel = 0; }
            let menu_h = items.len().min(8) as u16;
            let rule = "─".repeat(cols as usize);
            let mut out = String::new();
            let region_bottom = if menu_h > 0 { r1 - menu_h - 1 } else { box_rows(rows).0 };
            out.push_str(&format!("\u{1b}[1;{region_bottom}r"));
            // clear the band the menu may have occupied last render
            let mut r = r1 - prev_menu_h;
            while r < r1 { out.push_str(&format!("\u{1b}[{r};1H\u{1b}[2K")); r += 1; }
            if menu_h > 0 {
                let start = sel.saturating_sub((menu_h as usize) - 1);
                let top = r1 - menu_h;
                for vis in 0..menu_h as usize {
                    let idx = start + vis;
                    let it = &items[idx];
                    let gutter = if idx == sel { "› " } else { "  " };
                    let mut text = format!("{gutter}{:<26} {}", it.left, it.desc);
                    if vis == 0 && start > 0 { text.push_str("  ↑"); }
                    if vis + 1 == menu_h as usize && start + (menu_h as usize) < items.len() { text.push_str("  ↓"); }
                    let text: String = text.chars().take((cols as usize).saturating_sub(1)).collect();
                    if idx == sel {
                        out.push_str(&format!("\u{1b}[{};1H\u{1b}[2K\u{1b}[7m{}\u{1b}[27m", top + vis as u16, text));
                    } else {
                        out.push_str(&format!("\u{1b}[{};1H\u{1b}[2K{}", top + vis as u16, dim(&text)));
                    }
                }
            }
            // input window (horizontal scroll for long lines)
            let avail = (cols as usize).saturating_sub(2).max(1);
            let win_start = if cursor < avail { 0 } else { cursor - avail + 1 };
            let shown: String = chars.iter().skip(win_start).take(avail).collect();
            let cursor_col = 2 + (cursor - win_start) as u16;
            out.push_str(&format!("\u{1b}[{r1};1H\u{1b}[2K{rule}"));
            out.push_str(&format!("\u{1b}[{inp};1H\u{1b}[2K {shown}"));
            out.push_str(&format!("\u{1b}[{r2};1H\u{1b}[2K{rule}"));
            let label = format!(" {status} ");
            let pad = (cols as usize).saturating_sub(label.chars().count());
            out.push_str(&format!("\u{1b}[{st_row};1H\u{1b}[2K{}{}", " ".repeat(pad), dim(&label)));
            out.push_str(&format!("\u{1b}[{inp};{cursor_col}H"));
            print!("{out}");
            let _ = std::io::stdout().flush();
            prev_menu_h = menu_h;
        }};
    }

    render!();
    loop {
        let key = reader.next_key();
        let items = current_items(&chars, cursor, menu_suppressed, root);
        match key {
            Key::Char(c) => {
                chars.insert(cursor, c);
                cursor += 1;
                sel = 0;
                menu_suppressed = false;
                hist_idx = None;
            }
            Key::Backspace => {
                if cursor > 0 { chars.remove(cursor - 1); cursor -= 1; }
                sel = 0; menu_suppressed = false; hist_idx = None;
            }
            Key::Delete => { if cursor < chars.len() { chars.remove(cursor); } }
            Key::Left => { cursor = cursor.saturating_sub(1); }
            Key::Right => { cursor = (cursor + 1).min(chars.len()); }
            Key::Home | Key::CtrlA => cursor = 0,
            Key::End | Key::CtrlE => cursor = chars.len(),
            Key::Up | Key::CtrlP => {
                if !items.is_empty() {
                    sel = (sel + items.len() - 1) % items.len();
                } else if !history.is_empty() {
                    let next = match hist_idx {
                        None => { draft = line_str(&chars); history.len() - 1 }
                        Some(0) => 0,
                        Some(i) => i - 1,
                    };
                    hist_idx = Some(next);
                    chars = history[next].chars().collect();
                    cursor = chars.len(); sel = 0;
                }
            }
            Key::Down | Key::CtrlN => {
                if !items.is_empty() {
                    sel = (sel + 1) % items.len();
                } else if let Some(i) = hist_idx {
                    if i + 1 < history.len() {
                        hist_idx = Some(i + 1);
                        chars = history[i + 1].chars().collect();
                    } else {
                        hist_idx = None;
                        chars = draft.chars().collect();
                    }
                    cursor = chars.len(); sel = 0;
                }
            }
            Key::Tab => {
                if let Some(it) = items.get(sel) {
                    let mut s = it.insert.clone();
                    if it.trail { s.push(' '); }
                    chars = s.chars().collect();
                    cursor = chars.len(); sel = 0; menu_suppressed = false;
                }
            }
            Key::Enter => {
                if let Some(it) = items.get(sel) {
                    if it.submit {
                        let line = it.insert.clone();
                        clear_menu_band(rows, prev_menu_h);
                        if !line.is_empty() && history.last() != Some(&line) { history.push(line.clone()); }
                        return LineOutcome::Line(line);
                    }
                    let mut s = it.insert.clone();
                    if it.trail { s.push(' '); }
                    chars = s.chars().collect();
                    cursor = chars.len(); sel = 0; menu_suppressed = false;
                } else {
                    let line = line_str(&chars);
                    clear_menu_band(rows, prev_menu_h);
                    if !line.is_empty() && history.last() != Some(&line) { history.push(line.clone()); }
                    return LineOutcome::Line(line);
                }
            }
            Key::Esc => {
                if menu_suppressed || items.is_empty() {
                    chars.clear(); cursor = 0; sel = 0;
                }
                menu_suppressed = true;
            }
            Key::CtrlC => {
                clear_menu_band(rows, prev_menu_h);
                return LineOutcome::Cancelled;
            }
            Key::CtrlD => {
                // Ctrl-D does not exit (double Ctrl-C does); on an empty
                // line it is simply a no-op.
                if cursor < chars.len() { chars.remove(cursor); }
            }
            Key::CtrlU => { chars.clear(); cursor = 0; sel = 0; }
            Key::CtrlK => chars.truncate(cursor),
            Key::CtrlW => {
                while cursor > 0 && chars[cursor - 1] == ' ' { chars.remove(cursor - 1); cursor -= 1; }
                while cursor > 0 && chars[cursor - 1] != ' ' { chars.remove(cursor - 1); cursor -= 1; }
                sel = 0;
            }
            Key::Unknown => {}
        }
        render!();
    }
}

fn repl(root: &Path, cfg: &RunConfig, providers_in: &[String], vault: &Vault, fresh: bool) -> anyhow::Result<()> {
    let tty_mode = repl_tty_mode();
    let had_existing = latest_session(root).is_some();
    let mut store = open_default_session(root, fresh)?;
    let _screen_guard = if tty_mode { Some(BottomGuard::enter()) } else { None };
    let profiles = &cfg.profiles;
    let mut providers: Vec<String> = providers_in.to_vec();
    // history file for ↑ recall, Claude-Code style
    let hist_dir = Vault::default_dir();
    let _ = std::fs::create_dir_all(&hist_dir);
    let hist_path = hist_dir.join("history");
    let mut rl = rustyline::Editor::<SlashHelper, rustyline::history::FileHistory>::new().map_err(|e| anyhow::anyhow!("terminal init: {e}"))?;
    rl.set_helper(Some(SlashHelper { root: root.to_path_buf() }));
    let _ = rl.load_history(&hist_path);
    // TTY sessions use the live slash-menu editor when raw mode via stty
    // is available (Unix); its history mirrors the rustyline file.
    let custom_editor = tty_mode && RawTerm::available();
    let mut hist_vec: Vec<String> = Vec::new();
    if custom_editor {
        if let Ok(text) = std::fs::read_to_string(&hist_path) {
            let mut lines = text.lines();
            let first = lines.next().unwrap_or("");
            let rest: Vec<String> = lines.map(|l| l.to_string()).collect();
            hist_vec = if first == "#V2" { rest } else {
                let mut v = vec![first.to_string()];
                v.extend(rest);
                v.into_iter().filter(|l| !l.is_empty()).collect()
            };
        }
    }

    if tty_mode {
        let (cols, rows) = term_size();
        let notice = if fresh || !had_existing { "New session started" } else { "Session resumed" };
        print_splash(cols, rows, Some(notice));
    } else {
        println!("{}", bold("🔒 airlock"));
        println!("  {}", dim(&format!("session {} · workspace {}", store.id, root.display())));
        println!("  {}", dim("ask for anything — edits are snapshotted, /rewind undoes them. /help lists commands."));
        if providers.is_empty() {
            let any = specs_configured(vault, &providers);
            if !any {
                println!("  {}", paint("33", "no provider configured yet — just ask anything and I'll walk you through picking one, or run /model anthropic now (or /login anthropic)."));
            }
        }
        println!();
    }

    let prompt_str = if tty_mode { " ".to_string() } else { format!("{} ", paint("1;36", "❯")) };
    // Exit gesture: Ctrl-C twice in quick succession (first cancels the
    // line/prompt). Ctrl-D no longer exits TTY sessions.
    let mut last_cancel: Option<std::time::Instant> = None;
    const DOUBLE_CANCEL_WINDOW: std::time::Duration = std::time::Duration::from_millis(1500);
    loop {
        if tty_mode {
            let (cols, rows) = term_size();
            draw_bottom_box(cols, rows, &status_label(&providers, vault, profiles));
        }
        let mut input = String::new();
        // backslash continuation for multi-line prompts
        loop {
            let line_opt: Option<String> = if custom_editor {
                let status = status_label(&providers, vault, profiles);
                match read_line_boxed(root, &status, &mut hist_vec) {
                    LineOutcome::Line(l) => Some(l),
                    LineOutcome::Cancelled => {
                        enter_transcript(term_size().1);
                        if last_cancel.map(|t| t.elapsed() < DOUBLE_CANCEL_WINDOW).unwrap_or(false) {
                            println!("bye 👋"); let _ = rl.save_history(&hist_path); return Ok(());
                        }
                        last_cancel = Some(std::time::Instant::now());
                        println!("{}", dim("cancelled — press Ctrl-C again to exit"));
                        input.clear();
                        None
                    }
                    LineOutcome::Eof => {
                        enter_transcript(term_size().1);
                        println!("bye 👋"); let _ = rl.save_history(&hist_path); return Ok(());
                    }
                }
            } else {
                let this_prompt: &str = if tty_mode && !input.is_empty() {
                    // continuation lines are typed in the transcript area;
                    // the box redraws once the full prompt is submitted
                    enter_transcript(term_size().1);
                    "↳ "
                } else { &prompt_str };
                match rl.readline(this_prompt) {
                    Ok(l) => Some(l),
                    Err(rustyline::error::ReadlineError::Interrupted) => {
                        if tty_mode { enter_transcript(term_size().1); }
                        if last_cancel.map(|t| t.elapsed() < DOUBLE_CANCEL_WINDOW).unwrap_or(false) {
                            println!("bye 👋"); let _ = rl.save_history(&hist_path); return Ok(());
                        }
                        last_cancel = Some(std::time::Instant::now());
                        println!("{}", dim("cancelled — press Ctrl-C again to exit"));
                        input.clear();
                        None
                    }
                    Err(rustyline::error::ReadlineError::Eof) => {
                        if tty_mode {
                            // Ctrl-D on a TTY no longer exits (double Ctrl-C
                            // does); treat it as a no-op redraw. Piped stdin
                            // EOF (non-TTY) still exits below.
                            enter_transcript(term_size().1);
                            None
                        } else {
                            println!("bye 👋"); let _ = rl.save_history(&hist_path); return Ok(());
                        }
                    }
                    Err(e) => { eprintln!("input error: {e}"); let _ = rl.save_history(&hist_path); return Ok(()); }
                }
            };
            let Some(line) = line_opt else { break };
            last_cancel = None;
            let cont = line.ends_with('\\') && !line.ends_with("\\\\");
            if !input.is_empty() { input.push('\n'); }
            input.push_str(if cont { &line[..line.len() - 1] } else { &line });
            if !cont { break; }
        }
        let input = input.trim().to_string();
        if input.is_empty() { continue; }
        let _ = rl.add_history_entry(&input);

        if tty_mode {
            // the submitted line was typed in the bottom box, which will be
            // redrawn blank at the next prompt — echo it into the transcript
            enter_transcript(term_size().1);
            for (i, line) in input.lines().enumerate() {
                if i == 0 { println!("{} {}", paint("1;36", "❯"), line); }
                else { println!("  {}", dim(line)); }
            }
        }

        if let Some(rest) = input.strip_prefix('/') {
            let mut parts = rest.splitn(2, ' ');
            let cmd = parts.next().unwrap_or("");
            let arg = parts.next().unwrap_or("").trim();
            match cmd {
                "" | "help" | "?" => print_slash_help(),
                "quit" | "exit" | "q" => { println!("bye 👋"); let _ = rl.save_history(&hist_path); return Ok(()); }
                "clear" => {
                    if tty_mode {
                        let (cols, rows) = term_size();
                        print!("\u{1b}[2J\u{1b}[H");
                        let _ = std::io::stdout().flush();
                        print_splash(cols, rows, None);
                    } else if use_color() { print!("\x1b[2J\x1b[H"); }
                }
                "new" => {
                    store = SessionStore::create(root)?;
                    if tty_mode { println!("{} {}", paint("32", "✓"), dim("New session started")); }
                    else { println!("new session: {}", store.id); }
                }
                "sessions" => { let v = airlock::kv::list_sessions(root); if v.is_empty() { println!("(none)"); } for s in v { println!("  {s}"); } }
                "resume" => match SessionStore::open(root, arg) { Ok(s) => { println!("resumed {}", s.id); store = s; } Err(e) => println!("resume failed: {e}") },
                "providers" => print_providers(vault),
                "model" => {
                    if arg.is_empty() {
                        if providers.is_empty() {
                            let auto = provider::catalogue().iter()
                                .find(|p| provider_configured(vault, p.id))
                                .map(|p| format!("{} (auto-detected, configured ✓)", p.id))
                                .or_else(|| SUBSCRIPTIONS.iter().find(|(cli, _)| cli_installed(cli))
                                    .map(|(cli, _)| format!("sub:{cli} (subscription CLI found ✓)")))
                                .unwrap_or_else(|| "none configured yet".to_string());
                            println!("provider: {auto}");
                        } else { println!("provider: {}", providers.join(", ")); }
                        print_providers(vault);
                        println!("  {}", dim("switch + log in: /model <provider>[:<model>] or /model sub:claude|codex|opencode (subscription, no API key)   ·   add a key without switching: /login <provider>"));
                    } else {
                        let spec = arg.split_whitespace().next().unwrap_or(arg).to_string();
                        if let Some(cli) = subscription_of_spec(&spec) {
                            providers = vec![spec.clone()];
                            println!("provider → {spec}");
                            login_for_subscription(cli);
                        } else if spec.starts_with("sub:") {
                            println!("{} unknown subscription {spec:?} — try sub:claude, sub:codex, or sub:opencode", paint("31", "error:"));
                        } else if provider::provider_info(spec.split(':').next().unwrap_or("")).is_none() {
                            let pid = spec.split(':').next().unwrap_or("").to_string();
                            println!("{} unknown provider {pid:?} — see /providers", paint("31", "error:"));
                        } else {
                            let pid = spec.split(':').next().unwrap_or("").to_string();
                            providers = vec![spec.clone()];
                            println!("provider → {spec}");
                            // picking a provider walks through login when it has no credential —
                            // never just swap the name and strand the next prompt on an auth error
                            if !provider_configured(vault, &pid) {
                                login_for_provider(vault, &pid);
                            } else {
                                println!("  {} {pid} credential found", paint("32", "✓"));
                            }
                        }
                    }
                }
                "status" => print_git(root, false),
                "diff" => print_git(root, true),
                "rewind" => match arg.parse::<u64>() {
                    Ok(t) => match git_rewind(root, &store, t) { Ok(tree) => println!("rewound to turn {t} (tree {tree})"), Err(e) => println!("rewind failed: {e}") },
                    Err(_) => println!("usage: /rewind <turn>  (turns are snapshotted before each mutating step)"),
                },
                "login" => {
                    if arg.is_empty() {
                        print_providers(vault);
                        println!("usage: /login <provider>   ·   /model <provider> switches and logs in together");
                    }
                    else {
                        match prompt_line("API key: ") {
                            Some(k) => { let _ = login(vault, arg, Some(k)); }
                            None => println!("  {}", dim("cancelled — nothing saved")),
                        }
                    }
                }
                "steer" => {
                    if arg.is_empty() { println!("usage: /steer <note> — queued for the next turn boundary"); }
                    else { let _ = cfg.steering.submit_text(arg); println!("{} steering note queued", paint("32", "✓")); }
                }
                "trust" => {
                    let target = if arg.is_empty() { root.to_path_buf() } else { PathBuf::from(arg) };
                    match TrustState::trust(&target) {
                        Ok(s) => println!("{} trusted {} — repo-local config will load next run\n{}", paint("32", "✓"), target.display(), s.render()),
                        Err(e) => println!("trust failed: {e}"),
                    }
                }
                "update" => match airlock::update::run_update(false) { Ok(m) => println!("{m}"), Err(e) => eprintln!("update failed: {e}") },
                "exec" => {
                    let broker = Broker::new(root.to_path_buf(), airlock::approver_from_policy(&cfg.hitl))
                        .with_boundary(cfg.boundary).with_policy(cfg.policy.clone());
                    let out = Sandbox::new(broker, store.kv(), SandboxLimits::default()).run(arg);
                    for line in &out.ledger { eprintln!("  {line}"); }
                    for t in &out.texts { println!("{t}"); }
                    if let Some(e) = &out.error { eprintln!("  {}", paint("31", e)); }
                }
                _ => println!("unknown command /{cmd} — try /help"),
            }
            continue;
        }

        if !ensure_provider_interactive(vault, &mut providers) {
            println!("  {}", dim("no provider ready yet — run /model <provider> to pick one and log in, /login <provider> to add a key, or /help. You can also just type your request again after that."));
            println!();
            continue;
        }
        let before = git_porcelain(root);
        let obs: airlock::session::TurnObserver = Arc::new(print_notice);
        let spinner = Spinner::start("thinking");
        let result = run_turns_observed(root, cfg, store.clone(), &input, &providers, MAX_TURNS, vault, Some(obs));
        spinner.stop();
        match result {
            Ok(out) => {
                if !out.trim().is_empty() { println!("{out}"); }
                let after = git_porcelain(root);
                let changed: Vec<String> = after.iter().filter(|f| !before.contains(f)).cloned().collect();
                if !changed.is_empty() {
                    println!("\n{}", paint("32", "changed files:"));
                    for f in &changed { println!("  {}", paint("32", &format!("M {f}"))); }
                    println!("{}", dim("  (snapshot taken — /rewind <turn> to undo)"));
                }
            }
            Err(e) => eprintln!("{} {e}", paint("31", "error:")),
        }
        println!();
    }
}

/// Bridge prompt for a subscription turn: standing instructions (one
/// tool only, via the airlock MCP exec) + recent conversation tail +
/// the new request. The external CLI runs its own loop against our
/// `__mcp-serve`; this keeps REPL continuity across turns.
fn bridge_context_prompt(store: &SessionStore, input: &str) -> String {
    let evs = store.read_all().unwrap_or_default();
    let mut hist = String::new();
    for m in airlock::session::events_to_history(&evs) {
        let who = match m.role {
            airlock::ir::Role::User => "User",
            airlock::ir::Role::Assistant => "Assistant",
            _ => "Tool",
        };
        let text = m.text_only();
        if !text.trim().is_empty() {
            hist.push_str(&format!("{who}: {}\n", airlock::tools::truncate(&text, 2000)));
        }
    }
    let tail: String = if hist.chars().count() > 12_000 {
        hist.chars().skip(hist.chars().count() - 12_000).collect()
    } else { hist };
    format!("You are operating inside airlock, a sandbox harness. Your ONLY tool is the airlock exec tool (MCP server \"airlock\"): await tools.<ns>.<fn>(args) runs ES2023 JS in a locked-down sandbox (tools.fs.*, tools.sh.*, tools.git.*, tools.agent.*) — use it for all file, shell, and git work. Your built-in tools are disabled; do not try to use them. Emit findings as your normal reply text.\n\nConversation so far:\n{}\nUser request:\n{}", if tail.trim().is_empty() { "(none yet)" } else { tail.trim() }, input)
}

/// One subscription turn: spawn the subscription CLI pointed at our
/// one-tool MCP server and return its reply. Recorded into the session
/// like an API turn so later context (and bench) can see it.
fn run_subscription_turn(root: &Path, hitl: &str, store: &SessionStore, prompt: &str, cli: &str) -> anyhow::Result<String> {
    let bprompt = bridge_context_prompt(store, prompt);
    store.append("user", serde_json::json!({"text": prompt}))
        .map_err(|e| anyhow::anyhow!(e))?;
    let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("airlock"));
    let dir = root.join(".airlock");
    let cfg = provider::write_bridge_mcp_config_with_hitl(&dir, &exe.to_string_lossy(), root, hitl)
        .map_err(|e| anyhow::anyhow!(e))?;
    let (prog, args) = provider::bridge_command(cli, &cfg, &bprompt, &exe.to_string_lossy(), root)
        .map_err(|e| anyhow::anyhow!(e))?;
    let out = provider::run_bridge(&prog, &args).map_err(|e| anyhow::anyhow!(e))?;
    let recorded = airlock::tools::truncate(&out, 8000);
    let _ = store.append("assistant", serde_json::json!({
        "msg": airlock::ir::Msg::assistant_text(&recorded).to_value()}));
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn run_turns_observed(root: &Path, cfg: &RunConfig, store: SessionStore, prompt: &str, providers: &[String], max_turns: usize, vault: &Vault, observer: Option<airlock::session::TurnObserver>) -> anyhow::Result<String> {
    if let Some(cli) = subscription_for(providers, vault) {
        return run_subscription_turn(root, &cfg.hitl, &store, prompt, cli);
    }
    let chain = chain_for(providers, vault, &cfg.profiles).map_err(|e| anyhow::anyhow!(e))?;
    let broker = Broker::new(root.to_path_buf(), airlock::approver_from_policy(&cfg.hitl))
        .with_boundary(cfg.boundary).with_policy(cfg.policy.clone());
    install_agent_runner(&broker, chain.fast_chain(), SandboxLimits::default(), root.to_path_buf(), store.kv());
    let profile = chain.primary_profile();
    let caps = chain.primary_caps();
    let routing = if cfg.tier.is_some() || cfg.speed != Speed::Standard {
        airlock::routing::RoutingPolicy::new(
            cfg.tier.unwrap_or(airlock::routing::Tier::Workhorse), cfg.speed,
            profile.default_effort, caps.may_switch_effort(),
            profile.prompt_profile == airlock::profiles::PromptProfile::Minimal)
    } else { Default::default() };
    let runner = Runner {
        root: root.to_path_buf(), store, broker, chain,
        limits: SandboxLimits::default(), max_turns,
        deadline_ms: cfg.deadline_ms, ablation: airlock::profiles::Ablation::default(),
        routing, steering: cfg.steering.clone(), boundary: cfg.boundary, policy: cfg.policy.clone(),
    };
    runner.run_prompt_observed(prompt, observer).map_err(|e| anyhow::anyhow!(e))
}

fn chain_for(providers: &[String], vault: &Vault, profiles: &airlock::profiles::Profiles) -> TResult<provider::ProviderChain> {
    let specs: Vec<String> = if providers.is_empty() {
        let mut found = None;
        for cand in ["anthropic", "openai", "openrouter", "gemini", "grok", "glm", "minimax", "copilot"] {
            if let Some(info) = provider::provider_info(cand) {
                if vault.has(cand) || std::env::var(info.env_var).is_ok() { found = Some(cand.to_string()); break; }
            }
        }
        match found { Some(c) => vec![c], None => vec!["anthropic".into()] }
    } else { providers.to_vec() };
    airlock::build_chain_with_profiles(&specs, vault, profiles.clone()).map_err(|e| {
        if e.code == "auth" {
            airlock::error::ToolError::new(e.code.clone(),
                format!("no API key configured for provider(s) {} — run `airlock login <provider>` or set its env var; or just run `airlock` interactively and use /model to pick a provider and log in there", specs.join(", ")))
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
    let cfg = build_run_config(root, cli);
    // single-variable ablation flags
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
        for id in airlock::kv::list_sessions(root) {
            let store = SessionStore::open(root, &id)?;
            gathered.push((id, store.read_all()?));
        }
        if gathered.is_empty() { anyhow::bail!("no sessions found under {}", root.join(".airlock/sessions").display()); }
    } else {
        let id = match &session_opt {
            Some(x) if x == "latest" => latest_session(root)
                .ok_or_else(|| anyhow::anyhow!("no sessions yet — run `airlock \"<prompt>\"` once, then bench replays it"))?,
            Some(x) => x.clone(),
            None => latest_session(root)
                .ok_or_else(|| anyhow::anyhow!("no sessions yet — run `airlock \"<prompt>\"` once, then bench replays it"))?,
        };
        let store = SessionStore::open(root, &id)?;
        gathered.push((id, store.read_all()?));
    }

    if compare {
        let models: Vec<String> = match &bench_model {
            Some(spec) => vec![spec.split(':').nth(1).filter(|s| !s.is_empty())
                .map(String::from).unwrap_or_else(|| spec.clone())],
            None => vec!["claude-sonnet-4-7".into(), "gpt-5-mini".into()],
        };
        let events: Vec<airlock::kv::Event> = gathered.iter().flat_map(|(_, e)| e.clone()).collect();
        let rows = airlock::bench::compare_profiles(&profiles, &models, &events, pricing);
        if as_json { println!("{}", serde_json::to_string_pretty(&airlock::bench::comparison_json(&rows))?); }
        else { print!("{}", airlock::bench::render_comparison(&rows)); }
        return Ok(());
    }

    if live {
        let (sid, events) = gathered.into_iter().next().expect("one session");
        let specs: Vec<String> = match &bench_model {
            Some(m) => vec![m.clone()],
            None if !cli.providers.is_empty() => cli.providers.clone(),
            None => vec![],
        };
        let profiles_c = profiles.clone();
        // validate the chain once so factory errors surface cleanly
        let _probe = chain_for(&specs, vault, &profiles_c).map_err(|e| anyhow::anyhow!(e))?;
        let vault_ref = vault;
        let specs_c = specs.clone();
        let factory = move || chain_for(&specs_c, vault_ref, &profiles_c)
            .expect("bench: provider chain (check credentials with `airlock providers`)");
        let opts = ReplayOpts { ablation: ablation.clone(),
            deadline_ms: cfg.deadline_ms, max_turns: MAX_TURNS,
            check: check.clone(), pricing,
            routing: Default::default(), steering: cfg.steering.clone(),
            boundary: cfg.boundary, policy: cfg.policy.clone() };
        let (report, copy_root) = replay(root, &sid, &events, &factory,
            airlock::approver_from_policy(&cfg.hitl), &opts)
            .map_err(|e| anyhow::anyhow!(e))?;
        if as_json { println!("{}", serde_json::to_string_pretty(&airlock::bench::to_json(&report))?); }
        else { print!("{}", airlock::bench::render_text(&report)); }
        if keep_copy {
            println!("replay workspace kept at {}", copy_root.display());
        } else {
            let _ = std::fs::remove_dir_all(&copy_root);
        }
        return Ok(());
    }

    let sessions: Vec<_> = gathered.iter()
        .map(|(id, events)| analyze_events(events, id, pricing)).collect();
    let check_rep = check.as_deref().map(|c| airlock::bench::run_check(root, c));
    let report = aggregate("analysis", sessions, check_rep, ablation, profile_desc);
    if as_json { println!("{}", serde_json::to_string_pretty(&airlock::bench::to_json(&report))?); }
    else { print!("{}", airlock::bench::render_text(&report)); }
    Ok(())
}

fn run_turns(root: &Path, cfg: &RunConfig, store: SessionStore, prompt: &str, providers: &[String], max_turns: usize, vault: &Vault) -> anyhow::Result<String> {
    run_turns_observed(root, cfg, store, prompt, providers, max_turns, vault, None)
}

#[cfg(unix)]
fn spawn_daemon(root: &Path, hitl: &str, boundary: Boundary, sock: &Path) {
    let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("airlock"));
    let _ = std::process::Command::new(exe)
        .args(["__daemon", "--socket", &sock.to_string_lossy(), "--root", &root.to_string_lossy(),
               "--hitl", hitl, "--boundary", boundary.as_str()])
        .stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null())
        .spawn();
    for _ in 0..50 { if sock.exists() { break; } std::thread::sleep(std::time::Duration::from_millis(20)); }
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

    #[test]
    fn bottom_box_layout_math() {
        // (region_bottom, rule_top, input, rule_bottom, status)
        assert_eq!(super::box_rows(24), (20, 21, 22, 23, 24));
        assert_eq!(super::box_rows(4), (4, 5, 6, 7, 8), "tiny terminals clamp to 8 rows");
        assert!(super::splash_start_row(6, 13) >= 1, "tiny regions never underflow");
        for rows in [24u16, 40, 50] {
            let (region_bottom, ..) = super::box_rows(rows);
            let art = super::splash_art();
            let start = super::splash_start_row(region_bottom, art.len());
            assert!(start >= 1 && start + art.len() as u16 <= region_bottom + 1,
                "splash must fit region: rows={rows} start={start} len={}", art.len());
        }
    }

    #[test]
    fn parse_stty_size_output() {
        assert_eq!(super::parse_stty_size("40 120\n"), Some((120, 40)));
        assert_eq!(super::parse_stty_size("24 80"), Some((80, 24)));
        assert_eq!(super::parse_stty_size("garbage"), None);
        assert_eq!(super::parse_stty_size("2 3"), None, "below minimum rejected");
    }

    #[test]
    fn slash_completion_covers_commands_providers_sessions() {
        let dir = std::env::temp_dir().join(format!("airlock-slash-{}", std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        std::fs::create_dir_all(dir.join(".airlock/sessions/aaa-one")).unwrap();
        std::fs::create_dir_all(dir.join(".airlock/sessions/bbb-two")).unwrap();
        // bare "/" lists every command with descriptions
        let (start, cands) = super::slash_complete(&dir, "/");
        assert_eq!(start, 1);
        assert_eq!(cands.len(), super::SLASH_COMMANDS.len());
        assert!(cands.iter().any(|c| c.display.contains("/resume <session-id>")), "{:?}", cands.iter().map(|c| c.display.clone()).collect::<Vec<_>>());
        // prefix narrows
        let (_, cands) = super::slash_complete(&dir, "/mo");
        assert_eq!(cands.len(), 1);
        assert_eq!(cands[0].replacement, "model");
        // provider args
        let (start, cands) = super::slash_complete(&dir, "/model an");
        assert_eq!(start, 7);
        assert!(cands.iter().any(|c| c.replacement == "anthropic"));
        // session args
        let (_, cands) = super::slash_complete(&dir, "/resume bbb");
        assert_eq!(cands.len(), 1);
        assert_eq!(cands[0].replacement, "bbb-two");
        // non-slash lines complete nothing
        let (_, cands) = super::slash_complete(&dir, "hello");
        assert!(cands.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn menu_items_filter_and_accept_semantics() {
        let dir = std::env::temp_dir().join(format!("airlock-menu-{}", std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        std::fs::create_dir_all(dir.join(".airlock/sessions/aaa-one")).unwrap();
        // bare "/" → every command, help first, quit last
        let items = super::menu_items(&dir, "/");
        assert_eq!(items.len(), super::SLASH_COMMANDS.len());
        assert_eq!(items.first().unwrap().insert, "/help");
        assert_eq!(items.last().unwrap().insert, "/quit");
        // no-arg commands submit on Enter; arg commands trail a space
        let s = super::menu_items(&dir, "/sessions");
        assert!(s[0].submit && !s[0].trail);
        let m = super::menu_items(&dir, "/mo");
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].insert, "/model");
        assert!(!m[0].submit && m[0].trail, "arg commands fill + trail a space, menu reopens for args");
        // argument menus
        let prov = super::menu_items(&dir, "/model an");
        assert!(prov.iter().any(|i| i.insert == "/model anthropic" && i.submit));
        let sess = super::menu_items(&dir, "/resume a");
        assert_eq!(sess.len(), 1);
        assert_eq!(sess[0].insert, "/resume aaa-one");
        // plain text opens no menu
        assert!(super::menu_items(&dir, "hello").is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn subscription_spec_parsing_and_status() {
        assert_eq!(super::subscription_of_spec("sub:claude"), Some("claude"));
        assert_eq!(super::subscription_of_spec("sub:codex"), Some("codex"));
        assert_eq!(super::subscription_of_spec("sub:opencode"), Some("opencode"));
        assert_eq!(super::subscription_of_spec("sub:nope"), None);
        assert_eq!(super::subscription_of_spec("anthropic"), None);
        assert_eq!(super::subscription_of_spec("anthropic:claude-sonnet-4-5"), None);
        let dir = std::env::temp_dir().join("airlock-sub-status");
        let vault = crate::provider::Vault::new(dir);
        let profiles = airlock::profiles::Profiles::empty();
        let label = super::status_label(&["sub:claude".into()], &vault, &profiles);
        assert!(label.starts_with("claude subscription • "), "{label}");
        // explicit sub spec resolves regardless of PATH; API spec does not
        assert_eq!(super::subscription_for(&["sub:codex".into()], &vault), Some("codex"));
        assert_eq!(super::subscription_for(&["anthropic".into()], &vault), None);
    }

    #[test]
    fn status_label_shows_model_and_profile_effort() {
        let dir = std::env::temp_dir().join(format!("airlock-statuslbl-{}", std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        let vault = crate::provider::Vault::new(dir);
        let profiles = airlock::profiles::Profiles::empty();
        assert_eq!(super::status_label(&["anthropic:claude-sonnet-4-5".into()], &vault, &profiles),
            "claude-sonnet-4-5 • medium");
        assert_eq!(super::status_label(&["anthropic:claude-haiku-4-5".into()], &vault, &profiles),
            "claude-haiku-4-5 • low", "small tier resolves to low effort");
        assert_eq!(super::status_label(&["openai".into()], &vault, &profiles),
            "gpt-5 • medium", "bare provider uses its default model");
    }
}
