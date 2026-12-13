macro_rules! out {
    ($($arg:tt)*) => { $crate::write_stdout(format_args!($($arg)*)) };
}
macro_rules! outln {
    () => { $crate::write_stdout(format_args!("\n")) };
    ($($arg:tt)*) => { $crate::write_stdout(format_args!("{}\n", format_args!($($arg)*))) };
}

mod login;
mod models;
mod repl;
mod tui;

use clap::{Parser, Subcommand};
#[cfg(unix)]
use airlock::daemon::{self, DaemonState};
use airlock::bridge::{Vendor, VENDORS};
use airlock::error::TResult;
use airlock::ir::Speed;
use airlock::kv::SessionStore;
use airlock::policy::PolicyConfig;
use airlock::routing::Tier;
use airlock::security::Boundary;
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

#[derive(Parser)]
#[command(name = "airlock", version, about)]
struct Cli {
    /// Workspace root
    #[arg(long, global = true, env = "AIRLOCK_ROOT", default_value = ".")]
    root: PathBuf,
    /// How to handle approval requests
    #[arg(long, global = true, env = "AIRLOCK_HITL", default_value = "prompt", value_parser = ["prompt", "allow", "deny"])]
    hitl: String,
    /// Provider or provider:model. Repeat for API fallback
    #[arg(long = "provider", global = true, value_name = "SPEC")]
    providers: Vec<String>,
    /// Reasoning effort for the selected model
    #[arg(long, global = true, value_parser = ["auto", "low", "medium", "high", "xhigh", "max"])]
    effort: Option<String>,
    /// Start a fresh session
    #[arg(long = "new", global = true)]
    new_session: bool,
    /// Time limit per prompt in seconds (0 disables it)
    #[arg(long, global = true, env = "AIRLOCK_DEADLINE_SECS", default_value = "1800")]
    deadline_secs: u64,
    /// Use host policy or delegate isolation to an external container [env: AIRLOCK_BOUNDARY=]
    #[arg(long, global = true, value_name = "host|external", value_parser = parse_boundary)]
    boundary: Option<Boundary>,
    /// Run commands as you with unrestricted files and network, skipping workspace approvals
    #[arg(long, global = true, conflicts_with = "boundary")]
    full_access: bool,
    /// Override the model tier (heavy, workhorse, bulk)
    #[arg(long, global = true, env = "AIRLOCK_TIER", value_parser = parse_tier)]
    tier: Option<Tier>,
    /// Request standard or fast responses
    #[arg(long, global = true, env = "AIRLOCK_SPEED", default_value = "standard", value_parser = parse_speed)]
    speed: Speed,
    /// Show tool progress on stderr
    #[arg(long, global = true)]
    verbose: bool,
    /// Run one task. Omit to open a session or read piped text.
    prompt: Option<String>,
    #[command(subcommand)]
    cmd: Option<Cmd>,
}

#[derive(Subcommand)]
enum Cmd {
    /// Use a line-by-line session for scripts or simple terminals
    Repl,
    /// Run JavaScript tools locally without a model
    Exec {
        code: String,
        #[arg(long)]
        session: Option<String>,
        /// Route through the internal daemon socket (auto-started)
        #[arg(long)]
        daemon: Option<PathBuf>,
    },
    /// Sign in with a subscription or save an API key
    Login {
        /// Leave blank for the menu, or use sub:codex, sub:claude, sub:gemini or an API provider
        provider: Option<String>,
    },
    /// List providers and check your setup
    Providers {
        /// Emit provider status as JSON
        #[arg(long)]
        json: bool,
    },
    /// List model names for the active provider
    Models {
        /// Refresh the public list or specify codex or gemini for your account
        #[arg(long, num_args = 0..=1, default_missing_value = "public", value_name = "SOURCE")]
        refresh: Option<models::Refresh>,
        /// Browse the public catalog across all providers
        #[arg(long)]
        all: bool,
        /// Show every model for the active provider instead of the curated shortlist
        #[arg(long)]
        full: bool,
    },
    /// Update Airlock or check for a new version
    Update {
        /// Check without installing
        #[arg(long)]
        check: bool,
    },
    /// Measure cost and completion rates or replay a session
    Bench {
        /// Session to analyze or replay (defaults to the latest)
        #[arg(long, conflicts_with_all = ["events", "all"])]
        session: Option<String>,
        /// Replay an exported events.jsonl file instead of a stored session
        #[arg(long, conflicts_with = "all")]
        events: Option<PathBuf>,
        /// Analyze every stored session
        #[arg(long, conflicts_with_all = ["live", "compare_profiles"])]
        all: bool,
        /// Replay prompts in a workspace copy using your provider quota
        #[arg(long)]
        live: bool,
        /// Run a check after replay, such as "cargo test"
        #[arg(long)]
        check: Option<String>,
        /// Emit the report as JSON
        #[arg(long)]
        json: bool,
        /// provider[:model] for live replay and pricing lookup
        #[arg(long = "model")]
        bench_model: Option<String>,
        /// Choose a prompt profile (minimal or guided)
        #[arg(long)]
        prompt_profile: Option<String>,
        /// Set thinking mode (adaptive or off)
        #[arg(long)]
        thinking: Option<String>,
        /// Disable delegation to other agents
        #[arg(long)]
        no_subagents: bool,
        /// Keep the workspace copy and print its path
        #[arg(long)]
        keep_copy: bool,
        /// Replay the same task with both minimal and guided profiles
        #[arg(long)]
        compare_profiles: bool,
    },
    #[command(hide = true)]
    Run { prompt: String, #[arg(long)] session: Option<String>, #[arg(long, default_value = "25")] max_turns: usize },
    /// Resume an existing session interactively or send a prompt in it
    Resume {
        /// Session ID to resume (defaults to latest)
        session: Option<String>,
        /// Optional prompt to send headlessly; omit to open interactively
        prompt: Option<String>,
        #[arg(long, default_value = "25")]
        max_turns: usize,
    },
    /// Restore the workspace to a session's Git snapshot
    Rewind { turn: u64, #[arg(long)] session: Option<String> },
    /// Run an autonomous multi-round goal loop until complete or verified
    Goal {
        /// Objective to accomplish
        objective: String,
        /// Session to continue (defaults to active/new session)
        #[arg(long)]
        session: Option<String>,
        /// Maximum autonomous rounds
        #[arg(long, default_value_t = airlock::goal::DEFAULT_MAX_ROUNDS)]
        max_rounds: usize,
        /// Maximum model turns per round
        #[arg(long, default_value_t = airlock::goal::DEFAULT_TURNS_PER_ROUND)]
        turns_per_round: usize,
        /// Verification command that must exit 0 before completion
        #[arg(long)]
        check: Option<String>,
    },
    /// List sessions in the workspace
    Sessions {
        /// Emit session list as JSON
        #[arg(long)]
        json: bool,
    },
    /// Remove a stored provider credential or clear its active default
    Logout { provider: String },
    /// Allow local configuration in a directory and its children
    Trust {
        #[arg(default_value = ".")]
        path: PathBuf,
        /// List currently trusted directories
        #[arg(long)]
        list: bool,
    },
    /// Revoke trust for a workspace directory
    Untrust { #[arg(default_value = ".")] path: PathBuf },
    /// Check environment, sandboxing, credentials, and workspace health
    Doctor {
        /// Emit diagnostics as JSON
        #[arg(long)]
        json: bool,
    },
    /// Queue a note for a session's next turn
    Steer { note: String, #[arg(long)] session: Option<String>, #[arg(long)] socket: Option<PathBuf> },
    /// Run one prompt with an existing subscription login
    Bridge { cli: String, prompt: String, #[arg(long)] session: Option<String> },
    /// Internal: one-tool MCP server over stdio (for external MCP clients)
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

fn resolved_boundary(cli: &Cli) -> anyhow::Result<Boundary> {
    if cli.full_access {
        return Ok(Boundary::FullAccess);
    }
    if let Some(boundary) = cli.boundary {
        return Ok(boundary);
    }
    if let Some(raw) = std::env::var_os("AIRLOCK_BOUNDARY")
        .and_then(|v| v.into_string().ok())
        .filter(|v| !v.trim().is_empty())
    {
        return parse_boundary(raw.trim()).map_err(anyhow::Error::msg);
    }
    Ok(Boundary::Host)
}

const MAX_STDIN_PROMPT_BYTES: usize = 4 * 1024 * 1024;

#[cfg(unix)]
static CLI_SIGINT_SEEN: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

#[cfg(unix)]
extern "C" fn handle_cli_sigint(_: std::ffi::c_int) {
    CLI_SIGINT_SEEN.store(true, std::sync::atomic::Ordering::Release);
}

#[cfg(unix)]
pub(crate) struct CliCancelGuard {
    prev_handler: usize,
    stop: Option<std::sync::mpsc::Sender<()>>,
    handle: Option<std::thread::JoinHandle<()>>,
}

#[cfg(not(unix))]
pub(crate) struct CliCancelGuard;

impl CliCancelGuard {
    pub(crate) fn arm(cancel: &airlock::CancellationToken) -> Self {
        #[cfg(unix)]
        {
            use std::sync::atomic::Ordering;
            const SIGINT: std::ffi::c_int = 2;
            extern "C" {
                fn signal(sig: std::ffi::c_int, handler: usize) -> usize;
            }
            CLI_SIGINT_SEEN.store(false, Ordering::Release);
            let prev_handler =
                unsafe { signal(SIGINT, handle_cli_sigint as *const () as usize) };
            let (stop_tx, stop_rx) = std::sync::mpsc::channel();
            let cancel = cancel.clone();
            let handle = std::thread::spawn(move || loop {
                if CLI_SIGINT_SEEN.swap(false, Ordering::AcqRel) {
                    cancel.cancel();
                    // Restore previous handler so a second Ctrl+C aborts immediately.
                    unsafe {
                        signal(SIGINT, prev_handler);
                    }
                    break;
                }
                match stop_rx.recv_timeout(std::time::Duration::from_millis(50)) {
                    Ok(()) | Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                }
            });
            Self {
                prev_handler,
                stop: Some(stop_tx),
                handle: Some(handle),
            }
        }
        #[cfg(not(unix))]
        {
            let _ = cancel;
            Self
        }
    }
}

#[cfg(unix)]
impl Drop for CliCancelGuard {
    fn drop(&mut self) {
        const SIGINT: std::ffi::c_int = 2;
        extern "C" {
            fn signal(sig: std::ffi::c_int, handler: usize) -> usize;
        }
        unsafe {
            signal(SIGINT, self.prev_handler);
        }
        drop(self.stop.take());
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn read_bounded_stdin(stdin: &std::io::Stdin) -> anyhow::Result<String> {
    let mut buf = Vec::new();
    stdin
        .lock()
        .take((MAX_STDIN_PROMPT_BYTES + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|err| anyhow::anyhow!("could not read prompt from stdin: {err}"))?;
    if buf.len() > MAX_STDIN_PROMPT_BYTES {
        anyhow::bail!("piped prompt exceeds 4 MiB limit");
    }
    let text = String::from_utf8(buf)
        .map_err(|err| anyhow::anyhow!("stdin prompt is not valid UTF-8: {err}"))?;
    Ok(text.trim_end_matches(['\r', '\n']).to_owned())
}

fn find_in_path(binary: &str) -> Option<PathBuf> {
    let paths = std::env::var_os("PATH")?;
    std::env::split_paths(&paths)
        .map(|dir| dir.join(binary))
        .find(|p| p.is_file())
}

fn run_doctor(cli: &Cli, vault: &Vault, as_json: bool) -> anyhow::Result<()> {
    let git_version = std::process::Command::new("git")
        .arg("--version")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned());
    let bwrap_path = if cfg!(target_os = "linux") {
        find_in_path("bwrap")
    } else {
        None
    };
    let offline_shell_ready = cfg!(target_os = "linux") && bwrap_path.is_some();
    let active = vault.active_provider().ok().flatten();
    let providers = login::provider_summary(vault);
    let workspace = cli.root.canonicalize().ok().map(|root| {
        let trust = TrustState::load().ok();
        let trusted = trust.as_ref().is_some_and(|t| t.is_trusted(&root));
        serde_json::json!({
            "root": root,
            "trusted": trusted,
            "has_agents_md": root.join("AGENTS.md").exists(),
            "has_harness_toml": root.join(".harness.toml").exists(),
            "has_airlock_config": root.join(".airlock/config.toml").exists(),
        })
    });
    if as_json {
        let payload = serde_json::json!({
            "version": env!("CARGO_PKG_VERSION"),
            "os": std::env::consts::OS,
            "arch": std::env::consts::ARCH,
            "git": git_version,
            "host_offline_shell_ready": offline_shell_ready,
            "bwrap": bwrap_path,
            "vault_dir": Vault::default_dir(),
            "active_provider": active,
            "providers": providers,
            "workspace": workspace,
        });
        outln!("{}", serde_json::to_string_pretty(&payload)?);
        return Ok(());
    }
    outln!("Airlock {}", env!("CARGO_PKG_VERSION"));
    outln!("  platform   {}/{}", std::env::consts::OS, std::env::consts::ARCH);
    outln!(
        "  git        {}",
        git_version.as_deref().unwrap_or("missing (required for snapshots and git tools)")
    );
    if cfg!(target_os = "linux") {
        let bwrap = bwrap_path
            .as_ref()
            .map(|p| format!("ok ({})", p.display()))
            .unwrap_or_else(|| "missing (offline sh.run in host mode requires bwrap)".to_owned());
        outln!("  bwrap      {bwrap}");
    } else {
        outln!("  sandbox    offline sh.run requires Linux bwrap; use --full-access, --boundary external, or approved network commands");
    }
    outln!("  vault      {}", Vault::default_dir().display());
    outln!("  default    {}", active.as_deref().unwrap_or("(none)"));
    if let Some(ws) = &workspace {
        outln!(
            "  workspace  {} (trusted={})",
            ws["root"].as_str().unwrap_or(""),
            ws["trusted"].as_bool().unwrap_or(false)
        );
    } else {
        outln!("  workspace  unavailable ({})", cli.root.display());
    }
    Ok(())
}

fn root_path(cli: &Cli) -> anyhow::Result<PathBuf> {
    let root = cli.root.canonicalize()
        .map_err(|e| anyhow::anyhow!("workspace {}: {e}", cli.root.display()))?;
    if !root.is_dir() { anyhow::bail!("workspace {} is not a directory", root.display()); }
    Ok(root)
}

fn latest_session(root: &Path) -> TResult<Option<String>> {
    Ok(airlock::kv::list_sessions(root)?.into_iter().next())
}

fn requested_session(root: &Path, id: Option<&str>) -> anyhow::Result<String> {
    match id {
        Some(id) if id != "latest" => Ok(id.to_owned()),
        _ => latest_session(root)?.ok_or_else(|| anyhow::anyhow!("no sessions yet")),
    }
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

/// Parse a sub:provider[:model] spec without passing arbitrary flags to the CLI.
fn subscription_of_spec(spec: &str) -> Option<Vendor> {
    let mut parts = spec.strip_prefix("sub:")?.split(':');
    let cli = parts.next()?;
    if let Some(model) = parts.next() {
        if model.is_empty() || model.starts_with('-') || !model.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)) || parts.next().is_some() {
            return None;
        }
    }
    Vendor::from_id(cli)
}

fn any_api_configured(vault: &Vault) -> bool {
    provider::catalogue().iter().any(|p| provider_configured(vault, p.id))
}

// Installing a vendor CLI does not select an account or authorize billing.
fn subscription_for(providers: &[String]) -> Option<Vendor> {
    providers.first().and_then(|spec| subscription_of_spec(spec))
}

fn specs_configured(vault: &Vault, specs: &[String]) -> bool {
    if specs.is_empty() {
        any_api_configured(vault)
    } else {
        specs.iter().any(|sp| {
            if let Some(cli) = subscription_of_spec(sp) {
                cli.executable().is_some()
            } else {
                let pid = sp.split(':').next().unwrap_or("").trim();
                provider_configured(vault, pid)
            }
        })
    }
}

fn select_provider(vault: &Vault, providers: &mut Vec<String>, spec: &str) -> bool {
    let ready = if let Some(cli) = subscription_of_spec(spec) {
        if cli.executable().is_some() { true }
        else { eprintln!("{}", cli.install_hint()); false }
    } else if spec.starts_with("sub:") {
        eprintln!("Unknown subscription {spec:?}. Use /login to see the available subscriptions.");
        false
    } else {
        let id = spec.split(':').next().unwrap_or("");
        match provider::provider_info(id) {
            None => { eprintln!("Unknown provider {id:?}. See /providers."); false }
            Some(_) if provider_configured(vault, id) => true,
            Some(info) => {
                outln!("Enter an API key or set {}.", info.env_var);
                match login::connect(vault, id) {
                    Ok(()) => true,
                    Err(e) => { eprintln!("{e}"); false }
                }
            }
        }
    };
    if ready {
        providers.clear();
        providers.push(spec.to_owned());
        outln!("provider → {}", models::split(spec).0);
    }
    ready
}

fn ensure_provider_interactive(vault: &Vault, providers: &mut Vec<String>) -> bool {
    if specs_configured(vault, providers) { return true; }
    if let Some(spec) = providers.first().cloned() {
        return select_provider(vault, providers, &spec);
    }
    match login::choose(vault, "") {
        Ok(Some(choice)) => match login::connect(vault, &choice) {
            Ok(()) => { models::activate_login(providers, &choice); true }
            Err(e) => { eprintln!("{e}"); false }
        },
        Ok(None) => false,
        Err(e) => { eprintln!("Could not read provider: {e}"); false }
    }
}

/// Resolved run-wide configuration shared by one-shot, resume, and REPL turns.
#[derive(Clone)]
struct RunConfig {
    cancel: airlock::CancellationToken,
    idle_cache: Option<Arc<provider::IdleCache>>,
    hitl: String,
    deadline_ms: u64,
    boundary: Boundary,
    tier: Option<Tier>,
    effort: Option<airlock::ir::Effort>,
    stream: bool,
    speed: Speed,
    policy: PolicyConfig,
    profiles: airlock::profiles::Profiles,
    mcp_servers: std::collections::BTreeMap<String, airlock::mcp::McpServerConfig>,
}

const FULL_ACCESS_NOTICE: &str = "FULL ACCESS · unrestricted files and network, no workspace approvals · run limits still apply";

impl RunConfig {
    fn set_tier(&mut self, mode: &str) -> anyhow::Result<()> {
        self.tier = if mode == "auto" { None } else {
            Some(Tier::parse(mode).ok_or_else(|| anyhow::anyhow!("Use /tier auto, heavy, workhorse or bulk"))?)
        };
        Ok(())
    }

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

fn build_run_config(root: &Path, cli: &Cli, boundary: Boundary) -> anyhow::Result<RunConfig> {
    let trust = TrustState::load()?;
    let trusted = trust.is_trusted(root);
    let has_repo_config = root.join("AGENTS.md").exists() || root.join(".harness.toml").exists()
        || root.join(".airlock/config.toml").exists();
    if has_repo_config && !trusted {
        eprintln!("Workspace configuration skipped. Trust {} with airlock trust to load it.", root.display());
    }
    Ok(RunConfig {
        cancel: Default::default(),
        idle_cache: None,
        hitl: cli.hitl.clone(),
        deadline_ms: cli.deadline_secs.saturating_mul(1000),
        boundary,
        tier: cli.tier,
        effort: cli.effort.as_deref().and_then(airlock::ir::Effort::parse),
        stream: false,
        speed: cli.speed,
        policy: airlock::policy::load_policy(root, &trust)?,
        profiles: airlock::profiles::load_profiles_gated(root, trusted).map_err(anyhow::Error::msg)?,
        mcp_servers: airlock::mcp::load_mcp_servers(root, trusted).map_err(anyhow::Error::msg)?,
    })
}

#[allow(unreachable_code)] // cfg-gated daemon arms diverge on some platforms
fn run() -> anyhow::Result<()> {
    let mut cli = Cli::parse();
    let boundary = resolved_boundary(&cli)?;
    cli.boundary = Some(boundary);
    if cli.full_access {
        eprintln!("{FULL_ACCESS_NOTICE}");
    }
    let vault = Vault::new(Vault::default_dir());
    if cli.providers.is_empty() && matches!(cli.cmd,
        None | Some(Cmd::Repl | Cmd::Run { .. } | Cmd::Resume { .. } | Cmd::Models { .. } | Cmd::Goal { .. } | Cmd::Bench { .. })
    ) {
        cli.providers.extend(vault.active_provider()?);
    }
    match &cli.cmd {
        Some(Cmd::Update { check }) => {
            outln!("{}", airlock::update::run_update(*check)?);
            return Ok(());
        }
        Some(Cmd::Models { all, refresh, full }) => {
            if let Some(source) = refresh {
                eprintln!("{}", source.run()?);
                if let Some(vendor) = source.vendor() {
                    cli.providers = vec![format!("sub:{}", vendor.id())];
                }
            }
            models::print(&cli.providers, &vault, *all, *full);
            return Ok(());
        }
        Some(Cmd::Providers { json }) => {
            if *json {
                outln!("{}", serde_json::to_string_pretty(&login::provider_summary(&vault))?);
            } else {
                login::print(&vault);
            }
            return Ok(());
        }
        Some(Cmd::Login { provider }) => {
            if let Some(pid) = login::choose(&vault, provider.as_deref().unwrap_or(""))? {
                login::connect(&vault, &pid)?;
            }
            return Ok(());
        }
        Some(Cmd::Logout { provider: pid }) => {
            let target = login::alias(pid);
            if let Some(vendor) = subscription_of_spec(target) {
                anyhow::ensure!(models::split(target).1.is_empty(), "Specify the subscription provider only.");
                let was_active = vault.active_provider()?.as_deref() == Some(target);
                vault.forget_provider(target)?;
                models::remove_connected(&vault, target);
                if was_active {
                    outln!("Forgot {target} as the default. {} manages account sign-out.", vendor.binary());
                } else {
                    outln!("{target} was not set as default. {} manages account sign-out.", vendor.binary());
                }
                return Ok(());
            }
            let had_key = vault.has(target);
            let was_active = vault.active_provider()?.as_deref() == Some(target);
            vault.delete(target)?;
            vault.forget_provider(target)?;
            models::remove_connected(&vault, target);
            if had_key || was_active {
                outln!("removed {target} credential");
            } else {
                outln!("no stored credential or active default for {target}");
            }
            return Ok(());
        }
        Some(Cmd::Doctor { json }) => return run_doctor(&cli, &vault, *json),
        Some(Cmd::Trust { list: true, .. }) => {
            let state = TrustState::load().map_err(|e| anyhow::anyhow!(e))?;
            outln!("trusted paths:\n  {}", state.render());
            return Ok(());
        }
        _ => {}
    }

    let root = root_path(&cli)?;
    let cli_observer = || -> Option<airlock::session::TurnObserver> {
        cli.verbose.then(|| Arc::new(print_notice) as airlock::session::TurnObserver)
    };
    match &cli.cmd {
        Some(Cmd::Update { .. } | Cmd::Models { .. } | Cmd::Providers { .. } | Cmd::Login { .. } | Cmd::Logout { .. } | Cmd::Doctor { .. } | Cmd::Trust { list: true, .. }) => unreachable!(),
        Some(Cmd::Bench { .. }) => bench_cmd(&root, &cli, boundary, &vault),
        Some(Cmd::Sessions { json }) => {
            let sessions = airlock::kv::list_sessions(&root)?;
            if *json {
                outln!("{}", serde_json::to_string_pretty(&sessions)?);
            } else {
                for s in sessions { outln!("{s}"); }
            }
            Ok(())
        }
        Some(Cmd::Trust { path, list: false }) => {
            let target = if path == Path::new(".") {
                root.clone()
            } else if path.is_relative() {
                root.join(path)
            } else {
                path.clone()
            };
            let state = TrustState::trust(&target).map_err(|e| anyhow::anyhow!(e))?;
            outln!("trusted {} — repo-local AGENTS.md/.harness.toml will now be loaded\ntrusted paths:\n  {}",
                target.display(), state.render());
            Ok(())
        }
        Some(Cmd::Untrust { path }) => {
            let target = if path == Path::new(".") {
                root.clone()
            } else if path.is_relative() {
                root.join(path)
            } else {
                path.clone()
            };
            let state = TrustState::untrust(&target).map_err(|e| anyhow::anyhow!(e))?;
            outln!("untrusted {}\ntrusted paths:\n  {}", target.display(), state.render());
            Ok(())
        }
        Some(Cmd::Steer { note, session, socket }) => {
            if let Some(socket) = socket {
                #[cfg(unix)]
                {
                    let resolved;
                    let id = match session.as_deref() {
                        Some(s) => s,
                        None => {
                            resolved = latest_session(&root)?.unwrap_or_else(|| "cli".to_owned());
                            resolved.as_str()
                        }
                    };
                    let response = daemon::client_request(socket, &json!({"method":"steer","params":{"note":note,"session":id}}), |_| false)?;
                    if response["ok"] != true { anyhow::bail!("{}", response["error"]["message"]); }
                    outln!("Steering note queued for {id}.");
                    return Ok(());
                }
                #[cfg(not(unix))]
                { let _ = socket; anyhow::bail!("Unix sockets are unavailable on Windows"); }
            }
            let id = requested_session(&root, session.as_deref())?;
            let store = SessionStore::resume(&root, &id)?;
            store.steering().submit_text(note)?;
            outln!("Steering note queued for {id}.");
            Ok(())
        }
        Some(Cmd::Exec { code, session, daemon: sock }) => {
            let cfg = build_run_config(&root, &cli, boundary)?;
            if let Some(sock) = sock {
                #[cfg(not(unix))]
                {
                    let _ = sock;
                    anyhow::bail!("the socket daemon is Unix-only; on Windows airlock runs in-process (drop --daemon)");
                }
                #[cfg(unix)]
                {
                    ensure_daemon(&root, &cli.hitl, boundary, &cfg.policy, sock)?;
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
            let store = match session { Some(id) => SessionStore::open(&root, id)?, None => SessionStore::create(&root)? };
            let broker = Broker::new(root.clone(), airlock::approver_from_policy(&cli.hitl))
                .with_boundary(cfg.boundary).with_policy(cfg.policy.clone());
            let deadline = airlock::session::TurnClock::new(cfg.deadline_ms).deadline();
            let mut out = Sandbox::run_in_session(broker.without_background().with_deadline(deadline), &store, SandboxLimits::default(), code)?;
            apply_exec_meter(&mut out, 1, cfg.deadline_ms, airlock::context::DEFAULT_WINDOW);
            outln!("{}", serde_json::to_string_pretty(&airlock::session::render_ledger_value(&out))?);
            if out.error.is_some() { std::process::exit(2); }
            Ok(())
        }
        Some(Cmd::Run { prompt, session, max_turns }) => {
            let cfg = build_run_config(&root, &cli, boundary)?;
            let store = match session { Some(id) => SessionStore::open(&root, id)?, None => open_default_session(&root, cli.new_session)? };
            let _sig = CliCancelGuard::arm(&cfg.cancel);
            outln!("{}", run_turns_observed(&root, &cfg, store, prompt, &cli.providers, *max_turns, &vault, cli_observer())?);
            Ok(())
        }
        Some(Cmd::Resume { session, prompt, max_turns }) => {
            let cfg = build_run_config(&root, &cli, boundary)?;
            let id = requested_session(&root, session.as_deref())?;
            let store = SessionStore::resume(&root, &id)?;
            if let Some(prompt) = prompt {
                let _sig = CliCancelGuard::arm(&cfg.cancel);
                outln!("{}", run_turns_observed(&root, &cfg, store, prompt, &cli.providers, *max_turns, &vault, cli_observer())?);
                return Ok(());
            }
            let stdin = std::io::stdin();
            if stdin.is_terminal() {
                if std::io::stdout().is_terminal() {
                    return tui::run_session(&root, &cfg, &cli.providers, &vault, store);
                }
                return repl::run_session(&root, &cfg, &cli.providers, &vault, store);
            }
            let piped = read_bounded_stdin(&stdin)?;
            if !piped.trim().is_empty() {
                let _sig = CliCancelGuard::arm(&cfg.cancel);
                outln!("{}", run_turns_observed(&root, &cfg, store, piped.trim(), &cli.providers, *max_turns, &vault, cli_observer())?);
            } else {
                repl::print_transcript(&store);
            }
            Ok(())
        }
        Some(Cmd::Rewind { turn, session }) => {
            let id = requested_session(&root, session.as_deref())?;
            let store = SessionStore::resume(&root, &id)?;
            let tree = git_rewind(&root, &store, *turn).map_err(|e| anyhow::anyhow!(e))?;
            outln!("rewound session {id} to turn {turn} (tree {tree})");
            Ok(())
        }
        Some(Cmd::Goal { objective, session, max_rounds, turns_per_round, check }) => {
            anyhow::ensure!(*max_rounds >= 1, "--max-rounds must be at least 1");
            anyhow::ensure!(*turns_per_round >= 1, "--turns-per-round must be at least 1");
            let cfg = build_run_config(&root, &cli, boundary)?;
            let store = match session {
                Some(id) => SessionStore::open(&root, id)?,
                None => open_default_session(&root, cli.new_session)?,
            };
            let goal = airlock::goal::GoalConfig {
                objective: objective.clone(),
                max_rounds: *max_rounds,
                turns_per_round: *turns_per_round,
                check_cmd: check.clone(),
            };
            let observer: Option<airlock::session::TurnObserver> = Some(if cli.verbose {
                eprintln!("Session {}", store.id);
                Arc::new(print_notice)
            } else {
                Arc::new(|n| {
                    if matches!(n, airlock::session::TurnNotice::GoalProgress { .. }) {
                        print_notice(n);
                    }
                })
            });
            let _sig = CliCancelGuard::arm(&cfg.cancel);
            let summary = run_goal_with_approval(
                &root,
                &cfg,
                store,
                &goal,
                &cli.providers,
                &vault,
                observer,
                airlock::approver_from_policy(&cfg.hitl),
                None,
            )?;
            if !summary.last_reply.trim().is_empty() {
                outln!("{}", summary.last_reply);
            }
            eprintln!(
                "goal {} ({}/{} rounds): {}",
                summary.state, summary.rounds_used, summary.max_rounds, summary.reason
            );
            if summary.state != airlock::goal::GoalState::Completed {
                anyhow::bail!("goal {}: {}", summary.state, summary.reason);
            }
            Ok(())
        }
        Some(Cmd::Bridge { cli: which, prompt, session }) => {
            anyhow::ensure!(Vendor::from_id(which).is_some(), "Unknown subscription. See airlock providers.");
            let cfg = build_run_config(&root, &cli, boundary)?;
            let store = match session {
                Some(id) => SessionStore::open(&root, id)?,
                None => open_default_session(&root, cli.new_session)?,
            };
            let _sig = CliCancelGuard::arm(&cfg.cancel);
            outln!("{}", run_turns_observed(&root, &cfg, store, prompt, &[format!("sub:{which}")], MAX_TURNS, &vault, cli_observer())?);
            Ok(())
        }
        Some(Cmd::McpServe { session }) => {
            let cfg = build_run_config(&root, &cli, boundary)?;
            let store = match session { Some(id) => SessionStore::open(&root, id)?, None => SessionStore::create(&root)? };
            let approver = if cfg.hitl == "allow" { airlock::allow_approver() } else { airlock::deny_approver() };
            let broker = Broker::new(root, approver)
                .with_boundary(cfg.boundary)
                .with_policy(cfg.policy)
                .without_background();
            let deadline_ms = cfg.deadline_ms;
            airlock::mcp::serve_stdio(move |code| {
                let deadline = airlock::session::TurnClock::new(deadline_ms).deadline();
                Sandbox::run_in_session(broker.clone().with_deadline(deadline), &store, SandboxLimits::default(), code)
            })?;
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
            let cfg = build_run_config(&root, &cli, boundary)?;
            let sock = socket.clone().unwrap_or_else(airlock::default_socket_path);
            let state = DaemonState::new(root, cfg.boundary, cli.hitl.clone(), cfg.policy);
            daemon::serve(&sock, Arc::new(state))?;
            }
            Ok(())
        }
        Some(Cmd::Repl) => {
            let cfg = build_run_config(&root, &cli, boundary)?;
            repl::run(&root, &cfg, &cli.providers, &vault, cli.new_session)
        }
        None => {
            let stdin = std::io::stdin();
            if cli.prompt.is_none() && stdin.is_terminal() {
                let cfg = build_run_config(&root, &cli, boundary)?;
                if std::io::stdout().is_terminal() {
                    return tui::run(&root, &cfg, &cli.providers, &vault, cli.new_session);
                }
                return repl::run(&root, &cfg, &cli.providers, &vault, cli.new_session);
            }
            let piped = if !stdin.is_terminal() {
                read_bounded_stdin(&stdin)?
            } else {
                String::new()
            };
            let prompt = match (&cli.prompt, piped.as_str()) {
                (Some(p), "") => p.clone(),
                (Some(p), rest) => format!("{p}\n\n{rest}"),
                (None, rest) => rest.to_owned(),
            };
            if prompt.trim().is_empty() {
                anyhow::bail!("empty prompt. Pass a prompt as an argument or pipe one on stdin.");
            }
            let cfg = build_run_config(&root, &cli, boundary)?;
            let store = open_default_session(&root, cli.new_session)?;
            let observer: Option<airlock::session::TurnObserver> = if cli.verbose {
                eprintln!("Session {}", store.id);
                Some(Arc::new(print_notice))
            } else {
                None
            };
            let _sig = CliCancelGuard::arm(&cfg.cancel);
            let output = run_turns_observed(&root, &cfg, store, &prompt, &cli.providers, MAX_TURNS, &vault, observer)?;
            outln!("{output}");
            Ok(())
        }
    }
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

fn sanitize_notice(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == 0x1B {
            i += 1;
            if i >= bytes.len() { break; }
            match bytes[i] {
                b'[' => {
                    i += 1;
                    while i < bytes.len() {
                        let b = bytes[i];
                        i += 1;
                        if (0x40..=0x7E).contains(&b) { break; }
                    }
                }
                b']' | b'P' | b'^' | b'_' => {
                    i += 1;
                    while i < bytes.len() {
                        if bytes[i] == 0x07 { i += 1; break; }
                        if bytes[i] == 0x1B && bytes.get(i + 1) == Some(&b'\\') { i += 2; break; }
                        i += 1;
                    }
                }
                _ => { i += 1; }
            }
            continue;
        }
        let Some(c) = text[i..].chars().next() else { break };
        i += c.len_utf8();
        let bidi = matches!(c, '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}');
        if (!c.is_control() || c == '\n' || c == '\t') && !bidi {
            out.push(c);
        }
    }
    out
}

fn print_notice(n: &airlock::session::TurnNotice) {
    match n {
        airlock::session::TurnNotice::ResponseStarted | airlock::session::TurnNotice::TextDelta(_) | airlock::session::TurnNotice::Message(_) | airlock::session::TurnNotice::Meter(_) => {}
        airlock::session::TurnNotice::GoalProgress { status, .. } => {
            let status = sanitize_notice(status);
            eprintln!("  {} {}", paint("35", "◎ goal"), dim(&status));
        }
        airlock::session::TurnNotice::Exec { code, outcome } => {
            let clean_code = sanitize_notice(code);
            let preview: String = clean_code.lines().take(4).collect::<Vec<_>>().join("\n        ");
            let preview = if preview.chars().count() > 240 { format!("{}…", preview.chars().take(240).collect::<String>()) } else { preview };
            eprintln!("  {} {}", paint("36", "› exec"), dim(&preview.replace('\n', "\n        ")));
            for raw_line in &outcome.ledger {
                let line = sanitize_notice(raw_line);
                let colored = if line.starts_with("[DONE]") { paint("32", &line) }
                    else if line.starts_with("[ABORTED_ORPHAN]") { paint("33", &line) }
                    else if line.starts_with("[ERROR]") { paint("31", &line) }
                    else if let Some(plan) = line.strip_prefix("[PLAN]").map(str::trim_start) { paint("36", &format!("✦ {plan}")) }
                    else { line };
                eprintln!("    {colored}");
            }
            if !outcome.media.is_empty() {
                eprintln!("    {}", dim(&format!("[media ×{}]", outcome.media.len())));
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn run_turns_observed(root: &Path, cfg: &RunConfig, store: SessionStore, prompt: &str, providers: &[String], max_turns: usize, vault: &Vault, observer: Option<airlock::session::TurnObserver>) -> anyhow::Result<String> {
    run_turns_with_approval(root, cfg, store, prompt, providers, max_turns, vault, observer,
        airlock::approver_from_policy(&cfg.hitl), None)
}

fn chain_for_specs(
    providers: &[String],
    vault: &Vault,
    profiles: &airlock::profiles::Profiles,
    idle_cache: Option<Arc<provider::IdleCache>>,
) -> anyhow::Result<(provider::ProviderChain, Option<Vendor>)> {
    let subscription = subscription_for(providers);
    let chain = if let Some(vendor) = subscription {
        anyhow::ensure!(providers.len() <= 1, "Subscription sessions use one provider. Remove the extra --provider.");
        let model = providers.first().and_then(|s| models::subscription_model(s));
        provider::ProviderChain::subscription(airlock::bridge::Subscription::new(vendor, model))
            .with_profiles(profiles.clone())
    } else {
        chain_for(providers, vault, profiles).map_err(|e| anyhow::anyhow!(e))?
            .with_idle_cache(idle_cache)
    };
    Ok((chain, subscription))
}

#[allow(clippy::too_many_arguments)]
fn build_runner(root: &Path, cfg: &RunConfig, store: SessionStore, providers: &[String], max_turns: usize, vault: &Vault, approver: airlock::tools::Approver) -> anyhow::Result<Runner> {
    if let Some(level) = cfg.effort {
        models::effort(level.as_str(), providers, vault)?;
    }
    let (chain, subscription) = chain_for_specs(providers, vault, &cfg.profiles, cfg.idle_cache.clone())?;
    let broker = Broker::new(root.to_path_buf(), approver)
        .with_boundary(cfg.boundary).with_policy(cfg.policy.clone())
        .with_cancellation(cfg.cancel.clone());
    airlock::mcp::register_configured_servers(&broker, &cfg.mcp_servers, root);
    install_agent_runner(&broker, chain.fast_chain(), SandboxLimits::default(), store.kv());
    let profile = chain.primary_profile();
    let caps = chain.primary_caps();
    if cfg.speed != Speed::Standard && !caps.supports_speed {
        anyhow::bail!("the selected provider does not support --speed fast");
    }
    let routing = airlock::routing::RoutingPolicy::for_profile(
        profile.prompt_profile, profile.default_effort, caps.may_switch_effort(), cfg.tier, cfg.speed,
    );
    let subscription_effort = subscription.and_then(|vendor| {
        models::automatic_effort(&format!("sub:{}", vendor.id()), &profile, cfg.tier)
    });
    let steering = store.steering();
    Ok(Runner {
        root: root.to_path_buf(), store, broker, chain: chain.with_subscription_effort(subscription_effort),
        limits: SandboxLimits::default(), max_turns,
        deadline_ms: cfg.deadline_ms,
        ablation: airlock::profiles::Ablation {
            effort: cfg.effort,
            // A deliberate pin overrides a profile that disabled thinking.
            thinking_mode: cfg.effort.map(|_| airlock::ir::ThinkingMode::Adaptive),
            ..Default::default()
        },
        routing, steering, boundary: cfg.boundary, policy: cfg.policy.clone(),
    })
}

#[allow(clippy::too_many_arguments)]
fn run_turns_with_approval(root: &Path, cfg: &RunConfig, store: SessionStore, prompt: &str, providers: &[String], max_turns: usize, vault: &Vault, observer: Option<airlock::session::TurnObserver>, approver: airlock::tools::Approver,
    wait: Option<&dyn Fn(airlock::usage_limit::UsageLimit) -> bool>,
) -> anyhow::Result<String> {
    let runner = build_runner(root, cfg, store, providers, max_turns, vault, approver)?;
    runner.run_prompt_with_wait(prompt, observer, cfg.stream, wait).map_err(|e| anyhow::anyhow!(e))
}

#[allow(clippy::too_many_arguments)]
fn run_goal_with_approval(root: &Path, cfg: &RunConfig, store: SessionStore, goal: &airlock::goal::GoalConfig, providers: &[String], vault: &Vault, observer: Option<airlock::session::TurnObserver>, approver: airlock::tools::Approver,
    wait: Option<&dyn Fn(airlock::usage_limit::UsageLimit) -> bool>,
) -> anyhow::Result<airlock::goal::GoalSummary> {
    let runner = build_runner(root, cfg, store, providers, goal.turns_per_round, vault, approver)?;
    airlock::goal::run_goal(&runner, goal, observer.as_ref(), cfg.stream, wait)
        .map_err(anyhow::Error::msg)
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
            let ids = specs.iter().map(|spec| models::split(spec).0).collect::<Vec<_>>();
            let message = if ids.is_empty() {
                "Choose a subscription or API key with airlock login.".to_owned()
            } else {
                format!("No API key for {}. Run airlock login.", ids.join(", "))
            };
            airlock::error::ToolError::new(e.code, message)
        } else { e }
    })
}

fn bench_cmd(root: &Path, cli: &Cli, boundary: Boundary, vault: &Vault) -> anyhow::Result<()> {
    use airlock::bench::{aggregate, analyze_events, parse_events_file, replay, ReplayOpts};
    use airlock::profiles::{Ablation, PromptProfile};
    let (session_opt, events_opt, all, live, check, as_json, bench_model,
         prompt_profile, thinking_s, no_subagents, keep_copy, compare) = match &cli.cmd {
        Some(Cmd::Bench { session, events, all, live, check, json, bench_model,
                          prompt_profile, thinking, no_subagents, keep_copy, compare_profiles }) =>
            (session.clone(), events.clone(), *all, *live, check.clone(), *json, bench_model.clone(),
             prompt_profile.clone(), thinking.clone(), *no_subagents, *keep_copy, *compare_profiles),
        _ => unreachable!(),
    };
    let cfg = build_run_config(root, cli, boundary)?;
    let live = live || compare;
    if compare && prompt_profile.is_some() { anyhow::bail!("--compare-profiles chooses both prompt profiles; omit --prompt-profile"); }
    if !live && (prompt_profile.is_some() || cfg.effort.is_some() || thinking_s.is_some() || no_subagents || keep_copy) {
        anyhow::bail!("profile overrides and --keep-copy require --live or --compare-profiles");
    }
    // Single-variable ablation flags.
    let mut ablation = Ablation::default();
    if let Some(v) = &prompt_profile {
        ablation.prompt_profile = Some(PromptProfile::parse(v)
            .ok_or_else(|| anyhow::anyhow!("--prompt-profile {v:?}: expected minimal|guided"))?);
    }
    ablation.effort = cfg.effort;
    if let Some(v) = &thinking_s {
        ablation.thinking_mode = Some(airlock::ir::ThinkingMode::parse(v)
            .ok_or_else(|| anyhow::anyhow!("--thinking {v:?}: expected adaptive|off"))?);
    }
    if no_subagents { ablation.allow_subagents = Some(false); }

    let profiles = cfg.profiles.clone();
    // pricing + profile description from the requested (or active) model
    let pricing_spec = bench_model.as_deref().or_else(|| cli.providers.first().map(String::as_str));
    let (pricing, profile_desc) = match pricing_spec {
        Some(spec) => {
            let (provider_id, requested) = models::split(spec);
            let model = if requested.is_empty() {
                provider::provider_info(provider_id).map(|i| i.default_model.to_string()).unwrap_or_else(|| provider_id.into())
            } else { requested.to_string() };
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
            let events = SessionStore::history(root, &id)?;
            gathered.push((id, events));
        }
        if gathered.is_empty() { anyhow::bail!("no sessions found under {}", root.join(".airlock/sessions").display()); }
    } else {
        let id = requested_session(root, session_opt.as_deref())?;
        let events = SessionStore::history(root, &id)?;
        gathered.push((id, events));
    }

    if live {
        let (sid, events) = gathered.into_iter().next().expect("one session");
        let specs: Vec<String> = bench_model.into_iter().collect();
        let specs = if specs.is_empty() { &cli.providers } else { &specs };
        let (seed_chain, _) = chain_for_specs(specs, vault, &profiles, None)?;
        let seed_profile = seed_chain.primary_profile();
        let seed_caps = seed_chain.primary_caps();
        if cfg.speed != Speed::Standard && !seed_caps.supports_speed {
            anyhow::bail!("the selected provider does not support --speed fast");
        }
        let routing = airlock::routing::RoutingPolicy::for_profile(
            seed_profile.prompt_profile, seed_profile.default_effort, seed_caps.may_switch_effort(), cfg.tier, cfg.speed,
        );
        let factory = || chain_for_specs(specs, vault, &profiles, None)
            .map(|(chain, _)| chain)
            .map_err(|e| airlock::ToolError::new("provider", e.to_string()));
        let opts = ReplayOpts { ablation: ablation.clone(),
            deadline_ms: cfg.deadline_ms, max_turns: MAX_TURNS,
            check: check.clone(), pricing, routing,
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

#[allow(dead_code)]
fn run_turns(root: &Path, cfg: &RunConfig, store: SessionStore, prompt: &str, providers: &[String], max_turns: usize, vault: &Vault) -> anyhow::Result<String> {
    run_turns_observed(root, cfg, store, prompt, providers, max_turns, vault, None)
}

#[cfg(unix)]
fn ensure_daemon(root: &Path, hitl: &str, boundary: Boundary, policy: &PolicyConfig, socket: &Path) -> anyhow::Result<()> {
    use std::io::{Read as _, Seek as _};
    use std::os::unix::net::UnixStream;
    use std::time::{Duration, Instant};

    let expected_policy = daemon::policy_digest(policy);
    let health = || -> anyhow::Result<()> {
        let response = daemon::client_request(socket, &json!({"method":"health"}), |_| false)?;
        let info = &response["result"];
        let stale_policy = info["policy_hash"].as_str().is_some_and(|h| h != expected_policy);
        if info["root"] != root.to_string_lossy().as_ref() || info["hitl"] != hitl || info["boundary"] != boundary.as_str() || stale_policy {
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
    let mut child = airlock::security::child_command(std::env::current_exe()?)
        .env_remove("AIRLOCK_BOUNDARY")
        .arg("__daemon").arg("--socket").arg(socket).arg("--root").arg(root)
        .args(["--hitl", hitl]).args(boundary.child_args())
        .stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null())
        .stderr(stderr.try_clone()?)
        .spawn()?;
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        if UnixStream::connect(socket).is_ok() { return health(); }
        if let Some(status) = child.try_wait()? {
            // If another client won the startup race, attach to that daemon instead of failing.
            if UnixStream::connect(socket).is_ok() {
                return health();
            }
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
        let cli = super::Cli::try_parse_from(["airlock", "goal", "--max-rounds", "4", "--check", "cargo test", "ship it"]).unwrap();
        assert!(matches!(cli.cmd, Some(super::Cmd::Goal { max_rounds: 4, check: Some(_), .. })));
        let cli = super::Cli::try_parse_from(["airlock", "resume", "s1", "hi", "--verbose", "--new"]).unwrap();
        assert!(cli.verbose && cli.new_session && matches!(cli.cmd, Some(super::Cmd::Resume { session: Some(_), prompt: Some(_), .. })));
        let cli = super::Cli::try_parse_from(["airlock", "resume", "s1"]).unwrap();
        assert!(matches!(cli.cmd, Some(super::Cmd::Resume { session: Some(ref s), prompt: None, .. }) if s == "s1"));
        let cli = super::Cli::try_parse_from(["airlock", "resume"]).unwrap();
        assert!(matches!(cli.cmd, Some(super::Cmd::Resume { session: None, prompt: None, .. })));
        let cli = super::Cli::try_parse_from(["airlock", "doctor", "--json"]).unwrap();
        assert!(matches!(cli.cmd, Some(super::Cmd::Doctor { json: true })));
        let cli = super::Cli::try_parse_from(["airlock", "untrust", "."]).unwrap();
        assert!(matches!(cli.cmd, Some(super::Cmd::Untrust { .. })));
        let cli = super::Cli::try_parse_from(["airlock", "--full-access", "hello"]).unwrap();
        assert_eq!(super::resolved_boundary(&cli).unwrap(), super::Boundary::FullAccess);
        // no args = interactive
        let cli = super::Cli::try_parse_from(["airlock"]).unwrap();
        assert!(cli.prompt.is_none() && cli.cmd.is_none());
    }

    #[test]
    fn sanitize_notice_strips_ansi_and_bidi() {
        let dirty = "ok\x1b[31mred\x1b[0m\u{202E}bidi\x1b]0;title\x07\tkept";
        assert_eq!(super::sanitize_notice(dirty), "okredbidi\tkept");
        super::print_notice(&airlock::session::TurnNotice::Exec {
            code: "text(1)".into(),
            outcome: Box::new(airlock::sandbox::SandboxOutcome {
                texts: vec![],
                media: vec![],
                plan: None,
                done: vec![],
                calls: vec![],
                aborted_orphans: vec![],
                handoff: None,
                error: None,
                ledger: vec!["[PLAN]".into(), "[DONE] fs.read".into()],
                elapsed_ms: 1,
                command_failure: None,
                status_line: None,
            }),
        });
    }
}
