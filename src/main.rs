use clap::{Parser, Subcommand};
#[cfg(unix)]
use airlock::daemon::{self, DaemonState};
use airlock::error::TResult;
use airlock::kv::SessionStore;
use airlock::provider::{self, Vault};
use airlock::sandbox::{Sandbox, SandboxLimits};
use airlock::session::{git_rewind, install_agent_runner, Runner};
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
    #[command(hide = true)]
    CopilotLogin,
    #[command(hide = true)]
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

fn print_providers(vault: &Vault) {
    for p in provider::catalogue() {
        let have = vault.has(p.id) || std::env::var(p.env_var).is_ok();
        println!("{:12} {:16} model={:26} fast={:24} key={} env={}",
            p.id, format!("{:?}", p.kind), p.default_model, p.fast_model,
            if have { "yes" } else { "no" }, p.env_var);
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
                    if !sock.exists() { spawn_daemon(&root, &cli.hitl, sock); }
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
            let store = match session { Some(id) => SessionStore::open(&root, id)?, None => SessionStore::create(&root)? };
            let broker = Broker::new(root.clone(), airlock::approver_from_policy(&cli.hitl));
            let out = Sandbox::new(broker, store.kv(), SandboxLimits::default()).run(code);
            println!("{}", serde_json::to_string_pretty(&airlock::session::render_ledger_value(&out))?);
            if out.error.is_some() { std::process::exit(2); }
            Ok(())
        }
        Some(Cmd::Run { prompt, providers, session, max_turns }) => {
            let store = match session { Some(id) => SessionStore::open(&root, id)?, None => open_default_session(&root, cli.new_session)? };
            println!("{}", run_turns(&root, &cli.hitl, store, prompt, providers, *max_turns, &vault)?);
            Ok(())
        }
        Some(Cmd::Resume { session, prompt, providers, max_turns }) => {
            let id = if session == "latest" { latest_session(&root).ok_or_else(|| anyhow::anyhow!("no sessions yet"))? } else { session.clone() };
            let store = SessionStore::open(&root, &id)?;
            println!("{}", run_turns(&root, &cli.hitl, store, prompt, providers, *max_turns, &vault)?);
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
            let cfg = provider::write_bridge_mcp_config(&dir, &exe.to_string_lossy(), &root)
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
            let state = Arc::new(DaemonState {
                broker: Broker::new(root.clone(), approver),
                kvs: Mutex::new(HashMap::new()),
                limits: SandboxLimits::default(),
                root: root.clone(),
            });
            let sock = socket.clone().unwrap_or_else(airlock::default_socket_path);
            daemon::serve(&sock, state).map_err(|e| anyhow::anyhow!(e))?;
            }
            Ok(())
        }
        None => {
            match &cli.prompt {
                Some(prompt) => {
                    let store = open_default_session(&root, cli.new_session)?;
                    eprintln!("session: {}", store.id);
                    let obs: airlock::session::TurnObserver = Arc::new(print_notice);
                    let spinner = Spinner::start("thinking");
                    let out = run_turns_observed(&root, &cli.hitl, store, prompt, &cli.providers, MAX_TURNS, &vault, Some(obs));
                    spinner.stop();
                    println!("{}", out?);
                    Ok(())
                }
                None => repl(&root, &cli.hitl, &cli.providers, &vault, cli.new_session),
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

fn repl(root: &Path, hitl: &str, providers_in: &[String], vault: &Vault, fresh: bool) -> anyhow::Result<()> {
    let mut store = open_default_session(root, fresh)?;
    let mut providers: Vec<String> = providers_in.to_vec();
    // history file for ↑ recall, Claude-Code style
    let hist_dir = Vault::default_dir();
    let _ = std::fs::create_dir_all(&hist_dir);
    let hist_path = hist_dir.join("history");
    let mut rl = rustyline::Editor::<(), rustyline::history::FileHistory>::new().map_err(|e| anyhow::anyhow!("terminal init: {e}"))?;
    let _ = rl.load_history(&hist_path);

    println!("{}", bold("🔒 airlock"));
    println!("  {}", dim(&format!("session {} · workspace {}", store.id, root.display())));
    println!("  {}", dim("ask for anything — edits are snapshotted, /rewind undoes them. /help lists commands."));
    if providers.is_empty() {
        let any = provider::catalogue().iter().any(|p| vault.has(p.id) || std::env::var(p.env_var).is_ok());
        if !any {
            println!("  {}", paint("33", "no provider configured yet — run /login anthropic (or set ANTHROPIC_API_KEY), then just ask."));
        }
    }
    println!();

    let prompt_str = format!("{} ", paint("1;36", "❯"));
    loop {
        let mut input = String::new();
        // backslash continuation for multi-line prompts
        loop {
            let line = match rl.readline(&prompt_str) {
                Ok(l) => l,
                Err(rustyline::error::ReadlineError::Interrupted) => { println!("{}", dim("cancelled — Ctrl-D or /quit to exit")); input.clear(); break; }
                Err(rustyline::error::ReadlineError::Eof) => { println!("\nbye 👋"); let _ = rl.save_history(&hist_path); return Ok(()); }
                Err(e) => { eprintln!("input error: {e}"); let _ = rl.save_history(&hist_path); return Ok(()); }
            };
            let cont = line.ends_with('\\') && !line.ends_with("\\\\");
            if !input.is_empty() { input.push('\n'); }
            input.push_str(if cont { &line[..line.len() - 1] } else { &line });
            if !cont { break; }
        }
        let input = input.trim().to_string();
        if input.is_empty() { continue; }
        let _ = rl.add_history_entry(&input);

        if let Some(rest) = input.strip_prefix('/') {
            let mut parts = rest.splitn(2, ' ');
            let cmd = parts.next().unwrap_or("");
            let arg = parts.next().unwrap_or("").trim();
            match cmd {
                "help" | "?" => println!("{}\n  /new · /sessions · /resume <id> · /rewind <turn> · /status · /diff\n  /providers · /model [provider[:model]] · /login <provider> · /update · /exec <code> · /clear · /quit\n  tip: end a line with \\ to continue on the next line.", bold("commands:")),
                "quit" | "exit" | "q" => { println!("bye 👋"); let _ = rl.save_history(&hist_path); return Ok(()); }
                "clear" => { if use_color() { print!("\x1b[2J\x1b[H"); } }
                "new" => { store = SessionStore::create(root)?; println!("new session: {}", store.id); }
                "sessions" => { let v = airlock::kv::list_sessions(root); if v.is_empty() { println!("(none)"); } for s in v { println!("  {s}"); } }
                "resume" => match SessionStore::open(root, arg) { Ok(s) => { println!("resumed {}", s.id); store = s; } Err(e) => println!("resume failed: {e}") },
                "providers" => print_providers(vault),
                "model" => {
                    if arg.is_empty() {
                        if providers.is_empty() { println!("provider: auto-detect (first configured)"); }
                        else { println!("provider: {}", providers.join(", ")); }
                    } else { providers = vec![arg.to_string()]; println!("provider → {arg}"); }
                }
                "status" => print_git(root, false),
                "diff" => print_git(root, true),
                "rewind" => match arg.parse::<u64>() {
                    Ok(t) => match git_rewind(root, &store, t) { Ok(tree) => println!("rewound to turn {t} (tree {tree})"), Err(e) => println!("rewind failed: {e}") },
                    Err(_) => println!("usage: /rewind <turn>  (turns are snapshotted before each mutating step)"),
                },
                "login" => {
                    if arg.is_empty() { println!("usage: /login <provider>   (see /providers)"); }
                    else {
                        eprint!("API key: ");
                        let _ = std::io::stderr().flush();
                        let mut k = String::new();
                        let _ = std::io::stdin().read_line(&mut k);
                        let _ = login(vault, arg, Some(k.trim().to_string()));
                    }
                }
                "update" => match airlock::update::run_update(false) { Ok(m) => println!("{m}"), Err(e) => eprintln!("update failed: {e}") },
                "exec" => {
                    let broker = Broker::new(root.to_path_buf(), airlock::approver_from_policy(hitl));
                    let out = Sandbox::new(broker, store.kv(), SandboxLimits::default()).run(arg);
                    for line in &out.ledger { eprintln!("  {line}"); }
                    for t in &out.texts { println!("{t}"); }
                    if let Some(e) = &out.error { eprintln!("  {}", paint("31", e)); }
                }
                _ => println!("unknown command /{cmd} — try /help"),
            }
            continue;
        }

        let before = git_porcelain(root);
        let obs: airlock::session::TurnObserver = Arc::new(print_notice);
        let spinner = Spinner::start("thinking");
        let result = run_turns_observed(root, hitl, store.clone(), &input, &providers, MAX_TURNS, vault, Some(obs));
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

#[allow(clippy::too_many_arguments)]
fn run_turns_observed(root: &Path, hitl: &str, store: SessionStore, prompt: &str, providers: &[String], max_turns: usize, vault: &Vault, observer: Option<airlock::session::TurnObserver>) -> anyhow::Result<String> {
    let chain = chain_for(providers, vault).map_err(|e| anyhow::anyhow!(e))?;
    let broker = Broker::new(root.to_path_buf(), airlock::approver_from_policy(hitl));
    install_agent_runner(&broker, chain.fast_chain(), SandboxLimits::default(), root.to_path_buf(), store.kv());
    let runner = Runner {
        root: root.to_path_buf(), store, broker, chain,
        limits: SandboxLimits::default(), max_turns,
    };
    runner.run_prompt_observed(prompt, observer).map_err(|e| anyhow::anyhow!(e))
}

fn chain_for(providers: &[String], vault: &Vault) -> TResult<provider::ProviderChain> {
    let specs: Vec<String> = if providers.is_empty() {
        let mut found = None;
        for cand in ["anthropic", "openai", "openrouter", "gemini", "grok", "glm", "minimax", "copilot"] {
            if let Some(info) = provider::provider_info(cand) {
                if vault.has(cand) || std::env::var(info.env_var).is_ok() { found = Some(cand.to_string()); break; }
            }
        }
        match found { Some(c) => vec![c], None => vec!["anthropic".into()] }
    } else { providers.to_vec() };
    airlock::build_chain(&specs, vault).map_err(|e| {
        airlock::error::ToolError::new(e.code.clone(), format!("{} — quick fix: run `airlock login anthropic` (or set ANTHROPIC_API_KEY), then try again", e.message))
    })
}

fn run_turns(root: &Path, hitl: &str, store: SessionStore, prompt: &str, providers: &[String], max_turns: usize, vault: &Vault) -> anyhow::Result<String> {
    run_turns_observed(root, hitl, store, prompt, providers, max_turns, vault, None)
}

#[cfg(unix)]
fn spawn_daemon(root: &Path, hitl: &str, sock: &Path) {
    let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("airlock"));
    let _ = std::process::Command::new(exe)
        .args(["__daemon", "--socket", &sock.to_string_lossy(), "--root", &root.to_string_lossy(), "--hitl", hitl])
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
}
