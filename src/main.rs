use clap::{Parser, Subcommand};
use airlock::daemon;
use airlock::error::TResult;
use airlock::kv::SessionStore;
use airlock::provider::{self, Vault};
use airlock::sandbox::{Sandbox, SandboxLimits};
use airlock::session::{git_rewind, install_agent_runner, Runner};
use airlock::tools::Broker;
use serde_json::json;
use std::path::{Path, PathBuf};

#[derive(Parser)]
#[command(name = "airlock", version, about = "airlock: Code-Mode AI agent harness — one exec tool, zero ambient authority")]
struct Cli {
    /// Workspace root
    #[arg(long, global = true, default_value = ".")]
    root: PathBuf,
    /// HITL policy: prompt (default) | allow | deny
    #[arg(long, global = true, env = "AIRLOCK_HITL", default_value = "prompt")]
    hitl: String,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run a prompt through the provider -> exec(sandbox) loop
    Run {
        prompt: String,
        /// provider[:model] — repeatable chain with 429 failover
        #[arg(long = "provider")]
        providers: Vec<String>,
        #[arg(long)]
        fast: Vec<String>,
        #[arg(long)]
        session: Option<String>,
        #[arg(long, default_value = "25")]
        max_turns: usize,
    },
    /// Resume a session with a new prompt
    Resume {
        session: String,
        prompt: String,
        #[arg(long = "provider")]
        providers: Vec<String>,
        #[arg(long, default_value = "25")]
        max_turns: usize,
    },
    /// Run raw sandbox code (no LLM) — useful for testing/scripts
    Exec {
        code: String,
        #[arg(long)]
        session: Option<String>,
        /// route through airlockd socket if set
        #[arg(long)]
        daemon: Option<PathBuf>,
    },
    /// Store a provider credential (keychain, AES-256-GCM fallback)
    Login {
        provider: String,
        #[arg(long)]
        api_key: Option<String>,
    },
    /// GitHub Copilot OAuth device flow login
    CopilotLogin,
    Logout { provider: String },
    /// List providers and auth lanes
    Providers,
    /// List sessions
    Sessions,
    /// Rewind workspace to a turn snapshot (git write-tree)
    Rewind {
        turn: u64,
        #[arg(long)]
        session: Option<String>,
    },
    /// Serve the single exec tool as a local MCP server (CLI Bridge core)
    McpServe {
        #[arg(long)]
        session: Option<String>,
    },
    /// Run a subscription CLI (claude|codex|opencode) through the bridge
    Bridge {
        cli: String,
        prompt: String,
        #[arg(long)]
        session: Option<String>,
    },
}

fn root_path(cli: &Cli) -> PathBuf {
    std::fs::canonicalize(&cli.root).unwrap_or_else(|_| cli.root.clone())
}

fn make_broker(root: &Path, hitl: &str) -> Broker {
    Broker::new(root.to_path_buf(), airlock::approver_from_policy(hitl))
}

fn chain_for(providers: &[String], vault: &Vault) -> TResult<provider::ProviderChain> {
    let specs: Vec<String> = if providers.is_empty() {
        // default: env picks or anthropic
        for cand in ["anthropic", "openai", "openrouter", "gemini", "grok", "glm", "minimax", "copilot"] {
            if let Some(info) = provider::provider_info(cand) {
                if vault.has(cand) || std::env::var(info.env_var).is_ok() { return airlock::build_chain(&[cand.into()], vault); }
            }
        }
        vec!["anthropic".into()]
    } else { providers.to_vec() };
    airlock::build_chain(&specs, vault)
}

fn main() {
    if let Err(e) = run() {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

fn run() -> anyhow::Result<()> {
    let cli = Cli::parse();
    let root = root_path(&cli);
    let vault = Vault::new(Vault::default_dir());
    match &cli.cmd {
        Cmd::Providers => {
            println!("lane 1 (API key) / lane 2 (OAuth device) / lane 3 (subscription CLI bridge)\n");
            for p in provider::catalogue() {
                let have = vault.has(p.id) || std::env::var(p.env_var).is_ok();
                println!("{:12} {:16} model={:26} fast={:24} key={} env={}",
                    p.id, format!("{:?}", p.kind), p.default_model, p.fast_model,
                    if have { "yes" } else { "no" }, p.env_var);
            }
            println!("\nclis: claude, codex, opencode (via `airlock bridge <cli> \"...\"`)");
        }
        Cmd::Sessions => {
            for s in airlock::kv::list_sessions(&root) { println!("{s}"); }
        }
        Cmd::Login { provider: pid, api_key } => {
            let info = provider::provider_info(pid)
                .ok_or_else(|| anyhow::anyhow!("unknown provider {pid}"))?;
            let key = match api_key {
                Some(k) => k.clone(),
                None => {
                    if let Ok(k) = std::env::var(info.env_var) { k } else {
                        eprint!("API key for {pid}: ");
                        let mut s = String::new();
                        std::io::stdin().read_line(&mut s)?;
                        s.trim().to_string()
                    }
                }
            };
            if key.is_empty() { anyhow::bail!("empty API key"); }
            let backend = vault.store(pid, &key).map_err(|e| anyhow::anyhow!(e))?;
            println!("stored {pid} credential via {backend}");
        }
        Cmd::CopilotLogin => {
            let form = provider::ReqwestForm;
            let flow = provider::DeviceFlow::github_copilot(&form);
            let dc = flow.start().map_err(|e| anyhow::anyhow!(e))?;
            println!("Open {} and enter code: {}", dc.verification_uri, dc.user_code);
            let token = flow.wait_for_token(&dc, &|s| std::thread::sleep(std::time::Duration::from_secs(s)))
                .map_err(|e| anyhow::anyhow!(e))?;
            vault.store("copilot", &token).map_err(|e| anyhow::anyhow!(e))?;
            println!("copilot token stored");
        }
        Cmd::Logout { provider: pid } => {
            vault.delete(pid).map_err(|e| anyhow::anyhow!(e))?;
            println!("removed {pid} credential");
        }
        Cmd::Exec { code, session, daemon: sock } => {
            if let Some(sock) = sock {
                // auto-spawn if needed
                if !sock.exists() { spawn_daemon(&root, &cli.hitl, sock); }
                let resp = daemon::client_request(sock, &json!({"method":"exec","params":{"code":code,"session":session.clone().unwrap_or_else(|| "cli".into())}}),
                    |hitl| {
                        eprintln!("[HITL via daemon] {} — {}", hitl["tool"], hitl["reason"]);
                        let mut s = String::new();
                        let _ = std::io::stdin().read_line(&mut s);
                        matches!(s.trim().to_lowercase().as_str(), "y" | "yes")
                    }).map_err(|e| anyhow::anyhow!(e))?;
                println!("{}", resp);
                return Ok(());
            }
            let store = match session {
                Some(id) => SessionStore::open(&root, id)?,
                None => SessionStore::create(&root)?,
            };
            let broker = make_broker(&root, &cli.hitl);
            let out = Sandbox::new(broker, store.kv(), SandboxLimits::default()).run(code);
            println!("{}", serde_json::to_string_pretty(&airlock::session::render_ledger_value(&out))?);
            if out.error.is_some() { std::process::exit(2); }
        }
        Cmd::Run { prompt, providers, fast: _fast, session, max_turns } => {
            let store = match session { Some(id) => SessionStore::open(&root, id)?, None => SessionStore::create(&root)? };
            eprintln!("session: {}", store.id);
            let out = run_turns(&root, &cli.hitl, store, prompt, providers, *max_turns, &vault)?;
            println!("{out}");
        }
        Cmd::Resume { session, prompt, providers, max_turns } => {
            if session == "latest" {
                let mut all = airlock::kv::list_sessions(&root);
                all.sort();
                let id = all.last().cloned().ok_or_else(|| anyhow::anyhow!("no sessions"))?;
                return run_resume(&root, &cli.hitl, &id, prompt, providers, *max_turns, &vault);
            }
            run_resume(&root, &cli.hitl, session, prompt, providers, *max_turns, &vault)?;
        }
        Cmd::Rewind { turn, session } => {
            let id = session.clone().or_else(|| {
                let mut all = airlock::kv::list_sessions(&root);
                all.sort();
                all.last().cloned()
            }).ok_or_else(|| anyhow::anyhow!("no session"))?;
            let store = SessionStore::open(&root, &id)?;
            let tree = git_rewind(&root, &store, *turn).map_err(|e| anyhow::anyhow!(e))?;
            println!("rewound session {id} to turn {turn} (tree {tree})");
        }
        Cmd::McpServe { session } => {
            let store = match session { Some(id) => SessionStore::open(&root, id)?, None => SessionStore::create(&root)? };
            let root2 = root.clone();
            airlock::mcp::serve_stdio(move || {
                let broker = Broker::new(root2.clone(), airlock::cli_approver());
                (broker, store.kv(), SandboxLimits::default())
            })?;
        }
        Cmd::Bridge { cli: which, prompt, session } => {
            let _ = session;
            let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("airlock"));
            let airlockd = exe.with_file_name("airlockd");
            let dir = root.join(".airlock");
            let cfg = provider::write_bridge_mcp_config(&dir, &airlockd.to_string_lossy(), &root)
                .map_err(|e| anyhow::anyhow!(e))?;
            let (prog, args) = provider::bridge_command(which, &cfg, prompt, &airlockd.to_string_lossy(), &root)
                .map_err(|e| anyhow::anyhow!(e))?;
            eprintln!("bridge: {prog} {}", args.join(" "));
            let out = provider::run_bridge(&prog, &args).map_err(|e| anyhow::anyhow!(e))?;
            println!("{out}");
        }
    }
    Ok(())
}

fn run_resume(root: &Path, hitl: &str, id: &str, prompt: &str, providers: &[String], max_turns: usize, vault: &Vault) -> anyhow::Result<()> {
    let store = SessionStore::open(root, id)?;
    let out = run_turns(root, hitl, store, prompt, providers, max_turns, vault)?;
    println!("{out}");
    Ok(())
}

fn run_turns(root: &Path, hitl: &str, store: SessionStore, prompt: &str, providers: &[String], max_turns: usize, vault: &Vault) -> anyhow::Result<String> {
    let chain = chain_for(providers, vault).map_err(|e| anyhow::anyhow!(e))?;
    let broker = make_broker(root, hitl);
    install_agent_runner(&broker, chain.fast_chain(), SandboxLimits::default(), root.to_path_buf(), store.kv());
    let runner = Runner {
        root: root.to_path_buf(), store, broker, chain,
        limits: SandboxLimits::default(), max_turns,
    };
    runner.run_prompt(prompt).map_err(|e| anyhow::anyhow!(e))
}

fn spawn_daemon(root: &Path, hitl: &str, sock: &Path) {
    let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("airlockd"))
        .with_file_name("airlockd");
    let _ = std::process::Command::new(exe)
        .args(["serve", "--socket", &sock.to_string_lossy(), "--root", &root.to_string_lossy(), "--hitl", hitl])
        .stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null())
        .spawn();
    for _ in 0..50 { if sock.exists() { break; } std::thread::sleep(std::time::Duration::from_millis(20)); }
}

#[cfg(test)]
mod tests {
    #[test]
    fn cli_parses() {
        use clap::Parser as _;
        let cli = super::Cli::try_parse_from(["airlock", "--root", "/tmp", "exec", "text(1)"]).unwrap();
        assert!(matches!(cli.cmd, super::Cmd::Exec { .. }));
    }
}
