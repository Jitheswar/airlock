use clap::{Parser, Subcommand};
use airlock::daemon::{self, DaemonState};
use airlock::kv::SessionStore;
use airlock::sandbox::SandboxLimits;
use airlock::tools::Broker;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

#[derive(Parser)]
#[command(name = "airlockd", version, about = "airlock daemon: Unix-socket control plane + one-tool MCP server")]
struct Cli {
    #[command(subcommand)]
    cmd: Option<Cmd>,
    /// Socket path for `serve` (default: $XDG_RUNTIME_DIR/airlock.sock)
    #[arg(long, global = true)]
    socket: Option<PathBuf>,
    /// Workspace root
    #[arg(long, global = true, default_value = ".")]
    root: PathBuf,
    /// HITL policy in daemon mode (exec approvals relayed to client): prompt relay is default;
    /// allow/deny force decisions for non-interactive use.
    #[arg(long, global = true, default_value = "prompt")]
    hitl: String,
    #[arg(long, global = true)]
    session: Option<String>,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the Unix-socket daemon (default when no subcommand)
    Serve,
    /// Serve exec(code) as a local MCP server over stdio (Subscription CLI Bridge)
    McpServe,
}

fn main() {
    let cli = Cli::parse();
    // Bridge configs may pass the root via env (codex -c env) instead of argv.
    let root_in = if cli.root == std::path::Path::new(".") {
        std::env::var("AIRLOCK_ROOT").map(PathBuf::from).unwrap_or_else(|_| cli.root.clone())
    } else { cli.root.clone() };
    let root = std::fs::canonicalize(&root_in).unwrap_or(root_in);
    let mode = cli.cmd.unwrap_or(Cmd::Serve);
    match mode {
        Cmd::McpServe => {
            let store = match &cli.session {
                Some(id) => SessionStore::open(&root, id),
                None => SessionStore::create(&root),
            };
            let store = match store {
                Ok(s) => s,
                Err(e) => { eprintln!("session: {e}"); std::process::exit(1); }
            };
            let root2 = root.clone();
            if let Err(e) = airlock::mcp::serve_stdio(move || {
                let approver = match cli.hitl.as_str() {
                    "allow" => airlock::allow_approver(),
                    "deny" => airlock::deny_approver(),
                    _ => airlock::cli_approver(),
                };
                (Broker::new(root2.clone(), approver), store.kv(), SandboxLimits::default())
            }) {
                eprintln!("mcp-serve: {e}");
                std::process::exit(1);
            }
        }
        Cmd::Serve => {
            let approver = match cli.hitl.as_str() {
                "allow" => airlock::allow_approver(),
                "deny" => airlock::deny_approver(),
                _ => daemon::conn_approver(),
            };
            let broker = Broker::new(root.clone(), approver);
            let state = Arc::new(DaemonState {
                broker, kvs: Mutex::new(HashMap::new()),
                limits: SandboxLimits::default(), root: root.clone(),
            });
            let sock = cli.socket.unwrap_or_else(airlock::default_socket_path);
            eprintln!("airlockd listening on {} (root={})", sock.display(), root.display());
            if let Err(e) = daemon::serve(&sock, state) {
                eprintln!("airlockd: {e}");
                std::process::exit(1);
            }
        }
    }
}
