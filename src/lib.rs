//! Airlock runs coding tasks from the terminal.
//!
//! The model uses one tool, `exec(code)`. QuickJS runs the JavaScript and
//! Airlock checks each request to read files, edit them or run commands.

pub mod effort;
pub mod error;
pub mod ir;
pub mod kv;
pub mod mcp;
pub mod profiles;
pub mod provider;
mod provider_stream;
pub mod bench;
pub mod bridge;
pub mod catalog;
pub mod context;
pub mod goal;
pub mod handoff;
pub mod policy;
mod process;
pub mod routing;
pub mod sandbox;
pub mod schema;
pub mod security;
pub mod session;
mod snapshots;
pub mod steering;
pub mod tools;
pub mod trust;
pub mod update;
pub mod usage_limit;
mod workspace;
#[cfg(unix)]
pub mod daemon;

pub use error::{ToolError, TResult};
pub use tokio_util::sync::CancellationToken;

use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;
use tools::Approver;

/// Read a reply from the terminal or piped stdin. Secret replies are masked
/// and the temporary editor has no persistent history.
pub fn prompt_reply(prompt: &str, secret: bool) -> rustyline::Result<Option<String>> {
    use rustyline::error::ReadlineError;
    use std::io::IsTerminal as _;

    if !std::io::stdin().is_terminal() {
        eprint!("{prompt}");
        std::io::stderr().flush()?;
        let mut line = String::new();
        return Ok((std::io::stdin().read_line(&mut line)? != 0)
            .then(|| line.trim().to_owned()));
    }
    if secret {
        let unsupported = match std::env::var("TERM") {
            Ok(term) => ["dumb", "cons25", "emacs"]
                .iter()
                .any(|name| term.eq_ignore_ascii_case(name))
                || (cfg!(unix) && term.trim().is_empty()),
            Err(_) => cfg!(unix),
        };
        if unsupported {
            return Err(ReadlineError::Io(std::io::Error::other(
                "this terminal cannot hide credentials; use the provider's environment variable",
            )));
        }
    }
    let config = rustyline::Config::builder()
        .behavior(rustyline::config::Behavior::PreferTerm)
        .color_mode(rustyline::ColorMode::Forced)
        .build();
    let mut editor = rustyline::Editor::<ReplyEditor, _>::with_config(config)?;
    editor.set_helper(Some(ReplyEditor { secret }));
    match editor.readline(prompt) {
        Ok(line) => Ok(Some(line.trim().to_owned())),
        Err(ReadlineError::Interrupted | ReadlineError::Eof) => Ok(None),
        Err(e) => Err(e),
    }
}

struct ReplyEditor { secret: bool }

impl rustyline::Helper for ReplyEditor {}
impl rustyline::hint::Hinter for ReplyEditor { type Hint = String; }
impl rustyline::completion::Completer for ReplyEditor {
    type Candidate = rustyline::completion::Pair;
}
impl rustyline::validate::Validator for ReplyEditor {}
impl rustyline::highlight::Highlighter for ReplyEditor {
    fn highlight<'line>(&self, line: &'line str, _: usize) -> std::borrow::Cow<'line, str> {
        if self.secret { "•".repeat(line.chars().count()).into() } else { line.into() }
    }
    fn highlight_char(&self, _: &str, _: usize, _: rustyline::highlight::CmdKind) -> bool {
        self.secret
    }
}

/// Interactive terminal approver: prints to stderr, reads y/yes from stdin.
/// EOF, Ctrl-C, or anything else = deny (fail-closed).
pub fn cli_approver() -> Approver {
    Arc::new(|req: &tools::HitlRequest| {
        eprintln!("\n[HITL] {} — {}\n  args: {}", req.tool, req.reason, req.args_summary);
        match prompt_reply("Approve? [y/N] ", false) {
            Ok(Some(line)) => matches!(line.to_ascii_lowercase().as_str(), "y" | "yes"),
            Ok(None) => false,
            Err(e) => { eprintln!("Could not read approval: {e}"); false }
        }
    })
}

pub fn allow_approver() -> Approver { Arc::new(|_| true) }
pub fn deny_approver() -> Approver { Arc::new(|_| false) }

pub fn approver_from_policy(policy: &str) -> Approver {
    match policy {
        "allow" => allow_approver(),
        "deny" => deny_approver(),
        _ => cli_approver(),
    }
}

/// Build a provider chain from specs `provider[:model[:base]]...`.
/// The provider environment variable overrides a stored credential.
pub fn build_chain(specs: &[String], vault: &provider::Vault) -> TResult<provider::ProviderChain> {
    build_chain_with_profiles(specs, vault, profiles::Profiles::empty())
}

pub fn build_chain_with_profiles(specs: &[String], vault: &provider::Vault, profiles: profiles::Profiles) -> TResult<provider::ProviderChain> {
    let mut eps = Vec::new();
    for spec in specs {
        let (id, model, base) = provider::split_spec(spec);
        let info = provider::provider_info(id)
            .ok_or_else(|| ToolError::new("validation", format!("unknown provider {id:?}; see `airlock providers`")))?;
        let model = if model.is_empty() { info.default_model } else { model }.to_owned();
        let base = base.filter(|base| !base.is_empty()).unwrap_or(info.default_base).to_owned();
        let (_, local) = security::service_url(&base)?;
        let api_key = match std::env::var(info.env_var) {
            Ok(key) if !key.trim().is_empty() => Some(key),
            _ => vault.get(id)?,
        }.unwrap_or_default();
        if api_key.trim().is_empty() && !local { continue; }
        let kind = provider::wire_for(id, info.kind, &model, &base);
        eps.push(provider::Endpoint {
            provider: id.into(), kind, base, model: model.clone(),
            fast_model: Some(info.fast_model.into()), api_key,
            caps: if kind == ir::WireKind::OpenAiResponses { ir::ProviderCapabilities::openai_responses() }
                  else { provider::capabilities_for(id, &model) },
        });
    }
    if eps.is_empty() {
        return Err(ToolError::new("auth",
            "no API key for any provider in chain — run `airlock login <provider>` or set the provider env var"));
    }
    Ok(provider::ProviderChain::new(eps).with_profiles(profiles))
}

pub(crate) fn fallback_home_dir() -> PathBuf {
    std::env::home_dir().unwrap_or_else(|| {
        #[cfg(unix)]
        {
            let uid = rustix::process::getuid().as_raw();
            std::env::temp_dir().join(format!("airlock-{uid}"))
        }
        #[cfg(not(unix))]
        {
            std::env::temp_dir().join("airlock-user")
        }
    })
}

pub fn default_socket_path() -> PathBuf {
    if let Ok(x) = std::env::var("XDG_RUNTIME_DIR") {
        if !x.is_empty() { return PathBuf::from(x).join("airlock.sock"); }
    }
    fallback_home_dir().join(".local").join("share").join("airlock").join("airlockd.sock")
}

#[cfg(test)]
mod tests {
    #[test]
    fn system_prompt_token_budget() {
        let t = crate::kv::est_tokens(crate::ir::SYSTEM_PROMPT);
        assert!(t <= 160, "~{t} tokens");
    }
}
