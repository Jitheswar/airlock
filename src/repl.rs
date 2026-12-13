use super::{
    bold, dim, ensure_provider_interactive, login, models, open_default_session, paint,
    print_notice, requested_session, run_turns_observed, sanitize_notice, Broker, RunConfig,
    Sandbox, SandboxLimits, SessionStore, TrustState, Vault, MAX_TURNS,
};
use airlock::session::git_rewind;
use std::path::{Path, PathBuf};
use std::sync::Arc;

fn print_git(root: &Path, diff_stat: bool) {
    let (args, empty) = if diff_stat {
        (&["diff", "--stat"][..], "No unstaged changes.")
    } else {
        (
            &[
                "status",
                "--short",
                "--untracked-files=all",
                "--",
                ".",
                ":(exclude).airlock",
            ][..],
            "Working tree clean.",
        )
    };
    match airlock::tools::run_git(root, args) {
        Ok(output) if output.trim().is_empty() => outln!("{empty}"),
        Ok(output) => out!("{output}"),
        Err(e) => eprintln!("{e}"),
    }
}

pub(super) fn status_label(
    providers: &[String],
    vault: &Vault,
    profiles: &airlock::profiles::Profiles,
    pinned: Option<airlock::ir::Effort>,
    tier: Option<airlock::routing::Tier>,
) -> String {
    let Some((provider, model)) = models::active(providers, vault) else {
        return "airlock".into();
    };
    let profile = profiles.resolve(&model);
    let effort = pinned.or_else(|| models::automatic_effort(&provider, &profile, tier));
    if let Some(vendor) = super::subscription_of_spec(&provider) {
        let name = if model == "default" {
            match vendor {
                super::Vendor::Claude => "Claude default",
                super::Vendor::Codex => "ChatGPT default",
                super::Vendor::Gemini => "Gemini default",
            }
        } else {
            &model
        };
        return format!("{name} • {}", effort.map_or("auto", |e| e.as_str()));
    }
    let Some(effort) = effort else { return model };
    if pinned.is_none() && profile.thinking_mode != airlock::ir::ThinkingMode::Adaptive {
        return format!("{model} • {}", profile.thinking_mode.as_str());
    }
    format!("{model} • {}", effort.as_str())
}

const SLASH_COMMANDS: &[(&str, &str, &str)] = &[
    ("help", "/help", "show all available commands"),
    ("new", "/new", "start a fresh session"),
    ("sessions", "/sessions", "list stored sessions"),
    ("resume", "/resume <session-id>", "resume a stored session"),
    (
        "rewind",
        "/rewind <turn>",
        "undo workspace to a turn snapshot",
    ),
    (
        "access",
        "/access [host|full]",
        "show or switch access for this process",
    ),
    ("status", "/status", "git status"),
    ("diff", "/diff", "git diffstat"),
    (
        "providers",
        "/providers",
        "show providers and configured keys",
    ),
    (
        "model",
        "/model [model]",
        "list or switch models, or /models refresh [public|codex|gemini]",
    ),
    (
        "tier",
        "/tier [auto|heavy|workhorse|bulk]",
        "show or change the routing tier",
    ),
    (
        "effort",
        "/effort [level]",
        "show or change reasoning effort for the active model",
    ),
    (
        "login",
        "/login [provider]",
        "sign in with a subscription or save an API key",
    ),
    ("update", "/update", "update airlock to the latest version"),
    ("exec", "/exec <code>", "run sandbox JS directly, no LLM"),
    (
        "steer",
        "/steer <note>",
        "queue a live steering note for the next turn",
    ),
    (
        "trust",
        "/trust [path]",
        "trust a workspace and reload its AGENTS.md/.harness.toml",
    ),
    (
        "untrust",
        "/untrust [path]",
        "revoke trust for a workspace directory",
    ),
    (
        "goal",
        "/goal [--max-rounds N] [--check CMD] <objective>",
        "run an autonomous multi-round goal loop",
    ),
    ("clear", "/clear", "clear the terminal"),
    ("quit", "/quit", "exit the session"),
];

fn print_slash_help() {
    outln!("{}", bold("commands:"));
    for (_, usage, desc) in SLASH_COMMANDS {
        outln!("  {:<26} {}", usage, desc);
    }
    outln!(
        "  {}",
        dim("aliases: ? = /help · q, exit = /quit · // = literal leading / · Tab completes /")
    );
}

struct SlashHelper {
    root: PathBuf,
    providers: Vec<String>,
}

fn completion_items(root: &Path, providers: &[String], cmd: &str) -> Vec<String> {
    match cmd {
        "login" => login::choices(),
        "model" | "models" => models::all_choices(providers, &Vault::new(Vault::default_dir())),
        "access" => vec!["host".into(), "full".into()],
        "tier" => ["auto", "heavy", "workhorse", "bulk"]
            .map(String::from)
            .to_vec(),
        "effort" => models::effort_choices(providers, &Vault::new(Vault::default_dir())),
        "goal" => vec!["status".into()],
        "resume" => airlock::kv::list_sessions(root).unwrap_or_else(|e| {
            eprintln!("{e}");
            Vec::new()
        }),
        _ => Vec::new(),
    }
}

impl rustyline::completion::Completer for SlashHelper {
    type Candidate = rustyline::completion::Pair;
    fn complete(
        &self,
        line: &str,
        pos: usize,
        _ctx: &rustyline::Context<'_>,
    ) -> rustyline::Result<(usize, Vec<Self::Candidate>)> {
        let upto = &line[..pos.min(line.len())];
        Ok(slash_complete(&self.root, &self.providers, upto))
    }
}

/// Pure completion logic (unit-testable without a rustyline Context):
/// `/` + fragment completes command names; after a space, completes
/// that command's argument (providers for /model|/login, sessions
/// for /resume). Returns (replacement_start, candidates).
fn slash_complete(
    root: &Path,
    providers: &[String],
    upto: &str,
) -> (usize, Vec<rustyline::completion::Pair>) {
    use rustyline::completion::Pair;
    let Some(rest) = upto.strip_prefix('/') else {
        return (upto.len(), Vec::new());
    };
    if !rest.contains(' ') {
        let cands = SLASH_COMMANDS
            .iter()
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
    let mut items = if matches!(cmd, "model" | "models") && frag.starts_with("refresh") {
        Vec::new()
    } else {
        completion_items(root, providers, cmd)
    };
    if matches!(cmd, "model" | "models") && frag.starts_with("refresh") {
        items.extend(["refresh", "refresh codex", "refresh gemini"].map(String::from));
    }
    let cands = items
        .into_iter()
        .filter(|i| i.starts_with(frag))
        .map(|i| Pair {
            display: i.clone(),
            replacement: i,
        })
        .collect();
    (start, cands)
}

impl rustyline::hint::Hinter for SlashHelper {
    type Hint = String;
}
impl rustyline::Helper for SlashHelper {}
impl rustyline::highlight::Highlighter for SlashHelper {}
impl rustyline::validate::Validator for SlashHelper {}

fn split_slash_command(rest: &str) -> (&str, &str) {
    rest.split_once(char::is_whitespace)
        .map_or((rest.trim(), ""), |(cmd, arg)| (cmd, arg.trim()))
}

fn unescape_leading_slash(input: &str) -> Option<&str> {
    input
        .strip_prefix("//")
        .filter(|rest| !rest.starts_with('/'))
        .map(|_| &input[1..])
}

const REPL_TRANSCRIPT_LIMIT: usize = 30;

pub(super) fn format_transcript(
    store: &SessionStore,
    limit: usize,
) -> anyhow::Result<Vec<String>> {
    let entries: Vec<String> = store
        .read_all()?
        .into_iter()
        .filter_map(|event| match event.kind.as_str() {
            "user" => {
                let text = sanitize_notice(event.data["text"].as_str()?);
                (!text.trim().is_empty()).then(|| format!("You: {text}"))
            }
            "assistant" => {
                let text = sanitize_notice(
                    &airlock::ir::Msg::from_value(&event.data["msg"])?.text_only(),
                );
                (!text.trim().is_empty()).then(|| format!("Airlock: {text}"))
            }
            "cancelled" => {
                Some("Airlock: Turn cancelled. Changes already made are kept.".to_owned())
            }
            "goal_start" => {
                let obj = sanitize_notice(event.data["objective"].as_str()?);
                (!obj.trim().is_empty()).then(|| format!("Goal: {obj}"))
            }
            "goal_end" => Some(format!(
                "Goal: {} ({}/{} rounds): {}",
                sanitize_notice(event.data["state"].as_str().unwrap_or("finished")),
                event.data["rounds_used"].as_u64().unwrap_or(0),
                event.data["max_rounds"].as_u64().unwrap_or(0),
                sanitize_notice(event.data["reason"].as_str().unwrap_or("")),
            )),
            "steering" => {
                let text = sanitize_notice(event.data["text"].as_str()?);
                (!text.trim().is_empty()).then(|| format!("Queued steering: {text}"))
            }
            "rewind" => {
                let turn = event.data["turn"].as_u64().unwrap_or(0);
                Some(format!("Rewind: Restored workspace to turn {turn}"))
            }
            "clarify" => {
                let q = sanitize_notice(event.data["question"].as_str().unwrap_or(""));
                (!q.trim().is_empty()).then(|| format!("Airlock: [awaiting clarification] {q}"))
            }
            "handoff" => serde_json::from_value::<airlock::handoff::Handoff>(event.data)
                .ok()
                .map(|h| format!("Airlock: {}", sanitize_notice(&h.render()))),
            "tool" => {
                let status = if event.data["is_error"].as_bool() == Some(true) {
                    "Failed"
                } else {
                    "Done"
                };
                let calls = event.data["result"]["calls"]
                    .as_array()
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|v| v.as_str())
                            .map(sanitize_notice)
                            .collect::<Vec<_>>()
                            .join(", ")
                    })
                    .unwrap_or_default();
                if calls.is_empty() {
                    Some(format!("  › exec · {status}"))
                } else {
                    Some(format!("  › exec ({calls}) · {status}"))
                }
            }
            _ => None,
        })
        .collect();
    if limit > 0 && entries.len() > limit {
        let omitted = entries.len() - limit;
        let mut out = Vec::with_capacity(limit + 1);
        out.push(format!("… ({omitted} earlier entries)"));
        out.extend(entries.into_iter().skip(omitted));
        Ok(out)
    } else {
        Ok(entries)
    }
}

pub(super) fn print_transcript(store: &SessionStore) {
    match format_transcript(store, REPL_TRANSCRIPT_LIMIT) {
        Ok(lines) => {
            for line in lines {
                outln!("{line}");
            }
        }
        Err(e) => eprintln!("could not load transcript: {e}"),
    }
}

pub(super) fn run(
    root: &Path,
    cfg: &RunConfig,
    providers_in: &[String],
    vault: &Vault,
    fresh: bool,
) -> anyhow::Result<()> {
    let store = open_default_session(root, fresh)?;
    run_session(root, cfg, providers_in, vault, store)
}

pub(super) fn run_session(
    root: &Path,
    cfg: &RunConfig,
    providers_in: &[String],
    vault: &Vault,
    mut store: SessionStore,
) -> anyhow::Result<()> {
    use rustyline::error::ReadlineError;
    use std::io::IsTerminal as _;

    let mut cfg = cfg.clone();
    let interactive = std::io::stdin().is_terminal();
    let mut providers = providers_in.to_vec();
    let hist_path = Vault::default_dir().join("history");
    let behavior = if interactive {
        rustyline::config::Behavior::PreferTerm
    } else {
        rustyline::config::Behavior::Stdio
    };
    let config = rustyline::Config::builder()
        .behavior(behavior)
        .completion_type(rustyline::CompletionType::List)
        .build();
    let mut editor = rustyline::Editor::<SlashHelper, _>::with_config(config)?;
    editor.set_helper(Some(SlashHelper {
        providers: vec![],
        root: root.to_path_buf(),
    }));
    let mut history_enabled = interactive;
    if interactive {
        let load = airlock::kv::ensure_private_dir(&Vault::default_dir())
            .map_err(ReadlineError::Io)
            .and_then(|()| editor.load_history(&hist_path));
        if let Err(e) = load {
            if !matches!(&e, ReadlineError::Io(e) if e.kind() == std::io::ErrorKind::NotFound) {
                eprintln!("Could not load history {}: {e}", hist_path.display());
                history_enabled = false;
            }
        }
        outln!(
            "airlock · {} · {}\n/help for commands",
            store.id,
            root.display()
        );
        print_transcript(&store);
    }
    let mut last_cancel: Option<std::time::Instant> = None;
    let mut input = String::new();
    let mut eof_pending = false;
    loop {
        if eof_pending {
            return Ok(());
        }
        let prompt = if !interactive {
            String::new()
        } else if !input.is_empty() {
            "… ".into()
        } else {
            let badge = if cfg.boundary == super::Boundary::FullAccess {
                "FULL ACCESS · "
            } else {
                ""
            };
            format!(
                "{badge}{} › ",
                status_label(&providers, vault, &cfg.profiles, cfg.effort, cfg.tier)
            )
        };
        if let Some(helper) = editor.helper_mut() {
            helper.providers.clone_from(&providers);
        }
        let line = match editor.readline(&prompt) {
            Ok(line) => line,
            Err(ReadlineError::Eof) => {
                if input.trim().is_empty() {
                    return Ok(());
                }
                eof_pending = true;
                String::new()
            }
            Err(ReadlineError::Interrupted) => {
                if last_cancel.is_some_and(|t| t.elapsed().as_millis() < 1500) {
                    return Ok(());
                }
                last_cancel = Some(std::time::Instant::now());
                input.clear();
                eprintln!("Cancelled. Press Ctrl-C again to exit.");
                continue;
            }
            Err(e) => return Err(e.into()),
        };
        last_cancel = None;
        if !eof_pending {
            if let Some(line) = line.strip_suffix('\\').filter(|s| !s.ends_with('\\')) {
                input.push_str(line);
                input.push('\n');
                continue;
            }
        }
        input.push_str(&line);
        let input = std::mem::take(&mut input);
        let input = input.trim();
        if input.is_empty() {
            continue;
        }
        if history_enabled {
            if let Err(e) = editor
                .add_history_entry(airlock::security::redact(input).as_ref())
                .and_then(|_| editor.append_history(&hist_path))
            {
                eprintln!("Could not save history {}: {e}", hist_path.display());
                history_enabled = false;
            } else {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt as _;
                    let _ = std::fs::set_permissions(&hist_path, std::fs::Permissions::from_mode(0o600));
                }
            }
        }

        let prompt_override = unescape_leading_slash(input);
        if prompt_override.is_none() {
            if let Some(rest) = input.strip_prefix('/') {
                if let Some(source) = models::Refresh::command(input) {
                    match source.and_then(models::Refresh::run) {
                        Ok(message) => {
                            outln!("{message}. Use /models to choose one.");
                            if models::reset_unsupported(&mut cfg, &providers, vault) {
                                outln!("Effort → auto");
                            }
                        }
                        Err(error) => {
                            eprintln!("Model refresh failed. Kept the existing list. {error}")
                        }
                    }
                    continue;
                }
                let (cmd, arg) = split_slash_command(rest);
                match cmd {
                "" | "help" | "?" => print_slash_help(),
                "quit" | "exit" | "q" => return Ok(()),
                "clear" => {
                    if interactive {
                        editor.clear_screen()?;
                    }
                }
                "new" => {
                    store = SessionStore::create(root)?;
                    outln!("New session {}", store.id);
                }
                "sessions" => {
                    let v = airlock::kv::list_sessions(root)?;
                    if v.is_empty() {
                        outln!("(none)");
                    }
                    for s in v {
                        let label = airlock::kv::session_summary(root, &s).label(s == store.id);
                        outln!("  {s}  {label}");
                    }
                }
                "resume" if arg.is_empty() => {
                    let v = airlock::kv::list_sessions(root)?;
                    if v.is_empty() {
                        outln!("(no saved sessions)");
                    } else {
                        for s in v {
                            let label = airlock::kv::session_summary(root, &s).label(s == store.id);
                            outln!("  {s}  {label}");
                        }
                        outln!("use /resume <session-id>");
                    }
                }
                "resume" => match requested_session(root, Some(arg))
                    .and_then(|id| Ok(SessionStore::resume(root, &id)?))
                {
                    Ok(s) => {
                        outln!("resumed {}", s.id);
                        print_transcript(&s);
                        store = s;
                    }
                    Err(e) => outln!("resume failed: {e}"),
                },
                "access" if arg.is_empty() => outln!(
                    "Access {} · /access host or /access full",
                    cfg.boundary.as_str()
                ),
                "access" => match cfg.access(arg) {
                    Ok(message) => outln!("{message}"),
                    Err(error) => eprintln!("{error}"),
                },
                "providers" => login::print(vault),
                "tier" if arg.is_empty() => {
                    outln!("Tier {}", cfg.tier.map_or("auto", |t| t.as_str()))
                }
                "tier" => match cfg.set_tier(arg) {
                    Ok(()) => outln!("Tier → {}", cfg.tier.map_or("auto", |t| t.as_str())),
                    Err(error) => eprintln!("{error}"),
                },
                "effort" if arg.is_empty() => {
                    outln!(
                        "Effort {} · available {}",
                        cfg.effort.map_or("auto", |e| e.as_str()),
                        models::effort_choices(&providers, vault).join(", ")
                    );
                }
                "effort" => match models::effort(arg, &providers, vault) {
                    Ok(level) => {
                        cfg.effort = level;
                        outln!("Effort → {}", level.map_or("auto", |e| e.as_str()));
                    }
                    Err(error) => eprintln!("{error}"),
                },
                "model" | "models" => {
                    if arg.is_empty() {
                        outln!(
                            "Current model {}",
                            status_label(&providers, vault, &cfg.profiles, cfg.effort, cfg.tier)
                        );
                        models::print(&providers, vault, false, false);
                        outln!("Use /model <name> to switch.");
                    } else if arg.eq_ignore_ascii_case("all") || arg == "--full" {
                        outln!(
                            "Current model {}",
                            status_label(&providers, vault, &cfg.profiles, cfg.effort, cfg.tier)
                        );
                        models::print(&providers, vault, false, true);
                        outln!("Use /model <name> to switch.");
                    } else {
                        match models::select(arg, &providers, vault) {
                            Ok(spec) => {
                                models::record_selection(vault, &spec);
                                providers = vec![spec];
                                if models::reset_unsupported(&mut cfg, &providers, vault) {
                                    outln!("Effort → auto");
                                }
                                outln!(
                                    "Model → {}",
                                    status_label(
                                        &providers,
                                        vault,
                                        &cfg.profiles,
                                        cfg.effort,
                                        cfg.tier
                                    )
                                );
                            }
                            Err(error) => eprintln!("{error}"),
                        }
                    }
                }
                "status" => print_git(root, false),
                "diff" => print_git(root, true),
                "rewind" => match arg.parse::<u64>() {
                    Ok(t) => match git_rewind(root, &store, t) {
                        Ok(tree) => outln!("rewound to turn {t} (tree {tree})"),
                        Err(e) => outln!("rewind failed: {e}"),
                    },
                    Err(_) => outln!(
                        "usage: /rewind <turn>  (turns are snapshotted before each mutating step)"
                    ),
                },
                "login" => match login::choose(vault, arg) {
                    Ok(Some(id)) => match login::connect(vault, &id) {
                        Ok(()) => {
                            models::activate_login(&mut providers, &id);
                            if models::reset_unsupported(&mut cfg, &providers, vault) {
                                outln!("Effort → auto");
                            }
                        }
                        Err(error) => eprintln!("{error}"),
                    },
                    Ok(None) => {}
                    Err(error) => eprintln!("{error}"),
                },
                "steer" => {
                    if arg.is_empty() {
                        outln!("usage: /steer <note> — queued for the next turn boundary");
                    } else {
                        match store.steering().submit_text(arg) {
                            Ok(()) => outln!("Steering note queued."),
                            Err(e) => eprintln!("{e}"),
                        }
                    }
                }
                "trust" => {
                    let target = if arg.is_empty() {
                        root.to_path_buf()
                    } else {
                        let p = PathBuf::from(arg);
                        if p.is_relative() { root.join(p) } else { p }
                    };
                    match TrustState::trust(&target) {
                        Ok(s) => {
                            if let Ok(policy) = airlock::policy::load_policy(root, &s) {
                                cfg.policy = policy;
                            }
                            if let Ok(profiles) = airlock::profiles::load_profiles_gated(root, s.is_trusted(root)) {
                                cfg.profiles = profiles;
                            }
                            if let Ok(mcp_servers) = airlock::mcp::load_mcp_servers(root, s.is_trusted(root)) {
                                cfg.mcp_servers = mcp_servers;
                            }
                            outln!(
                                "{} trusted {} — repo-local config loaded\n{}",
                                paint("32", "✓"),
                                target.display(),
                                s.render()
                            );
                        }
                        Err(e) => outln!("trust failed: {e}"),
                    }
                }
                "untrust" => {
                    let target = if arg.is_empty() {
                        root.to_path_buf()
                    } else {
                        let p = PathBuf::from(arg);
                        if p.is_relative() { root.join(p) } else { p }
                    };
                    match TrustState::untrust(&target) {
                        Ok(s) => {
                            if let Ok(policy) = airlock::policy::load_policy(root, &s) {
                                cfg.policy = policy;
                            }
                            if let Ok(profiles) = airlock::profiles::load_profiles_gated(root, s.is_trusted(root)) {
                                cfg.profiles = profiles;
                            }
                            if let Ok(mcp_servers) = airlock::mcp::load_mcp_servers(root, s.is_trusted(root)) {
                                cfg.mcp_servers = mcp_servers;
                            }
                            outln!("untrusted {}\n{}", target.display(), s.render());
                        }
                        Err(e) => eprintln!("untrust failed: {e}"),
                    }
                }
                "update" => match airlock::update::run_update(false) {
                    Ok(m) => outln!("{m}"),
                    Err(e) => eprintln!("update failed: {e}"),
                },
                "exec" => {
                    let broker =
                        Broker::new(root.to_path_buf(), airlock::approver_from_policy(&cfg.hitl))
                            .with_boundary(cfg.boundary)
                            .with_policy(cfg.policy.clone());
                    let deadline = airlock::session::TurnClock::new(cfg.deadline_ms).deadline();
                    let out = match Sandbox::run_in_session(
                        broker.without_background().with_deadline(deadline),
                        &store,
                        SandboxLimits::default(),
                        arg,
                    ) {
                        Ok(out) => out,
                        Err(e) => {
                            eprintln!("{e}");
                            continue;
                        }
                    };
                    for line in &out.ledger {
                        eprintln!("  {line}");
                    }
                    for t in &out.texts {
                        outln!("{t}");
                    }
                    if let Some(e) = &out.error {
                        eprintln!("  {}", paint("31", &e.to_string()));
                    }
                }
                "goal" if arg.is_empty() || arg.eq_ignore_ascii_case("status") => {
                    outln!("{}", airlock::goal::last_goal_status(&store));
                }
                "goal" => {
                    let goal_cfg = match airlock::goal::parse_goal_args(arg) {
                        Ok(g) => g,
                        Err(e) => {
                            eprintln!("{e}");
                            continue;
                        }
                    };
                    if !ensure_provider_interactive(vault, &mut providers) {
                        eprintln!("No provider selected. Use /login to connect one.");
                        continue;
                    }
                    let observer: airlock::session::TurnObserver = Arc::new(print_notice);
                    if interactive {
                        eprintln!("Goal · {}…", goal_cfg.objective);
                    }
                    let root_cancel = cfg.cancel.clone();
                    cfg.cancel = root_cancel.child_token();
                    let _sig = crate::CliCancelGuard::arm(&cfg.cancel);
                    match crate::run_goal_with_approval(
                        root,
                        &cfg,
                        store.clone(),
                        &goal_cfg,
                        &providers,
                        vault,
                        Some(observer),
                        airlock::approver_from_policy(&cfg.hitl),
                        None,
                    ) {
                        Ok(summary) => {
                            if !summary.last_reply.trim().is_empty() {
                                outln!("{}", summary.last_reply);
                            }
                            eprintln!(
                                "Goal {} ({}/{} rounds): {}",
                                summary.state,
                                summary.rounds_used,
                                summary.max_rounds,
                                summary.reason
                            );
                        }
                        Err(e) => eprintln!("goal error: {e}"),
                    }
                    cfg.cancel = root_cancel;
                }
                _ => outln!("unknown command /{cmd} — try /help"),
                }
                continue;
            }
        }

        let prompt_text = prompt_override.unwrap_or(input);
        if !ensure_provider_interactive(vault, &mut providers) {
            eprintln!("No provider selected. Use /login to connect one.");
            continue;
        }
        let observer: airlock::session::TurnObserver = Arc::new(print_notice);
        if interactive {
            eprintln!("Working…");
        }
        let root_cancel = cfg.cancel.clone();
        cfg.cancel = root_cancel.child_token();
        let _sig = crate::CliCancelGuard::arm(&cfg.cancel);
        match run_turns_observed(
            root,
            &cfg,
            store.clone(),
            prompt_text,
            &providers,
            MAX_TURNS,
            vault,
            Some(observer),
        ) {
            Ok(out) if !out.trim().is_empty() => outln!("{out}"),
            Ok(_) => {}
            Err(e) => eprintln!("error: {e}"),
        }
        cfg.cancel = root_cancel;
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn slash_completion_covers_commands_providers_sessions() {
        let fixture = tempfile::tempdir().unwrap();
        let dir = fixture.path().to_owned();
        std::fs::create_dir_all(dir.join(".airlock/sessions/aaa-one")).unwrap();
        std::fs::create_dir_all(dir.join(".airlock/sessions/bbb-two")).unwrap();
        // bare "/" lists every command with descriptions
        let (start, cands) = super::slash_complete(&dir, &[], "/");
        assert_eq!(start, 1);
        assert_eq!(cands.len(), super::SLASH_COMMANDS.len());
        assert!(
            cands
                .iter()
                .any(|c| c.display.contains("/resume <session-id>")),
            "{:?}",
            cands.iter().map(|c| c.display.clone()).collect::<Vec<_>>()
        );
        // prefix narrows
        let (_, cands) = super::slash_complete(&dir, &[], "/mo");
        assert_eq!(cands.len(), 1);
        assert_eq!(cands[0].replacement, "model");
        let (_, cands) = super::slash_complete(&dir, &[], "/models refresh ge");
        assert_eq!(cands.len(), 1);
        assert_eq!(cands[0].replacement, "refresh gemini");
        // provider args
        let (start, cands) = super::slash_complete(&dir, &[], "/login an");
        assert_eq!(start, 7);
        assert!(cands.iter().any(|c| c.replacement == "anthropic"));
        // session args
        let (_, cands) = super::slash_complete(&dir, &[], "/resume bbb");
        assert_eq!(cands.len(), 1);
        assert_eq!(cands[0].replacement, "bbb-two");
        // goal command and status sub-arg
        let (_, cands) = super::slash_complete(&dir, &[], "/go");
        assert_eq!(cands.len(), 1);
        assert_eq!(cands[0].replacement, "goal");
        let (_, cands) = super::slash_complete(&dir, &[], "/goal st");
        assert_eq!(cands.len(), 1);
        assert_eq!(cands[0].replacement, "status");
        // non-slash lines complete nothing
        let (_, cands) = super::slash_complete(&dir, &[], "hello");
        assert!(cands.is_empty());
    }

    #[test]
    fn subscription_spec_parsing_and_status() {
        assert_eq!(
            super::super::subscription_of_spec("sub:claude"),
            Some(crate::Vendor::Claude)
        );
        assert_eq!(
            super::super::subscription_of_spec("sub:codex"),
            Some(crate::Vendor::Codex)
        );
        assert_eq!(super::super::subscription_of_spec("sub:opencode"), None);
        assert_eq!(super::super::subscription_of_spec("sub:nope"), None);
        assert_eq!(super::super::subscription_of_spec("anthropic"), None);
        assert_eq!(
            super::super::subscription_of_spec("anthropic:claude-sonnet-4-5"),
            None
        );
        let fixture = tempfile::tempdir().unwrap();
        let dir = fixture.path().to_owned();
        let vault = crate::provider::Vault::new(dir);
        let profiles = airlock::profiles::Profiles::empty();
        let label = super::status_label(&["sub:claude".into()], &vault, &profiles, None, None);
        assert_eq!(label, "Claude default • auto");
        // explicit sub spec resolves regardless of PATH; API spec does not
        assert_eq!(
            crate::subscription_for(&["sub:claude".into()]),
            Some(crate::Vendor::Claude)
        );
        assert_eq!(crate::subscription_for(&["anthropic".into()]), None);
    }

    #[test]
    fn status_label_shows_model_and_profile_effort() {
        let fixture = tempfile::tempdir().unwrap();
        let dir = fixture.path().to_owned();
        let vault = crate::provider::Vault::new(dir);
        let profiles = airlock::profiles::Profiles::empty();
        assert_eq!(
            super::status_label(
                &["anthropic:claude-sonnet-4-5".into()],
                &vault,
                &profiles,
                None,
                None
            ),
            "claude-sonnet-4-5"
        );
        assert_eq!(
            super::status_label(
                &["anthropic:claude-haiku-4-5".into()],
                &vault,
                &profiles,
                None,
                None
            ),
            "claude-haiku-4-5",
            "models without an effort control should never display one"
        );
        assert_eq!(
            super::status_label(&["openai".into()], &vault, &profiles, None, None),
            "gpt-6.1-terra • medium",
            "bare provider uses its default model"
        );
        let heavy = Some(airlock::routing::Tier::Heavy);
        assert_eq!(
            super::status_label(&["openai".into()], &vault, &profiles, None, heavy),
            "gpt-6.1-terra • high"
        );
        let profiles =
            airlock::profiles::parse_config("[models.sonnet]\ndefault_effort = \"low\"").unwrap();
        assert_eq!(
            super::status_label(&["sub:claude:sonnet".into()], &vault, &profiles, None, None),
            "sonnet • low"
        );
    }

    #[test]
    fn tab_split_and_escaped_slash_prompt_work() {
        assert_eq!(super::split_slash_command("model\topus"), ("model", "opus"));
        assert_eq!(super::split_slash_command("status"), ("status", ""));
        assert_eq!(super::unescape_leading_slash("//etc/hosts"), Some("/etc/hosts"));
        assert_eq!(super::unescape_leading_slash("/status"), None);
    }

    #[test]
    fn format_transcript_renders_past_conversation_and_truncates_old_entries() {
        let root = tempfile::tempdir().unwrap();
        let store = crate::SessionStore::open(root.path(), "past").unwrap();
        store
            .append("user", serde_json::json!({"text": "first\x1b[31m question"}))
            .unwrap();
        store
            .append(
                "assistant",
                serde_json::json!({
                    "msg": airlock::ir::Msg::assistant_text("first answer").to_value()
                }),
            )
            .unwrap();
        store
            .append(
                "tool",
                serde_json::json!({
                    "is_error": false,
                    "result": { "calls": ["fs.read"] }
                }),
            )
            .unwrap();
        store
            .append("user", serde_json::json!({"text": "second question"}))
            .unwrap();

        let full = super::format_transcript(&store, 10).unwrap();
        assert_eq!(
            full,
            vec![
                "You: first question",
                "Airlock: first answer",
                "  › exec (fs.read) · Done",
                "You: second question",
            ]
        );

        let tail = super::format_transcript(&store, 2).unwrap();
        assert_eq!(
            tail,
            vec![
                "… (2 earlier entries)",
                "  › exec (fs.read) · Done",
                "You: second question",
            ]
        );
    }
}
