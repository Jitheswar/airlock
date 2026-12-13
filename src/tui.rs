mod usage;

use super::*;
use airlock::session::{ResourceMeter, TurnNotice, TurnObserver};
use airlock::tools::{Approver, HitlRequest};
use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use ratatui::layout::{Constraint, Layout};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Paragraph, Wrap};
use std::collections::VecDeque;
use std::sync::mpsc::{self, Sender};
use std::time::{Duration, Instant};

enum Update {
    ResponseStarted,
    TextDelta(String),
    Message(String),
    Meter(ResourceMeter),
    Tool(String, String),
    GoalProgress(String),
    Approval(HitlRequest, Sender<bool>),
    UsageLimit(airlock::usage_limit::UsageLimit, Sender<bool>),
    Finished(anyhow::Result<String>),
    ModelsRefreshed(anyhow::Result<String>),
}

enum Entry {
    Text(&'static str, String),
    Tool { label: String, detail: String },
}

const COMMANDS: &[(&str, &str)] = &[
    ("/goal", "Run an autonomous multi-round goal"),
    ("/model", "Choose a model"),
    ("/login", "Subscription or API key"),
    ("/access", "Change access for this process"),
    ("/tier", "Choose a starting effort"),
    ("/effort", "Choose reasoning effort"),
    ("/resume", "Open a saved session"),
    ("/new", "Start a fresh session"),
    ("/rewind", "Restore a workspace snapshot"),
    ("/status", "Show session and workspace status"),
    ("/trust", "Trust workspace configuration"),
    ("/clear", "Clear the transcript view"),
    ("/quit", "Exit Airlock"),
];

struct Picker {
    command: String,
    options: Vec<String>,
}

struct ActiveTurn {
    started: Instant,
    cancel: airlock::CancellationToken,
}

const CANCELLED: &str = "Turn cancelled. Changes already made are kept.";

#[derive(Default)]
struct Screen {
    response: String,
    meter: Option<ResourceMeter>,
    entries: Vec<Entry>,
    input: String,
    active: Option<ActiveTurn>,
    goal_status: Option<String>,
    pause: Option<usage::Pause>,
    approvals: VecDeque<(HitlRequest, Sender<bool>)>,
    allowed: Vec<HitlRequest>,
    approval_scroll: u16,
    editing_approval: bool,
    scroll: Option<u16>,
    expanded: bool,
    full_access: bool,
    refreshing: bool,
    selected: usize,
    picker: Option<Picker>,
    login: Option<String>,
    rewind: Option<u64>,
}

fn safe(text: &str) -> String {
    text.chars()
        .filter(|c| !c.is_control() || *c == '\n')
        .collect()
}

fn markdown(text: &str) -> Vec<Line<'static>> {
    let colored = std::env::var_os("NO_COLOR").is_none();
    let mut fence = None;
    let mut lines = Vec::new();
    for line in safe(text).lines() {
        let trimmed = line.trim_start();
        if let Some(language) = trimmed.strip_prefix("```") {
            if fence.is_some() {
                fence = None;
            } else {
                fence = Some(language.trim() == "diff");
                if !language.trim().is_empty() {
                    lines.push(Line::styled(
                        language.trim().to_owned(),
                        Style::default().add_modifier(Modifier::DIM),
                    ));
                }
            }
            continue;
        }
        if let Some(diff) = fence {
            let mut style = Style::default();
            if colored {
                use ratatui::style::Color;
                style = match (diff, line.as_bytes().first()) {
                    (true, Some(b'+')) => style.fg(Color::Green),
                    (true, Some(b'-')) => style.fg(Color::Red),
                    _ => style.fg(Color::Cyan),
                };
            }
            lines.push(Line::styled(format!("  {line}"), style));
        } else if let Some(title) = trimmed
            .trim_start_matches('#')
            .strip_prefix(' ')
            .filter(|_| trimmed.starts_with('#'))
        {
            lines.push(Line::styled(
                title.to_owned(),
                Style::default().add_modifier(Modifier::BOLD),
            ));
        } else {
            let mut code = false;
            let spans: Vec<_> = line
                .split('`')
                .map(|part| {
                    let style = if code {
                        Style::default().add_modifier(Modifier::BOLD)
                    } else {
                        Style::default()
                    };
                    code = !code;
                    Span::styled(part.to_owned(), style)
                })
                .collect();
            lines.push(Line::from(spans));
        }
    }
    lines
}

impl Screen {
    fn begin_turn(&mut self, cancel: airlock::CancellationToken) {
        self.active = Some(ActiveTurn {
            started: Instant::now(),
            cancel,
        });
    }

    fn stopping(&self) -> bool {
        self.active
            .as_ref()
            .is_some_and(|turn| turn.cancel.is_cancelled())
    }

    fn cancel_turn(&mut self) {
        let Some(turn) = &self.active else { return };
        turn.cancel.cancel();
        self.cancel_wait();
        for (_, reply) in self.approvals.drain(..) {
            let _ = reply.send(false);
        }
        self.editing_approval = false;
        self.approval_scroll = 0;
        self.scroll = None;
    }

    fn message(&mut self, label: &'static str, text: impl Into<String>) {
        self.entries.push(Entry::Text(label, text.into()));
    }

    fn update(&mut self, update: Update) {
        match update {
            Update::ResponseStarted => self.response.clear(),
            Update::TextDelta(text) => self.response.push_str(&text),
            Update::Message(text) => {
                self.response.clear();
                if !text.trim().is_empty() {
                    self.message("Airlock", text);
                }
            }
            Update::Meter(meter) => self.meter = Some(meter),
            Update::Tool(label, detail) => self.entries.push(Entry::Tool { label, detail }),
            Update::GoalProgress(status) => self.goal_status = Some(status),
            Update::UsageLimit(limit, reply) => {
                self.response.clear();
                if self.active.is_none() || self.stopping() || self.pause.is_some() {
                    let _ = reply.send(false);
                } else {
                    self.pause = Some(usage::Pause::new(limit, reply));
                }
            }
            Update::Approval(request, reply) => {
                if self.stopping() {
                    let _ = reply.send(false);
                } else if self.allowed.contains(&request) {
                    let _ = reply.send(true);
                } else {
                    self.approvals.push_back((request, reply));
                }
            }
            Update::ModelsRefreshed(result) => {
                self.refreshing = false;
                match result {
                    Ok(message) => {
                        self.message("Models", format!("{message}. Use /models to choose one."))
                    }
                    Err(error) => self.message(
                        "Models",
                        format!("Refresh failed. Kept the existing list. {error}"),
                    ),
                }
            }
            Update::Finished(result) => {
                self.cancel_wait();
                self.active = None;
                self.goal_status = None;
                self.response.clear();
                match result {
                    Ok(text) => self.message("Airlock", text),
                    Err(error)
                        if error
                            .downcast_ref::<airlock::ToolError>()
                            .is_some_and(|e| e.code == "cancelled") =>
                    {
                        self.message("Airlock", CANCELLED)
                    }
                    Err(error) => self.message("Error", error.to_string()),
                }
            }
        }
    }

    fn resolve_approval(&mut self, approve: bool, remember: bool) {
        if let Some((request, reply)) = self.approvals.pop_front() {
            if remember {
                self.allowed.push(request);
                self.approvals.retain(|(request, reply)| {
                    if self.allowed.contains(request) {
                        let _ = reply.send(true);
                        false
                    } else {
                        true
                    }
                });
            }
            let _ = reply.send(approve);
            self.editing_approval = false;
            self.approval_scroll = 0;
        }
    }

    fn paste(&mut self, text: &str) {
        if self.pause.is_some()
            || self.rewind.is_some()
            || (!self.approvals.is_empty() && !self.editing_approval)
        {
            return;
        }
        self.selected = 0;
        let cleaned = text.replace("\r\n", "\n").replace('\r', "\n");
        self.input.push_str(&safe(&cleaned));
    }

    fn choices(&self) -> Vec<(&str, &str)> {
        if self.login.is_some() || self.rewind.is_some() {
            return Vec::new();
        }
        let filter = self.input.trim();
        if let Some(picker) = &self.picker {
            return picker
                .options
                .iter()
                .filter(|option| {
                    (picker.command == "/login"
                        && (login::label(option)
                            .to_ascii_lowercase()
                            .contains(&filter.to_ascii_lowercase())
                            || option.contains(&filter.to_ascii_lowercase())
                            || login::methods(filter)
                                .is_some_and(|methods| methods.contains(option))))
                        || (picker.command == "/model"
                            && option.to_lowercase().contains(&filter.to_lowercase()))
                        || option.starts_with(filter)
                        || option
                            .strip_prefix("sub:")
                            .is_some_and(|cli| cli.starts_with(filter))
                })
                .map(|option| {
                    let description = if picker.command == "/access" {
                        if option == "full" {
                            "No approvals · unrestricted files and network"
                        } else {
                            "Workspace file tools · host policy"
                        }
                    } else if picker.command == "/login" {
                        login::label(option)
                    } else if picker.command == "/tier" {
                        match option.as_str() {
                            "auto" => "Profile or provider default",
                            "workhorse" => "Normal effort for this model",
                            "heavy" => "Start at high or higher",
                            "bulk" => "Start at medium or lower",
                            _ => "",
                        }
                    } else {
                        ""
                    };
                    (option.as_str(), description)
                })
                .collect();
        }
        if filter.starts_with('/') && !filter.contains(char::is_whitespace) {
            return COMMANDS
                .iter()
                .copied()
                .filter(|(command, _)| command.starts_with(filter))
                .collect();
        }
        Vec::new()
    }

    fn take_input(&mut self) -> String {
        let text = self.input.clone();
        let choices = self.choices();
        let picked = choices
            .get(self.selected.min(choices.len().saturating_sub(1)))
            .map(|item| item.0.to_owned());
        self.input.clear();
        self.selected = 0;
        match self.picker.take() {
            Some(picker) => format!("{} {}", picker.command, picked.unwrap_or(text)),
            None => picked.unwrap_or(text),
        }
    }

    fn draw(&self, frame: &mut ratatui::Frame<'_>, model: &str) -> u16 {
        if let Some(pause) = self.pause.as_ref().filter(|_| self.approvals.is_empty()) {
            pause.draw(frame, model, self.full_access);
            return 0;
        }
        let bold = Style::default().add_modifier(Modifier::BOLD);
        let [view, input, footer] = Layout::vertical([
            Constraint::Min(1),
            Constraint::Length(3),
            Constraint::Length(1),
        ])
        .areas(frame.area());
        let choices = self.choices();
        let rows = choices.len().min(usize::from(view.height)).min(12);
        let [history, menu] =
            Layout::vertical([Constraint::Min(0), Constraint::Length(rows as u16)]).areas(view);
        let mut lines = Vec::new();
        if self.entries.is_empty() {
            lines.push(Line::from(
                "Ask Airlock about this workspace, or press Ctrl+P for commands.",
            ));
        }
        for entry in &self.entries {
            match entry {
                Entry::Text(label, text) => {
                    lines.push(Line::styled(*label, bold));
                    if *label == "Airlock" {
                        lines.extend(markdown(text));
                    } else {
                        lines.extend(safe(text).lines().map(|line| Line::from(line.to_owned())));
                    }
                    lines.push(Line::default());
                }
                Entry::Tool { label, detail } => {
                    lines.push(Line::styled(safe(label), bold));
                    if self.expanded {
                        lines.extend(safe(detail).lines().map(|line| Line::from(line.to_owned())));
                    }
                }
            }
        }
        if !self.response.is_empty() {
            lines.push(Line::styled("Airlock", bold));
            lines.extend(markdown(&self.response));
        }
        // Keep one row per choice. Wrapping a long description in the
        // transcript could push the selected item off a narrow screen.
        if rows > 0 {
            let selected = self.selected.min(choices.len() - 1);
            let first = (selected + 1).saturating_sub(rows);
            let items: Vec<_> = choices
                .iter()
                .enumerate()
                .skip(first)
                .take(rows)
                .map(|(index, (command, desc))| {
                    let name = safe(command);
                    let text = if desc.is_empty() {
                        name
                    } else if menu.width < 40 && command.starts_with("sub:") {
                        let account = desc.split_whitespace().next().unwrap_or(&name);
                        format!("{account}  subscription")
                    } else {
                        format!("{name}  {desc}")
                    };
                    if index == selected {
                        Line::styled(format!("› {text}"), bold)
                    } else {
                        Line::from(format!("  {text}"))
                    }
                })
                .collect();
            frame.render_widget(Paragraph::new(items), menu);
        }
        let transcript = Paragraph::new(lines).wrap(Wrap { trim: false });
        let end = transcript
            .line_count(history.width)
            .saturating_sub(usize::from(history.height));
        let mut end = u16::try_from(end).unwrap_or(u16::MAX);
        let offset = if rows > 0 {
            end
        } else {
            self.scroll.unwrap_or(end).min(end)
        };
        frame.render_widget(transcript.scroll((offset, 0)), history);
        if let Some((request, _)) = self.approvals.front() {
            let [title, args, actions] = Layout::vertical([
                Constraint::Length(1),
                Constraint::Min(0),
                Constraint::Length(1),
            ])
            .areas(view);
            let badge = if request.tainted { " · tainted" } else { "" };
            frame.render_widget(ratatui::widgets::Clear, view);
            frame.render_widget(
                Paragraph::new(format!(
                    "Approval required · {}{badge}",
                    safe(&request.tool)
                ))
                .style(bold),
                title,
            );
            let details = Paragraph::new(format!(
                "{}\n{}",
                safe(&request.reason),
                safe(&request.args_summary)
            ))
            .wrap(Wrap { trim: false });
            let bottom = details
                .line_count(args.width)
                .saturating_sub(usize::from(args.height));
            end = u16::try_from(bottom).unwrap_or(u16::MAX);
            frame.render_widget(details.scroll((self.approval_scroll.min(end), 0)), args);
            let hints = if self.editing_approval {
                "Enter send · Esc back"
            } else if view.width >= 55 {
                "Y approve   N deny   A allow for session   E steer"
            } else {
                "Y yes  N no  A allow  E steer"
            };
            frame.render_widget(Paragraph::new(hints).style(bold), actions);
        }
        let picker_title;
        let title = if let Some(turn) = self.rewind {
            picker_title = format!(" Restore turn {turn}? Y restore · N back ");
            &picker_title
        } else if let Some(provider) = &self.login {
            picker_title = format!(" API key for {provider} ");
            &picker_title
        } else if let Some(picker) = &self.picker {
            picker_title = if picker.command == "/model" {
                format!(" /model · {} matches · type to filter ", choices.len())
            } else {
                format!(" {} · type to filter ", picker.command)
            };
            &picker_title
        } else if self.editing_approval {
            " Steer instead "
        } else if self.stopping() {
            " Stopping… "
        } else if self.active.is_some() {
            " Steer · Ctrl+C stop "
        } else {
            " Prompt "
        };
        let input_line = if self.login.is_some() {
            "•".repeat(self.input.chars().count())
        } else {
            safe(&self.input).replace('\n', " ↵ ")
        };
        let input_line = Line::from(input_line);
        let offset = input_line
            .width()
            .saturating_sub(usize::from(input.width.saturating_sub(3)));
        frame.render_widget(
            Paragraph::new(input_line)
                .scroll((0, offset.try_into().unwrap_or(u16::MAX)))
                .block(Block::bordered().title(title)),
            input,
        );
        let activity = match &self.active {
            None => "Ready".to_owned(),
            Some(_) if self.stopping() => "Stopping…".to_owned(),
            Some(turn) => match &self.goal_status {
                Some(status) => format!("Goal · {status} · {}s", turn.started.elapsed().as_secs()),
                None => format!("Working · {}s", turn.started.elapsed().as_secs()),
            },
        };
        let numbers = self.meter.as_ref().map_or_else(
            || "ctx — · cache — · cost —".to_owned(),
            |meter| {
                let ctx = meter.ctx_tokens.saturating_mul(100) / meter.ctx_limit.max(1);
                let cache = meter
                    .cache_hit_rate
                    .map_or_else(|| "—".to_owned(), |rate| format!("{:.0}%", rate * 100.0));
                let cost = meter
                    .cost_usd
                    .map_or_else(|| "—".to_owned(), |cost| format!("${cost:.4}"));
                format!("ctx {ctx}% · cache {cache} · {cost}")
            },
        );
        // A long model ID must never hide the access mode or turn state.
        let width = usize::from(footer.width);
        let mut status = Line::default();
        if self.full_access {
            status.push_span(Span::styled("FULL ACCESS · ", bold));
        }
        let model = Span::styled(safe(model), bold);
        let activity = Span::raw(activity);
        if status.width() + model.width() + 3 + activity.width() <= width {
            status.push_span(model);
            status.push_span(" · ");
            status.push_span(activity);
        } else {
            status.push_span(activity);
            status.push_span(" · ");
            status.push_span(model);
        }
        for extra in [numbers.as_str(), "Ctrl+P"] {
            if status.width() + 3 + Span::raw(extra).width() <= width {
                status.push_span(" · ");
                status.push_span(extra);
            }
        }
        frame.render_widget(Paragraph::new(status), footer);
        end
    }
}

fn build_tui_callbacks(cfg: &RunConfig, tx: &Sender<Update>) -> (Approver, TurnObserver) {
    let approvals = tx.clone();
    let approver: Approver = if cfg.hitl == "prompt" {
        Arc::new(move |request| {
            let (reply, answer) = mpsc::channel();
            approvals
                .send(Update::Approval(request.clone(), reply))
                .is_ok()
                && answer.recv().unwrap_or(false)
        })
    } else {
        airlock::approver_from_policy(&cfg.hitl)
    };
    let notices = tx.clone();
    let observer: TurnObserver = Arc::new(move |notice| {
        let update = match notice {
            TurnNotice::ResponseStarted => Update::ResponseStarted,
            TurnNotice::TextDelta(text) => Update::TextDelta(text.clone()),
            TurnNotice::Message(text) => Update::Message(text.clone()),
            TurnNotice::Meter(meter) => Update::Meter(meter.clone()),
            TurnNotice::GoalProgress { status, .. } => Update::GoalProgress(status.clone()),
            TurnNotice::Exec { code, outcome } => {
                let status = if outcome.error.is_some() {
                    "Failed"
                } else {
                    "Done"
                };
                let detail = format!("{code}\n{}", outcome.ledger.join("\n"));
                Update::Tool(
                    format!("exec · {status} · {} ms", outcome.elapsed_ms),
                    detail,
                )
            }
        };
        let _ = notices.send(update);
    });
    (approver, observer)
}

fn start_turn(
    root: PathBuf,
    cfg: RunConfig,
    store: SessionStore,
    prompt: String,
    providers: Vec<String>,
    tx: Sender<Update>,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        let (approver, observer) = build_tui_callbacks(&cfg, &tx);
        let vault = Vault::new(Vault::default_dir());
        let wait = |limit| {
            let (reply, answer) = mpsc::channel();
            tx.send(Update::UsageLimit(limit, reply)).is_ok() && answer.recv().unwrap_or(false)
        };
        let result = run_turns_with_approval(
            &root,
            &cfg,
            store,
            &prompt,
            &providers,
            MAX_TURNS,
            &vault,
            Some(observer),
            approver,
            Some(&wait),
        );
        let _ = tx.send(Update::Finished(result));
    })
}

fn start_goal(
    root: PathBuf,
    cfg: RunConfig,
    store: SessionStore,
    goal: airlock::goal::GoalConfig,
    providers: Vec<String>,
    tx: Sender<Update>,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        let (approver, observer) = build_tui_callbacks(&cfg, &tx);
        let vault = Vault::new(Vault::default_dir());
        let wait = |limit| {
            let (reply, answer) = mpsc::channel();
            tx.send(Update::UsageLimit(limit, reply)).is_ok() && answer.recv().unwrap_or(false)
        };
        let result = run_goal_with_approval(
            &root,
            &cfg,
            store,
            &goal,
            &providers,
            &vault,
            Some(observer),
            approver,
            Some(&wait),
        )
        .map(|summary| {
            if summary.state == airlock::goal::GoalState::Cancelled {
                CANCELLED.to_owned()
            } else if summary.last_reply.trim().is_empty() {
                format!(
                    "[Goal {} · {}/{} rounds — {}]",
                    summary.state, summary.rounds_used, summary.max_rounds, summary.reason
                )
            } else {
                format!(
                    "{}\n\n[Goal {} · {}/{} rounds — {}]",
                    summary.last_reply.trim_end(),
                    summary.state,
                    summary.rounds_used,
                    summary.max_rounds,
                    summary.reason
                )
            }
        });
        let _ = tx.send(Update::Finished(result));
    })
}

fn enter_terminal() -> std::io::Result<()> {
    crossterm::terminal::enable_raw_mode()?;
    crossterm::execute!(
        std::io::stdout(),
        crossterm::terminal::EnterAlternateScreen,
        event::EnableBracketedPaste
    )
}

fn leave_terminal() -> std::io::Result<()> {
    let paste = crossterm::execute!(
        std::io::stdout(),
        event::DisableBracketedPaste,
        crossterm::cursor::Show
    );
    ratatui::try_restore()?;
    paste
}

fn model_label(providers: &[String], vault: &Vault, cfg: &RunConfig) -> String {
    repl::status_label(providers, vault, &cfg.profiles, cfg.effort, cfg.tier)
}

pub(super) fn run(
    root: &Path,
    cfg: &RunConfig,
    providers: &[String],
    vault: &Vault,
    fresh: bool,
) -> anyhow::Result<()> {
    let store = open_default_session(root, fresh)?;
    let model = model_label(providers, vault, cfg);
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let _ = leave_terminal();
        previous(info);
    }));
    let mut cfg = cfg.clone();
    cfg.stream = true;
    let result = (|| {
        enter_terminal()?;
        let backend = ratatui::backend::CrosstermBackend::new(std::io::stdout());
        let mut terminal = ratatui::Terminal::new(backend)?;
        event_loop(
            &mut terminal,
            root,
            cfg,
            providers.to_vec(),
            store,
            model,
            vault,
        )
    })();
    leave_terminal()?;
    result
}

fn event_loop(
    terminal: &mut ratatui::DefaultTerminal,
    root: &Path,
    mut cfg: RunConfig,
    mut providers: Vec<String>,
    mut store: SessionStore,
    mut model: String,
    vault: &Vault,
) -> anyhow::Result<()> {
    let mut screen = Screen {
        full_access: cfg.boundary == Boundary::FullAccess,
        entries: transcript(&store)?,
        ..Screen::default()
    };
    let (tx, rx) = mpsc::channel();
    let mut worker = None::<std::thread::JoinHandle<()>>;
    let session_cancel = cfg.cancel.clone();
    let _cancel_on_exit = session_cancel.clone().drop_guard();
    let mut end = 0;
    let mut dirty = true;
    let mut elapsed = None;
    loop {
        for update in rx.try_iter() {
            if matches!(update, Update::ModelsRefreshed(Ok(_)))
                && models::reset_unsupported(&mut cfg, &providers, vault)
            {
                screen.message("Effort", "Reset to auto for this model");
                model = model_label(&providers, vault, &cfg);
            }
            if matches!(update, Update::Finished(Err(_))) {
                if let Some(cache) = cfg.idle_cache.take() {
                    cache.cancel();
                }
            }
            screen.update(update);
            dirty = true;
        }
        if worker
            .as_ref()
            .is_some_and(std::thread::JoinHandle::is_finished)
            && worker.take().is_some_and(|handle| handle.join().is_err())
        {
            dirty = true;
            if let Some(cache) = cfg.idle_cache.take() {
                cache.cancel();
            }
            screen.update(Update::Finished(Err(anyhow::anyhow!(
                "turn worker stopped unexpectedly"
            ))));
        }
        if screen.pause.is_some() && screen.retry_if_ready(chrono::Utc::now()) {
            dirty = true;
        }
        let now = screen
            .active
            .as_ref()
            .map(|turn| turn.started.elapsed().as_secs());
        if dirty || now != elapsed {
            terminal.draw(|frame| {
                end = screen.draw(frame, &model);
            })?;
            elapsed = now;
            dirty = false;
        }
        let interval = screen
            .pause
            .as_ref()
            .map_or(Duration::from_millis(75), usage::Pause::poll_interval);
        if !event::poll(interval)? {
            if screen.active.is_none() && cfg.idle_cache.as_ref().is_some_and(|cache| !cache.poll())
            {
                cfg.idle_cache = None;
            }
            continue;
        }
        dirty = true;
        let event = event::read()?;
        if screen.active.is_none()
            && (matches!(event, Event::Paste(_))
                || matches!(event, Event::Key(key) if key.kind != KeyEventKind::Release))
        {
            if let Some(cache) = cfg.idle_cache.take() {
                cache.cancel();
            }
        }
        let key = match event {
            Event::Paste(text) => {
                screen.paste(&text);
                continue;
            }
            Event::Key(key) if key.kind != KeyEventKind::Release => key,
            _ => continue,
        };
        if screen.pause.is_some() && screen.approvals.is_empty() {
            screen.wait_key(key);
            continue;
        }
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        if let Some(turn) = screen.rewind {
            match key.code {
                KeyCode::Char('y') if !ctrl && key.kind == KeyEventKind::Press => {
                    screen.rewind = None;
                    match git_rewind(root, &store, turn) {
                        Ok(_) => {
                            screen.scroll = None;
                            screen.allowed.clear();
                            screen.message("Rewind", format!("Restored workspace to turn {turn}"));
                        }
                        Err(error) => screen.message("Error", error.to_string()),
                    }
                }
                KeyCode::Char('n') | KeyCode::Esc => screen.rewind = None,
                KeyCode::Char('c') if ctrl => return Ok(()),
                _ => {}
            }
            continue;
        }
        match key.code {
            KeyCode::Char('c') if ctrl && key.kind == KeyEventKind::Press => {
                if screen.active.is_none() {
                    return Ok(());
                }
                screen.cancel_turn();
            }
            KeyCode::Enter if screen.stopping() => {}
            KeyCode::Char('p') if ctrl && screen.approvals.is_empty() && screen.login.is_none() => {
                screen.picker = None;
                screen.selected = 0;
                screen.input = "/".into();
            }
            KeyCode::Char('y' | 'n' | 'a' | 'e')
                if !ctrl
                    && key.kind == KeyEventKind::Press
                    && !screen.approvals.is_empty()
                    && !screen.editing_approval =>
            {
                match key.code {
                    KeyCode::Char('e') => screen.editing_approval = true,
                    KeyCode::Char('a') => screen.resolve_approval(true, true),
                    KeyCode::Char('y') => screen.resolve_approval(true, false),
                    _ => screen.resolve_approval(false, false),
                }
            }
            KeyCode::PageUp if !screen.approvals.is_empty() => {
                screen.approval_scroll = screen.approval_scroll.min(end).saturating_sub(3);
            }
            KeyCode::PageDown if !screen.approvals.is_empty() => {
                screen.approval_scroll = screen.approval_scroll.saturating_add(3).min(end);
            }
            KeyCode::Esc if screen.editing_approval => screen.editing_approval = false,
            KeyCode::Enter if screen.editing_approval => {
                let note = screen.input.trim();
                if !note.is_empty() {
                    match store.steering().submit_text(note) {
                        Ok(()) => {
                            let note = std::mem::take(&mut screen.input);
                            screen.message("Queued steering", note);
                            screen.resolve_approval(false, false);
                        }
                        Err(error) => screen.message("Error", error.to_string()),
                    }
                }
            }
            KeyCode::Enter if !screen.approvals.is_empty() => {}
            KeyCode::Up if !screen.choices().is_empty() => {
                screen.selected = screen.selected.saturating_sub(1);
            }
            KeyCode::Down if !screen.choices().is_empty() => {
                screen.selected = (screen.selected + 1).min(screen.choices().len() - 1);
            }
            KeyCode::Char(c) if !ctrl => {
                screen.selected = 0;
                screen.input.push(c);
            }
            KeyCode::Backspace => {
                screen.input.pop();
                screen.selected = 0;
            }
            KeyCode::PageUp => screen.scroll = Some(screen.scroll.unwrap_or(end).saturating_sub(8)),
            KeyCode::PageDown => {
                screen.scroll = screen
                    .scroll
                    .map(|scroll| scroll.saturating_add(8))
                    .filter(|scroll| *scroll < end);
            }
            KeyCode::End => screen.scroll = None,
            KeyCode::F(2) => screen.expanded = !screen.expanded,
            KeyCode::Esc => {
                screen.input.clear();
                screen.picker = None;
                screen.login = None;
                screen.selected = 0;
            }
            KeyCode::Enter => {
                if let Some(provider) = screen.login.take() {
                    let key = std::mem::take(&mut screen.input);
                    if key.trim().is_empty() {
                        screen.message("Login", "No key entered");
                    } else if key.trim().chars().any(char::is_control) {
                        screen.message("Login", "Expected a single-line key");
                    } else {
                        match vault
                            .store(&provider, key.trim())
                            .and_then(|_| vault.select_provider(&provider))
                        {
                            Ok(_) => {
                                models::activate_login(&mut providers, &provider);
                                if models::reset_unsupported(&mut cfg, &providers, vault) {
                                    screen.message("Effort", "Reset to auto for this model");
                                }
                                screen.allowed.clear();
                                screen.message("Login", format!("Saved credential for {provider}"));
                                model = model_label(&providers, vault, &cfg);
                            }
                            Err(error) => screen.message("Error", error.to_string()),
                        }
                    }
                    continue;
                }
                let from_picker = screen.picker.is_some();
                let input = screen.take_input();
                let input = input.trim();
                match input {
                    "" => {}
                    "/quit" if screen.active.is_none() => return Ok(()),
                    "/clear" => {
                        screen.entries.clear();
                        screen.scroll = None;
                    }
                    "/" | "/help" => screen.input = "/".into(),
                    text if text.starts_with('/') => {
                        if text == "/goal" || text.starts_with("/goal ") {
                            let arg = text.strip_prefix("/goal").unwrap_or("").trim();
                            if arg.eq_ignore_ascii_case("stop") {
                                if screen.active.is_some() {
                                    screen.cancel_turn();
                                    screen.message("Goal", "Stopping goal…");
                                } else {
                                    screen.message("Goal", "No active goal.");
                                }
                            } else if arg.is_empty() || arg.eq_ignore_ascii_case("status") {
                                if let Some(status) = &screen.goal_status {
                                    screen.message("Goal", format!("Active: {status}"));
                                } else {
                                    screen.message("Goal", airlock::goal::last_goal_status(&store));
                                }
                            } else if screen.active.is_some() {
                                screen.message(
                                    "Goal",
                                    "Wait for the active turn to finish, or run /goal stop.",
                                );
                            } else {
                                match airlock::goal::parse_goal_args(arg) {
                                    Ok(goal_cfg) => {
                                        screen.message("Goal", &goal_cfg.objective);
                                        cfg.cancel = session_cancel.child_token();
                                        cfg.idle_cache = provider::IdleCache::from_env(
                                            &cfg.cancel,
                                            store.steering(),
                                        );
                                        screen.begin_turn(cfg.cancel.clone());
                                        screen.goal_status =
                                            Some(format!("Round 1/{}", goal_cfg.max_rounds));
                                        worker = Some(start_goal(
                                            root.to_path_buf(),
                                            cfg.clone(),
                                            store.clone(),
                                            goal_cfg,
                                            providers.to_vec(),
                                            tx.clone(),
                                        ));
                                    }
                                    Err(err) => screen.message("Goal", err),
                                }
                            }
                            continue;
                        }
                        if let Some(source) = models::Refresh::command(text) {
                            match source {
                                Err(error) => screen.message("Models", error.to_string()),
                                Ok(_) if screen.refreshing => {
                                    screen.message("Models", "Refresh in progress")
                                }
                                Ok(source) => {
                                    screen.refreshing = true;
                                    screen.message(
                                        "Models",
                                        format!("Fetching models from {}…", source.source()),
                                    );
                                    let sender = tx.clone();
                                    std::thread::spawn(move || {
                                        let _ = sender.send(Update::ModelsRefreshed(source.run()));
                                    });
                                }
                            }
                            continue;
                        }
                        // Hand the real terminal to the vendor for browser sign-in.
                        if let Some(("/login", arg)) = text.split_once(char::is_whitespace) {
                            let spec = login::alias(arg.trim());
                            if !from_picker && screen.active.is_none() {
                                if let Some(options) = login::methods(spec) {
                                    screen.picker = Some(Picker {
                                        command: "/login".into(),
                                        options: options.into(),
                                    });
                                    continue;
                                }
                            }
                            if subscription_of_spec(spec).is_some() && screen.active.is_none() {
                                leave_terminal()?;
                                let result = login::subscription(vault, spec);
                                enter_terminal()?;
                                terminal.clear()?;
                                if let Err(e) = result {
                                    screen.message("Login", e.to_string());
                                    continue;
                                }
                                models::activate_login(&mut providers, spec);
                                if models::reset_unsupported(&mut cfg, &providers, vault) {
                                    screen.message("Effort", "Reset to auto for this model");
                                }
                                screen.allowed.clear();
                                model = model_label(&providers, vault, &cfg);
                                screen
                                    .message("Login", "Signed in. Use /models to choose a model.");
                                continue;
                            }
                        }
                        let mut workspace = Workspace {
                            root,
                            cfg: &mut cfg,
                            providers: &mut providers,
                            store: &mut store,
                            vault,
                        };
                        match workspace.command(&mut screen, text) {
                            Ok(()) => {
                                model = model_label(&providers, vault, &cfg);
                            }
                            Err(err) => screen.message("Error", err.to_string()),
                        }
                    }
                    text if screen.active.is_some() => match store.steering().submit_text(text) {
                        Ok(()) => screen.message("Queued steering", text),
                        Err(error) => screen.message("Error", error.to_string()),
                    },
                    text => {
                        screen.message("You", text);
                        cfg.cancel = session_cancel.child_token();
                        cfg.idle_cache =
                            provider::IdleCache::from_env(&cfg.cancel, store.steering());
                        screen.begin_turn(cfg.cancel.clone());
                        worker = Some(start_turn(
                            root.to_path_buf(),
                            cfg.clone(),
                            store.clone(),
                            text.to_owned(),
                            providers.to_vec(),
                            tx.clone(),
                        ));
                    }
                }
            }
            _ => {}
        }
    }
}

struct Workspace<'a> {
    root: &'a Path,
    cfg: &'a mut RunConfig,
    providers: &'a mut Vec<String>,
    store: &'a mut SessionStore,
    vault: &'a Vault,
}

impl Workspace<'_> {
    fn command(&mut self, screen: &mut Screen, text: &str) -> anyhow::Result<()> {
        let (cmd, arg) = text.split_once(char::is_whitespace).unwrap_or((text, ""));
        let cmd = if cmd == "/models" { "/model" } else { cmd };
        let arg = arg.trim();
        if screen.active.is_some() {
            anyhow::bail!("Wait for the active turn to finish before running {cmd}.");
        }
        if arg.is_empty() {
            let options = match cmd {
                "/login" => login::choices(),
                "/model" => {
                    let choices = models::choices(self.providers, self.vault);
                    if choices.is_empty() {
                        screen.message(
                            "Models",
                            "No models configured. Use /login to connect a provider.",
                        );
                        return Ok(());
                    }
                    choices
                }
                "/access" => ["host", "full"].map(String::from).to_vec(),
                "/tier" => ["auto", "heavy", "workhorse", "bulk"]
                    .map(String::from)
                    .to_vec(),
                "/effort" => models::effort_choices(self.providers, self.vault),
                "/resume" => airlock::kv::list_sessions(self.root)?,
                "/rewind" => {
                    let mut turns: Vec<_> = self
                        .store
                        .read_all()?
                        .into_iter()
                        .filter(|event| event.kind == "snapshot")
                        .filter_map(|event| event.data["turn"].as_u64())
                        .collect();
                    turns.sort_unstable_by(|a, b| b.cmp(a));
                    turns.dedup();
                    turns.into_iter().map(|turn| turn.to_string()).collect()
                }
                _ => Vec::new(),
            };
            if !options.is_empty() {
                if cmd == "/effort" || cmd == "/tier" {
                    if cmd == "/effort" && options.len() == 1 {
                        screen.message(
                            "Effort",
                            "This model manages its own effort. Use /model to switch.",
                        );
                        return Ok(());
                    }
                    let current = if cmd == "/tier" {
                        self.cfg.tier.map_or("auto", |tier| tier.as_str())
                    } else {
                        self.cfg.effort.map_or("auto", |level| level.as_str())
                    };
                    screen.selected = options.iter().position(|opt| opt == current).unwrap_or(0);
                }
                screen.picker = Some(Picker {
                    command: cmd.to_owned(),
                    options,
                });
                return Ok(());
            }
        }
        match cmd {
            "/model" => {
                let spec = models::select(arg, self.providers, self.vault)?;
                *self.providers = vec![spec];
                if models::reset_unsupported(self.cfg, self.providers, self.vault) {
                    screen.message("Effort", "Reset to auto for this model");
                }
                screen.allowed.clear();
                screen.message("Model", model_label(self.providers, self.vault, self.cfg));
            }
            "/access" => {
                let message = self.cfg.access(arg)?;
                screen.full_access = self.cfg.boundary == Boundary::FullAccess;
                screen.allowed.clear();
                screen.message("Access", message);
            }
            "/tier" => {
                self.cfg.set_tier(arg)?;
                if let Some(level) = self.cfg.effort {
                    screen.message(
                        "Tier",
                        format!(
                            "{arg} · Effort pinned to {}. Use /effort auto to apply the tier.",
                            level.as_str()
                        ),
                    );
                } else {
                    screen.message("Tier", arg);
                }
            }
            "/effort" => {
                self.cfg.effort = models::effort(arg, self.providers, self.vault)?;
                screen.message("Effort", arg);
            }
            "/resume" if arg.is_empty() => screen.message("Sessions", "No saved sessions"),
            "/resume" => {
                let next = SessionStore::resume(self.root, arg)?;
                let entries = transcript(&next)?;
                *self.store = next;
                screen.entries = entries;
                screen.scroll = None;
                screen.allowed.clear();
                screen.meter = None;
                screen.message("Session", format!("Resumed {}", self.store.id));
            }
            "/new" => {
                *self.store = SessionStore::create(self.root)?;
                screen.entries.clear();
                screen.scroll = None;
                screen.allowed.clear();
                screen.meter = None;
                screen.message("Session", format!("Started {}", self.store.id));
            }
            "/rewind" if arg.is_empty() => {
                screen.message("Rewind", "No snapshots for this session")
            }
            "/rewind" => {
                screen.rewind = Some(arg.parse()?);
                screen.input.clear();
            }
            "/status" => {
                let state = airlock::tools::run_git(
                    self.root,
                    &[
                        "status",
                        "--short",
                        "--branch",
                        "--",
                        ".",
                        ":(exclude).airlock",
                    ],
                )
                .unwrap_or_else(|error| error.message);
                screen.message(
                    "Session",
                    format!(
                        "{}\nAccess {}\n{}\n{}",
                        self.store.id,
                        self.cfg.boundary.as_str(),
                        self.root.display(),
                        state.trim()
                    ),
                );
            }
            "/trust" => {
                let trusted = TrustState::trust(self.root)?;
                let policy = airlock::policy::load_policy(self.root, &trusted)?;
                let profiles = airlock::profiles::load_profiles_gated(self.root, true)
                    .map_err(anyhow::Error::msg)?;
                self.cfg.policy = policy;
                self.cfg.profiles = profiles;
                screen.message("Trusted workspace", self.root.display().to_string());
            }
            "/login" => {
                let arg = arg.strip_prefix("api:").unwrap_or(arg);
                anyhow::ensure!(
                    provider::provider_info(arg).is_some(),
                    "Unknown provider {arg}"
                );
                screen.login = Some(arg.to_owned());
            }
            _ => anyhow::bail!("Unknown command {cmd}. Ctrl+P opens commands."),
        }
        Ok(())
    }
}

fn transcript(store: &SessionStore) -> anyhow::Result<Vec<Entry>> {
    Ok(store
        .read_all()?
        .into_iter()
        .filter_map(|event| {
            let (label, text) = match event.kind.as_str() {
                "user" => ("You", event.data["text"].as_str()?.to_owned()),
                "cancelled" => ("Airlock", CANCELLED.to_owned()),
                "goal_start" => (
                    "Goal",
                    event.data["objective"].as_str()?.to_owned(),
                ),
                "goal_end" => (
                    "Goal",
                    format!(
                        "{} ({}/{} rounds): {}",
                        event.data["state"].as_str().unwrap_or("finished"),
                        event.data["rounds_used"].as_u64().unwrap_or(0),
                        event.data["max_rounds"].as_u64().unwrap_or(0),
                        event.data["reason"].as_str().unwrap_or(""),
                    ),
                ),
                "assistant" => (
                    "Airlock",
                    airlock::ir::Msg::from_value(&event.data["msg"])?.text_only(),
                ),
                _ => return None,
            };
            (!text.trim().is_empty()).then_some(Entry::Text(label, text))
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::{backend::TestBackend, Terminal};

    #[test]
    fn paste_is_text_and_cannot_answer_approvals_or_rewinds() {
        let mut screen = Screen::default();
        screen.paste("review\r\n/access full\r/quit");
        assert_eq!(screen.take_input(), "review\n/access full\n/quit");
        screen.rewind = Some(0);
        screen.paste("y");
        assert!(screen.input.is_empty());
        screen.rewind = None;
        let (reply, answer) = mpsc::channel();
        screen.update(Update::Approval(
            HitlRequest {
                tool: "fs.write".into(),
                args_summary: "{}".into(),
                reason: "edit".into(),
                tainted: true,
            },
            reply,
        ));
        screen.paste("a\ny");
        assert!(screen.input.is_empty());
        assert!(answer.try_recv().is_err());
    }

    #[test]
    fn narrow_pickers_distinguish_provider_login_from_model_selection() {
        let mut terminal = Terminal::new(TestBackend::new(27, 9)).unwrap();
        let root = tempfile::tempdir().unwrap();
        let vault = Vault::new(root.path().into());
        for (command, options, expected, filter, selection) in [
            (
                "/login",
                login::choices(),
                "› Claude  subscription",
                "cla",
                "/login sub:claude",
            ),
            (
                "/model",
                models::choices(&["sub:claude:claude-sonnet-5-5".into()], &vault),
                "› claude-sonnet-5-5",
                "opus-5-5",
                "/model claude-opus-5-5",
            ),
        ] {
            let mut screen = Screen {
                picker: Some(Picker {
                    command: command.into(),
                    options,
                }),
                ..Screen::default()
            };
            let frame = terminal
                .draw(|frame| {
                    screen.draw(frame, "model");
                })
                .unwrap();
            let first: String = frame.buffer.content[..27]
                .iter()
                .map(|cell| cell.symbol())
                .collect();
            assert!(first.contains(expected), "{first}");
            if command == "/model" {
                let visible: String = frame
                    .buffer
                    .content
                    .iter()
                    .map(|cell| cell.symbol())
                    .collect();
                assert!(
                    !visible.contains("sub:")
                        && !visible.contains("subscription")
                        && !visible.contains("default"),
                    "{visible}"
                );
            }
            screen.input = filter.into();
            assert_eq!(screen.take_input(), selection);
        }
    }

    #[test]
    fn palette_filters_and_keeps_custom_model_specs() {
        let mut screen = Screen {
            input: "/res".into(),
            ..Screen::default()
        };
        assert_eq!(screen.take_input(), "/resume");
        screen.picker = Some(Picker {
            command: "/model".into(),
            options: vec!["anthropic".into(), "openai".into()],
        });
        screen.input = "openai:custom-model".into();
        assert_eq!(screen.take_input(), "/model openai:custom-model");
    }

    #[test]
    fn resumed_transcript_reads_canonical_assistant_messages() {
        let root = tempfile::tempdir().unwrap();
        let store = SessionStore::create(root.path()).unwrap();
        store
            .append(
                "assistant",
                serde_json::json!({
                    "msg": airlock::ir::Msg::assistant_text("Saved response").to_value()
                }),
            )
            .unwrap();
        assert!(matches!(transcript(&store).unwrap().as_slice(),
            [Entry::Text("Airlock", text)] if text == "Saved response"));
    }

    #[test]
    fn session_approval_matches_the_exact_action() {
        let mut screen = Screen::default();
        let request = HitlRequest {
            tool: "fs.edit".into(),
            args_summary: "{\"path\":\"one\"}".into(),
            reason: "Workspace edit".into(),
            tainted: true,
        };
        let (reply, answer) = mpsc::channel();
        screen.update(Update::Approval(request.clone(), reply));
        screen.resolve_approval(true, true);
        assert!(answer.recv().unwrap());
        let (reply, answer) = mpsc::channel();
        screen.update(Update::Approval(request.clone(), reply));
        assert!(answer.try_recv().unwrap());

        let (reply, answer) = mpsc::channel();
        screen.update(Update::Approval(
            HitlRequest {
                args_summary: "{}".into(),
                ..request
            },
            reply,
        ));
        assert!(answer.try_recv().is_err());
        screen.resolve_approval(false, false);
        assert!(!answer.recv().unwrap());
    }

    #[test]
    fn cancel_denies_pending_and_racing_approvals_and_resets_for_the_next_prompt() {
        let mut screen = Screen::default();
        let cancel = airlock::CancellationToken::new();
        screen.begin_turn(cancel.clone());
        let request = HitlRequest {
            tool: "sh.run".into(),
            args_summary: "{}".into(),
            reason: "network".into(),
            tainted: false,
        };
        let (reply, answer) = mpsc::channel();
        screen.update(Update::Approval(request.clone(), reply));
        screen.editing_approval = true;
        screen.cancel_turn();
        assert!(!answer.try_recv().unwrap());
        assert!(cancel.is_cancelled() && screen.stopping());
        assert!(!screen.editing_approval && screen.approvals.is_empty());
        screen.allowed.push(request.clone());
        let (reply, answer) = mpsc::channel();
        screen.update(Update::Approval(request, reply));
        assert!(!answer.try_recv().unwrap());
        screen.update(Update::Finished(Err(airlock::ToolError::new(
            "cancelled",
            "Turn cancelled",
        )
        .into())));
        assert!(
            matches!(screen.entries.last(), Some(Entry::Text("Airlock", text)) if text == CANCELLED)
        );
        screen.begin_turn(Default::default());
        assert!(!screen.stopping());
    }

    #[test]
    fn access_and_activity_remain_visible_with_long_model_names() {
        let mut terminal = Terminal::new(TestBackend::new(32, 9)).unwrap();
        let mut screen = Screen {
            full_access: true,
            ..Screen::default()
        };
        screen.begin_turn(Default::default());
        for expected in ["Working", "Stopping", "Ready"] {
            let frame = terminal
                .draw(|frame| {
                    screen.draw(frame, &"long-model".repeat(10));
                })
                .unwrap();
            let status: String = frame.buffer.content[8 * 32..]
                .iter()
                .map(|cell| cell.symbol())
                .collect();
            assert!(
                status.starts_with("FULL ACCESS") && status.contains(expected),
                "{status}"
            );
            if screen.stopping() {
                screen.update(Update::Finished(Ok("done".into())));
            } else {
                screen.cancel_turn();
            }
        }
    }

    #[test]
    fn narrow_view_keeps_approval_and_input_visible() {
        let mut terminal = Terminal::new(TestBackend::new(32, 10)).unwrap();
        let mut screen = Screen::default();
        screen.message("You", "Inspect the project");
        screen.scroll = Some(0);
        screen.begin_turn(Default::default());
        screen.update(Update::Approval(
            HitlRequest {
                tool: "fs.edit".into(),
                args_summary: "path: README.md".into(),
                reason: "Workspace edit".into(),
                tainted: true,
            },
            mpsc::channel().0,
        ));
        let frame = terminal
            .draw(|frame| {
                screen.draw(frame, "test model");
            })
            .unwrap();
        let rows: Vec<String> = frame
            .buffer
            .content
            .chunks(32)
            .map(|row| row.iter().map(|cell| cell.symbol()).collect())
            .collect();
        assert!(rows.iter().any(|row| row.contains("Approval required")));
        assert!(rows.iter().any(|row| row.contains("path: README.md")));
        assert!(rows
            .iter()
            .any(|row| row.contains("Y yes  N no  A allow  E steer")));
        assert!(rows[7..9].iter().any(|row| row.starts_with("│")));
        assert!(rows[9].starts_with("test model"));
    }

    #[test]
    fn goal_palette_progress_footer_and_transcript_roundtrip() {
        let mut screen = Screen {
            input: "/go".into(),
            ..Screen::default()
        };
        assert_eq!(screen.take_input(), "/goal");

        screen.begin_turn(Default::default());
        screen.update(Update::GoalProgress("Round 2/4".into()));
        let mut terminal = Terminal::new(TestBackend::new(60, 9)).unwrap();
        let frame = terminal
            .draw(|frame| {
                screen.draw(frame, "test-model");
            })
            .unwrap();
        let status: String = frame.buffer.content[8 * 60..]
            .iter()
            .map(|cell| cell.symbol())
            .collect();
        assert!(status.contains("Goal · Round 2/4"), "{status}");

        screen.update(Update::Finished(Ok("done".into())));
        assert!(screen.goal_status.is_none());

        let root = tempfile::tempdir().unwrap();
        let store = SessionStore::create(root.path()).unwrap();
        store
            .append("goal_start", serde_json::json!({"objective": "ship tests"}))
            .unwrap();
        store
            .append(
                "goal_end",
                serde_json::json!({
                    "state": "completed",
                    "rounds_used": 2,
                    "max_rounds": 4,
                    "reason": "verified"
                }),
            )
            .unwrap();
        let loaded = transcript(&store).unwrap();
        assert!(matches!(
            loaded.as_slice(),
            [Entry::Text("Goal", start), Entry::Text("Goal", end)]
                if start == "ship tests" && end.contains("completed (2/4 rounds): verified")
        ));
    }
}
