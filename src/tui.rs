mod model_picker;
mod render;
mod usage;

use super::*;
use airlock::session::{ResourceMeter, TurnNotice, TurnObserver};
use airlock::tools::{Approver, HitlRequest};
use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use ratatui::layout::{Constraint, Layout};
use ratatui::style::Style;
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Paragraph, Wrap};
use render::{safe, safe_paste, str_width, Theme, TranscriptCache};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Sender};
use std::time::{Duration, Instant};

#[cfg(unix)]
static TERMINATE_REQUESTED: AtomicBool = AtomicBool::new(false);

#[cfg(unix)]
extern "C" fn handle_terminate_signal(_: std::ffi::c_int) {
    TERMINATE_REQUESTED.store(true, Ordering::Release);
}

#[cfg(unix)]
mod unix_signal {
    use super::AtomicBool;
    use std::ffi::c_int;

    const SIGHUP: c_int = 1;
    const SIGTERM: c_int = 15;

    extern "C" {
        fn signal(sig: c_int, handler: usize) -> usize;
    }

    pub(super) struct SignalGuard {
        prev_term: usize,
        prev_hup: usize,
    }

    impl SignalGuard {
        pub(super) fn install() -> Self {
            super::TERMINATE_REQUESTED.store(false, super::Ordering::Release);
            let handler = super::handle_terminate_signal as *const () as usize;
            // SAFETY: signal handler only performs a lock-free atomic store.
            let prev_term = unsafe { signal(SIGTERM, handler) };
            let prev_hup = unsafe { signal(SIGHUP, handler) };
            Self {
                prev_term,
                prev_hup,
            }
        }
    }

    impl Drop for SignalGuard {
        fn drop(&mut self) {
            unsafe {
                signal(SIGTERM, self.prev_term);
                signal(SIGHUP, self.prev_hup);
            }
        }
    }

    pub(super) fn flag() -> &'static AtomicBool {
        &super::TERMINATE_REQUESTED
    }
}

fn termination_requested() -> bool {
    #[cfg(unix)]
    {
        unix_signal::flag().load(Ordering::Acquire)
    }
    #[cfg(not(unix))]
    {
        false
    }
}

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
    ("/models refresh", "Refresh the model catalog"),
    ("/login", "Subscription or API key"),
    ("/providers", "Show providers and key status"),
    ("/access", "Change access for this process"),
    ("/tier", "Choose a starting effort"),
    ("/effort", "Choose reasoning effort"),
    ("/resume", "Open a saved session"),
    ("/sessions", "List saved sessions"),
    ("/new", "Start a fresh session"),
    ("/rewind", "Restore a workspace snapshot"),
    ("/diff", "Show git diffstat"),
    ("/status", "Show session and workspace status"),
    ("/trust", "Trust workspace configuration"),
    ("/clear", "Clear the transcript view"),
    ("/quit", "Exit Airlock"),
];

struct Picker {
    command: String,
    options: Vec<String>,
    descriptions: Vec<String>,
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
    reply_model: Option<String>,
    entries: Vec<Entry>,
    input: String,
    cursor: usize,
    active: Option<ActiveTurn>,
    goal_status: Option<String>,
    pause: Option<usage::Pause>,
    approvals: VecDeque<(HitlRequest, Sender<bool>)>,
    allowed: Vec<HitlRequest>,
    approval_scroll: usize,
    editing_approval: bool,
    scroll: Option<usize>,
    expanded: bool,
    full_access: bool,
    refreshing: bool,
    selected: usize,
    picker: Option<Picker>,
    model_picker: Option<model_picker::ModelPicker>,
    login: Option<String>,
    rewind: Option<u64>,
    workspace_name: String,
    session_id: String,
    render_cache: TranscriptCache,
}

impl Screen {
    fn clamp_cursor(&mut self) {
        self.cursor = self.cursor.min(self.input.len());
        while self.cursor > 0 && !self.input.is_char_boundary(self.cursor) {
            self.cursor -= 1;
        }
    }

    fn insert_char(&mut self, c: char) {
        self.clamp_cursor();
        self.input.insert(self.cursor, c);
        self.cursor += c.len_utf8();
        self.selected = 0;
        if let Some(mp) = &mut self.model_picker {
            mp.reset_selection();
        }
    }

    fn insert_str(&mut self, text: &str) {
        self.clamp_cursor();
        self.input.insert_str(self.cursor, text);
        self.cursor += text.len();
        self.selected = 0;
        if let Some(mp) = &mut self.model_picker {
            mp.reset_selection();
        }
    }

    fn backspace(&mut self) {
        self.clamp_cursor();
        if self.cursor == 0 {
            return;
        }
        let prev = self.input[..self.cursor]
            .char_indices()
            .next_back()
            .map_or(0, |(idx, _)| idx);
        self.input.drain(prev..self.cursor);
        self.cursor = prev;
        self.selected = 0;
        if let Some(mp) = &mut self.model_picker {
            mp.reset_selection();
        }
    }

    fn delete_char(&mut self) {
        self.clamp_cursor();
        if self.cursor >= self.input.len() {
            return;
        }
        let next = self.input[self.cursor..]
            .chars()
            .next()
            .map_or(0, char::len_utf8);
        self.input.drain(self.cursor..self.cursor + next);
        self.selected = 0;
        if let Some(mp) = &mut self.model_picker {
            mp.reset_selection();
        }
    }

    fn move_left(&mut self) {
        self.clamp_cursor();
        if self.cursor == 0 {
            return;
        }
        self.cursor = self.input[..self.cursor]
            .char_indices()
            .next_back()
            .map_or(0, |(idx, _)| idx);
    }

    fn move_right(&mut self) {
        self.clamp_cursor();
        if self.cursor < self.input.len() {
            let next = self.input[self.cursor..]
                .chars()
                .next()
                .map_or(0, char::len_utf8);
            self.cursor += next;
        }
    }

    fn move_home(&mut self) {
        self.cursor = 0;
    }

    fn move_end(&mut self) {
        self.cursor = self.input.len();
    }

    fn delete_word_back(&mut self) {
        self.clamp_cursor();
        if self.cursor == 0 {
            return;
        }
        let mut start = self.cursor;
        while start > 0 {
            let prev = self.input[..start]
                .char_indices()
                .next_back()
                .map_or(0, |(idx, _)| idx);
            if self.input[prev..start].chars().all(char::is_whitespace) {
                start = prev;
            } else {
                break;
            }
        }
        while start > 0 {
            let prev = self.input[..start]
                .char_indices()
                .next_back()
                .map_or(0, |(idx, _)| idx);
            if !self.input[prev..start].chars().all(char::is_whitespace) {
                start = prev;
            } else {
                break;
            }
        }
        self.input.drain(start..self.cursor);
        self.cursor = start;
        self.selected = 0;
        if let Some(mp) = &mut self.model_picker {
            mp.reset_selection();
        }
    }

    fn clear_input(&mut self) {
        self.input.clear();
        self.cursor = 0;
        self.selected = 0;
        if let Some(mp) = &mut self.model_picker {
            mp.reset_selection();
        }
    }

    fn begin_turn(&mut self, cancel: airlock::CancellationToken) {
        self.reply_model = None;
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
            Update::ResponseStarted => {
                self.response.clear();
                self.render_cache.reset_stream();
            }
            Update::TextDelta(text) => self.response.push_str(&text),
            Update::Message(text) => {
                self.response.clear();
                self.render_cache.reset_stream();
                if !text.trim().is_empty() {
                    self.message("Airlock", text);
                }
            }
            Update::Meter(meter) => {
                self.reply_model = display_model(&meter.model).map(|id| match meter.effort {
                    Some(level) => format!("{id} • {}", level.as_str()),
                    None => id,
                });
                self.meter = Some(meter);
            }
            Update::Tool(label, detail) => self.entries.push(Entry::Tool { label, detail }),
            Update::GoalProgress(status) => self.goal_status = Some(status),
            Update::UsageLimit(limit, reply) => {
                self.response.clear();
                self.render_cache.reset_stream();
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
                self.render_cache.reset_stream();
                match result {
                    Ok(text) => {
                        let trimmed = text.trim();
                        match self.entries.last_mut() {
                            Some(Entry::Text("Airlock", prev))
                                if !prev.trim().is_empty() && trimmed == prev.trim() => {}
                            Some(Entry::Text("Airlock", prev))
                                if !prev.trim().is_empty() && text.starts_with(prev.as_str()) =>
                            {
                                *prev = text;
                            }
                            _ => {
                                if !trimmed.is_empty() {
                                    self.message("Airlock", text);
                                }
                            }
                        }
                    }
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
        let cleaned = text.replace("\r\n", "\n").replace('\r', "\n");
        let sanitized = safe_paste(&cleaned);
        self.insert_str(&sanitized);
    }

    fn choices(&self) -> Vec<(&str, &str)> {
        if self.login.is_some() || self.rewind.is_some() || self.model_picker.is_some() {
            return Vec::new();
        }
        let filter = self.input.trim();
        if let Some(picker) = &self.picker {
            let needle = filter.to_ascii_lowercase();
            return picker
                .options
                .iter()
                .enumerate()
                .filter(|(idx, option)| {
                    let desc = picker.descriptions.get(*idx).map_or("", String::as_str);
                    (picker.command == "/login"
                        && (login::label(option)
                            .to_ascii_lowercase()
                            .contains(&needle)
                            || option.contains(&needle)
                            || login::methods(filter)
                                .is_some_and(|methods| methods.contains(option))))
                        || (picker.command == "/model"
                            && option.to_lowercase().contains(&filter.to_lowercase()))
                        || (picker.command == "/resume"
                            && (option.to_ascii_lowercase().contains(&needle)
                                || desc.to_ascii_lowercase().contains(&needle)))
                        || option.starts_with(filter)
                        || option
                            .strip_prefix("sub:")
                            .is_some_and(|cli| cli.starts_with(filter))
                })
                .map(|(idx, option)| {
                    let description = if let Some(desc) = picker.descriptions.get(idx) {
                        desc.as_str()
                    } else if picker.command == "/access" {
                        if option == "full" {
                            "Unrestricted files and network · run limits still apply"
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
            let query = if filter == "/models" { "/model" } else { filter };
            return COMMANDS
                .iter()
                .copied()
                .filter(|(command, _)| command.starts_with(query))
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
        self.clear_input();
        match self.picker.take() {
            Some(picker) => format!("{} {}", picker.command, picked.unwrap_or(text)),
            None => picked.unwrap_or(text),
        }
    }

    fn draw(&mut self, frame: &mut ratatui::Frame<'_>, model: &str) -> usize {
        if let Some(pause) = self.pause.as_ref().filter(|_| self.approvals.is_empty()) {
            pause.draw(frame, model, self.full_access);
            return 0;
        }
        let theme = Theme::current();
        let area = frame.area();
        let show_header = area.height >= 14;
        let (view, input, footer) = if show_header {
            let [header, view, input, footer] = Layout::vertical([
                Constraint::Length(1),
                Constraint::Min(1),
                Constraint::Length(3),
                Constraint::Length(1),
            ])
            .areas(area);
            let mut top = vec![Span::styled("◆ Airlock", theme.accent)];
            if !self.workspace_name.is_empty() {
                top.push(Span::styled(" · ", theme.dim));
                top.push(Span::raw(safe(&self.workspace_name)));
            }
            if !self.session_id.is_empty() {
                let short: String = self.session_id.chars().take(12).collect();
                top.push(Span::styled(format!(" · #{short}"), theme.dim));
            }
            if self.full_access {
                top.push(Span::styled(" · ", theme.dim));
                top.push(Span::styled("[FULL ACCESS]", theme.error));
            } else if self.goal_status.is_some() {
                top.push(Span::styled(" · ", theme.dim));
                top.push(Span::styled("[GOAL]", theme.goal));
            }
            if self.scroll.is_some() {
                top.push(Span::styled(" · ", theme.dim));
                top.push(Span::styled("↑ scrolled (End)", theme.warn));
            }
            frame.render_widget(Paragraph::new(Line::from(top)), header);
            (view, input, footer)
        } else {
            let [view, input, footer] = Layout::vertical([
                Constraint::Min(1),
                Constraint::Length(3),
                Constraint::Length(1),
            ])
            .areas(area);
            (view, input, footer)
        };

        self.render_cache
            .sync(&self.entries, &self.response, theme, view.width);
        let choices = self.choices();
        let model_rows = self
            .model_picker
            .as_ref()
            .filter(|_| self.login.is_none() && self.rewind.is_none())
            .map_or(0u16, |mp| {
                mp.required_height(&self.input, view.height, view.width)
            });
        let rows = if model_rows > 0 {
            usize::from(model_rows)
        } else {
            choices.len().min(usize::from(view.height)).min(12)
        };
        let [history, menu] =
            Layout::vertical([Constraint::Min(0), Constraint::Length(rows as u16)]).areas(view);

        let mut end = if self.entries.is_empty() && self.response.is_empty() {
            if history.height >= 8 && history.width >= 38 {
                let welcome = vec![
                    Line::default(),
                    Line::from(vec![
                        Span::styled("◆ ", theme.accent),
                        Span::styled("Airlock", theme.bold),
                        Span::styled(" — Confined Coding Harness", theme.dim),
                    ]),
                    Line::default(),
                    Line::raw("Ask about this workspace, or launch /goal <objective>."),
                    Line::styled(
                        "Enter send · Shift+Enter newline · Ctrl+P commands · F2 tool details",
                        theme.dim,
                    ),
                ];
                frame.render_widget(Paragraph::new(welcome).wrap(Wrap { trim: false }), history);
            } else {
                frame.render_widget(
                    Paragraph::new("Ask Airlock about this workspace, or press Ctrl+P for commands.")
                        .wrap(Wrap { trim: false }),
                    history,
                );
            }
            0usize
        } else {
            let total = self.render_cache.total_lines(self.expanded);
            let end = total.saturating_sub(usize::from(history.height));
            let offset = if rows > 0 {
                end
            } else {
                self.scroll.unwrap_or(end).min(end)
            };
            let visible =
                self.render_cache
                    .slice_viewport(self.expanded, offset, usize::from(history.height));
            frame.render_widget(Paragraph::new(visible), history);
            end
        };

        // Keep one row per choice. Wrapping a long description in the
        // transcript could push the selected item off a narrow screen.
        if rows > 0 {
            if let Some(mp) = self
                .model_picker
                .as_ref()
                .filter(|_| self.login.is_none() && self.rewind.is_none())
            {
                mp.draw(frame, menu, &self.input, theme);
            } else {
                let selected = self.selected.min(choices.len() - 1);
                let first = (selected + 1).saturating_sub(rows);
                let items: Vec<_> = choices
                    .iter()
                    .enumerate()
                    .skip(first)
                    .take(rows)
                    .map(|(index, (command, desc))| {
                        let name = safe(command);
                        let desc = safe(desc);
                        let text = if desc.is_empty() {
                            name
                        } else if menu.width < 40 && command.starts_with("sub:") {
                            let account = desc.split_whitespace().next().unwrap_or(&name);
                            format!("{account}  subscription")
                        } else {
                            format!("{name}  {desc}")
                        };
                        if index == selected {
                            Line::styled(format!("› {text}"), theme.accent)
                        } else {
                            Line::from(format!("  {text}"))
                        }
                    })
                    .collect();
                frame.render_widget(Paragraph::new(items), menu);
            }
        }

        if let Some((request, _)) = self.approvals.front() {
            let [title, args, actions] = Layout::vertical([
                Constraint::Length(1),
                Constraint::Min(0),
                Constraint::Length(1),
            ])
            .areas(view);
            let badge = if request.tainted { " · tainted" } else { "" };
            let queued = if self.approvals.len() > 1 {
                format!(" (1/{})", self.approvals.len())
            } else {
                String::new()
            };
            frame.render_widget(ratatui::widgets::Clear, view);
            frame.render_widget(
                Paragraph::new(format!(
                    "Approval required · {}{}{}",
                    safe(&request.tool),
                    badge,
                    queued
                ))
                .style(theme.warn),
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
            end = bottom;
            let scroll_u16 = u16::try_from(self.approval_scroll.min(end)).unwrap_or(u16::MAX);
            frame.render_widget(details.scroll((scroll_u16, 0)), args);
            let hints = if self.editing_approval {
                "Enter send · Esc back"
            } else if view.width >= 74 && end > 0 {
                "Y approve   N deny   A allow for session   E steer · PgUp/Dn"
            } else if view.width >= 55 {
                "Y approve   N deny   A allow for session   E steer"
            } else {
                "Y yes  N no  A allow  E steer"
            };
            frame.render_widget(Paragraph::new(hints).style(theme.bold), actions);
        }

        let picker_title;
        let title = if let Some(turn) = self.rewind {
            picker_title = format!(" Restore turn {turn}? Y restore · N back ");
            &picker_title
        } else if let Some(provider) = &self.login {
            picker_title = format!(" API key for {provider} ");
            &picker_title
        } else if let Some(mp) = &self.model_picker {
            picker_title = mp.title(&self.input, input.width);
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
            " Stopping… Ctrl+C again force exits "
        } else if self.active.is_some() {
            " Steer · Ctrl+C stop "
        } else {
            " Prompt "
        };

        self.clamp_cursor();
        let (input_display, cursor_col) = if self.login.is_some() {
            let total_chars = self.input.chars().count();
            let before_chars = self.input[..self.cursor].chars().count();
            ("•".repeat(total_chars), before_chars)
        } else {
            let full = safe(&self.input).replace('\n', " ↵ ");
            let prefix = safe(&self.input[..self.cursor]).replace('\n', " ↵ ");
            let col = str_width(&prefix);
            (full, col)
        };
        let inner_w = usize::from(input.width.saturating_sub(2)).max(1);
        let h_scroll = cursor_col.saturating_sub(inner_w.saturating_sub(1));
        let border_style = if !theme.colored {
            Style::default()
        } else if self.full_access {
            theme.error
        } else if self.editing_approval || self.active.is_some() {
            theme.warn
        } else {
            theme.accent
        };
        frame.render_widget(
            Paragraph::new(Line::from(input_display))
                .scroll((0, u16::try_from(h_scroll).unwrap_or(u16::MAX)))
                .block(
                    Block::bordered()
                        .border_type(BorderType::Rounded)
                        .border_style(border_style)
                        .title(title),
                ),
            input,
        );
        if self.pause.is_none()
            && self.rewind.is_none()
            && (self.approvals.is_empty() || self.editing_approval)
            && input.height >= 3
            && input.width >= 3
        {
            let cx = input
                .x
                .saturating_add(1)
                .saturating_add(u16::try_from(cursor_col.saturating_sub(h_scroll)).unwrap_or(0))
                .min(input.x + input.width.saturating_sub(2));
            frame.set_cursor_position((cx, input.y + 1));
        }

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
            status.push_span(Span::styled("FULL ACCESS · ", theme.error));
        }
        let model = Span::styled(safe(self.reply_model.as_deref().unwrap_or(model)), theme.bold);
        let activity_style = if self.stopping() {
            theme.warn
        } else if self.goal_status.is_some() {
            theme.goal
        } else {
            Style::default()
        };
        let activity = Span::styled(activity, activity_style);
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
    let mut first_err = None;
    let mut capture = |res: std::io::Result<()>| {
        if let Err(err) = res {
            if first_err.is_none() {
                first_err = Some(err);
            }
        }
    };
    capture(crossterm::execute!(
        std::io::stdout(),
        event::DisableBracketedPaste,
        crossterm::cursor::Show,
        crossterm::terminal::LeaveAlternateScreen,
    ));
    capture(crossterm::terminal::disable_raw_mode());
    first_err.map_or(Ok(()), Err)
}

struct ActiveTerminalFlag(std::sync::Arc<AtomicBool>);

impl Drop for ActiveTerminalFlag {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

fn model_label(providers: &[String], vault: &Vault, cfg: &RunConfig) -> String {
    repl::status_label(providers, vault, &cfg.profiles, cfg.effort, cfg.tier)
}

fn format_providers_summary(vault: &Vault) -> String {
    let mut lines = vec!["Subscriptions:".to_owned()];
    for cli in VENDORS {
        let state = if cli.executable().is_some() {
            "installed"
        } else {
            "not installed"
        };
        lines.push(format!("  sub:{:<10} {} · {state}", cli.id(), cli.label()));
    }
    lines.push("API keys:".to_owned());
    for p in provider::catalogue() {
        let state = if std::env::var(p.env_var).is_ok_and(|key| !key.trim().is_empty()) {
            "environment".to_owned()
        } else {
            match vault.get(p.id) {
                Ok(Some(_)) => "stored".to_owned(),
                Ok(None) => "missing".to_owned(),
                Err(e) => format!("unavailable ({e})"),
            }
        };
        lines.push(format!("  {:<12} {state}", p.id));
    }
    if let Ok(Some(active)) = vault.active_provider() {
        lines.push(format!("Default: {active}"));
    }
    lines.join("\n")
}

pub(super) fn run(
    root: &Path,
    cfg: &RunConfig,
    providers: &[String],
    vault: &Vault,
    fresh: bool,
) -> anyhow::Result<()> {
    let store = open_default_session(root, fresh)?;
    run_session(root, cfg, providers, vault, store)
}

pub(super) fn run_session(
    root: &Path,
    cfg: &RunConfig,
    providers: &[String],
    vault: &Vault,
    store: SessionStore,
) -> anyhow::Result<()> {
    let model = model_label(providers, vault, cfg);
    #[cfg(unix)]
    let _signals = unix_signal::SignalGuard::install();
    let tui_active = std::sync::Arc::new(AtomicBool::new(true));
    let _guard = ActiveTerminalFlag(tui_active.clone());
    let hook_active = tui_active.clone();
    let main_thread = std::thread::current().id();
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        if hook_active.load(Ordering::Acquire) && std::thread::current().id() == main_thread {
            let _ = leave_terminal();
        }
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
    tui_active.store(false, Ordering::Release);
    let leave_res = leave_terminal();
    result?;
    leave_res?;
    Ok(())
}

fn is_altgr(modifiers: KeyModifiers) -> bool {
    modifiers.contains(KeyModifiers::CONTROL) && modifiers.contains(KeyModifiers::ALT)
}

impl Screen {
    fn handle_rewind_key(&mut self, key: crossterm::event::KeyEvent, root: &Path, store: &SessionStore) -> Option<bool> {
        let turn = self.rewind?;
        let altgr = is_altgr(key.modifiers);
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL) && !altgr;
        match key.code {
            KeyCode::Char('y' | 'Y') if !ctrl && key.kind == KeyEventKind::Press => {
                self.rewind = None;
                match git_rewind(root, store, turn) {
                    Ok(_) => {
                        self.scroll = None;
                        self.allowed.clear();
                        self.message("Rewind", format!("Restored workspace to turn {turn}"));
                    }
                    Err(error) => self.message("Error", error.to_string()),
                }
            }
            KeyCode::Char('n' | 'N') | KeyCode::Esc if !ctrl => self.rewind = None,
            KeyCode::Char('c' | 'C') if ctrl => return Some(true),
            _ => {}
        }
        Some(false)
    }

    fn handle_approval_modal_key(&mut self, key: crossterm::event::KeyEvent, end: usize) -> bool {
        if self.approvals.is_empty() || self.editing_approval {
            return false;
        }
        let altgr = is_altgr(key.modifiers);
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL) && !altgr;
        let alt = key.modifiers.contains(KeyModifiers::ALT) && !altgr;
        match key.code {
            KeyCode::Char('y' | 'Y') if !ctrl && !alt && key.kind == KeyEventKind::Press => {
                self.resolve_approval(true, false);
            }
            KeyCode::Char('n' | 'N') if !ctrl && !alt && key.kind == KeyEventKind::Press => {
                self.resolve_approval(false, false);
            }
            KeyCode::Char('a' | 'A') if !ctrl && !alt && key.kind == KeyEventKind::Press => {
                self.resolve_approval(true, true);
            }
            KeyCode::Char('e' | 'E') if !ctrl && !alt && key.kind == KeyEventKind::Press => {
                self.editing_approval = true;
            }
            KeyCode::PageUp => {
                self.approval_scroll = self.approval_scroll.min(end).saturating_sub(3);
            }
            KeyCode::PageDown => {
                self.approval_scroll = self.approval_scroll.saturating_add(3).min(end);
            }
            _ => {}
        }
        true
    }

    fn handle_composer_key(&mut self, key: crossterm::event::KeyEvent, end: usize) -> bool {
        let altgr = is_altgr(key.modifiers);
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL) && !altgr;
        let alt = key.modifiers.contains(KeyModifiers::ALT) && !altgr;
        let shift = key.modifiers.contains(KeyModifiers::SHIFT);
        if let Some(mp) = &mut self.model_picker {
            let filter = self.input.clone();
            match key.code {
                KeyCode::Tab => {
                    mp.next_tab();
                    return true;
                }
                KeyCode::BackTab => {
                    mp.prev_tab();
                    return true;
                }
                KeyCode::Right if !ctrl && !alt && self.input.is_empty() => {
                    mp.next_tab();
                    return true;
                }
                KeyCode::Left if !ctrl && !alt && self.input.is_empty() => {
                    mp.prev_tab();
                    return true;
                }
                KeyCode::Char('l' | 'L') if ctrl => {
                    mp.toggle_show_all();
                    return true;
                }
                KeyCode::F(3) => {
                    mp.toggle_show_all();
                    return true;
                }
                KeyCode::Up => {
                    mp.move_up();
                    return true;
                }
                KeyCode::Down => {
                    let len = mp.visible_rows(&filter).len();
                    mp.move_down(len);
                    return true;
                }
                KeyCode::PageUp => {
                    let len = mp.visible_rows(&filter).len();
                    mp.page_up(len.clamp(1, 12));
                    return true;
                }
                KeyCode::PageDown => {
                    let len = mp.visible_rows(&filter).len();
                    mp.page_down(len, len.clamp(1, 12));
                    return true;
                }
                _ => {}
            }
        }
        match key.code {
            KeyCode::Enter if shift => self.insert_char('\n'),
            KeyCode::Char('j' | 'J') if ctrl => self.insert_char('\n'),
            KeyCode::Char('a' | 'A') if ctrl => self.move_home(),
            KeyCode::Char('e' | 'E') if ctrl => self.move_end(),
            KeyCode::Char('w' | 'W') if ctrl => self.delete_word_back(),
            KeyCode::Char('u' | 'U') if ctrl => self.clear_input(),
            KeyCode::Left if !ctrl && !alt => self.move_left(),
            KeyCode::Right if !ctrl && !alt => self.move_right(),
            KeyCode::Home if !ctrl && !alt => self.move_home(),
            KeyCode::Delete if !ctrl && !alt => self.delete_char(),
            KeyCode::Up if !self.choices().is_empty() => {
                self.selected = self.selected.saturating_sub(1);
            }
            KeyCode::Down if !self.choices().is_empty() => {
                self.selected = (self.selected + 1).min(self.choices().len() - 1);
            }
            KeyCode::PageUp if !self.choices().is_empty() => {
                let page = self.choices().len().clamp(1, 12);
                self.selected = self.selected.saturating_sub(page);
            }
            KeyCode::PageDown if !self.choices().is_empty() => {
                let len = self.choices().len();
                let page = len.clamp(1, 12);
                self.selected = (self.selected + page).min(len - 1);
            }
            KeyCode::Char(c) if !ctrl && !alt => self.insert_char(c),
            KeyCode::Backspace => self.backspace(),
            KeyCode::PageUp => {
                self.scroll = Some(self.scroll.unwrap_or(end).saturating_sub(8));
            }
            KeyCode::PageDown => {
                self.scroll = self
                    .scroll
                    .map(|scroll| scroll.saturating_add(8))
                    .filter(|scroll| *scroll < end);
            }
            KeyCode::End if !self.input.is_empty() => self.move_end(),
            KeyCode::End => self.scroll = None,
            KeyCode::F(2) => self.expanded = !self.expanded,
            KeyCode::Esc => {
                self.clear_input();
                self.picker = None;
                self.model_picker = None;
                self.login = None;
            }
            _ => return false,
        }
        true
    }
}

fn finish_worker(worker: Option<std::thread::JoinHandle<()>>, cancel: &airlock::CancellationToken) {
    cancel.cancel();
    let Some(handle) = worker else { return };
    let deadline = Instant::now() + Duration::from_millis(250);
    while !handle.is_finished() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    if handle.is_finished() {
        let _ = handle.join();
    }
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
    let workspace_name = root
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| !n.is_empty())
        .unwrap_or("workspace")
        .to_owned();
    let mut screen = Screen {
        full_access: cfg.boundary == Boundary::FullAccess,
        workspace_name,
        session_id: store.id.clone(),
        ..Screen::default()
    };
    screen.load_transcript(&store, &providers)?;
    let (tx, rx) = mpsc::channel();
    let mut worker = None::<std::thread::JoinHandle<()>>;
    let session_cancel = cfg.cancel.clone();
    let _cancel_on_exit = session_cancel.clone().drop_guard();
    let mut end = 0usize;
    let mut dirty = true;
    let mut elapsed = None;
    loop {
        if termination_requested() {
            screen.cancel_turn();
            finish_worker(worker.take(), &session_cancel);
            return Ok(());
        }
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
        let interval = if let Some(pause) = &screen.pause {
            pause.poll_interval()
        } else if screen.active.is_some() || screen.refreshing {
            Duration::from_millis(60)
        } else if cfg.idle_cache.is_some() {
            Duration::from_millis(250)
        } else {
            Duration::from_millis(500)
        };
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
            Event::Resize(_, _) => continue,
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
        if let Some(should_exit) = screen.handle_rewind_key(key, root, &store) {
            if should_exit {
                finish_worker(worker.take(), &session_cancel);
                return Ok(());
            }
            continue;
        }
        let altgr = is_altgr(key.modifiers);
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL) && !altgr;
        match key.code {
            KeyCode::Char('c' | 'C') if ctrl && key.kind == KeyEventKind::Press => {
                if screen.active.is_none() || screen.stopping() {
                    finish_worker(worker.take(), &session_cancel);
                    return Ok(());
                }
                screen.cancel_turn();
                screen.message("Airlock", "Stopping… press Ctrl+C again to force exit.");
            }
            KeyCode::Enter if screen.stopping() => {}
            KeyCode::Char('p' | 'P')
                if ctrl && screen.approvals.is_empty() && screen.login.is_none() =>
            {
                screen.picker = None;
                screen.model_picker = None;
                screen.selected = 0;
                screen.input = "/".into();
                screen.cursor = 1;
            }
            KeyCode::Char('f' | 'F')
                if ctrl
                    && screen.model_picker.is_some()
                    && screen.approvals.is_empty()
                    && screen.login.is_none() =>
            {
                if let Some(mp) = &mut screen.model_picker {
                    mp.toggle_favorite(&screen.input, vault);
                }
            }
            _ if screen.handle_approval_modal_key(key, end) => {}
            KeyCode::Esc if screen.editing_approval => screen.editing_approval = false,
            KeyCode::Enter if screen.editing_approval => {
                let note = screen.input.trim();
                if !note.is_empty() {
                    match store.steering().submit_text(note) {
                        Ok(()) => {
                            let note = std::mem::take(&mut screen.input);
                            screen.cursor = 0;
                            screen.message("Queued steering", note);
                            screen.resolve_approval(false, false);
                        }
                        Err(error) => screen.message("Error", error.to_string()),
                    }
                }
            }
            KeyCode::Enter if !screen.approvals.is_empty() => {}
            _ if screen.handle_composer_key(key, end) => {}
            KeyCode::Enter => {
                if let Some(provider) = screen.login.take() {
                    let key = std::mem::take(&mut screen.input);
                    screen.cursor = 0;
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
                                models::record_connected(vault, &provider);
                                models::activate_login(&mut providers, &provider);
                                screen.reply_model = None;
                                if models::reset_unsupported(&mut cfg, &providers, vault) {
                                    screen.message("Effort", "Reset to auto for this model");
                                }
                                screen.allowed.clear();
                                let env_note = provider::provider_info(&provider)
                                    .filter(|info| {
                                        std::env::var(info.env_var)
                                            .is_ok_and(|val| !val.trim().is_empty())
                                    })
                                    .map(|info| {
                                        format!(
                                            " (note: {} is set in this shell and takes precedence)",
                                            info.env_var
                                        )
                                    })
                                    .unwrap_or_default();
                                screen.message(
                                    "Login",
                                    format!("Saved credential for {provider}{env_note}"),
                                );
                                model = model_label(&providers, vault, &cfg);
                            }
                            Err(error) => screen.message("Error", error.to_string()),
                        }
                    }
                    continue;
                }
                if let Some(mp) = &mut screen.model_picker {
                    match mp.accept(&screen.input) {
                        model_picker::AcceptOutcome::ExpandAll => {
                            continue;
                        }
                        model_picker::AcceptOutcome::Command(cmd) => {
                            screen.model_picker = None;
                            screen.clear_input();
                            if cmd.is_empty() {
                                continue;
                            }
                            let mut workspace = Workspace {
                                root,
                                cfg: &mut cfg,
                                providers: &mut providers,
                                store: &mut store,
                                vault,
                            };
                            match workspace.command(&mut screen, &cmd) {
                                Ok(()) => {
                                    screen.session_id.clone_from(&store.id);
                                    model = model_label(&providers, vault, &cfg);
                                }
                                Err(err) => screen.message("Error", err.to_string()),
                            }
                            continue;
                        }
                    }
                }
                let from_picker = screen.picker.is_some();
                let input = screen.take_input();
                let input = input.trim();
                match input {
                    "" => {}
                    "/quit" | "/q" | "/exit" if screen.active.is_none() => {
                        finish_worker(worker.take(), &session_cancel);
                        return Ok(());
                    }
                    "/clear" => {
                        screen.entries.clear();
                        screen.render_cache.clear();
                        screen.scroll = None;
                    }
                    "/" | "/help" => {
                        screen.input = "/".into();
                        screen.cursor = 1;
                    }
                    text if text.starts_with("//") && screen.active.is_none() => {
                        let escaped = &text[1..];
                        screen.message("You", escaped);
                        cfg.cancel = session_cancel.child_token();
                        cfg.idle_cache =
                            provider::IdleCache::from_env(&cfg.cancel, store.steering());
                        screen.begin_turn(cfg.cancel.clone());
                        worker = Some(start_turn(
                            root.to_path_buf(),
                            cfg.clone(),
                            store.clone(),
                            escaped.to_owned(),
                            providers.to_vec(),
                            tx.clone(),
                        ));
                    }
                    text if text.starts_with("//") => {
                        let escaped = &text[1..];
                        match store.steering().submit_text(escaped) {
                            Ok(()) => screen.message("Queued steering", escaped),
                            Err(error) => screen.message("Error", error.to_string()),
                        }
                    }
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
                                        let outcome = std::panic::catch_unwind(
                                            std::panic::AssertUnwindSafe(|| source.run()),
                                        )
                                        .unwrap_or_else(|_| {
                                            Err(anyhow::anyhow!("model refresh worker panicked"))
                                        });
                                        let _ = sender.send(Update::ModelsRefreshed(outcome));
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
                                        descriptions: Vec::new(),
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
                                screen.reply_model = None;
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
                                screen.session_id.clone_from(&store.id);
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
            if cmd == "/model" {
                if let Some(mp) = model_picker::ModelPicker::open(self.providers, self.vault) {
                    screen.model_picker = Some(mp);
                } else {
                    screen.message(
                        "Models",
                        "No models configured. Use /login to connect a provider.",
                    );
                }
                return Ok(());
            }
            let options = match cmd {
                "/login" => login::choices(),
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
                let descriptions = if cmd == "/resume" {
                    options
                        .iter()
                        .map(|id| {
                            airlock::kv::session_summary(self.root, id)
                                .label(id == &self.store.id)
                        })
                        .collect()
                } else {
                    Vec::new()
                };
                screen.picker = Some(Picker {
                    command: cmd.to_owned(),
                    options,
                    descriptions,
                });
                return Ok(());
            }
        }
        match cmd {
            "/model" if arg.eq_ignore_ascii_case("all") || arg == "--full" => {
                if let Some(mut mp) = model_picker::ModelPicker::open(self.providers, self.vault) {
                    mp.set_show_all(true);
                    screen.model_picker = Some(mp);
                } else {
                    screen.message(
                        "Models",
                        "No models configured. Use /login to connect a provider.",
                    );
                }
            }
            "/model" => {
                let spec = models::select(arg, self.providers, self.vault)?;
                models::record_selection(self.vault, &spec);
                *self.providers = vec![spec];
                screen.reply_model = None;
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
                screen.reply_model = None;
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
                screen.reply_model = None;
                screen.message("Effort", arg);
            }
            "/resume" if arg.is_empty() => screen.message("Sessions", "No saved sessions"),
            "/resume" => {
                let id = requested_session(self.root, Some(arg))?;
                let next = SessionStore::resume(self.root, &id)?;
                screen.load_transcript(&next, self.providers)?;
                *self.store = next;
                screen.session_id.clone_from(&self.store.id);
                screen.render_cache.clear();
                screen.scroll = None;
                screen.allowed.clear();
                screen.meter = None;
                screen.message("Session", format!("Resumed {}", self.store.id));
            }
            "/new" => {
                *self.store = SessionStore::create(self.root)?;
                screen.session_id.clone_from(&self.store.id);
                screen.entries.clear();
                screen.reply_model = None;
                screen.render_cache.clear();
                screen.scroll = None;
                screen.allowed.clear();
                screen.meter = None;
                screen.message("Session", format!("Started {}", self.store.id));
            }
            "/rewind" if arg.is_empty() => {
                screen.message("Rewind", "No snapshots for this session")
            }
            "/rewind" => {
                let turn: u64 = arg.parse().map_err(|_| {
                    anyhow::anyhow!("Expected a snapshot turn number, e.g. /rewind 1")
                })?;
                let snaps = self.store.snapshots()?;
                anyhow::ensure!(
                    snaps.contains_key(&turn),
                    "No snapshot found for turn {turn}."
                );
                screen.rewind = Some(turn);
                screen.clear_input();
            }
            "/sessions" => {
                let sessions = airlock::kv::list_sessions(self.root)?;
                let body = if sessions.is_empty() {
                    "(none)".to_owned()
                } else {
                    sessions
                        .iter()
                        .map(|id| {
                            let label = airlock::kv::session_summary(self.root, id)
                                .label(id == &self.store.id);
                            format!("{id}  {label}")
                        })
                        .collect::<Vec<_>>()
                        .join("\n")
                };
                screen.message("Sessions", body);
            }
            "/providers" => {
                screen.message("Providers", format_providers_summary(self.vault));
            }
            "/diff" => {
                let diff = airlock::tools::run_git(
                    self.root,
                    &[
                        "diff",
                        "--stat",
                        "--no-ext-diff",
                        "--",
                        ".",
                        ":(exclude).airlock",
                    ],
                )
                .unwrap_or_else(|error| error.message);
                let out = if diff.trim().is_empty() {
                    "Working tree clean.".to_owned()
                } else {
                    diff.trim().to_owned()
                };
                screen.message("Diff", out);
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
                let target = if arg.is_empty() {
                    self.root.to_path_buf()
                } else {
                    let path = Path::new(arg);
                    if path.is_relative() {
                        self.root.join(path)
                    } else {
                        path.to_path_buf()
                    }
                };
                let trusted = TrustState::trust(&target)?;
                let is_trusted = trusted.is_trusted(self.root);
                let policy = airlock::policy::load_policy(self.root, &trusted)?;
                let profiles = airlock::profiles::load_profiles_gated(self.root, is_trusted)
                    .map_err(anyhow::Error::msg)?;
                let mcp_servers = airlock::mcp::load_mcp_servers(self.root, is_trusted)
                    .map_err(anyhow::Error::msg)?;
                self.cfg.policy = policy;
                self.cfg.profiles = profiles;
                self.cfg.mcp_servers = mcp_servers;
                screen.message("Trusted workspace", target.display().to_string());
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

fn display_model(id: &str) -> Option<String> {
    (id != "default" && models::valid_model_id(id) && !id.contains("://"))
        .then(|| airlock::security::redact(id).into_owned())
}

impl Screen {
    fn load_transcript(&mut self, store: &SessionStore, providers: &[String]) -> anyhow::Result<()> {
        let events = store.read_all()?;
        // History is display-only. Never use it to select a provider or
        // override an explicit model choice for the next request.
        self.reply_model = if subscription_for(providers).is_some()
            && providers.first().and_then(|s| models::subscription_model(s)).is_none()
        {
            events.iter().rev().find(|e| e.kind == "assistant")
                .and_then(|e| display_model(e.data["model"].as_str()?))
                .map(|id| format!("{id} (last reply)"))
        } else {
            None
        };
        self.entries = transcript(events);
        Ok(())
    }
}

fn transcript(events: Vec<airlock::kv::Event>) -> Vec<Entry> {
    events
        .into_iter()
        .filter_map(|event| match event.kind.as_str() {
            "user" => {
                let text = event.data["text"].as_str()?.to_owned();
                (!text.trim().is_empty()).then_some(Entry::Text("You", text))
            }
            "cancelled" => Some(Entry::Text("Airlock", CANCELLED.to_owned())),
            "goal_start" => {
                let obj = event.data["objective"].as_str()?.to_owned();
                (!obj.trim().is_empty()).then_some(Entry::Text("Goal", obj))
            }
            "goal_end" => Some(Entry::Text(
                "Goal",
                format!(
                    "{} ({}/{} rounds): {}",
                    event.data["state"].as_str().unwrap_or("finished"),
                    event.data["rounds_used"].as_u64().unwrap_or(0),
                    event.data["max_rounds"].as_u64().unwrap_or(0),
                    event.data["reason"].as_str().unwrap_or(""),
                ),
            )),
            "steering" => {
                let text = event.data["text"].as_str()?.to_owned();
                (!text.trim().is_empty()).then_some(Entry::Text("Queued steering", text))
            }
            "rewind" => {
                let turn = event.data["turn"].as_u64().unwrap_or(0);
                Some(Entry::Text(
                    "Rewind",
                    format!("Restored workspace to turn {turn}"),
                ))
            }
            "clarify" => {
                let q = event.data["question"].as_str().unwrap_or("");
                (!q.trim().is_empty())
                    .then_some(Entry::Text("Airlock", format!("[awaiting clarification] {q}")))
            }
            "handoff" => serde_json::from_value::<airlock::handoff::Handoff>(event.data)
                .ok()
                .map(|h| Entry::Text("Airlock", h.render())),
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
                            .collect::<Vec<_>>()
                            .join(", ")
                    })
                    .unwrap_or_default();
                let label = if calls.is_empty() {
                    format!("exec · {status}")
                } else {
                    format!("exec ({calls}) · {status}")
                };
                let code = event.data["code"].as_str().unwrap_or("");
                let ledger: Vec<String> = event.data["result"]["ledger"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|v| v.as_str().map(str::to_owned))
                    .collect();
                let detail = if ledger.is_empty() {
                    code.to_owned()
                } else if code.is_empty() {
                    ledger.join("\n")
                } else {
                    format!("{code}\n{}", ledger.join("\n"))
                };
                Some(Entry::Tool { label, detail })
            }
            "assistant" => {
                let text = airlock::ir::Msg::from_value(&event.data["msg"])?.text_only();
                (!text.trim().is_empty()).then_some(Entry::Text("Airlock", text))
            }
            _ => None,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::{backend::TestBackend, Terminal};

    #[test]
    fn footer_distinguishes_resumed_live_and_explicit_models() {
        let root = tempfile::tempdir().unwrap();
        let store = SessionStore::create(root.path()).unwrap();
        store.append("assistant", serde_json::json!({
            "model": "gpt-6.1-sol", "msg": airlock::ir::Msg::assistant_text("done")
        })).unwrap();
        store.append("completed", serde_json::json!({})).unwrap();
        let mut screen = Screen::default();
        let mut terminal = Terminal::new(TestBackend::new(96, 12)).unwrap();
        let mut footer = |screen: &mut Screen, selected| {
            let frame = terminal.draw(|frame| { screen.draw(frame, selected); }).unwrap();
            frame.buffer.content.chunks(96).last().unwrap().iter()
                .map(|c| c.symbol()).collect::<String>()
        };
        let default = "Gemini default • auto";
        screen.load_transcript(&store, &["sub:gemini".into()]).unwrap();
        let line = footer(&mut screen, default);
        assert!(line.contains("gpt-6.1-sol (last reply)") && !line.contains("Gemini"), "{line}");

        screen.begin_turn(Default::default());
        assert!(footer(&mut screen, default).contains(default));
        screen.update(Update::Meter(ResourceMeter {
            model: "gemini-4-neon".into(),
            effort: Some(airlock::ir::Effort::Low),
            ..Default::default()
        }));
        screen.update(Update::Finished(Ok("done".into())));
        let line = footer(&mut screen, default);
        assert!(line.contains("gemini-4-neon • low") && !line.contains("last reply"), "{line}");
        screen.load_transcript(&store, &["sub:codex:gpt-6.2-sol".into()]).unwrap();
        assert!(footer(&mut screen, "gpt-6.2-sol").contains("gpt-6.2-sol"));
        assert!(display_model("https://host/key").is_none());
        assert!(display_model("fake\nlabel").is_none());
    }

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
                    descriptions: Vec::new(),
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
            descriptions: Vec::new(),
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
        assert!(matches!(transcript(store.read_all().unwrap()).as_slice(),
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
        let loaded = transcript(store.read_all().unwrap());
        assert!(matches!(
            loaded.as_slice(),
            [Entry::Text("Goal", start), Entry::Text("Goal", end)]
                if start == "ship tests" && end.contains("completed (2/4 rounds): verified")
        ));
    }

    #[test]
    fn cached_renderer_supports_large_usize_scroll_and_incremental_stream() {
        let mut screen = Screen::default();
        for i in 0..70_000usize {
            if i % 1000 == 0 {
                screen.message("Airlock", format!("Batch {i}\n{}", "line\n".repeat(998)));
            }
        }
        let mut terminal = Terminal::new(TestBackend::new(40, 10)).unwrap();
        let mut max_offset = 0;
        terminal
            .draw(|frame| {
                max_offset = screen.draw(frame, "model");
            })
            .unwrap();
        assert!(max_offset > usize::from(u16::MAX), "expected >65535 lines, got {max_offset}");
        screen.scroll = Some(max_offset);
        let frame = terminal
            .draw(|frame| {
                screen.draw(frame, "model");
            })
            .unwrap();
        let bottom: String = frame.buffer.content[5 * 40..6 * 40]
            .iter()
            .map(|c| c.symbol())
            .collect();
        assert!(bottom.contains("line") || bottom.trim().is_empty(), "{bottom}");

        screen.entries.clear();
        screen.render_cache.clear();
        screen.scroll = None;
        screen.update(Update::TextDelta("First ".into()));
        screen.update(Update::TextDelta("line\nSecond ".into()));
        screen.update(Update::TextDelta("line".into()));
        let frame = terminal
            .draw(|frame| {
                screen.draw(frame, "model");
            })
            .unwrap();
        let visible: String = frame.buffer.content.iter().map(|c| c.symbol()).collect();
        assert!(visible.contains("First line") && visible.contains("Second line"), "{visible}");
    }

    #[test]
    fn safe_strips_ansi_and_bidi_while_paste_preserves_tabs() {
        let dirty = "a\tb\x1b[31mred\x1b[0m\u{202E}spoof\x1b]0;osc\x07";
        assert_eq!(safe_paste(dirty), "a\tbredspoof");
        assert_eq!(safe(dirty), "a    bredspoof");

        let mut screen = Screen::default();
        screen.paste("col1\tcol2\n");
        assert_eq!(screen.input, "col1\tcol2\n");

        let theme = Theme {
            colored: false,
            accent: Style::default(),
            user: Style::default(),
            assistant: Style::default(),
            goal: Style::default(),
            info: Style::default(),
            warn: Style::default(),
            error: Style::default(),
            dim: Style::default(),
            bold: Style::default(),
        };
        let md = render::markdown("Run `date\n# Heading\n- bullet", theme, 40);
        let rendered: Vec<String> = md.iter().map(|l| l.to_string()).collect();
        assert_eq!(rendered[0], "Run `date");
        assert_eq!(rendered[1], "Heading");
        assert_eq!(rendered[2], "• bullet");
    }

    #[test]
    fn approval_modal_accepts_uppercase_and_blocks_leaked_input() {
        let mut screen = Screen::default();
        let (reply, answer) = mpsc::channel();
        screen.update(Update::Approval(
            HitlRequest {
                tool: "sh.run".into(),
                args_summary: "{}".into(),
                reason: "network".into(),
                tainted: false,
            },
            reply,
        ));
        assert!(screen.handle_approval_modal_key(
            crossterm::event::KeyEvent::new(KeyCode::Char('X'), KeyModifiers::SHIFT),
            0
        ));
        assert!(screen.handle_approval_modal_key(
            crossterm::event::KeyEvent::new(KeyCode::Backspace, KeyModifiers::NONE),
            0
        ));
        assert!(screen.input.is_empty());
        assert!(screen.handle_approval_modal_key(
            crossterm::event::KeyEvent::new(KeyCode::Char('Y'), KeyModifiers::SHIFT),
            0
        ));
        assert!(answer.recv().unwrap());
        assert!(screen.approvals.is_empty());
    }

    #[test]
    fn composer_cursor_editing_and_altgr_input() {
        let mut screen = Screen::default();
        for c in "hello wrld".chars() {
            assert!(screen.handle_composer_key(
                crossterm::event::KeyEvent::new(KeyCode::Char(c), KeyModifiers::NONE),
                0
            ));
        }
        for _ in 0..3 {
            screen.handle_composer_key(
                crossterm::event::KeyEvent::new(KeyCode::Left, KeyModifiers::NONE),
                0,
            );
        }
        screen.handle_composer_key(
            crossterm::event::KeyEvent::new(KeyCode::Char('o'), KeyModifiers::NONE),
            0,
        );
        assert_eq!(screen.input, "hello world");

        // Windows AltGr reports CONTROL | ALT when typing `{`.
        screen.handle_composer_key(
            crossterm::event::KeyEvent::new(KeyCode::End, KeyModifiers::NONE),
            0,
        );
        screen.handle_composer_key(
            crossterm::event::KeyEvent::new(
                KeyCode::Char('{'),
                KeyModifiers::CONTROL | KeyModifiers::ALT,
            ),
            0,
        );
        assert_eq!(screen.input, "hello world{");

        screen.handle_composer_key(
            crossterm::event::KeyEvent::new(KeyCode::Char('w'), KeyModifiers::CONTROL),
            0,
        );
        assert_eq!(screen.input, "hello ");

        screen.handle_composer_key(
            crossterm::event::KeyEvent::new(KeyCode::Home, KeyModifiers::NONE),
            0,
        );
        screen.handle_composer_key(
            crossterm::event::KeyEvent::new(KeyCode::Delete, KeyModifiers::NONE),
            0,
        );
        assert_eq!(screen.input, "ello ");

        screen.handle_composer_key(
            crossterm::event::KeyEvent::new(KeyCode::Enter, KeyModifiers::SHIFT),
            0,
        );
        assert_eq!(screen.input, "\nello ");

        screen.handle_composer_key(
            crossterm::event::KeyEvent::new(KeyCode::Char('u'), KeyModifiers::CONTROL),
            0,
        );
        assert!(screen.input.is_empty());
        assert_eq!(screen.cursor, 0);
    }

    #[test]
    fn resumed_transcript_restores_tools_steering_and_handoff() {
        let root = tempfile::tempdir().unwrap();
        let store = SessionStore::create(root.path()).unwrap();
        store
            .append("steering", serde_json::json!({"text": "check tests too"}))
            .unwrap();
        store
            .append(
                "tool",
                serde_json::json!({
                    "code": "await tools.fs.read({path:'src/lib.rs'});",
                    "is_error": false,
                    "result": { "calls": ["fs.read"], "ledger": ["[DONE] fs.read"] }
                }),
            )
            .unwrap();
        store
            .append(
                "handoff",
                serde_json::to_value(airlock::handoff::Handoff::new(
                    &["src/lib.rs"],
                    &["cargo test"],
                    &[],
                ))
                .unwrap(),
            )
            .unwrap();
        let loaded = transcript(store.read_all().unwrap());
        assert_eq!(loaded.len(), 3);
        assert!(matches!(&loaded[0], Entry::Text("Queued steering", t) if t == "check tests too"));
        assert!(matches!(&loaded[1], Entry::Tool { label, detail } if label == "exec (fs.read) · Done" && detail.contains("[DONE] fs.read")));
        assert!(matches!(&loaded[2], Entry::Text("Airlock", t) if t.contains("changed:")));
    }

    #[test]
    fn screen_model_command_opens_tabbed_picker_and_switches_providers() {
        let root = tempfile::tempdir().unwrap();
        let vault_dir = tempfile::tempdir().unwrap();
        let vault = Vault::new(vault_dir.path().to_path_buf());
        vault.store("openai", "key-openai").unwrap();
        vault.store("anthropic", "key-anthropic").unwrap();
        vault.store("gemini", "key-gemini").unwrap();
        vault.store("openrouter", "key-or").unwrap();

        let mut cfg = RunConfig {
            cancel: Default::default(),
            idle_cache: None,
            hitl: "prompt".into(),
            deadline_ms: 60_000,
            boundary: Boundary::Host,
            tier: None,
            effort: None,
            stream: false,
            speed: Speed::Standard,
            policy: PolicyConfig::default(),
            profiles: airlock::profiles::Profiles::empty(),
            mcp_servers: Default::default(),
        };
        let mut providers = vec!["openai".to_owned()];
        let mut store = SessionStore::create(root.path()).unwrap();
        let mut screen = Screen::default();

        {
            let mut ws = Workspace {
                root: root.path(),
                cfg: &mut cfg,
                providers: &mut providers,
                store: &mut store,
                vault: &vault,
            };
            ws.command(&mut screen, "/model").unwrap();
        }
        assert!(screen.model_picker.is_some());

        let mut terminal = Terminal::new(TestBackend::new(78, 12)).unwrap();
        let frame = terminal
            .draw(|frame| {
                screen.draw(frame, "gpt-6.1-terra");
            })
            .unwrap();
        let visible: String = frame.buffer.content.iter().map(|c| c.symbol()).collect();
        assert!(visible.contains("[OpenAI]"), "{visible}");
        assert!(visible.contains("Show all"), "{visible}");

        // Tab switches provider tab; Ctrl+L toggles full list; Esc closes cleanly.
        assert!(screen.handle_composer_key(
            crossterm::event::KeyEvent::new(KeyCode::Tab, KeyModifiers::NONE),
            0
        ));
        assert!(screen.handle_composer_key(
            crossterm::event::KeyEvent::new(KeyCode::Char('l'), KeyModifiers::CONTROL),
            0
        ));
        let frame = terminal
            .draw(|frame| {
                screen.draw(frame, "gpt-6.1-terra");
            })
            .unwrap();
        let after_tab: String = frame.buffer.content.iter().map(|c| c.symbol()).collect();
        assert!(after_tab.contains("[Anthropic]"), "{after_tab}");

        assert!(screen.handle_composer_key(
            crossterm::event::KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE),
            0
        ));
        assert!(screen.model_picker.is_none());
    }

    #[test]
    fn resume_clears_render_cache_for_same_length_entries_and_shows_previews() {
        let root = tempfile::tempdir().unwrap();
        let vault_dir = tempfile::tempdir().unwrap();
        let vault = Vault::new(vault_dir.path().to_path_buf());

        let first = SessionStore::open(root.path(), "sess-alpha").unwrap();
        first
            .append("user", serde_json::json!({"text": "aaaa"}))
            .unwrap();
        first
            .append(
                "assistant",
                serde_json::json!({
                    "msg": airlock::ir::Msg::assistant_text("reply-1111").to_value()
                }),
            )
            .unwrap();

        let second = SessionStore::open(root.path(), "sess-beta").unwrap();
        second
            .append("user", serde_json::json!({"text": "bbbb"}))
            .unwrap();
        second
            .append(
                "assistant",
                serde_json::json!({
                    "msg": airlock::ir::Msg::assistant_text("reply-2222").to_value()
                }),
            )
            .unwrap();

        let mut cfg = RunConfig {
            cancel: Default::default(),
            idle_cache: None,
            hitl: "prompt".into(),
            deadline_ms: 60_000,
            boundary: Boundary::Host,
            tier: None,
            effort: None,
            stream: false,
            speed: Speed::Standard,
            policy: PolicyConfig::default(),
            profiles: airlock::profiles::Profiles::empty(),
            mcp_servers: Default::default(),
        };
        let mut providers = vec!["openai".to_owned()];
        let mut store = first;
        let mut screen = Screen {
            entries: transcript(store.read_all().unwrap()),
            session_id: store.id.clone(),
            ..Screen::default()
        };

        let mut terminal = Terminal::new(TestBackend::new(72, 16)).unwrap();
        let frame = terminal
            .draw(|frame| {
                screen.draw(frame, "gpt-6.1-terra");
            })
            .unwrap();
        let before: String = frame.buffer.content.iter().map(|c| c.symbol()).collect();
        assert!(before.contains("aaaa") && before.contains("reply-1111"), "{before}");

        // Open /resume picker and verify preview descriptions + preview filtering.
        {
            let mut ws = Workspace {
                root: root.path(),
                cfg: &mut cfg,
                providers: &mut providers,
                store: &mut store,
                vault: &vault,
            };
            ws.command(&mut screen, "/resume").unwrap();
        }
        let picker = screen.picker.as_ref().expect("resume picker should open");
        assert!(picker.descriptions.iter().any(|d| d.contains("bbbb")));
        assert!(picker.descriptions.iter().any(|d| d.contains("current")));
        screen.input = "bbbb".into();
        let selected = screen.take_input();
        assert_eq!(selected, "/resume sess-beta");

        // Resume sess-beta (same-length messages at identical indices) and redraw.
        {
            let mut ws = Workspace {
                root: root.path(),
                cfg: &mut cfg,
                providers: &mut providers,
                store: &mut store,
                vault: &vault,
            };
            ws.command(&mut screen, &selected).unwrap();
        }
        assert_eq!(screen.session_id, "sess-beta");
        let frame = terminal
            .draw(|frame| {
                screen.draw(frame, "gpt-6.1-terra");
            })
            .unwrap();
        let after: String = frame.buffer.content.iter().map(|c| c.symbol()).collect();
        assert!(
            after.contains("bbbb") && after.contains("reply-2222"),
            "resumed conversation should be rendered: {after}"
        );
        assert!(
            !after.contains("aaaa") && !after.contains("reply-1111"),
            "stale render cache leaked previous session: {after}"
        );
    }
}
