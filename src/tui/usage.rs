//! A reset is a one-shot, in-memory decision. No saved session, pasted text
//! or approval policy can opt in on the user's behalf.
use super::{safe, Screen};
use airlock::usage_limit::UsageLimit;
use chrono::{DateTime, Local, TimeDelta, Utc};
use crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use ratatui::style::{Modifier, Style};
use ratatui::text::Line;
use ratatui::widgets::Paragraph;
use std::sync::mpsc::Sender;
use std::time::{Duration, Instant};

pub(super) struct Pause {
    limit: UsageLimit,
    answer: Sender<bool>,
    started: Instant,
    scheduled: Option<DateTime<Utc>>,
    delay: String,
    invalid: bool,
}

impl Pause {
    pub(super) fn new(limit: UsageLimit, answer: Sender<bool>) -> Self {
        Self {
            limit,
            answer,
            started: Instant::now(),
            scheduled: None,
            delay: String::new(),
            invalid: false,
        }
    }

    fn toggle(&mut self, now: DateTime<Utc>) {
        if self.scheduled.take().is_none() {
            self.scheduled = self
                .limit
                .reset_at
                .or_else(|| now.checked_add_signed(parse_delay(&self.delay)?));
            self.invalid = self.scheduled.is_none();
        }
    }

    pub(super) fn poll_interval(&self) -> Duration {
        self.scheduled
            .and_then(|at| (at - Utc::now()).to_std().ok())
            .unwrap_or(Duration::from_secs(1))
            .min(Duration::from_secs(1))
    }

    pub(super) fn draw(&self, frame: &mut ratatui::Frame<'_>, model: &str, full_access: bool) {
        let now = Utc::now();
        let area = frame.area();
        let bold = Style::default().add_modifier(Modifier::BOLD);
        let dim = Style::default().add_modifier(Modifier::DIM);
        let mut lines = vec![Line::styled(self.limit.title(), bold)];
        if full_access {
            lines.push(Line::styled("FULL ACCESS", bold));
        }
        if area.height >= 12 {
            lines.push(Line::styled(safe(model), dim));
            lines.push(Line::default());
        }
        let at = self.scheduled.or(self.limit.reset_at);
        let checked = self.scheduled.is_some();
        if let Some(at) = at {
            let local = at.with_timezone(&Local);
            let time = if area.width >= 37 {
                let label = if self.limit.reset_at.is_some() {
                    "Reset"
                } else {
                    "Retry"
                };
                format!("{label} · {}", local.format("%a %d %b %H:%M:%S %:z"))
            } else {
                local.format("%a %d %b %H:%M:%S").to_string()
            };
            lines.push(Line::from(time));
            lines.push(Line::from(countdown(at - now)));
        } else {
            lines.push(Line::from("No reset time supplied"));
            lines.push(Line::styled(format!("Wait  {}_", self.delay), bold));
            lines.push(Line::from(if self.invalid {
                "Try 30m, 2h or 1d"
            } else {
                "e.g. 30m, 2h or 1d"
            }));
        }
        if area.height >= 12 {
            lines.push(Line::default());
        }
        let mark = if checked { "x" } else { " " };
        let label = if self.limit.reset_at.is_some() {
            "Resume after reset"
        } else {
            "Resume after wait"
        };
        lines.push(Line::styled(format!("[{mark}] {label}"), bold));
        lines.push(Line::from(if at.is_none() {
            "Enter set · Esc cancel"
        } else {
            "Space toggle · Esc cancel"
        }));
        if area.height >= 12 {
            lines.push(Line::default());
        }
        lines.push(Line::styled(
            if area.width >= 42 {
                "Keep Airlock open. Retries once."
            } else {
                "Keep Airlock open"
            },
            dim,
        ));
        let offset = area.height.saturating_sub(lines.len() as u16) / 2;
        let mut panel = area;
        panel.y += offset;
        panel.height -= offset;
        frame.render_widget(Paragraph::new(lines).centered(), panel);
    }
}

fn parse_delay(delay: &str) -> Option<TimeDelta> {
    let (amount, unit) = delay.split_at_checked(delay.len().checked_sub(1)?)?;
    let factor = match unit {
        "s" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 86400,
        _ => return None,
    };
    let n: i64 = amount.parse().ok()?;
    if n <= 0 {
        return None;
    }
    TimeDelta::try_seconds(n.checked_mul(factor)?)
}

fn countdown(left: TimeDelta) -> String {
    if left <= TimeDelta::zero() {
        return "Ready to retry".into();
    }
    let secs = (left.num_milliseconds() + 999) / 1000;
    let days = if secs >= 86400 {
        format!("{}d ", secs / 86400)
    } else {
        String::new()
    };
    format!(
        "{days}{:02}:{:02}:{:02} left",
        secs / 3600 % 24,
        secs / 60 % 60,
        secs % 60
    )
}

impl Screen {
    pub(super) fn cancel_wait(&mut self) {
        if let Some(pause) = self.pause.take() {
            let _ = pause.answer.send(false);
        }
    }

    pub(super) fn retry_if_ready(&mut self, now: DateTime<Utc>) -> bool {
        if self.stopping() {
            self.cancel_wait();
            return false;
        }
        if !self.approvals.is_empty()
            || !self
                .pause
                .as_ref()
                .and_then(|pause| pause.scheduled)
                .is_some_and(|at| now >= at)
        {
            return false;
        }
        let pause = self.pause.take().unwrap();
        if let Some(turn) = &mut self.active {
            turn.started += pause.started.elapsed();
            let _ = pause.answer.send(true);
            self.message("Airlock", "Resuming the paused turn.");
        }
        true
    }

    pub(super) fn wait_key(&mut self, key: KeyEvent) {
        if key.kind != KeyEventKind::Press {
            return;
        }
        if matches!(key.code, KeyCode::Esc)
            || (matches!(key.code, KeyCode::Char('c' | 'C'))
                && key.modifiers.contains(KeyModifiers::CONTROL))
        {
            self.cancel_turn();
            return;
        }
        if !(key.modifiers - KeyModifiers::SHIFT).is_empty() {
            return;
        }
        let Some(pause) = &mut self.pause else { return };
        let editing = pause.limit.reset_at.is_none() && pause.scheduled.is_none();
        match key.code {
            KeyCode::Char(' ') if editing => {}
            KeyCode::Char(' ') | KeyCode::Enter => pause.toggle(Utc::now()),
            KeyCode::Char(c) if editing && pause.delay.len() < 8 => {
                let lower = c.to_ascii_lowercase();
                if matches!(lower, '0'..='9' | 's' | 'm' | 'h' | 'd') {
                    pause.delay.push(lower);
                    pause.invalid = false;
                }
            }
            KeyCode::Backspace if editing => {
                pause.delay.pop();
                pause.invalid = false;
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tui::Update;
    use airlock::usage_limit::Window;
    use ratatui::{backend::TestBackend, Terminal};
    use std::sync::mpsc;

    fn paused(reset_at: Option<DateTime<Utc>>) -> (Screen, mpsc::Receiver<bool>) {
        let (reply, answer) = mpsc::channel();
        let mut screen = Screen::default();
        screen.begin_turn(Default::default());
        screen.update(Update::UsageLimit(
            UsageLimit {
                window: Window::Weekly,
                reset_at,
            },
            reply,
        ));
        (screen, answer)
    }

    fn press(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::empty())
    }

    #[test]
    fn opt_in_is_reversible_and_retries_once_after_waking_up() {
        let reset = Utc::now() + TimeDelta::days(6);
        let (mut screen, answer) = paused(Some(reset));
        let space = press(KeyCode::Char(' '));
        screen.paste(" \n");
        screen.wait_key(KeyEvent {
            kind: KeyEventKind::Repeat,
            ..space
        });
        assert!(!screen.retry_if_ready(reset));
        assert!(screen.input.is_empty());
        screen.wait_key(space);
        assert!(!screen.retry_if_ready(reset - TimeDelta::milliseconds(1)));
        screen.wait_key(space);
        assert!(!screen.retry_if_ready(reset));
        assert!(answer.try_recv().is_err());
        screen.wait_key(space);
        assert!(screen.retry_if_ready(reset + TimeDelta::hours(1)));
        assert!(answer.recv().unwrap());
        assert!(!screen.retry_if_ready(reset + TimeDelta::hours(2)));
    }

    #[test]
    fn missing_times_need_an_explicit_nonzero_duration() {
        for bad in [
            "",
            "0",
            "m",
            "-1s",
            "0m",
            "2",
            "1w",
            "99999999999999999d",
            "20ms",
        ] {
            assert!(parse_delay(bad).is_none());
        }
        assert_eq!(parse_delay("5h"), Some(TimeDelta::hours(5)));
        assert_eq!(parse_delay("7d"), Some(TimeDelta::days(7)));
        let (mut screen, answer) = paused(None);
        screen.wait_key(press(KeyCode::Enter));
        assert!(!screen.retry_if_ready(Utc::now() + TimeDelta::weeks(1)));
        // AZERTY/Czech digits use Shift modifier, and Space while editing does not toggle.
        screen.wait_key(KeyEvent::new(KeyCode::Char('2'), KeyModifiers::SHIFT));
        screen.wait_key(press(KeyCode::Char(' ')));
        screen.wait_key(KeyEvent::new(KeyCode::Char('0'), KeyModifiers::SHIFT));
        screen.wait_key(KeyEvent::new(KeyCode::Char('M'), KeyModifiers::SHIFT));
        screen.wait_key(press(KeyCode::Enter));
        assert!(!screen.retry_if_ready(Utc::now() + TimeDelta::minutes(19)));
        screen.wait_key(press(KeyCode::Esc));
        assert!(!answer.recv().unwrap());
        assert!(!screen.retry_if_ready(Utc::now() + TimeDelta::minutes(21)));
        assert!(screen.stopping());
        let (reply, answer) = mpsc::channel();
        screen.update(Update::UsageLimit(
            UsageLimit {
                window: Window::FiveHour,
                reset_at: None,
            },
            reply,
        ));
        assert!(!answer.recv().unwrap());
        assert!(screen.pause.is_none());
    }

    #[test]
    fn narrow_reset_view_shows_status_access_and_controls() {
        assert_eq!(
            countdown(TimeDelta::days(6) + TimeDelta::milliseconds(500)),
            "6d 00:00:01 left"
        );
        assert_eq!(countdown(TimeDelta::zero()), "Ready to retry");
        let mut terminal = Terminal::new(TestBackend::new(27, 9)).unwrap();
        let (mut screen, _answer) = paused(Some(Utc::now() + TimeDelta::hours(48)));
        screen.full_access = true;
        let output = terminal
            .draw(|frame| {
                screen.draw(frame, "some-long-model-name-that-would-overflow");
            })
            .unwrap();
        let visible: String = output
            .buffer
            .content
            .iter()
            .map(|cell| cell.symbol())
            .collect();
        for hint in [
            "Weekly usage limit reached",
            "FULL ACCESS",
            "[ ] Resume after reset",
            "Space toggle",
            "Esc cancel",
            "Keep Airlock open",
        ] {
            assert!(visible.contains(hint), "{visible}");
        }
    }
}
