//! Interactive tabbed model picker for the TUI.
//! Displays a curated shortlist by default, supports switching across configured
//! providers with Tab, expanding the full catalog on demand, starring favorites,
//! and filtering across the full catalog of the active provider.

use super::render::{safe, str_width, Theme};
use crate::{models, provider, Vault};
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;

const MAX_ROWS: usize = 12;

pub(super) enum PickerRow<'a> {
    Model(&'a models::ModelItem),
    ShowAll { hidden: usize, total: usize },
}

pub(super) enum AcceptOutcome {
    ExpandAll,
    Command(String),
}

pub(super) struct ModelPicker {
    tabs: Vec<models::ProviderTab>,
    active_provider: String,
    tab: usize,
    show_all: bool,
    selected: usize,
}

impl ModelPicker {
    pub(super) fn open(providers: &[String], vault: &Vault) -> Option<Self> {
        let tabs = models::configured_providers(providers, vault);
        let active_provider = tabs.first()?.id.clone();
        Some(Self {
            tabs,
            active_provider,
            tab: 0,
            show_all: false,
            selected: 0,
        })
    }

    pub(super) fn set_show_all(&mut self, show_all: bool) {
        self.show_all = show_all;
        self.selected = 0;
    }

    pub(super) fn visible_rows(&self, filter: &str) -> Vec<PickerRow<'_>> {
        let Some(tab) = self.tabs.get(self.tab) else {
            return Vec::new();
        };
        let trimmed = filter.trim();
        if trimmed.is_empty() {
            if !self.show_all {
                let mut rows: Vec<PickerRow<'_>> = tab
                    .items
                    .iter()
                    .take(tab.curated_count)
                    .map(PickerRow::Model)
                    .collect();
                if tab.total_count > tab.curated_count {
                    rows.push(PickerRow::ShowAll {
                        hidden: tab.total_count - tab.curated_count,
                        total: tab.total_count,
                    });
                }
                return rows;
            }
            return tab.items.iter().map(PickerRow::Model).collect();
        }
        models::filter_and_rank(&tab.items, trimmed)
            .into_iter()
            .map(PickerRow::Model)
            .collect()
    }

    pub(super) fn next_tab(&mut self) {
        if self.tabs.len() > 1 {
            self.tab = (self.tab + 1) % self.tabs.len();
            self.selected = 0;
            self.show_all = false;
        }
    }

    pub(super) fn prev_tab(&mut self) {
        if self.tabs.len() > 1 {
            self.tab = if self.tab == 0 {
                self.tabs.len() - 1
            } else {
                self.tab - 1
            };
            self.selected = 0;
            self.show_all = false;
        }
    }

    pub(super) fn toggle_show_all(&mut self) {
        self.show_all = !self.show_all;
        self.selected = 0;
    }

    pub(super) fn reset_selection(&mut self) {
        self.selected = 0;
    }

    pub(super) fn move_up(&mut self) {
        self.selected = self.selected.saturating_sub(1);
    }

    pub(super) fn move_down(&mut self, len: usize) {
        if len > 0 {
            self.selected = (self.selected + 1).min(len - 1);
        }
    }

    pub(super) fn page_up(&mut self, page: usize) {
        self.selected = self.selected.saturating_sub(page.max(1));
    }

    pub(super) fn page_down(&mut self, len: usize, page: usize) {
        if len > 0 {
            self.selected = (self.selected + page.max(1)).min(len - 1);
        }
    }

    pub(super) fn toggle_favorite(&mut self, filter: &str, vault: &Vault) -> Option<(String, bool)> {
        let target_id = {
            let rows = self.visible_rows(filter);
            let idx = self.selected.min(rows.len().saturating_sub(1));
            match rows.get(idx) {
                Some(PickerRow::Model(item)) => item.id.clone(),
                _ => return None,
            }
        };
        let tab = self.tabs.get_mut(self.tab)?;
        let now_fav = models::toggle_favorite(vault, &tab.id, &target_id);
        for item in &mut tab.items {
            if item.id == target_id {
                item.favorite = now_fav;
                if now_fav {
                    item.curated = true;
                }
                break;
            }
        }
        // Keep curated items grouped ahead of non-curated items so pinned
        // models remain in the default shortlist immediately.
        let mut curated = Vec::new();
        let mut rest = Vec::new();
        for item in tab.items.drain(..) {
            if item.curated {
                curated.push(item);
            } else {
                rest.push(item);
            }
        }
        tab.curated_count = curated.len();
        tab.items.extend(curated);
        tab.items.extend(rest);
        Some((target_id, now_fav))
    }

    pub(super) fn accept(&mut self, filter: &str) -> AcceptOutcome {
        let picked = {
            let rows = self.visible_rows(filter);
            if rows.is_empty() {
                None
            } else {
                let idx = self.selected.min(rows.len() - 1);
                match &rows[idx] {
                    PickerRow::ShowAll { .. } => Some(None),
                    PickerRow::Model(item) => Some(Some(item.id.clone())),
                }
            }
        };
        match picked {
            Some(None) => {
                self.show_all = true;
                self.selected = 0;
                AcceptOutcome::ExpandAll
            }
            Some(Some(model_id)) => {
                let tab_id = &self.tabs[self.tab].id;
                if *tab_id == self.active_provider {
                    AcceptOutcome::Command(format!("/model {model_id}"))
                } else {
                    AcceptOutcome::Command(format!("/model {tab_id}:{model_id}"))
                }
            }
            None => {
                let trimmed = filter.trim();
                if trimmed.is_empty() {
                    return AcceptOutcome::Command(String::new());
                }
                let head = models::split(trimmed).0;
                let explicit_provider = trimmed.starts_with("sub:")
                    || provider::provider_info(head).is_some()
                    || trimmed.contains(":http://")
                    || trimmed.contains(":https://");
                let tab_id = &self.tabs[self.tab].id;
                if explicit_provider || *tab_id == self.active_provider {
                    AcceptOutcome::Command(format!("/model {trimmed}"))
                } else {
                    AcceptOutcome::Command(format!("/model {tab_id}:{trimmed}"))
                }
            }
        }
    }

    pub(super) fn required_height(&self, filter: &str, view_height: u16, view_width: u16) -> u16 {
        let rows = self.visible_rows(filter).len().clamp(1, MAX_ROWS);
        let tab_bar = usize::from(self.tabs.len() > 1 && view_width >= 36 && view_height >= 5);
        (rows + tab_bar).min(usize::from(view_height)) as u16
    }

    pub(super) fn title(&self, filter: &str, width: u16) -> String {
        let Some(tab) = self.tabs.get(self.tab) else {
            return " /model ".into();
        };
        let rows = self.visible_rows(filter);
        let matches = rows
            .iter()
            .filter(|row| matches!(row, PickerRow::Model(_)))
            .count();
        let multi = self.tabs.len() > 1;
        let label = safe(&tab.label);

        if width < 44 {
            return format!(" /model · {matches} matches ");
        }
        if width < 60 {
            return if multi {
                format!(" /model · {label} · {matches}/{} ", tab.total_count)
            } else {
                format!(" /model · {matches}/{} ", tab.total_count)
            };
        }
        if filter.trim().is_empty() {
            if multi {
                format!(
                    " /model · {label} · {matches} of {} · Tab provider · ^L all · ^F ★ ",
                    tab.total_count
                )
            } else {
                format!(
                    " /model · {matches} of {} · Ctrl+L all · Ctrl+F ★ ",
                    tab.total_count
                )
            }
        } else if multi {
            format!(" /model · {label} · {matches} matches · Tab provider · ^F ★ ")
        } else {
            format!(" /model · {matches} matches · Ctrl+F ★ ")
        }
    }

    pub(super) fn draw(&self, frame: &mut ratatui::Frame<'_>, area: Rect, filter: &str, theme: Theme) {
        if area.height == 0 || area.width == 0 {
            return;
        }
        let show_tab_bar = self.tabs.len() > 1 && area.width >= 36 && area.height >= 2;
        let list_area = if show_tab_bar {
            let [tab_bar, list] =
                Layout::vertical([Constraint::Length(1), Constraint::Min(1)]).areas(area);
            self.draw_tab_bar(frame, tab_bar, theme);
            list
        } else {
            area
        };
        self.draw_rows(frame, list_area, filter, theme);
    }

    fn draw_tab_bar(&self, frame: &mut ratatui::Frame<'_>, area: Rect, theme: Theme) {
        let total_w = usize::from(area.width);
        let hint = if total_w >= 54 {
            format!("Tab {}/{}", self.tab + 1, self.tabs.len())
        } else {
            String::new()
        };
        let hint_w = if hint.is_empty() { 0 } else { str_width(&hint) + 2 };
        let avail_w = total_w.saturating_sub(hint_w);

        let pill_text = |idx: usize, label: &str| -> String {
            let clean = safe(label);
            if idx == self.tab {
                format!("[{clean}]")
            } else {
                format!(" {clean} ")
            }
        };

        // Center a sliding window around the active tab if all tabs don't fit.
        let mut start = 0usize;
        let mut end = self.tabs.len();
        let total_tabs_width = |from: usize, to: usize| -> usize {
            self.tabs[from..to]
                .iter()
                .enumerate()
                .map(|(off, t)| str_width(&pill_text(from + off, &t.label)) + 1)
                .sum()
        };
        if total_tabs_width(start, end) > avail_w {
            start = self.tab;
            end = self.tab + 1;
            let reserve = 4; // room for overflow indicators
            let budget = avail_w.saturating_sub(reserve);
            loop {
                let mut grew = false;
                if end < self.tabs.len() && total_tabs_width(start, end + 1) <= budget {
                    end += 1;
                    grew = true;
                }
                if start > 0 && total_tabs_width(start - 1, end) <= budget {
                    start -= 1;
                    grew = true;
                }
                if !grew {
                    break;
                }
            }
        }

        let mut spans: Vec<Span<'static>> = Vec::new();
        let mut used = 0usize;
        if start > 0 {
            spans.push(Span::styled("‹ ", theme.dim));
            used += 2;
        } else {
            spans.push(Span::raw(" "));
            used += 1;
        }
        for idx in start..end {
            let text = pill_text(idx, &self.tabs[idx].label);
            let w = str_width(&text);
            if used + w > avail_w {
                break;
            }
            let style = if idx == self.tab {
                theme.accent
            } else {
                theme.dim
            };
            spans.push(Span::styled(text, style));
            used += w;
            if used < avail_w {
                spans.push(Span::raw(" "));
                used += 1;
            }
        }
        if end < self.tabs.len() && used + 2 <= avail_w {
            spans.push(Span::styled("›", theme.dim));
            used += 1;
        }
        if !hint.is_empty() && used + str_width(&hint) <= total_w {
            let pad = total_w - used - str_width(&hint);
            if pad > 0 {
                spans.push(Span::raw(" ".repeat(pad)));
            }
            spans.push(Span::styled(hint, theme.dim));
        }

        frame.render_widget(Paragraph::new(Line::from(spans)), area);
    }

    fn draw_rows(&self, frame: &mut ratatui::Frame<'_>, area: Rect, filter: &str, theme: Theme) {
        let rows = self.visible_rows(filter);
        let width = usize::from(area.width);
        let visible_cap = usize::from(area.height);
        if visible_cap == 0 || width == 0 {
            return;
        }
        if rows.is_empty() {
            let tab_label = self
                .tabs
                .get(self.tab)
                .map_or("", |t| t.label.as_str());
            let msg = if width >= 54 {
                format!("  No matching models in {} (Enter uses typed spec)", safe(tab_label))
            } else {
                "  No matches".to_owned()
            };
            frame.render_widget(Paragraph::new(Line::styled(truncate_to_width(&msg, width), theme.dim)), area);
            return;
        }

        let selected = self.selected.min(rows.len() - 1);
        let first = (selected + 1).saturating_sub(visible_cap);
        let slice = &rows[first..(first + visible_cap).min(rows.len())];

        let max_id_w = slice
            .iter()
            .filter_map(|row| match row {
                PickerRow::Model(item) => Some(str_width(&safe(&item.id))),
                PickerRow::ShowAll { .. } => None,
            })
            .max()
            .unwrap_or(16)
            .clamp(16, 34);

        let lines: Vec<Line<'static>> = slice
            .iter()
            .enumerate()
            .map(|(offset, row)| {
                let is_sel = first + offset == selected;
                match row {
                    PickerRow::ShowAll { hidden, total } => {
                        let prefix = if is_sel { "› " } else { "  " };
                        let body = if width < 40 {
                            format!("+{hidden} more")
                        } else if width >= 56 {
                            format!("▸ Show all {total} models (+{hidden} more) · Ctrl+L")
                        } else {
                            format!("▸ Show all {total} models (+{hidden} more)")
                        };
                        let style = if is_sel { theme.accent } else { theme.dim };
                        Line::styled(truncate_to_width(&format!("{prefix}{body}"), width), style)
                    }
                    PickerRow::Model(item) => format_model_row(item, is_sel, width, max_id_w, theme),
                }
            })
            .collect();

        frame.render_widget(Paragraph::new(lines), area);
    }
}

fn format_model_row(
    item: &models::ModelItem,
    is_sel: bool,
    width: usize,
    id_col: usize,
    theme: Theme,
) -> Line<'static> {
    let name = safe(&item.id);
    if width < 40 {
        let prefix = if is_sel { "› " } else { "  " };
        let line = truncate_to_width(&format!("{prefix}{name}"), width);
        return if is_sel {
            Line::styled(line, theme.accent)
        } else {
            Line::from(line)
        };
    }

    let mut spans = Vec::new();
    let mut used = 0usize;

    let prefix = if is_sel { "› " } else { "  " };
    spans.push(Span::styled(
        prefix,
        if is_sel { theme.accent } else { Style::default() },
    ));
    used += 2;

    if item.favorite && used + 2 <= width {
        spans.push(Span::styled("★ ", theme.warn));
        used += 2;
    }

    let id_budget = width.saturating_sub(used);
    let shown_name = truncate_to_width(&name, id_budget);
    let name_w = str_width(&shown_name);
    let name_style = if is_sel {
        theme.accent
    } else if item.active {
        theme.bold
    } else {
        Style::default()
    };
    spans.push(Span::styled(shown_name, name_style));
    used += name_w;

    let mut meta: Vec<(&'static str, Style, Option<String>)> = Vec::new();
    if item.active {
        meta.push(("active", theme.assistant, None));
    } else if item.recent {
        meta.push(("recent", theme.info, None));
    }
    let role = item.role.label();
    if !role.is_empty() {
        meta.push((role, theme.dim, None));
    }
    if let Some(effort) = item.effort_summary {
        meta.push((effort, theme.dim, None));
    }
    if let Some(k) = item.context_k {
        meta.push(("", theme.dim, Some(format!("{k}k"))));
    }

    if !meta.is_empty() {
        let target_col = 2 + id_col + 2;
        let pad = target_col.saturating_sub(used).max(2);
        if used + pad + 4 <= width {
            spans.push(Span::raw(" ".repeat(pad)));
            used += pad;
            let mut first_meta = true;
            for (static_text, style, owned) in meta {
                let text = owned.unwrap_or_else(|| static_text.to_owned());
                let sep_w = if first_meta { 0 } else { 3 };
                let item_w = str_width(&text);
                if used + sep_w + item_w > width {
                    break;
                }
                if !first_meta {
                    spans.push(Span::styled(" · ", theme.dim));
                    used += 3;
                }
                spans.push(Span::styled(text, style));
                used += item_w;
                first_meta = false;
            }
        }
    }

    // Touch Modifier once so Clippy never warns if a feature drops it.
    let _ = Modifier::BOLD;
    Line::from(spans)
}

fn truncate_to_width(text: &str, max_width: usize) -> String {
    if max_width == 0 {
        return String::new();
    }
    if str_width(text) <= max_width {
        return text.to_owned();
    }
    if max_width == 1 {
        return "…".to_owned();
    }
    let mut out = String::new();
    let mut w = 0usize;
    for ch in text.chars() {
        let cw = super::render::char_width(ch);
        if w + cw + 1 > max_width {
            break;
        }
        out.push(ch);
        w += cw;
    }
    out.push('…');
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::{backend::TestBackend, Terminal};

    fn render_picker(mp: &ModelPicker, filter: &str, w: u16, h: u16) -> String {
        let mut terminal = Terminal::new(TestBackend::new(w, h)).unwrap();
        let theme = Theme::current();
        let frame = terminal
            .draw(|frame| {
                mp.draw(frame, frame.area(), filter, theme);
            })
            .unwrap();
        frame
            .buffer
            .content
            .chunks(usize::from(w))
            .map(|row| row.iter().map(|c| c.symbol()).collect::<String>())
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[test]
    fn four_providers_open_compact_curated_tabs_and_switch_cleanly() {
        let root = tempfile::tempdir().unwrap();
        let vault = Vault::new(root.path().to_path_buf());
        for pid in ["anthropic", "openai", "gemini", "openrouter"] {
            vault.store(pid, "key").unwrap();
        }
        let mut mp = ModelPicker::open(&["openai".into()], &vault).unwrap();
        let initial_rows = mp.visible_rows("");
        let model_count = initial_rows
            .iter()
            .filter(|r| matches!(r, PickerRow::Model(_)))
            .count();
        assert!((3..=5).contains(&model_count), "expected 3..=5 curated models, got {model_count}");
        assert!(matches!(initial_rows.last(), Some(PickerRow::ShowAll { .. })));

        let rendered = render_picker(&mp, "", 78, 8);
        assert!(rendered.contains("[OpenAI]"), "{rendered}");
        assert!(rendered.contains("Anthropic"), "{rendered}");
        assert!(rendered.contains("OpenRouter"), "{rendered}");
        assert!(rendered.contains("Gemini"), "{rendered}");

        mp.next_tab();
        let out = mp.accept("");
        match out {
            AcceptOutcome::Command(cmd) => {
                assert!(cmd.starts_with("/model ") && cmd.contains(':'), "{cmd}");
            }
            AcceptOutcome::ExpandAll => panic!("expected command"),
        }
    }

    #[test]
    fn filter_searches_full_active_tab_and_ctrl_l_ctrl_f_work() {
        let root = tempfile::tempdir().unwrap();
        let vault = Vault::new(root.path().to_path_buf());
        vault.store("openrouter", "key").unwrap();
        vault.store("anthropic", "key").unwrap();
        let mut mp = ModelPicker::open(&["openrouter".into()], &vault).unwrap();

        // Typing searches all 299 OpenRouter models without crossing into Anthropic.
        let filtered = mp.visible_rows("qwen3-coder");
        assert!(matches!(
            filtered.first(),
            Some(PickerRow::Model(item)) if item.id == "qwen/qwen3-coder"
        ));
        // Toggle favorite via Ctrl+F logic
        let (fav_id, fav_on) = mp.toggle_favorite("qwen3-coder", &vault).unwrap();
        assert_eq!(fav_id, "qwen/qwen3-coder");
        assert!(fav_on);
        assert!(mp
            .visible_rows("")
            .iter()
            .any(|r| matches!(r, PickerRow::Model(item) if item.id == "qwen/qwen3-coder" && item.favorite)));

        // Accepting ShowAll expands the full list
        let len = mp.visible_rows("").len();
        for _ in 0..len {
            mp.move_down(len);
        }
        assert!(matches!(mp.accept(""), AcceptOutcome::ExpandAll));
        assert!(mp.visible_rows("").len() > 100);
    }

    #[test]
    fn narrow_model_picker_stays_clean_and_never_leaks_billing_labels() {
        let root = tempfile::tempdir().unwrap();
        let vault = Vault::new(root.path().to_path_buf());
        let mp = ModelPicker::open(&["sub:claude:claude-sonnet-5-5".into()], &vault).unwrap();
        let rendered = render_picker(&mp, "", 27, 6);
        assert!(rendered.contains("› claude-sonnet-5-5"), "{rendered}");
        assert!(!rendered.contains("sub:"), "{rendered}");
        assert!(!rendered.to_lowercase().contains("subscription"), "{rendered}");
        assert!(!rendered.to_lowercase().contains("default"), "{rendered}");
    }
}
