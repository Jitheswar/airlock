//! Cached terminal sanitization, markdown styling, wrapping, and layout helpers
//! for the interactive TUI. Keeps frame rendering O(viewport) with zero per-frame
//! re-parsing of off-screen transcript entries.

use super::Entry;
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};

#[derive(Clone, Copy)]
pub(super) struct Theme {
    pub(super) colored: bool,
    pub(super) accent: Style,
    pub(super) user: Style,
    pub(super) assistant: Style,
    pub(super) goal: Style,
    pub(super) info: Style,
    pub(super) warn: Style,
    pub(super) error: Style,
    pub(super) dim: Style,
    pub(super) bold: Style,
}

impl Theme {
    pub(super) fn current() -> Self {
        let colored = std::env::var_os("NO_COLOR").is_none();
        let bold = Style::default().add_modifier(Modifier::BOLD);
        let dim = Style::default().add_modifier(Modifier::DIM);
        if !colored {
            return Self {
                colored: false,
                accent: bold,
                user: bold,
                assistant: bold,
                goal: bold,
                info: bold,
                warn: bold,
                error: bold,
                dim,
                bold,
            };
        }
        Self {
            colored: true,
            accent: Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD),
            user: Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD),
            assistant: Style::default().fg(Color::Green).add_modifier(Modifier::BOLD),
            goal: Style::default().fg(Color::Magenta).add_modifier(Modifier::BOLD),
            info: Style::default().fg(Color::Blue).add_modifier(Modifier::BOLD),
            warn: Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD),
            error: Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
            dim,
            bold,
        }
    }
}

fn is_bidi_control(c: char) -> bool {
    matches!(
        c,
        '\u{061C}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
    )
}

/// Strip ANSI escape sequences (CSI/OSC/DCS/2-byte Esc), Unicode Bidi overrides,
/// and control characters while preserving `\n` and `\t` for pasted text.
pub(super) fn safe_paste(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let bytes = text.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        if bytes[i] == 0x1B {
            i += 1;
            if i >= bytes.len() {
                break;
            }
            match bytes[i] {
                b'[' => {
                    i += 1;
                    while i < bytes.len() {
                        let b = bytes[i];
                        i += 1;
                        if (0x40..=0x7E).contains(&b) {
                            break;
                        }
                    }
                }
                b']' | b'P' | b'^' | b'_' => {
                    i += 1;
                    while i < bytes.len() {
                        if bytes[i] == 0x07 {
                            i += 1;
                            break;
                        }
                        if bytes[i] == 0x1B && bytes.get(i + 1) == Some(&b'\\') {
                            i += 2;
                            break;
                        }
                        i += 1;
                    }
                }
                _ => {
                    i += 1;
                }
            }
            continue;
        }
        let rest = &text[i..];
        let Some(c) = rest.chars().next() else { break };
        i += c.len_utf8();
        if (c == '\n' || c == '\t' || !c.is_control()) && !is_bidi_control(c) {
            out.push(c);
        }
    }
    out
}

/// Sanitize text for terminal display, expanding `\t` into 4 spaces cleanly.
pub(super) fn safe(text: &str) -> String {
    let cleaned = safe_paste(text);
    if cleaned.contains('\t') {
        cleaned.replace('\t', "    ")
    } else {
        cleaned
    }
}

pub(super) fn char_width(c: char) -> usize {
    if c.is_ascii() {
        return usize::from(!c.is_control());
    }
    let mut buf = [0u8; 4];
    let s = c.encode_utf8(&mut buf);
    Line::raw(&*s).width()
}

pub(super) fn str_width(s: &str) -> usize {
    if s.is_ascii() {
        s.bytes().filter(|b| !b.is_ascii_control()).count()
    } else {
        Line::raw(s).width()
    }
}

fn push_fragment(out: &mut Vec<Span<'static>>, text: String, style: Style) {
    if text.is_empty() {
        return;
    }
    if let Some(last) = out.last_mut().filter(|s| s.style == style) {
        last.content.to_mut().push_str(&text);
    } else {
        out.push(Span::styled(text, style));
    }
}

/// Wraps a single styled `Line` into display rows bounded by `max_width`.
pub(super) fn wrap_line(line: Line<'static>, max_width: u16) -> Vec<Line<'static>> {
    let width = usize::from(max_width);
    if width == 0 {
        return Vec::new();
    }
    if line.spans.is_empty() || line.width() <= width {
        return vec![line];
    }

    let line_style = line.style;
    let mut rows = Vec::new();
    let mut cur_spans: Vec<Span<'static>> = Vec::new();
    let mut cur_w = 0usize;

    for span in line.spans {
        let style = line_style.patch(span.style);
        let mut chunk = String::new();
        for ch in span.content.chars() {
            let cw = char_width(ch);
            if cur_w > 0 && cur_w + cw > width {
                push_fragment(&mut cur_spans, std::mem::take(&mut chunk), style);
                rows.push(Line::from(std::mem::take(&mut cur_spans)));
                cur_w = 0;
            }
            chunk.push(ch);
            cur_w += cw;
            if cur_w >= width {
                push_fragment(&mut cur_spans, std::mem::take(&mut chunk), style);
                rows.push(Line::from(std::mem::take(&mut cur_spans)));
                cur_w = 0;
            }
        }
        push_fragment(&mut cur_spans, chunk, style);
    }

    if !cur_spans.is_empty() || rows.is_empty() {
        rows.push(Line::from(cur_spans));
    }
    rows
}

fn wrap_all(lines: Vec<Line<'static>>, width: u16) -> Vec<Line<'static>> {
    if width == 0 {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(lines.len());
    for line in lines {
        out.extend(wrap_line(line, width));
    }
    out
}

fn color_if(theme: Theme, fg: Color) -> Style {
    if theme.colored {
        Style::default().fg(fg)
    } else {
        Style::default()
    }
}

fn parse_inline(line: &str, theme: Theme, base: Style) -> Vec<Span<'static>> {
    let mut spans = Vec::new();
    let mut plain = String::new();
    let mut i = 0;
    let bytes = line.as_bytes();
    let code_style = if theme.colored {
        base.fg(Color::Yellow).add_modifier(Modifier::BOLD)
    } else {
        base.add_modifier(Modifier::BOLD)
    };
    let bold_style = base.add_modifier(Modifier::BOLD);

    while i < bytes.len() {
        if bytes[i] == b'`' {
            if let Some(rel_end) = line[i + 1..].find('`') {
                if !plain.is_empty() {
                    spans.push(Span::styled(std::mem::take(&mut plain), base));
                }
                let code = &line[i + 1..i + 1 + rel_end];
                spans.push(Span::styled(code.to_owned(), code_style));
                i = i + 1 + rel_end + 1;
                continue;
            }
            plain.push('`');
            i += 1;
            continue;
        }
        if line[i..].starts_with("**") {
            if let Some(rel_end) = line[i + 2..].find("**") {
                if rel_end > 0 {
                    if !plain.is_empty() {
                        spans.push(Span::styled(std::mem::take(&mut plain), base));
                    }
                    let inner = &line[i + 2..i + 2 + rel_end];
                    spans.push(Span::styled(inner.to_owned(), bold_style));
                    i = i + 2 + rel_end + 2;
                    continue;
                }
            }
        }
        let ch = line[i..].chars().next().expect("valid UTF-8 char");
        plain.push(ch);
        i += ch.len_utf8();
    }
    if !plain.is_empty() || spans.is_empty() {
        spans.push(Span::styled(plain, base));
    }
    spans
}

/// Renders one cleaned line of markdown, updating fence state in place.
fn render_markdown_line(
    line: &str,
    theme: Theme,
    width: u16,
    fence: &mut Option<bool>,
) -> Option<Line<'static>> {
    let trimmed = line.trim_start();
    if let Some(language) = trimmed.strip_prefix("```") {
        let lang = language.trim();
        if fence.is_some() {
            *fence = None;
            return None;
        }
        *fence = Some(lang == "diff");
        if lang.is_empty() {
            return None;
        }
        return Some(Line::styled(format!("╭─ {lang}"), theme.dim));
    }
    if let Some(diff) = *fence {
        let style = match (diff, line.as_bytes().first()) {
            (true, Some(b'+')) => color_if(theme, Color::Green),
            (true, Some(b'-')) => color_if(theme, Color::Red),
            (true, Some(b'@')) => color_if(theme, Color::Magenta),
            _ => color_if(theme, Color::Cyan),
        };
        return Some(Line::styled(format!("│ {line}"), style));
    }

    let is_hr = trimmed.len() >= 3
        && (trimmed.chars().all(|c| c == '-')
            || trimmed.chars().all(|c| c == '*')
            || trimmed.chars().all(|c| c == '_'));
    if is_hr {
        let rule_len = usize::from(width).clamp(4, 32);
        return Some(Line::styled("─".repeat(rule_len), theme.dim));
    }

    if let Some(title) = trimmed
        .trim_start_matches('#')
        .strip_prefix(' ')
        .filter(|_| trimmed.starts_with('#'))
    {
        return Some(Line::styled(title.to_owned(), theme.bold));
    }

    if let Some(quoted) = trimmed.strip_prefix("> ") {
        let mut spans = vec![Span::styled("│ ", theme.dim)];
        spans.extend(parse_inline(
            quoted,
            theme,
            theme.dim.add_modifier(Modifier::ITALIC),
        ));
        return Some(Line::from(spans));
    }

    let indent_len = line.len() - trimmed.len();
    if let Some(item) = trimmed
        .strip_prefix("- ")
        .or_else(|| trimmed.strip_prefix("* "))
    {
        let indent = &line[..indent_len];
        let mut spans = vec![
            Span::raw(indent.to_owned()),
            Span::styled("• ", theme.accent),
        ];
        spans.extend(parse_inline(item, theme, Style::default()));
        return Some(Line::from(spans));
    }

    Some(Line::from(parse_inline(line, theme, Style::default())))
}

pub(super) fn markdown(text: &str, theme: Theme, width: u16) -> Vec<Line<'static>> {
    let mut fence = None;
    let mut lines = Vec::new();
    for line in safe(text).lines() {
        if let Some(rendered) = render_markdown_line(line, theme, width, &mut fence) {
            lines.push(rendered);
        }
    }
    lines
}

fn role_header(label: &'static str, theme: Theme) -> Line<'static> {
    match label {
        "You" => Line::from(vec![
            Span::styled("▌ ", theme.user),
            Span::styled("You", theme.user),
        ]),
        "Airlock" => Line::from(vec![
            Span::styled("◆ ", theme.assistant),
            Span::styled("Airlock", theme.assistant),
        ]),
        "Goal" => Line::from(vec![
            Span::styled("◎ ", theme.goal),
            Span::styled("Goal", theme.goal),
        ]),
        "Error" => Line::from(vec![
            Span::styled("✖ ", theme.error),
            Span::styled("Error", theme.error),
        ]),
        other => Line::from(vec![
            Span::styled("· ", theme.info),
            Span::styled(other, theme.info),
        ]),
    }
}

fn render_tool_header(label: &str, expanded: bool, theme: Theme) -> Line<'static> {
    let icon = if expanded { "▾ " } else { "▸ " };
    let clean = safe(label);
    if !theme.colored {
        return Line::styled(format!("{icon}{clean}"), theme.bold);
    }
    let status_style = if clean.contains("Failed") {
        theme.error
    } else {
        theme.assistant
    };
    if let Some((prefix, suffix)) = clean.split_once(" · ") {
        if let Some((status, rest)) = suffix.split_once(" · ") {
            return Line::from(vec![
                Span::styled(icon, theme.dim),
                Span::styled(prefix.to_owned(), theme.bold),
                Span::styled(" · ", theme.dim),
                Span::styled(status.to_owned(), status_style),
                Span::styled(format!(" · {rest}"), theme.dim),
            ]);
        }
    }
    Line::from(vec![
        Span::styled(icon, theme.dim),
        Span::styled(clean, theme.bold),
    ])
}

fn render_tool_detail_line(line: &str, theme: Theme) -> Line<'static> {
    let clean = safe(line);
    let style = if clean.starts_with("[DONE]") {
        color_if(theme, Color::Green)
    } else if clean.starts_with("[ERROR]") {
        color_if(theme, Color::Red)
    } else if clean.starts_with("[ABORTED_ORPHAN]") {
        color_if(theme, Color::Yellow)
    } else if clean.starts_with("[PLAN]") {
        color_if(theme, Color::Cyan)
    } else {
        theme.dim
    };
    Line::from(vec![
        Span::styled("  │ ", theme.dim),
        Span::styled(clean, style),
    ])
}

#[derive(Clone, PartialEq, Eq)]
enum EntrySig {
    Text(&'static str, usize, u64),
    Tool(usize, usize, u64),
}

fn content_fingerprint(parts: &[&str]) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    for part in parts {
        part.hash(&mut hasher);
        0xffu8.hash(&mut hasher);
    }
    hasher.finish()
}

impl EntrySig {
    fn of(entry: &Entry) -> Self {
        match entry {
            Entry::Text(label, text) => {
                Self::Text(label, text.len(), content_fingerprint(&[label, text]))
            }
            Entry::Tool { label, detail } => {
                Self::Tool(label.len(), detail.len(), content_fingerprint(&[label, detail]))
            }
        }
    }
}

struct CachedEntry {
    sig: EntrySig,
    width: u16,
    compact: Vec<Line<'static>>,
    expanded: Vec<Line<'static>>,
}

#[derive(Default)]
pub(super) struct TranscriptCache {
    entries: Vec<CachedEntry>,
    stream_width: u16,
    stream_colored: bool,
    stream_last_len: usize,
    stream_committed_bytes: usize,
    stream_fence: Option<bool>,
    stream_committed: Vec<Line<'static>>,
    stream_tail: Vec<Line<'static>>,
    stream_header: Vec<Line<'static>>,
}

impl TranscriptCache {
    pub(super) fn clear(&mut self) {
        self.entries.clear();
        self.reset_stream();
    }

    pub(super) fn reset_stream(&mut self) {
        self.stream_last_len = 0;
        self.stream_committed_bytes = 0;
        self.stream_fence = None;
        self.stream_committed.clear();
        self.stream_tail.clear();
        self.stream_header.clear();
    }

    fn build_entry(entry: &Entry, theme: Theme, width: u16) -> CachedEntry {
        let sig = EntrySig::of(entry);
        match entry {
            Entry::Text(label, text) => {
                let mut raw = vec![role_header(label, theme)];
                if *label == "Airlock" {
                    raw.extend(markdown(text, theme, width));
                } else {
                    raw.extend(safe(text).lines().map(|l| Line::from(l.to_owned())));
                }
                raw.push(Line::default());
                let wrapped = wrap_all(raw, width);
                CachedEntry {
                    sig,
                    width,
                    compact: wrapped.clone(),
                    expanded: wrapped,
                }
            }
            Entry::Tool { label, detail } => {
                let compact = wrap_all(vec![render_tool_header(label, false, theme)], width);
                let mut exp_raw = vec![render_tool_header(label, true, theme)];
                exp_raw.extend(
                    detail
                        .lines()
                        .map(|l| render_tool_detail_line(l, theme)),
                );
                let expanded = wrap_all(exp_raw, width);
                CachedEntry {
                    sig,
                    width,
                    compact,
                    expanded,
                }
            }
        }
    }

    /// Ensures every entry and active stream tail has wrapped lines cached for `width`.
    pub(super) fn sync(&mut self, entries: &[Entry], response: &str, theme: Theme, width: u16) {
        if width == 0 {
            return;
        }
        if self.entries.len() > entries.len() {
            self.entries.truncate(entries.len());
        }
        for (idx, entry) in entries.iter().enumerate() {
            let sig = EntrySig::of(entry);
            match self.entries.get_mut(idx) {
                Some(cached) if cached.sig == sig && cached.width == width => {}
                Some(cached) => *cached = Self::build_entry(entry, theme, width),
                None => self.entries.push(Self::build_entry(entry, theme, width)),
            }
        }
        self.sync_stream(response, theme, width);
    }

    fn sync_stream(&mut self, response: &str, theme: Theme, width: u16) {
        if response.is_empty() {
            if !self.stream_committed.is_empty()
                || !self.stream_tail.is_empty()
                || !self.stream_header.is_empty()
            {
                self.reset_stream();
            }
            return;
        }
        if self.stream_width != width
            || self.stream_colored != theme.colored
            || response.len() < self.stream_last_len
        {
            self.reset_stream();
            self.stream_width = width;
            self.stream_colored = theme.colored;
        }
        if self.stream_header.is_empty() {
            self.stream_header = wrap_all(vec![role_header("Airlock", theme)], width);
        }
        if response.len() == self.stream_last_len {
            return;
        }

        // Parse any newly completed `\n`-terminated lines once, committing their
        // wrapped output so each streaming delta only re-renders the final line.
        while let Some(rel_nl) = response[self.stream_committed_bytes..].find('\n') {
            let line_end = self.stream_committed_bytes + rel_nl;
            let raw_line = response[self.stream_committed_bytes..line_end]
                .strip_suffix('\r')
                .unwrap_or(&response[self.stream_committed_bytes..line_end]);
            let clean = safe(raw_line);
            if let Some(rendered) =
                render_markdown_line(&clean, theme, width, &mut self.stream_fence)
            {
                self.stream_committed.extend(wrap_line(rendered, width));
            }
            self.stream_committed_bytes = line_end + 1;
        }

        self.stream_tail.clear();
        let rem = &response[self.stream_committed_bytes..];
        if !rem.is_empty() {
            let mut tmp_fence = self.stream_fence;
            let clean = safe(rem);
            if let Some(rendered) = render_markdown_line(&clean, theme, width, &mut tmp_fence) {
                self.stream_tail.extend(wrap_line(rendered, width));
            }
        }
        self.stream_last_len = response.len();
    }

    pub(super) fn total_lines(&self, expanded: bool) -> usize {
        let entry_lines: usize = self
            .entries
            .iter()
            .map(|e| {
                if expanded {
                    e.expanded.len()
                } else {
                    e.compact.len()
                }
            })
            .sum();
        let stream_lines = if self.stream_header.is_empty() {
            0
        } else {
            self.stream_header.len() + self.stream_committed.len() + self.stream_tail.len()
        };
        entry_lines + stream_lines
    }

    /// Slices only rows `[offset .. offset + height]` into `Vec<Line<'static>>` (O(viewport)).
    pub(super) fn slice_viewport(
        &self,
        expanded: bool,
        offset: usize,
        height: usize,
    ) -> Vec<Line<'static>> {
        if height == 0 {
            return Vec::new();
        }
        let end = offset.saturating_add(height);
        let mut out = Vec::with_capacity(height);
        let mut pos = 0usize;

        for slice in self
            .entries
            .iter()
            .map(|e| {
                if expanded {
                    e.expanded.as_slice()
                } else {
                    e.compact.as_slice()
                }
            })
            .chain(std::iter::once(self.stream_header.as_slice()))
            .chain(std::iter::once(self.stream_committed.as_slice()))
            .chain(std::iter::once(self.stream_tail.as_slice()))
        {
            if slice.is_empty() {
                continue;
            }
            let slice_end = pos + slice.len();
            if slice_end <= offset {
                pos = slice_end;
                continue;
            }
            if pos >= end {
                break;
            }
            let from = offset.saturating_sub(pos);
            let to = end.saturating_sub(pos).min(slice.len());
            out.extend(slice[from..to].iter().cloned());
            pos = slice_end;
            if out.len() >= height {
                break;
            }
        }

        out
    }
}
