//! Quote-aware shell command formatter for readable display in the approval pane.
//!
//! This module ONLY affects how commands are rendered in the UI; the plugin
//! always writes the exact original unmodified payload to the target pane.
//! Every untrusted text fragment passes through [`SanitizedText`] before rendering
//! so raw ANSI/CSI/OSC, C0/C1 control bytes, and Unicode bidi/zero-width characters
//! cannot spoof or escape the terminal UI.

use crate::protocol::{
    contains_control_or_bidi, contains_newline_or_cr, SanitizedText, SendMode,
};
use std::collections::VecDeque;

const RESET: &str = "\x1b[0m";
const BOLD: &str = "\x1b[1m";
const DIM: &str = "\x1b[2m";
const GREEN: &str = "\x1b[32m";
const RED: &str = "\x1b[31m";
const YELLOW: &str = "\x1b[33m";
const MAGENTA: &str = "\x1b[35m";
const CYAN: &str = "\x1b[36m";

/// Safety analysis of an untrusted command/text payload for UI warning banners.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PayloadAnalysis {
    /// True if payload contains embedded `\n` or `\r` (dangerous in `SendMode::Text`).
    pub has_newline_or_cr: bool,
    /// True if payload contains non-whitespace control chars (ESC/C0/C1/DEL) or bidi/zero-width chars.
    pub has_control_or_bidi: bool,
    /// Sanitized description of trailing `\r`/`\n` bytes, if any (e.g. `"\\n"`, `"\\r\\n"`).
    pub trailing_newline_desc: Option<SanitizedText>,
}

impl PayloadAnalysis {
    /// True when the UI should display a high-visibility warning banner for this payload & mode.
    pub fn has_warning(&self, mode: SendMode) -> bool {
        let newline_in_text = matches!(mode, SendMode::Text) && self.has_newline_or_cr;
        newline_in_text || self.has_control_or_bidi
    }
}

/// Inspect an untrusted payload for newlines/CR, escaped control/bidi chars, and trailing newlines.
pub fn analyze_payload(input: &str) -> PayloadAnalysis {
    let trimmed_end = input.trim_end_matches(['\n', '\r']);
    let trailing = input.get(trimmed_end.len()..).unwrap_or("");
    let trailing_newline_desc = if trailing.is_empty() {
        None
    } else {
        Some(SanitizedText::from_untrusted(trailing))
    };

    PayloadAnalysis {
        has_newline_or_cr: contains_newline_or_cr(input),
        has_control_or_bidi: contains_control_or_bidi(input),
        trailing_newline_desc,
    }
}

/// Shell chaining / pipeline operator separating two steps on a line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Operator {
    And,     // &&
    Or,      // ||
    Semi,    // ;
    Pipe,    // |
    PipeErr, // |&
}

impl Operator {
    /// Fixed 3-character plain display field so commands after operators align cleanly.
    pub fn padded_plain(self) -> &'static str {
        match self {
            Operator::And => "&& ",
            Operator::Or => "|| ",
            Operator::Semi => ";  ",
            Operator::Pipe => "|  ",
            Operator::PipeErr => "|& ",
        }
    }

    /// Styled 3-character visible field matching `padded_plain()`.
    pub fn padded_styled(self) -> String {
        match self {
            Operator::And => format!("{YELLOW}{BOLD}&&{RESET} "),
            Operator::Or => format!("{RED}{BOLD}||{RESET} "),
            Operator::Semi => format!("{MAGENTA}{BOLD};{RESET}  "),
            Operator::Pipe => format!("{CYAN}{BOLD}|{RESET}  "),
            Operator::PipeErr => format!("{CYAN}{BOLD}|&{RESET} "),
        }
    }
}

/// One step within a logical shell command line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandStep {
    pub operator: Option<Operator>,
    pub command: String,
}

/// Structured representation of a parsed shell payload for rendering.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FormattedEntry {
    CommandGroup {
        index: usize,
        steps: Vec<CommandStep>,
    },
    VerbatimLine(String),
}

/// A single rendered display line with both ANSI-styled and plain sanitized versions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StyledLine {
    pub rendered: String,
    pub plain: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum QuoteState {
    None,
    Single,
    Double,
}

/// Parse a raw command payload into logical command groups and verbatim lines
/// (such as heredoc bodies or multiline quoted continuations).
pub fn parse_command(input: &str) -> Vec<FormattedEntry> {
    let mut raw_lines: Vec<&str> = input
        .split('\n')
        .map(|l| l.strip_suffix('\r').unwrap_or(l))
        .collect();

    // Strip trailing empty lines caused by trailing newlines (the renderer displays an
    // explicit trailing-newline indicator so trailing newlines are never silently hidden).
    while raw_lines.len() > 1 && raw_lines.last().is_some_and(|l| l.is_empty()) {
        raw_lines.pop();
    }
    if matches!(raw_lines.as_slice(), [""]) {
        return Vec::new();
    }

    let mut entries: Vec<FormattedEntry> = Vec::new();
    let mut quote_state = QuoteState::None;
    let mut heredocs: VecDeque<(String, bool)> = VecDeque::new();
    let mut group_index: usize = 0;

    for line in raw_lines {
        // Inside a heredoc body: preserve lines verbatim until matching delimiter.
        if let Some((delim, strip_tabs)) = heredocs.front() {
            entries.push(FormattedEntry::VerbatimLine(line.to_string()));
            let candidate = if *strip_tabs {
                line.trim_start_matches('\t')
            } else {
                line
            };
            if candidate == delim {
                heredocs.pop_front();
            }
            continue;
        }

        // Line starts inside an open multiline quote.
        if quote_state != QuoteState::None {
            let (verbatim_part, remainder) = consume_until_quote_close(line, &mut quote_state);
            if remainder.trim().is_empty() {
                entries.push(FormattedEntry::VerbatimLine(line.to_string()));
                continue;
            }
            entries.push(FormattedEntry::VerbatimLine(verbatim_part.to_string()));
            let trailing_steps = split_line_steps(remainder, &mut quote_state);
            if let Some(first_step) = trailing_steps.first() {
                if first_step.operator.is_none() {
                    group_index += 1;
                }
                entries.push(FormattedEntry::CommandGroup {
                    index: group_index.max(1),
                    steps: trailing_steps,
                });
            }
            for hd in detect_heredocs(remainder) {
                heredocs.push_back(hd);
            }
            continue;
        }

        // Skip empty / whitespace-only lines between top-level commands.
        if line.trim().is_empty() {
            continue;
        }

        for hd in detect_heredocs(line) {
            heredocs.push_back(hd);
        }

        let steps = split_line_steps(line, &mut quote_state);
        if !steps.is_empty() {
            group_index += 1;
            entries.push(FormattedEntry::CommandGroup {
                index: group_index,
                steps,
            });
        }
    }

    entries
}

/// Format a command payload into ANSI-styled display lines fitting strictly
/// within `width` visible characters per line. Every untrusted text segment
/// is sanitized through [`SanitizedText`].
pub fn render_formatted_command(input: &str, width: usize) -> Vec<StyledLine> {
    let width = width.max(12);
    let analysis = analyze_payload(input);
    let entries = parse_command(input);

    if entries.is_empty() {
        let sanitized = SanitizedText::from_untrusted(input);
        let content_width = width.saturating_sub(3).max(1);
        let truncated = truncate_line(sanitized.as_str(), content_width);
        let plain = format!(" > {truncated}");
        return vec![StyledLine {
            rendered: format!(" {GREEN}>{RESET} {truncated}"),
            plain,
        }];
    }

    // Keep simple single commands clean and uncluttered.
    if let [FormattedEntry::CommandGroup { steps, .. }] = entries.as_slice() {
        if let [only_step] = steps.as_slice() {
            if only_step.operator.is_none() {
                let sanitized = SanitizedText::from_untrusted_tab_spaces(&only_step.command);
                let content_width = width.saturating_sub(3).max(1);
                let chunks = wrap_smart(sanitized.as_str(), content_width);
                let mut out = Vec::with_capacity(chunks.len() + 1);
                for (i, chunk) in chunks.into_iter().enumerate() {
                    if i == 0 {
                        out.push(StyledLine {
                            rendered: format!(" {GREEN}>{RESET} {chunk}"),
                            plain: format!(" > {chunk}"),
                        });
                    } else {
                        out.push(StyledLine {
                            rendered: format!("   {chunk}"),
                            plain: format!("   {chunk}"),
                        });
                    }
                }
                if let Some(ref desc) = analysis.trailing_newline_desc {
                    push_trailing_newline_line(&mut out, "   ", desc, width);
                }
                return out;
            }
        }
    }

    // Chained or multiline command: number logical groups and align operators.
    let max_group = entries
        .iter()
        .filter_map(|e| match e {
            FormattedEntry::CommandGroup { index, .. } => Some(*index),
            FormattedEntry::VerbatimLine(_) => None,
        })
        .max()
        .unwrap_or(1);
    let num_width = max_group.to_string().len();
    let base_indent = " ".repeat(num_width + 3); // matches " N. "

    let mut out = Vec::new();

    for entry in entries {
        match entry {
            FormattedEntry::CommandGroup { index, steps } => {
                for step in steps {
                    let sanitized = SanitizedText::from_untrusted_tab_spaces(&step.command);
                    match step.operator {
                        None => {
                            let plain_prefix = format!(" {index:>num_width$}. ");
                            let styled_prefix =
                                format!(" {CYAN}{BOLD}{index:>num_width$}.{RESET} ");
                            let prefix_len = num_width + 3;
                            let content_width = width.saturating_sub(prefix_len).max(1);
                            let chunks = wrap_smart(sanitized.as_str(), content_width);
                            for (i, chunk) in chunks.into_iter().enumerate() {
                                if i == 0 {
                                    out.push(StyledLine {
                                        rendered: format!("{styled_prefix}{chunk}"),
                                        plain: format!("{plain_prefix}{chunk}"),
                                    });
                                } else {
                                    out.push(StyledLine {
                                        rendered: format!("{base_indent}{chunk}"),
                                        plain: format!("{base_indent}{chunk}"),
                                    });
                                }
                            }
                        }
                        Some(op) => {
                            let op_plain = op.padded_plain();
                            let op_styled = op.padded_styled();
                            let prefix_len = num_width + 3 + op_plain.chars().count();
                            let cont_indent = " ".repeat(prefix_len);
                            let content_width = width.saturating_sub(prefix_len).max(1);
                            let chunks = wrap_smart(sanitized.as_str(), content_width);
                            for (i, chunk) in chunks.into_iter().enumerate() {
                                if i == 0 {
                                    out.push(StyledLine {
                                        rendered: format!("{base_indent}{op_styled}{chunk}"),
                                        plain: format!("{base_indent}{op_plain}{chunk}"),
                                    });
                                } else {
                                    out.push(StyledLine {
                                        rendered: format!("{cont_indent}{chunk}"),
                                        plain: format!("{cont_indent}{chunk}"),
                                    });
                                }
                            }
                        }
                    }
                }
            }
            FormattedEntry::VerbatimLine(raw) => {
                let sanitized = SanitizedText::from_untrusted_tab_spaces(&raw);
                let prefix_len = num_width + 5; // "{base_indent}│ "
                let content_width = width.saturating_sub(prefix_len).max(1);
                let chunks = wrap_smart(sanitized.as_str(), content_width);
                for chunk in chunks {
                    out.push(StyledLine {
                        rendered: format!("{base_indent}{DIM}│{RESET} {chunk}"),
                        plain: format!("{base_indent}│ {chunk}"),
                    });
                }
            }
        }
    }

    if let Some(ref desc) = analysis.trailing_newline_desc {
        push_trailing_newline_line(&mut out, &base_indent, desc, width);
    }

    out
}

fn push_trailing_newline_line(
    out: &mut Vec<StyledLine>,
    indent: &str,
    desc: &SanitizedText,
    width: usize,
) {
    let tag = format!("[trailing {}]", desc.as_str());
    let content_width = width.saturating_sub(indent.chars().count()).max(1);
    let trimmed = truncate_line(&tag, content_width);
    out.push(StyledLine {
        rendered: format!("{indent}{YELLOW}{trimmed}{RESET}"),
        plain: format!("{indent}{trimmed}"),
    });
}

/// Consume characters on a line that starts inside an open quote until that
/// quote closes. Returns `(prefix_including_close_quote, remainder_after_close)`.
fn consume_until_quote_close<'a>(
    line: &'a str,
    quote_state: &mut QuoteState,
) -> (&'a str, &'a str) {
    let mut iter = line.char_indices().peekable();
    while let Some((idx, ch)) = iter.next() {
        match *quote_state {
            QuoteState::Single => {
                if ch == '\'' {
                    *quote_state = QuoteState::None;
                    let split_at = idx + ch.len_utf8();
                    return line.split_at_checked(split_at).unwrap_or((line, ""));
                }
            }
            QuoteState::Double => {
                if ch == '\\' {
                    let _ = iter.next();
                    continue;
                }
                if ch == '"' {
                    *quote_state = QuoteState::None;
                    let split_at = idx + ch.len_utf8();
                    return line.split_at_checked(split_at).unwrap_or((line, ""));
                }
            }
            QuoteState::None => return ("", line),
        }
    }
    (line, "")
}

/// Split a single shell line on unquoted, unescaped `;`, `&&`, `||`, `|`, `|&`.
fn split_line_steps(line: &str, quote_state: &mut QuoteState) -> Vec<CommandStep> {
    let chars: Vec<char> = line.chars().collect();
    let mut steps: Vec<CommandStep> = Vec::new();
    let mut current = String::new();
    let mut pending_op: Option<Operator> = None;
    let mut in_backtick = false;
    let mut cmd_sub_depth: usize = 0;

    let mut i = 0;
    while let Some(&ch) = chars.get(i) {
        let next_ch = chars.get(i + 1).copied();
        let prev_ch = i.checked_sub(1).and_then(|p| chars.get(p).copied());

        match *quote_state {
            QuoteState::Single => {
                current.push(ch);
                if ch == '\'' {
                    *quote_state = QuoteState::None;
                }
                i += 1;
                continue;
            }
            QuoteState::Double => {
                if ch == '\\' {
                    if let Some(escaped) = next_ch {
                        current.push(ch);
                        current.push(escaped);
                        i += 2;
                        continue;
                    }
                }
                current.push(ch);
                if ch == '"' {
                    *quote_state = QuoteState::None;
                }
                i += 1;
                continue;
            }
            QuoteState::None => {}
        }

        // Backslash escape outside quotes.
        if ch == '\\' {
            if let Some(escaped) = next_ch {
                current.push(ch);
                current.push(escaped);
                i += 2;
            } else {
                current.push(ch);
                i += 1;
            }
            continue;
        }

        if in_backtick {
            current.push(ch);
            if ch == '`' {
                in_backtick = false;
            }
            i += 1;
            continue;
        }

        if ch == '\'' {
            *quote_state = QuoteState::Single;
            current.push(ch);
            i += 1;
            continue;
        }

        if ch == '"' {
            *quote_state = QuoteState::Double;
            current.push(ch);
            i += 1;
            continue;
        }

        if ch == '`' {
            in_backtick = true;
            current.push(ch);
            i += 1;
            continue;
        }

        // Command substitution $(...) — keep inner operators together.
        if ch == '$' && next_ch == Some('(') {
            cmd_sub_depth += 1;
            current.push('$');
            current.push('(');
            i += 2;
            continue;
        }

        if cmd_sub_depth > 0 {
            if ch == '(' {
                cmd_sub_depth += 1;
            } else if ch == ')' {
                cmd_sub_depth -= 1;
            }
            current.push(ch);
            i += 1;
            continue;
        }

        // Shell comment starting at word boundary: keep rest of line intact.
        if ch == '#' && prev_ch.is_none_or(char::is_whitespace) {
            if let Some(rest) = chars.get(i..) {
                current.extend(rest);
            }
            break;
        }

        // Check chaining operators at top level.
        if ch == '&' && next_ch == Some('&') {
            if has_non_whitespace(chars.get(i + 2..).unwrap_or(&[])) {
                flush_step(&mut steps, &mut current, &mut pending_op);
                pending_op = Some(Operator::And);
            } else {
                current.push_str("&&");
            }
            i += 2;
            continue;
        }

        if ch == '|' && next_ch == Some('|') {
            if has_non_whitespace(chars.get(i + 2..).unwrap_or(&[])) {
                flush_step(&mut steps, &mut current, &mut pending_op);
                pending_op = Some(Operator::Or);
            } else {
                current.push_str("||");
            }
            i += 2;
            continue;
        }

        if ch == '|' {
            let prev_is_gt = prev_ch == Some('>');
            if !prev_is_gt {
                if next_ch == Some('&') {
                    if has_non_whitespace(chars.get(i + 2..).unwrap_or(&[])) {
                        flush_step(&mut steps, &mut current, &mut pending_op);
                        pending_op = Some(Operator::PipeErr);
                    } else {
                        current.push_str("|&");
                    }
                    i += 2;
                    continue;
                }
                if has_non_whitespace(chars.get(i + 1..).unwrap_or(&[])) {
                    flush_step(&mut steps, &mut current, &mut pending_op);
                    pending_op = Some(Operator::Pipe);
                } else {
                    current.push('|');
                }
                i += 1;
                continue;
            }
        }

        if ch == ';' {
            let is_case_term = matches!(next_ch, Some(';' | '&')) || prev_ch == Some(';');
            if !is_case_term {
                if has_non_whitespace(chars.get(i + 1..).unwrap_or(&[])) {
                    flush_step(&mut steps, &mut current, &mut pending_op);
                    pending_op = Some(Operator::Semi);
                } else {
                    current.push(';');
                }
                i += 1;
                continue;
            }
        }

        current.push(ch);
        i += 1;
    }

    flush_step(&mut steps, &mut current, &mut pending_op);
    steps
}

fn has_non_whitespace(slice: &[char]) -> bool {
    slice.iter().any(|c| !c.is_whitespace())
}

fn flush_step(
    steps: &mut Vec<CommandStep>,
    current: &mut String,
    pending_op: &mut Option<Operator>,
) {
    let trimmed = current.trim();
    if !trimmed.is_empty() || pending_op.is_some() {
        steps.push(CommandStep {
            operator: pending_op.take(),
            command: trimmed.to_string(),
        });
    }
    current.clear();
}

/// Detect heredoc markers (`<<EOF`, `<<- 'EOF'`, `<<"END"`) outside quotes.
/// Ignores here-strings (`<<<`) and arithmetic bitshifts inside `$(( ... ))`.
fn detect_heredocs(line: &str) -> Vec<(String, bool)> {
    let chars: Vec<char> = line.chars().collect();
    let mut found = Vec::new();
    let mut quote = QuoteState::None;
    let mut arith_parens: usize = 0;
    let mut i = 0;

    while let Some(&ch) = chars.get(i) {
        let next_ch = chars.get(i + 1).copied();
        let next2_ch = chars.get(i + 2).copied();
        let prev_ch = i.checked_sub(1).and_then(|p| chars.get(p).copied());

        match quote {
            QuoteState::Single => {
                if ch == '\'' {
                    quote = QuoteState::None;
                }
                i += 1;
                continue;
            }
            QuoteState::Double => {
                if ch == '\\' && next_ch.is_some() {
                    i += 2;
                    continue;
                }
                if ch == '"' {
                    quote = QuoteState::None;
                }
                i += 1;
                continue;
            }
            QuoteState::None => {}
        }

        if ch == '\\' && next_ch.is_some() {
            i += 2;
            continue;
        }
        if ch == '\'' {
            quote = QuoteState::Single;
            i += 1;
            continue;
        }
        if ch == '"' {
            quote = QuoteState::Double;
            i += 1;
            continue;
        }
        if ch == '#' && prev_ch.is_none_or(char::is_whitespace) {
            break;
        }

        // Inside arithmetic expansion `$(( ... ))`: ignore `<<` bitshift.
        if arith_parens > 0 {
            if ch == '(' {
                arith_parens += 1;
            } else if ch == ')' {
                arith_parens -= 1;
            }
            i += 1;
            continue;
        }
        if ch == '$' && next_ch == Some('(') && next2_ch == Some('(') {
            arith_parens = 2;
            i += 3;
            continue;
        }

        if ch == '<' && next_ch == Some('<') {
            // Skip here-string `<<<`.
            if next2_ch == Some('<') {
                i += 3;
                continue;
            }
            i += 2;
            let mut strip_tabs = false;
            if chars.get(i) == Some(&'-') {
                strip_tabs = true;
                i += 1;
            }
            while matches!(chars.get(i), Some(' ' | '\t')) {
                i += 1;
            }
            let mut delim = String::new();
            while let Some(&c) = chars.get(i) {
                if c.is_whitespace() || matches!(c, ';' | '&' | '|' | '<' | '>' | '(' | ')') {
                    break;
                }
                if c == '\'' || c == '"' {
                    let q = c;
                    i += 1;
                    while let Some(&qc) = chars.get(i) {
                        if qc == q {
                            i += 1;
                            break;
                        }
                        delim.push(qc);
                        i += 1;
                    }
                } else if c == '\\' {
                    if let Some(&escaped) = chars.get(i + 1) {
                        delim.push(escaped);
                        i += 2;
                    } else {
                        delim.push(c);
                        i += 1;
                    }
                } else {
                    delim.push(c);
                    i += 1;
                }
            }
            if !delim.is_empty() {
                found.push((delim, strip_tabs));
            }
            continue;
        }

        i += 1;
    }

    found
}

/// Word-aware line wrap that prefers breaking on spaces when available in the
/// latter half of the line and falls back to hard character wrapping.
/// Every returned chunk is guaranteed to have `chars().count() <= max_chars`.
fn wrap_smart(s: &str, max_chars: usize) -> Vec<String> {
    let width = max_chars.max(1);
    if s.is_empty() {
        return vec![String::new()];
    }
    let chars: Vec<char> = s.chars().collect();
    if chars.len() <= width {
        return vec![s.to_string()];
    }

    let mut out = Vec::new();
    let mut start = 0;
    while start < chars.len() {
        let remaining = chars.len() - start;
        if remaining <= width {
            if let Some(tail) = chars.get(start..) {
                out.push(tail.iter().collect());
            }
            break;
        }

        // Look for a space within the second half of the window so lines stay balanced.
        let min_break = start + width / 2;
        let max_break = start + width;
        let break_pos = (min_break..=max_break)
            .rev()
            .find(|&pos| chars.get(pos) == Some(&' '));

        if let Some(pos) = break_pos {
            if let Some(slice) = chars.get(start..pos) {
                out.push(slice.iter().collect());
            }
            start = pos + 1;
        } else {
            if let Some(slice) = chars.get(start..start + width) {
                out.push(slice.iter().collect());
            }
            start += width;
        }
    }

    out
}

fn truncate_line(s: &str, max_chars: usize) -> String {
    if max_chars <= 3 || s.chars().count() <= max_chars {
        return s.chars().take(max_chars).collect();
    }
    let prefix: String = s.chars().take(max_chars - 3).collect();
    format!("{prefix}...")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plain_lines(input: &str, width: usize) -> Vec<String> {
        let lines = render_formatted_command(input, width);
        for l in &lines {
            assert!(
                l.plain.chars().count() <= width,
                "line {:?} exceeded width {}: {}",
                l.plain,
                width,
                l.plain.chars().count()
            );
            // Guarantee zero raw ESC/C0/C1/bidi bytes ever appear in plain display lines.
            assert!(
                !l.plain
                    .chars()
                    .any(|c| c.is_control() || crate::protocol::is_dangerous_unicode_format(c)),
                "unsanitized control/bidi char leaked into plain line: {:?}",
                l.plain
            );
        }
        lines.into_iter().map(|l| l.plain).collect()
    }

    #[test]
    fn single_simple_command_stays_uncluttered() {
        assert_eq!(plain_lines("ls -la", 60), vec![" > ls -la"]);
        assert_eq!(
            plain_lines("echo hello > /tmp/out.txt", 60),
            vec![" > echo hello > /tmp/out.txt"]
        );
    }

    #[test]
    fn chained_and_semi_and_quotes() {
        let cmd = r#"cd /tmp && ls -la; echo "a && b""#;
        assert_eq!(
            plain_lines(cmd, 60),
            vec![
                " 1. cd /tmp",
                "    && ls -la",
                r#"    ;  echo "a && b""#,
            ]
        );
    }

    #[test]
    fn or_and_pipe_operators() {
        let cmd = "grep foo bar.txt | sort | uniq || echo missing";
        assert_eq!(
            plain_lines(cmd, 60),
            vec![
                " 1. grep foo bar.txt",
                "    |  sort",
                "    |  uniq",
                "    || echo missing",
            ]
        );
    }

    #[test]
    fn single_and_double_quotes_do_not_split() {
        let cmd = r#"echo 'c; d | e' && echo "f && g || h"; echo 'it\' && echo ok"#;
        assert_eq!(
            plain_lines(cmd, 80),
            vec![
                " 1. echo 'c; d | e'",
                r#"    && echo "f && g || h""#,
                r#"    ;  echo 'it\'"#,
                "    && echo ok",
            ]
        );
    }

    #[test]
    fn escaped_operators_backticks_and_trailing_backslash() {
        let find_cmd = r"find . -name '*.rs' -exec echo {} \; && echo done";
        assert_eq!(
            plain_lines(find_cmd, 80),
            vec![
                r" 1. find . -name '*.rs' -exec echo {} \;",
                "    && echo done",
            ]
        );
        assert_eq!(plain_lines(r"echo a \&& echo b", 80), vec![r" > echo a \&& echo b"]);
        assert_eq!(
            plain_lines(r"echo \\ && echo ok", 80),
            vec![r" 1. echo \\", "    && echo ok"]
        );
        assert_eq!(
            plain_lines(r#"echo "hello \" && world" && echo ok"#, 80),
            vec![r#" 1. echo "hello \" && world""#, "    && echo ok"]
        );
        // Backticks keep inner chaining intact
        assert_eq!(
            plain_lines("echo `a && b` && echo c", 80),
            vec![" 1. echo `a && b`", "    && echo c"]
        );
        // Trailing single backslash at end of line
        assert_eq!(plain_lines(r"echo hi\", 80), vec![r" > echo hi\"]);
    }

    #[test]
    fn redirections_case_comments_and_command_substitution() {
        assert_eq!(
            plain_lines("echo hi >| out.txt && cat out.txt", 80),
            vec![" 1. echo hi >| out.txt", "    && cat out.txt"]
        );
        assert_eq!(
            plain_lines("case $x in a) echo a;; b) echo b;& esac && echo done", 80),
            vec![" 1. case $x in a) echo a;; b) echo b;& esac", "    && echo done"]
        );
        assert_eq!(
            plain_lines("# full line comment && not split", 80),
            vec![" > # full line comment && not split"]
        );
        assert_eq!(
            plain_lines("echo ok # note: a && b; c", 80),
            vec![" > echo ok # note: a && b; c"]
        );
        // Nested parens inside $(...)
        assert_eq!(
            plain_lines("echo $((1 + (2)) && bar) && baz", 80),
            vec![" 1. echo $((1 + (2)) && bar)", "    && baz"]
        );
    }

    #[test]
    fn trailing_operators_kept_intact() {
        assert_eq!(plain_lines("echo hi;", 60), vec![" > echo hi;"]);
        assert_eq!(plain_lines("echo hi && ", 60), vec![" > echo hi &&"]);
        assert_eq!(plain_lines("echo hi || ", 60), vec![" > echo hi ||"]);
        assert_eq!(plain_lines("echo hi | ", 60), vec![" > echo hi |"]);
        assert_eq!(plain_lines("echo hi |& ", 60), vec![" > echo hi |&"]);
    }

    #[test]
    fn trailing_newlines_are_visibly_indicated() {
        assert_eq!(
            plain_lines("ls -la\n", 60),
            vec![" > ls -la", "   [trailing \\n]"]
        );
        assert_eq!(
            plain_lines("ls -la\r\n", 60),
            vec![" > ls -la", "   [trailing \\r\\n]"]
        );
        assert_eq!(
            plain_lines("cd /tmp && ls\n\n", 60),
            vec![" 1. cd /tmp", "    && ls", "    [trailing \\n\\n]"]
        );
        // Pure newline / empty inputs
        assert_eq!(plain_lines("", 60), vec![" > "]);
        assert_eq!(plain_lines("\r\n", 60), vec![" > \\r\\n"]);
        assert_eq!(plain_lines("   \n", 60), vec![" >    \\n"]);
    }

    #[test]
    fn ansi_c1_and_bidi_injection_are_escaped_in_all_contexts() {
        // Single command
        let lines = render_formatted_command("echo \x1b[2J\u{009B}31m\u{202E}evil", 80);
        assert_eq!(lines[0].plain, " > echo \\x1b[2J\\x9b31m\\u{202E}evil");
        assert!(!lines[0].rendered.contains("\x1b[2J"));
        assert!(!lines[0].rendered.contains('\u{202E}'));

        // Chained + verbatim heredoc (OSC inside quotes stays single step; raw OSC escaped)
        let script = "cat <<EOF && echo '\x1b]0;pwn\x07'\n\x1b[31mred\u{200B}\nEOF";
        let out = plain_lines(script, 80);
        assert_eq!(
            out,
            vec![
                " 1. cat <<EOF",
                "    && echo '\\x1b]0;pwn\\x07'",
                "    │ \\x1b[31mred\\u{200B}",
                "    │ EOF",
            ]
        );
    }

    #[test]
    fn arithmetic_bitshift_is_not_treated_as_heredoc() {
        let script = "echo $(( (1 << 4) + 2 )) && echo ok\necho line2 && echo line3";
        assert_eq!(
            plain_lines(script, 80),
            vec![
                " 1. echo $(( (1 << 4) + 2 ))",
                "    && echo ok",
                " 2. echo line2",
                "    && echo line3",
            ]
        );

        // Arithmetic bitshift followed by a real heredoc on the same line
        let mixed = "echo $((1 << 2)) && cat <<\\EOF\na && b\nEOF\necho after && pwd";
        assert_eq!(
            plain_lines(mixed, 80),
            vec![
                " 1. echo $((1 << 2))",
                "    && cat <<\\EOF",
                "    │ a && b",
                "    │ EOF",
                " 2. echo after",
                "    && pwd",
            ]
        );
    }

    #[test]
    fn heredocs_quotes_and_multiline_edge_cases() {
        // Blank line between commands skipped
        let spaced = "echo a\n\n   \necho b";
        assert_eq!(plain_lines(spaced, 60), vec![" 1. echo a", " 2. echo b"]);

        // Single-quoted multiline closing with chained command and trailing heredoc
        let sq = "echo '\nline2\n' && cat <<\"END\"\nx && y\nEND";
        assert_eq!(
            plain_lines(sq, 80),
            vec![
                " 1. echo '",
                "    │ line2",
                "    │ '",
                "    && cat <<\"END\"",
                "    │ x && y",
                "    │ END",
            ]
        );

        // Double-quoted multiline with escaped quote inside
        let dq = "echo \"\nstill \\\" open\n\" echo_after";
        assert_eq!(
            plain_lines(dq, 80),
            vec![
                " 1. echo \"",
                "    │ still \\\" open",
                "    │ \"",
                " 2. echo_after",
            ]
        );

        // Here-string and quoted/commented `<<` are not heredocs
        let non_hd = r#"echo "<<NO" '<<NO' \<<NO <<< hi # <<NO"#;
        assert!(detect_heredocs(non_hd).is_empty());
        // MC/D atomic conditions for detect_heredocs: `$x`, `$(a)`, `$(`, `<`, `a<b`, `foo#bar`,
        // spaces before delimiter, unclosed quote in delimiter, background `&`, and trailing `$`
        assert!(detect_heredocs("echo $x $(a) $( a<b < foo#bar").is_empty());
        assert_eq!(detect_heredocs("cat << \t 'EOF'"), vec![("EOF".into(), false)]);
        assert_eq!(detect_heredocs("cat <<'EOF"), vec![("EOF".into(), false)]);
        assert_eq!(
            plain_lines("echo foo#bar && echo a & echo b &", 80),
            vec![" 1. echo foo#bar", "    && echo a & echo b &"]
        );
        // Empty delimiter `<< ;` ignored
        assert!(detect_heredocs("cat << ; echo ok").is_empty());
        // Tab-stripped heredoc with |&
        let tab_hd = "cat <<-END |& tee /tmp/out\n\tline && 1\n\tEND\necho ok";
        assert_eq!(
            plain_lines(tab_hd, 80),
            vec![
                " 1. cat <<-END",
                "    |& tee /tmp/out",
                "    │   line && 1",
                "    │   END",
                " 2. echo ok",
            ]
        );
    }

    #[test]
    fn wrapping_and_truncation_boundaries() {
        // Hard wrap when there are no spaces
        let long_word = "a".repeat(40);
        let lines = plain_lines(&long_word, 16);
        assert!(lines.len() >= 3);
        assert!(lines[0].starts_with(" > "));
        assert!(lines[1].starts_with("   "));

        // Chained command wrapping on both first step and operator step
        let chained = "cd /some/very/long/directory/path && echo hello world from zellij";
        let lines = plain_lines(chained, 24);
        assert!(lines.len() >= 4);

        // Helper boundary checks
        assert_eq!(wrap_smart("", 10), vec![""]);
        assert_eq!(truncate_line("abcdef", 3), "abc");
        assert_eq!(truncate_line("abcdef", 5), "ab...");
        assert_eq!(truncate_line("abc", 5), "abc");
        let mut qs = QuoteState::None;
        assert_eq!(consume_until_quote_close("abc", &mut qs), ("", "abc"));
    }

    #[test]
    fn payload_analysis_mcdc() {
        // Exhaustive 2x2x2 matrix for has_warning(mode):
        // (mode in {Command, Text}) x (has_newline_or_cr in {F, T}) x (has_control_or_bidi in {F, T})
        let cases = [
            // (input, has_nl, has_ctrl, warn_cmd, warn_text)
            ("echo hi", false, false, false, false),
            ("echo hi\n", true, false, false, true),
            ("echo \x1b[31mhi", false, true, true, true),
            ("echo \x1b[31mhi\n", true, true, true, true),
        ];
        for (input, exp_nl, exp_ctrl, exp_cmd, exp_text) in cases {
            let a = analyze_payload(input);
            assert_eq!(a.has_newline_or_cr, exp_nl, "nl mismatch for {input:?}");
            assert_eq!(a.has_control_or_bidi, exp_ctrl, "ctrl mismatch for {input:?}");
            assert_eq!(a.has_warning(SendMode::Command), exp_cmd, "cmd mismatch for {input:?}");
            assert_eq!(a.has_warning(SendMode::Text), exp_text, "text mismatch for {input:?}");
        }
        assert!(analyze_payload("echo hi").trailing_newline_desc.is_none());
        assert_eq!(
            analyze_payload("echo hi\n")
                .trailing_newline_desc
                .as_ref()
                .map(SanitizedText::as_str),
            Some("\\n")
        );
    }

    #[test]
    fn mcdc_parser_and_heredoc_boundary_conditions() {
        // L140 (F, T): raw_lines.len() > 1 with raw_lines[0].is_empty()
        assert_eq!(plain_lines("\necho a", 60), vec![" > echo a"]);

        // L232 (T, F): single step with leading operator (operator.is_some())
        assert_eq!(plain_lines("&& echo hi", 60), vec!["    && echo hi"]);

        // L417: trailing backslash at EOL inside double quote
        assert_eq!(plain_lines("echo \"abc\\", 60), vec![" > echo \"abc\\"]);

        // L477: trailing `$` at EOL
        assert_eq!(plain_lines("echo $", 60), vec![" > echo $"]);

        // L516 / L530: trailing `|` with no trailing space
        assert_eq!(plain_lines("echo hi|", 60), vec![" > echo hi|"]);

        // L528: leading `|` at index 0 (i == 0 -> prev_is_gt = false)
        assert_eq!(plain_lines("| cat", 60), vec!["    |  cat"]);

        // L584 (F, T): empty trimmed command with pending_op.is_some()
        assert_eq!(
            plain_lines("a && && b", 60),
            vec![" 1. a", "    && ", "    && b"]
        );

        // L655 / L661 / L663: `$((` / `$(` / `<` / `<<` at EOL in detect_heredocs
        assert!(detect_heredocs("echo $(").is_empty());
        assert!(detect_heredocs("echo <").is_empty());
        assert!(detect_heredocs("cat <<").is_empty());
        assert!(detect_heredocs("echo \"abc\\").is_empty());
    }
}
