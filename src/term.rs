//! Terminal plumbing for interactive SSH sessions.
//!
//! Full-screen CLI tools (Claude Code, Gemini CLI, Codex, htop, vim...) redraw the whole
//! screen all the time, so they are the first to break when the remote side gets a wrong
//! picture of the local terminal. This module keeps that picture right:
//!
//! - [`remote_term`]: sends a `TERM` the server actually knows (`xterm-ghostty`,
//!   `xterm-kitty`, `alacritty`... usually have no terminfo entry on servers).
//! - [`forwarded_env`]: forwards locale and colour hints (`LANG`, `LC_*`, `COLORTERM`...)
//!   like OpenSSH's `SendEnv`.
//! - [`ModeTracker`]: remembers the terminal modes the remote program switched on
//!   (mouse, bracketed paste, alternate screen, hidden cursor...) so they can be switched
//!   off if the program dies or the connection drops.
//! - Windows only: VT input/output console modes and a UTF-8 safe output path.

/// `TERM` used when the local one is missing or unlikely to exist on the server.
pub const FALLBACK_TERM: &str = "xterm-256color";

/// Terminal types shipped by default with ncurses on virtually every server.
fn is_widely_known_term(term: &str) -> bool {
    matches!(
        term,
        "xterm"
            | "xterm-256color"
            | "xterm-color"
            | "xterm-16color"
            | "screen"
            | "screen-256color"
            | "tmux"
            | "tmux-256color"
            | "linux"
            | "vt100"
            | "vt102"
            | "vt220"
            | "rxvt"
            | "rxvt-unicode"
            | "rxvt-unicode-256color"
            | "ansi"
            | "dumb"
    )
}

/// Picks the `TERM` announced to the server.
///
/// `override_term` (the `SSHA_TERM` environment variable) always wins, for people who
/// installed their terminal's terminfo on the server. Otherwise the local `TERM` is kept
/// only if servers are expected to know it, and replaced by `xterm-256color` if not.
pub fn remote_term(local_term: Option<&str>, override_term: Option<&str>) -> String {
    if let Some(term) = override_term.map(str::trim).filter(|t| !t.is_empty()) {
        return term.to_string();
    }
    match local_term.map(str::trim).filter(|t| !t.is_empty()) {
        Some(term) if is_widely_known_term(term) => term.to_string(),
        _ => FALLBACK_TERM.to_string(),
    }
}

/// `TERM` for the current process, honouring `SSHA_TERM`.
pub fn remote_term_from_env() -> String {
    remote_term(
        std::env::var("TERM").ok().as_deref(),
        std::env::var("SSHA_TERM").ok().as_deref(),
    )
}

fn is_forwarded_var(name: &str) -> bool {
    matches!(
        name,
        "LANG" | "COLORTERM" | "NO_COLOR" | "TERM_PROGRAM" | "TERM_PROGRAM_VERSION"
    ) || name.starts_with("LC_")
}

/// Environment variables sent to the server (same set as OpenSSH's usual `SendEnv`).
///
/// Servers only accept what their `AcceptEnv` allows (by default `LANG LC_*`, often also
/// `COLORTERM NO_COLOR`); the rest is silently ignored, so sending them is harmless.
/// In Windows Terminal (`windows_terminal`), `COLORTERM=truecolor` is added when missing
/// because Windows Terminal supports 24-bit colours but does not set it.
pub fn forwarded_env<I>(vars: I, windows_terminal: bool) -> Vec<(String, String)>
where
    I: IntoIterator<Item = (String, String)>,
{
    let mut out: Vec<(String, String)> = vars
        .into_iter()
        .filter(|(name, value)| {
            is_forwarded_var(name)
                && !value.trim().is_empty()
                && !value.chars().any(char::is_control)
        })
        .collect();
    if windows_terminal && !out.iter().any(|(name, _)| name == "COLORTERM") {
        out.push(("COLORTERM".to_string(), "truecolor".to_string()));
    }
    out.sort();
    out.dedup_by(|a, b| a.0 == b.0);
    out
}

/// Forwarded variables for the current process.
pub fn forwarded_env_from_process() -> Vec<(String, String)> {
    forwarded_env(
        std::env::vars(),
        cfg!(windows) && std::env::var_os("WT_SESSION").is_some(),
    )
}

/// DEC private modes a remote program may leave switched on, with the sequence that
/// switches each one off. Order matters: stop synchronised output first so the terminal
/// displays the rest, leave the alternate screen last but one, show the cursor at the end.
const TRACKED_MODES: &[u16] = &[
    2026, // synchronised output (a terminal stuck in it stops refreshing)
    1000, 1002, 1003, 1005, 1006, 1015, 1016, // mouse reporting
    2004, // bracketed paste
    1004, // focus in/out reporting
    1,    // application cursor keys
    1049, 1047, 47, // alternate screen
];

/// Watches what the remote side writes and remembers which terminal modes are on.
#[derive(Default)]
pub struct ModeTracker {
    /// Modes from [`TRACKED_MODES`] currently switched on.
    on: Vec<u16>,
    cursor_hidden: bool,
    /// Kitty keyboard protocol flags pushed (`CSI > flags u`).
    kitty_keyboard: bool,
    /// Start of an escape sequence split across two writes.
    tail: Vec<u8>,
}

const MAX_SEQUENCE: usize = 64;

impl ModeTracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Feeds bytes written by the remote program.
    pub fn observe(&mut self, data: &[u8]) {
        let owned;
        let buf: &[u8] = if self.tail.is_empty() {
            data
        } else {
            let mut joined = std::mem::take(&mut self.tail);
            joined.extend_from_slice(data);
            owned = joined;
            &owned
        };

        let mut i = 0;
        while i < buf.len() {
            if buf[i] != 0x1b {
                i += 1;
                continue;
            }
            match self.parse_csi(&buf[i..]) {
                Parse::Done(len) => i += len,
                Parse::NotCsi => i += 1,
                Parse::Incomplete => {
                    if buf.len() - i <= MAX_SEQUENCE {
                        self.tail = buf[i..].to_vec();
                    }
                    return;
                }
            }
        }
    }

    fn parse_csi(&mut self, seq: &[u8]) -> Parse {
        // seq[0] is ESC
        if seq.len() < 2 {
            return Parse::Incomplete;
        }
        if seq[1] != b'[' {
            return Parse::NotCsi;
        }
        // CSI: ESC [ <parameter bytes 0x30-0x3f>* <intermediate 0x20-0x2f>* <final 0x40-0x7e>
        let mut j = 2;
        while j < seq.len() && (0x30..=0x3f).contains(&seq[j]) {
            j += 1;
        }
        while j < seq.len() && (0x20..=0x2f).contains(&seq[j]) {
            j += 1;
        }
        if j >= seq.len() {
            return if j <= MAX_SEQUENCE {
                Parse::Incomplete
            } else {
                Parse::NotCsi
            };
        }
        let final_byte = seq[j];
        if !(0x40..=0x7e).contains(&final_byte) {
            return Parse::NotCsi;
        }
        let params = &seq[2..j];
        self.apply(params, final_byte);
        Parse::Done(j + 1)
    }

    fn apply(&mut self, params: &[u8], final_byte: u8) {
        match (params.first(), final_byte) {
            (Some(b'?'), b'h') | (Some(b'?'), b'l') => {
                let enable = final_byte == b'h';
                for mode in params[1..]
                    .split(|b| *b == b';')
                    .filter_map(|p| std::str::from_utf8(p).ok()?.parse::<u16>().ok())
                {
                    if mode == 25 {
                        self.cursor_hidden = !enable;
                    } else if TRACKED_MODES.contains(&mode) {
                        self.on.retain(|m| *m != mode);
                        if enable {
                            self.on.push(mode);
                        }
                    }
                }
            }
            (Some(b'>'), b'u') => self.kitty_keyboard = true,
            (Some(b'<'), b'u') => self.kitty_keyboard = false,
            (Some(b'='), b'u') => {
                // CSI = flags ; mode u — flags 0 switches the protocol off.
                let flags = params[1..]
                    .split(|b| *b == b';')
                    .next()
                    .and_then(|p| std::str::from_utf8(p).ok()?.parse::<u32>().ok())
                    .unwrap_or(0);
                self.kitty_keyboard = flags != 0;
            }
            _ => {}
        }
    }

    /// Bytes that put the local terminal back in a normal state: only the modes the
    /// remote program switched on and left on are switched off, plus a colour reset.
    pub fn reset_sequence(&self) -> Vec<u8> {
        let mut out = String::new();
        for mode in TRACKED_MODES {
            if self.on.contains(mode) {
                out.push_str(&format!("\x1b[?{mode}l"));
            }
        }
        if self.kitty_keyboard {
            // Popping more entries than pushed empties the stack and resets all flags.
            out.push_str("\x1b[<99u");
        }
        out.push_str("\x1b[0m");
        if self.cursor_hidden {
            out.push_str("\x1b[?25h");
        }
        out.into_bytes()
    }
}

enum Parse {
    Done(usize),
    NotCsi,
    Incomplete,
}

/// Turns an arbitrary byte stream into valid UTF-8 (invalid bytes become `U+FFFD`),
/// keeping a multi-byte character split across two network packets intact.
///
/// Needed on Windows, where writing a non-UTF-8 byte to the console is an error that
/// would otherwise end the whole SSH session (`cat` of a binary or Latin-1 file...).
#[cfg(any(windows, test))]
#[derive(Default)]
pub struct Utf8Sanitizer {
    pending: Vec<u8>,
}

#[cfg(any(windows, test))]
impl Utf8Sanitizer {
    pub fn push(&mut self, data: &[u8]) -> Vec<u8> {
        let mut input = std::mem::take(&mut self.pending);
        input.extend_from_slice(data);
        let mut out = Vec::with_capacity(input.len());
        let mut rest: &[u8] = &input;
        loop {
            match std::str::from_utf8(rest) {
                Ok(s) => {
                    out.extend_from_slice(s.as_bytes());
                    break;
                }
                Err(e) => {
                    let valid = e.valid_up_to();
                    out.extend_from_slice(&rest[..valid]);
                    match e.error_len() {
                        Some(bad) => {
                            out.extend_from_slice("\u{FFFD}".as_bytes());
                            rest = &rest[valid + bad..];
                        }
                        None => {
                            // Incomplete character at the end: wait for the next packet.
                            self.pending = rest[valid..].to_vec();
                            break;
                        }
                    }
                }
            }
        }
        out
    }

    /// Whatever is left when the stream ends (an incomplete character).
    pub fn finish(&mut self) -> Vec<u8> {
        if self.pending.is_empty() {
            Vec::new()
        } else {
            self.pending.clear();
            "\u{FFFD}".as_bytes().to_vec()
        }
    }
}

/// Decodes UTF-16 code units read from the Windows console, keeping a surrogate pair
/// (emoji...) split across two reads intact.
#[cfg(any(windows, test))]
pub fn decode_utf16_stream(pending_high: &mut Option<u16>, units: &[u16]) -> String {
    let mut all: Vec<u16> = Vec::with_capacity(units.len() + 1);
    if let Some(high) = pending_high.take() {
        all.push(high);
    }
    all.extend_from_slice(units);
    if let Some(&last) = all.last() {
        if (0xD800..=0xDBFF).contains(&last) {
            *pending_high = Some(last);
            all.pop();
        }
    }
    char::decode_utf16(all.iter().copied())
        .map(|r| r.unwrap_or(char::REPLACEMENT_CHARACTER))
        .collect()
}

/// Everything the remote side writes goes through here.
pub struct TerminalOutput {
    stdout: std::io::Stdout,
    modes: ModeTracker,
    #[cfg(windows)]
    utf8: Utf8Sanitizer,
}

impl TerminalOutput {
    pub fn new() -> Self {
        Self {
            stdout: std::io::stdout(),
            modes: ModeTracker::new(),
            #[cfg(windows)]
            utf8: Utf8Sanitizer::default(),
        }
    }

    pub fn write(&mut self, data: &[u8]) -> std::io::Result<()> {
        use std::io::Write;
        self.modes.observe(data);
        #[cfg(windows)]
        let cleaned = self.utf8.push(data);
        #[cfg(windows)]
        let data: &[u8] = &cleaned;
        let mut lock = self.stdout.lock();
        lock.write_all(data)?;
        lock.flush()
    }
}

impl Drop for TerminalOutput {
    /// Runs when the session ends, normally or not (dropped connection, error...).
    fn drop(&mut self) {
        use std::io::Write;
        let mut lock = self.stdout.lock();
        #[cfg(windows)]
        {
            let rest = self.utf8.finish();
            let _ = lock.write_all(&rest);
        }
        let _ = lock.write_all(&self.modes.reset_sequence());
        let _ = lock.flush();
    }
}

#[cfg(windows)]
pub mod win {
    //! Windows console modes for a VT (xterm-like) session, as Microsoft's own `ssh.exe` does.
    use windows_sys::Win32::System::Console::{
        GetConsoleMode, GetStdHandle, SetConsoleMode, CONSOLE_MODE, DISABLE_NEWLINE_AUTO_RETURN,
        ENABLE_MOUSE_INPUT, ENABLE_VIRTUAL_TERMINAL_INPUT, ENABLE_VIRTUAL_TERMINAL_PROCESSING,
        ENABLE_WINDOW_INPUT, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE,
    };

    /// Switches the console to VT mode for the session and restores it afterwards.
    pub struct ConsoleModeGuard {
        input_before: Option<CONSOLE_MODE>,
        output_before: Option<CONSOLE_MODE>,
        vt_input: bool,
    }

    impl ConsoleModeGuard {
        /// `want_vt_input`: also read the keyboard as a raw VT byte stream (so paste,
        /// mouse, Shift+Enter and terminal replies reach the remote program untouched).
        pub fn enter(want_vt_input: bool) -> Self {
            let mut guard = Self {
                input_before: None,
                output_before: None,
                vt_input: false,
            };
            unsafe {
                let out = GetStdHandle(STD_OUTPUT_HANDLE);
                let mut mode: CONSOLE_MODE = 0;
                if GetConsoleMode(out, &mut mode) != 0 {
                    // DISABLE_NEWLINE_AUTO_RETURN gives xterm's "delayed wrap": without it,
                    // a full-width line followed by a newline moves down two lines and
                    // full-screen UIs drift and duplicate lines.
                    let wanted =
                        mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING | DISABLE_NEWLINE_AUTO_RETURN;
                    if SetConsoleMode(out, wanted) != 0
                        || SetConsoleMode(out, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING) != 0
                    {
                        guard.output_before = Some(mode);
                    }
                }

                if want_vt_input {
                    let input = GetStdHandle(STD_INPUT_HANDLE);
                    let mut mode: CONSOLE_MODE = 0;
                    if GetConsoleMode(input, &mut mode) != 0 {
                        let wanted = (mode | ENABLE_VIRTUAL_TERMINAL_INPUT | ENABLE_WINDOW_INPUT)
                            & !ENABLE_MOUSE_INPUT;
                        if SetConsoleMode(input, wanted) != 0 {
                            guard.input_before = Some(mode);
                            guard.vt_input = true;
                        }
                    }
                }
            }
            guard
        }

        pub fn vt_input(&self) -> bool {
            self.vt_input
        }
    }

    impl Drop for ConsoleModeGuard {
        fn drop(&mut self) {
            unsafe {
                if let Some(mode) = self.input_before {
                    SetConsoleMode(GetStdHandle(STD_INPUT_HANDLE), mode);
                }
                if let Some(mode) = self.output_before {
                    SetConsoleMode(GetStdHandle(STD_OUTPUT_HANDLE), mode);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exotic_terms_fall_back_to_xterm_256color() {
        assert_eq!(remote_term(Some("xterm-ghostty"), None), "xterm-256color");
        assert_eq!(remote_term(Some("xterm-kitty"), None), "xterm-256color");
        assert_eq!(remote_term(Some("alacritty"), None), "xterm-256color");
        assert_eq!(remote_term(Some("wezterm"), None), "xterm-256color");
        assert_eq!(remote_term(None, None), "xterm-256color");
        assert_eq!(remote_term(Some("  "), None), "xterm-256color");
    }

    #[test]
    fn common_terms_are_kept_and_override_wins() {
        assert_eq!(remote_term(Some("xterm-256color"), None), "xterm-256color");
        assert_eq!(remote_term(Some("tmux-256color"), None), "tmux-256color");
        assert_eq!(remote_term(Some("screen"), None), "screen");
        assert_eq!(
            remote_term(Some("xterm-kitty"), Some("xterm-kitty")),
            "xterm-kitty"
        );
        assert_eq!(
            remote_term(Some("xterm-kitty"), Some(" ")),
            "xterm-256color"
        );
    }

    fn vars(list: &[(&str, &str)]) -> Vec<(String, String)> {
        list.iter()
            .map(|(a, b)| (a.to_string(), b.to_string()))
            .collect()
    }

    #[test]
    fn forwards_locale_and_colour_hints_only() {
        let env = forwarded_env(
            vars(&[
                ("LANG", "fr_FR.UTF-8"),
                ("LC_TERMINAL", "iTerm2"),
                ("COLORTERM", "truecolor"),
                ("TERM_PROGRAM", "ghostty"),
                ("HOME", "/home/paul"),
                ("SSHA_MASTER_PASSWORD", "secret"),
                ("LC_ALL", ""),
                ("LC_BAD", "a\nb"),
            ]),
            false,
        );
        assert_eq!(
            env,
            vars(&[
                ("COLORTERM", "truecolor"),
                ("LANG", "fr_FR.UTF-8"),
                ("LC_TERMINAL", "iTerm2"),
                ("TERM_PROGRAM", "ghostty"),
            ])
        );
    }

    #[test]
    fn windows_terminal_gets_truecolor() {
        assert_eq!(
            forwarded_env(Vec::new(), true),
            vars(&[("COLORTERM", "truecolor")])
        );
        assert_eq!(
            forwarded_env(vars(&[("COLORTERM", "24bit")]), true),
            vars(&[("COLORTERM", "24bit")])
        );
    }

    #[test]
    fn nothing_to_reset_after_a_clean_program() {
        let mut t = ModeTracker::new();
        t.observe(b"\x1b[?1049h\x1b[?25l\x1b[?2004hhello\x1b[?2004l\x1b[?25h\x1b[?1049l");
        assert_eq!(t.reset_sequence(), b"\x1b[0m");
    }

    #[test]
    fn resets_what_a_crashed_program_left_on() {
        let mut t = ModeTracker::new();
        t.observe(b"\x1b[?1049h\x1b[?25l\x1b[?1000;1006h\x1b[?2004h\x1b[>1u\x1b[?2026h");
        let reset = String::from_utf8(t.reset_sequence()).unwrap();
        assert_eq!(
            reset,
            "\x1b[?2026l\x1b[?1000l\x1b[?1006l\x1b[?2004l\x1b[?1049l\x1b[<99u\x1b[0m\x1b[?25h"
        );
    }

    #[test]
    fn sequences_split_across_packets_are_tracked() {
        let mut t = ModeTracker::new();
        t.observe(b"abc\x1b[?10");
        t.observe(b"49h");
        t.observe(b"\x1b");
        t.observe(b"[?25l");
        let reset = String::from_utf8(t.reset_sequence()).unwrap();
        assert_eq!(reset, "\x1b[?1049l\x1b[0m\x1b[?25h");
    }

    #[test]
    fn kitty_keyboard_set_to_zero_is_off() {
        let mut t = ModeTracker::new();
        t.observe(b"\x1b[>3u\x1b[=0;1u");
        assert_eq!(t.reset_sequence(), b"\x1b[0m");
    }

    #[test]
    fn utf8_sanitizer_keeps_split_chars_and_replaces_garbage() {
        let mut s = Utf8Sanitizer::default();
        let e = "é".as_bytes();
        assert_eq!(s.push(&[b'a', e[0]]), b"a");
        assert_eq!(s.push(&[e[1], b'b']), "éb".as_bytes());
        assert_eq!(s.push(&[0xff, b'c']), "\u{FFFD}c".as_bytes());
        assert_eq!(s.push(&[0xe2, 0x94]), b"");
        assert_eq!(s.finish(), "\u{FFFD}".as_bytes());
        assert!(s.finish().is_empty());
    }

    #[test]
    fn utf16_surrogate_pairs_survive_split_reads() {
        let units: Vec<u16> = "a🤖".encode_utf16().collect();
        let mut pending = None;
        assert_eq!(decode_utf16_stream(&mut pending, &units[..2]), "a");
        assert!(pending.is_some());
        assert_eq!(decode_utf16_stream(&mut pending, &units[2..]), "🤖");
        assert!(pending.is_none());
    }
}
