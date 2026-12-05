use std::io::{self, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::Local;
use crossterm::cursor::{Hide, MoveTo, Show};
use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use crossterm::style::{Attribute, Color, ResetColor, SetAttribute, SetForegroundColor};
use crossterm::terminal::{
    self, Clear, ClearType, EnterAlternateScreen, LeaveAlternateScreen,
};
use crossterm::QueueableCommand;

use crate::asn::AsnCache;
use crate::stats::{DnsCache, Field, MtrState};

const VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DisplayMode {
    Numeric,
    History,
    Bar,
}

impl DisplayMode {
    fn next(self) -> Self {
        match self {
            DisplayMode::Numeric => DisplayMode::History,
            DisplayMode::History => DisplayMode::Bar,
            DisplayMode::Bar => DisplayMode::Numeric,
        }
    }
}

enum Screen {
    Main,
    Help,
    OrderFields { input: String },
}

pub fn run_tui(
    state: Arc<Mutex<MtrState>>,
    dns: DnsCache,
    asn: AsnCache,
    stop_flag: Arc<AtomicBool>,
) -> io::Result<()> {
    let mut stdout = io::stdout();
    terminal::enable_raw_mode()?;
    stdout.queue(EnterAlternateScreen)?;
    stdout.queue(Hide)?;
    stdout.flush()?;

    let res = tui_loop(&mut stdout, state, dns, asn, stop_flag);

    // Always restore terminal
    let _ = stdout.queue(Show);
    let _ = stdout.queue(LeaveAlternateScreen);
    let _ = stdout.flush();
    let _ = terminal::disable_raw_mode();

    res
}

fn tui_loop(
    stdout: &mut io::Stdout,
    state: Arc<Mutex<MtrState>>,
    dns: DnsCache,
    asn: AsnCache,
    stop_flag: Arc<AtomicBool>,
) -> io::Result<()> {
    let mut mode = DisplayMode::Numeric;
    let mut screen = Screen::Main;
    let mut scroll_offset: usize = 0;

    while !stop_flag.load(Ordering::Relaxed) {
        draw_frame(stdout, &state, &dns, &asn, mode, &screen, scroll_offset)?;

        if event::poll(Duration::from_millis(100))? {
            if let Event::Key(key) = event::read()? {
                if key.kind == KeyEventKind::Release {
                    continue;
                }
                if key.kind == KeyEventKind::Repeat
                    && !matches!(
                        key.code,
                        KeyCode::Up
                            | KeyCode::Down
                            | KeyCode::Char('j')
                            | KeyCode::Char('k')
                            | KeyCode::Backspace
                    )
                {
                    continue;
                }
                if handle_key(
                    key,
                    &state,
                    &stop_flag,
                    &mut mode,
                    &mut screen,
                    &mut scroll_offset,
                ) {
                    break;
                }
            }
        }
    }

    Ok(())
}

fn handle_key(
    key: KeyEvent,
    state: &Arc<Mutex<MtrState>>,
    stop_flag: &Arc<AtomicBool>,
    mode: &mut DisplayMode,
    screen: &mut Screen,
    scroll_offset: &mut usize,
) -> bool {
    // Ctrl+C always exits
    if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
        stop_flag.store(true, Ordering::Relaxed);
        return true;
    }

    match screen {
        Screen::Help => {
            match key.code {
                KeyCode::Char('q') => {
                    stop_flag.store(true, Ordering::Relaxed);
                    return true;
                }
                _ => {
                    *screen = Screen::Main;
                }
            }
            false
        }
        Screen::OrderFields { input } => {
            match key.code {
                KeyCode::Esc => {
                    *screen = Screen::Main;
                }
                KeyCode::Enter => {
                    let parsed: Vec<Field> = input
                        .chars()
                        .filter_map(Field::from_key_char)
                        .collect();
                    if !parsed.is_empty() {
                        if let Ok(mut st) = state.lock() {
                            st.fields = parsed;
                        }
                    }
                    *screen = Screen::Main;
                }
                KeyCode::Backspace => {
                    input.pop();
                }
                KeyCode::Char(c) => {
                    if Field::from_key_char(c).is_some() && input.len() < 12 {
                        input.push(c.to_ascii_uppercase());
                    }
                }
                _ => {}
            }
            false
        }
        Screen::Main => {
            match key.code {
                KeyCode::Char('q') | KeyCode::Char('Q') | KeyCode::Esc => {
                    stop_flag.store(true, Ordering::Relaxed);
                    return true;
                }
                KeyCode::Char('h') | KeyCode::Char('H') | KeyCode::Char('?') => {
                    *screen = Screen::Help;
                }
                KeyCode::Char('d') | KeyCode::Char('D') => {
                    *mode = mode.next();
                }
                KeyCode::Char('r') | KeyCode::Char('R') => {
                    if let Ok(mut st) = state.lock() {
                        st.reset();
                    }
                }
                KeyCode::Char('n') | KeyCode::Char('N') => {
                    if let Ok(mut st) = state.lock() {
                        st.resolve_dns = !st.resolve_dns;
                    }
                }
                KeyCode::Char('b') | KeyCode::Char('B') => {
                    if let Ok(mut st) = state.lock() {
                        st.show_ips = !st.show_ips;
                    }
                }
                KeyCode::Char('z') | KeyCode::Char('Z') => {
                    if let Ok(mut st) = state.lock() {
                        st.show_asn = !st.show_asn;
                    }
                }
                KeyCode::Char('p') | KeyCode::Char('P') | KeyCode::Char(' ') => {
                    if let Ok(mut st) = state.lock() {
                        st.paused = !st.paused;
                    }
                }
                KeyCode::Char('o') | KeyCode::Char('O') => {
                    let current: String = state
                        .lock()
                        .map(|st| st.fields.iter().map(|f| f.key_char()).collect())
                        .unwrap_or_default();
                    *screen = Screen::OrderFields { input: current };
                }
                KeyCode::Down | KeyCode::Char('j') => {
                    *scroll_offset = scroll_offset.saturating_add(1);
                }
                KeyCode::Up | KeyCode::Char('k') => {
                    *scroll_offset = scroll_offset.saturating_sub(1);
                }
                _ => {}
            }
            false
        }
    }
}

fn format_hop_host(
    ip: std::net::IpAddr,
    st: &MtrState,
    dns: &DnsCache,
    asn: &AsnCache,
) -> String {
    let host = dns.display_host_formatted(ip, st.resolve_dns, st.show_ips);
    if st.show_asn {
        format!("{:<9} {}", asn.lookup(ip), host)
    } else {
        host
    }
}

fn draw_frame(
    stdout: &mut io::Stdout,
    state: &Arc<Mutex<MtrState>>,
    dns: &DnsCache,
    asn: &AsnCache,
    mode: DisplayMode,
    screen: &Screen,
    scroll_offset: usize,
) -> io::Result<()> {
    let (cols, rows) = terminal::size()?;
    let width = cols as usize;
    let height = rows as usize;

    stdout.queue(MoveTo(0, 0))?;

    let st = state.lock().unwrap();

    // Row 0: Centered title
    let title = format!("My traceroute  [v{}]", VERSION);
    let pad = width.saturating_sub(title.len()) / 2;
    stdout.queue(SetAttribute(Attribute::Bold))?;
    write!(stdout, "{}{}", " ".repeat(pad), truncate(&title, width))?;
    stdout.queue(SetAttribute(Attribute::Reset))?;
    stdout.queue(Clear(ClearType::UntilNewLine))?;

    // Row 1: Source (IP) -> Target   Timestamp
    stdout.queue(MoveTo(0, 1))?;
    let ts = Local::now().format("%Y-%m-%dT%H:%M:%S%z").to_string();
    let paused_tag = if st.paused { " [PAUSED]" } else { "" };
    let backend_tag = if st.backend_name.starts_with("tcp") {
        format!(" [{}]", st.backend_name)
    } else {
        String::new()
    };
    let left_info = format!(
        "{} ({}) -> {}{}{}",
        st.local_host, st.local_ip, st.target_host, backend_tag, paused_tag
    );
    let right_len = ts.len();
    if width > right_len + 2 {
        let max_left = width - right_len - 1;
        let left_trunc = truncate(&left_info, max_left);
        let gap = width.saturating_sub(left_trunc.len() + right_len);
        write!(stdout, "{}{}{}", left_trunc, " ".repeat(gap), ts)?;
    } else {
        write!(stdout, "{}", truncate(&left_info, width))?;
    }
    stdout.queue(Clear(ClearType::UntilNewLine))?;

    // Row 2: Keys bar
    stdout.queue(MoveTo(0, 2))?;
    let keys_line =
        "Keys:  Help   Display mode   Restart statistics   Order of fields   quit";
    write!(stdout, "{}", truncate(keys_line, width))?;
    stdout.queue(Clear(ClearType::UntilNewLine))?;

    stdout.queue(MoveTo(0, 3))?;
    stdout.queue(Clear(ClearType::UntilNewLine))?;

    match screen {
        Screen::Help => {
            draw_help(stdout, &st, width, height)?;
            stdout.flush()?;
            return Ok(());
        }
        Screen::OrderFields { input } => {
            draw_order_fields(stdout, input, width, height)?;
            stdout.flush()?;
            return Ok(());
        }
        Screen::Main => {}
    }

    match mode {
        DisplayMode::Numeric => {
            draw_numeric_table(stdout, &st, dns, asn, width, height, scroll_offset)?;
        }
        DisplayMode::History => {
            draw_history_table(stdout, &st, dns, asn, width, height, scroll_offset)?;
        }
        DisplayMode::Bar => {
            draw_bar_table(stdout, &st, dns, asn, width, height, scroll_offset)?;
        }
    }

    stdout.flush()?;
    Ok(())
}

fn draw_numeric_table(
    stdout: &mut io::Stdout,
    st: &MtrState,
    dns: &DnsCache,
    asn: &AsnCache,
    width: usize,
    height: usize,
    scroll_offset: usize,
) -> io::Result<()> {
    // Compute total width of stat columns
    let stats_width: usize = st.fields.iter().map(|f| f.width() + 1).sum();
    let host_col_width = width.saturating_sub(stats_width + 1).max(16);

    // Row 3: Group headers ("Packets" and "Pings")
    stdout.queue(MoveTo(0, 3))?;
    let mut group_line = " ".repeat(host_col_width);
    let mut pkt_start: Option<usize> = None;
    let mut ping_start: Option<usize> = None;
    let mut cursor = host_col_width;
    for f in &st.fields {
        if f.is_packet_group() {
            if pkt_start.is_none() {
                pkt_start = Some(cursor);
            }
        } else if ping_start.is_none() {
            ping_start = Some(cursor);
        }
        cursor += f.width() + 1;
    }
    let mut header_chars: Vec<char> = vec![' '; width];
    if let Some(pos) = pkt_start {
        for (i, ch) in "Packets".chars().enumerate() {
            if pos + 2 + i < width {
                header_chars[pos + 2 + i] = ch;
            }
        }
    }
    if let Some(pos) = ping_start {
        for (i, ch) in "Pings".chars().enumerate() {
            if pos + 2 + i < width {
                header_chars[pos + 2 + i] = ch;
            }
        }
    }
    group_line.clear();
    group_line.extend(header_chars);
    stdout.queue(SetAttribute(Attribute::Bold))?;
    write!(stdout, "{}", truncate(&group_line, width))?;
    stdout.queue(SetAttribute(Attribute::Reset))?;
    stdout.queue(Clear(ClearType::UntilNewLine))?;

    // Row 4: Column headers
    stdout.queue(MoveTo(0, 4))?;
    stdout.queue(SetAttribute(Attribute::Bold))?;
    let mut col_line = format!(" {:<w$}", "Host", w = host_col_width.saturating_sub(1));
    for f in &st.fields {
        col_line.push(' ');
        col_line.push_str(&format!("{:>w$}", f.header(), w = f.width()));
    }
    write!(stdout, "{}", truncate(&col_line, width))?;
    stdout.queue(SetAttribute(Attribute::Reset))?;
    stdout.queue(Clear(ClearType::UntilNewLine))?;

    // Rows 5..: Hops
    let visible = st.visible_hops();
    let max_rows = height.saturating_sub(5);
    let start_idx = scroll_offset.min(visible.saturating_sub(1));
    let mut drawn = 0usize;

    for (row_offset, hop_idx) in (start_idx..visible).take(max_rows).enumerate() {
        let hop = &st.hops[hop_idx];
        stdout.queue(MoveTo(0, (5 + row_offset) as u16))?;

        let prefix = format!("{:>2}. ", hop.ttl);
        let max_host_name = host_col_width.saturating_sub(prefix.len() + 1);
        let host_text = match hop.addr {
            Some(ip) => format_hop_host(ip, st, dns, asn),
            None => "(waiting for reply)".to_string(),
        };
        let host_display = truncate(&host_text, max_host_name);
        let left = format!("{}{:<w$}", prefix, host_display, w = max_host_name);

        if hop.addr.is_none() {
            stdout.queue(SetForegroundColor(Color::DarkGrey))?;
            write!(stdout, "{}", truncate(&left, width))?;
            stdout.queue(ResetColor)?;
        } else {
            let mut line = left;
            for f in &st.fields {
                line.push(' ');
                line.push_str(&f.format_value(hop));
            }
            if hop.loss_pct() >= 50.0 && hop.sent > 0 {
                stdout.queue(SetForegroundColor(Color::Red))?;
                write!(stdout, "{}", truncate(&line, width))?;
                stdout.queue(ResetColor)?;
            } else if hop.loss_pct() > 0.0 {
                stdout.queue(SetForegroundColor(Color::Yellow))?;
                write!(stdout, "{}", truncate(&line, width))?;
                stdout.queue(ResetColor)?;
            } else {
                write!(stdout, "{}", truncate(&line, width))?;
            }
        }
        stdout.queue(Clear(ClearType::UntilNewLine))?;
        drawn += 1;
    }

    if 5 + drawn < height {
        stdout.queue(MoveTo(0, (5 + drawn) as u16))?;
        stdout.queue(Clear(ClearType::FromCursorDown))?;
    }

    Ok(())
}

fn draw_history_table(
    stdout: &mut io::Stdout,
    st: &MtrState,
    dns: &DnsCache,
    asn: &AsnCache,
    width: usize,
    height: usize,
    scroll_offset: usize,
) -> io::Result<()> {
    let host_col_width = (width / 3).clamp(24, 44);
    let hist_width = width.saturating_sub(host_col_width + 2);

    stdout.queue(MoveTo(0, 4))?;
    stdout.queue(SetAttribute(Attribute::Bold))?;
    let header = format!(
        " {:<w$} Last {} pings",
        "Host",
        hist_width,
        w = host_col_width.saturating_sub(1)
    );
    write!(stdout, "{}", truncate(&header, width))?;
    stdout.queue(SetAttribute(Attribute::Reset))?;
    stdout.queue(Clear(ClearType::UntilNewLine))?;

    let visible = st.visible_hops();
    let max_rows = height.saturating_sub(7);
    let start_idx = scroll_offset.min(visible.saturating_sub(1));
    let mut drawn = 0usize;

    for (row_offset, hop_idx) in (start_idx..visible).take(max_rows).enumerate() {
        let hop = &st.hops[hop_idx];
        stdout.queue(MoveTo(0, (5 + row_offset) as u16))?;

        let prefix = format!("{:>2}. ", hop.ttl);
        let max_name = host_col_width.saturating_sub(prefix.len() + 1);
        let host_text = match hop.addr {
            Some(ip) => format_hop_host(ip, st, dns, asn),
            None => "(waiting for reply)".to_string(),
        };
        write!(
            stdout,
            "{}{:<w$} ",
            prefix,
            truncate(&host_text, max_name),
            w = max_name
        )?;

        let take_n = hop.history.len().min(hist_width);
        let skip_n = hop.history.len().saturating_sub(take_n);
        for item in hop.history.iter().skip(skip_n) {
            let (ch, color) = match item {
                None => ('?', Color::Red),
                Some(ms) if *ms < 5.0 => ('.', Color::Green),
                Some(ms) if *ms < 20.0 => (':', Color::Green),
                Some(ms) if *ms < 50.0 => ('>', Color::Cyan),
                Some(ms) if *ms < 100.0 => ('a', Color::Yellow),
                Some(ms) if *ms < 250.0 => ('b', Color::Yellow),
                Some(_) => ('c', Color::Red),
            };
            stdout.queue(SetForegroundColor(color))?;
            write!(stdout, "{}", ch)?;
            stdout.queue(ResetColor)?;
        }
        stdout.queue(Clear(ClearType::UntilNewLine))?;
        drawn += 1;
    }

    let end_clear = if height >= 7 { height - 1 } else { height };
    for r in (5 + drawn)..end_clear {
        stdout.queue(MoveTo(0, r as u16))?;
        stdout.queue(Clear(ClearType::UntilNewLine))?;
    }

    if height >= 7 {
        stdout.queue(MoveTo(0, (height - 1) as u16))?;
        let legend =
            "Scale:  .:<5ms  ::<20ms  >:<50ms  a:<100ms  b:<250ms  c:>=250ms  ?:lost";
        write!(stdout, "{}", truncate(legend, width))?;
        stdout.queue(Clear(ClearType::UntilNewLine))?;
    }

    Ok(())
}

fn draw_bar_table(
    stdout: &mut io::Stdout,
    st: &MtrState,
    dns: &DnsCache,
    asn: &AsnCache,
    width: usize,
    height: usize,
    scroll_offset: usize,
) -> io::Result<()> {
    let host_col_width = (width / 3).clamp(24, 42);
    let info_width = 16usize; // " 100.0% 999.9ms "
    let bar_width = width.saturating_sub(host_col_width + info_width + 2).max(10);

    stdout.queue(MoveTo(0, 4))?;
    stdout.queue(SetAttribute(Attribute::Bold))?;
    let header = format!(
        " {:<w$} {:>6} {:>7}  Latency Bar (Avg)",
        "Host",
        "Loss%",
        "Avg",
        w = host_col_width.saturating_sub(1)
    );
    write!(stdout, "{}", truncate(&header, width))?;
    stdout.queue(SetAttribute(Attribute::Reset))?;
    stdout.queue(Clear(ClearType::UntilNewLine))?;

    let visible = st.visible_hops();
    let max_avg = st.hops[..visible]
        .iter()
        .filter_map(|h| h.avg_ms())
        .fold(10.0_f64, f64::max);

    let max_rows = height.saturating_sub(6);
    let start_idx = scroll_offset.min(visible.saturating_sub(1));
    let mut drawn = 0usize;

    for (row_offset, hop_idx) in (start_idx..visible).take(max_rows).enumerate() {
        let hop = &st.hops[hop_idx];
        stdout.queue(MoveTo(0, (5 + row_offset) as u16))?;

        let prefix = format!("{:>2}. ", hop.ttl);
        let max_name = host_col_width.saturating_sub(prefix.len() + 1);
        let host_text = match hop.addr {
            Some(ip) => format_hop_host(ip, st, dns, asn),
            None => "(waiting for reply)".to_string(),
        };

        if hop.addr.is_none() {
            stdout.queue(SetForegroundColor(Color::DarkGrey))?;
            write!(stdout, "{}{}", prefix, truncate(&host_text, max_name))?;
            stdout.queue(ResetColor)?;
            stdout.queue(Clear(ClearType::UntilNewLine))?;
            drawn += 1;
            continue;
        }

        let avg = hop.avg_ms().unwrap_or(0.0);
        let filled = ((avg / max_avg) * bar_width as f64).round() as usize;
        let filled = filled.min(bar_width);

        write!(
            stdout,
            "{}{:<w$} {:>5.1}% {:>6.1}ms ",
            prefix,
            truncate(&host_text, max_name),
            hop.loss_pct(),
            avg,
            w = max_name
        )?;

        let color = if avg < 30.0 {
            Color::Green
        } else if avg < 100.0 {
            Color::Yellow
        } else {
            Color::Red
        };
        stdout.queue(SetForegroundColor(color))?;
        write!(stdout, "{}", "█".repeat(filled))?;
        stdout.queue(ResetColor)?;
        stdout.queue(Clear(ClearType::UntilNewLine))?;
        drawn += 1;
    }

    if 5 + drawn < height {
        stdout.queue(MoveTo(0, (5 + drawn) as u16))?;
        stdout.queue(Clear(ClearType::FromCursorDown))?;
    }

    Ok(())
}

fn draw_help(stdout: &mut io::Stdout, st: &MtrState, width: usize, height: usize) -> io::Result<()> {
    let lines = [
        "",
        "  Command Reference:",
        "    h / ?      Show this help screen",
        "    d          Cycle display mode (Numeric / History / Latency Bar)",
        "    r          Restart statistics",
        "    n          Toggle DNS hostname resolution",
        "    b          Toggle showing both hostname and IP address",
        "    z          Toggle ASN (Autonomous System Number) lookup",
        "    p / Space  Pause / Resume probing",
        "    o          Change displayed fields & order",
        "    j / k      Scroll down / up (or Up/Down arrows)",
        "    q / Esc    Quit",
        "",
        &format!("  Active Backend : {}", st.backend_name),
        &format!("  Target IP      : {}", st.target_ip),
        &format!("  DNS Resolution : {}", if st.resolve_dns { "ON" } else { "OFF" }),
        &format!("  Show IPs (-b)  : {}", if st.show_ips { "ON" } else { "OFF" }),
        &format!("  ASN Lookup (-z): {}", if st.show_asn { "ON" } else { "OFF" }),
        "",
        "  Press any key to return...",
    ];
    let mut drawn = 0usize;
    for (i, line) in lines.iter().enumerate() {
        if 4 + i >= height {
            break;
        }
        stdout.queue(MoveTo(0, (4 + i) as u16))?;
        write!(stdout, "{}", truncate(line, width))?;
        stdout.queue(Clear(ClearType::UntilNewLine))?;
        drawn += 1;
    }
    if 4 + drawn < height {
        stdout.queue(MoveTo(0, (4 + drawn) as u16))?;
        stdout.queue(Clear(ClearType::FromCursorDown))?;
    }
    Ok(())
}

fn draw_order_fields(
    stdout: &mut io::Stdout,
    input: &str,
    width: usize,
    height: usize,
) -> io::Result<()> {
    stdout.queue(MoveTo(0, 4))?;
    stdout.queue(SetAttribute(Attribute::Bold))?;
    write!(
        stdout,
        "{}",
        truncate("  Change Order of Fields (type letters, Enter to apply, Esc to cancel):", width)
    )?;
    stdout.queue(SetAttribute(Attribute::Reset))?;
    stdout.queue(Clear(ClearType::UntilNewLine))?;

    if height > 5 {
        stdout.queue(MoveTo(0, 5))?;
        stdout.queue(Clear(ClearType::UntilNewLine))?;
    }
    if height > 6 {
        stdout.queue(MoveTo(0, 6))?;
        write!(stdout, "  Fields: {}_", input)?;
        stdout.queue(Clear(ClearType::UntilNewLine))?;
    }
    if height > 7 {
        stdout.queue(MoveTo(0, 7))?;
        stdout.queue(Clear(ClearType::UntilNewLine))?;
    }

    let mut last_row = 8usize;
    for (i, f) in Field::ALL.iter().enumerate() {
        let r = 8 + i;
        if r >= height {
            break;
        }
        stdout.queue(MoveTo(0, r as u16))?;
        let line = format!("    {} : {:<6} - {}", f.key_char(), f.header(), f.description());
        write!(stdout, "{}", truncate(&line, width))?;
        stdout.queue(Clear(ClearType::UntilNewLine))?;
        last_row = r + 1;
    }
    if last_row < height {
        stdout.queue(MoveTo(0, last_row as u16))?;
        stdout.queue(Clear(ClearType::FromCursorDown))?;
    }
    Ok(())
}

fn truncate(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s.to_string()
    } else {
        s.chars().take(max_chars).collect()
    }
}

/// Non-interactive report output (`-r` / `--report` and `-w` / `--report-wide`)
pub fn print_report(state: &MtrState, dns: &DnsCache, asn: &AsnCache, wide: bool) {
    let ts = Local::now().format("%Y-%m-%dT%H:%M:%S%z").to_string();
    println!("Start: {}", ts);

    let visible = state.visible_hops();
    let host_names: Vec<String> = (0..visible)
        .map(|i| match state.hops[i].addr {
            Some(ip) => format_hop_host(ip, state, dns, asn),
            None => "???".to_string(),
        })
        .collect();

    let host_width = if wide {
        host_names
            .iter()
            .map(|h| h.len())
            .max()
            .unwrap_or(20)
            .max(state.local_host.len())
            + 5
    } else if state.show_asn || state.show_ips {
        48
    } else {
        36
    };

    print!("HOST: {:<w$}", truncate(&state.local_host, host_width), w = host_width);
    for f in &state.fields {
        print!(" {:>w$}", f.header(), w = f.width());
    }
    println!();

    let name_col_width = host_width.saturating_sub(3);
    for (i, name) in host_names.iter().enumerate() {
        let hop = &state.hops[i];
        let display = if wide {
            name.clone()
        } else {
            truncate(name, name_col_width)
        };
        print!("  {:>2}.|-- {:<w$}", hop.ttl, display, w = name_col_width);
        for f in &state.fields {
            print!(" {}", f.format_value(hop));
        }
        println!();
    }
}
