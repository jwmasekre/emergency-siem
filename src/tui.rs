//! Terminal UI. Queries run in the background; a newer one cancels and replaces the older.

use crate::engine::{Engine, Filter, Histogram, Table, cell};
use crate::export::{printable, thousands};
use crate::detect::{self, Report};
use crate::ioc;
use crate::sigma::{Level, Rules};
use crate::{query, timeparse};
use anyhow::Result;
use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Clear, List, ListItem, ListState, Paragraph, Sparkline, Wrap};
use serde_json::{Map, Value};
use std::sync::{Arc, mpsc};
use std::time::Duration;
use tokio::task::JoinHandle;

type Row = Map<String, Value>;

enum Update {
    Rows(u64, Result<Vec<Row>>),
    Hist(u64, Result<Histogram>),
    Fields(u64, Result<Vec<(String, u64)>>),
    Top(u64, String, Result<Table>),
    Detect(u64, Result<Report>),
    Iocs(u64, Result<ioc::Report>),
}

/// Overlays, innermost last.
enum Popup {
    Detail(Vec<(String, String)>, ListState),
    Fields(Option<Vec<(String, u64)>>, ListState),
    Values(String, Option<Table>, ListState),
    /// Results of the detection rules.
    Detect(Option<Report>, ListState),
    /// Which indicators were found.
    Iocs(Option<ioc::Report>, ListState),
    Help(u16),
}

#[derive(PartialEq, Clone, Copy)]
enum Focus {
    Results,
    Query,
    From,
    To,
}

struct App {
    engine: Arc<Engine>,
    rules: Arc<Rules>,
    /// Showing only what this detection rule matches: its title, and SQL.
    rule: Option<(String, String)>,
    /// Key of the loaded indicators, if any.
    iocs: Option<String>,
    /// Showing only events with one of them: what it is, and its key.
    ioc: Option<(String, String)>,
    tx: mpsc::Sender<Update>,
    rt: tokio::runtime::Handle,
    /// Query, from, to
    inputs: [String; 3],
    cursor: usize,
    focus: Focus,
    filter: Filter,
    oldest: bool,
    generation: u64,
    task: Option<JoinHandle<()>>,
    side: Option<JoinHandle<()>>,
    rows: Vec<Row>,
    more: bool,
    loading: bool,
    list: ListState,
    hist: Option<Histogram>,
    error: Option<String>,
    popups: Vec<Popup>,
}

const PAGE: usize = 200;

pub fn run(engine: Engine, rules: Rules, iocs: ioc::List) -> Result<()> {
    let iocs = if iocs.iocs.is_empty() { None } else { Some(ioc::register(iocs.into())?) };
    let (mut app, rx) = App::new(engine, rules, iocs);
    let mut term = ratatui::try_init()?; // also restores the terminal on panic
    let r = app.main_loop(&mut term, &rx);
    ratatui::restore();
    r
}

fn step(s: &mut ListState, len: usize, by: isize) {
    if len > 0 {
        let i = s.selected().unwrap_or(0).saturating_add_signed(by).min(len - 1);
        s.select(Some(i));
    }
}

fn movement(k: KeyCode) -> Option<isize> {
    Some(match k {
        KeyCode::Up | KeyCode::Char('k') => -1,
        KeyCode::Down | KeyCode::Char('j') => 1,
        KeyCode::PageUp => -20,
        KeyCode::PageDown => 20,
        KeyCode::Home => isize::MIN / 2,
        KeyCode::End => isize::MAX / 2,
        _ => return None,
    })
}

impl App {
    fn new(engine: Engine, rules: Rules, iocs: Option<String>) -> (Self, mpsc::Receiver<Update>) {
        let (tx, rx) = mpsc::channel();
        let mut app = App {
            engine: Arc::new(engine),
            rules: Arc::new(rules),
            rule: None,
            iocs,
            ioc: None,
            tx,
            rt: tokio::runtime::Handle::current(),
            inputs: Default::default(),
            cursor: 0,
            focus: Focus::Results,
            filter: Filter::default(),
            oldest: false,
            generation: 0,
            task: None,
            side: None,
            rows: vec![],
            more: false,
            loading: false,
            list: ListState::default(),
            hist: None,
            error: None,
            popups: vec![],
        };
        app.search();
        (app, rx)
    }

    fn main_loop(&mut self, term: &mut ratatui::DefaultTerminal, rx: &mpsc::Receiver<Update>) -> Result<()> {
        loop {
            while let Ok(u) = rx.try_recv() {
                self.update(u);
            }
            term.draw(|f| self.draw(f))?;
            if event::poll(Duration::from_millis(100))? {
                if let Event::Key(k) = event::read()? {
                    if k.kind != KeyEventKind::Release && !self.key(k) {
                        return Ok(());
                    }
                }
            }
        }
    }

    fn search(&mut self) {
        let [q, from, to] = &self.inputs;
        let f = match Filter::new(q, Some(from), Some(to)).and_then(|mut f| {
            f.rule = self.rule.as_ref().map(|r| r.1.clone());
            f.ioc = self.ioc.as_ref().map(|r| r.1.clone());
            self.engine.refresh()?;
            self.engine.condition(&f).map(|_| f)
        }) {
            Ok(f) => f,
            Err(e) => {
                self.error = Some(e.to_string());
                return;
            }
        };
        self.filter = f.clone();
        self.generation += 1;
        self.rows.clear();
        self.list = ListState::default();
        self.hist = None;
        self.error = None;
        self.loading = true;
        let (e, tx, id, oldest) = (self.engine.clone(), self.tx.clone(), self.generation, self.oldest);
        self.replace_task(async move {
            let _ = tx.send(Update::Rows(id, e.search(&f, &[], PAGE, 0, oldest).await));
            let _ = tx.send(Update::Hist(id, e.histogram(&f, 200).await));
        });
    }

    fn replace_task(&mut self, f: impl Future<Output = ()> + Send + 'static) {
        if let Some(t) = self.task.replace(self.rt.spawn(f)) {
            t.abort();
        }
    }

    fn load_more(&mut self) {
        // wait for the histogram, which shares the task slot
        if !self.more || self.loading || self.hist.is_none() {
            return;
        }
        self.loading = true;
        let (e, tx, id, oldest, f, n) =
            (self.engine.clone(), self.tx.clone(), self.generation, self.oldest, self.filter.clone(), self.rows.len());
        self.replace_task(async move {
            let _ = tx.send(Update::Rows(id, e.search(&f, &[], PAGE, n, oldest).await));
        });
    }

    fn side_task(&mut self, f: impl Future<Output = ()> + Send + 'static) {
        if let Some(t) = self.side.replace(self.rt.spawn(f)) {
            t.abort();
        }
    }

    fn open_fields(&mut self) {
        self.popups.push(Popup::Fields(None, ListState::default().with_selected(Some(0))));
        let (e, tx, id, f) = (self.engine.clone(), self.tx.clone(), self.generation, self.filter.clone());
        self.side_task(async move {
            let _ = tx.send(Update::Fields(id, e.fields(&f).await));
        });
    }

    fn open_values(&mut self, field: String) {
        self.popups.push(Popup::Values(field.clone(), None, ListState::default().with_selected(Some(0))));
        let (e, tx, id, f) = (self.engine.clone(), self.tx.clone(), self.generation, self.filter.clone());
        self.side_task(async move {
            let r = e.top(&f, &[field.clone()], 200).await;
            let _ = tx.send(Update::Top(id, field, r));
        });
    }

    fn open_detections(&mut self) {
        if self.rules.rules.is_empty() {
            self.error = Some("no detection rules loaded; start with: tui CASE --sigma RULES".into());
            return;
        }
        self.popups.push(Popup::Detect(None, ListState::default().with_selected(Some(0))));
        // over what's being searched for, but not limited to the rule being shown
        let f = Filter { rule: None, ..self.filter.clone() };
        let (e, tx, id, rules) = (self.engine.clone(), self.tx.clone(), self.generation, self.rules.clone());
        self.side_task(async move {
            let _ = tx.send(Update::Detect(id, detect::run(&e, &rules, &f, None, |_, _| {}).await));
        });
    }

    fn open_iocs(&mut self) {
        let Some(key) = self.iocs.clone() else {
            self.error = Some("no indicators loaded; start with: tui CASE --ioc LIST".into());
            return;
        };
        self.popups.push(Popup::Iocs(None, ListState::default().with_selected(Some(0))));
        let f = Filter { ioc: None, ..self.filter.clone() };
        let (e, tx, id) = (self.engine.clone(), self.tx.clone(), self.generation);
        self.side_task(async move {
            let _ = tx.send(Update::Iocs(id, ioc::run(&e, &key, &f).await));
        });
    }

    fn update(&mut self, u: Update) {
        let id = match &u {
            Update::Rows(i, _) | Update::Hist(i, _) | Update::Fields(i, _) | Update::Top(i, _, _) | Update::Detect(i, _) | Update::Iocs(i, _) => *i,
        };
        if id != self.generation {
            return;
        }
        let error = match u {
            Update::Rows(_, r) => {
                self.loading = false;
                r.map(|r| {
                    self.more = r.len() == PAGE;
                    self.rows.extend(r);
                    if self.list.selected().is_none() && !self.rows.is_empty() {
                        self.list.select(Some(0));
                    }
                })
                .err()
            }
            Update::Hist(_, r) => r.map(|h| self.hist = Some(h)).err(),
            Update::Fields(_, r) => r
                .map(|r| {
                    if let Some(Popup::Fields(slot, _)) = self.popups.last_mut() {
                        let std = ["_host", "_app", "_severity", "_facility", "_msg", "_rule", "_file"];
                        *slot = Some(std.iter().map(|s| (s.to_string(), 0)).chain(r).collect());
                    }
                })
                .err(),
            Update::Detect(_, r) => r
                .map(|r| {
                    if let Some(Popup::Detect(slot, _)) = self.popups.last_mut() {
                        *slot = Some(r);
                    }
                })
                .err(),
            Update::Iocs(_, r) => r
                .map(|r| {
                    if let Some(Popup::Iocs(slot, _)) = self.popups.last_mut() {
                        *slot = Some(r);
                    }
                })
                .err(),
            Update::Top(_, field, r) => r
                .map(|r| {
                    if let Some(Popup::Values(f, slot, _)) = self.popups.last_mut() {
                        if *f == field {
                            *slot = Some(r);
                        }
                    }
                })
                .err(),
        };
        if let Some(e) = error {
            self.error = Some(e.to_string());
        }
    }

    fn add_filter(&mut self, field: &str, value: &str, op: &str) {
        let q = self.inputs[0].trim();
        let q = if q.contains(" OR ") { format!("({q})") } else { q.to_string() };
        self.inputs[0] = format!("{q} {field}{op}{}", query::quote(value)).trim().to_string();
        self.popups.clear();
        self.search();
    }

    /// Returns false to quit.
    fn key(&mut self, k: KeyEvent) -> bool {
        if k.code == KeyCode::Char('c') && k.modifiers.contains(KeyModifiers::CONTROL) {
            return false;
        }
        if !self.popups.is_empty() {
            self.popup_key(k.code);
            return true;
        }
        if self.focus != Focus::Results {
            self.edit_key(k);
            return true;
        }
        if let Some(by) = movement(k.code) {
            step(&mut self.list, self.rows.len(), by);
            if self.list.selected().is_some_and(|i| i + 40 > self.rows.len()) {
                self.load_more();
            }
            return true;
        }
        match k.code {
            KeyCode::Char('q') => return false,
            KeyCode::Char('/') => self.edit(Focus::Query),
            KeyCode::Tab => self.edit(Focus::Query),
            KeyCode::Char('t') => self.edit(Focus::From),
            KeyCode::Char('f') => self.open_fields(),
            KeyCode::Char('d') => self.open_detections(),
            KeyCode::Char('i') => self.open_iocs(),
            KeyCode::Char('?') => self.popups.push(Popup::Help(0)),
            KeyCode::Char('r') => self.search(),
            KeyCode::Char('x') => {
                self.inputs = Default::default();
                self.rule = None;
                self.ioc = None;
                self.search();
            }
            KeyCode::Char('o') => {
                self.oldest = !self.oldest;
                self.search();
            }
            KeyCode::Enter => {
                if let Some(r) = self.list.selected().and_then(|i| self.rows.get(i)) {
                    let fields = r.iter().map(|(k, v)| (k.clone(), cell(v))).collect();
                    self.popups.push(Popup::Detail(fields, ListState::default().with_selected(Some(0))));
                }
            }
            _ => {}
        }
        true
    }

    fn edit(&mut self, f: Focus) {
        self.focus = f;
        self.cursor = self.input().chars().count();
    }

    fn input(&mut self) -> &mut String {
        let i = match self.focus {
            Focus::From => 1,
            Focus::To => 2,
            _ => 0,
        };
        &mut self.inputs[i]
    }

    fn edit_key(&mut self, k: KeyEvent) {
        let cur = self.cursor;
        let at = |s: &str, n: usize| s.char_indices().nth(n).map_or(s.len(), |(i, _)| i);
        match k.code {
            KeyCode::Enter => {
                self.focus = Focus::Results;
                self.search();
            }
            KeyCode::Esc => self.focus = Focus::Results,
            KeyCode::Tab => self.edit(match self.focus {
                Focus::Query => Focus::From,
                Focus::From => Focus::To,
                _ => Focus::Query,
            }),
            KeyCode::Left => self.cursor = cur.saturating_sub(1),
            KeyCode::Right => self.cursor = (cur + 1).min(self.input().chars().count()),
            KeyCode::Home => self.cursor = 0,
            KeyCode::End => self.cursor = self.input().chars().count(),
            KeyCode::Backspace if cur > 0 => {
                let s = self.input();
                s.remove(at(s, cur - 1));
                self.cursor -= 1;
            }
            KeyCode::Delete => {
                let s = self.input();
                let i = at(s, cur);
                if i < s.len() {
                    s.remove(i);
                }
            }
            KeyCode::Char('u') if k.modifiers == KeyModifiers::CONTROL => {
                self.input().clear();
                self.cursor = 0;
            }
            // AltGr arrives as Ctrl+Alt, and types real characters
            KeyCode::Char(c) if k.modifiers != KeyModifiers::CONTROL => {
                let s = self.input();
                s.insert(at(s, cur), c);
                self.cursor += 1;
            }
            _ => {}
        }
    }

    fn popup_key(&mut self, k: KeyCode) {
        if matches!(k, KeyCode::Esc | KeyCode::Char('q')) {
            self.popups.pop();
            return;
        }
        let Some(p) = self.popups.last_mut() else { return };
        if let Some(by) = movement(k) {
            match p {
                Popup::Detail(v, s) => step(s, v.len(), by),
                Popup::Fields(v, s) => step(s, v.as_ref().map_or(0, Vec::len), by),
                Popup::Values(_, v, s) => step(s, v.as_ref().map_or(0, |t| t.rows.len()), by),
                Popup::Detect(v, s) => step(s, v.as_ref().map_or(0, |r| r.hits.len()), by),
                Popup::Iocs(v, s) => step(s, v.as_ref().map_or(0, |r| r.hits.len()), by),
                Popup::Help(n) => *n = n.saturating_add_signed(by.clamp(-20, 20) as i16).min(40),
            }
            return;
        }
        if let Popup::Detect(r, s) = p {
            let hit = r.as_ref().and_then(|r| r.hits.get(s.selected()?));
            if let (KeyCode::Enter, Some(h)) = (k, hit) {
                match detect::events_of(&self.rules, h.rule, &self.engine.snapshot().columns) {
                    Ok(sql) => {
                        self.rule = Some((h.title.clone(), sql));
                        self.popups.clear();
                        self.search();
                    }
                    Err(e) => self.error = Some(e.to_string()),
                }
            }
            return;
        }
        if let Popup::Iocs(r, s) = p {
            let hit = r.as_ref().and_then(|r| r.hits.get(s.selected()?));
            if let (KeyCode::Enter, Some(h)) = (k, hit) {
                let label = if h.label.is_empty() { String::new() } else { format!(" ({})", h.label) };
                self.ioc = Some((format!("{}{label}", h.name), h.key.clone()));
                self.popups.clear();
                self.search();
            }
            return;
        }
        // what's under the cursor: a field, maybe with a value
        let (field, value) = match p {
            Popup::Detail(v, s) => match s.selected().and_then(|i| v.get(i)) {
                Some((f, v)) => (f.clone(), Some(v.clone())),
                None => return,
            },
            Popup::Fields(Some(v), s) => match s.selected().and_then(|i| v.get(i)) {
                Some((f, _)) => (f.clone(), None),
                None => return,
            },
            Popup::Values(f, Some(t), s) => match s.selected().and_then(|i| t.rows.get(i)) {
                Some(r) => (f.clone(), Some(cell(&r[0]))),
                None => return,
            },
            _ => return,
        };
        // worked out for this search, not a field of the case
        if matches!(field.as_str(), "_ioc" | "_ioc_found") {
            return;
        }
        match (k, value) {
            (KeyCode::Char('+' | '='), Some(v)) => self.add_filter(&field, &v, "="),
            (KeyCode::Char('-'), Some(v)) => self.add_filter(&field, &v, "!="),
            (KeyCode::Enter, None) => self.open_values(field),
            (KeyCode::Char('t'), _) if !matches!(self.popups.last(), Some(Popup::Values(..))) => self.open_values(field),
            _ => {}
        }
    }

    // ---------------------------------------------------------------- drawing

    fn draw(&mut self, f: &mut Frame) {
        let dim = Style::new().fg(Color::DarkGray);
        let [top, hist, body, status, keys] = Layout::vertical([
            Constraint::Length(3),
            Constraint::Length(5),
            Constraint::Min(3),
            Constraint::Length(1),
            Constraint::Length(1),
        ])
        .areas(f.area());

        let boxes: [Rect; 3] =
            Layout::horizontal([Constraint::Min(20), Constraint::Length(23), Constraint::Length(23)]).areas(top);
        for (i, (name, focus)) in
            [(" Search ", Focus::Query), (" From (UTC) ", Focus::From), (" To (UTC) ", Focus::To)].into_iter().enumerate()
        {
            let on = self.focus == focus;
            let inner = boxes[i].width.saturating_sub(3) as usize;
            let skip = if on { self.cursor.saturating_sub(inner) } else { 0 };
            let text: String = self.inputs[i].chars().skip(skip).collect();
            let border = if on { Style::new().fg(Color::Cyan) } else { dim };
            f.render_widget(Paragraph::new(text).block(Block::bordered().title(name).border_style(border)), boxes[i]);
            if on {
                f.set_cursor_position((boxes[i].x + 1 + (self.cursor - skip) as u16, boxes[i].y + 1));
            }
        }

        let title = match &self.hist {
            Some(h) => format!(
                " {} events{}  {} to {} ",
                thousands(h.total),
                if h.undated > 0 { format!(" ({} undated)", thousands(h.undated)) } else { String::new() },
                timeparse::display(h.start),
                timeparse::display(h.start + h.bucket_us * h.counts.len() as i64)
            ),
            None => " counting… ".into(),
        };
        let block = Block::bordered().title(title).border_style(dim);
        let width = block.inner(hist).width as usize;
        let data = self.hist.as_ref().map(|h| fit(&h.counts, width)).unwrap_or_default();
        f.render_widget(Sparkline::default().data(&data).style(Style::new().fg(Color::Blue)).block(block), hist);

        let items: Vec<ListItem> = self
            .rows
            .iter()
            .map(|r| {
                let get = |k: &str| r.get(k).map(cell).unwrap_or_default();
                let time: String = get("_time").chars().take(19).collect();
                let bad = r.get("_level").and_then(Value::as_i64).is_some_and(|l| l <= 3);
                let sev = if bad { Style::new().fg(Color::Red) } else { Style::new().fg(Color::Gray) };
                let msg = Some(get("_msg")).filter(|m| !m.is_empty()).unwrap_or_else(|| get("_raw"));
                ListItem::new(Line::from(vec![
                    Span::styled(format!("{time:<20}"), dim),
                    Span::styled(format!("{:<8}", get("_severity")), sev),
                    Span::styled(format!("{:<18}", short(&get("_host"), 17)), Style::new().fg(Color::Cyan)),
                    Span::styled(format!("{:<13}", short(&get("_app"), 12)), Style::new().fg(Color::Gray)),
                    Span::raw(short(&msg, 1000)),
                ]))
            })
            .collect();
        let empty = items.is_empty() && !self.loading;
        let mut block = Block::bordered().border_style(dim).title(if self.oldest { " oldest first " } else { " newest first " });
        if let Some((title, _)) = &self.rule {
            block = block.title(Span::styled(format!(" detected: {} (x to clear) ", short(title, 80)), Style::new().fg(Color::Yellow)));
        }
        if let Some((title, _)) = &self.ioc {
            block = block.title(Span::styled(format!(" with {} (x to clear) ", short(title, 80)), Style::new().fg(Color::Yellow)));
        }
        if empty {
            f.render_widget(Paragraph::new("No events match.").block(block), body);
        } else {
            f.render_stateful_widget(List::new(items).block(block).highlight_style(selected()), body, &mut self.list);
        }

        let line = match &self.error {
            Some(e) => Line::styled(printable(e), Style::new().fg(Color::Red)),
            None if self.loading => Line::raw("searching…"),
            None => Line::styled(
                format!("{} loaded{}", self.rows.len(), if self.more { ", scroll for more" } else { "" }),
                dim,
            ),
        };
        f.render_widget(line, status);
        let hint = match self.popups.last() {
            Some(Popup::Detail(..)) => "+ only this value   - exclude it   t top values   Esc back",
            Some(Popup::Fields(..)) => "Enter top values   Esc back",
            Some(Popup::Values(..)) => "+ only this value   - exclude it   Esc back",
            Some(Popup::Detect(..) | Popup::Iocs(..)) => "Enter show its events   Esc back",
            Some(Popup::Help(_)) => "Esc back",
            None if self.focus != Focus::Results => "Enter search   Tab next box   Ctrl+U clear   Esc cancel",
            None => "/ search   t time   f fields   d detections   i indicators   Enter details   o order   x reset   r refresh   ? help   q quit",
        };
        f.render_widget(Line::styled(hint, dim), keys);

        let area = f.area();
        let Some(p) = self.popups.last_mut() else { return };
        let r = Rect {
            x: area.width / 12,
            y: 2,
            width: area.width - area.width / 6,
            height: area.height.saturating_sub(5),
        };
        f.render_widget(Clear, r);
        let block = |t: String| Block::bordered().title(t).border_style(Style::new().fg(Color::Cyan));
        let wide = r.width.saturating_sub(4) as usize;
        match p {
            Popup::Help(scroll) => {
                f.render_widget(Paragraph::new(query::HELP).scroll((*scroll, 0)).block(block(" Help ".into())), r)
            }
            Popup::Detail(v, s) => {
                // the selected value is shown in full underneath, wrapped
                let [list, full] = Layout::vertical([Constraint::Min(5), Constraint::Percentage(35)]).areas(r);
                let items = v.iter().map(|(k, v)| {
                    ListItem::new(Line::from(vec![
                        Span::styled(format!("{:<20} ", short(k, 20)), Style::new().fg(Color::Cyan)),
                        Span::raw(short(v, wide.saturating_sub(21))),
                    ]))
                });
                let sel = s.selected().and_then(|i| v.get(i)).cloned().unwrap_or_default();
                f.render_stateful_widget(List::new(items).block(block(" Event ".into())).highlight_style(selected()), list, s);
                f.render_widget(
                    Paragraph::new(printable(&sel.1)).wrap(Wrap { trim: false }).block(block(format!(" {} ", printable(&sel.0)))),
                    full,
                );
            }
            Popup::Detect(None, _) => {
                let t = format!("running {} rules…", thousands(self.rules.rules.len() as u64));
                f.render_widget(Paragraph::new(t).block(block(" Detections ".into())), r)
            }
            Popup::Detect(Some(d), s) => {
                let [list, full] = Layout::vertical([Constraint::Min(5), Constraint::Percentage(40)]).areas(r);
                let items = d.hits.iter().map(|h| {
                    let bad = h.level >= Some(Level::High);
                    ListItem::new(Line::from(vec![
                        Span::styled(format!("{:<14}", Level::name(h.level)), if bad { Style::new().fg(Color::Red) } else { Style::new() }),
                        Span::raw(format!("{:>13}  {}", thousands(h.count), short(&h.title, wide.saturating_sub(29)))),
                    ]))
                });
                let title = format!(" Detections: {} of {} rules found something ", d.hits.len(), thousands(d.ran as u64));
                f.render_stateful_widget(List::new(items).block(block(title)).highlight_style(selected()), list, s);
                let text = match s.selected().and_then(|i| d.hits.get(i)) {
                    Some(h) => {
                        let time = |t: &Option<String>| t.clone().unwrap_or_else(|| "undated".into());
                        let mut t = vec![format!("{} to {}", time(&h.first), time(&h.last))];
                        t.extend(h.groups.iter().map(|(g, n)| format!("  {g} ({n})")));
                        t.extend(h.notes.iter().map(|n| format!("Note: {n}")));
                        t.push(h.description.clone());
                        t.extend(h.false_positives.iter().map(|n| format!("False positives: {n}")));
                        t.push(h.file.clone());
                        t.iter().flat_map(|l| l.lines()).map(|l| Line::raw(printable(l))).collect()
                    }
                    None => vec![Line::raw(format!("Nothing found. {} rules can't apply to this case, {} couldn't be used.", d.not_applicable.len(), d.problems.len()))],
                };
                f.render_widget(Paragraph::new(text).wrap(Wrap { trim: false }).block(block(" Details ".into())), full);
            }
            Popup::Iocs(None, _) => f.render_widget(Paragraph::new("looking…").block(block(" Indicators ".into())), r),
            Popup::Iocs(Some(d), s) => {
                let day = |t: &Option<String>| t.as_ref().map_or("undated".into(), |t| t.chars().take(19).collect::<String>());
                let items = d.hits.iter().map(|h| {
                    ListItem::new(Line::from(vec![
                        Span::raw(format!("{:<40} {:>13}  ", short(&h.name, 40), thousands(h.count))),
                        Span::styled(format!("{:<20} {:<20} ", day(&h.first), day(&h.last)), dim),
                        Span::styled(short(&h.label, wide.saturating_sub(99).max(10)), Style::new().fg(Color::Yellow)),
                    ]))
                });
                let title = format!(" Indicators: {} of {} found, in {} events ", d.hits.len(), thousands((d.hits.len() + d.unseen.len()) as u64), thousands(d.events));
                f.render_stateful_widget(List::new(items).block(block(title)).highlight_style(selected()), r, s);
            }
            Popup::Fields(None, _) | Popup::Values(_, None, _) => {
                f.render_widget(Paragraph::new("counting…").block(block(" Fields ".into())), r)
            }
            Popup::Fields(Some(v), s) => {
                let items = v.iter().map(|(k, n)| {
                    let n = if *n == 0 { String::new() } else { thousands(*n) };
                    ListItem::new(format!("{:<40} {n:>15}", short(k, 40)))
                });
                f.render_stateful_widget(List::new(items).block(block(" Fields ".into())).highlight_style(selected()), r, s);
            }
            Popup::Values(name, Some(t), s) => {
                let items = t.rows.iter().map(|x| {
                    let n = thousands(x[1].as_u64().unwrap_or(0));
                    let w = wide.saturating_sub(18);
                    ListItem::new(format!("{n:>15}  {}", short(&cell(&x[0]), w)))
                });
                let title = format!(" {}: top values{} ", printable(name), if t.truncated { " (first 200)" } else { "" });
                f.render_stateful_widget(List::new(items).block(block(title)).highlight_style(selected()), r, s);
            }
        }
    }
}

fn selected() -> Style {
    Style::new().add_modifier(Modifier::REVERSED)
}

/// Safe to draw, and at most `n` characters.
fn short(s: &str, n: usize) -> String {
    let mut out: String = s.chars().take(n + 1).collect();
    if out.chars().count() > n {
        out = out.chars().take(n.saturating_sub(1)).chain(['…']).collect();
    }
    printable(&out)
}

/// Stretch or merge buckets to exactly fill `width` columns.
fn fit(counts: &[u64], width: usize) -> Vec<u64> {
    let n = counts.len();
    if n == 0 || width == 0 {
        return vec![];
    }
    (0..width)
        .map(|x| {
            let a = x * n / width;
            let b = ((x + 1) * n / width).max(a + 1);
            counts[a..b.min(n)].iter().copied().max().unwrap_or(0)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Real key presses against a virtual screen.
    #[tokio::test(flavor = "multi_thread")]
    async fn drive() {
        use ratatui::{Terminal, backend::TestBackend};
        let d = crate::tests::Dir::new();
        d.write("a.log", crate::tests::lines(0..1000) + "<11>Jul  4 13:00:00 web x: evil \u{1b}[31m\n");
        d.ingest();
        let mut rules = Rules { map: crate::sigma::Mapping::load(None).unwrap(), ..Default::default() };
        rules.add_text("r.yml", "title: Denied things\nlevel: high\ndetection: {s: {action: DENY}, condition: s}");
        let (mut app, rx) = {
            let mut l = ioc::List::default();
            l.add_text("t", "10.0.0[.]7\tc2 box\n9.9.9.9");
            App::new(d.engine(), rules, Some(ioc::register(l.into()).unwrap()))
        };
        let mut term = Terminal::new(TestBackend::new(140, 40)).unwrap();
        let mut screen = |app: &mut App, want: &str| {
            for _ in 0..500 {
                while let Ok(u) = rx.try_recv() {
                    app.update(u);
                }
                term.draw(|f| app.draw(f)).unwrap();
                let text: String = term.backend().buffer().content().iter().map(|c| c.symbol()).collect();
                if text.contains(want) {
                    return text;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            panic!("never saw {want:?}:\n{}", term.backend());
        };
        let press = |app: &mut App, keys: &str| {
            for c in keys.chars() {
                let code = match c {
                    '\n' => KeyCode::Enter,
                    '\u{1b}' => KeyCode::Esc,
                    c => KeyCode::Char(c),
                };
                assert!(app.key(KeyEvent::new(code, KeyModifiers::NONE)));
            }
        };
        let s = screen(&mut app, "1,001 events");
        assert!(s.contains("evil \u{fffd}[31m") && !s.contains('\u{1b}'));
        press(&mut app, "/action=deny\n");
        screen(&mut app, " 100 events");
        press(&mut app, "\n");
        screen(&mut app, " Event ");
        press(&mut app, "\u{1b}f");
        screen(&mut app, "src_port");
        for _ in 0..60 {
            app.key(KeyEvent::new(KeyCode::Down, KeyModifiers::NONE));
        }
        press(&mut app, "\n");
        screen(&mut app, "top values");
        screen(&mut app, "+ only this value");
        // wait until values have loaded, then narrow to the first one
        while !matches!(app.popups.last(), Some(Popup::Values(_, Some(_), _))) {
            screen(&mut app, "");
            std::thread::sleep(Duration::from_millis(5));
        }
        press(&mut app, "+");
        assert!(app.inputs[0].starts_with("action=deny ") && app.popups.is_empty(), "{}", app.inputs[0]);
        press(&mut app, "x");
        screen(&mut app, "1,001 events");
        press(&mut app, "d");
        screen(&mut app, "Denied things");
        press(&mut app, "\n");
        let s = screen(&mut app, " 100 events");
        assert!(s.contains("detected: Denied things"));
        press(&mut app, "x");
        screen(&mut app, "1,001 events");
        press(&mut app, "i");
        screen(&mut app, "1 of 2 found");
        press(&mut app, "\n");
        let s = screen(&mut app, " 1 events");
        assert!(s.contains("with 10.0.0.7 (c2 box)"));
        press(&mut app, "\n");
        app.key(KeyEvent::new(KeyCode::End, KeyModifiers::NONE));
        screen(&mut app, " _ioc ");
        press(&mut app, "+t");
        assert!(app.popups.len() == 1 && app.inputs[0].is_empty());
        press(&mut app, "\u{1b}");
        press(&mut app, "x");
        screen(&mut app, "1,001 events");
        press(&mut app, "/nope=1\n");
        screen(&mut app, "no field named 'nope'");
        assert!(!app.key(KeyEvent::new(KeyCode::Char('q'), KeyModifiers::NONE)));
        // tiny terminals must not panic
        for (w, h) in [(1, 1), (5, 3), (20, 8)] {
            press(&mut app, "?");
            Terminal::new(TestBackend::new(w, h)).unwrap().draw(|f| app.draw(f)).unwrap();
        }
    }

    #[test]
    fn fit_keeps_peaks() {
        assert_eq!(fit(&[1, 9, 0, 3], 2), [9, 3]);
        assert_eq!(fit(&[1, 2], 4), [1, 1, 2, 2]);
        assert_eq!(fit(&[], 4), Vec::<u64>::new());
    }

    #[test]
    fn short_is_safe_to_draw() {
        assert_eq!(short("a\x1b[31mb", 20), "a\u{fffd}[31mb");
        assert_eq!(short("abcdef", 3), "ab…");
    }
}
