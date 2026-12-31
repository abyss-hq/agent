//! What moves or asks. All of it needs a person at a terminal: a service, a
//! pipe and the installer get plain lines and no question.
use super::view::{ACCENT, GREEN, Mark, ORANGE, Page, RED, SAND};
use abyss_panel::{Code, Error, HttpPolicy};
use anstream::{AutoStream, ColorChoice};
use anyhow::{Context, Result, bail};
use clap::builder::styling::Style;
use cliclack::{ProgressBar, Theme, ThemeState};
use console::Emoji;
use std::io::{self, IsTerminal};

/// The dialogue in the colors of the pages.
struct Look;

fn tone(color: u8) -> console::Style {
    console::Style::new().color256(color)
}

impl Theme for Look {
    fn bar_color(&self, state: &ThemeState) -> console::Style {
        match state {
            ThemeState::Active => console::Style::new(),
            ThemeState::Submit => console::Style::new().dim(),
            ThemeState::Cancel => tone(RED),
            ThemeState::Error(_) => tone(ORANGE),
        }
    }

    fn state_symbol_color(&self, state: &ThemeState) -> console::Style {
        match state {
            ThemeState::Active => tone(SAND),
            ThemeState::Submit => tone(GREEN),
            _ => self.bar_color(state),
        }
    }

    fn radio_symbol(&self, state: &ThemeState, selected: bool) -> String {
        match state {
            ThemeState::Active if selected => tone(SAND).apply_to(Emoji("●", ">")).to_string(),
            ThemeState::Active => console::Style::new().dim().apply_to(Emoji("○", " ")).to_string(),
            _ => String::new(),
        }
    }

    /// Of something that went well.
    fn active_symbol(&self) -> String {
        tone(GREEN).apply_to(Emoji("●", "*")).to_string()
    }

    fn submit_symbol(&self) -> String {
        Emoji("◇", "o").to_string()
    }

    fn format_progress_start(&self, template: &str, _grouped: bool, _last: bool) -> String {
        format!("{{spinner}}  {template}")
    }
}

fn moves() -> bool {
    io::stdout().is_terminal() && io::stderr().is_terminal() && !std::env::var("TERM").is_ok_and(|t| t == "dumb")
}

fn asks() -> bool {
    moves() && io::stdin().is_terminal()
}

fn answer<T>(result: io::Result<T>) -> Result<T> {
    match result {
        Err(err) if err.kind() == io::ErrorKind::Interrupted => bail!("interrupted"),
        result => result.context("Cannot read the answer"),
    }
}

/// Turns while something is awaited, and leaves no trace.
pub(super) struct Spinner(Option<ProgressBar>);

impl Spinner {
    pub fn start(text: &str) -> Self {
        Self(moves().then(|| {
            cliclack::set_theme(Look);
            let bar = cliclack::spinner();
            bar.start(text);
            bar
        }))
    }
}

impl Drop for Spinner {
    fn drop(&mut self) {
        if let Some(bar) = &self.0 {
            bar.clear();
        }
    }
}

/// Joining, from the question for the panel to the approval there.
pub(super) struct Dialogue {
    title: Option<&'static str>,
    waiting: Option<ProgressBar>,
}

impl Dialogue {
    pub fn start(title: &'static str) -> Self {
        cliclack::set_theme(Look);
        Self {
            title: moves().then_some(title),
            waiting: None,
        }
    }

    /// The heading comes with the first thing to say under it.
    fn open(&mut self) -> io::Result<()> {
        self.title.take().map_or(Ok(()), cliclack::intro)
    }

    /// Asks for the address of the panel, when nothing else names it.
    pub fn panel(&mut self, http: HttpPolicy) -> Result<Option<String>> {
        if !asks() {
            return Ok(None);
        }
        self.open()?;
        answer(
            cliclack::input("The address of your panel")
                .placeholder("https://panel.example.org")
                .validate(move |url: &String| http.normalize(url).map(drop).map_err(|err| err.to_string()))
                .interact(),
        )
        .map(Some)
    }

    pub fn show(&mut self, code: &Code, device: bool) -> Result<(), Error> {
        let title = if device {
            "Approve this computer"
        } else {
            "Approve this server"
        };
        let (n, unit) = if code.expires_in >= 60 {
            (code.expires_in / 60, "minute")
        } else {
            (code.expires_in, "second")
        };
        let plural = if n == 1 { "" } else { "s" };
        let (first, last) = code.user_code.split_at_checked(4).ok_or(Error::Enrollment)?;
        let open = &code.verification_uri;
        if !moves() {
            let mut page = Page::new(Mark::Off, title);
            page.row("Open", open);
            page.row("Code", format_args!("{ACCENT}{first}-{last}{ACCENT:#}"));
            page.row("Expires", format_args!("in {n} {unit}{plural}"));
            return page.print().map_err(|_| Error::Prompt);
        }
        self.open().map_err(|_| Error::Prompt)?;
        let accent = if AutoStream::choice(&io::stderr()) == ColorChoice::Never {
            Style::new()
        } else {
            ACCENT
        };
        cliclack::log::step(format!("{title}\nOpen  {open}\nCode  {accent}{first}-{last}{accent:#}"))
            .map_err(|_| Error::Prompt)?;
        let bar = cliclack::spinner();
        bar.start(format!("Waiting for you, the code works for {n} {unit}{plural}"));
        self.waiting = Some(bar);
        Ok(())
    }

    /// `restart` is the command that a running agent needs now.
    pub fn end(mut self, text: &str, restart: Option<&str>) -> Result<()> {
        let restart = restart.map(|command| format!("If the agent runs, restart it: {command}"));
        if let Some(bar) = self.waiting.take() {
            bar.stop("Approved");
            if let Some(restart) = restart {
                cliclack::log::success(text)?;
                cliclack::outro(restart)?;
            } else {
                cliclack::outro(text)?;
            }
            return Ok(());
        }
        let mut page = Page::new(Mark::Good, text);
        if let Some(restart) = restart {
            page.line(restart);
        }
        page.print()
    }
}

impl Drop for Dialogue {
    fn drop(&mut self) {
        if let Some(bar) = &self.waiting {
            bar.cancel("Not approved");
        }
    }
}

/// One of the exits, chosen from the list.
pub(super) fn exit(names: &[String], selected: Option<&String>) -> Result<Option<String>> {
    if !asks() || names.is_empty() {
        return Ok(None);
    }
    cliclack::set_theme(Look);
    let mut list = cliclack::select("Send the internet traffic of this computer through")
        .max_rows(12)
        .initial_value(selected.unwrap_or(&names[0]).clone());
    for name in names {
        let hint = if Some(name) == selected { "now" } else { "" };
        list = list.item(name.clone(), super::view::clean(name), hint);
    }
    if names.len() > 12 {
        list = list.filter_mode();
    }
    answer(list.interact()).map(Some)
}
