//! How the commands look: as the console of the panel does, in black and white
//! with muted colors for the states, and with sand for the headings and for
//! what a person picks or types. A page always holds its colors, and anstream
//! takes them out where the output is no terminal or `NO_COLOR` is set.
use anyhow::Result;
use clap::builder::{
    Styles,
    styling::{Ansi256Color, Style},
};
use std::{
    fmt::{self, Display, Write as _},
    io::Write as _,
};

pub(super) const BOLD: Style = Style::new().bold();
pub(super) const DIM: Style = Style::new().dimmed();

/// The tones, in the palette that every terminal has.
pub(super) const SAND: u8 = 179;
pub(super) const GREEN: u8 = 115;
pub(super) const ORANGE: u8 = 209;
pub(super) const RED: u8 = 210;

pub(super) const ACCENT: Style = tone(SAND).bold();

const fn tone(color: u8) -> Style {
    Ansi256Color(color).on_default()
}

pub(super) const HELP: Styles = Styles::styled()
    .header(ACCENT)
    .usage(ACCENT)
    .literal(BOLD)
    .placeholder(DIM);

/// The state of a thing. Each one has the shape that it has in the panel, for
/// eyes and terminals that do not tell the colors apart.
#[derive(Clone, Copy, PartialEq)]
pub(super) enum Mark {
    Good,
    Warn,
    Off,
}

impl Mark {
    pub fn good(good: bool) -> Self {
        if good { Self::Good } else { Self::Warn }
    }
}

impl Display for Mark {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (style, shape) = match self {
            Self::Good => (tone(GREEN), "●"),
            Self::Warn => (tone(ORANGE), "◆"),
            Self::Off => (DIM, "○"),
        };
        write!(f, "{style}{shape}{style:#}")
    }
}

/// A heading with its state, and rows of a label and a value under it.
pub(super) struct Page(String);

impl Page {
    pub fn new(mark: Mark, title: impl Display) -> Self {
        Self(format!("{mark} {BOLD}{title}{BOLD:#}\n"))
    }

    pub fn row(&mut self, label: &str, value: impl Display) {
        let _ = writeln!(self.0, "  {DIM}{label:<11}{DIM:#}  {value}");
    }

    /// More about the row above.
    pub fn note(&mut self, text: impl Display) {
        let _ = writeln!(self.0, "{:15}{DIM}{text}{DIM:#}", "");
    }

    /// What is wrong with the row above.
    pub fn problem(&mut self, text: impl Display) {
        let _ = writeln!(self.0, "{:13}{} {text}", "", Mark::Warn);
    }

    pub fn section(&mut self, name: &str) {
        let _ = writeln!(self.0, "\n  {ACCENT}{name}{ACCENT:#}");
    }

    pub fn item(&mut self, mark: Mark, text: impl Display) {
        let _ = writeln!(self.0, "  {mark} {text}");
    }

    /// More about the item above.
    pub fn about(&mut self, text: impl Display) {
        let _ = writeln!(self.0, "    {DIM}{text}{DIM:#}");
    }

    pub fn line(&mut self, text: impl Display) {
        let _ = writeln!(self.0, "  {text}");
    }

    pub fn gap(&mut self) {
        self.0.push('\n');
    }

    pub fn print(self) -> Result<()> {
        anstream::stdout().lock().write_all(self.0.as_bytes())?;
        Ok(())
    }
}

/// Text from the panel or a list of exits. It must not move the cursor,
/// change colors or reorder what stands around it.
pub(super) fn clean(text: &str) -> String {
    text.chars()
        .filter(|c| !c.is_control() && !matches!(*c, '\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}'))
        .collect()
}

pub fn error(message: &str) {
    const STYLE: Style = tone(RED).bold();
    let _ = writeln!(anstream::stderr().lock(), "{STYLE}Error{STYLE:#}  {message}");
}
