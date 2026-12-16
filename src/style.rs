//! ANSI colors as in quantumraft: off when the stream is not a terminal (unless `CLICOLOR_FORCE`),
//! `NO_COLOR` is set, or `TERM=dumb`. Codes are written around values, never wrapping them.

use crate::Sev;

#[derive(Clone, Copy)]
pub struct Palette {
    on: bool,
}

impl Palette {
    pub fn for_stream(is_terminal: bool) -> Self {
        let no_color = std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty());
        let dumb = std::env::var_os("TERM").is_some_and(|t| t == "dumb");
        let forced = std::env::var_os("CLICOLOR_FORCE").is_some_and(|v| !v.is_empty() && v != "0");
        Palette { on: (is_terminal || forced) && !no_color && !dumb }
    }

    pub fn is_on(self) -> bool {
        self.on
    }

    fn code(self, code: &'static str) -> &'static str {
        if self.on { code } else { "" }
    }

    pub fn reset(self) -> &'static str {
        self.code("\x1b[0m")
    }

    // 256-color "quantum" palette: violet, teal, grey, amber, coral.
    pub fn label(self) -> &'static str {
        self.code("\x1b[38;5;245m")
    }
    pub fn scheme(self) -> &'static str {
        self.code("\x1b[1;38;5;141m")
    }
    pub fn ok(self) -> &'static str {
        self.code("\x1b[38;5;80m")
    }
    pub fn warn(self) -> &'static str {
        self.code("\x1b[38;5;214m")
    }
    pub fn error(self) -> &'static str {
        self.code("\x1b[1;38;5;203m")
    }

    pub fn sev(self, s: Sev) -> &'static str {
        match s {
            Sev::Ok => self.ok(),
            Sev::Info => self.label(),
            Sev::Warn => self.warn(),
            Sev::High | Sev::Critical => self.error(),
        }
    }
}
