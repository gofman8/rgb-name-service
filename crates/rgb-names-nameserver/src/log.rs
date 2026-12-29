//! Messages for the registrar on the standard error stream.
use std::fmt::Display;
use std::io::{Write, stderr};

/// Writes one line. A closed stream does not stop the nameserver.
pub fn note(text: impl Display) {
    writeln!(stderr(), "{text}").ok();
}

/// Writes a message only when it differs from the last one.
#[derive(Default)]
pub struct Log(Option<String>);

impl Log {
    pub fn say(&mut self, text: impl Display) {
        let text = Some(text.to_string());
        if self.0 != text {
            note(text.as_deref().unwrap_or_default());
            self.0 = text;
        }
    }
}
