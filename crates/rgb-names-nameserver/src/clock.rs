//! The time of the nameserver.
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

/// The clock of the computer. A test can move it through a file with a number of seconds.
#[derive(Clone, Debug, Default)]
pub struct Clock {
    offset: Option<PathBuf>,
}

impl Clock {
    /// Adds the number in the file, which is read again for each question. Without the file it adds nothing.
    pub fn with_test_offset(file: PathBuf) -> Self {
        Clock { offset: Some(file) }
    }

    /// Unix seconds.
    pub fn now(&self) -> u64 {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |time| time.as_secs());
        let offset = self.offset.as_ref().and_then(|file| fs::read_to_string(file).ok());
        offset.and_then(|text| text.trim().parse().ok()).map_or(now, |offset| now.saturating_add_signed(offset))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_test_moves_the_clock() {
        let folder = tempfile::tempdir().unwrap();
        let file = folder.path().join("offset");
        let (system, moved) = (Clock::default(), Clock::with_test_offset(file.clone()));
        let difference = || moved.now().abs_diff(system.now());
        assert!(difference() <= 1);
        fs::write(&file, "86400\n").unwrap();
        assert!((86_399..=86_401).contains(&difference()));
        fs::write(&file, "-86400").unwrap();
        assert!(moved.now() < system.now() && (86_399..=86_401).contains(&difference()));
        fs::write(&file, "soon").unwrap();
        assert!(difference() <= 1);
    }
}
