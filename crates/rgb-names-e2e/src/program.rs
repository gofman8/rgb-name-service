//! The programs `rgb-names` and `rgb-names-registrar` beside the running scenario.
use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;

/// The file of the program, which `scripts/e2e.sh` builds beside the scenario.
pub fn path() -> PathBuf {
    env::current_exe().expect("the path of the scenario").with_file_name("rgb-names")
}

/// Runs `rgb-names` and returns its output, or the text of its error.
pub fn run(arguments: &[&str]) -> Result<String, String> {
    answer(&path(), arguments)
}

/// Runs `rgb-names-registrar` in the same way.
pub fn registrar(arguments: &[&str]) -> Result<String, String> {
    answer(&path().with_file_name("rgb-names-registrar"), arguments)
}

fn answer(program: &Path, arguments: &[&str]) -> Result<String, String> {
    let output = Command::new(program).args(arguments).output();
    let output = output.unwrap_or_else(|e| panic!("{}: {e}: use scripts/e2e.sh", program.display()));
    let text = |bytes| String::from_utf8(bytes).expect("text").trim_end().to_owned();
    if output.status.success() { Ok(text(output.stdout)) } else { Err(text(output.stderr)) }
}

/// The value of a line `field: value`.
pub fn field<'a>(output: &'a str, field: &str) -> Option<&'a str> {
    output.lines().find_map(|line| line.strip_prefix(field)?.strip_prefix(": "))
}
