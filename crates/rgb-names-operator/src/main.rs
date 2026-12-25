//! The program `rgb-names-operator`.
use std::process::ExitCode;

use rgb_names_operator::USAGE;

fn main() -> ExitCode {
    eprintln!("{USAGE}");
    ExitCode::FAILURE
}
