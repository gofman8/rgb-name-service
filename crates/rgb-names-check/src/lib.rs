//! Prints one line for each acceptance case and ends the check at the first wrong value.
use std::fmt::{Debug, Display};

fn line(id: &str, case: &str, word: &str, text: &str) -> String {
    let text = text.split_whitespace().collect::<Vec<_>>().join(" ").replace("CASE ", "case ");
    format!("\nCASE {id} {case} {word} {text}\n")
}

/// Reports the case as ok with the measured `fact` if `found` equals `expected`.
#[track_caller]
pub fn equal<T: PartialEq + Debug>(id: &str, case: &str, found: T, expected: T, fact: impl Display) {
    if found == expected {
        print!("{}", line(id, case, "ok", &fact.to_string()));
    } else {
        let why = format!("expected {expected:?}, found {found:?}");
        print!("{}", line(id, case, "FAIL", &why));
        panic!("{id} {case}: {why}");
    }
}

/// Reports the case as ok with the measured `fact` if `condition` holds.
#[track_caller]
pub fn holds(id: &str, case: &str, condition: bool, fact: impl Display) {
    let fact = fact.to_string();
    print!("{}", line(id, case, if condition { "ok" } else { "FAIL" }, &fact));
    assert!(condition, "{id} {case}: {fact}");
}

/// Reports the case as ok if `result` is the error that contains `reason`.
#[track_caller]
pub fn refused<T, E: Display>(id: &str, case: &str, result: Result<T, E>, reason: &str) {
    match result {
        Err(e) => holds(id, case, e.to_string().contains(reason), format!("refused: {e}")),
        Ok(_) => holds(id, case, false, format!("accepted, expected the refusal: {reason}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_line_has_no_line_feed_inside_and_no_second_mark() {
        assert_eq!(line("REQ-01", "a", "ok", "x\ny CASE REQ-02 b ok z"), "\nCASE REQ-01 a ok x y case REQ-02 b ok z\n");
    }

    #[test]
    #[should_panic(expected = "expected 2, found 1")]
    fn a_wrong_value_ends_the_check() {
        equal("self", "test", 1, 2, "never");
    }
}
