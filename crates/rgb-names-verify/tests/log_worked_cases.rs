//! The worked cases of the rules, read from files on a made-up chain and compared with the typed results of the table.
use std::collections::BTreeMap;

use rgb_names::audit_log::file::{MAX_FILE, load, save};
use rgb_names_check::equal;
use rgb_names_testkit::worked::{Answer, cases, file};

/// The cases in the order of the table.
const CASES: [&str; 14] = [
    "renewal-in-time",
    "renewal-in-grace",
    "sold-after-grace",
    "sold-one-block-earlier",
    "sold-twice",
    "end-too-far",
    "wrong-payment",
    "repair-by-a-link",
    "unreadable-append-dropped",
    "link-cannot-drop-two",
    "shorter-grace-period",
    "old-copy",
    "own-depth",
    "names-below-a-name",
];

fn word(answer: Answer) -> String {
    match answer {
        Answer::Held { token, end, zone: Some(zone), .. } => format!("token {token} until {end} with zone {zone}"),
        Answer::Held { token, end, .. } => format!("token {token} until {end}"),
        Answer::Pending => "pending".into(),
        Answer::Free => "free".into(),
        Answer::Ended => "ended".into(),
        Answer::NotProven => "not proven".into(),
    }
}

#[test]
fn the_reader_gives_the_results_of_the_table() {
    let mut rows: BTreeMap<String, Vec<_>> = BTreeMap::new();
    for mut case in cases() {
        // the reader gets the bytes of files
        for log in &mut case.files.logs {
            *log = load(&save(log).unwrap(), MAX_FILE).unwrap();
        }
        let row = case.name.split(' ').next().expect("the name of a row").to_owned();
        rows.entry(row).or_default().push(case);
    }
    assert_eq!(rows.keys().map(String::as_str).collect::<Vec<_>>(), {
        let mut all = CASES;
        all.sort();
        all
    });
    for row in CASES {
        let (mut found, mut typed, mut facts) = (vec![], vec![], vec![]);
        for case in &rows[row] {
            let answers = case.read();
            let words: Vec<_> = answers.0.iter().map(|(name, answer)| format!("{name} {}", word(*answer))).collect();
            facts.push(format!("{}: {}", &case.name[row.len() + 1..], words.join(", ")));
            found.push((&case.name, answers));
            typed.push((&case.name, (case.names.clone(), case.links)));
        }
        equal("REQ-28", row, found, typed, format!("{} copies; {}", facts.len(), facts.join("; ")));
    }
}

#[test]
fn the_file_of_the_worked_cases_is_the_one_that_the_test_kit_writes() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../spec/registrar-v1/worked-cases.json");
    let (found, made) = (std::fs::read_to_string(path).unwrap(), file());
    let differs = found.lines().zip(made.lines()).position(|(found, made)| found != made);
    assert_eq!((differs, found.len()), (None, made.len()), "line of the first difference, and the bytes");
}
