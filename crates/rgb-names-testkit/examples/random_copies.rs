//! Plays random registrars and writes one line of JSON for each copy of their logs: `random_copies <seed> <number of
//! the first registrar> <registrars> <file>`. It prints how often each thing happened, and `two holders` with the
//! copies that give one name to two tokens.
use std::error::Error;
use std::fs::File;
use std::io::BufWriter;

use rgb_names_testkit::random::{Counts, play};
use serde_json::json;

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let [seed, first, registrars, path] = &args[..] else { return Err("four arguments".into()) };
    let (first, registrars): (u64, u64) = (first.parse()?, registrars.parse()?);
    let (mut out, mut counts, mut two) = (BufWriter::new(File::create(path)?), Counts::default(), vec![]);
    for number in first..first + registrars {
        two.extend(play(seed.parse()?, number, &mut out, &mut counts)?);
    }
    println!("{}", json!({ "counts": counts.0, "two holders": two }));
    Ok(())
}
