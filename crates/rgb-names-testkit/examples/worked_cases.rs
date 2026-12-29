//! Writes `spec/registrar-v1/worked-cases.json`. Every run gives the same bytes.
fn main() -> std::io::Result<()> {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../spec/registrar-v1/worked-cases.json");
    std::fs::write(path, rgb_names_testkit::worked::file())
}
