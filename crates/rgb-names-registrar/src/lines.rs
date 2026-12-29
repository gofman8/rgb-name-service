//! The key lines and the settings lines of a person: the permission at a signer, and the order at the registrar.
use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use bitcoin::hashes::{Hash, HashEngine, sha256};
use bitcoin::hex::{DisplayHex, FromHex};
use rgb_names::audit_log::{EntryError, Id, Line, read_entry, write_entry};
use rgb_names_verify::log_files::replace;

/// The file of a signer with the entries that a person allows, one on each line in hexadecimal digits.
pub const ALLOW: &str = "allow";
/// The folder of the registrar with the lines that a person orders.
pub const LINES: &str = "lines";

#[derive(Debug, thiserror::Error)]
pub enum LineError {
    #[error("the file {0}: {1}")]
    File(PathBuf, io::Error),
    #[error("the file {0} does not hold a key line or a settings line")]
    Form(PathBuf),
    #[error("a person gives only key lines and settings lines")]
    Kind,
    #[error(transparent)]
    Entry(#[from] EntryError),
}

fn file_error(path: &Path) -> impl Fn(io::Error) -> LineError {
    move |e| LineError::File(path.into(), e)
}

/// A key line or a settings line, which only a person can ask for.
pub fn needs_a_person(line: &Line) -> bool {
    matches!(line, Line::Key(_) | Line::Settings { .. })
}

/// The entry with this line of a person.
fn entry(line: &Line) -> Result<Vec<u8>, LineError> {
    if needs_a_person(line) { Ok(write_entry(std::slice::from_ref(line))?) } else { Err(LineError::Kind) }
}

/// Holds the file against the other program until the end of its life.
fn lock(folder: &Path) -> Result<File, LineError> {
    let path = folder.join(format!("{ALLOW}.lock"));
    let file = File::create(&path).map_err(file_error(&path))?;
    file.lock().map_err(file_error(&path))?;
    Ok(file)
}

fn allowed(path: &Path) -> Result<Vec<String>, LineError> {
    match fs::read_to_string(path) {
        Ok(text) => Ok(text.lines().map(|line| line.trim().to_owned()).filter(|line| !line.is_empty()).collect()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(vec![]),
        Err(e) => Err(file_error(path)(e)),
    }
}

fn write_allowed(path: &Path, lines: &[String]) -> Result<(), LineError> {
    let text: String = lines.iter().map(|line| format!("{line}\n")).collect();
    replace(path, text.as_bytes()).map_err(file_error(path))
}

/// Allows one signature for this line at the signer with this folder.
pub fn allow(folder: &Path, line: &Line) -> Result<(), LineError> {
    let (path, _lock) = (folder.join(ALLOW), lock(folder)?);
    let mut lines = allowed(&path)?;
    lines.push(entry(line)?.to_lower_hex_string());
    write_allowed(&path, &lines)
}

/// A person allows this entry.
pub fn is_allowed(folder: &Path, entry: &[u8]) -> Result<bool, LineError> {
    let (path, _lock) = (folder.join(ALLOW), lock(folder)?);
    Ok(allowed(&path)?.contains(&entry.to_lower_hex_string()))
}

/// Uses one permission up. False: there is none.
pub fn use_up(folder: &Path, entry: &[u8]) -> Result<bool, LineError> {
    let (path, _lock) = (folder.join(ALLOW), lock(folder)?);
    let (mut lines, entry) = (allowed(&path)?, entry.to_lower_hex_string());
    let Some(at) = lines.iter().position(|line| *line == entry) else { return Ok(false) };
    lines.remove(at);
    write_allowed(&path, &lines)?;
    Ok(true)
}

/// A line that a person ordered. Two orders of the same line have different IDs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Order {
    pub id: Id,
    pub line: Line,
    path: PathBuf,
}

impl Order {
    fn new(path: PathBuf, line: Line, entry: &[u8]) -> Self {
        let mut engine = sha256::Hash::engine();
        engine.input(path.file_name().map(|name| name.as_encoded_bytes()).unwrap_or_default());
        engine.input(entry);
        Order { id: sha256::Hash::from_engine(engine).to_byte_array(), line, path }
    }

    /// The journal has the line, so the order is done.
    pub fn done(&self) -> Result<(), LineError> {
        fs::remove_file(&self.path).map_err(file_error(&self.path))
    }
}

/// Orders this line at the registrar with this folder.
pub fn order(folder: &Path, line: &Line) -> Result<Order, LineError> {
    let (folder, entry) = (folder.join(LINES), entry(line)?);
    fs::create_dir_all(&folder).map_err(file_error(&folder))?;
    // the name gives the order in time
    let time = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos();
    let path = folder.join(format!("{time:030}"));
    replace(&path, entry.to_lower_hex_string().as_bytes()).map_err(file_error(&path))?;
    Ok(Order::new(path, line.clone(), &entry))
}

/// The lines that wait for their append, the oldest first.
pub fn orders(folder: &Path) -> Result<Vec<Order>, LineError> {
    let folder = folder.join(LINES);
    if !folder.exists() {
        return Ok(vec![]);
    }
    let files =
        fs::read_dir(&folder).and_then(|files| files.map(|file| Ok(file?.path())).collect::<io::Result<Vec<_>>>());
    let mut files = files.map_err(file_error(&folder))?;
    // a name that is no number belongs to a file that is not whole yet
    files.retain(|path| path.file_name().is_some_and(|name| name.as_encoded_bytes().iter().all(u8::is_ascii_digit)));
    files.sort();
    files.into_iter().map(read_order).collect()
}

fn read_order(path: PathBuf) -> Result<Order, LineError> {
    let text = fs::read_to_string(&path).map_err(file_error(&path))?;
    let entry = Vec::from_hex(text.trim()).ok();
    let line = entry.as_ref().and_then(|entry| read_entry(entry)).filter(|lines| lines.len() == 1);
    match (entry, line.and_then(|mut lines| lines.pop()).filter(needs_a_person)) {
        (Some(entry), Some(line)) => Ok(Order::new(path, line, &entry)),
        _ => Err(LineError::Form(path)),
    }
}

#[cfg(test)]
mod tests {
    use rgb_names_testkit::sale;

    use super::*;

    #[test]
    fn a_permission_counts_once() {
        let folder = tempfile::tempdir().unwrap();
        let folder = folder.path();
        let (key, other) = (Line::Key([1; 32]), Line::Key([2; 32]));
        let bytes = entry(&key).unwrap();
        assert!(!is_allowed(folder, &bytes).unwrap() && !use_up(folder, &bytes).unwrap());
        for line in [&key, &other, &key] {
            allow(folder, line).unwrap();
        }
        assert_eq!(fs::read_to_string(folder.join(ALLOW)).unwrap().lines().count(), 3);
        assert_eq!([(); 3].map(|()| use_up(folder, &bytes).unwrap()), [true, true, false]);
        assert!(is_allowed(folder, &entry(&other).unwrap()).unwrap());
        assert!(matches!(allow(folder, &sale("alice", 1, 5)), Err(LineError::Kind)));
    }

    #[test]
    fn orders_come_in_their_order() {
        let folder = tempfile::tempdir().unwrap();
        let folder = folder.path();
        assert_eq!(orders(folder).unwrap(), []);
        let lines = [Line::Settings { term: 1, grace: 2, terms: [3; 32] }, Line::Key([1; 32]), Line::Key([1; 32])];
        let made: Vec<_> = lines.iter().map(|line| order(folder, line).unwrap()).collect();
        assert_eq!(orders(folder).unwrap(), made);
        assert_ne!(made[1].id, made[2].id);
        made[0].done().unwrap();
        assert_eq!(orders(folder).unwrap(), made[1..]);
        assert!(matches!(order(folder, &sale("alice", 1, 5)), Err(LineError::Kind)));
        fs::write(folder.join(LINES).join("7"), "00").unwrap();
        assert!(matches!(orders(folder), Err(LineError::Form(_))));
    }
}
