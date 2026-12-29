//! A file that only grows. Each record is its length as `u32` with the lowest byte first, its bytes, and the first
//! bytes of their SHA-256. A record is on the disk before `add` ends.
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use bitcoin::hashes::{Hash, sha256};

const LENGTH: usize = 4;
const CHECK: usize = 4;

#[derive(Debug, thiserror::Error)]
pub enum RecordError {
    #[error("the file {0}: {1}")]
    File(PathBuf, io::Error),
    #[error("the file {0} is damaged at the byte {1}")]
    Damaged(PathBuf, u64),
    #[error("the file {0} belongs to another file of records")]
    OtherCopy(PathBuf),
    #[error("a record of {0} bytes is too long")]
    TooLong(usize),
}

/// The file of one writer, and its copy on another disk.
#[derive(Debug)]
pub struct Records {
    path: PathBuf,
    file: File,
    /// The place behind the last whole record.
    end: u64,
    copy: Option<Box<Records>>,
}

fn check(record: &[u8]) -> [u8; CHECK] {
    let hash = sha256::Hash::hash(record).to_byte_array();
    [hash[0], hash[1], hash[2], hash[3]]
}

/// The first record of the bytes and what follows it. None: no whole record stands there.
fn first(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    let (length, rest) = bytes.split_first_chunk::<LENGTH>()?;
    let (record, rest) = rest.split_at_checked(u32::from_le_bytes(*length).try_into().ok()?)?;
    let (found, rest) = rest.split_first_chunk::<CHECK>()?;
    (*found == check(record)).then_some((record, rest))
}

/// A stop during a write leaves these bytes behind the last whole record: too few, or zeros where the disk has nothing
/// yet. A record is text, so it holds no zero.
fn is_half(bytes: &[u8]) -> bool {
    let Some((length, rest)) = bytes.split_first_chunk::<LENGTH>() else { return true };
    if bytes.iter().all(|byte| *byte == 0) {
        return true;
    }
    // a wrong length hides whole records: the last one, or those behind it
    let is_last = rest.split_last_chunk::<CHECK>().is_some_and(|(record, found)| *found == check(record));
    if is_last || (1..bytes.len()).any(|at| bytes.get(at..).and_then(first).is_some()) {
        return false;
    }
    match rest.split_at_checked(u32::from_le_bytes(*length) as usize) {
        Some((record, found)) if found.len() == CHECK => record.contains(&0) || *found == [0; CHECK],
        Some((_, found)) => found.len() < CHECK,
        None => true,
    }
}

impl Records {
    /// Opens the file, or makes an empty one, and gives its records.
    pub fn open(path: &Path) -> Result<(Self, Vec<Vec<u8>>), RecordError> {
        let mut records = Records::file(path)?;
        let found = records.news()?;
        Ok((records, found))
    }

    /// The same for a file into which no other program writes as long as this one has it open. An error if another one
    /// has it.
    pub fn open_alone(path: &Path) -> Result<(Self, Vec<Vec<u8>>), RecordError> {
        let mut records = Records::file(path)?;
        // before the first read, or the other program could still add a record
        records.file.try_lock().map_err(|e| RecordError::File(path.into(), e.into()))?;
        let found = records.news()?;
        Ok((records, found))
    }

    fn file(path: &Path) -> Result<Self, RecordError> {
        let error = |e| RecordError::File(path.into(), e);
        let file = OpenOptions::new().read(true).write(true).create(true).truncate(false).open(path).map_err(error)?;
        // a new file is only safe with its entry in the folder
        path.parent().filter(|folder| !folder.as_os_str().is_empty()).map_or(Ok(()), sync_folder).map_err(error)?;
        Ok(Records { path: path.into(), file, end: 0, copy: None })
    }

    /// Writes each record also into this file. `records` are those of the own file.
    pub fn keep_copy(&mut self, path: &Path, records: &[Vec<u8>]) -> Result<(), RecordError> {
        let (mut copy, found) = Records::open(path)?;
        if !records.starts_with(&found) {
            return Err(RecordError::OtherCopy(path.into()));
        }
        for record in records.iter().skip(found.len()) {
            copy.add(record)?;
        }
        self.copy = Some(Box::new(copy));
        Ok(())
    }

    /// The records that came since the last call, also those of another program.
    pub fn news(&mut self) -> Result<Vec<Vec<u8>>, RecordError> {
        let error = |e| RecordError::File(self.path.clone(), e);
        let mut bytes = vec![];
        self.file.seek(SeekFrom::Start(self.end)).map_err(error)?;
        self.file.read_to_end(&mut bytes).map_err(error)?;
        let (mut rest, mut found) = (&bytes[..], vec![]);
        while let Some((record, behind)) = first(rest) {
            found.push(record.to_vec());
            rest = behind;
        }
        self.end += (bytes.len() - rest.len()) as u64;
        if !is_half(rest) {
            return Err(RecordError::Damaged(self.path.clone(), self.end));
        }
        if let Some(copy) = &mut self.copy {
            let there = copy.news()?.len();
            found.iter().skip(there).try_for_each(|record| copy.add(record))?;
        }
        Ok(found)
    }

    /// Writes a record behind the last whole one. It is on the disk before the call ends.
    pub fn add(&mut self, record: &[u8]) -> Result<(), RecordError> {
        let length = u32::try_from(record.len()).map_err(|_| RecordError::TooLong(record.len()))?;
        let bytes = [&length.to_le_bytes()[..], record, &check(record)].concat();
        let mut write = || {
            self.file.set_len(self.end)?;
            self.file.seek(SeekFrom::Start(self.end))?;
            self.file.write_all(&bytes)?;
            self.file.sync_all()
        };
        write().map_err(|e| RecordError::File(self.path.clone(), e))?;
        // without its copy the record is one of the next news, and they bring it into the copy
        self.copy.as_mut().map_or(Ok(()), |copy| copy.add(record))?;
        self.end += bytes.len() as u64;
        Ok(())
    }
}

fn sync_folder(folder: &Path) -> io::Result<()> {
    File::open(folder)?.sync_all()
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    fn records(path: &Path) -> Result<Vec<Vec<u8>>, RecordError> {
        Records::open(path).map(|(_, found)| found)
    }

    #[test]
    fn the_bytes_of_a_record() {
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("record");
        let (mut file, found) = Records::open(&path).unwrap();
        assert!(found.is_empty());
        file.add(b"abc").unwrap();
        // SHA-256 of abc begins with ba7816bf
        assert_eq!(fs::read(&path).unwrap(), b"\x03\0\0\0abc\xba\x78\x16\xbf");
        file.add(b"").unwrap();
        assert_eq!(records(&path).unwrap(), [b"abc".to_vec(), vec![]]);
    }

    #[test]
    fn half_a_record_is_written_over() {
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("record");
        let (mut file, _) = Records::open(&path).unwrap();
        file.add(b"first").unwrap();
        let whole = fs::read(&path).unwrap();
        file.add(b"second").unwrap();
        let both = fs::read(&path).unwrap();
        for cut in whole.len()..both.len() {
            fs::write(&path, &both[..cut]).unwrap();
            let (mut file, found) = Records::open(&path).unwrap();
            assert_eq!(found, [b"first"], "{cut}");
            file.add(b"other").unwrap();
            assert_eq!(records(&path).unwrap(), [b"first", b"other"], "{cut}");
        }
        // the length is there, and the blocks of the disk are not
        let zeros = |from: usize, to: usize| [&both[..from], &vec![0; to - from], &both[to..]].concat();
        let end = both.len();
        for bytes in [zeros(end - 6, end), zeros(end - 4, end), zeros(end - 8, end - 4), zeros(whole.len(), end)] {
            fs::write(&path, bytes).unwrap();
            assert_eq!(records(&path).unwrap(), [b"first"]);
        }
    }

    /// One changed bit anywhere hides no record: a signer that forgets one could sign twice on a coin.
    #[test]
    fn a_changed_bit_is_an_error() {
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("record");
        let (mut file, _) = Records::open(&path).unwrap();
        let mut starts = vec![];
        for record in [&b"first"[..], b"the second record is longer", b"third"] {
            starts.push(fs::read(&path).unwrap().len());
            file.add(record).unwrap();
        }
        let good = fs::read(&path).unwrap();
        assert_eq!(records(&path).unwrap().len(), 3);
        for bit in 0..good.len() * 8 {
            let mut bytes = good.clone();
            bytes[bit / 8] ^= 1 << (bit % 8);
            fs::write(&path, bytes).unwrap();
            let start = starts.iter().rfind(|start| **start <= bit / 8).unwrap();
            let error = records(&path).err();
            assert!(matches!(error, Some(RecordError::Damaged(_, at)) if at == *start as u64), "{bit} {error:?}");
        }
    }

    #[test]
    fn a_second_program_reads_nothing_before_the_first_one_ends() {
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("record");
        let (mut old, _) = Records::open_alone(&path).unwrap();
        old.add(b"one").unwrap();
        assert!(matches!(Records::open_alone(&path), Err(RecordError::File(..))));
        old.add(b"two").unwrap();
        drop(old);
        assert_eq!(Records::open_alone(&path).unwrap().1, [b"one", b"two"]);

        // the first program adds a record and ends while the second one still reads a long file
        let path = folder.path().join("long");
        let (mut old, _) = Records::open_alone(&path).unwrap();
        (0..100).for_each(|_| old.add(&[b'a'; 100_000]).unwrap());
        let found = std::thread::scope(|scope| {
            let second = scope.spawn(|| {
                loop {
                    if let Ok((_, found)) = Records::open_alone(&path) {
                        return found.len();
                    }
                }
            });
            std::thread::sleep(std::time::Duration::from_millis(100));
            old.add(b"last").unwrap();
            drop(old);
            second.join().unwrap()
        });
        assert_eq!(found, 101);
    }

    #[test]
    fn two_programs_and_a_copy() {
        let folder = tempfile::tempdir().unwrap();
        let (path, copy) = (folder.path().join("record"), folder.path().join("copy"));
        let (mut one, _) = Records::open(&path).unwrap();
        one.add(b"a").unwrap();
        let (mut two, found) = Records::open(&path).unwrap();
        two.keep_copy(&copy, &found).unwrap();
        two.add(b"b").unwrap();
        assert_eq!((one.news().unwrap(), one.news().unwrap()), (vec![b"b".to_vec()], vec![]));
        assert_eq!(records(&copy).unwrap(), records(&path).unwrap());
        // the program without the copy writes a record, and the other one brings it into the copy
        one.add(b"c").unwrap();
        assert_eq!(two.news().unwrap(), [b"c"]);
        two.add(b"d").unwrap();
        assert_eq!((records(&copy).unwrap(), records(&path).unwrap().len()), (records(&path).unwrap(), 4));
        // a copy of other records stays as it is
        fs::write(&copy, b"\x03\0\0\0abc\xba\x78\x16\xbf").unwrap();
        assert!(matches!(two.keep_copy(&copy, &found), Err(RecordError::OtherCopy(_))));
    }
}
