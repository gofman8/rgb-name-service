//! What the wallet asks a publisher for, and a publisher that is a folder.
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use rgb_names_verify::Proof;

use crate::store::write_public;

/// A publisher. The wallet trusts none of its answers.
pub trait Publisher: Send {
    /// Its address in the settings of the wallet.
    fn address(&self) -> &str;

    /// The signed texts that it has for a name. A name that it does not know has none.
    fn texts(&self, name: &str) -> Result<Vec<String>, PublisherError>;

    /// Offers a proof. Ok means that the publisher keeps every text of it.
    fn send(&self, proof: &Proof) -> Result<(), PublisherError>;
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum PublisherError {
    #[error("it gives no answer: {0}")]
    NoAnswer(String),
    #[error("it refuses the proof: {0}")]
    Refused(String),
    #[error("it has a text of this holder that counts more")]
    NotKept,
}

/// A folder with the file `<name>.json` for the proof of each name. Another program can serve or copy it.
pub struct FolderPublisher {
    address: String,
}

impl FolderPublisher {
    pub fn new(folder: &str) -> Self {
        FolderPublisher { address: folder.to_owned() }
    }

    fn file(&self, name: &str) -> PathBuf {
        Path::new(&self.address).join(format!("{name}.json"))
    }
}

fn no_answer(error: impl ToString) -> PublisherError {
    PublisherError::NoAnswer(error.to_string())
}

impl Publisher for FolderPublisher {
    fn address(&self) -> &str {
        &self.address
    }

    fn texts(&self, name: &str) -> Result<Vec<String>, PublisherError> {
        fs::read_dir(&self.address).map_err(no_answer)?;
        match fs::read(self.file(name)) {
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(vec![]),
            json => Ok(Proof::from_json(&json.map_err(no_answer)?).map_err(no_answer)?.texts),
        }
    }

    fn send(&self, proof: &Proof) -> Result<(), PublisherError> {
        let json = proof.to_json().map_err(|e| PublisherError::Refused(e.to_string()))?;
        write_public(&self.file(&proof.name), json.as_bytes()).map_err(no_answer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_folder_keeps_the_last_proof_of_each_name() {
        let folder = tempfile::tempdir().expect("a folder");
        let publisher = FolderPublisher::new(folder.path().to_str().expect("a path in UTF-8"));
        assert_eq!(publisher.texts("alice"), Ok(vec![]));
        let proof = |name: &str, text: &str| Proof {
            root: [1; 32],
            name: name.into(),
            consignment: None,
            texts: vec![text.into()],
        };
        for (name, text) in [("alice", "one"), ("bob", "two"), ("alice", "three")] {
            assert_eq!(publisher.send(&proof(name, text)), Ok(()));
            assert_eq!(publisher.texts(name), Ok(vec![text.into()]));
        }
        assert_eq!(publisher.texts("bob"), Ok(vec!["two".into()]));

        // a damaged file is no empty list: the wallet would sign a number that loses
        fs::write(folder.path().join("bob.json"), "{").expect("a file");
        assert!(matches!(publisher.texts("bob"), Err(PublisherError::NoAnswer(_))));
        let missing = FolderPublisher::new(folder.path().join("missing").to_str().expect("a path in UTF-8"));
        assert!(matches!(missing.texts("alice"), Err(PublisherError::NoAnswer(_))));
        assert!(matches!(missing.send(&proof("alice", "one")), Err(PublisherError::NoAnswer(_))));
    }
}
