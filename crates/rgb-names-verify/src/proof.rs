//! The proof of a name that travels between a wallet, a publisher and a verifier. It has one JSON form.
use bitcoin::base64::{Engine, engine::general_purpose::STANDARD};
use bitcoin::hex::{DisplayHex, FromHex};
use serde::{Deserialize, Serialize};

use crate::token::MAX_CONSIGNMENT;

/// The most bytes of the JSON form: the largest consignment in Base64 and the texts.
pub const MAX_PROOF: usize = 2 * MAX_CONSIGNMENT;

/// Everything that a verifier needs beside its root file and a source. No field is trusted.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "Form", into = "Form")]
pub struct Proof {
    /// The contract ID of the root: 64 hexadecimal digits in lower case in JSON.
    pub root: [u8; 32],
    /// The label under a paid root, or the alias under the free root.
    pub name: String,
    /// The consignment file of the name token: canonical Base64 in JSON. A free name has none.
    pub consignment: Option<Vec<u8>>,
    /// Records and delegations in the signed form.
    pub texts: Vec<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum ProofFormError {
    #[error("the proof has {0} bytes, and the limit is {max}", max = MAX_PROOF)]
    TooLarge(usize),
    #[error("the proof has a wrong form: {0}")]
    Json(#[from] serde_json::Error),
}

impl Proof {
    pub fn from_json(json: &[u8]) -> Result<Self, ProofFormError> {
        if json.len() > MAX_PROOF {
            return Err(ProofFormError::TooLarge(json.len()));
        }
        Ok(serde_json::from_slice(json)?)
    }

    pub fn to_json(&self) -> Result<String, ProofFormError> {
        let json = serde_json::to_string(self)?;
        if json.len() > MAX_PROOF { Err(ProofFormError::TooLarge(json.len())) } else { Ok(json) }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Form {
    root: String,
    name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    consignment: Option<String>,
    texts: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
enum FieldError {
    #[error("the root has no 64 hexadecimal digits in lower case")]
    Root,
    #[error("the consignment is no canonical Base64")]
    Base64,
}

impl From<Proof> for Form {
    fn from(proof: Proof) -> Self {
        Form {
            root: proof.root.to_lower_hex_string(),
            name: proof.name,
            consignment: proof.consignment.map(|bytes| STANDARD.encode(bytes)),
            texts: proof.texts,
        }
    }
}

impl TryFrom<Form> for Proof {
    type Error = FieldError;

    fn try_from(form: Form) -> Result<Self, FieldError> {
        let root = <[u8; 32]>::from_hex(&form.root).map_err(|_| FieldError::Root)?;
        if root.to_lower_hex_string() != form.root {
            return Err(FieldError::Root);
        }
        let consignment = form.consignment.map(|text| STANDARD.decode(text)).transpose();
        let consignment = consignment.map_err(|_| FieldError::Base64)?;
        Ok(Proof { root, name: form.name, consignment, texts: form.texts })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn proof() -> Proof {
        Proof { root: [0xa1; 32], name: "alice".into(), consignment: Some(vec![0xff; 4]), texts: vec!["a\nb".into()] }
    }

    #[test]
    fn one_json_form() {
        let root = "a1".repeat(32);
        let json = format!(r#"{{"root":"{root}","name":"alice","consignment":"/////w==","texts":["a\nb"]}}"#);
        assert_eq!(proof().to_json().unwrap(), json);
        assert_eq!(Proof::from_json(json.as_bytes()).unwrap(), proof());
        let free = Proof { consignment: None, ..proof() };
        let json = format!(r#"{{"root":"{root}","name":"alice","texts":["a\nb"]}}"#);
        assert_eq!(free.to_json().unwrap(), json);
        assert_eq!(Proof::from_json(json.as_bytes()).unwrap(), free);
    }

    #[test]
    fn other_forms_are_refused() {
        let json = proof().to_json().unwrap();
        let root = "a1".repeat(32);
        for (old, new, reason) in [
            (&root[..], &root[2..], "no 64 hexadecimal digits in lower case"),
            (&root, &"A1".repeat(32), "no 64 hexadecimal digits in lower case"),
            (&root, &"a1".repeat(33), "no 64 hexadecimal digits in lower case"),
            ("/////w==", "/////w", "no canonical Base64"),
            ("/////w==", "/////x==", "no canonical Base64"),
            ("/////w==", "////_w==", "no canonical Base64"),
            (r#""name":"alice","#, "", "missing field `name`"),
            (r#","texts":["a\nb"]"#, "", "missing field `texts`"),
            (r#""name":"alice","#, r#""name":"alice","name":"bob","#, "duplicate field `name`"),
            (r#""name":"alice","#, r#""name":"alice","holder":"bob","#, "unknown field `holder`"),
            ("]}", "]}{}", "trailing characters"),
        ] {
            let changed = json.replace(old, new);
            assert_ne!(changed, json, "{old}");
            let refused = Proof::from_json(changed.as_bytes()).unwrap_err().to_string();
            assert!(refused.contains(reason), "{refused}");
        }
    }

    #[test]
    fn the_size_has_a_limit() {
        let largest = Proof { consignment: Some(vec![0; MAX_CONSIGNMENT]), ..proof() };
        let json = largest.to_json().unwrap();
        assert_eq!(Proof::from_json(json.as_bytes()).unwrap(), largest);
        let long = [json.as_bytes(), &vec![b' '; MAX_PROOF - json.len()]].concat();
        assert!(Proof::from_json(&long).is_ok());
        let longer = [&long[..], b" "].concat();
        assert!(matches!(Proof::from_json(&longer), Err(ProofFormError::TooLarge(n)) if n == MAX_PROOF + 1));
        let texts = vec!["a".repeat(MAX_PROOF)];
        assert!(matches!(Proof { texts, ..proof() }.to_json(), Err(ProofFormError::TooLarge(_))));
    }
}
