//! The proof of a name that travels between a wallet, a nameserver and a verifier. It has one JSON form.
use std::fmt;

use bitcoin::base64::{Engine, engine::general_purpose::STANDARD};
use bitcoin::hex::{DisplayHex, FromHex};
use rgb_names::text::MAX_SIGNED;
use serde::de::{Error, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};

use crate::history::MAX_CONSIGNMENT;

/// The most texts of a proof. One record and one delegation are enough for a name.
pub const MAX_TEXTS: usize = 1_000;
/// The most bytes of the JSON form: the largest consignment in Base64, and the texts with two bytes for each character.
pub const MAX_PROOF: usize = MAX_CONSIGNMENT.div_ceil(3) * 4 + 2 * MAX_TEXTS * MAX_SIGNED;

/// Everything that a verifier needs beside its root file and a source. No field is trusted.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "Form", into = "Form")]
pub struct Proof {
    /// The contract ID of the root: 64 hexadecimal digits in lower case in JSON.
    pub root: [u8; 32],
    /// The label under the root of a registrar, or the alias under the free root.
    pub name: String,
    /// The consignment file of the name token: canonical Base64 in JSON. A free name and a token that never moved have
    /// none.
    pub consignment: Option<Vec<u8>>,
    /// Records and delegations in the signed form.
    pub texts: Vec<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum ProofFormError {
    #[error("the proof has {0} bytes, and the limit is {max}", max = MAX_PROOF)]
    TooLarge(usize),
    #[error("the proof has {0} texts, and the limit is {max}", max = MAX_TEXTS)]
    TooManyTexts(usize),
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
        if self.texts.len() > MAX_TEXTS {
            return Err(ProofFormError::TooManyTexts(self.texts.len()));
        }
        let json = serde_json::to_string(self)?;
        if json.len() > MAX_PROOF { Err(ProofFormError::TooLarge(json.len())) } else { Ok(json) }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Form {
    root: String,
    name: String,
    #[serde(default)]
    consignment: Option<String>,
    #[serde(deserialize_with = "read_texts")]
    texts: Vec<String>,
}

/// Stops at the limit, because an empty text takes much more memory than its bytes in JSON.
fn read_texts<'de, D: Deserializer<'de>>(json: D) -> Result<Vec<String>, D::Error> {
    struct Texts;
    impl<'de> Visitor<'de> for Texts {
        type Value = Vec<String>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "a list of at most {MAX_TEXTS} texts")
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut list: A) -> Result<Vec<String>, A::Error> {
            let mut texts = vec![];
            while let Some(text) = list.next_element()? {
                if texts.len() == MAX_TEXTS {
                    return Err(A::Error::custom(format_args!("more than {MAX_TEXTS} texts")));
                }
                texts.push(text);
            }
            Ok(texts)
        }
    }
    json.deserialize_seq(Texts)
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
        let json = format!(r#"{{"root":"{root}","name":"alice","consignment":null,"texts":["a\nb"]}}"#);
        assert_eq!(free.to_json().unwrap(), json);
        for json in [json.replace(r#""consignment":null,"#, ""), json] {
            assert_eq!(Proof::from_json(json.as_bytes()).unwrap(), free);
        }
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
        assert_eq!(Proof::from_json(&long).unwrap(), largest);
        let longer = [&long[..], b" "].concat();
        assert!(matches!(Proof::from_json(&longer), Err(ProofFormError::TooLarge(n)) if n == MAX_PROOF + 1));
        let texts = vec!["a".repeat(MAX_PROOF)];
        assert!(matches!(Proof { texts, ..proof() }.to_json(), Err(ProofFormError::TooLarge(_))));
        // the largest consignment leaves room for every text, also with two bytes for each character
        let texts = vec!["\n".repeat(MAX_SIGNED - 2); MAX_TEXTS];
        assert!(Proof { texts, ..largest }.to_json().is_ok());
    }

    #[test]
    fn the_number_of_texts_has_a_limit() {
        let most = Proof { texts: vec![String::new(); MAX_TEXTS], ..proof() };
        let json = most.to_json().unwrap();
        assert_eq!(Proof::from_json(json.as_bytes()).unwrap(), most);
        let refused = Proof::from_json(json.replace("[", r#"["","#).as_bytes()).unwrap_err().to_string();
        assert!(refused.contains("more than 1000 texts"), "{refused}");
        let more = Proof { texts: vec![String::new(); MAX_TEXTS + 1], ..proof() };
        assert!(matches!(more.to_json(), Err(ProofFormError::TooManyTexts(n)) if n == MAX_TEXTS + 1));
    }
}
