//! The name that a user types, with the aliases of `spec/free-v1/aliases.json`.
use rgb_names::alias::{self, AliasError};
use rgb_names::input::{Input, InputError, Name, read};
use rgb_names::label::LabelError;
use serde_json::Value;

fn golden() -> Value {
    serde_json::from_str(include_str!("../../../spec/free-v1/aliases.json")).unwrap()
}

fn at_domain(name: &str) -> Result<Input, InputError> {
    read(&format!("{name}@names.example"))
}

#[test]
fn names_of_a_user() {
    let golden = golden();
    let alias = golden["aliases"][0]["alias"].as_str().unwrap();
    let key = alias::decode(alias).unwrap();
    for text in [format!("{alias}@names.example"), format!("₿{}@Names.Example", alias.to_uppercase())] {
        let input = read(&text).unwrap();
        assert_eq!(input, Input { name: Name::Alias(key), domain: "names.example".into(), ask_first: false });
        assert_eq!(input.dns_name(), format!("{alias}.user._bitcoin-payment.names.example"));
    }
    let input = read("₿-Alice-@NAMES.example").unwrap();
    assert_eq!(input, Input { name: Name::Label("-alice-".into()), domain: "names.example".into(), ask_first: false });
    assert_eq!(input.dns_name(), "-alice-.user._bitcoin-payment.names.example");

    for (text, why) in [
        ("alice", InputError::Form),
        ("", InputError::Form),
        ("@names.example", LabelError::Empty.into()),
        ("₿₿alice@names.example", LabelError::Character.into()),
        (" alice@names.example", LabelError::Character.into()),
        ("al.ice@names.example", LabelError::Character.into()),
        ("Ålice@names.example", LabelError::Character.into()),
        ("XN--alice@names.example", LabelError::Punycode.into()),
        ("alice@", InputError::Domain),
        ("alice@names..example", InputError::Domain),
        ("alice@names.example.", InputError::Domain),
        ("alice@names.example@other.example", InputError::Domain),
        ("alice@-names.example", InputError::Domain),
        ("alice@näme.example", InputError::Domain),
    ] {
        assert_eq!(read(text), Err(why), "{text}");
    }
    let domain = |length: usize| format!("{}{}", "a.".repeat(length / 2 - 1), "a".repeat(2 + length % 2));
    let fixed = "alice.user._bitcoin-payment.".len();
    assert_eq!(read(&format!("alice@{}", domain(253 - fixed))).unwrap().dns_name().len(), 253);
    assert_eq!(read(&format!("alice@{}", domain(254 - fixed))), Err(InputError::TooLong));
}

#[test]
fn wrong_aliases_are_refused() {
    let golden = golden();
    let good = golden["aliases"][0]["alias"].as_str().unwrap();
    assert!(at_domain(good).is_ok());
    for (why, reason) in [
        ("bad checksum", AliasError::Checksum),
        ("checksum of Bech32", AliasError::Checksum),
        ("no BIP 340 key: 5 is no x coordinate", AliasError::Key),
        ("padding bits that are not zero", AliasError::Canonical),
        ("mixed case", AliasError::MixedCase),
    ] {
        let name = golden["refused"][why].as_str().unwrap();
        assert!(name.len() == 60 && name.starts_with("k1"));
        assert_eq!(at_domain(name), Err(reason.into()), "{why}");
    }
    assert_eq!(at_domain(&format!("K{}", &good[1..])), Err(AliasError::MixedCase.into()));
}

#[test]
fn a_name_that_is_nearly_an_alias_asks_first() {
    let asks = |name: &str| at_domain(name).map(|input| input.ask_first);
    let length = |n: usize| (asks(&"a".repeat(n)), asks(&format!("k1{}", "a".repeat(n - 2))));
    assert_eq!(
        (length(56), length(57), length(63)),
        ((Ok(false), Ok(false)), (Ok(true), Ok(true)), (Ok(true), Ok(true)))
    );
    assert_eq!(length(60), (Ok(true), Err(AliasError::Checksum.into())));

    // an alias that lost, gained or changed one character is refused or asks, at each place
    let golden = golden();
    let (mut asked, mut stopped) = (0, 0);
    for entry in golden["aliases"].as_array().unwrap() {
        let alias = entry["alias"].as_str().unwrap();
        assert_eq!(asks(alias), Ok(false));
        let mut edits = vec![];
        for place in 0..=alias.len() {
            let (head, tail) = alias.split_at(place);
            let rest = tail.get(1..);
            edits.extend(rest.map(|rest| format!("{head}{rest}")));
            for character in "abcdefghijklmnopqrstuvwxyz0123456789-".chars() {
                edits.push(format!("{head}{character}{tail}"));
                edits.extend(rest.map(|rest| format!("{head}{character}{rest}")).filter(|edit| edit != alias));
            }
        }
        for edit in edits {
            match asks(&edit) {
                Ok(true) => asked += 1,
                Err(InputError::Alias(_)) => stopped += 1,
                other => panic!("{edit}: {other:?}"),
            }
        }
    }
    assert!(asked > 4 * 60 && stopped > 0, "{asked} ask, {stopped} are refused");
}
