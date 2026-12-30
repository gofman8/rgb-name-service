//! The offer of a registrar, with the golden offers of `spec/messages.json`.
use bitcoin::hex::{DisplayHex, FromHex};
use bitcoin::secp256k1::{Keypair, Secp256k1};
use rgb_names::label::LabelError;
use rgb_names::offer::{Currency, Offer, OfferError, Promise, SignedOffer};
use rgb_names::text::{MAX_SIGNED, SignatureError, TextError};
use serde_json::Value;

fn golden() -> Value {
    serde_json::from_str(include_str!("../../../spec/messages.json")).unwrap()
}

fn key(byte: u8) -> Keypair {
    Keypair::from_seckey_slice(&Secp256k1::new(), &[byte; 32]).unwrap()
}

fn public(key: &Keypair) -> [u8; 32] {
    key.x_only_public_key().0.serialize()
}

fn id(hex: &str) -> [u8; 32] {
    FromHex::from_hex(hex).unwrap()
}

/// The first golden offer from its values.
fn sale() -> Offer {
    let golden = golden();
    let mut messages = golden["messages"].as_array().unwrap().iter();
    let order = messages.find(|message| message["request"] == "POST /v1/order").unwrap();
    Offer {
        root: id("bc9af1ad2273e9a816125eb0bbeb92f53a8e282d4252ebf35c779df798fb4d19"),
        label: "alice".into(),
        token: id("3271a6863bf42b74046411729322280560607283820c9bea786de319f295d167"),
        end: 256,
        currency: Currency::Bitcoin,
        amount: 20_000,
        pay_to: "bcrt1pavwhj0em38gdhk5yhxxc53ncwhe59r58j0sd99z3gyrqvnh3lmms2j20n4".into(),
        refund: order["question"]["refund"].as_str().map(str::to_owned),
        pay_until: 206,
        append_until: 212,
        promise: None,
    }
}

#[test]
fn the_golden_offers() {
    let golden = golden();
    let offers = golden["offers"].as_array().unwrap();
    for entry in offers {
        let text = |field: &str| entry[field].as_str().unwrap();
        let offer = Offer::parse(text("text")).unwrap();
        assert_eq!(offer.write(), text("text"));
        assert_eq!(offer.digest().to_lower_hex_string(), text("digest"));
        let signed = offer.clone().sign(&key(7)).unwrap();
        assert_eq!((signed.offer(), signed.signature()), (&offer, text("signature")));
        assert_eq!(signed.write(), format!("{}\nsig:{}", text("text"), text("signature")));
        assert_eq!(SignedOffer::parse(&signed.write()), Ok(signed));
    }
    let read = |i: usize| Offer::parse(offers[i]["text"].as_str().unwrap()).unwrap();
    assert_eq!((offers.len(), read(0)), (3, sale()));
    let asset = id("41bb2072fd6add3cbdd0bd68109e822a5a502c032ce7b235856c9dbb5de90ee7");
    assert_eq!((read(1).currency, read(1).amount), (Currency::Asset(asset), 20));
    assert_eq!([0, 1, 2].map(|i| read(i).is_exchange()), [false, false, true]);
}

#[test]
fn only_the_offer_key_verifies() {
    let signed = sale().sign(&key(7)).unwrap();
    assert_eq!(signed.verify(&public(&key(7))), Ok(()));
    assert_eq!(signed.verify(&public(&key(1))), Err(SignatureError::Key.into()));
    // 5 is no x coordinate of the curve, and ff.. is above the field
    let mut five = [0; 32];
    five[31] = 5;
    for no_key in [five, [0; 32], [0xff; 32]] {
        assert_eq!(signed.verify(&no_key), Err(OfferError::Key));
    }
    // no other character at any place gives an offer that verifies
    let text = signed.write();
    let (mut parse, mut verify) = (0, 0);
    for place in 0..text.len() {
        for byte in b"09afz-:\n " {
            let mut changed = text.clone().into_bytes();
            changed[place] = *byte;
            let changed = String::from_utf8(changed).unwrap();
            match SignedOffer::parse(&changed) {
                Ok(_) if changed == text => {}
                Ok(read) => {
                    assert_eq!(read.write(), changed);
                    assert_eq!(read.verify(&public(&key(7))), Err(SignatureError::Key.into()), "{changed}");
                    verify += 1;
                }
                Err(_) => parse += 1,
            }
        }
    }
    assert!(parse > 1_000 && verify > 1_000, "{parse} {verify}");
}

#[test]
fn one_text_for_one_offer() {
    let text = sale().write();
    let largest = Offer {
        amount: u64::MAX,
        end: u32::MAX,
        pay_until: 0,
        currency: Currency::Asset([0xab; 32]),
        pay_to: "!~".into(),
        promise: Some(Promise { term: u32::MAX, amount: u64::MAX, until: u32::MAX }),
        ..sale()
    };
    let exchange = Offer { refund: None, promise: Some(Promise { term: 55, amount: 0, until: 256 }), ..sale() };
    assert!(exchange.write().contains("\nrefund:none\n") && exchange.write().ends_with("\nrenewal:55:0:256"));
    for offer in [sale(), largest, exchange] {
        assert_eq!(Offer::parse(&offer.write()), Ok(offer));
    }
    let form = |error: TextError| OfferError::Text(error);
    for (old, new, why) in [
        ("1/offer", "1/record", OfferError::Tag),
        ("1/offer", "2/offer", OfferError::Tag),
        ("rgb-names", "\nrgb-names", OfferError::Tag),
        ("end:256\n", "", OfferError::Lines),
        ("end:256", "end:256\nend:256", OfferError::Lines),
        ("append-until:212", "append-until:212\n", OfferError::Lines),
        ("\nrenewal:none", "", OfferError::Lines),
        ("renewal:none", "renewal:", form(TextError::Number)),
        ("renewal:none", "renewal:55:20", form(TextError::Number)),
        ("renewal:none", "renewal:55:20:256:1", form(TextError::Number)),
        ("renewal:none", "renewal:55:020:256", form(TextError::Number)),
        ("renewal:none", "renewal:4294967296:20:256", form(TextError::Number)),
        ("renewal:none", "renewal:55:20:4294967296", form(TextError::Number)),
        ("renewal:none", "renewal:None", form(TextError::Number)),
        ("end:256", "end:256\r", form(TextError::Byte)),
        ("alice", "al\u{0456}ce", form(TextError::Byte)),
        ("end:256\ncurrency:bitcoin", "currency:bitcoin\nend:256", form(TextError::Field("end"))),
        ("pay-to", "Pay-to", form(TextError::Field("pay-to"))),
        ("root:bc", "root:BC", form(TextError::Hex)),
        ("root:", "root:rgb:", form(TextError::Hex)),
        ("token:32", "token:", form(TextError::Hex)),
        ("alice", "Alice", form(TextError::Label(LabelError::Character))),
        ("alice", "", form(TextError::Label(LabelError::Empty))),
        (
            "alice",
            "k1wa9w07zc49q3uhh5y34hp3j643tynxqtuhqh3ydmastcjhdqpr9sunz4z2",
            form(TextError::Label(LabelError::AliasForm)),
        ),
        ("end:256", "end:0256", form(TextError::Number)),
        ("end:256", "end:+256", form(TextError::Number)),
        ("end:256", "end: 256", form(TextError::Number)),
        ("end:256", "end:", form(TextError::Number)),
        ("end:256", "end:4294967296", form(TextError::Number)),
        ("pay-until:206", "pay-until:4294967296", form(TextError::Number)),
        ("append-until:212", "append-until:212 ", form(TextError::Number)),
        ("amount:20000", "amount:18446744073709551616", form(TextError::Number)),
        ("amount:20000", "amount:-1", form(TextError::Number)),
        ("currency:bitcoin", "currency:Bitcoin", OfferError::Currency),
        ("currency:bitcoin", "currency:", OfferError::Currency),
        ("currency:bitcoin", &format!("currency:{}", "AB".repeat(32)), OfferError::Currency),
        ("pay-to:bcrt1", "pay-to:bcrt1 ", OfferError::Receiver("pay-to")),
        ("refund:bcrt1", "refund: bcrt1", OfferError::Receiver("refund")),
    ] {
        assert_eq!(text.matches(old).count(), 1, "{old}");
        assert_eq!(Offer::parse(&text.replace(old, new)), Err(why), "{new}");
    }
    let without = Offer { refund: Some(String::new()), ..sale() };
    assert_eq!(Offer::parse(&without.write()), Err(OfferError::Receiver("refund")));
    // an offer that the parser would not read gets no signature
    let hidden = Offer { pay_to: "a\nrefund:b".into(), ..sale() };
    assert_eq!(hidden.sign(&key(7)), Err(OfferError::Lines));

    let signed = sale().sign(&key(7)).unwrap();
    let with = |signature: &str| SignedOffer::parse(&format!("{text}\nsig:{signature}")).map(|_| ());
    let hex = SignatureError::Hex.into();
    assert_eq!(with(signed.signature()), Ok(()));
    assert_eq!((with(""), with(&signed.signature()[1..])), (Err(hex), Err(hex)));
    assert_eq!(with(&signed.signature().to_uppercase()), Err(hex));
    assert_eq!(with(&format!("{}\n", signed.signature())), Err(hex));
    assert_eq!(SignedOffer::parse(&text), Err(form(TextError::NoSignature)));
}

#[test]
fn a_long_or_hostile_text_gives_a_reason() {
    let fill = |length: usize| {
        let signed = sale().sign(&key(7)).unwrap().write();
        let pay_to = "a".repeat(length - signed.len() + sale().pay_to.len());
        Offer { pay_to, ..sale() }.sign(&key(7))
    };
    assert_eq!(fill(MAX_SIGNED).unwrap().write().len(), MAX_SIGNED);
    assert_eq!(fill(MAX_SIGNED + 1), Err(TextError::TooLong.into()));
    assert_eq!(Offer::parse(&"\n".repeat(MAX_SIGNED + 1)), Err(TextError::TooLong.into()));

    // each beginning, and the text without the bytes behind it: refused, or written the same again
    let text = sale().sign(&key(7)).unwrap().write();
    let (mut refused, mut read) = (0, 0);
    let mut same = |cut: &str| {
        let written = [SignedOffer::parse(cut).map(|o| o.write()), Offer::parse(cut).map(|o| o.write())];
        for written in written {
            match written {
                Ok(written) => assert_eq!(written, cut),
                Err(_) => refused += 1,
            }
            read += 1;
        }
    };
    for length in 0..text.len() {
        assert!(SignedOffer::parse(&text[..length]).is_err(), "{length} bytes");
        same(&text[..length]);
        for skip in 1..40.min(text.len() - length) {
            same(&format!("{}{}", &text[..length], &text[length + skip..]));
        }
    }
    assert!(refused > 10_000 && read > refused, "{refused} of {read}");
    for text in ["", "\n", "sig:", "\nsig:", "rgb-names/1/offer", &"\n".repeat(11), &"\u{20bf}".repeat(20)] {
        assert!(Offer::parse(text).is_err() && SignedOffer::parse(text).is_err(), "{text:?}");
    }
}
