//! The log of a registrar as an RGB contract, its rules field, its entries, its tokens and its addresses.
use std::str::FromStr;

use amplify::ByteArray;
use amplify::confinement::Confined;
use bitcoin::absolute::LockTime;
use bitcoin::consensus::encode::serialize;
use bitcoin::hashes::Hash;
use bitcoin::hex::{DisplayHex, FromHex};
use bitcoin::secp256k1::{Message, Secp256k1};
use bitcoin::transaction::Version;
use bitcoin::{Amount, OutPoint, ScriptBuf, Transaction, TxOut, Txid, Witness};
use rgb_names::audit_log::entry::MAX_ENTRY;
use rgb_names::audit_log::log::name_of;
use rgb_names::audit_log::schema::{
    APPEND, APPEND_RIGHT, AUDIT_LOG, FORMAT, LINK, LINK_RIGHT, MOVE, RULES, definition,
};
use rgb_names::audit_log::writer::{self, Rights, Step, WriteError};
use rgb_names::audit_log::{
    EntryError, FirstCoin, Id, Leaf, Limits, Line, Log, LogError, Refused, Rules, RulesError, SpendError, file,
    read_entry, reader_depth, write_entry,
};
use rgb_names::label::check_form;
use rgb_names::root::network;
use rgb_names::token::{sold_token, token_genesis};
use rgb_names_check::{equal, holds, refused};
use rgb_names_testkit::forge::put_state;
use rgb_names_testkit::registrar::{Form, Next, OwnLog, Registrar, TestKeys, key_pair};
use rgb_names_testkit::{Dice, NETWORK, OFFER_KEY, RULE_SET, Takes, entry, recommended_rules, regtest_rules, sale};
use rgbstd::containers::WitnessBundle;
use rgbstd::validation::{SchemaDefinition, ValidationConfig};
use rgbstd::{Assignments, ChainNet, Genesis, GlobalState, Operation, Transition, TypedAssigns};
use serde_json::Value;

const ENTRIES: &str = include_str!("../../../spec/registrar-v1/entries.json");
const TOKENS: &str = include_str!("../../../spec/registrar-v1/tokens.json");
const HEIGHT: u32 = 100;

fn registrar() -> Registrar {
    Registrar::new(regtest_rules(2), HEIGHT)
}

/// RGB validation of the pinned release: the number of warnings, or the refusal. No call of the code under test.
fn validate(registrar: &Registrar) -> Result<usize, String> {
    let (file, config) = (registrar.log().file(&registrar.chain), ValidationConfig::default());
    let config = ValidationConfig { chain_net: NETWORK, ..config };
    let valid = file.validate(&AUDIT_LOG, &registrar.chain, &config).map_err(|e| format!("{e:?}"))?;
    Ok(valid.split().1.warnings.len())
}

#[test]
fn a_root_is_a_contract_with_two_rights_and_three_operations() {
    let genesis = registrar().log().genesis.clone();
    let contract = file::assemble(&genesis, vec![]).unwrap().into_contract();
    let config = ValidationConfig { chain_net: NETWORK, ..Default::default() };
    let pending = contract.validate_deterministic(&AUDIT_LOG, &config).unwrap();
    let (contract, status) = pending.finalize().split();
    let is_log = contract.genesis.schema_id == AUDIT_LOG.schema_id();
    holds(
        "REQ-01",
        "accepted",
        status.warnings.is_empty() && is_log,
        "RGB validation accepts the root without a warning",
    );
    let schema = AUDIT_LOG.schema();
    let rights: Vec<_> = schema.owned_types.iter().map(|(ty, right)| (*ty, right.name.to_string())).collect();
    let expected = [(APPEND_RIGHT, "append"), (LINK_RIGHT, "link")].map(|(ty, name)| (ty, name.to_owned()));
    equal("REQ-01", "two-rights", rights, expected.to_vec(), "append and link");
    let operations: Vec<_> = schema.transitions.iter().map(|(ty, op)| (*ty, op.name.to_string())).collect();
    let expected = [(APPEND, "append"), (LINK, "link"), (MOVE, "move")].map(|(ty, name)| (ty, name.to_owned()));
    equal("REQ-01", "three-operations", operations, expected.to_vec(), "append, link and move");
    let default = |right| schema.default_transition_for_assignment(&right);
    let fact = "append for the append right, and move for the link right, which survives without a next log";
    equal("REQ-01", "default-operations-ok", [APPEND_RIGHT, LINK_RIGHT].map(default), [APPEND, MOVE], fact);
}

/// Another RGB program has only the file: it checks a log with it as with the schema of the software.
#[test]
fn the_file_of_the_schema_checks_a_log() {
    let text = include_str!("../../../spec/registrar-v1/AuditLog.rgba");
    let schema = SchemaDefinition::from_str(text).unwrap();
    assert_eq!(schema, definition());
    let rules = schema.verify().unwrap();
    let mut registrar = registrar();
    registrar.append(&[entry(&[sale("alice", 1, 150)])]);
    let config = ValidationConfig { chain_net: NETWORK, ..Default::default() };
    let file = registrar.log().file(&registrar.chain);
    let warnings = file.validate(&rules, &registrar.chain, &config).map(|valid| valid.split().1.warnings.len());
    let fact = "RGB validation takes a log with an append by the published file alone";
    equal("REQ-01", "schema-file-ok", warnings.map_err(|e| format!("{e:?}")), Ok(0), fact);
}

/// RGB counts the two bytes with the length of an entry into its largest state.
#[test]
fn the_largest_entry_fits_into_a_state() {
    let mut registrar = registrar();
    let (id, rights) = (registrar.log().id(), registrar.log().rights);
    let append = |length| writer::operation(id, &rights, &Step::Append(&[vec![9; length]]));
    let largest = append(MAX_ENTRY).map(|_| {
        registrar.append(&[vec![9; MAX_ENTRY]]);
        let read = Log::read(NETWORK, &RULE_SET, &registrar.log().file(&registrar.chain)).unwrap();
        (validate(&registrar), read.appends()[0].entries[0].len())
    });
    let largest = largest.map_err(|e| e.to_string());
    equal("REQ-02", "largest-entry-ok", largest, Ok((Ok(0), 65_533)), "RGB takes an entry of 65533 bytes");
    refused("REQ-02", "larger-entry-refused", append(MAX_ENTRY + 1), "RGB cannot make the operation");
}

/// The creation time and the number of each append are in the contract, for programs that know nothing of names.
#[test]
fn a_log_says_when_it_began_and_counts_its_appends() {
    let mut registrar = registrar();
    let began = registrar.chain.time();
    for n in 0..3 {
        registrar.append(&[entry(&[sale("alice", n, 150)])]);
        let tx = registrar.write_move(None, &Form::default());
        registrar.mine(&tx);
    }
    registrar.link(Takes::Right);
    registrar.append(&[entry(&[sale("bob", 9, 150)])]);
    let numbers = |log: &OwnLog| {
        let known = log.bundles.iter().flat_map(|witness| &witness.bundle.known_transitions);
        let appends = known.filter(|known| known.transition.transition_type == APPEND);
        appends.map(|known| known.transition.nonce).collect::<Vec<_>>()
    };
    assert_eq!(registrar.logs.iter().map(numbers).collect::<Vec<_>>(), [vec![0, 1, 2], vec![0]]);
    assert_eq!(registrar.logs[0].genesis.timestamp, i64::from(began));
    assert!(registrar.logs[1].genesis.timestamp > i64::from(began));
    // a program that reads its own log again goes on with the same number
    let read = Log::read(NETWORK, &RULE_SET, &registrar.logs[0].file(&registrar.chain)).unwrap();
    assert_eq!(Rights::of(&read).number, 3);
    let names = registrar.logs.iter().map(|log| name_of(&log.genesis).unwrap()).collect::<Vec<_>>();
    assert_eq!(names, ["names".to_owned(), registrar.root().to_byte_array().to_lower_hex_string()]);
}

#[test]
fn rgb_takes_the_operations_of_a_log_and_no_other_form() {
    let one = entry(&[sale("alice", 1, 150)]);
    let two = [one.clone(), entry(&[Line::Key([9; 32])])];
    let accepted = |case: &str, registrar: &Registrar| {
        let known = Log::read(NETWORK, &RULE_SET, &registrar.log().file(&registrar.chain)).unwrap().txs().len();
        let found = (validate(registrar), known);
        equal("REQ-02", case, found, (Ok(0), registrar.log().bundles.len()), "accepted without a warning");
    };
    let mut good = registrar();
    good.append(&two[..1]);
    accepted("append-with-one-entry-ok", &good);
    good.append(&two);
    accepted("append-with-two-entries-ok", &good);
    for (case, takes_append_right) in
        [("link-that-takes-the-append-right-ok", true), ("link-without-the-append-right-ok", false)]
    {
        let mut registrar = good.clone();
        let (next, log) = (registrar.new_log(&regtest_rules(2)), registrar.log().clone());
        let link = log.operation(&Step::Link { next: next.id(), takes_append_right });
        assert_eq!(link.inputs.len(), 1 + usize::from(takes_append_right));
        let coins = [log.link_coin, log.log_coin];
        let tx = registrar.commit(
            vec![link],
            &coins[..1 + usize::from(takes_append_right)],
            &next.keys.public().link_address(),
            &Form::default(),
        );
        registrar.mine(&tx);
        accepted(case, &registrar);
    }
    let mut moved = good.clone();
    let coin = moved.link_coin();
    let tx = moved.write_move(Some(coin), &Form::default());
    moved.mine(&tx);
    let tx = moved.write_move(None, &Form::default());
    moved.mine(&tx);
    accepted("move-ok", &moved);

    type Change = fn(&mut Transition);
    let two_rights: Change = |operation| {
        let right = operation.assignments[&APPEND_RIGHT].as_declarative()[0].clone();
        let rights = Confined::<Vec<_>, 1, 65_535>::try_from(vec![right.clone(), right]).unwrap();
        *operation.assignments.get_mut(&APPEND_RIGHT).unwrap() = TypedAssigns::Declarative(rights.into());
    };
    let changes: [(&str, Change, &str); 3] = [
        ("append-without-an-entry-refused", |op| op.globals = GlobalState::default(), "SchemaGlobalStateOccurrences"),
        ("append-with-two-next-rights-refused", two_rights, "SchemaAssignmentOccurrences"),
        (
            "append-without-a-next-right-refused",
            |op| op.assignments = Assignments::default(),
            "SchemaAssignmentOccurrences",
        ),
    ];
    for (case, change, reason) in changes {
        let mut registrar = good.clone();
        let log = registrar.log().clone();
        let mut append = log.operation(&Step::Append(&two[..1]));
        change(&mut append);
        let tx = registrar.commit(vec![append], &[log.right_coin], &log.address(), &Form::default());
        registrar.mine(&tx);
        refused("REQ-02", case, validate(&registrar), reason);
        let read = Log::read(NETWORK, &RULE_SET, &registrar.log().file(&registrar.chain)).unwrap();
        assert!(read.has_ended() && read.appends().len() == 2, "{case}: the reader takes the operation");
    }
}

fn root_with(rules: &[u8]) -> Genesis {
    let mut genesis = registrar().log().genesis.clone();
    put_state(&mut genesis.globals, RULES, 2, rules);
    genesis
}

fn read_root(rules: &[u8]) -> Result<Log, LogError> {
    Log::new(NETWORK, &RULE_SET, &root_with(rules))
}

#[test]
fn each_bound_of_the_rules_field_has_its_own_refusal() {
    for (case, rules) in [("regtest-numbers-ok", regtest_rules(2)), ("recommended-numbers-ok", recommended_rules(3))] {
        let log = read_root(&rules.write()).unwrap();
        equal("REQ-06", case, *log.rules(), rules, "accepted with the same numbers");
    }
    let good = regtest_rules(2).write();
    let at = |place: usize, bytes: &[u8]| {
        let mut bad = good.clone();
        bad[place..place + bytes.len()].copy_from_slice(bytes);
        bad
    };
    let number = |place: usize, number: u32| at(place, &number.to_le_bytes());
    let long = [&good[..], &[0]].concat();
    let cases = [
        ("field-of-90-bytes-refused", good[..90].to_vec(), "the rules field has 90 bytes and not 91"),
        ("field-of-92-bytes-refused", long, "the rules field has 92 bytes and not 91"),
        ("depth-0-refused", at(32, &[0]), "the smallest confirmation depth is 0"),
        ("label-length-0-refused", at(33, &[0]), "the smallest length of a label is 0"),
        ("label-length-64-refused", at(34, &[64]), "the largest length of a label is 64, above 63"),
        ("label-range-refused", at(33, &[9, 8]), "the smallest length of a label, 9, is above the largest one, 8"),
        (
            "term-below-its-smallest-refused",
            number(35, 10),
            "the first maximum term, 10, is below the smallest one, 11",
        ),
        (
            "term-above-its-largest-refused",
            number(35, 111),
            "the first maximum term, 111, is above the largest one, 110",
        ),
        ("smallest-term-0-refused", number(39, 0), "the smallest maximum term is 0"),
        (
            "largest-term-above-525600-refused",
            number(43, 525_601),
            "the largest maximum term is 525601 blocks, above 525600",
        ),
        ("grace-below-its-smallest-refused", number(47, 3), "the first grace period, 3, is below the smallest one, 4"),
        ("grace-above-its-largest-refused", number(47, 27), "the first grace period, 27, is above the largest one, 26"),
        ("smallest-grace-0-refused", number(51, 0), "the smallest grace period is 0"),
        (
            "largest-grace-above-52560-refused",
            number(55, 52_561),
            "the largest grace period is 52561 blocks, above 52560",
        ),
        ("bad-offer-key-refused", at(59, &[0xff; 32]), "the first offer key is no valid x-only key"),
    ];
    for (case, rules, reason) in &cases {
        refused("REQ-06", case, read_root(rules), reason);
    }
    // each bound itself is allowed
    for bytes in [at(32, &[1]), at(33, &[63, 63]), number(35, 11), number(35, 110), number(47, 4), number(47, 26)] {
        read_root(&bytes).unwrap();
    }
    let largest = Rules {
        term: Limits { first: 1, smallest: 1, largest: 525_600 },
        grace: Limits { first: 1, smallest: 1, largest: 52_560 },
        ..regtest_rules(255)
    };
    assert_eq!(*read_root(&largest.write()).unwrap().rules(), largest);

    let mut other = root_with(&good);
    put_state(&mut other.globals, FORMAT, 1, b"rgb-names/2");
    refused(
        "REQ-06",
        "other-format-refused",
        Log::new(NETWORK, &RULE_SET, &other),
        "the format of the log is not rgb-names/1",
    );
    let signet = Log::new(ChainNet::BitcoinSignet, &RULE_SET, &root_with(&good));
    refused(
        "REQ-06",
        "wrong-network-refused",
        signet,
        "the genesis is for the network BitcoinRegtest and not for BitcoinSignet",
    );
    let rule_set = Log::new(NETWORK, &[0x12; 32], &root_with(&good));
    assert_eq!(rule_set.unwrap_err().to_string(), "the rules field names another rule set");
}

fn bytes(value: &Value) -> Vec<u8> {
    Vec::from_hex(value.as_str().unwrap()).unwrap()
}

fn id(value: &Value) -> Id {
    bytes(value).try_into().unwrap()
}

fn number(value: &Value) -> u32 {
    value.as_u64().unwrap().try_into().unwrap()
}

fn first_coin(value: &Value) -> FirstCoin {
    let txid = value["coin"]["txid"].as_str().unwrap().parse().unwrap();
    FirstCoin {
        first_coin: OutPoint::new(txid, number(&value["coin"]["vout"])),
        time: value["time"].as_i64().unwrap(),
        random_number: value["random"].as_str().unwrap().parse().unwrap(),
    }
}

fn line(value: &Value) -> Line {
    let label = || value["label"].as_str().unwrap().into();
    match value["kind"].as_str().unwrap() {
        "sale" => Line::Sale { label: label(), first: first_coin(value), end: number(&value["end"]) },
        "renewal" => Line::Renewal { label: label(), token: id(&value["token"]), end: number(&value["end"]) },
        "key" => Line::Key(id(&value["key"])),
        "settings" => {
            Line::Settings { term: number(&value["term"]), grace: number(&value["grace"]), terms: id(&value["terms"]) }
        }
        "zone" => Line::Zone { label: label(), root: id(&value["root"]) },
        other => panic!("the vectors have the kind {other}"),
    }
}

#[test]
fn entries_and_rules_fields_have_the_bytes_of_the_vectors() {
    let vectors: Value = serde_json::from_str(ENTRIES).unwrap();
    for (kind, case) in
        [("sale", "sale-equal"), ("renewal", "renewal-equal"), ("key", "key-equal"), ("settings", "settings-equal")]
    {
        let entries = vectors["entries"].as_array().unwrap().iter();
        let entries: Vec<_> = entries.filter(|entry| entry["lines"][0]["kind"] == kind).collect();
        assert!(entries.len() >= 2, "the vectors have an entry with one line and one with more");
        let lines: Vec<Vec<_>> =
            entries.iter().map(|entry| entry["lines"].as_array().unwrap().iter().map(line).collect()).collect();
        let hex: Vec<_> = entries.iter().map(|entry| bytes(&entry["hex"])).collect();
        let written: Vec<_> = lines.iter().map(|lines| write_entry(lines).unwrap()).collect();
        let read: Vec<_> = hex.iter().map(|entry| read_entry(entry).unwrap()).collect();
        let fact = format!("{} entries, written and read", hex.len());
        equal("REQ-10", case, (written, read), (hex, lines), fact);
    }
    let rules = vectors["rules"].as_array().unwrap();
    let limits = |value: &Value| {
        let [first, smallest, largest] = ["first", "smallest", "largest"].map(|key| number(&value[key]));
        Limits { first, smallest, largest }
    };
    let values: Vec<_> = rules
        .iter()
        .map(|value| Rules {
            rule_set: id(&value["ruleSet"]),
            smallest_depth: number(&value["smallestDepth"]).try_into().unwrap(),
            smallest_label: number(&value["label"]["smallest"]).try_into().unwrap(),
            largest_label: number(&value["label"]["largest"]).try_into().unwrap(),
            term: limits(&value["term"]),
            grace: limits(&value["grace"]),
            offer_key: value["offerKey"].as_str().unwrap().parse().unwrap(),
        })
        .collect();
    let hex: Vec<_> = rules.iter().map(|value| bytes(&value["hex"])).collect();
    let written: Vec<_> = values.iter().map(Rules::write).collect();
    let read: Vec<_> = hex.iter().map(|bytes| Rules::read(bytes, &RULE_SET).unwrap()).collect();
    let fact = format!("{} fields, written and read", hex.len());
    assert!(hex.len() > 1);
    equal("REQ-10", "rules-field-equal", (written, read), (hex, values), fact);

    let no_effect = vectors["noEffect"].as_array().unwrap();
    assert!(no_effect.len() > 5);
    for entry in no_effect {
        assert!(read_entry(&bytes(&entry["hex"])).is_none_or(|lines| lines.is_empty()), "{}", entry["why"]);
    }
}

#[test]
fn a_reader_has_a_confirmation_depth_of_its_own() {
    let networks = ["mainnet", "signet", "testnet3", "regtest"].map(|name| network(name).expect("a network"));
    let found = [None, Some(1), Some(12)].map(|wanted| networks.map(|network| reader_depth(network, wanted)));
    let fact = format!("without a wish {:?} on mainnet, signet, testnet and regtest", found[0]);
    equal("REQ-132", "six-without-a-wish", found, [[6, 6, 6, 1], [1; 4], [12; 4]], fact);
}

#[test]
fn an_entry_needs_lines_of_one_kind_that_fit() {
    let label = |length: usize| Line::Renewal { label: vec![b'a'; length], token: [0; 32], end: 1 };
    assert_eq!(write_entry(&[]), Err(EntryError::NoLine));
    assert_eq!(write_entry(&[Line::Key([1; 32]), label(1)]), Err(EntryError::OtherKind));
    assert_eq!(write_entry(&[label(256)]), Err(EntryError::Label(256)));
    assert_eq!(read_entry(&write_entry(&[label(255)]).unwrap()), Some(vec![label(255)]));
    assert_eq!(write_entry(&vec![Line::Key([1; 32]); 2_047]).unwrap().len(), 65_505);
    assert_eq!(write_entry(&vec![Line::Key([1; 32]); 2_048]), Err(EntryError::TooLong(65_537)));
}

#[test]
fn both_ways_to_a_token_give_the_vectors() {
    let vectors: Value = serde_json::from_str(TOKENS).unwrap();
    let tokens = vectors["tokens"].as_array().unwrap();
    assert!(tokens.len() >= 4);
    for value in tokens {
        let (net, root) = (network(value["network"].as_str().unwrap()).unwrap(), id(&value["root"]));
        let (label, first) = (value["label"].as_str().unwrap(), first_coin(value));
        let by_fields = token_genesis(&root, net, label, &first).unwrap();
        assert_eq!(by_fields.contract_id().to_byte_array().to_lower_hex_string(), value["token"].as_str().unwrap());
        assert_eq!(by_fields, sold_token(&root, net, label, &first).unwrap().into_consignment().genesis);
    }
}

#[test]
fn the_token_of_a_sale_has_the_genesis_of_the_builder() {
    let mut dice = Dice(Dice::seed());
    println!("seed {}", dice.0);
    let networks = ["mainnet", "testnet3", "testnet4", "signet", "regtest"].map(|name| network(name).unwrap());
    let letters: Vec<char> = "abcdefghijklmnopqrstuvwxyz0123456789-".chars().collect();
    let mut count = 0;
    while count < 1_000 {
        let label: String = (0..1 + dice.below(63)).map(|_| dice.pick(&letters)).collect();
        // a random label can have the form of an alias
        if check_form(&label).is_err() {
            continue;
        }
        let (root, net) = (dice.bytes(), dice.pick(&networks));
        let [vout, time, random_number] = [dice.wide(), dice.wide(), dice.wide()];
        let mut coin = OutPoint::new(Txid::from_byte_array(dice.bytes()), vout as u32);
        if dice.one_in(4) {
            coin.vout = dice.pick(&[0, u32::MAX]);
        }
        let first = FirstCoin { first_coin: coin, time: time as i64, random_number };
        let (fields, builder) = (token_genesis(&root, net, &label, &first), sold_token(&root, net, &label, &first));
        match (fields, builder) {
            (Ok(fields), Ok(builder)) => assert_eq!(fields, builder.into_consignment().genesis, "{label} {first:?}"),
            (fields, builder) => panic!("{label} {first:?}: {fields:?}, {}", builder.is_ok()),
        }
        count += 1;
    }
}

fn is_spent(tx: &Transaction, spent: &[TxOut]) -> bool {
    let utxo = |output: &TxOut| bitcoinconsensus::Utxo {
        script_pubkey: output.script_pubkey.as_bytes().as_ptr(),
        script_pubkey_len: output.script_pubkey.len().try_into().unwrap(),
        value: output.value.to_sat().try_into().unwrap(),
    };
    let (raw, all) = (serialize(tx), spent.iter().map(utxo).collect::<Vec<_>>());
    let verify = |(n, output): (usize, &TxOut)| {
        bitcoinconsensus::verify(output.script_pubkey.as_bytes(), output.value.to_sat(), &raw, Some(&all), n)
    };
    spent.iter().enumerate().all(|input| verify(input).is_ok())
}

#[test]
fn two_of_three_keys_spend_the_addresses_of_a_log() {
    let (log, link) = (TestKeys::default().public().log_address(), TestKeys::default().public().link_address());
    assert_eq!(log.to_hex_string(), "51204ffb8e597e450e38a09355dd63f8ea4d58ddb93754fa19ee86b2826b95a00165");
    assert_eq!(link.to_hex_string(), "5120c54ed98bf9d152f2ccef56e76988aaf657a59217c40be7d982eda8f72ec91615");
    let offer_key = key_pair(OFFER_KEY).x_only_public_key().0.to_string();
    assert_eq!(offer_key, "989c0b76cb563971fdc9bef31ec06c3560f3249d6ee9e5d83c57625596e05f6f");

    let (secp, keys) = (Secp256k1::new(), TestKeys::default().public());
    let output = |script: &ScriptBuf| TxOut { value: Amount::from_sat(1_000), script_pubkey: script.clone() };
    let input = |vout| bitcoin::TxIn {
        previous_output: OutPoint::new(Txid::from_byte_array([7; 32]), vout),
        ..Default::default()
    };
    let tx = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![input(0), input(1)],
        output: vec![output(&log)],
    };
    for (leaf, script, signers) in
        [(Leaf::Daily, &log, [1, 2, 3]), (Leaf::Offline, &log, [4, 5, 6]), (Leaf::Link, &link, [4, 5, 6])]
    {
        let spent = [output(script), output(script)];
        let with = |signers: &[u8]| -> Result<Transaction, SpendError> {
            let mut signed = tx.clone();
            for (n, input) in signed.input.iter_mut().enumerate() {
                let hash = keys.signature_hash(&tx, &spent, n, leaf)?;
                let signatures: Vec<_> =
                    signers.iter().map(|key| secp.sign_schnorr_no_aux_rand(&hash, &key_pair(*key))).collect();
                input.witness = keys.witness(leaf, &hash, &signatures)?;
            }
            Ok(signed)
        };
        let [a, b, c] = signers;
        for pair in [&[a, b][..], &[b, a], &[a, c], &[c, b], &[a, b, c]] {
            assert!(is_spent(&with(pair).unwrap(), &spent), "{leaf:?} {pair:?}");
        }
        for (bad, count) in [(&[a][..], 1), (&[a, a], 1), (&[7, 8], 0), (&[a, 7], 1)] {
            assert_eq!(with(bad).unwrap_err(), SpendError::Signatures(count), "{leaf:?} {bad:?}");
        }
        // the interpreter itself refuses a witness with one signature
        let mut one = with(&[a, b]).unwrap();
        let mut items: Vec<_> = one.input[0].witness.iter().map(<[u8]>::to_vec).collect();
        items[1].clear();
        one.input[0].witness = Witness::from_slice(&items);
        assert!(!is_spent(&one, &spent));
        assert_eq!(keys.signature_hash(&tx, &spent[..1], 0, leaf), Err(SpendError::Outputs));
        assert_eq!(keys.witness(leaf, &Message::from_digest([1; 32]), &[]), Err(SpendError::Signatures(0)));
    }
}

#[test]
fn the_registrar_signs_what_the_interpreter_takes() {
    let mut registrar = registrar();
    let address = registrar.log().address();
    let entries = [entry(&[sale("alice", 1, 150)])];
    for offline in [false, true] {
        let tx = registrar.write(&entries, &Form { offline, ..Form::default() });
        registrar.mine(&tx);
        let spent = TxOut { value: tx.output[1].value, script_pubkey: address.clone() };
        assert!(is_spent(&tx, &[spent]));
    }
}

#[test]
fn the_writer_makes_the_transactions_of_a_registrar() {
    let mut registrar = registrar();
    let entries = [entry(&[sale("alice", 1, 150)])];
    let stored =
        |registrar: &Registrar| Log::read(NETWORK, &RULE_SET, &registrar.logs[0].file(&registrar.chain)).unwrap();
    // the same transaction without its signatures, and the size of the signed one
    let compare = |signed: &Transaction, written: WitnessBundle, size: usize| {
        assert_eq!(written.tx.compute_txid(), signed.compute_txid());
        assert_eq!(signed.vsize(), size);
        assert_eq!((signed.version, signed.output.len()), (Version::TWO, 2));
        assert!(signed.input.iter().all(|input| input.sequence.to_consensus_u32() == 0xffff_fffd));
        assert!(signed.output[0].script_pubkey.is_op_return() && signed.output[0].value == Amount::ZERO);
    };
    let value = Amount::from_sat(10_000);
    let (log, height) = (stored(&registrar), registrar.chain.height());
    let tx = registrar.write(&entries, &Form::default());
    assert_eq!((tx.lock_time.to_consensus_u32(), &tx.output[1].script_pubkey), (height, log.address()));
    compare(&tx, writer::append(&log, &entries, &[], value, height).unwrap(), 214);
    registrar.mine(&tx);

    let (log, refill) = (stored(&registrar), registrar.coin(registrar.log().address()));
    let tx = registrar.write(&entries, &Form { inputs: vec![refill], ..Form::default() });
    compare(&tx, writer::append(&log, &entries, &[refill], value, height + 1).unwrap(), 330);
    registrar.mine(&tx);

    let (log, link_address) = (stored(&registrar), registrar.log().keys.public().link_address());
    let tx = registrar.write_move(None, &Form::default());
    compare(&tx, writer::move_link(&log, &[], &link_address, value).unwrap(), 206);
    registrar.mine(&tx);

    let log = stored(&registrar);
    let coin = log.last(2).1.unwrap();
    assert_eq!((log.append_coin(), log.link_coin()), (Some(coin), Some(OutPoint::new(tx.compute_txid(), 1))));
    registrar.keys = TestKeys::new([11, 12, 13], [4, 5, 6]);
    for (takes, coins, size) in
        [(Takes::Right, &[coin][..], 322), (Takes::Coin, &[coin], 322), (Takes::Nothing, &[], 206)]
    {
        let mut registrar = registrar.clone();
        let next = registrar.new_log(&regtest_rules(2));
        let (id, to) = (next.id(), next.address());
        let written = writer::link(&log, id, takes == Takes::Right, coins, &to, value).unwrap();
        compare(&registrar.write_link(next, takes, &Form::default()), written, size);
        let own = writer::link(&log, id, takes == Takes::Right, coins, log.address(), value);
        assert_eq!(own.unwrap_err(), WriteError::LinkPaysLog);
    }
}

#[test]
fn the_writer_refuses_what_a_log_cannot_take() {
    let mut registrar = registrar();
    let read =
        |registrar: &Registrar| Log::read(NETWORK, &RULE_SET, &registrar.logs[0].file(&registrar.chain)).unwrap();
    let value = Amount::from_sat(10_000);
    let (entries, elsewhere) = ([entry(&[Line::Key([3; 32])])], registrar.link_coin());
    let refusal = writer::append(&read(&registrar), &[], &[], value, 5).unwrap_err();
    assert!(matches!(refusal, WriteError::Refused(Refused::Schema(_))), "{refusal}");
    let (output, lock) = (TxOut { value, script_pubkey: registrar.log().address() }, LockTime::ZERO);
    let without_coin = writer::write(&read(&registrar), &[Step::Append(&entries)], &[elsewhere], output, lock);
    assert!(matches!(without_coin, Err(WriteError::Refused(Refused::Seal(_)))));
    // an append whose next right stands on another output ends the log
    let tx = registrar.write(&entries, &Form { next: Next::Coin(elsewhere), ..Form::default() });
    registrar.mine(&tx);
    let log = read(&registrar);
    assert_eq!((log.has_ended(), log.append_coin()), (true, Some(elsewhere)));
    assert_eq!(writer::append(&log, &entries, &[], value, 5).unwrap_err(), WriteError::NoAppendRight);
    registrar.link(Takes::Nothing);
    let (log, to) = (read(&registrar), ScriptBuf::new());
    assert_eq!(writer::move_link(&log, &[], &to, value).unwrap_err(), WriteError::NoLinkRight);
    assert_eq!(writer::link(&log, log.id(), false, &[], &to, value).unwrap_err(), WriteError::NoLinkRight);

    let bad = Rules { smallest_depth: 0, ..regtest_rules(2) };
    let [one, two] = [0, 1].map(|vout| OutPoint::new(Txid::from_byte_array([7; 32]), vout));
    let genesis = |rules: &Rules, coin| writer::genesis(NETWORK, rules, None, &to, one, coin, 0);
    assert_eq!(genesis(&bad, two).unwrap_err(), WriteError::Log(LogError::Rules(RulesError::Depth)));
    refused("REQ-01", "one-coin-for-both-rights-refused", genesis(&regtest_rules(2), one), "need two coins");
}

#[test]
fn a_file_is_read_with_a_limit_and_without_bytes_behind_it() {
    let mut registrar = registrar();
    let txs: Vec<_> = (1..4).map(|n| registrar.append(&[entry(&[sale("alice", n, 150)])])).collect();
    let whole = registrar.log().file(&registrar.chain);
    let bytes = file::save(&whole).unwrap();
    assert_eq!(file::load(&bytes, bytes.len()).unwrap(), whole);
    let error = |bytes: &[u8], limit| file::load(bytes, limit).unwrap_err().to_string();
    assert_eq!(
        error(&bytes, bytes.len() - 1),
        format!("the file has {0} bytes, and the limit is {1}", bytes.len(), bytes.len() - 1)
    );
    assert_eq!(error(&[&bytes[..], &[0, 0]].concat(), file::MAX_FILE), "2 bytes follow the transfer");
    assert!(error(&bytes[..bytes.len() - 1], file::MAX_FILE).starts_with("the file is no RGB transfer"));
    assert!(error(b"", file::MAX_FILE).starts_with("the file is no RGB transfer"));

    let part =
        |after, most| file::part(&whole, after, most).map(|part| part.bundles.iter().map(|w| w.witness_id()).collect());
    assert_eq!(part(None, 2), Some(txs[..2].to_vec()));
    assert_eq!(part(Some(txs[0]), 9), Some(txs[1..].to_vec()));
    assert_eq!(part(Some(txs[2]), 9), Some(vec![]));
    assert_eq!(part(Some(Txid::from_byte_array([7; 32])), 9), None::<Vec<_>>);
}

#[test]
fn a_log_that_goes_back_is_the_log_that_was_there() {
    let mut registrar = registrar();
    registrar.append(&[entry(&[sale("alice", 1, 150)])]);
    let coin = registrar.link_coin();
    let tx = registrar.write_move(Some(coin), &Form::default());
    registrar.mine(&tx);
    registrar.append(&[entry(&[Line::Key([3; 32])])]);
    let first = registrar.log().clone();
    let next = registrar.new_log(&regtest_rules(2));
    let tx = registrar.write_link(next, Takes::Right, &Form::default());
    registrar.mine(&tx);
    let bundles = registrar.logs[0].bundles.clone();
    let mut log = Log::new(NETWORK, &RULE_SET, &first.genesis).unwrap();
    let mut states = vec![log.clone()];
    for witness in &bundles {
        log.add(witness).unwrap();
        states.push(log.clone());
    }
    assert_eq!((log.appends().len(), log.moves().len(), log.link().is_some()), (2, 1, true));
    assert_eq!(states[3].link_coin(), Some(coin));
    assert_eq!((log.link_coin(), log.last(2).1), (None, Some(OutPoint::new(bundles[2].tx.compute_txid(), 1))));
    for at in (0..bundles.len()).rev() {
        log.cut(at);
        assert_eq!(log, states[at], "cut at {at}");
    }
    // the second append spends the right that the first one gives
    let refusal = log.add(&bundles[2]).unwrap_err();
    assert!(matches!(refusal, Refused::NoRight(right) if right.ty == APPEND_RIGHT), "{refusal}");
    assert_eq!(log, states[0]);
}

#[test]
fn the_same_input_gives_the_same_bytes() {
    let write = || {
        let mut registrar = registrar();
        registrar.append(&[entry(&[sale("alice", 1, 150)]), entry(&[Line::Key([3; 32])])]);
        let tx = registrar.write_move(None, &Form::default());
        registrar.mine(&tx);
        registrar.link(Takes::Right);
        registrar.logs.iter().map(|log| file::save(&log.file(&registrar.chain)).unwrap()).collect::<Vec<_>>()
    };
    assert_eq!(write(), write());
}
