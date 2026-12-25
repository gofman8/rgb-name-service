//! A copy with the answers of this reader as one line of JSON, for a reader in another language.
//!
//! The line has the fields `name`, `copy` and `answers`. IDs of contracts and tokens, keys and bytes are hexadecimal in
//! the order of their bytes; transaction IDs and Merkle hashes have the usual form, which reverses the bytes.
use std::collections::BTreeSet;

use amplify::ByteArray;
use bitcoin::consensus::encode::serialize_hex;
use bitcoin::{OutPoint, Transaction, Txid};
use rgb_names::audit_log::schema::{
    ADDRESS, APPEND, APPEND_RIGHT, ENTRY, FORMAT, LINK, LINK_RIGHT, MOVE, NEXT_LOG, RULES,
};
use rgb_names::audit_log::{Line, Log, read_entry};
use rgb_names::root::network_name;
use rgb_names::token::token_genesis;
use rgb_names_chain::chain::Chain;
use rgb_names_verify::logs::{Copy, Names, Says};
use rgbstd::containers::{SpvProof, Transfer};
use rgbstd::rgbcore::seals::txout::TxPtr;
use rgbstd::{GlobalState, GlobalStateType, GraphSeal, Operation, Transition};
use serde_json::{Map, Value, json};

use crate::files::Files;
use crate::operator::seal;

/// The bytes of the length in front of a short text, and of a longer value.
const SHORT: usize = 1;
const LONG: usize = 2;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The contents of the states of this type. `length`: the bytes of the length in front of each one.
fn contents(globals: &GlobalState, ty: GlobalStateType, length: usize) -> Vec<&[u8]> {
    let values = globals.get(&ty).into_iter().flat_map(|values| values.iter());
    values.map(|value| value.as_unconfined().get(length..).unwrap_or_default()).collect()
}

fn proof(proof: &SpvProof) -> Value {
    let merkle: Vec<_> = proof.merkle.iter().map(ToString::to_string).collect();
    json!({ "height": proof.block_height.get(), "pos": proof.pos, "merkle": merkle })
}

fn transaction(tx: &Transaction, shown: Option<&SpvProof>) -> Map<String, Value> {
    Map::from_iter([("tx".into(), json!(serialize_hex(tx))), ("proof".into(), json!(shown.map(proof)))])
}

fn operation(operation: &Transition) -> Value {
    let (kind, right) = match operation.transition_type {
        APPEND => ("append", APPEND_RIGHT),
        LINK => ("link", LINK_RIGHT),
        MOVE => ("move", LINK_RIGHT),
        _ => ("unknown", LINK_RIGHT),
    };
    let seal = seal(operation, right).map(|seal: GraphSeal| match seal.txid {
        TxPtr::WitnessTx => format!("own:{}", seal.vout.into_u32()),
        TxPtr::Txid(txid) => format!("{txid}:{}", seal.vout.into_u32()),
    });
    let spent = operation.inputs.into_iter().find(|input| input.ty == APPEND_RIGHT);
    let mut value = json!({
        "kind": kind,
        "id": operation.id().to_string(),
        "spendsAppendRightOf": spent.map(|input| input.op.to_string()),
        "seal": seal,
    });
    if kind == "append" {
        let entries: Vec<_> = contents(&operation.globals, ENTRY, LONG).into_iter().map(hex).collect();
        value["entries"] = json!(entries);
    }
    if kind == "link" {
        value["nextLog"] = json!(contents(&operation.globals, NEXT_LOG, 0).first().map(|id| hex(id)));
    }
    value
}

/// Everything that a reader needs of one file. None: its genesis is refused.
fn log(files: &Files, file: &Transfer) -> Option<Value> {
    let genesis = &file.genesis;
    let mut log = Log::new(files.network, &files.rule_set, genesis).ok()?;
    let field = |ty, length| contents(&genesis.globals, ty, length).first().copied().unwrap_or_default();
    let coin = |ty| {
        let seal = genesis.assignments.get(&ty)?.as_declarative().first()?.revealed_seal()?;
        Some(OutPoint::new(seal.txid, seal.vout.into_u32()).to_string())
    };
    let bundles = file.bundles.iter().map(|witness| {
        let mut bundle = transaction(&witness.tx, witness.spv_proof.as_ref());
        let known = witness.bundle.known_transitions.iter().map(|known| operation(&known.transition));
        bundle.insert("accepted".into(), json!(log.add(witness).is_ok()));
        bundle.insert("operations".into(), known.collect());
        Value::Object(bundle)
    });
    let bundles: Vec<_> = bundles.collect();
    Some(json!({
        "id": hex(&genesis.contract_id().to_byte_array()),
        "network": network_name(genesis.chain_net),
        "genesis": genesis.id().to_string(),
        "format": String::from_utf8_lossy(field(FORMAT, SHORT)),
        "rules": hex(field(RULES, LONG)),
        "address": hex(field(ADDRESS, LONG)),
        "appendCoin": coin(APPEND_RIGHT),
        "linkCoin": coin(LINK_RIGHT),
        "bundles": bundles,
    }))
}

/// The token of each sale line with a label that a token can have.
fn tokens(files: &Files, copy: &Copy) -> Value {
    let entries = copy.logs.values().flat_map(|log| log.appends()).flat_map(|append| &append.entries);
    let sales = entries.filter_map(|entry| read_entry(entry)).flatten().filter_map(|line| {
        let Line::Sale { label, first, .. } = line else { return None };
        let label = String::from_utf8(label).ok()?;
        let genesis = token_genesis(&files.root.to_byte_array(), files.network, &label, &first).ok()?;
        let name = format!("{label}|{}|{}|{}", first.first_coin, first.time, first.random_number);
        Some((name, json!(hex(&genesis.contract_id().to_byte_array()))))
    });
    Value::Object(sales.collect())
}

/// What the chain says about each coin and each height that a reader of the copy can ask for.
fn answers_of_the_chain(files: &Files, copy: &Copy, chain: &impl Chain) -> Value {
    let bundles = files.logs.iter().flat_map(|file| file.bundles.iter());
    let made = bundles.map(|witness| witness.tx.compute_txid()).chain(files.others.iter().map(|tx| tx.id()));
    let made = made.map(|tx: Txid| OutPoint::new(tx, 1));
    let coins: BTreeSet<_> = made.chain(copy.logs.values().filter_map(|log| log.last(0).1)).collect();
    let unspent = |coin, waiting| chain.unspent(coin, waiting).expect("the chain answers");
    let coins: Map<_, _> =
        coins.into_iter().map(|coin| (coin.to_string(), json!([unspent(coin, false), unspent(coin, true)]))).collect();
    let bundles = files.logs.iter().flat_map(|file| file.bundles.iter());
    let proofs = bundles.filter_map(|witness| witness.spv_proof.as_ref());
    let proofs = proofs.chain(files.others.iter().filter_map(|tx| tx.proof.as_ref()));
    let heights: BTreeSet<u32> = proofs.map(|proof| proof.block_height.get()).collect();
    let header = |height| chain.header(height).expect("the chain answers");
    let headers: Map<_, _> = heights
        .into_iter()
        .filter_map(|height| Some((height.to_string(), json!(serialize_hex(&header(height)?)))))
        .collect();
    json!({ "height": chain.tip(), "old": chain.old(), "headers": headers, "coins": coins })
}

fn answers(names: &Names, labels: &[&str]) -> Value {
    let answer = |label: &str| match names.says(label.as_bytes()) {
        Says::Held(held) => {
            let token = names.token(label.as_bytes(), &held).expect("a held name has a token");
            json!({ "token": hex(&token.to_byte_array()), "end": held.end, "last": held.last })
        }
        other => json!(other.to_string()),
    };
    let sold = names.now.names.keys().chain(names.later.names.keys());
    let sold = sold.map(|label| String::from_utf8_lossy(label).into_owned());
    let all: BTreeSet<_> = sold.chain(labels.iter().map(ToString::to_string)).collect();
    let all: Map<_, _> = all.into_iter().map(|label| (label.clone(), answer(&label))).collect();
    json!({
        "names": all,
        "key": hex(&names.key),
        "links": names.links,
        "all": names.all,
        "deep": names.deep,
        "coin": names.coin.map(|coin| coin.to_string()),
        "log": names.log.map(|id| hex(&id.to_byte_array())),
    })
}

/// One line with the copy, what the chain says about it, and the answers for each sold name and for `labels`.
pub fn export(name: &str, files: &Files, labels: &[&str], chain: &impl Chain) -> String {
    let (copy, names) = (files.copy(), files.read(None, chain).expect("the files hold the root"));
    let mut seen = BTreeSet::new();
    let logs = files.logs.iter().filter(|file| seen.insert(file.genesis.contract_id()));
    let logs: Vec<_> = logs.filter_map(|file| log(files, file)).collect();
    let others = files.others.iter().map(|tx| Value::Object(transaction(tx.tx(), tx.proof.as_ref())));
    let line = json!({
        "name": name,
        "copy": {
            "root": hex(&files.root.to_byte_array()),
            "network": network_name(files.network),
            "ruleSet": hex(&files.rule_set),
            "logs": logs,
            "others": others.collect::<Vec<_>>(),
            "tokens": tokens(files, &copy),
            "chain": answers_of_the_chain(files, &copy, chain),
        },
        "answers": answers(&names, labels),
    });
    line.to_string()
}
