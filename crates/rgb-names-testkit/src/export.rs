//! A copy with the answers for it as one line of JSON, for a reader in another language.
//!
//! The line has the fields `name`, `copy` and `answers`. IDs of contracts and tokens, keys and bytes are hexadecimal in
//! the order of their bytes; transaction IDs and Merkle hashes have the usual form, which reverses the bytes.
use std::collections::{BTreeSet, HashMap};

use amplify::ByteArray;
use bitcoin::consensus::encode::serialize_hex;
use bitcoin::{OutPoint, Transaction, Txid};
use rgb_names::audit_log::schema::{
    ADDRESS, APPEND, APPEND_RIGHT, ENTRY, FORMAT, LINK, LINK_RIGHT, MOVE, NAME, NEXT_LOG, RULES,
};
use rgb_names::audit_log::{FirstCoin, Line, Log, LogError, read_entry};
use rgb_names::root::network_name;
use rgb_names::token::token_genesis;
use rgb_names_chain::chain::Chain;
use rgb_names_verify::logs::{Copy, Known, Names, Says};
use rgbstd::containers::{SpvProof, Transfer};
use rgbstd::rgbcore::seals::txout::TxPtr;
use rgbstd::{Genesis, GlobalState, GlobalStateType, GraphSeal, OpId, Operation, Transition};
use serde_json::{Map, Value, json};

use crate::files::Files;
use crate::forge::accepted_by_rgb;
use crate::registrar::seal;

/// The bytes of the length in front of a short text, and of a longer value.
const SHORT: usize = 1;
const LONG: usize = 2;

pub(crate) fn hex(bytes: &[u8]) -> String {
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

/// A genesis that is checked once, with its ID.
struct Checked {
    genesis: Genesis,
    id: OpId,
    log: Result<Log, LogError>,
}

/// What the copies of one root have in common: a genesis is checked once, and a token is computed once.
#[derive(Default)]
pub struct Shared {
    logs: Vec<Checked>,
    tokens: HashMap<(Vec<u8>, FirstCoin), Option<String>>,
    known: Known,
}

/// The files as a reader takes them, and for each one the ID of its genesis and the verdict of RGB on each transaction.
/// None: the genesis is no log for RGB.
pub struct Taken {
    pub copy: Copy,
    verdicts: Vec<Option<(OpId, Vec<bool>)>>,
}

impl Taken {
    /// It gives the same copy as `Files::copy`. All files have to be for the root, network and rule set of `shared`.
    pub fn new(files: &Files, shared: &mut Shared) -> Self {
        let mut copy = Copy { others: files.others.clone(), depth: files.depth, ..Default::default() };
        let verdicts = files.logs.iter().map(|file| {
            let found = shared.logs.iter().position(|checked| checked.genesis == file.genesis);
            let at = found.unwrap_or_else(|| {
                let log = Log::new(files.network, &files.rule_set, &file.genesis);
                shared.logs.push(Checked { genesis: file.genesis.clone(), id: file.genesis.id(), log });
                shared.logs.len() - 1
            });
            let id = shared.logs[at].id;
            match shared.logs[at].log.clone() {
                Ok(mut log) => {
                    let verdicts = file.bundles.iter().map(|witness| log.take(witness).is_ok()).collect();
                    copy.logs.entry(log.id()).or_insert(log);
                    Some((id, verdicts))
                }
                // the other reader has to refuse this genesis by itself
                Err(LogError::Network { .. } | LogError::Format | LogError::Rules(_)) => {
                    let accepted = accepted_by_rgb(file);
                    Some((id, (0..file.bundles.len()).map(|at| accepted.contains(&at)).collect()))
                }
                Err(LogError::Schema | LogError::Genesis(_)) => None,
            }
        });
        let verdicts = verdicts.collect();
        Taken { copy, verdicts }
    }

    pub fn read(&self, files: &Files, shared: &Shared, chain: &impl Chain) -> Names {
        files.read_copy(&self.copy, None, &shared.known, chain).expect("the files hold the root")
    }
}

/// Everything that a reader needs of one file.
fn log(file: &Transfer, id: OpId, verdicts: &[bool]) -> Value {
    let genesis = &file.genesis;
    let field = |ty, length| contents(&genesis.globals, ty, length).first().copied().unwrap_or_default();
    let coin = |ty| {
        let seal = genesis.assignments.get(&ty)?.as_declarative().first()?.revealed_seal()?;
        Some(OutPoint::new(seal.txid, seal.vout.into_u32()).to_string())
    };
    let bundles = file.bundles.iter().zip(verdicts).map(|(witness, accepted)| {
        let mut bundle = transaction(&witness.tx, witness.spv_proof.as_ref());
        let known = witness.bundle.known_transitions.iter().map(|known| operation(&known.transition));
        bundle.insert("accepted".into(), json!(accepted));
        bundle.insert("operations".into(), known.collect());
        Value::Object(bundle)
    });
    let bundles: Vec<_> = bundles.collect();
    json!({
        "id": hex(&id.to_byte_array()),
        "network": network_name(genesis.chain_net),
        "genesis": id.to_string(),
        "name": String::from_utf8_lossy(field(NAME, SHORT)),
        "format": String::from_utf8_lossy(field(FORMAT, SHORT)),
        "rules": hex(field(RULES, LONG)),
        "address": hex(field(ADDRESS, LONG)),
        "appendCoin": coin(APPEND_RIGHT),
        "linkCoin": coin(LINK_RIGHT),
        "bundles": bundles,
    })
}

/// The token of each sale line with a label that a token can have.
fn tokens(files: &Files, copy: &Copy, shared: &mut Shared) -> Value {
    let entries = copy.logs.values().flat_map(|log| log.appends()).flat_map(|append| &append.entries);
    let sales = entries.filter_map(|entry| read_entry(entry)).flatten().filter_map(|line| {
        let Line::Sale { label, first, .. } = line else { return None };
        let name = str::from_utf8(&label).ok()?;
        let name = format!("{name}|{}|{}|{}", first.first_coin, first.time, first.random_number);
        let token = shared.tokens.entry((label, first)).or_insert_with_key(|(label, first)| {
            let genesis = token_genesis(&files.root.to_byte_array(), files.network, str::from_utf8(label).ok()?, first);
            Some(hex(&genesis.ok()?.contract_id().to_byte_array()))
        });
        Some((name, json!(token.as_ref()?)))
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

/// The answers of this reader for each sold name and for `labels`.
pub fn answers(names: &Names, labels: &[&str]) -> Value {
    let answer = |label: &str| match names.says(label.as_bytes()) {
        Says::Held(held) => {
            let token = names.token(label.as_bytes(), &held).expect("a held name has a token");
            let mut answer = json!({ "token": hex(&token.to_byte_array()), "end": held.end, "last": held.last });
            if let Some(zone) = names.now.zones.get(label.as_bytes()) {
                answer["zone"] = json!(hex(zone));
            }
            answer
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

/// The files and what the chain says about them.
pub fn input(files: &Files, taken: &Taken, shared: &mut Shared, chain: &impl Chain) -> Value {
    let logs = files.logs.iter().zip(&taken.verdicts);
    let logs = logs.filter_map(|(file, taken)| taken.as_ref().map(|(id, verdicts)| log(file, *id, verdicts)));
    let logs: Vec<_> = logs.collect();
    let others = files.others.iter().map(|tx| Value::Object(transaction(tx.tx(), tx.proof.as_ref())));
    json!({
        "root": hex(&files.root.to_byte_array()),
        "network": network_name(files.network),
        "ruleSet": hex(&files.rule_set),
        "depth": files.depth,
        "logs": logs,
        "others": others.collect::<Vec<_>>(),
        "tokens": tokens(files, &taken.copy, shared),
        "chain": answers_of_the_chain(files, &taken.copy, chain),
    })
}

/// One line with a copy and the answers for it. The fields of each value are sorted, so its bytes are always the same.
pub fn line(name: &str, mut copy: Value, mut answers: Value) -> String {
    copy.sort_all_objects();
    answers.sort_all_objects();
    format!("{{\"name\":{},\"copy\":{copy},\"answers\":{answers}}}", json!(name))
}

/// One line with the copy and the answers of this reader for each sold name and for `labels`.
pub fn export(name: &str, files: &Files, labels: &[&str], chain: &impl Chain) -> String {
    let mut shared = Shared::default();
    let taken = Taken::new(files, &mut shared);
    let names = taken.read(files, &shared, chain);
    line(name, input(files, &taken, &mut shared, chain), answers(&names, labels))
}
