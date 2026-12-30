//! The schema `AuditLog`: a log with a right to append and a right to link. A link can also take the right to append,
//! and a move puts the right to link on another coin.
use std::sync::LazyLock;

use amplify::confinement::{Confined, SmallBlob, TinyOrdMap, U16};
use amplify::{Bytes32, From, Wrapper, none, zero};
use rgbstd::schema::{
    AssignmentDetails, GenesisSchema, GlobalStateSchema, Occurrences, OwnedStateSchema, Schema, TransitionSchema,
};
use rgbstd::stl::StandardTypes;
use rgbstd::validation::{SchemaDefinition, SchemaRules, Scripts, TypeLibs};
use rgbstd::{AssignmentType, GlobalDetails, GlobalStateType, TransitionDetails, TransitionType};
use strict_encoding::stl::AsciiPrintable;
use strict_encoding::{
    FieldName, RString, StrictDecode, StrictDeserialize, StrictDumb, StrictEncode, StrictSerialize, StrictType,
    TypeName, libname,
};
use strict_types::stl::std_stl;
use strict_types::{LibBuilder, TypeLib};

const LIB: &str = "AuditLog";

pub const NAME: GlobalStateType = GlobalStateType::with(200);
pub const FORMAT: GlobalStateType = GlobalStateType::with(201);
pub const RULES: GlobalStateType = GlobalStateType::with(202);
pub const ENTRY: GlobalStateType = GlobalStateType::with(203);
/// In a link: the contract ID of the next log.
pub const NEXT_LOG: GlobalStateType = GlobalStateType::with(204);
/// The script of the output that holds each next log coin.
pub const ADDRESS: GlobalStateType = GlobalStateType::with(205);
pub const APPEND_RIGHT: AssignmentType = AssignmentType::with(5000);
pub const LINK_RIGHT: AssignmentType = AssignmentType::with(5001);
pub const APPEND: TransitionType = TransitionType::with(6000);
pub const LINK: TransitionType = TransitionType::with(6001);
/// Puts the link right on another coin.
pub const MOVE: TransitionType = TransitionType::with(6002);

fn dumb_name() -> RString<AsciiPrintable, AsciiPrintable, 1, 64> {
    RString::from("log")
}

fn dumb_entry() -> Confined<Vec<u8>, 1, U16> {
    Confined::with(0)
}

#[derive(Wrapper, Clone, Eq, PartialEq, Debug, From)]
#[wrapper(Deref, Display)]
#[derive(StrictType, StrictDumb, StrictEncode, StrictDecode)]
#[strict_type(lib = LIB)]
pub struct LogName(#[strict_type(dumb = dumb_name())] RString<AsciiPrintable, AsciiPrintable, 1, 64>);
impl StrictSerialize for LogName {}
impl StrictDeserialize for LogName {}
impl LogName {
    /// None: the name is empty, longer than 64 characters or not in printable ASCII characters.
    pub fn new(name: String) -> Option<Self> {
        RString::try_from(name).ok().map(LogName)
    }
}

/// How to read the entries.
#[derive(Wrapper, Clone, Eq, PartialEq, Debug, From)]
#[wrapper(Deref, Display)]
#[derive(StrictType, StrictDumb, StrictEncode, StrictDecode)]
#[strict_type(lib = LIB)]
pub struct LogFormat(#[strict_type(dumb = dumb_name())] RString<AsciiPrintable, AsciiPrintable, 1, 64>);
impl StrictSerialize for LogFormat {}
impl StrictDeserialize for LogFormat {}
impl LogFormat {
    pub fn new(name: &'static str) -> Self {
        LogFormat(RString::from(name))
    }
}

/// A contract ID.
#[derive(Wrapper, Copy, Clone, Eq, PartialEq, Debug, Default, From)]
#[wrapper(Deref)]
#[derive(StrictType, StrictDumb, StrictEncode, StrictDecode)]
#[strict_type(lib = LIB)]
pub struct LogId(pub Bytes32);
impl StrictSerialize for LogId {}
impl StrictDeserialize for LogId {}

#[derive(Wrapper, Clone, Eq, PartialEq, Debug, Default, From)]
#[wrapper(Deref)]
#[derive(StrictType, StrictDumb, StrictEncode, StrictDecode)]
#[strict_type(lib = LIB)]
pub struct FixedRules(pub SmallBlob);
impl StrictSerialize for FixedRules {}
impl StrictDeserialize for FixedRules {}

#[derive(Wrapper, Clone, Eq, PartialEq, Debug, Default, From)]
#[wrapper(Deref)]
#[derive(StrictType, StrictDumb, StrictEncode, StrictDecode)]
#[strict_type(lib = LIB)]
pub struct LogAddress(pub SmallBlob);
impl StrictSerialize for LogAddress {}
impl StrictDeserialize for LogAddress {}

/// One entry: one or more bytes.
#[derive(Wrapper, Clone, Eq, PartialEq, Debug, From)]
#[wrapper(Deref)]
#[derive(StrictType, StrictDumb, StrictEncode, StrictDecode)]
#[strict_type(lib = LIB)]
pub struct LogEntry(#[strict_type(dumb = dumb_entry())] pub Confined<Vec<u8>, 1, U16>);
impl StrictSerialize for LogEntry {}
impl StrictDeserialize for LogEntry {}

fn types() -> StandardTypes {
    let lib: TypeLib = LibBuilder::with(libname!(LIB), [std_stl().to_dependency_types()])
        .transpile::<LogName>()
        .transpile::<LogFormat>()
        .transpile::<LogId>()
        .transpile::<FixedRules>()
        .transpile::<LogAddress>()
        .transpile::<LogEntry>()
        .compile()
        .expect("the types of this module form a library");
    StandardTypes::with(lib)
}

/// Only the library of this schema and the one with its characters: a schema definition refuses a library without use.
fn libs(types: &StandardTypes) -> TypeLibs {
    let mut libs = types.libs().release();
    libs.retain(|_, lib| [LIB, "Std"].contains(&lib.name.as_str()));
    TypeLibs::try_from(libs).expect("a schema has few libraries")
}

fn map<K: Ord + Copy + std::hash::Hash, V>(items: impl IntoIterator<Item = (K, V)>) -> TinyOrdMap<K, V> {
    TinyOrdMap::try_from_iter(items).expect("a schema has few items")
}

/// The schema with its types, as other RGB programs import it. `spec/registrar-v1/AuditLog.rgba` is its text.
pub fn definition() -> SchemaDefinition {
    let types = types();
    let global = |name: &'static str, ty: &'static str, many: bool| GlobalDetails {
        global_state_schema: match many {
            true => GlobalStateSchema::many(types.get(ty)),
            false => GlobalStateSchema::once(types.get(ty)),
        },
        name: FieldName::from(name),
    };
    let right = |name: &'static str, ty: TransitionType| AssignmentDetails {
        owned_state_schema: OwnedStateSchema::Declarative,
        name: FieldName::from(name),
        default_transition: ty,
    };
    let operation = |name: &'static str, globals, inputs, assignments| TransitionDetails {
        transition_schema: TransitionSchema { metadata: none!(), globals, inputs, assignments, validator: None },
        name: FieldName::from(name),
    };
    use Occurrences::{NoneOrOnce, Once, OnceOrMore};
    let schema = Schema {
        ffv: zero!(),
        name: TypeName::from("AuditLog"),
        meta_types: none!(),
        global_types: map([
            (NAME, global("name", "AuditLog.LogName", false)),
            (FORMAT, global("format", "AuditLog.LogFormat", false)),
            (RULES, global("rules", "AuditLog.FixedRules", false)),
            (ADDRESS, global("address", "AuditLog.LogAddress", false)),
            (ENTRY, global("entry", "AuditLog.LogEntry", true)),
            (NEXT_LOG, global("nextLog", "AuditLog.LogId", false)),
        ]),
        owned_types: map([(APPEND_RIGHT, right("append", APPEND)), (LINK_RIGHT, right("link", MOVE))]),
        genesis: GenesisSchema {
            metadata: none!(),
            globals: map([(NAME, Once), (FORMAT, Once), (RULES, Once), (ADDRESS, Once)]),
            assignments: map([(APPEND_RIGHT, Once), (LINK_RIGHT, Once)]),
            validator: None,
        },
        transitions: map([
            (
                APPEND,
                operation(
                    "append",
                    map([(ENTRY, OnceOrMore)]),
                    map([(APPEND_RIGHT, Once)]),
                    map([(APPEND_RIGHT, Once)]),
                ),
            ),
            (
                LINK,
                operation(
                    "link",
                    map([(NEXT_LOG, Once)]),
                    map([(LINK_RIGHT, Once), (APPEND_RIGHT, NoneOrOnce)]),
                    none!(),
                ),
            ),
            (MOVE, operation("move", none!(), map([(LINK_RIGHT, Once)]), map([(LINK_RIGHT, Once)]))),
        ]),
        default_assignment: Some(APPEND_RIGHT),
    };
    SchemaDefinition::new(schema, libs(&types), Scripts::default())
}

/// The rules that RGB validation applies to a log.
pub static AUDIT_LOG: LazyLock<SchemaRules> =
    LazyLock::new(|| definition().verify().expect("the schema is consistent"));

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_schema_has_the_id_of_the_rules() {
        let id: String = AUDIT_LOG.schema_id().to_byte_array().iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(id, "599cfdbe2c19929c29be387ca51863fce7099d91d3d8066b82e1d2242ee21ee4");
    }
}
