//! The strict type and the schema of a free root: a genesis with global state only.
use std::sync::LazyLock;

use amplify::confinement::Confined;
use amplify::{Bytes32, From, Wrapper, none, zero};
use rgbstd::schema::{GenesisSchema, GlobalStateSchema, Occurrences, Schema};
use rgbstd::validation::{SchemaDefinition, SchemaRules, TypeLibs};
use rgbstd::{GlobalDetails, GlobalStateType};
use strict_encoding::{
    FieldName, StrictDecode, StrictDeserialize, StrictDumb, StrictEncode, StrictSerialize, StrictType, TypeName,
    libname,
};
use strict_types::{LibBuilder, SystemBuilder, TypeLib};

const LIB: &str = "RGBNames";

pub const RULE_SET: GlobalStateType = GlobalStateType::with(100);

/// SHA-256 of the manifest of the rule set.
#[derive(Wrapper, Copy, Clone, Eq, PartialEq, Debug, Default, From)]
#[wrapper(Deref)]
#[derive(StrictType, StrictDumb, StrictEncode, StrictDecode)]
#[strict_type(lib = LIB)]
pub struct RuleSet(Bytes32);
impl StrictSerialize for RuleSet {}
impl StrictDeserialize for RuleSet {}

/// The library has one type and needs no other library.
fn library() -> TypeLib {
    LibBuilder::with(libname!(LIB), None).transpile::<RuleSet>().compile().expect("one type forms a library")
}

fn definition(library: TypeLib) -> SchemaDefinition {
    let system = SystemBuilder::new().import(library.clone()).expect("no library stands twice");
    let types = system.finalize().expect("the library is complete");
    let global_state_schema = GlobalStateSchema::once(*types.resolve("RGBNames.RuleSet").expect("the type"));
    let field = GlobalDetails { global_state_schema, name: FieldName::from("ruleSet") };
    let globals = Confined::from_iter_checked([(RULE_SET, Occurrences::Once)]);
    let schema = Schema {
        ffv: zero!(),
        name: TypeName::from("NamesFreeRoot"),
        meta_types: none!(),
        global_types: Confined::from_iter_checked([(RULE_SET, field)]),
        owned_types: none!(),
        genesis: GenesisSchema { metadata: none!(), globals, assignments: none!(), validator: None },
        transitions: none!(),
        default_assignment: None,
    };
    SchemaDefinition::new(schema, TypeLibs::from_iter_checked([(library.id(), library)]), none!())
}

/// The schema of a free root with its types.
pub static FREE: LazyLock<SchemaDefinition> = LazyLock::new(|| definition(library()));

/// The rules that RGB validation applies to a free root.
pub static FREE_RULES: LazyLock<SchemaRules> = LazyLock::new(|| FREE.verify().expect("the schema is consistent"));
