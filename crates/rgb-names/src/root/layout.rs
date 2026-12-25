//! The strict types and the two schemas of the roots: a genesis with global state only.
//!
//! A genesis with this layout can break a bound; only `PaidRoot::read` and `FreeRoot::read` give a checked root.
use std::str::FromStr;
use std::sync::LazyLock;

use amplify::confinement::{Confined, SmallBlob, TinyOrdMap, U8, U16};
use amplify::{Bytes32, From, Wrapper, none, zero};
use rgbstd::schema::{GenesisSchema, GlobalStateSchema, Occurrences, Schema};
use rgbstd::stl::{AssetSpec, ContractTerms, TokenData, bitcoin_stl, rgb_contract_stl};
use rgbstd::validation::{SchemaDefinition, SchemaRules, TypeLibs};
use rgbstd::{GlobalDetails, GlobalStateType, Precision};
use serde::{Deserialize, Serialize};
use strict_encoding::stl::AsciiPrintable;
use strict_encoding::{
    FieldName, RString, RestrictedCharSet, StrictDecode, StrictDeserialize, StrictDumb, StrictEncode, StrictSerialize,
    StrictType, TypeName, impl_ident_type, libname,
};
use strict_types::stl::std_stl;
use strict_types::{LibBuilder, SystemBuilder, TypeLib};

use crate::token::{NAME, TICKER};

const LIB: &str = "RGBNames";

pub const RULE_SET: GlobalStateType = GlobalStateType::with(100);
pub const ROOT_KEY: GlobalStateType = GlobalStateType::with(101);
pub const NUMBERS: GlobalStateType = GlobalStateType::with(102);
pub const TOKEN_TEMPLATE: GlobalStateType = GlobalStateType::with(103);
pub const RESERVED: GlobalStateType = GlobalStateType::with(104);

/// The placeholder that the library of types needs for a list that is never empty.
fn one_dumb<T: StrictDumb, const MAX: usize>() -> Confined<Vec<T>, 1, MAX> {
    Confined::with(T::strict_dumb())
}

/// One character of a label.
#[derive(Copy, Clone, Ord, PartialOrd, Eq, PartialEq, Hash, Debug, amplify::Display)]
#[derive(StrictDumb, StrictType, StrictEncode, StrictDecode)]
#[strict_type(lib = LIB, tags = repr, into_u8, try_from_u8)]
#[display(lowercase)]
#[repr(u8)]
#[rustfmt::skip]
pub enum LabelChar {
    #[strict_type(dumb)]
    Dash = b'-',
    Zero = b'0', One = b'1', Two = b'2', Three = b'3', Four = b'4',
    Five = b'5', Six = b'6', Seven = b'7', Eight = b'8', Nine = b'9',
    A = b'a', B = b'b', C = b'c', D = b'd', E = b'e', F = b'f', G = b'g', H = b'h', I = b'i',
    J = b'j', K = b'k', L = b'l', M = b'm', N = b'n', O = b'o', P = b'p', Q = b'q', R = b'r',
    S = b's', T = b't', U = b'u', V = b'v', W = b'w', X = b'x', Y = b'y', Z = b'z',
}
impl RestrictedCharSet for LabelChar {}

/// A label of the reserved list.
#[derive(Wrapper, Clone, Ord, PartialOrd, Eq, PartialEq, Hash, From)]
#[wrapper(Deref, Display, FromStr)]
#[derive(StrictDumb, StrictType, StrictEncode, StrictDecode)]
#[strict_type(lib = LIB)]
pub struct Label(RString<LabelChar, LabelChar, 1, 63>);
impl_ident_type!(Label);

/// A part of the reserved list. RGB validation refuses a set of strings and does not check the order of a list.
#[derive(Wrapper, Clone, Eq, PartialEq, Debug, From)]
#[wrapper(Deref)]
#[derive(StrictType, StrictDumb, StrictEncode, StrictDecode)]
#[strict_type(lib = LIB)]
pub struct LabelPage(#[strict_type(dumb = one_dumb())] pub Confined<Vec<Label>, 1, U16>);
impl StrictSerialize for LabelPage {}
impl StrictDeserialize for LabelPage {}

/// One leaf of the script tree, in depth-first order.
#[derive(Clone, Eq, PartialEq, Debug, StrictType, StrictDumb, StrictEncode, StrictDecode)]
#[strict_type(lib = LIB)]
pub struct TreeLeaf {
    pub depth: u8,
    pub version: u8,
    pub script: SmallBlob,
}

/// The x-only root key and its script tree.
#[derive(Clone, Eq, PartialEq, Debug, StrictType, StrictDumb, StrictEncode, StrictDecode)]
#[strict_type(lib = LIB)]
pub struct RootKey {
    pub key: Bytes32,
    pub tree: Confined<Vec<TreeLeaf>, 0, U8>,
}
impl StrictSerialize for RootKey {}
impl StrictDeserialize for RootKey {}

/// The numbers of a paid root: heights and terms in blocks, amounts in satoshis.
#[derive(Clone, Eq, PartialEq, Debug, StrictType, StrictDumb, StrictEncode, StrictDecode)]
#[strict_type(lib = LIB)]
pub struct RootNumbers {
    pub min_label: u8,
    pub max_label: u8,
    #[strict_type(dumb = one_dumb())]
    pub prices: Confined<Vec<u64>, 1, 63>,
    pub term_unit: u32,
    pub grace: u32,
    pub max_ahead: u32,
    pub commit_min: u16,
    pub commit_max: u16,
    pub premium: u64,
    pub premium_half: u32,
    pub premium_window: u32,
    pub confirmations: u16,
    pub start_height: u32,
}
impl StrictSerialize for RootNumbers {}
impl StrictDeserialize for RootNumbers {}

/// Every field of the genesis of a name token that depends neither on the name nor on its owner output.
#[derive(Clone, Eq, PartialEq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[derive(StrictType, StrictDumb, StrictEncode, StrictDecode)]
#[strict_type(lib = LIB)]
pub struct TokenTemplate {
    #[serde(with = "strict_encoding::serde_helpers::byte_array")]
    pub schema: Bytes32,
    /// The timestamp of the root; a text form of the template leaves it out.
    #[serde(skip)]
    pub timestamp: i64,
    pub issuer: RString<AsciiPrintable, AsciiPrintable, 1, 255>,
    pub spec: AssetSpec,
    pub terms: ContractTerms,
    pub token: TokenData,
    pub blinding: u64,
}
impl StrictSerialize for TokenTemplate {}
impl StrictDeserialize for TokenTemplate {}

impl TokenTemplate {
    /// The only template that the rule set allows, for a root with this timestamp.
    pub fn of_rule_set(timestamp: i64) -> Self {
        TokenTemplate {
            schema: Bytes32::from(schemata::UDA_SCHEMA_ID.to_byte_array()),
            timestamp,
            issuer: RString::from("ssi:anonymous"),
            spec: AssetSpec::new(TICKER, NAME, Precision::Indivisible),
            terms: ContractTerms { text: none!(), media: None },
            token: TokenData::default(),
            blinding: 0,
        }
    }
}

/// SHA-256 of the manifest of the rule set.
#[derive(Wrapper, Copy, Clone, Eq, PartialEq, Debug, Default, From)]
#[wrapper(Deref)]
#[derive(StrictType, StrictDumb, StrictEncode, StrictDecode)]
#[strict_type(lib = LIB)]
pub struct RuleSet(Bytes32);
impl StrictSerialize for RuleSet {}
impl StrictDeserialize for RuleSet {}

/// The library of the free root. It has one type and needs no other library.
fn free_library() -> TypeLib {
    LibBuilder::with(libname!(LIB), None).transpile::<RuleSet>().compile().expect("one type forms a library")
}

/// The library of the paid root.
fn paid_library() -> TypeLib {
    LibBuilder::with(
        libname!(LIB),
        [
            std_stl().to_dependency_types(),
            bitcoin_stl().to_dependency_types(),
            rgb_contract_stl().to_dependency_types(),
        ],
    )
    .transpile::<LabelPage>()
    .transpile::<RootKey>()
    .transpile::<RootNumbers>()
    .transpile::<TokenTemplate>()
    .transpile::<RuleSet>()
    .compile()
    .expect("the types of this module form a library")
}

type Field = (GlobalStateType, &'static str, &'static str, Occurrences);

/// RGB refuses a schema with a library that it does not need, so `libraries` has only the needed ones.
fn definition(name: &'static str, libraries: Vec<TypeLib>, fields: &[Field]) -> SchemaDefinition {
    let mut system = SystemBuilder::new();
    for library in &libraries {
        system = system.import(library.clone()).expect("no library stands twice");
    }
    let types = system.finalize().expect("the libraries are complete");
    let (mut global_types, mut globals) = (TinyOrdMap::new(), TinyOrdMap::new());
    for (id, field, ty, occurrences) in fields {
        let ty = *types.resolve(*ty).expect("a library has the type");
        let global_state_schema = match occurrences {
            Occurrences::Once => GlobalStateSchema::once(ty),
            _ => GlobalStateSchema::many(ty),
        };
        global_types
            .insert(*id, GlobalDetails { global_state_schema, name: FieldName::from(*field) })
            .expect("a schema has few fields");
        globals.insert(*id, occurrences.clone()).expect("a schema has few fields");
    }
    let schema = Schema {
        ffv: zero!(),
        name: TypeName::from(name),
        meta_types: none!(),
        global_types,
        owned_types: none!(),
        genesis: GenesisSchema { metadata: none!(), globals, assignments: none!(), validator: None },
        transitions: none!(),
        default_assignment: None,
    };
    let libraries = TypeLibs::from_iter_checked(libraries.into_iter().map(|library| (library.id(), library)));
    SchemaDefinition::new(schema, libraries, none!())
}

/// The schema of a paid root with its types.
pub static PAID: LazyLock<SchemaDefinition> = LazyLock::new(|| {
    definition(
        "NamesPaidRoot",
        vec![std_stl(), bitcoin_stl(), rgb_contract_stl(), paid_library()],
        &[
            (RULE_SET, "ruleSet", "RGBNames.RuleSet", Occurrences::Once),
            (ROOT_KEY, "rootKey", "RGBNames.RootKey", Occurrences::Once),
            (NUMBERS, "numbers", "RGBNames.RootNumbers", Occurrences::Once),
            (TOKEN_TEMPLATE, "tokenTemplate", "RGBNames.TokenTemplate", Occurrences::Once),
            (RESERVED, "reserved", "RGBNames.LabelPage", Occurrences::NoneOrMore),
        ],
    )
});

/// The schema of a free root with its types.
pub static FREE: LazyLock<SchemaDefinition> = LazyLock::new(|| {
    let rule_set = (RULE_SET, "ruleSet", "RGBNames.RuleSet", Occurrences::Once);
    definition("NamesFreeRoot", vec![free_library()], &[rule_set])
});

/// The rules that RGB validation applies to a paid root.
pub static PAID_RULES: LazyLock<SchemaRules> = LazyLock::new(|| PAID.verify().expect("the schema is consistent"));

/// The rules that RGB validation applies to a free root.
pub static FREE_RULES: LazyLock<SchemaRules> = LazyLock::new(|| FREE.verify().expect("the schema is consistent"));
