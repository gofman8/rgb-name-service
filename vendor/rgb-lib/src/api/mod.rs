pub(crate) mod evm;
#[cfg(feature = "_online")]
pub(crate) mod multisig_hub;
#[cfg(feature = "_online")]
pub(crate) mod proxy;
pub(crate) mod reject_list;

use super::*;

const JSON: &str = "application/json";
#[cfg(feature = "_online")]
const OCTET_STREAM: &str = "application/octet-stream";
const CONNECT_TIMEOUT: u64 = 10;
const READ_WRITE_TIMEOUT: u64 = 120;
#[cfg(feature = "_online")]
const SENDER_PROXY_TIMEOUT: u64 = 5;
/// Maximum size of an answer of a proxy without a file
#[cfg(feature = "_online")]
const MAX_PROXY_ANSWER_SIZE: u64 = 1024 * 1024;
/// Maximum size of an answer of a proxy with a file in base64
#[cfg(feature = "_online")]
const MAX_PROXY_FILE_ANSWER_SIZE: u64 = 100 * 1024 * 1024;
/// Maximum number of entries of a reject list, whether kept by an EVM contract or served at a URL
///
/// The source a reject list is read from is chosen by the contract issuer, so it is not trusted: a
/// contract reporting a huge length and serving every page, or a server streaming a huge body,
/// would otherwise keep a client reading it (and holding it in memory) without bound, at every
/// check against the list.
const MAX_REJECT_LIST_ENTRIES: u64 = 100_000;
