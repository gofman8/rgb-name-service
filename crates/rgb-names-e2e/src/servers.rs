//! The servers that a wallet needs.
use std::collections::HashMap;
use std::env;

use bitcoin::{Address, ScriptBuf};

use crate::stack::Stack;

/// The servers of a wallet as `host:port`. Without a node the Electrum server is trusted. The RGB proxy can be empty.
pub struct Servers {
    pub electrum: String,
    pub core: Option<String>,
    pub rgb_proxy: String,
    /// The URL of the server of each other chain on which an asset is locked, by the number of the chain.
    pub chains: HashMap<u64, String>,
}

impl Servers {
    pub fn of(stack: &Stack) -> Self {
        let core = stack.core_url().trim_start_matches("http://").to_owned();
        Servers {
            electrum: stack.electrs().to_owned(),
            core: Some(core),
            rgb_proxy: rgb_proxy(),
            chains: HashMap::new(),
        }
    }
}

/// `host:port` of the RGB proxy of the stack.
pub fn rgb_proxy() -> String {
    format!("127.0.0.1:{}", env::var("RNS_PROXY_PORT").expect("RNS_PROXY_PORT is set by scripts/e2e.sh"))
}

/// The script of an address.
pub fn script(address: &str) -> ScriptBuf {
    address.parse::<Address<_>>().expect("an address").assume_checked().script_pubkey()
}
