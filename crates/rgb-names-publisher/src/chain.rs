//! The sources of Bitcoin data that a configuration can name.
use std::path::Path;

use bitcoin::Network;
use rgb_names::root::{ChainNet, bitcoin_network};
use rgb_names_chain::{Core, Electrum, Limits, Source, SourceError};

use crate::config::{SourceConfig, read_text};

/// Opens a source for one check, for example that of a wallet.
pub fn open_source(config: &SourceConfig, network: ChainNet) -> Result<Box<dyn Source>, SourceError> {
    let (network, limits) = (bitcoin_network(network).ok_or(SourceError::Network)?, Limits::default());
    Ok(match config {
        SourceConfig::Core { url, login_file } => Box::new(open_core(url, login_file, network, limits)?),
        SourceConfig::Electrum { address, trusted } => Box::new(Electrum::connect(address, *trusted, network, limits)?),
    })
}

pub(crate) fn open_core(url: &str, login_file: &Path, network: Network, limits: Limits) -> Result<Core, SourceError> {
    // the node writes a new cookie at each start
    let login = read_text(login_file);
    let login = login.map_err(|_| SourceError::Connection("the login file cannot be read".into()))?;
    let (user, password) = login.trim_end().split_once(':').unwrap_or_default();
    Ok(Core::new(url, user, password, network, limits))
}
