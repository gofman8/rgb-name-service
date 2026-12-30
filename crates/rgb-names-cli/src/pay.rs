//! `rgb-names pay`: pays a name. The payer knows the name, the asset and the amount, and everything else is checked.
use clap::Args;
use rgb_names::uri::InvoiceState;
use rgb_names_wallet::{Deed, News, SendRequest, SentAsset, Wait, WalletError};

use crate::Outcome;
use crate::resolve::Query;
use crate::wallet::{Fee, Folder, ask_for_backup, line, now, sent, work};

/// The folder in the wallet folder that keeps the logs for the check of a payment. The wallet has its own copy, which
/// only the program that has the wallet open may change.
const LOGS: &str = "logs-of-payments";
/// The first payment can lack the output for the rest of the asset.
const NEXT_BLOCK: &str = "nothing is paid yet: the wallet has now created the coloured output that a payment needs, so \
                          start this command again after the next block";

#[derive(Args)]
pub struct Pay {
    #[command(flatten)]
    query: Query,
    /// Check only the signatures of the DNS, and not who holds the name. Without it a readable name is checked with the
    /// root, the nameservers and the source of the wallet, if no argument names others
    #[arg(long, requires = "server", conflicts_with = "full_mode")]
    light: bool,
    #[command(flatten)]
    folder: Folder,
    /// The asset to pay
    #[arg(long, value_name = "ID")]
    asset: String,
    /// Amount in the smallest unit of the asset
    #[arg(long, value_name = "NUMBER")]
    amount: u64,
    #[command(flatten)]
    fee: Fee,
}

impl Pay {
    pub fn run(self) -> Outcome {
        let Pay { query, light, folder, asset, amount, fee } = self;
        query.check_name()?;
        // the wallet is free for its other work while the servers answer
        let settings = folder.open()?.settings().clone();
        let query = if light { query } else { query.with_wallet(&settings, folder.path().join(LOGS))? };
        let invoice = query.answer(settings.network)?.invoice;
        if matches!(invoice.amount, Some(InvoiceState::Data(_))) {
            return Err("the invoice is for an asset that exists once and not for an amount".into());
        }
        let mut wallet = folder.open()?;
        // it refuses an invoice for another asset or for another amount
        let request = SendRequest {
            invoice: &invoice.text,
            asset_id: Some(&asset),
            amount: Some(amount),
            fee_rate: fee.fee_rate,
        };
        // nobody pays for a reader that has ended
        line(format_args!("amount: {amount}"))?;
        line(format_args!("asset: {asset}"))?;
        let SentAsset { txid, fee } = match wallet.send_asset(&request, now()?) {
            Err(error @ WalletError::NoFreeOutput) => {
                // the work creates the output, or says which bitcoin is missing
                let (_, reports) = work(wallet)?;
                if reports.iter().any(|report| matches!(report.news, News::Did(Deed::Spare { .. }))) {
                    return Err(NEXT_BLOCK.into());
                }
                let money = reports.iter().find(|report| matches!(report.news, News::Waits(Wait::SpareMoney { .. })));
                return Err(money.map_or(error.to_string(), |report| format!("{error}: {}", report.news)).into());
            }
            result => result?,
        };
        sent(&txid, || {
            line(format_args!("transaction: {txid}"))?;
            fee.iter().try_for_each(|fee| line(format_args!("fee: {fee} sat")))?;
            line(
                "the payment is on its way: when the wallet of the receiver has accepted it, `rgb-names wallet \
                 advance` or `rgb-names wallet run` sends the transaction",
            )?;
            line("do not start this command again for the same payment: each start pays once more")?;
            ask_for_backup(&wallet)
        })
    }
}
