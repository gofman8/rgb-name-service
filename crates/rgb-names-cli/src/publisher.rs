//! `rgb-names publisher`: the program that serves names and the log of an operator until it gets a signal.
use std::io::{Write, stderr, stdout};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use clap::{Args, Subcommand};
use rgb_names_publisher::clock::Clock;
use rgb_names_publisher::config::Config;
use rgb_names_publisher::{Publisher, http};
use tokio::net::TcpListener;
use tokio::signal::unix::{SignalKind, signal};

use crate::Outcome;

#[derive(Subcommand)]
pub enum Command {
    /// Check the configuration with every file that it names, and ask no server
    ///
    /// It reads the contract file of the root, the file of the first log, the key of the zone and the login file of the
    /// node. It opens the database without a change, and makes no new one.
    Check(Settings),
    /// Follow the chain, keep the zone and the log, and serve the HTTP interface until SIGINT or SIGTERM
    Run(Settings),
}

#[derive(Args)]
pub struct Settings {
    /// JSON file with the configuration
    #[arg(long, value_name = "FILE")]
    config: PathBuf,
    /// Address of the HTTP interface instead of the one in the configuration
    #[arg(long, value_name = "HOST:PORT")]
    listen: Option<SocketAddr>,
    /// For tests only: a file with a number of seconds that the program adds to its clock
    #[arg(long, value_name = "FILE", hide = true)]
    test_clock: Option<PathBuf>,
}

impl Command {
    pub fn run(self) -> Outcome {
        match self {
            Command::Check(settings) => {
                Publisher::check_files(&settings.config()?)?;
                writeln!(stdout(), "the configuration is good")?;
                Ok(())
            }
            Command::Run(settings) => {
                let clock = settings.test_clock.clone().map_or_else(Clock::default, Clock::with_test_offset);
                let publisher = Publisher::open(settings.config()?, clock)?;
                let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
                let outcome = runtime.block_on(serve(publisher));
                // a check that still runs ends with the program
                runtime.shutdown_background();
                outcome
            }
        }
    }
}

impl Settings {
    fn config(&self) -> Result<Config, Box<dyn std::error::Error>> {
        let mut config = Config::read(&self.config)?;
        config.listen = self.listen.unwrap_or(config.listen);
        if let Some(warning) = config.warning() {
            writeln!(stderr(), "warning: {warning}")?;
        }
        Ok(config)
    }
}

async fn serve(publisher: Arc<Publisher>) -> Outcome {
    let (mut interrupt, mut terminate) = (signal(SignalKind::interrupt())?, signal(SignalKind::terminate())?);
    let listener = TcpListener::bind(publisher.listen()).await?;
    let tasks = publisher.start()?;
    writeln!(stdout(), "listening on {}", listener.local_addr()?)?;
    let stopped = {
        let server = http::serve(publisher.clone(), listener);
        tokio::pin!(server);
        let signalled = async {
            tokio::select! {
                _ = interrupt.recv() => {}
                _ = terminate.recv() => {}
            }
        };
        tokio::select! {
            // a task ended, or the interface failed
            result = &mut server => {
                result?;
                false
            }
            () = signalled => {
                publisher.stop();
                server.await?;
                true
            }
        }
    };
    if tokio::task::spawn_blocking(|| tasks.end()).await? && stopped {
        return Ok(());
    }
    Err("the publisher stopped after a failure of one of its tasks".into())
}
