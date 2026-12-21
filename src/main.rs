use std::process::ExitCode;

use anyhow::{Result, bail};
use clap::Parser;

use kapikulu::capture::{self, Engine};
use kapikulu::config::{Cli, Command, Config, RunOpts};
use kapikulu::{logging, service};

fn main() -> ExitCode {
    let cli = Cli::parse();
    let r = match cli.command {
        None => run_foreground(&cli.opts),
        Some(Command::Service { action }) => service::handle(action),
    };
    match r {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("hata: {e:#}");
            ExitCode::FAILURE
        }
    }
}

fn run_foreground(opts: &RunOpts) -> Result<()> {
    let cfg = Config::from_opts(opts).map_err(anyhow::Error::msg)?;
    logging::init_console(cfg.verbose);
    if opts.print_filter {
        return capture::print_filter(&cfg);
    }
    if !capture::is_elevated() {
        if cfg!(windows) {
            bail!(
                "yönetici yetkisi gerekli. Komut istemini 'Yönetici olarak çalıştır' ile açıp tekrar deneyin."
            );
        }
        bail!("root yetkisi gerekli: sudo kapikulu ...");
    }
    let engine = Engine::new(cfg)?;
    engine.install_ctrlc_handler()?;
    engine.run()
}
