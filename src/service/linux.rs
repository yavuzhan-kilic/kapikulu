//! Linux'ta servis: systemd birimi (`/etc/systemd/system/kapikulu.service`).
//!
//! `kapikulu service install <seçenekler>` birimi bu seçeneklerle yazıp
//! etkinleştiriyor; açılışta kendiliğinden başlıyor, çökerse 5 saniye sonra
//! yeniden başlıyor. Günlük için: `journalctl -u kapikulu`.

use std::ffi::OsString;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::process::Command;

use anyhow::{Context, Result, bail};

use super::{install_args, systemd};
use crate::capture::{self, Engine};
use crate::config::{Config, RunOpts, ServiceAction};
use crate::logging;

pub fn handle(action: ServiceAction) -> Result<()> {
    if let ServiceAction::Run { opts } = action {
        return run(&opts);
    }
    if !capture::is_elevated() {
        bail!("servis işlemleri için root yetkisi gerekli (sudo ile çalıştırın)");
    }
    match action {
        ServiceAction::Install { opts, no_autostart } => install(&opts, !no_autostart),
        ServiceAction::Autostart { state } => autostart(state == "on"),
        ServiceAction::Uninstall => uninstall(),
        ServiceAction::Start => systemctl(&["start", systemd::UNIT_NAME], "servis başlatıldı."),
        ServiceAction::Stop => systemctl(&["stop", systemd::UNIT_NAME], "servis durduruldu."),
        ServiceAction::Run { .. } => unreachable!(),
    }
}

fn systemctl(args: &[&str], ok_msg: &str) -> Result<()> {
    let st = Command::new("/usr/bin/systemctl")
        .args(args)
        .status()
        .or_else(|_| Command::new("/bin/systemctl").args(args).status())
        .context("systemctl çalıştırılamadı (systemd yok mu?)")?;
    if !st.success() {
        bail!("systemctl {} başarısız oldu", args.join(" "));
    }
    if !ok_msg.is_empty() {
        println!("{ok_msg}");
    }
    Ok(())
}

/// Servis root olarak çalışıyor. Exe'yi ya da klasörünü root dışında biri
/// değiştirebiliyorsa, o kişi servise kendi kodunu çalıştırtıp root olabilirdi.
/// Windows'taki "sadece Program Files'tan" kuralının karşılığı.
fn check_protected(exe: &Path) -> Result<()> {
    let mut p = Some(exe);
    while let Some(cur) = p {
        let m = std::fs::metadata(cur).with_context(|| format!("{} okunamadı", cur.display()))?;
        if m.uid() != 0 || m.mode() & 0o022 != 0 {
            bail!(
                "güvenlik için servis sadece root'a ait ve başkalarının yazamadığı bir konumdan kurulabilir.\n\
                 Sorunlu yer: {}\n\
                 Kapıkulu'yu .deb paketiyle kurun (exe /usr/bin/kapikulu olur) ya da exe'yi\n\
                 sudo install -m 755 kapikulu /usr/local/bin/ ile kopyalayıp oradan kurun.",
                cur.display()
            );
        }
        p = cur.parent();
    }
    Ok(())
}

fn autostart(on: bool) -> Result<()> {
    if !Path::new(systemd::UNIT_PATH).exists() {
        bail!("servis kurulu değil");
    }
    let (verb, msg) = if on {
        ("enable", "servis açılışta otomatik başlayacak.")
    } else {
        ("disable", "servis artık açılışta otomatik başlamayacak.")
    };
    systemctl(&[verb, systemd::UNIT_NAME], msg)
}

fn install(opts: &RunOpts, autostart: bool) -> Result<()> {
    // Seçenekleri şimdiden kontrol et, hatalı ayarla servis kurulmasın.
    let cfg = Config::from_opts(opts).map_err(anyhow::Error::msg)?;
    let exe = std::env::current_exe().context("exe yolu alınamadı")?;
    check_protected(&exe)?;
    let raw: Vec<OsString> = std::env::args_os().collect();
    let args = install_args(&raw)?;
    let nft = ["/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft"]
        .iter()
        .map(Path::new)
        .find(|p| p.is_file());
    let unit = systemd::unit(&exe, &args, nft);
    std::fs::write(systemd::UNIT_PATH, unit)
        .with_context(|| format!("{} yazılamadı", systemd::UNIT_PATH))?;
    systemctl(&["daemon-reload"], "")?;
    let verb = if autostart { "enable" } else { "disable" };
    systemctl(&[verb, systemd::UNIT_NAME], "")?;
    // Zaten çalışıyorsa yeni ayarla yeniden başlasın.
    systemctl(&["restart", systemd::UNIT_NAME], "")?;
    println!(
        "servis kuruldu ve başlatıldı: {} ({})",
        systemd::UNIT_NAME,
        cfg.summary()
    );
    println!("Günlük: journalctl -u kapikulu -f");
    Ok(())
}

fn uninstall() -> Result<()> {
    let path = Path::new(systemd::UNIT_PATH);
    if !path.exists() {
        bail!("servis kurulu değil");
    }
    // Durdurma başarısız olsa da (zaten durmuşsa) kaldırmaya devam ediyoruz.
    let _ = systemctl(&["disable", "--now", systemd::UNIT_NAME], "");
    std::fs::remove_file(path).with_context(|| format!("{} silinemedi", path.display()))?;
    systemctl(&["daemon-reload"], "")?;
    println!("servis kaldırıldı.");
    Ok(())
}

/// `service run`: Linux'ta systemd zaten ön planda çalışan bir programı
/// yönetiyor; düz çalıştırmayla aynı şey. Windows'la aynı komutları
/// kabul edelim diye var.
fn run(opts: &RunOpts) -> Result<()> {
    let cfg = Config::from_opts(opts).map_err(anyhow::Error::msg)?;
    logging::init_console(cfg.verbose);
    if !capture::is_elevated() {
        bail!("root yetkisi gerekli (sudo ile çalıştırın)");
    }
    let engine = Engine::new(cfg)?;
    engine.install_ctrlc_handler()?;
    engine.run()
}
