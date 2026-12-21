//! Kapıkulu tepsi uygulaması. Konsol açmıyor, saatin yanındaki simgeden yönetiliyor.
//! Asıl kod `kapikulu::tray` içinde. Şimdilik sadece Windows'ta var.

#![windows_subsystem = "windows"]

#[cfg(windows)]
fn main() {
    if let Err(e) = kapikulu::tray::run() {
        kapikulu::tray::message_box(&format!("{e:#}"), true);
        std::process::exit(1);
    }
}

#[cfg(not(windows))]
fn main() {
    eprintln!(
        "Tepsi uygulaması şimdilik sadece Windows'ta var. Linux'ta 'kapikulu' komutunu kullanın."
    );
    std::process::exit(1);
}
