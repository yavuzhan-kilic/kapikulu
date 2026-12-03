//! Kapıkulu tepsi uygulaması. Konsol açmıyor, saatin yanındaki simgeden yönetiliyor.
//! Asıl kod `kapikulu::tray` içinde.

#![windows_subsystem = "windows"]

fn main() {
    if let Err(e) = kapikulu::tray::run() {
        kapikulu::tray::message_box(&format!("{e:#}"), true);
        std::process::exit(1);
    }
}
