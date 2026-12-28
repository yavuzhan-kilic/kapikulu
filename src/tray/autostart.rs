//! "Windows ile başlat": Görev Zamanlayıcı'da, oturum açılınca en yüksek
//! yetkiyle çalışan bir görev.
//!
//! Neden kayıt defterindeki `Run` anahtarını kullanmıyoruz? Exe yönetici izni
//! isteyen bir manifestle geliyor ve Windows, yönetici isteyen `Run` girdilerini
//! açılışta sessizce atlıyor. Görev Zamanlayıcı ise UAC sormadan yönetici olarak
//! başlatabiliyor. Görevi XML ile oluşturuyoruz, çünkü `schtasks` komutuyla
//! "sadece prize takılıyken başlat" ayarı kapatılamıyor. O açık kalsa dizüstü
//! bilgisayar pildeyken program hiç başlamazdı.

use std::os::windows::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};

use anyhow::{Context, Result, bail};

pub const TASK_NAME: &str = "Kapikulu";
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

fn schtasks(args: &[&str]) -> Result<std::process::Output> {
    let exe = crate::systool::path("schtasks.exe").context("System32 bulunamadı")?;
    Command::new(exe)
        .args(args)
        .stdin(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .context("schtasks çalıştırılamadı")
}

pub fn is_enabled() -> bool {
    schtasks(&["/Query", "/TN", TASK_NAME]).is_ok_and(|o| o.status.success())
}

pub fn enable(exe: &Path, args: &[String]) -> Result<()> {
    let dir = exe
        .parent()
        .filter(|_| crate::install::is_protected(exe))
        .context("otomatik başlatma sadece kurulu kopyada açılabilir")?;
    let user = current_user().context("kullanıcı adı bulunamadı")?;
    let xml = task_xml(&exe.to_string_lossy(), &join_args(&task_args(args)?), &user);
    // Görev XML'i BOM'lu UTF-16 olmak zorunda.
    let mut bytes = vec![0xFF, 0xFE];
    bytes.extend(xml.encode_utf16().flat_map(u16::to_le_bytes));
    // Geçici klasöre değil kurulum klasörüne yazıyoruz. Geçici klasöre yönetici
    // olmayan programlar da yazabiliyor; schtasks okumadan önce dosyayı
    // değiştirip kendi komutlarını en yüksek yetkiyle kaydettirebilirlerdi.
    let path = dir.join("gorev.xml");
    std::fs::write(&path, &bytes).context("görev dosyası yazılamadı")?;
    let path_s = path.to_string_lossy().into_owned();
    let out = schtasks(&["/Create", "/TN", TASK_NAME, "/XML", &path_s, "/F"]);
    let _ = std::fs::remove_file(&path);
    check(out?)
}

/// Görevin programa vereceği argümanlar.
fn task_args(args: &[String]) -> Result<Vec<String>> {
    let args = crate::service::absolute_blacklists(args.iter().map(Into::into))?;
    Ok(args
        .into_iter()
        .map(|a| a.to_string_lossy().into_owned())
        // Bilgisayar açılınca pencere çıkmasın, simge yeter.
        .chain([super::TRAY_ONLY.to_string()])
        .collect())
}

/// Kayıtlı görevin çalıştırdığı exe. Görev yoksa `None`.
pub fn target() -> Option<std::path::PathBuf> {
    let out = schtasks(&["/Query", "/TN", TASK_NAME, "/XML"]).ok()?;
    if !out.status.success() {
        return None;
    }
    // Çıktı tek baytlık kod sayfasında geliyor. Türkçe karakterli yollar bozuk
    // okunabilir; o zaman yol korumalı sayılmaz ve görev silinir, bu güvenli taraf.
    let xml = String::from_utf8_lossy(&out.stdout);
    let cmd = command_from_xml(&xml)?;
    Some(crate::install::command_exe(&cmd))
}

fn command_from_xml(xml: &str) -> Option<String> {
    let start = xml.find("<Command>")? + "<Command>".len();
    let end = start + xml[start..].find("</Command>")?;
    Some(xml_unescape(&xml[start..end]))
}

fn xml_unescape(s: &str) -> String {
    s.replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&")
}

pub fn disable() -> Result<()> {
    check(schtasks(&["/Delete", "/TN", TASK_NAME, "/F"])?)
}

fn check(o: std::process::Output) -> Result<()> {
    if o.status.success() {
        return Ok(());
    }
    let msg = String::from_utf8_lossy(&o.stderr);
    bail!("schtasks başarısız: {}", msg.trim())
}

fn current_user() -> Option<String> {
    let name = std::env::var("USERNAME").ok()?;
    Some(match std::env::var("USERDOMAIN") {
        Ok(d) if !d.is_empty() => format!("{d}\\{name}"),
        _ => name,
    })
}

fn xml_escape(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&apos;"),
            c => o.push(c),
        }
    }
    o
}

/// Argümanları komut satırına çevirir, boşluk içerenleri tırnağa alır.
pub fn join_args(args: &[String]) -> String {
    args.iter()
        .map(|a| {
            if a.is_empty() || a.contains([' ', '\t']) {
                format!("\"{}\"", a.replace('"', "\\\""))
            } else {
                a.clone()
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

pub fn task_xml(exe: &str, args: &str, user: &str) -> String {
    let (exe, args, user) = (xml_escape(exe), xml_escape(args), xml_escape(user));
    let args_el = if args.is_empty() {
        String::new()
    } else {
        format!("\n      <Arguments>{args}</Arguments>")
    };
    format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>Kapıkulu DPI atlatma tepsi uygulaması (oturum açılışında)</Description>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>
      <UserId>{user}</UserId>
      <Delay>PT10S</Delay>
    </LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>{user}</UserId>
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>4</Priority>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>"{exe}"</Command>{args_el}
    </Exec>
  </Actions>
</Task>
"#
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xml_contains_escaped_values() {
        let x = task_xml(r"C:\A & B\kapikulu-tray.exe", "-v", r"PC\Ali");
        assert!(x.contains(r#"<Command>"C:\A &amp; B\kapikulu-tray.exe"</Command>"#));
        assert!(x.contains("<Arguments>-v</Arguments>"));
        assert!(x.contains(r"<UserId>PC\Ali</UserId>"));
        assert!(x.contains("<RunLevel>HighestAvailable</RunLevel>"));
        assert!(x.contains("<DisallowStartIfOnBatteries>false"));
        assert!(!task_xml("x.exe", "", "u").contains("<Arguments>"));
    }

    #[test]
    fn reads_command_back_from_xml() {
        let x = task_xml(r"C:\A & B\kapikulu-tray.exe", "-v", r"PC\Ali");
        let cmd = command_from_xml(&x).unwrap();
        assert_eq!(cmd, r#""C:\A & B\kapikulu-tray.exe""#);
        assert_eq!(
            crate::install::command_exe(&cmd),
            std::path::PathBuf::from(r"C:\A & B\kapikulu-tray.exe")
        );
        assert_eq!(command_from_xml("<Task></Task>"), None);
    }

    #[test]
    fn relative_blacklist_becomes_absolute() {
        // Testler depo klasöründe çalışıyor.
        let a = task_args(&["-9".into(), "--blacklist".into(), "Cargo.toml".into()]).unwrap();
        assert_eq!((a.len(), a[0].as_str()), (4, "-9"));
        assert!(Path::new(&a[2]).is_absolute() && a[2].ends_with("Cargo.toml"));
        assert_eq!(a[3], super::super::TRAY_ONLY);
        assert!(task_args(&["--blacklist=yok.txt".into()]).is_err());
    }

    #[test]
    fn args_quoted() {
        let a = [
            "--blacklist".to_string(),
            r"C:\Benim Listem\a.txt".into(),
            "-v".into(),
        ];
        assert_eq!(join_args(&a), r#"--blacklist "C:\Benim Listem\a.txt" -v"#);
    }
}
